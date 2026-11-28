using System;
using System.Collections.Generic;
using System.Globalization;
using Gee.External.Capstone.X86;

namespace TraceViewer.Core.Analysis.Devirtualizer.Static
{
    public sealed record TraceFunctionTarget(
        ulong RuntimeVa,
        ulong PeRva,
        ulong RuntimeBase,
        bool ExactByteMatch,
        bool IsCallTarget,
        bool ResolvedFromVmBody,
        int OriginRowId);

    /// <summary>
    /// Maps concrete ASLR trace rows, call targets, and user-entered VAs/RVAs to exact PE function RVAs.
    /// </summary>
    public static class TraceAddressResolver
    {
        public static bool TryExtractCallTarget(TraceData? trace, int rowIndex, out ulong targetVa)
        {
            targetVa = 0;
            if (trace?.Trace == null || rowIndex < 0 || rowIndex >= trace.Trace.Count)
                return false;

            var row = trace.Trace[rowIndex];
            if (string.IsNullOrWhiteSpace(row.Disasm) ||
                !row.Disasm.StartsWith("call ", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            // Fast path: direct rel32 call (E8 rel32) without constructing Capstone
            Span<byte> opBuf = stackalloc byte[16];
            if (TryParseHexBytes(row.Opcodes, opBuf, out int byteLen))
            {
                if (byteLen == 5 && opBuf[0] == 0xE8)
                {
                    int rel32 = BitConverter.ToInt32(opBuf[1..5]);
                    targetVa = unchecked((ulong)((long)row.Ip + 5 + rel32));
                    return true;
                }
            }

            // Fallback: parse literal immediate from Disasm string (e.g. "call 0x7FF6DCE21000")
            string operand = row.Disasm[5..].Trim();
            if (TryParseHexUInt64(operand, out ulong literalTarget))
            {
                targetVa = literalTarget;
                return true;
            }

            // Indirect call (e.g. call rax / call [rip+...]): use next executed IP if stepped into
            if (byteLen > 0)
            {
                using var cache = new X86InstructionCache();
                var insn = cache.DecodeBytesNoCache(row.Ip, opBuf[..byteLen]);
                if (insn.Operands.Length > 0 && insn.Operands[0].Type == X86OperandType.Immediate)
                {
                    targetVa = unchecked((ulong)insn.Operands[0].Immediate);
                    return true;
                }

                if (rowIndex + 1 < trace.Trace.Count)
                {
                    ulong nextIp = trace.Trace[rowIndex + 1].Ip;
                    ulong returnSite = row.Ip + (ulong)Math.Max(1, insn.ByteLength > 0 ? insn.ByteLength : byteLen);
                    if (nextIp != returnSite && nextIp != 0)
                    {
                        targetVa = nextIp;
                        return true;
                    }
                }
            }

            return false;
        }

        public static bool TryDetectRuntimeImageBase(
            PeImage pe,
            TraceData trace,
            int hintRowIndex,
            out ulong runtimeBase,
            out bool exactByteMatch)
        {
            runtimeBase = 0;
            exactByteMatch = false;

            if (trace?.Trace == null || trace.Trace.Count == 0)
                return false;

            var rows = trace.Trace;
            int center = Math.Clamp(hintRowIndex, 0, rows.Count - 1);
            var hintRow = rows[center];

            // Fast path: preferred ImageBase matches hint row bytes directly
            if (hintRow.Ip >= pe.ImageBase && hintRow.Ip < pe.ImageEnd &&
                OpcodesMatchPe(pe, hintRow.Ip - pe.ImageBase, hintRow.Opcodes))
            {
                runtimeBase = pe.ImageBase;
                exactByteMatch = true;
                return true;
            }

            // Gather distinct-IP sample rows around hintRowIndex plus early trace rows (.text entry)
            var samples = new List<(ulong Ip, byte[] Bytes)>(48);
            var seenIps = new HashSet<ulong>();

            void TryAddSample(TraceRow r)
            {
                if (samples.Count >= 48 || !seenIps.Add(r.Ip))
                    return;
                Span<byte> buf = stackalloc byte[16];
                if (TryParseHexBytes(r.Opcodes, buf, out int len) && len > 0)
                    samples.Add((r.Ip, buf[..len].ToArray()));
            }

            TryAddSample(hintRow);
            for (int delta = 1; delta <= 300 && samples.Count < 32; delta++)
            {
                if (center - delta >= 0) TryAddSample(rows[center - delta]);
                if (center + delta < rows.Count) TryAddSample(rows[center + delta]);
            }
            for (int i = 0; i < rows.Count && i < 120 && samples.Count < 48; i++)
            {
                TryAddSample(rows[i]);
            }

            if (samples.Count == 0)
                return false;

            // Choose up to 5 anchor rows (prefer longer opcode sequences >= 4 bytes, else >= 2 bytes)
            var anchors = new List<(ulong Ip, byte[] Bytes)>(5);
            foreach (var s in samples)
            {
                if (s.Bytes.Length >= 4)
                {
                    anchors.Add(s);
                    if (anchors.Count >= 5) break;
                }
            }
            if (anchors.Count < 5)
            {
                foreach (var s in samples)
                {
                    if (s.Bytes.Length >= 2 && !anchors.Contains(s))
                    {
                        anchors.Add(s);
                        if (anchors.Count >= 5) break;
                    }
                }
            }
            if (anchors.Count == 0)
                anchors.Add(samples[0]);

            ulong bestBase = 0;
            int bestScore = 0;
            int bestAnchorLen = 0;
            Span<byte> peBuf = stackalloc byte[16];

            foreach (var anchor in anchors)
            {
                ulong pageOff = anchor.Ip & 0xFFFUL;
                int len = anchor.Bytes.Length;

                foreach (var sec in pe.Sections)
                {
                    if (!sec.IsExecutable) continue;

                    uint secStart = sec.VirtualAddress;
                    ulong secEnd = secStart + sec.SpanSize;

                    ulong firstPage = secStart & ~0xFFFUL;
                    ulong startRva = firstPage + pageOff;
                    if (startRva < secStart)
                        startRva += 0x1000UL;

                    for (ulong rva = startRva; rva + (ulong)len <= secEnd; rva += 0x1000UL)
                    {
                        if (!pe.TryReadBytes(pe.ImageBase + rva, peBuf[..len]))
                            continue;
                        if (!peBuf[..len].SequenceEqual(anchor.Bytes))
                            continue;

                        ulong candBase = unchecked(anchor.Ip - rva);
                        if ((candBase & 0xFFFFUL) != 0)
                            continue;

                        int score = 0;
                        foreach (var s in samples)
                        {
                            if (s.Ip < candBase || s.Ip - candBase >= pe.SizeOfImage)
                                continue;
                            ulong sRva = s.Ip - candBase;
                            if (pe.TryReadBytes(pe.ImageBase + sRva, peBuf[..s.Bytes.Length]) &&
                                peBuf[..s.Bytes.Length].SequenceEqual(s.Bytes))
                            {
                                score++;
                            }
                        }

                        if (score > bestScore || (score == bestScore && len > bestAnchorLen))
                        {
                            bestScore = score;
                            bestBase = candBase;
                            bestAnchorLen = len;
                        }
                    }
                }
            }

            if (bestScore >= 2 || (bestScore == 1 && bestAnchorLen >= 4))
            {
                runtimeBase = bestBase;
                exactByteMatch = true;
                return true;
            }

            // Fallback (e.g., PE on disk was recompiled slightly differently): derive 64 KB aligned base
            // from the lowest IP in the same module cluster across early trace rows + local neighborhood.
            ulong minIp = hintRow.Ip;
            void ConsiderClusterIp(ulong ip)
            {
                ulong diff = ip >= hintRow.Ip ? ip - hintRow.Ip : hintRow.Ip - ip;
                if (diff < pe.SizeOfImage && ip < minIp)
                    minIp = ip;
            }

            foreach (var s in samples)
                ConsiderClusterIp(s.Ip);

            int stride = Math.Max(1, rows.Count / 4096);
            for (int i = 0; i < rows.Count; i += stride)
                ConsiderClusterIp(rows[i].Ip);

            ulong fallbackBase = minIp & ~0xFFFFUL;
            if (hintRow.Ip >= fallbackBase && hintRow.Ip - fallbackBase < pe.SizeOfImage)
            {
                runtimeBase = fallbackBase;
                exactByteMatch = false;
                return true;
            }

            return false;
        }

        public static bool TryResolveTraceRowToFunction(
            PeImage pe,
            TraceData trace,
            int rowIndex,
            out TraceFunctionTarget target)
        {
            target = default!;
            if (trace?.Trace == null || rowIndex < 0 || rowIndex >= trace.Trace.Count)
                return false;

            if (!TryDetectRuntimeImageBase(pe, trace, rowIndex, out ulong runtimeBase, out bool exactMatch))
                return false;

            var rows = trace.Trace;
            var row = rows[rowIndex];

            // 1. If the user clicked a call instruction whose target lies in this PE, target the callee function
            if (TryExtractCallTarget(trace, rowIndex, out ulong callTarget) &&
                callTarget >= runtimeBase && callTarget - runtimeBase < pe.SizeOfImage)
            {
                ulong callRva = callTarget - runtimeBase;
                target = new TraceFunctionTarget(
                    RuntimeVa: callTarget,
                    PeRva: callRva,
                    RuntimeBase: runtimeBase,
                    ExactByteMatch: exactMatch,
                    IsCallTarget: true,
                    ResolvedFromVmBody: false,
                    OriginRowId: row.Id);
                return true;
            }

            if (row.Ip < runtimeBase || row.Ip - runtimeBase >= pe.SizeOfImage)
                return false;

            ulong rowRva = row.Ip - runtimeBase;
            var sec = pe.FindSectionForVa(pe.ImageBase + rowRva);
            var primary = pe.PrimaryCodeSection;

            // 2. If clicked inside a secondary executable VM section (.crp, .vmp0, etc.), walk back to the stub entry in primary code section
            if (sec != null && primary != null && sec != primary && sec.IsExecutable)
            {
                int entryIdx = -1;
                for (int k = rowIndex - 1; k >= 0; k--)
                {
                    var r = rows[k];
                    if (r.Ip < runtimeBase || r.Ip - runtimeBase >= pe.SizeOfImage)
                        continue;

                    ulong kRva = r.Ip - runtimeBase;
                    var kSec = pe.FindSectionForVa(pe.ImageBase + kRva);
                    if (kSec == primary)
                    {
                        entryIdx = k;
                        // Walk backwards through contiguous straight-line VM entry prologue in primary section (e.g. push imm; jmp .crp)
                        while (entryIdx > 0)
                        {
                            var prev = rows[entryIdx - 1];
                            var cur = rows[entryIdx];
                            if (prev.Ip < runtimeBase || prev.Ip - runtimeBase >= pe.SizeOfImage)
                                break;
                            if (pe.FindSectionForVa(pe.ImageBase + (prev.Ip - runtimeBase)) != primary)
                                break;

                            int prevBytes = GetOpcodeByteLength(prev.Opcodes);
                            if (prevBytes <= 0 || prev.Ip + (ulong)prevBytes != cur.Ip)
                                break;

                            if (prev.Disasm.StartsWith("call ", StringComparison.OrdinalIgnoreCase) ||
                                prev.Disasm.StartsWith("ret", StringComparison.OrdinalIgnoreCase) ||
                                prev.Disasm.StartsWith("int", StringComparison.OrdinalIgnoreCase))
                            {
                                break;
                            }

                            entryIdx--;
                        }
                        break;
                    }
                }

                if (entryIdx >= 0)
                {
                    var entryRow = rows[entryIdx];
                    ulong entryRva = entryRow.Ip - runtimeBase;
                    target = new TraceFunctionTarget(
                        RuntimeVa: entryRow.Ip,
                        PeRva: entryRva,
                        RuntimeBase: runtimeBase,
                        ExactByteMatch: exactMatch,
                        IsCallTarget: false,
                        ResolvedFromVmBody: true,
                        OriginRowId: entryRow.Id);
                    return true;
                }
            }

            // 3. Exact clicked row address inside the module
            target = new TraceFunctionTarget(
                RuntimeVa: row.Ip,
                PeRva: rowRva,
                RuntimeBase: runtimeBase,
                ExactByteMatch: exactMatch,
                IsCallTarget: false,
                ResolvedFromVmBody: false,
                OriginRowId: row.Id);
            return true;
        }

        public static bool TryParseAndNormalizeAddress(
            string? input,
            PeImage pe,
            ulong? traceRuntimeBase,
            out ulong peRva,
            out string error)
        {
            peRva = 0;
            error = "";

            if (!TryParseHexUInt64(input, out ulong val))
            {
                error = "Enter a valid hex address or RVA (e.g. 0x1000 or 0x140001000).";
                return false;
            }

            if (val < pe.SizeOfImage)
            {
                peRva = val;
            }
            else if (val >= pe.ImageBase && val < pe.ImageEnd)
            {
                peRva = val - pe.ImageBase;
            }
            else if (traceRuntimeBase.HasValue &&
                     val >= traceRuntimeBase.Value &&
                     val < traceRuntimeBase.Value + pe.SizeOfImage)
            {
                peRva = val - traceRuntimeBase.Value;
            }
            else
            {
                error = $"Address 0x{val:X} is outside {pe.ModuleName} (base 0x{pe.ImageBase:X}, size 0x{pe.SizeOfImage:X}).";
                return false;
            }

            if (!pe.IsExecutableAddress(pe.ImageBase + peRva))
            {
                error = $"RVA 0x{peRva:X} is not in an executable section of {pe.ModuleName}.";
                return false;
            }

            return true;
        }

        public static int FindTraceRowForPeVa(PeImage pe, TraceData? trace, ulong peVa, ulong? traceRuntimeBase)
        {
            if (trace?.Trace == null || !traceRuntimeBase.HasValue || peVa < pe.ImageBase || peVa >= pe.ImageEnd)
                return -1;

            ulong runtimeVa = traceRuntimeBase.Value + (peVa - pe.ImageBase);
            var rows = trace.Trace;
            for (int i = 0; i < rows.Count; i++)
            {
                if (rows[i].Ip == runtimeVa)
                    return rows[i].Id;
            }
            return -1;
        }

        private static bool OpcodesMatchPe(PeImage pe, ulong rva, string? opcodesHex)
        {
            Span<byte> opBuf = stackalloc byte[16];
            if (!TryParseHexBytes(opcodesHex, opBuf, out int len) || len <= 0)
                return false;

            Span<byte> peBuf = stackalloc byte[16];
            if (!pe.TryReadBytes(pe.ImageBase + rva, peBuf[..len]))
                return false;

            return opBuf[..len].SequenceEqual(peBuf[..len]);
        }

        private static bool TryParseHexBytes(string? hex, Span<byte> dest, out int byteLen)
        {
            byteLen = 0;
            if (string.IsNullOrWhiteSpace(hex))
                return false;

            ReadOnlySpan<char> span = hex.AsSpan().Trim();
            if ((span.Length & 1) != 0 || span.Length == 0)
                return false;

            int count = span.Length / 2;
            if (count > dest.Length)
                return false;

            for (int i = 0; i < count; i++)
            {
                if (!byte.TryParse(span.Slice(i * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out dest[i]))
                    return false;
            }

            byteLen = count;
            return true;
        }

        private static int GetOpcodeByteLength(string? hex)
        {
            if (string.IsNullOrWhiteSpace(hex)) return 0;
            int len = hex.Trim().Length;
            return (len & 1) == 0 ? len / 2 : 0;
        }

        private static bool TryParseHexUInt64(string? text, out ulong value)
        {
            value = 0;
            if (string.IsNullOrWhiteSpace(text))
                return false;

            string s = text.Trim();
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                s = s[2..];
            if (s.EndsWith("h", StringComparison.OrdinalIgnoreCase))
                s = s[..^1];

            if (s.Length == 0 || s.Length > 16)
                return false;

            return ulong.TryParse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);
        }
    }
}
