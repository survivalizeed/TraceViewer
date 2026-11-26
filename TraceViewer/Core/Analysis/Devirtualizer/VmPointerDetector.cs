using System;
using System.Collections.Generic;
using System.Linq;
using Gee.External.Capstone.X86;

namespace TraceViewer.Core.Analysis.Devirtualizer
{
    public sealed class VmLayoutInfo
    {
        public string? PrimaryVipRegister { get; init; }
        public string? PrimaryVspRegister { get; init; }
        public string? PrimaryVmContextRegister { get; init; }
        public List<AddressRange> BytecodeRanges { get; } = [];

        public bool IsBytecodeAddress(ulong addr)
        {
            foreach (var r in BytecodeRanges)
            {
                if (addr >= r.Start && addr <= r.End)
                    return true;
            }
            return false;
        }
    }

    /// <summary>
    /// Module 2.2: Automatic Detection of VIP (Virtual Instruction Pointer), VSP (Virtual Stack Pointer),
    /// VMContext base, and encrypted VM bytecode memory regions across VMProtect / Themida traces.
    /// </summary>
    public static class VmPointerDetector
    {
        private static readonly string[] CandidateGprs =
        [
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
        ];

        /// <summary>
        /// Legacy entry point: Detects VIP and VSP registers for each VMHandlerExecution segment.
        /// </summary>
        public static void DetectVipAndVsp(TraceData traceData, List<VMHandlerExecution> executions)
        {
            if (traceData?.Trace == null || executions == null || executions.Count == 0)
                return;

            var trace = traceData.Trace;
            var regMap = traceData.Regs;

            DetectVipPerSegment(trace, regMap, executions);
            DetectVspPerSegment(trace, regMap, executions);
        }

        /// <summary>
        /// Enhanced detection using Capstone instruction details + execution segments to pinpoint
        /// VIP, VSP, VMContext, and VM bytecode address ranges.
        /// </summary>
        public static VmLayoutInfo DetectVmLayout(
            TraceData traceData,
            List<VMHandlerExecution> executions,
            X86InstructionCache decoder,
            int startRowIndex = -1)
        {
            DetectVipAndVsp(traceData, executions);

            var trace = traceData.Trace;
            var (spanStart, spanEnd) = SymbolicTraceLifter.FindLongestContiguousSpan(trace);
            if (startRowIndex < 0) startRowIndex = spanStart;
            ulong initRsp = X86InstructionCache.GetReg64(trace[startRowIndex], 4);

            // Detect all memory reads outside stack region that come from VIP-like monotonic fetches or code pages
            var readAddrs = new HashSet<ulong>();
            var writtenAddrs = new HashSet<ulong>();
            var vipCandidates = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var vspCandidates = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var ctxCandidates = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

            for (int i = startRowIndex; i < spanEnd; i++)
            {
                var row = trace[i];
                if (row.Mem.Count == 0) continue;

                var insn = decoder.Decode(row);
                for (int opIdx = 0; opIdx < insn.Operands.Length; opIdx++)
                {
                    var op = insn.Operands[opIdx];
                    if (op.Type != X86OperandType.Memory) continue;

                    bool isRead = IsMemoryOperandRead(insn.Mnemonic, opIdx);
                    bool isWrite = IsMemoryOperandWrite(insn.Mnemonic, opIdx);

                    ulong addr = ComputeConcreteMemAddr(row, op.Mem);
                    if (isWrite)
                        writtenAddrs.Add(addr);
                    if (isRead && !isWrite && !IsNearStack(addr, initRsp, X86InstructionCache.GetReg64(row, 4)))
                    {
                        readAddrs.Add(addr);

                        // If base register is a GPR with no index and small/zero displacement, strong VIP signal
                        if (op.Mem.Base.HasValue && op.Mem.Base.Value.IsGpr && !op.Mem.Index.HasValue && Math.Abs(op.Mem.Displacement) <= 8)
                        {
                            string baseName = X86InstructionCache.Gpr64Names[op.Mem.Base.Value.BaseIdx];
                            vipCandidates[baseName] = vipCandidates.GetValueOrDefault(baseName) + 1;
                        }
                    }

                    // VSP / VMContext scoring on stack-region accesses
                    if (op.Mem.Base.HasValue && op.Mem.Base.Value.IsGpr)
                    {
                        string baseName = X86InstructionCache.Gpr64Names[op.Mem.Base.Value.BaseIdx];
                        if (baseName != "rsp")
                        {
                            if (!op.Mem.Index.HasValue && Math.Abs(op.Mem.Displacement) <= 0x20)
                                vspCandidates[baseName] = vspCandidates.GetValueOrDefault(baseName) + 1;
                        }
                        else if (op.Mem.Index.HasValue || op.Mem.Displacement >= 0)
                        {
                            ctxCandidates["rsp"] = ctxCandidates.GetValueOrDefault("rsp") + 1;
                        }
                    }
                }
            }

            // Exclude any page/address that was ever written to (bytecode is read-only)
            var readOnlyBytecodeAddrs = readAddrs.Where(a => !writtenAddrs.Contains(a)).OrderBy(a => a).ToList();

            // Cluster contiguous read-only fetch addresses (within 0x40 bytes gap) into bytecode ranges
            var bytecodeRanges = new List<AddressRange>();
            if (readOnlyBytecodeAddrs.Count > 0)
            {
                ulong curStart = readOnlyBytecodeAddrs[0];
                ulong curEnd = curStart + 8;
                int clusterHits = 1;

                for (int k = 1; k < readOnlyBytecodeAddrs.Count; k++)
                {
                    ulong a = readOnlyBytecodeAddrs[k];
                    if (a <= curEnd + 0x200)
                    {
                        curEnd = Math.Max(curEnd, a + 8);
                        clusterHits++;
                    }
                    else
                    {
                        if (clusterHits >= 3)
                            bytecodeRanges.Add(new AddressRange(curStart, curEnd));
                        curStart = a;
                        curEnd = a + 8;
                        clusterHits = 1;
                    }
                }
                if (clusterHits >= 3)
                    bytecodeRanges.Add(new AddressRange(curStart, curEnd));
            }

            string? primaryVip = executions
                .Where(e => e.VipRegister != null)
                .GroupBy(e => e.VipRegister!, StringComparer.OrdinalIgnoreCase)
                .OrderByDescending(g => g.Count())
                .Select(g => g.Key.ToUpperInvariant())
                .FirstOrDefault()
                ?? vipCandidates.OrderByDescending(kv => kv.Value).Select(kv => kv.Key.ToUpperInvariant()).FirstOrDefault();

            string? primaryVsp = executions
                .Where(e => e.VspRegister != null && !string.Equals(e.VspRegister, "rsp", StringComparison.OrdinalIgnoreCase))
                .GroupBy(e => e.VspRegister!, StringComparer.OrdinalIgnoreCase)
                .OrderByDescending(g => g.Count())
                .Select(g => g.Key.ToUpperInvariant())
                .FirstOrDefault()
                ?? vspCandidates.Where(kv => !string.Equals(kv.Key, primaryVip, StringComparison.OrdinalIgnoreCase))
                    .OrderByDescending(kv => kv.Value).Select(kv => kv.Key.ToUpperInvariant()).FirstOrDefault();

            string? primaryCtx = ctxCandidates.OrderByDescending(kv => kv.Value).Select(kv => kv.Key.ToUpperInvariant()).FirstOrDefault();

            var info = new VmLayoutInfo
            {
                PrimaryVipRegister = primaryVip,
                PrimaryVspRegister = primaryVsp,
                PrimaryVmContextRegister = primaryCtx
            };
            info.BytecodeRanges.AddRange(bytecodeRanges);
            return info;
        }

        private static bool IsNearStack(ulong addr, ulong initRsp, ulong curRsp)
        {
            long d1 = unchecked((long)(addr - initRsp));
            long d2 = unchecked((long)(addr - curRsp));
            return Math.Abs(d1) < 0x10000 || Math.Abs(d2) < 0x10000;
        }

        private static ulong ComputeConcreteMemAddr(TraceRow row, DecodedMemOperand mem)
        {
            ulong addr = 0;
            if (mem.Base.HasValue)
            {
                if (mem.Base.Value.IsRip)
                    addr += row.Ip + (ulong)(string.IsNullOrEmpty(row.Opcodes) ? 0 : row.Opcodes.Length / 2);
                else if (mem.Base.Value.IsGpr)
                    addr += X86InstructionCache.GetReg64(row, mem.Base.Value.BaseIdx);
            }
            if (mem.Index.HasValue && mem.Index.Value.IsGpr)
            {
                addr += X86InstructionCache.GetReg64(row, mem.Index.Value.BaseIdx) * (ulong)mem.Scale;
            }
            return unchecked(addr + (ulong)mem.Displacement);
        }

        private static bool IsMemoryOperandRead(string mnem, int opIdx)
        {
            if (mnem == "lea") return false;
            if (opIdx == 0)
            {
                if (mnem is "mov" or "movabs" or "movzx" or "movsx" or "movsxd" or "movbe" or "pop" or "popf" or "popfq")
                    return false;
                if (mnem.StartsWith("set", StringComparison.Ordinal))
                    return false;
                return true;
            }
            return true;
        }

        private static bool IsMemoryOperandWrite(string mnem, int opIdx)
        {
            if (opIdx != 0)
                return mnem is "xchg" or "xadd" or "cmpxchg";
            if (mnem is "cmp" or "test" or "bt" or "push" or "pushf" or "pushfq" or "call" or "jmp")
                return false;
            return mnem is "mov" or "movabs" or "movbe" or "pop" or "add" or "sub" or "adc" or "sbb"
                or "inc" or "dec" or "neg" or "not" or "and" or "or" or "xor"
                or "shl" or "sal" or "shr" or "sar" or "rol" or "ror" or "rcl" or "rcr"
                or "bts" or "btr" or "btc" or "xchg" or "xadd" or "cmpxchg"
                || mnem.StartsWith("set", StringComparison.Ordinal);
        }

        private static void DetectVipPerSegment(
            List<TraceRow> trace,
            IReadOnlyDictionary<string, int> regMap,
            List<VMHandlerExecution> executions)
        {
            var segmentScores = new Dictionary<string, double>[executions.Count];
            var segmentReadAddrs = new Dictionary<string, ulong>[executions.Count];

            for (int segIdx = 0; segIdx < executions.Count; segIdx++)
            {
                var seg = executions[segIdx];
                var scores = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
                var readAddrs = new Dictionary<string, ulong>(StringComparer.OrdinalIgnoreCase);

                var startRow = trace[seg.StartRowIndex];
                var endRow = trace[seg.EndRowIndex];
                int inspectEnd = Math.Min(seg.EndRowIndex, seg.StartRowIndex + 30);

                foreach (var reg in CandidateGprs)
                {
                    if (reg == "rsp") continue;
                    if (!TryGetRegValue(startRow, regMap, reg, out ulong startVal) ||
                        !TryGetRegValue(endRow, regMap, reg, out ulong endVal))
                        continue;

                    if (startVal < 0x10000)
                        continue;

                    double score = 0;
                    long netDelta = unchecked((long)endVal - (long)startVal);
                    long absDelta = Math.Abs(netDelta);

                    if (absDelta >= 1 && absDelta <= 8)
                        score += 4.0;
                    else if (absDelta > 8 && absDelta <= 16)
                        score += 1.5;

                    for (int r = seg.StartRowIndex; r <= inspectEnd; r++)
                    {
                        var row = trace[r];
                        string disasm = row.Disasm;
                        if (string.IsNullOrEmpty(disasm))
                            continue;

                        if (reg == "rsi" && IsLodsInstruction(disasm))
                        {
                            score += 5.0;
                            if (!readAddrs.ContainsKey(reg) && row.Mem.Count > 0)
                                readAddrs[reg] = row.Mem[0].Address;
                        }

                        if (ContainsMemBase(disasm, reg))
                        {
                            foreach (var mem in row.Mem)
                            {
                                if (mem.size is 1 or 2 or 4 or 8)
                                {
                                    ulong diff = mem.Address >= startVal ? mem.Address - startVal : startVal - mem.Address;
                                    if (diff <= 0x40)
                                    {
                                        score += mem.size <= 4 ? 3.5 : 2.0;
                                        if (!readAddrs.ContainsKey(reg))
                                            readAddrs[reg] = mem.Address;
                                    }
                                }
                            }
                        }

                        if (IsSmallPointerStep(disasm, reg))
                            score += 2.0;
                    }

                    if (score > 0)
                        scores[reg] = score;
                }

                segmentScores[segIdx] = scores;
                segmentReadAddrs[segIdx] = readAddrs;
            }

            string? activeVip = null;
            ulong? activeVipAddr = null;

            for (int segIdx = 0; segIdx < executions.Count; segIdx++)
            {
                var seg = executions[segIdx];
                var scores = segmentScores[segIdx];
                var startRow = trace[seg.StartRowIndex];
                var endRow = trace[seg.EndRowIndex];

                var windowScores = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
                int wStart = Math.Max(0, segIdx - 2);
                int wEnd = Math.Min(executions.Count - 1, segIdx + 3);
                for (int w = wStart; w <= wEnd; w++)
                {
                    foreach (var kv in segmentScores[w])
                    {
                        double weight = w == segIdx ? 1.5 : 0.6;
                        windowScores[kv.Key] = windowScores.GetValueOrDefault(kv.Key) + kv.Value * weight;
                    }
                }

                if (activeVip != null && activeVipAddr.HasValue &&
                    TryGetRegValue(startRow, regMap, activeVip, out ulong curActiveVal))
                {
                    ulong addrDist = curActiveVal >= activeVipAddr.Value
                        ? curActiveVal - activeVipAddr.Value
                        : activeVipAddr.Value - curActiveVal;

                    if (addrDist <= 0x1000 && scores.ContainsKey(activeVip))
                        windowScores[activeVip] = windowScores.GetValueOrDefault(activeVip) + 4.0;
                }

                if (activeVipAddr.HasValue)
                {
                    foreach (var reg in CandidateGprs)
                    {
                        if (reg == "rsp" || reg == activeVip) continue;
                        if (TryGetRegValue(startRow, regMap, reg, out ulong regVal))
                        {
                            ulong dist = regVal >= activeVipAddr.Value
                                ? regVal - activeVipAddr.Value
                                : activeVipAddr.Value - regVal;

                            if (dist <= 0x40 && scores.ContainsKey(reg))
                                windowScores[reg] = windowScores.GetValueOrDefault(reg) + 5.0;
                        }
                    }
                }

                if (windowScores.Count > 0)
                {
                    string bestVip = windowScores.OrderByDescending(kv => kv.Value).First().Key;
                    if (windowScores[bestVip] >= 3.0)
                    {
                        seg.VipRegister = bestVip;
                        if (TryGetRegValue(startRow, regMap, bestVip, out ulong sVal))
                            seg.VipStartValue = sVal;
                        if (TryGetRegValue(endRow, regMap, bestVip, out ulong eVal))
                        {
                            seg.VipEndValue = eVal;
                            activeVipAddr = eVal;
                        }
                        else if (segmentReadAddrs[segIdx].TryGetValue(bestVip, out ulong rAddr))
                        {
                            activeVipAddr = rAddr;
                        }
                        activeVip = bestVip;
                    }
                }
            }
        }

        private static void DetectVspPerSegment(
            List<TraceRow> trace,
            IReadOnlyDictionary<string, int> regMap,
            List<VMHandlerExecution> executions)
        {
            var segmentScores = new Dictionary<string, double>[executions.Count];

            for (int segIdx = 0; segIdx < executions.Count; segIdx++)
            {
                var seg = executions[segIdx];
                var scores = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);

                var startRow = trace[seg.StartRowIndex];
                var endRow = trace[seg.EndRowIndex];

                foreach (var reg in CandidateGprs)
                {
                    if (reg == "rsp" || string.Equals(reg, seg.VipRegister, StringComparison.OrdinalIgnoreCase))
                        continue;

                    if (!TryGetRegValue(startRow, regMap, reg, out ulong startVal) ||
                        !TryGetRegValue(endRow, regMap, reg, out ulong endVal))
                        continue;

                    if (startVal < 0x10000)
                        continue;

                    double score = 0;
                    long netDelta = unchecked((long)endVal - (long)startVal);
                    long absDelta = Math.Abs(netDelta);

                    if (absDelta > 0 && absDelta <= 64 && absDelta % 2 == 0)
                        score += (absDelta % 8 == 0 || absDelta % 4 == 0) ? 4.0 : 2.5;

                    int memOpsWithReg = 0;
                    for (int r = seg.StartRowIndex; r <= seg.EndRowIndex; r++)
                    {
                        var row = trace[r];
                        if (row.Mem.Count == 0 || string.IsNullOrEmpty(row.Disasm))
                            continue;

                        if (!ContainsMemBase(row.Disasm, reg))
                            continue;

                        foreach (var mem in row.Mem)
                        {
                            if (mem.size is 2 or 4 or 8)
                            {
                                ulong diff = mem.Address >= startVal ? mem.Address - startVal : startVal - mem.Address;
                                if (diff <= 0x200)
                                {
                                    memOpsWithReg++;
                                    score += 2.0;
                                    break;
                                }
                            }
                        }
                    }

                    if (memOpsWithReg > 0 && absDelta == 0)
                        score += 1.0;

                    if (score > 0)
                        scores[reg] = score;
                }

                segmentScores[segIdx] = scores;
            }

            string? activeVsp = null;
            ulong? activeVspAddr = null;

            for (int segIdx = 0; segIdx < executions.Count; segIdx++)
            {
                var seg = executions[segIdx];
                var startRow = trace[seg.StartRowIndex];
                var endRow = trace[seg.EndRowIndex];

                var windowScores = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
                int wStart = Math.Max(0, segIdx - 4);
                int wEnd = Math.Min(executions.Count - 1, segIdx + 4);

                for (int w = wStart; w <= wEnd; w++)
                {
                    foreach (var kv in segmentScores[w])
                    {
                        if (string.Equals(kv.Key, seg.VipRegister, StringComparison.OrdinalIgnoreCase))
                            continue;

                        double weight = w == segIdx ? 1.5 : 1.0;
                        windowScores[kv.Key] = windowScores.GetValueOrDefault(kv.Key) + kv.Value * weight;
                    }
                }

                if (activeVsp != null && activeVspAddr.HasValue &&
                    !string.Equals(activeVsp, seg.VipRegister, StringComparison.OrdinalIgnoreCase) &&
                    TryGetRegValue(startRow, regMap, activeVsp, out ulong curVspVal))
                {
                    ulong dist = curVspVal >= activeVspAddr.Value
                        ? curVspVal - activeVspAddr.Value
                        : activeVspAddr.Value - curVspVal;

                    if (dist <= 0x4000)
                        windowScores[activeVsp] = windowScores.GetValueOrDefault(activeVsp) + 4.0;
                }

                if (activeVspAddr.HasValue)
                {
                    foreach (var reg in CandidateGprs)
                    {
                        if (reg == "rsp" || reg == activeVsp || string.Equals(reg, seg.VipRegister, StringComparison.OrdinalIgnoreCase))
                            continue;

                        if (TryGetRegValue(startRow, regMap, reg, out ulong regVal))
                        {
                            ulong dist = regVal >= activeVspAddr.Value
                                ? regVal - activeVspAddr.Value
                                : activeVspAddr.Value - regVal;

                            if (dist <= 0x80 && segmentScores[segIdx].ContainsKey(reg))
                                windowScores[reg] = windowScores.GetValueOrDefault(reg) + 5.0;
                        }
                    }
                }

                if (windowScores.Count > 0)
                {
                    string bestVsp = windowScores.OrderByDescending(kv => kv.Value).First().Key;
                    if (windowScores[bestVsp] >= 3.0)
                    {
                        seg.VspRegister = bestVsp;
                        if (TryGetRegValue(startRow, regMap, bestVsp, out ulong sVal))
                            seg.VspStartValue = sVal;
                        if (TryGetRegValue(endRow, regMap, bestVsp, out ulong eVal))
                        {
                            seg.VspEndValue = eVal;
                            activeVspAddr = eVal;
                        }
                        activeVsp = bestVsp;
                    }
                }
            }
        }

        private static bool TryGetRegValue(TraceRow row, IReadOnlyDictionary<string, int> regMap, string regName, out ulong value)
        {
            value = 0;
            if (regMap.TryGetValue(regName, out int idx) &&
                idx >= 0 && idx < row.Regs.Count &&
                row.Regs[idx].Length >= 8)
            {
                value = BitConverter.ToUInt64(row.Regs[idx], 0);
                return true;
            }
            return false;
        }

        private static bool IsLodsInstruction(string disasm)
        {
            return disasm.StartsWith("lodsb", StringComparison.OrdinalIgnoreCase) ||
                   disasm.StartsWith("lodsw", StringComparison.OrdinalIgnoreCase) ||
                   disasm.StartsWith("lodsd", StringComparison.OrdinalIgnoreCase) ||
                   disasm.StartsWith("lodsq", StringComparison.OrdinalIgnoreCase);
        }

        private static bool ContainsMemBase(string disasm, string reg)
        {
            int openBracket = disasm.IndexOf('[');
            if (openBracket < 0)
                return false;

            int closeBracket = disasm.IndexOf(']', openBracket);
            if (closeBracket < 0)
                return false;

            string memExpr = disasm[(openBracket + 1)..closeBracket];
            return ContainsExactRegToken(memExpr, reg);
        }

        private static bool IsSmallPointerStep(string disasm, string reg)
        {
            string trimmed = disasm.Trim();
            int spaceIdx = trimmed.IndexOf(' ');
            if (spaceIdx < 0)
                return false;

            string mnem = trimmed[..spaceIdx].ToLowerInvariant();
            string rest = trimmed[(spaceIdx + 1)..];

            if (mnem is "inc" or "dec")
                return ContainsExactRegToken(rest.Trim(), reg);

            if (mnem is "add" or "sub" or "lea")
            {
                int commaIdx = rest.IndexOf(',');
                if (commaIdx < 0)
                    return false;

                string dst = rest[..commaIdx].Trim();
                if (!dst.Equals(reg, StringComparison.OrdinalIgnoreCase))
                    return false;

                if (mnem == "lea")
                    return ContainsExactRegToken(rest[(commaIdx + 1)..], reg);

                string immStr = rest[(commaIdx + 1)..].Trim();
                if (TryParseSmallImmediate(immStr, out ulong imm))
                    return imm >= 1 && imm <= 8;
            }

            return false;
        }

        private static bool TryParseSmallImmediate(string s, out ulong val)
        {
            val = 0;
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                return ulong.TryParse(s[2..], System.Globalization.NumberStyles.HexNumber, null, out val);
            return ulong.TryParse(s, out val);
        }

        private static bool ContainsExactRegToken(string expr, string reg)
        {
            int idx = 0;
            while ((idx = expr.IndexOf(reg, idx, StringComparison.OrdinalIgnoreCase)) >= 0)
            {
                bool leftOk = idx == 0 || !char.IsLetterOrDigit(expr[idx - 1]);
                int end = idx + reg.Length;
                bool rightOk = end >= expr.Length || !char.IsLetterOrDigit(expr[end]);
                if (leftOk && rightOk)
                    return true;
                idx = end;
            }
            return false;
        }
    }
}
