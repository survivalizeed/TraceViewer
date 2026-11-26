using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Text.Json;

namespace TraceViewer.Core.Analysis.Devirtualizer
{
    public sealed class VmDisassembledInstruction
    {
        public int Index { get; set; }
        public int RowId { get; set; }
        public ulong VipAddress { get; set; }
        public ulong HandlerVa { get; set; }
        public ulong HandlerRva { get; set; }
        public string Opcode { get; set; } = "UNKNOWN";
        public string Category { get; set; } = "UNKNOWN";
        public string Operands { get; set; } = "";
        public string Formula { get; set; } = "";
        public string MatchedBy { get; set; } = "UNKNOWN"; // RVA, VA, UNKNOWN
        public double Confidence { get; set; }

        public string VipHex => VipAddress != 0 ? $"0x{VipAddress:X}" : "—";
        public string HandlerHex => HandlerRva != 0 && HandlerRva != HandlerVa
            ? $"0x{HandlerVa:X} (+0x{HandlerRva:X})"
            : $"0x{HandlerVa:X}";
    }

    public sealed class VmDisassemblyResult
    {
        public List<VmDisassembledInstruction> Instructions { get; } = [];
        public int MatchedCount { get; set; }
        public int UnknownCount { get; set; }
        public double CoveragePercent { get; set; }
        public double ElapsedMs { get; set; }
        public string FormattedListing { get; set; } = "";
    }

    /// <summary>
    /// Fast trace-level VM Disassembler backed by a learned VMDL description, plus native
    /// debugger overlay exporters for x64dbg (.txt script / .dd64 database) and IDA Pro (.py).
    /// </summary>
    public static class VmDebuggerOverlay
    {
        public static VmDisassemblyResult DisassembleTraceWithVmdl(
            TraceData traceData,
            VmDescription vmdl,
            List<VMHandlerExecution>? existingExecutions = null)
        {
            var sw = Stopwatch.StartNew();
            var result = new VmDisassemblyResult();
            if (traceData?.Trace == null || traceData.Trace.Count == 0 || vmdl == null)
                return result;

            var executions = existingExecutions;
            if (executions == null || executions.Count == 0)
            {
                var (_, segExecs, _) = VmSegmenter.Segment(traceData);
                executions = segExecs;
            }
            if (executions.Count == 0)
                return result;

            // Build fast RVA & VA lookup tables
            var byRva = new Dictionary<ulong, VmHandlerDescriptor>();
            var byVa = new Dictionary<ulong, VmHandlerDescriptor>();
            foreach (var h in vmdl.Handlers)
            {
                if (h.Rva != 0 && !byRva.ContainsKey(h.Rva))
                    byRva[h.Rva] = h;
                if (h.LastVa != 0 && !byVa.ContainsKey(h.LastVa))
                    byVa[h.LastVa] = h;
            }

            var patById = vmdl.Patterns.ToDictionary(p => p.PatternId, p => p, StringComparer.Ordinal);
            var ctxById = vmdl.VmContexts.ToDictionary(c => c.Id, c => c, StringComparer.Ordinal);

            // Infer trace image base (with ASLR offset refinement against known handler RVAs)
            ulong traceBase = 0;
            if (traceData.Trace.Count > 0)
            {
                var addrs = new List<ulong> { traceData.Trace[0].Ip };
                addrs.AddRange(executions.Select(e => e.HandlerAddress));
                addrs.Sort();
                ulong median = addrs[addrs.Count / 2];
                ulong minClose = addrs.Where(a => (a >= median ? a - median : median - a) <= 0x10000000UL).DefaultIfEmpty(median).Min();
                traceBase = minClose & ~0xFFFFUL;

                // Refine base if RVA delta matches majority of handlers (e.g. trace loaded without entry IP at page base)
                var baseVotes = new Dictionary<ulong, int>();
                foreach (var ex in executions.Take(64))
                {
                    foreach (var rva in byRva.Keys)
                    {
                        if (ex.HandlerAddress > rva)
                        {
                            ulong candidate = ex.HandlerAddress - rva;
                            if ((candidate & 0xFFFFUL) == 0)
                                baseVotes[candidate] = baseVotes.GetValueOrDefault(candidate) + 1;
                        }
                    }
                }
                if (baseVotes.Count > 0)
                {
                    var topVote = baseVotes.OrderByDescending(kv => kv.Value).First();
                    if (topVote.Value >= Math.Min(3, executions.Count))
                        traceBase = topVote.Key;
                }
            }

            var rows = traceData.Trace;
            var sb = new StringBuilder();
            int matched = 0;
            int unknown = 0;

            foreach (var ex in executions)
            {
                ulong rva = traceBase != 0 && ex.HandlerAddress >= traceBase && ex.HandlerAddress - traceBase < 0x10000000UL
                    ? ex.HandlerAddress - traceBase
                    : 0;

                VmHandlerDescriptor? desc = null;
                string matchedBy = "UNKNOWN";
                if (rva != 0 && byRva.TryGetValue(rva, out desc))
                    matchedBy = "RVA";
                else if (byVa.TryGetValue(ex.HandlerAddress, out desc))
                    matchedBy = "VA";

                ulong vipAddr = ex.VipStartValue ?? 0;
                if (vipAddr == 0 && ex.StartRowIndex >= 0 && ex.StartRowIndex < rows.Count)
                {
                    string? ctxVip = desc != null && ctxById.TryGetValue(desc.ContextId, out var c)
                        ? c.VipRegister
                        : ex.VipRegister;
                    if (!string.IsNullOrWhiteSpace(ctxVip) &&
                        X86InstructionCache.RegSlices.TryGetValue(ctxVip, out var vipSlice) && vipSlice.IsGpr)
                    {
                        vipAddr = X86InstructionCache.GetReg64(rows[ex.StartRowIndex], vipSlice.BaseIdx);
                    }
                }

                string opcode = desc?.Opcode ?? "UNKNOWN";
                string category = desc?.Category ?? "UNKNOWN";
                string formula = desc?.Formula ?? $"{ex.InstructionCount} x86 insns";
                double conf = desc?.Confidence ?? 0.0;
                string operands = BuildOperandsSummary(rows, ex, desc, patById.GetValueOrDefault(desc?.PatternId ?? ""));

                if (desc != null) matched++; else unknown++;

                var item = new VmDisassembledInstruction
                {
                    Index = result.Instructions.Count,
                    RowId = ex.StartRowId,
                    VipAddress = vipAddr,
                    HandlerVa = ex.HandlerAddress,
                    HandlerRva = desc?.Rva ?? rva,
                    Opcode = opcode,
                    Category = category,
                    Operands = operands,
                    Formula = formula,
                    MatchedBy = matchedBy,
                    Confidence = conf
                };
                result.Instructions.Add(item);

                sb.AppendLine($"[{item.Index,4}] #{item.RowId,-6} VIP={item.VipHex,-14} {item.Opcode,-14} {item.Operands,-24} ; {item.Formula}");
            }

            sw.Stop();
            result.MatchedCount = matched;
            result.UnknownCount = unknown;
            int total = matched + unknown;
            result.CoveragePercent = total == 0 ? 0.0 : Math.Round(matched * 100.0 / total, 1);
            result.ElapsedMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1);
            result.FormattedListing = sb.ToString();
            return result;
        }

        private static string BuildOperandsSummary(
            List<TraceRow> rows,
            VMHandlerExecution ex,
            VmHandlerDescriptor? desc,
            VmHandlerPattern? pat)
        {
            if (desc == null)
                return $"({ex.InstructionCount} insns)";

            if (pat != null && pat.UpdatesVip == "from_vsp")
            {
                if (ex.EndRowIndex + 1 < rows.Count && ex.VipRegister != null &&
                    X86InstructionCache.RegSlices.TryGetValue(ex.VipRegister, out var s) && s.IsGpr)
                {
                    ulong newVip = X86InstructionCache.GetReg64(rows[ex.EndRowIndex + 1], s.BaseIdx);
                    return $"-> VIP 0x{newVip:X}";
                }
                return "-> [VSP]";
            }

            if (desc.Category == "IMM")
            {
                // Try reading pushed value written near VSP
                if (ex.VspEndValue.HasValue)
                {
                    ulong target = ex.VspEndValue.Value;
                    for (int r = ex.StartRowIndex; r <= ex.EndRowIndex && r < rows.Count; r++)
                    {
                        foreach (var m in rows[r].Mem)
                        {
                            if (m.Address == target)
                                return $"0x{m.Value:X}";
                        }
                    }
                }
                return "imm";
            }

            if (desc.Category == "VREG")
                return "vreg";
            if (desc.Category == "MEM")
                return "[vsp]";
            if (desc.Category == "LIFECYCLE")
                return desc.Opcode == "vVmEnter" ? "context" : "ret";

            return $"vsp{(desc.VspDelta >= 0 ? "+" : "")}{desc.VspDelta}";
        }

        public static string ExportX64dbgScript(
            VmDescription vmdl,
            string? moduleNameOverride = null,
            bool useRvaExpressions = true)
        {
            ArgumentNullException.ThrowIfNull(vmdl);
            string modName = !string.IsNullOrWhiteSpace(moduleNameOverride)
                ? moduleNameOverride
                : vmdl.TargetModule.Name;

            var sb = new StringBuilder();
            sb.AppendLine($"// TraceViewer VMDL Debugger Overlay ({vmdl.Schema})");
            sb.AppendLine($"// VM Family : {vmdl.VmFamily}");
            sb.AppendLine($"// Handlers  : {vmdl.Handlers.Count} | Patterns: {vmdl.Patterns.Count}");
            sb.AppendLine();

            string baseExpr;
            if (useRvaExpressions)
            {
                baseExpr = string.IsNullOrWhiteSpace(modName)
                    ? "$__tv_base = mod.base(cip)"
                    : $"$__tv_base = mod.base(\"{EscapeX64dbg(modName)}\")";
                sb.AppendLine(baseExpr);
                sb.AppendLine();
            }

            foreach (var ctx in vmdl.VmContexts)
            {
                foreach (var br in ctx.BytecodeRanges)
                {
                    string addr = useRvaExpressions ? $"$__tv_base+0x{br.StartRva:X}" : $"0x{br.LastStartVa:X}";
                    sb.AppendLine($"cmtset {addr}, \"[VMDL] Bytecode start ({ctx.Id}, VIP={ctx.VipRegister}, VSP={ctx.VspRegister})\"");
                }
            }
            if (vmdl.VmContexts.Any(c => c.BytecodeRanges.Count > 0))
                sb.AppendLine();

            foreach (var h in vmdl.Handlers.OrderBy(x => x.Rva != 0 ? x.Rva : x.LastVa))
            {
                ulong rva = h.Rva != 0 ? h.Rva : h.LastVa;
                string addr = useRvaExpressions && h.Rva != 0
                    ? $"$__tv_base+0x{rva:X}"
                    : $"0x{h.LastVa:X}";

                string safeLabel = $"{SanitizeIdentifier(h.Opcode)}_{rva:X}";
                string cmt = $"[VMDL] {h.Opcode} ({h.ContextId}, x{h.ObservationCount}, {h.Confidence * 100:0}%) {h.Formula}";
                sb.AppendLine($"lblset {addr}, \"{EscapeX64dbg(safeLabel)}\"");
                sb.AppendLine($"cmtset {addr}, \"{EscapeX64dbg(cmt)}\"");
            }

            return sb.ToString();
        }

        public static string ExportX64dbgDatabaseJson(VmDescription vmdl, string? moduleNameOverride = null)
        {
            ArgumentNullException.ThrowIfNull(vmdl);
            string modName = !string.IsNullOrWhiteSpace(moduleNameOverride)
                ? moduleNameOverride
                : vmdl.TargetModule.Name;

            var labels = new List<object>(vmdl.Handlers.Count);
            var comments = new List<object>(vmdl.Handlers.Count);

            foreach (var h in vmdl.Handlers.OrderBy(x => x.Rva != 0 ? x.Rva : x.LastVa))
            {
                ulong rva = h.Rva != 0 ? h.Rva : h.LastVa;
                string addrStr = $"0x{rva:X}";
                labels.Add(new
                {
                    module = modName,
                    address = addrStr,
                    manual = true,
                    text = $"{SanitizeIdentifier(h.Opcode)}_{rva:X}"
                });
                comments.Add(new
                {
                    module = modName,
                    address = addrStr,
                    manual = true,
                    text = $"[VMDL] {h.Opcode} ({h.ContextId}, x{h.ObservationCount}) {h.Formula}"
                });
            }

            var db = new
            {
                labels,
                comments
            };

            return JsonSerializer.Serialize(db, new JsonSerializerOptions { WriteIndented = true });
        }

        public static string ExportIdaPythonScript(VmDescription vmdl)
        {
            ArgumentNullException.ThrowIfNull(vmdl);
            var sb = new StringBuilder();
            sb.AppendLine($"# TraceViewer VMDL IDAPython Overlay ({vmdl.Schema})");
            sb.AppendLine($"# VM Family: {vmdl.VmFamily} | Handlers: {vmdl.Handlers.Count}");
            sb.AppendLine("import idaapi");
            sb.AppendLine("import ida_name");
            sb.AppendLine("import ida_bytes");
            sb.AppendLine();
            sb.AppendLine("base = idaapi.get_imagebase()");
            sb.AppendLine("handlers = [");
            foreach (var h in vmdl.Handlers.OrderBy(x => x.Rva != 0 ? x.Rva : x.LastVa))
            {
                ulong rva = h.Rva != 0 ? h.Rva : h.LastVa;
                string label = $"{SanitizeIdentifier(h.Opcode)}_{rva:X}";
                string cmt = $"[VMDL] {h.Opcode} ({h.ContextId}, x{h.ObservationCount}, {h.Confidence * 100:0}%) {h.Formula}";
                sb.AppendLine($"    (0x{rva:X}, \"{EscapePy(label)}\", \"{EscapePy(cmt)}\"),");
            }
            sb.AppendLine("]");
            sb.AppendLine();
            sb.AppendLine("for rva, name, cmt in handlers:");
            sb.AppendLine("    ea = base + rva");
            sb.AppendLine("    ida_name.set_name(ea, name, ida_name.SN_NOWARN | ida_name.SN_FORCE)");
            sb.AppendLine("    ida_bytes.set_cmt(ea, cmt, 0)");
            sb.AppendLine("print(f\"[VMDL] Applied {len(handlers)} VM handler labels/comments.\")");

            return sb.ToString();
        }

        private static string SanitizeIdentifier(string s)
        {
            if (string.IsNullOrWhiteSpace(s)) return "vHandler";
            var sb = new StringBuilder(s.Length);
            foreach (char c in s)
                sb.Append(char.IsLetterOrDigit(c) || c == '_' ? c : '_');
            return sb.ToString();
        }

        private static string EscapeX64dbg(string s) =>
            (s ?? "").Replace("\\", "\\\\").Replace("\"", "\\\"");

        private static string EscapePy(string s) =>
            (s ?? "").Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "").Replace("\n", " ");
    }
}
