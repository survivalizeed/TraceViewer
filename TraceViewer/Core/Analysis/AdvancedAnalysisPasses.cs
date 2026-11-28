using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using TraceViewer.Core.Analysis.Devirtualizer;

namespace TraceViewer.Core.Analysis
{
    public sealed class AdvancedAnalysisConfig
    {
        public bool RuntimeNoOpAndStateCycles { get; set; }
        public bool DeadMemoryStores { get; set; }
        public bool IndirectControlFlow { get; set; }
        public bool MbaSimplification { get; set; }
        public bool MoveChainAndSpillFolding { get; set; }
        public bool LoopCollapsing { get; set; }
        public bool StringAndCryptoDetection { get; set; }
        public bool AntiDebugAndExternalCalls { get; set; }
    }

    public sealed class AdvancedAnalysisState
    {
        public HashSet<int> HiddenRows { get; } = [];
        public Dictionary<int, string> OriginalComments { get; } = [];

        public static AdvancedAnalysisState ActiveState { get; set; } = new();

        public static int GlobalDeObHiddenCount => DeObfus.deObHiddenRows.Count;
        public static void ClearGlobalDeObHidden() => DeObfus.deObHiddenRows.Clear();

        public void HideRow(int rowId)
        {
            HiddenRows.Add(rowId);
            DeObfus.deObHiddenRows.Add(rowId);
        }

        public void AppendComment(TraceRow row, string tag)
        {
            if (string.IsNullOrWhiteSpace(tag)) return;
            OriginalComments.TryAdd(row.Id, row.comments ?? "");

            if (string.IsNullOrWhiteSpace(row.comments))
            {
                row.comments = tag;
            }
            else if (!row.comments.Contains(tag, StringComparison.Ordinal))
            {
                row.comments = $"{row.comments} | {tag}";
            }
        }

        public void Restore(TraceData? trace)
        {
            if (trace?.Trace != null)
            {
                var rows = trace.Trace;
                foreach (var kvp in OriginalComments)
                {
                    if (kvp.Key >= 0 && kvp.Key < rows.Count && rows[kvp.Key].Id == kvp.Key)
                    {
                        rows[kvp.Key].comments = kvp.Value;
                    }
                    else
                    {
                        var found = rows.FirstOrDefault(r => r.Id == kvp.Key);
                        if (found != null) found.comments = kvp.Value;
                    }
                }
            }

            foreach (int id in HiddenRows)
                DeObfus.deObHiddenRows.Remove(id);

            OriginalComments.Clear();
            HiddenRows.Clear();
        }
    }

    public sealed class AdvancedAnalysisSummary
    {
        public int RuntimeNoOpsHidden { get; set; }
        public int StateCyclesHidden { get; set; }
        public int DeadStoresHidden { get; set; }
        public int IndirectCfResolved { get; set; }
        public int MbaExpressionsSimplified { get; set; }
        public int MoveSpillsFolded { get; set; }
        public int LoopsCollapsed { get; set; }
        public int LoopRowsHidden { get; set; }
        public int StringsAndCryptoAnnotated { get; set; }
        public int AntiDebugAndCallsAnnotated { get; set; }
    }

    /// <summary>
    /// Modular runtime + semantic trace analysis passes for junk removal,
    /// control-flow resolution, MBA simplification, loop collapsing, crypto/string annotation,
    /// and anti-debug/external-call highlighting.
    /// </summary>
    public static class AdvancedAnalysisPasses
    {
        private static readonly FrozenSet<string> _cfAndSpecialMnemonics = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "jmp", "je", "jz", "jne", "jnz", "jg", "jnle", "jge", "jnl", "jl", "jnge", "jle", "jng",
            "ja", "jnbe", "jae", "jnb", "jb", "jnae", "jbe", "jna", "jo", "jno", "js", "jns",
            "jp", "jpe", "jnp", "jpo", "loop", "loope", "loopz", "loopne", "loopnz", "jcxz", "jecxz", "jrcxz",
            "call", "ret", "retn", "retf", "syscall", "sysenter", "int", "int3", "int1", "icebp",
            "cpuid", "rdtsc", "rdtscp", "push", "pop", "pushf", "popf", "pushfq", "popfq", "leave",
            "xchg", "cmpxchg", "lock", "hlt", "pause", "mfence", "lfence", "sfence", "xgetbv", "ud2"
        }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

        private static readonly FrozenSet<string> _pureFlagTestMnemonics = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "cmp", "test", "bt", "bts", "btr", "btc", "ucomiss", "ucomisd", "comiss", "comisd"
        }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

        private static readonly FrozenSet<string> _cfAndOtherFlagConsumers = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "jz", "je", "jnz", "jne", "js", "jns", "jo", "jno", "jp", "jpe", "jnp", "jpo",
            "jg", "jnle", "jge", "jnl", "jl", "jnge", "jle", "jng", "ja", "jnbe", "jae", "jnb", "jb", "jnae", "jbe", "jna",
            "jc", "jnc", "loop", "loope", "loopz", "loopne", "loopnz", "jcxz", "jecxz", "jrcxz",
            "cmove", "cmovz", "cmovne", "cmovnz", "cmovg", "cmovnle", "cmovge", "cmovnl", "cmovl", "cmovnge",
            "cmovle", "cmovng", "cmova", "cmovnbe", "cmovae", "cmovnb", "cmovb", "cmovnae", "cmovbe", "cmovna",
            "cmovo", "cmovno", "cmovs", "cmovns", "cmovp", "cmovpe", "cmovnp", "cmovpo", "cmovc", "cmovnc",
            "sete", "setz", "setne", "setnz", "setg", "setnle", "setge", "setnl", "setl", "setnge",
            "setle", "setng", "seta", "setnbe", "setae", "setnb", "setb", "setnae", "setbe", "setna",
            "seto", "setno", "sets", "setns", "setp", "setpe", "setnp", "setpo", "setc", "setnc",
            "adc", "sbb", "rcl", "rcr", "pushf", "pushfq", "lahf"
        }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

        private static readonly FrozenDictionary<uint, string> _cryptoConstants32 = new Dictionary<uint, string>
        {
            { 0xEDB88320u, "CRC32 Polynomial" },
            { 0x82F63B78u, "CRC32C (Castagnoli)" },
            { 0x9E3779B9u, "TEA/XTEA Delta" },
            { 0x61C88647u, "TEA/Knuth Golden Ratio" },
            { 0xC6EF3720u, "TEA Sum (32 rounds)" },
            { 0x6A09E667u, "SHA-256 H0" },
            { 0xBB67AE85u, "SHA-256 H1" },
            { 0x3C6EF372u, "SHA-256 H2" },
            { 0xA54FF53Au, "SHA-256 H3" },
            { 0x510E527Fu, "SHA-256 H4" },
            { 0x9B05688Cu, "SHA-256 H5" },
            { 0x1F83D9ABu, "SHA-256 H6" },
            { 0x5BE0CD19u, "SHA-256 H7" },
            { 0x428A2F98u, "SHA-256 K0" },
            { 0x71374491u, "SHA-256 K1" },
            { 0x67452301u, "MD5/SHA-1 H0" },
            { 0xEFCDAB89u, "MD5/SHA-1 H1" },
            { 0x98BADCFEu, "MD5/SHA-1 H2" },
            { 0x10325476u, "MD5/SHA-1 H3" },
            { 0xC3D2E1F0u, "SHA-1 H4" },
            { 0x5A827999u, "SHA-1 K0" },
            { 0x6ED9EBA1u, "SHA-1 K1" },
            { 0x8F1BBCDCu, "SHA-1 K2" },
            { 0xCA62C1D6u, "SHA-1 K3" },
            { 0xD76AA478u, "MD5 T1" },
            { 0x811C9DC5u, "FNV-1a 32-bit Offset" },
            { 0x01000193u, "FNV-1a 32-bit Prime" },
            { 0xCC9E2D51u, "MurmurHash3 C1" },
            { 0x1B873593u, "MurmurHash3 C2" },
            { 0x85EBCA6Bu, "MurmurHash3 fmix1" },
            { 0xC2B2AE35u, "MurmurHash3 fmix2" },
            { 0x61707865u, "ChaCha20/Salsa20 Magic 'expa'" },
            { 0x3320646Eu, "ChaCha20/Salsa20 Magic 'nd 3'" },
            { 0x79622D32u, "ChaCha20/Salsa20 Magic '2-by'" },
            { 0x6B206574u, "ChaCha20/Salsa20 Magic 'te k'" },
            { 0x7B777C63u, "AES S-Box [0..3]" },
            { 0x637C777Bu, "AES S-Box [0..3] BE" },
            { 0x9E3779B1u, "xxHash32 Prime1" },
            { 0x85EBCA77u, "xxHash32 Prime2" }
        }.ToFrozenDictionary();

        private static readonly FrozenDictionary<ulong, string> _cryptoConstants64 = new Dictionary<ulong, string>
        {
            { 0xCBF29CE484222325UL, "FNV-1a 64-bit Offset" },
            { 0x00000100000001B3UL, "FNV-1a 64-bit Prime" },
            { 0xFF51AFD7ED558CCDUL, "MurmurHash3 64-bit fmix1" },
            { 0xC4CEB9FE1A85EC53UL, "MurmurHash3 64-bit fmix2" },
            { 0x736F6D6570736575UL, "SipHash Magic 'somepseu'" },
            { 0x646F72616E646F6DUL, "SipHash Magic 'dorandom'" },
            { 0x6A09E667F3BCC908UL, "SHA-512 H0" },
            { 0xBB67AE8584CAA73BUL, "SHA-512 H1" },
            { 0x9E3779B97F4A7C15UL, "SplitMix64 / Golden Ratio" }
        }.ToFrozenDictionary();

        public static AdvancedAnalysisSummary RunAll(TraceData trace, AdvancedAnalysisConfig config, AdvancedAnalysisState state)
        {
            var summary = new AdvancedAnalysisSummary();
            if (trace?.Trace == null || trace.Trace.Count == 0)
                return summary;

            bool[] flagsLiveAfter = ComputeFlagsLiveAfter(trace.Trace);

            if (config.RuntimeNoOpAndStateCycles)
                RunRuntimeNoOpAndStateCycles(trace.Trace, flagsLiveAfter, state, summary);

            if (config.DeadMemoryStores)
                RunDeadMemoryStoreElimination(trace, state, summary);

            if (config.IndirectControlFlow)
                RunIndirectControlFlowResolution(trace.Trace, state, summary);

            if (config.MbaSimplification)
                RunMbaSimplifier(trace.Trace, state, summary);

            if (config.MoveChainAndSpillFolding)
                RunMoveChainAndSpillFolding(trace, state, summary);

            if (config.LoopCollapsing)
                RunLoopCollapsing(trace.Trace, state, summary);

            if (config.StringAndCryptoDetection)
                RunStringAndCryptoDetection(trace.Trace, state, summary);

            if (config.AntiDebugAndExternalCalls)
                RunAntiDebugAndExternalCalls(trace.Trace, state, summary);

            return summary;
        }

        private static bool[] ComputeFlagsLiveAfter(List<TraceRow> rows)
        {
            int count = rows.Count;
            var liveAfter = new bool[count];
            bool flagsLive = false;

            for (int i = count - 1; i >= 0; i--)
            {
                liveAfter[i] = flagsLive;

                string mnem = ExtractMnemonicLower(rows[i].Disasm);
                if (string.IsNullOrEmpty(mnem)) continue;

                if (_cfAndOtherFlagConsumers.Contains(mnem) ||
                    mnem.StartsWith("movs") || mnem.StartsWith("stos") || mnem.StartsWith("lods") ||
                    mnem.StartsWith("scas") || mnem.StartsWith("cmps"))
                {
                    flagsLive = true;
                }
                else if (BackwardSlicer._flagModifyingMnemonics.Contains(mnem) ||
                         mnem is "bt" or "bts" or "btr" or "btc" or "clc" or "stc" or "cmc" or "cld" or "std" or
                                 "sahf" or "popf" or "popfq" or "ucomiss" or "ucomisd" or "comiss" or "comisd")
                {
                    flagsLive = false;
                }
            }

            return liveAfter;
        }

        private static void RunRuntimeNoOpAndStateCycles(
            List<TraceRow> rows,
            bool[] flagsLiveAfter,
            AdvancedAnalysisState state,
            AdvancedAnalysisSummary summary)
        {
            int count = rows.Count;
            if (count < 2) return;

            // 1. Single-row runtime no-ops
            for (int i = 0; i < count - 1; i++)
            {
                var row = rows[i];
                if (DeObfus.deObHiddenRows.Contains(row.Id))
                    continue;

                string mnem = ExtractMnemonicLower(row.Disasm);
                if (string.IsNullOrEmpty(mnem)) continue;
                if (_cfAndSpecialMnemonics.Contains(mnem) || _pureFlagTestMnemonics.Contains(mnem) ||
                    mnem.StartsWith("rep") || mnem.StartsWith("movs") || mnem.StartsWith("stos") ||
                    mnem.StartsWith("lods") || mnem.StartsWith("scas") || mnem.StartsWith("cmps"))
                    continue;
                if (row.Disasm.Contains('[') || row.Mem.Count > 0)
                    continue;

                var hl = row.highlights;
                if (hl.Count == 0)
                {
                    state.HideRow(row.Id);
                    summary.RuntimeNoOpsHidden++;
                }
                else if (hl.Count == 1 && (hl[0].Equals("rflags", StringComparison.OrdinalIgnoreCase) ||
                                            hl[0].Equals("eflags", StringComparison.OrdinalIgnoreCase)) &&
                         !flagsLiveAfter[i])
                {
                    state.HideRow(row.Id);
                    summary.RuntimeNoOpsHidden++;
                }
            }

            // 2. Multi-step state-preserving junk cycles (2..16 instructions)
            bool hasFullRegs = rows[0].Regs != null && rows[0].Regs.Count >= 18;
            if (!hasFullRegs) return;

            var gprHashes = new ulong[count];
            for (int i = 0; i < count; i++)
            {
                var regs = rows[i].Regs;
                if (regs.Count < 16) continue;
                ulong h = 14695981039346656037UL;
                for (int r = 0; r < 16; r++)
                {
                    ulong val = ReadU64(regs[r]);
                    h ^= val;
                    h *= 1099511628211UL;
                }
                gprHashes[i] = h;
            }

            for (int i = 0; i < count - 2; i++)
            {
                if (DeObfus.deObHiddenRows.Contains(rows[i].Id) || rows[i].Regs.Count < 18)
                    continue;

                ulong rspStart = ReadU64(rows[i].Regs[4]);
                // Validate rows[i] itself too — never allow a CF instruction or persistent write at the cycle head!
                if (IsStepDisqualifiedForStateCycle(rows[i], rspStart))
                    continue;

                int maxJ = Math.Min(count - 1, i + 16);

                for (int j = i + 2; j <= maxJ; j++)
                {
                    // Validate step j - 1 (together with rows[i] above, every index k in [i .. j-1] is checked)
                    if (IsStepDisqualifiedForStateCycle(rows[j - 1], rspStart))
                        break;

                    if (gprHashes[j] == gprHashes[i] && rows[j].Regs.Count >= 18)
                    {
                        bool exactMatch = true;
                        for (int r = 0; r < 16; r++)
                        {
                            if (ReadU64(rows[j].Regs[r]) != ReadU64(rows[i].Regs[r]))
                            {
                                exactMatch = false;
                                break;
                            }
                        }

                        if (!exactMatch) continue;

                        bool flagsOk = ReadU64(rows[j].Regs[17]) == ReadU64(rows[i].Regs[17]) || !flagsLiveAfter[j - 1];
                        if (!flagsOk) continue;

                        for (int k = i; k < j; k++)
                        {
                            if (!DeObfus.deObHiddenRows.Contains(rows[k].Id))
                            {
                                state.HideRow(rows[k].Id);
                                summary.StateCyclesHidden++;
                            }
                        }

                        i = j - 1;
                        break;
                    }
                }
            }
        }

        private static bool IsStepDisqualifiedForStateCycle(TraceRow step, ulong rspStart)
        {
            string[] parts = DeObfus.ParseDisassembly(step.Disasm);
            string stepMnem = parts.Length > 0 ? parts[0].ToLowerInvariant() : "";
            if (string.IsNullOrEmpty(stepMnem))
                return true;

            if (stepMnem.StartsWith("rep") || stepMnem.StartsWith("movs") ||
                stepMnem.StartsWith("stos") || stepMnem.StartsWith("lods") ||
                stepMnem.StartsWith("scas") || stepMnem.StartsWith("cmps"))
            {
                return true;
            }

            // Never hide ANY control-flow or special/sync instruction (including indirect jmp reg / jmp [mem]).
            // Allow push/pop/pushf/popf so push reg; ...; pop reg still works when transient.
            if (_cfAndSpecialMnemonics.Contains(stepMnem) &&
                stepMnem is not ("push" or "pop" or "pushf" or "popf" or "pushfq" or "popfq"))
            {
                return true;
            }

            // If an instruction has a memory destination operand but recorded zero Mem accesses, do not gamble on it.
            if (step.Mem.Count == 0 && parts.Length >= 2 && parts[1].Contains('[') &&
                stepMnem is not ("lea" or "cmp" or "test"))
            {
                return true;
            }

            // Allow ONLY push-created scratch slots strictly within a tiny stack frame below rspStart.
            // Any arbitrary memory store (global .data/.bss below rspStart, heap, or >= rspStart) aborts the cycle!
            bool isPushOp = stepMnem is "push" or "pushf" or "pushfq";
            for (int m = 0; m < step.Mem.Count; m++)
            {
                if (!step.Mem[m].IsWrite) continue;
                ulong addr = step.Mem[m].Address;
                bool isTransientPushScratch = isPushOp && addr < rspStart && (rspStart - addr) <= 0x200;
                if (!isTransientPushScratch)
                    return true;
            }

            // Abort if any non-GPR register (XMM/YMM/ZMM/DR/ST/MM/CR) changed inside the window.
            for (int h = 0; h < step.highlights.Count; h++)
            {
                string reg = step.highlights[h];
                if (reg.StartsWith("xmm", StringComparison.OrdinalIgnoreCase) ||
                    reg.StartsWith("ymm", StringComparison.OrdinalIgnoreCase) ||
                    reg.StartsWith("zmm", StringComparison.OrdinalIgnoreCase) ||
                    reg.StartsWith("dr", StringComparison.OrdinalIgnoreCase) ||
                    reg.StartsWith("st", StringComparison.OrdinalIgnoreCase) ||
                    reg.StartsWith("mm", StringComparison.OrdinalIgnoreCase) ||
                    reg.StartsWith("cr", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        private static void RunDeadMemoryStoreElimination(
            TraceData trace,
            AdvancedAnalysisState state,
            AdvancedAnalysisSummary summary)
        {
            var rows = trace.Trace;
            int pointerSize = trace.PointerSize > 0 ? trace.PointerSize : 8;
            var deadBytes = new HashSet<ulong>();

            for (int i = rows.Count - 1; i >= 0; i--)
            {
                var row = rows[i];
                var desc = DeObfus.SliceASM(row);
                string[] parts = DeObfus.ParseDisassembly(row.Disasm);
                string mnem = parts.Length > 0 ? parts[0].ToLowerInvariant() : "";
                string op1 = parts.Length > 1 ? parts[1].ToLowerInvariant() : "";
                string op2 = parts.Length > 2 ? parts[2].ToLowerInvariant() : "";

                // Conservative barriers: unknown/non-linear aliases, atomic/string ops, indirect dispatch.
                if (mnem is "call" or "syscall" or "sysenter" or "int" or "int3" or "int1" or
                            "ret" or "retn" or "retf" or "xchg" or "cmpxchg" or "lock" or "leave" ||
                    mnem.StartsWith("rep") || mnem.StartsWith("movs") || mnem.StartsWith("stos") ||
                    mnem.StartsWith("lods") || mnem.StartsWith("scas") || mnem.StartsWith("cmps") ||
                    (mnem == "jmp" && (op1.Contains('[') || DeObfus._regToFamily.ContainsKey(op1))))
                {
                    deadBytes.Clear();
                    continue;
                }

                var accesses = BackwardSlicer.GetMemoryAccesses(row, desc, mnem, op1, op2, pointerSize);

                bool isPureMemStore = mnem is "mov" or "movabs" &&
                                      op1.Contains('[') && !op2.Contains('[') &&
                                      !op1.Contains("gs:", StringComparison.OrdinalIgnoreCase) &&
                                      !op1.Contains("fs:", StringComparison.OrdinalIgnoreCase) &&
                                      desc.write_to == "memory";

                if (isPureMemStore)
                {
                    for (int a = 0; a < accesses.Count; a++)
                    {
                        var acc = accesses[a];
                        if (!acc.IsWrite || acc.IsRead || acc.Range.Size <= 0 || acc.Range.Size > 8)
                            continue;

                        // Require concrete runtime confirmation in row.Mem so complex addressing/segment modes never false-positive.
                        bool hasConcreteWrite = false;
                        for (int m = 0; m < row.Mem.Count; m++)
                        {
                            var rm = row.Mem[m];
                            if (rm.IsWrite && rm.Address == acc.Range.Start &&
                                (rm.size == 0 || rm.size == acc.Range.Size))
                            {
                                hasConcreteWrite = true;
                                break;
                            }
                        }
                        if (!hasConcreteWrite)
                            continue;

                        bool allDead = true;
                        for (int b = 0; b < acc.Range.Size; b++)
                        {
                            if (!deadBytes.Contains(acc.Range.Start + (ulong)b))
                            {
                                allDead = false;
                                break;
                            }
                        }

                        if (allDead && !DeObfus.deObHiddenRows.Contains(row.Id))
                        {
                            state.HideRow(row.Id);
                            state.AppendComment(row, "[Dead Store]");
                            summary.DeadStoresHidden++;
                        }

                        // Confirmed full overwrite kills earlier writes to these exact bytes.
                        for (int b = 0; b < acc.Range.Size; b++)
                            deadBytes.Add(acc.Range.Start + (ulong)b);
                    }
                }

                // Reads make bytes live: take the union of row.Mem reads AND disassembled reads
                // so complex addressing modes always clear deadBytes reliably.
                for (int a = 0; a < accesses.Count; a++)
                {
                    var acc = accesses[a];
                    if (acc.IsRead && acc.Range.Size > 0 && acc.Range.Size <= 32)
                    {
                        for (int b = 0; b < acc.Range.Size; b++)
                            deadBytes.Remove(acc.Range.Start + (ulong)b);
                    }
                }
                for (int m = 0; m < row.Mem.Count; m++)
                {
                    var rm = row.Mem[m];
                    if (!rm.IsWrite)
                    {
                        int sz = rm.size > 0
                            ? Math.Clamp(rm.size, 1, 32)
                            : Math.Clamp(BackwardSlicer.InferSizeFromDisasm(row.Disasm, pointerSize), 1, 32);
                        for (int b = 0; b < sz; b++)
                            deadBytes.Remove(rm.Address + (ulong)b);
                    }
                }
            }
        }

        private static void RunIndirectControlFlowResolution(
            List<TraceRow> rows,
            AdvancedAnalysisState state,
            AdvancedAnalysisSummary summary)
        {
            int count = rows.Count;
            for (int i = 0; i < count - 1; i++)
            {
                var row = rows[i];
                string[] parts = DeObfus.ParseDisassembly(row.Disasm);
                if (parts.Length == 0) continue;

                string mnem = parts[0].ToLowerInvariant();
                string op1 = parts.Length > 1 ? parts[1].ToLowerInvariant() : "";
                string op2 = parts.Length > 2 ? parts[2].ToLowerInvariant() : "";

                // Pattern 1: push X; ret
                if (mnem == "push" && i + 2 < count)
                {
                    string nextMnem = ExtractMnemonicLower(rows[i + 1].Disasm);
                    if (nextMnem is "ret" or "retn")
                    {
                        ulong target = rows[i + 2].Ip;
                        state.AppendComment(row, "-----");
                        state.AppendComment(rows[i + 1], $"[Jump -> 0x{target:X}]");
                        summary.IndirectCfResolved++;
                        continue;
                    }
                }

                // Pattern 2: sub rsp, 8 / lea rsp, [rsp-8]; mov [rsp], X; ret
                if (i + 3 < count &&
                    ((mnem == "sub" && op1 == "rsp" && op2 is "8" or "0x8") ||
                     (mnem == "lea" && op1 == "rsp" && op2.Replace(" ", "") is "[rsp-8]" or "[rsp-0x8]")))
                {
                    string[] p1 = DeObfus.ParseDisassembly(rows[i + 1].Disasm);
                    string[] p2 = DeObfus.ParseDisassembly(rows[i + 2].Disasm);
                    if (p1.Length >= 2 && p1[0].Equals("mov", StringComparison.OrdinalIgnoreCase) &&
                        p1[1].Contains("rsp", StringComparison.OrdinalIgnoreCase) && p1[1].Contains('[') &&
                        p2.Length >= 1 && p2[0].ToLowerInvariant() is "ret" or "retn")
                    {
                        ulong target = rows[i + 3].Ip;
                        state.AppendComment(rows[i + 2], $"[Obfuscated Jump -> 0x{target:X}]");
                        summary.IndirectCfResolved++;
                        continue;
                    }
                }

                // Pattern 3: call $+5; pop reg (+ optional trampoline jmp reg / push reg; ret)
                if (mnem == "call")
                {
                    int opLen = Math.Max(1, row.Opcodes.Length / 2);
                    var nextRow = rows[i + 1];
                    string[] nextParts = DeObfus.ParseDisassembly(nextRow.Disasm);
                    if (nextParts.Length >= 2 && nextParts[0].Equals("pop", StringComparison.OrdinalIgnoreCase) &&
                        nextRow.Ip == row.Ip + (ulong)opLen)
                    {
                        string popReg = nextParts[1].ToLowerInvariant();
                        state.AppendComment(nextRow, $"[PIC Call-Pop: {popReg.ToUpperInvariant()} = 0x{nextRow.Ip:X}]");
                        summary.IndirectCfResolved++;

                        int limit = Math.Min(count - 1, i + 6);
                        for (int k = i + 2; k < limit; k++)
                        {
                            string[] kp = DeObfus.ParseDisassembly(rows[k].Disasm);
                            if (kp.Length >= 2 && kp[0].Equals("jmp", StringComparison.OrdinalIgnoreCase) &&
                                kp[1].Equals(popReg, StringComparison.OrdinalIgnoreCase))
                            {
                                state.AppendComment(rows[k], $"[Trampoline -> 0x{rows[k + 1].Ip:X}]");
                                summary.IndirectCfResolved++;
                                break;
                            }
                            if (k + 1 < count && kp.Length >= 2 && kp[0].Equals("push", StringComparison.OrdinalIgnoreCase) &&
                                kp[1].Equals(popReg, StringComparison.OrdinalIgnoreCase) &&
                                ExtractMnemonicLower(rows[k + 1].Disasm) is "ret" or "retn")
                            {
                                state.AppendComment(rows[k + 1], $"[Trampoline -> 0x{rows[k + 2].Ip:X}]");
                                summary.IndirectCfResolved++;
                                break;
                            }
                        }
                        continue;
                    }
                }

                // Pattern 4: Indirect jmp / call
                if ((mnem is "jmp" or "call") && !string.IsNullOrEmpty(op1) &&
                    (op1.Contains('[') || DeObfus._regToFamily.ContainsKey(op1)))
                {
                    string kind = mnem == "call" ? "Call" : "Jump";
                    state.AppendComment(row, $"[Indirect {kind} -> 0x{rows[i + 1].Ip:X}]");
                    summary.IndirectCfResolved++;
                }
            }
        }

        private static void RunMbaSimplifier(
            List<TraceRow> rows,
            AdvancedAnalysisState state,
            AdvancedAnalysisSummary summary)
        {
            int count = rows.Count;
            if (count < 2) return;

            var arena = new IrArena();
            var env = new Dictionary<string, (IrExpr Expr, List<int> Rows, int Ops)>();
            int segOps = 0;

            for (int i = 0; i < count - 1; i++)
            {
                var row = rows[i];
                if (row.isBlockStart || segOps >= 32)
                {
                    env.Clear();
                    segOps = 0;
                }

                string[] parts = DeObfus.ParseDisassembly(row.Disasm);
                if (parts.Length == 0) continue;

                string mnem = parts[0].ToLowerInvariant();
                if (_cfAndSpecialMnemonics.Contains(mnem))
                {
                    env.Clear();
                    segOps = 0;
                    continue;
                }

                // Only lift pure register/immediate ALU + LEA operations
                if (mnem != "lea" && row.Disasm.Contains('['))
                {
                    string written = parts.Length > 1 ? parts[1].ToLowerInvariant() : "";
                    if (DeObfus._regToFamily.TryGetValue(written, out var wFam))
                        env.Remove(wFam);
                    continue;
                }

                string op1 = parts.Length > 1 ? parts[1].ToLowerInvariant() : "";
                string op2 = parts.Length > 2 ? parts[2].ToLowerInvariant() : "";
                string op3 = parts.Length > 3 ? parts[3].ToLowerInvariant() : "";

                if (!DeObfus._regToFamily.TryGetValue(op1, out var dstFam) ||
                    BackwardSlicer.IsStackPointerFamily(dstFam) ||
                    dstFam == "ripx" ||
                    !DeObfus.registerFamilies.TryGetValue(dstFam, out var famMembers))
                {
                    continue;
                }

                int dstBits = GetRegisterBits(op1);
                if (dstBits < 32)
                {
                    env.Remove(dstFam);
                    continue;
                }

                string dstCanonical64 = famMembers[0];
                var usedRows = new List<int>(4);
                int maxInputOps = 0;

                IrExpr? resultExpr = null;

                if (mnem == "mov")
                {
                    var rhs = GetOrSeedOperandExpr(op2, dstBits, row, env, arena, usedRows, ref maxInputOps);
                    if (rhs != null)
                        resultExpr = rhs;
                }
                else if (mnem == "not")
                {
                    var a = GetOrSeedOperandExpr(op1, dstBits, row, env, arena, usedRows, ref maxInputOps);
                    if (a != null)
                        resultExpr = arena.Not(a, row.Id);
                }
                else if (mnem == "neg")
                {
                    var a = GetOrSeedOperandExpr(op1, dstBits, row, env, arena, usedRows, ref maxInputOps);
                    if (a != null)
                        resultExpr = arena.Neg(a, row.Id);
                }
                else if (mnem is "inc" or "dec")
                {
                    var a = GetOrSeedOperandExpr(op1, dstBits, row, env, arena, usedRows, ref maxInputOps);
                    if (a != null)
                    {
                        var one = arena.Const(1, dstBits, row.Id);
                        resultExpr = mnem == "inc" ? arena.Add(a, one, row.Id) : arena.Sub(a, one, row.Id);
                    }
                }
                else if (mnem is "add" or "sub" or "and" or "or" or "xor" or "shl" or "shr" or "imul")
                {
                    if (mnem == "imul" && parts.Length == 4)
                    {
                        var a = GetOrSeedOperandExpr(op2, dstBits, row, env, arena, usedRows, ref maxInputOps);
                        var b = GetOrSeedOperandExpr(op3, dstBits, row, env, arena, usedRows, ref maxInputOps);
                        if (a != null && b != null)
                            resultExpr = arena.Mul(a, b, row.Id);
                    }
                    else
                    {
                        var a = GetOrSeedOperandExpr(op1, dstBits, row, env, arena, usedRows, ref maxInputOps);
                        var b = GetOrSeedOperandExpr(op2, dstBits, row, env, arena, usedRows, ref maxInputOps);
                        if (a != null && b != null)
                        {
                            resultExpr = mnem switch
                            {
                                "add" => arena.Add(a, b, row.Id),
                                "sub" => arena.Sub(a, b, row.Id),
                                "and" => arena.And(a, b, row.Id),
                                "or" => arena.Or(a, b, row.Id),
                                "xor" => arena.Xor(a, b, row.Id),
                                "shl" => arena.Shl(a, b, row.Id),
                                "shr" => arena.LShr(a, b, row.Id),
                                "imul" => arena.Mul(a, b, row.Id),
                                _ => null
                            };
                        }
                    }
                }
                else if (mnem == "lea" && op2.Contains('['))
                {
                    resultExpr = TryLiftLeaExpr(op2, dstBits, row, env, arena, usedRows, ref maxInputOps);
                }

                if (resultExpr == null)
                {
                    env.Remove(dstFam);
                    continue;
                }

                usedRows.Add(row.Id);
                var distinctRows = usedRows.Distinct().ToList();
                int newOps = mnem == "mov" ? maxInputOps : maxInputOps + 1;
                segOps++;

                IrExpr full64 = dstBits == 32 ? arena.ZExt(resultExpr, 64, row.Id) : resultExpr;
                env[dstFam] = (full64, distinctRows, newOps);

                if (newOps >= 3 && resultExpr.Cost >= 4)
                {
                    var simplified = MbaSimplifier.Simplify(arena, resultExpr);
                    ulong postVal = BackwardSlicer.GetRegisterValue(rows[i + 1], op1);
                    ulong mask = dstBits == 32 ? 0xFFFFFFFFUL : ulong.MaxValue;

                    if ((simplified.ConcreteValue & mask) == (postVal & mask) &&
                        simplified.Cost < resultExpr.Cost &&
                        simplified.Cost <= 3 &&
                        !simplified.IsConst)
                    {
                        string exprText = FormatCompactMba(simplified);
                        state.AppendComment(row, $"[MBA: {op1} = {exprText} = 0x{postVal:X} ({newOps} ops)]");
                        summary.MbaExpressionsSimplified++;

                        // Hide dead intermediate temporary calculations belonging exclusively to this MBA chain
                        for (int rIdx = 0; rIdx < distinctRows.Count - 1; rIdx++)
                        {
                            int candRowId = distinctRows[rIdx];
                            if (candRowId < 0 || candRowId >= rows.Count || candRowId == row.Id)
                                continue;

                            string[] cp = DeObfus.ParseDisassembly(rows[candRowId].Disasm);
                            string cDst = cp.Length > 1 ? cp[1].ToLowerInvariant() : "";
                            if (DeObfus._regToFamily.TryGetValue(cDst, out var tempFam) &&
                                tempFam != dstFam &&
                                IsFamilyDeadInWindow(rows, i + 1, tempFam, lookahead: 32))
                            {
                                state.HideRow(candRowId);
                            }
                        }

                        IrExpr reset64 = dstBits == 32 ? arena.ZExt(simplified, 64, row.Id) : simplified;
                        env[dstFam] = (reset64, [row.Id], 1);
                    }
                }
            }
        }

        private static IrExpr? GetOrSeedOperandExpr(
            string operand,
            int targetBits,
            TraceRow row,
            Dictionary<string, (IrExpr Expr, List<int> Rows, int Ops)> env,
            IrArena arena,
            List<int> usedRows,
            ref int maxOps)
        {
            if (string.IsNullOrWhiteSpace(operand)) return null;

            if (TryParseImmediate(operand, out ulong imm))
                return arena.Const(imm, targetBits, row.Id);

            if (!DeObfus._regToFamily.TryGetValue(operand, out var fam) ||
                !DeObfus.registerFamilies.TryGetValue(fam, out var members))
                return null;

            if (!env.TryGetValue(fam, out var entry))
            {
                string canon64 = members[0];
                ulong conc64 = BackwardSlicer.GetRegisterValue(row, canon64);
                var sym = arena.SymReg(canon64, 64, conc64, row.Id);
                entry = (sym, [], 0);
                env[fam] = entry;
            }
            else
            {
                usedRows.AddRange(entry.Rows);
                if (entry.Ops > maxOps) maxOps = entry.Ops;
            }

            int srcBits = GetRegisterBits(operand);
            IrExpr baseExpr = entry.Expr;
            if (srcBits < 64)
                baseExpr = arena.Extract(baseExpr, 0, srcBits, row.Id);

            if (srcBits < targetBits)
                return arena.ZExt(baseExpr, targetBits, row.Id);
            if (srcBits > targetBits)
                return arena.Extract(baseExpr, 0, targetBits, row.Id);
            return baseExpr;
        }

        private static IrExpr? TryLiftLeaExpr(
            string operand,
            int dstBits,
            TraceRow row,
            Dictionary<string, (IrExpr Expr, List<int> Rows, int Ops)> env,
            IrArena arena,
            List<int> usedRows,
            ref int maxOps)
        {
            int open = operand.IndexOf('[');
            int close = operand.IndexOf(']', open + 1);
            if (open < 0 || close <= open) return null;

            string inner = operand.Substring(open + 1, close - open - 1).Replace(" ", "");
            if (string.IsNullOrEmpty(inner)) return null;

            var terms = new List<(bool Pos, string Tok)>();
            int pos = 0;
            bool curPos = true;
            for (int i = 0; i < inner.Length; i++)
            {
                if (inner[i] is '+' or '-')
                {
                    if (i > pos)
                        terms.Add((curPos, inner[pos..i]));
                    curPos = inner[i] == '+';
                    pos = i + 1;
                }
            }
            if (pos < inner.Length)
                terms.Add((curPos, inner[pos..]));

            IrExpr? acc = null;
            foreach (var (isPos, tok) in terms)
            {
                IrExpr? termExpr = null;
                if (tok.Contains('*'))
                {
                    var sp = tok.Split('*');
                    if (sp.Length == 2 && TryParseImmediate(sp[1], out ulong scale))
                    {
                        var r = GetOrSeedOperandExpr(sp[0], dstBits, row, env, arena, usedRows, ref maxOps);
                        if (r != null)
                            termExpr = arena.Mul(r, arena.Const(scale, dstBits, row.Id), row.Id);
                    }
                    else if (sp.Length == 2 && TryParseImmediate(sp[0], out ulong scale2))
                    {
                        var r = GetOrSeedOperandExpr(sp[1], dstBits, row, env, arena, usedRows, ref maxOps);
                        if (r != null)
                            termExpr = arena.Mul(r, arena.Const(scale2, dstBits, row.Id), row.Id);
                    }
                }
                else
                {
                    termExpr = GetOrSeedOperandExpr(tok, dstBits, row, env, arena, usedRows, ref maxOps);
                }

                if (termExpr == null) return null;

                if (acc == null)
                    acc = isPos ? termExpr : arena.Neg(termExpr, row.Id);
                else
                    acc = isPos ? arena.Add(acc, termExpr, row.Id) : arena.Sub(acc, termExpr, row.Id);
            }

            return acc;
        }

        private static string FormatCompactMba(IrExpr expr)
        {
            return expr.Op switch
            {
                IrOp.SymReg => expr.Name ?? "reg",
                IrOp.Const => $"0x{expr.ConcreteValue:X}",
                IrOp.Not => $"~{FormatCompactMba(expr.A!)}",
                IrOp.Neg => $"-{FormatCompactMba(expr.A!)}",
                IrOp.ZExt or IrOp.SExt or IrOp.Extract => FormatCompactMba(expr.A!),
                IrOp.Add => $"({FormatCompactMba(expr.A!)} + {FormatCompactMba(expr.B!)})",
                IrOp.Sub => $"({FormatCompactMba(expr.A!)} - {FormatCompactMba(expr.B!)})",
                IrOp.Mul => $"({FormatCompactMba(expr.A!)} * {FormatCompactMba(expr.B!)})",
                IrOp.And => $"({FormatCompactMba(expr.A!)} & {FormatCompactMba(expr.B!)})",
                IrOp.Or => $"({FormatCompactMba(expr.A!)} | {FormatCompactMba(expr.B!)})",
                IrOp.Xor => $"({FormatCompactMba(expr.A!)} ^ {FormatCompactMba(expr.B!)})",
                IrOp.Shl => $"({FormatCompactMba(expr.A!)} << {FormatCompactMba(expr.B!)})",
                IrOp.LShr or IrOp.AShr => $"({FormatCompactMba(expr.A!)} >> {FormatCompactMba(expr.B!)})",
                _ => expr.ToString()
            };
        }

        private static void RunMoveChainAndSpillFolding(
            TraceData trace,
            AdvancedAnalysisState state,
            AdvancedAnalysisSummary summary)
        {
            var rows = trace.Trace;
            int count = rows.Count;
            if (count < 2) return;

            // Part A: Move-chain folding (mov b, a; mov c, b -> c = a)
            var chains = new Dictionary<string, (string OriginReg, int OriginBits, List<int> StepIds)>();

            for (int i = 0; i < count; i++)
            {
                var row = rows[i];
                if (row.isBlockStart)
                {
                    chains.Clear();
                }

                string[] parts = DeObfus.ParseDisassembly(row.Disasm);
                if (parts.Length == 0) continue;
                string mnem = parts[0].ToLowerInvariant();

                if (_cfAndSpecialMnemonics.Contains(mnem))
                {
                    chains.Clear();
                    continue;
                }

                if (mnem == "mov" && parts.Length == 3 && !row.Disasm.Contains('['))
                {
                    string dst = parts[1].ToLowerInvariant();
                    string src = parts[2].ToLowerInvariant();

                    if (DeObfus._regToFamily.TryGetValue(dst, out var dstFam) &&
                        DeObfus._regToFamily.TryGetValue(src, out var srcFam) &&
                        !BackwardSlicer.IsStackPointerFamily(dstFam) && dstFam != "ripx" &&
                        dstFam != srcFam)
                    {
                        int dstBits = GetRegisterBits(dst);
                        int srcBits = GetRegisterBits(src);

                        if (dstBits == srcBits && dstBits >= 32 && chains.TryGetValue(srcFam, out var prevChain) && prevChain.OriginBits == srcBits)
                        {
                            // Check if origin family was overwritten since chain started
                            var newSteps = new List<int>(prevChain.StepIds) { row.Id };
                            chains[dstFam] = (prevChain.OriginReg, prevChain.OriginBits, newSteps);

                            if (newSteps.Count >= 2)
                            {
                                // If the previous intermediate register (srcFam) is dead after this instruction, hide intermediate moves
                                if (IsFamilyDeadInWindow(rows, i + 1, srcFam, lookahead: 32))
                                {
                                    for (int s = 0; s < newSteps.Count - 1; s++)
                                    {
                                        if (!DeObfus.deObHiddenRows.Contains(newSteps[s]))
                                        {
                                            state.HideRow(newSteps[s]);
                                            summary.MoveSpillsFolded++;
                                        }
                                    }
                                    state.AppendComment(row, $"[Move Chain: {dst} = {prevChain.OriginReg} ({newSteps.Count} hops)]");
                                }
                            }
                            continue;
                        }

                        if (dstBits >= 32)
                        {
                            chains[dstFam] = (src, srcBits, [row.Id]);
                            // Any chain whose origin was dstFam is now invalidated
                            InvalidateChainsReferencing(chains, dstFam);
                            continue;
                        }
                    }
                }

                var desc = DeObfus.SliceASM(row);
                if (!string.IsNullOrEmpty(desc.write_to) && DeObfus._regToFamily.TryGetValue(desc.write_to.ToLowerInvariant(), out var wFam))
                {
                    chains.Remove(wFam);
                    InvalidateChainsReferencing(chains, wFam);
                }
            }

            // Part B: Redundant stack spills (push reg ... pop reg, and mov [rsp+off], reg ... mov reg, [rsp+off])
            int pointerSize = trace.PointerSize > 0 ? trace.PointerSize : 8;
            for (int i = 0; i < count - 1; i++)
            {
                if (DeObfus.deObHiddenRows.Contains(rows[i].Id)) continue;
                string[] p1 = DeObfus.ParseDisassembly(rows[i].Disasm);
                if (p1.Length < 2) continue;

                string mnem1 = p1[0].ToLowerInvariant();
                string op1_1 = p1[1].ToLowerInvariant();

                // Case B1: push reg ... pop reg
                if (mnem1 == "push" && !op1_1.Contains('[') &&
                    DeObfus._regToFamily.TryGetValue(op1_1, out var pushFam) &&
                    !BackwardSlicer.IsStackPointerFamily(pushFam))
                {
                    ulong rspAtPush = BackwardSlicer.GetRegisterValue(rows[i], "rsp");
                    ulong slotAddr = rspAtPush - (ulong)pointerSize;
                    if (!rows[i].Mem.Any(m => m.IsWrite && m.Address == slotAddr))
                        continue;

                    int maxJ = Math.Min(count - 1, i + 32);

                    for (int j = i + 1; j <= maxJ; j++)
                    {
                        var rj = rows[j];
                        string[] pj = DeObfus.ParseDisassembly(rj.Disasm);
                        if (pj.Length == 0) break;
                        string mj = pj[0].ToLowerInvariant();
                        string pj1 = pj.Length > 1 ? pj[1].ToLowerInvariant() : "";
                        string pj2 = pj.Length > 2 ? pj[2].ToLowerInvariant() : "";

                        if (IsControlFlowOrSync(mj) || BackwardSlicer.IsConditional(mj))
                            break;

                        if (mj == "pop" && pj.Length >= 2 && pj[1].Equals(op1_1, StringComparison.OrdinalIgnoreCase))
                        {
                            ulong rspBeforePop = BackwardSlicer.GetRegisterValue(rj, "rsp");
                            bool popMemOk = rj.Mem.Count == 0 || rj.Mem.Any(m => !m.IsWrite && m.Address == slotAddr);
                            if (rspBeforePop == slotAddr && popMemOk && j + 1 < count)
                            {
                                ulong valAtPush = BackwardSlicer.GetRegisterValue(rows[i], op1_1);
                                ulong valAfterPop = BackwardSlicer.GetRegisterValue(rows[j + 1], op1_1);
                                if (valAtPush == valAfterPop)
                                {
                                    state.HideRow(rows[i].Id);
                                    state.HideRow(rj.Id);
                                    summary.MoveSpillsFolded += 2;
                                }
                            }
                            break;
                        }

                        // Abort if reg modified (via SliceASM or highlights) OR slot read/written in between
                        var dj = DeObfus.SliceASM(rj);
                        if ((!string.IsNullOrEmpty(dj.write_to) &&
                             DeObfus._regToFamily.TryGetValue(dj.write_to.ToLowerInvariant(), out var wjFam) &&
                             wjFam == pushFam) ||
                            RowHighlightsFamily(rj, pushFam))
                        {
                            break;
                        }
                        if (HasMemoryAccessOverlapping(rj, dj, mj, pj1, pj2, slotAddr, pointerSize, pointerSize, includeReads: true, includeWrites: true))
                            break;
                    }
                }

                // Case B2: mov [mem], reg ... mov reg, [mem]
                if (mnem1 == "mov" && p1.Length == 3 && op1_1.Contains('[') && !p1[2].Contains('[') &&
                    DeObfus._regToFamily.TryGetValue(p1[2].ToLowerInvariant(), out var spillFam))
                {
                    string spilledReg = p1[2].ToLowerInvariant();
                    ulong? spillAddr = BackwardSlicer.EvaluateMemoryOperand(op1_1, rows[i]);
                    if (!spillAddr.HasValue) continue;

                    int spillSize = 0;
                    for (int m = 0; m < rows[i].Mem.Count; m++)
                    {
                        var rm = rows[i].Mem[m];
                        if (rm.IsWrite && rm.Address == spillAddr.Value)
                        {
                            spillSize = rm.size > 0
                                ? rm.size
                                : BackwardSlicer.InferSizeFromDisasm(rows[i].Disasm, pointerSize);
                            break;
                        }
                    }
                    if (spillSize <= 0 || spillSize > 8) continue;

                    int maxJ = Math.Min(count - 1, i + 32);
                    for (int j = i + 1; j <= maxJ; j++)
                    {
                        var rj = rows[j];
                        string[] pj = DeObfus.ParseDisassembly(rj.Disasm);
                        if (pj.Length == 0) break;
                        string mj = pj[0].ToLowerInvariant();
                        string pj1 = pj.Length > 1 ? pj[1].ToLowerInvariant() : "";
                        string pj2 = pj.Length > 2 ? pj[2].ToLowerInvariant() : "";

                        if (IsControlFlowOrSync(mj) || BackwardSlicer.IsConditional(mj))
                            break;

                        if (mj == "mov" && pj.Length == 3 &&
                            pj[1].Equals(spilledReg, StringComparison.OrdinalIgnoreCase) &&
                            pj[2].Contains('[') && j + 1 < count)
                        {
                            ulong? reloadAddr = BackwardSlicer.EvaluateMemoryOperand(pj[2], rj);
                            bool hasConcreteRead = rj.Mem.Any(m => !m.IsWrite && m.Address == spillAddr.Value && (m.size == 0 || m.size == spillSize));
                            if (reloadAddr.HasValue && reloadAddr.Value == spillAddr.Value && hasConcreteRead)
                            {
                                ulong vBefore = BackwardSlicer.GetRegisterValue(rj, spilledReg);
                                ulong vAfter = BackwardSlicer.GetRegisterValue(rows[j + 1], spilledReg);
                                if (vBefore == vAfter)
                                {
                                    state.HideRow(rj.Id);
                                    state.AppendComment(rj, $"[Redundant Reload: {spilledReg.ToUpperInvariant()}]");
                                    summary.MoveSpillsFolded++;
                                }
                            }
                            break;
                        }

                        var dj = DeObfus.SliceASM(rj);
                        if ((!string.IsNullOrEmpty(dj.write_to) &&
                             DeObfus._regToFamily.TryGetValue(dj.write_to.ToLowerInvariant(), out var wjFam) &&
                             wjFam == spillFam) ||
                            RowHighlightsFamily(rj, spillFam))
                        {
                            break;
                        }
                        if (HasMemoryAccessOverlapping(rj, dj, mj, pj1, pj2, spillAddr.Value, spillSize, pointerSize, includeReads: false, includeWrites: true))
                            break;
                    }
                }
            }
        }

        private static bool IsControlFlowOrSync(string mnem) =>
            mnem is "call" or "ret" or "retn" or "retf" or "syscall" or "sysenter" or
                    "int" or "int3" or "int1" or "jmp" or "leave" or "xchg" or "cmpxchg" or "lock" ||
            mnem.StartsWith("rep") || mnem.StartsWith("movs") || mnem.StartsWith("stos") ||
            mnem.StartsWith("lods") || mnem.StartsWith("scas") || mnem.StartsWith("cmps");

        private static bool RowHighlightsFamily(TraceRow row, string family)
        {
            for (int h = 0; h < row.highlights.Count; h++)
            {
                if (DeObfus._regToFamily.TryGetValue(row.highlights[h].ToLowerInvariant(), out var hFam) &&
                    hFam == family)
                {
                    return true;
                }
            }
            return false;
        }

        private static bool RangesOverlap(ulong aStart, int aSize, ulong bStart, int bSize)
        {
            if (aSize <= 0 || bSize <= 0) return false;
            ulong aEnd = aStart + (ulong)aSize;
            ulong bEnd = bStart + (ulong)bSize;
            return aStart < bEnd && bStart < aEnd;
        }

        private static bool HasMemoryAccessOverlapping(
            TraceRow row,
            DisasmDescriptor desc,
            string mnem,
            string op1,
            string op2,
            ulong targetAddr,
            int targetSize,
            int pointerSize,
            bool includeReads,
            bool includeWrites)
        {
            for (int m = 0; m < row.Mem.Count; m++)
            {
                var rm = row.Mem[m];
                if (rm.IsWrite && !includeWrites) continue;
                if (!rm.IsWrite && !includeReads) continue;
                int rmSize = rm.size > 0
                    ? Math.Clamp(rm.size, 1, 32)
                    : Math.Clamp(BackwardSlicer.InferSizeFromDisasm(row.Disasm, pointerSize), 1, 32);
                if (RangesOverlap(rm.Address, rmSize, targetAddr, targetSize))
                    return true;
            }

            var accesses = BackwardSlicer.GetMemoryAccesses(row, desc, mnem, op1, op2, pointerSize);
            for (int a = 0; a < accesses.Count; a++)
            {
                var acc = accesses[a];
                if (acc.IsWrite && includeWrites && RangesOverlap(acc.Range.Start, acc.Range.Size, targetAddr, targetSize))
                    return true;
                if (acc.IsRead && includeReads && RangesOverlap(acc.Range.Start, acc.Range.Size, targetAddr, targetSize))
                    return true;
            }

            return false;
        }

        private static void InvalidateChainsReferencing(
            Dictionary<string, (string OriginReg, int OriginBits, List<int> StepIds)> chains,
            string modifiedFamily)
        {
            List<string>? toRemove = null;
            foreach (var kvp in chains)
            {
                if (DeObfus._regToFamily.TryGetValue(kvp.Value.OriginReg, out var origFam) && origFam == modifiedFamily)
                {
                    toRemove ??= [];
                    toRemove.Add(kvp.Key);
                }
            }
            if (toRemove != null)
            {
                foreach (var k in toRemove)
                    chains.Remove(k);
            }
        }

        private static void RunLoopCollapsing(
            List<TraceRow> rows,
            AdvancedAnalysisState state,
            AdvancedAnalysisSummary summary)
        {
            int count = rows.Count;
            if (count < 6) return;

            var lastPos = new Dictionary<ulong, int>(256);

            for (int i = 0; i < count; i++)
            {
                ulong ip = rows[i].Ip;
                if (lastPos.TryGetValue(ip, out int prev))
                {
                    int period = i - prev;
                    if (period >= 2 && period <= 64 && prev + period * 3 <= count)
                    {
                        bool twoItersMatch = true;
                        for (int k = 0; k < period; k++)
                        {
                            if (rows[prev + k].Ip != rows[i + k].Ip)
                            {
                                twoItersMatch = false;
                                break;
                            }
                        }

                        if (twoItersMatch)
                        {
                            // Only collapse genuine loops whose cycle ends with a loop/conditional back-edge
                            // or direct jmp (never indirect VM dispatchers like jmp r11 / jmp [rax] / ret).
                            string[] tailParts = DeObfus.ParseDisassembly(rows[prev + period - 1].Disasm);
                            string tailMnem = tailParts.Length > 0 ? tailParts[0].ToLowerInvariant() : "";
                            string tailOp1 = tailParts.Length > 1 ? tailParts[1].ToLowerInvariant() : "";
                            bool isLoopBackEdge =
                                BackwardSlicer.IsConditional(tailMnem) ||
                                tailMnem.StartsWith("loop") ||
                                tailMnem is "jcxz" or "jecxz" or "jrcxz" ||
                                (tailMnem == "jmp" && !tailOp1.Contains('[') && !DeObfus._regToFamily.ContainsKey(tailOp1));
                            if (!isLoopBackEdge)
                            {
                                lastPos[ip] = i;
                                continue;
                            }

                            int iterCount = 2;
                            while (prev + (iterCount + 1) * period <= count)
                            {
                                bool nextMatches = true;
                                int baseIdx = prev + iterCount * period;
                                for (int k = 0; k < period; k++)
                                {
                                    if (rows[prev + k].Ip != rows[baseIdx + k].Ip)
                                    {
                                        nextMatches = false;
                                        break;
                                    }
                                }
                                if (!nextMatches) break;
                                iterCount++;
                            }

                            if (iterCount >= 3)
                            {
                                int hideStart = prev + period;
                                int hideEnd = prev + (iterCount - 1) * period;
                                for (int h = hideStart; h < hideEnd; h++)
                                {
                                    if (!DeObfus.deObHiddenRows.Contains(rows[h].Id))
                                    {
                                        state.HideRow(rows[h].Id);
                                        summary.LoopRowsHidden++;
                                    }
                                }

                                int lastRowIdx = prev + iterCount * period - 1;
                                state.AppendComment(rows[prev], $"[Loop Start: {iterCount}x {period} insns ({iterCount - 2} middle iters hidden)]");
                                state.AppendComment(rows[lastRowIdx], $"[Loop End: {iterCount} iters]");
                                summary.LoopsCollapsed++;

                                i = lastRowIdx;
                                lastPos.Clear();
                                continue;
                            }
                        }
                    }
                }

                lastPos[ip] = i;
            }
        }

        private static void RunStringAndCryptoDetection(
            List<TraceRow> rows,
            AdvancedAnalysisState state,
            AdvancedAnalysisSummary summary)
        {
            var seenStrings = new HashSet<(ulong Addr, string Text)>();
            var strBuffer = new List<byte>(64);
            ulong runStartAddr = 0;
            ulong runNextAddr = 0;
            int runStartRowIdx = -1;
            bool runIsWrite = false;

            void FlushStringRun()
            {
                if (runStartRowIdx >= 0 && strBuffer.Count >= 4)
                {
                    string? decoded = TryDecodePrintableString(strBuffer);
                    if (decoded != null && seenStrings.Add((runStartAddr, decoded)))
                    {
                        state.AppendComment(rows[runStartRowIdx], $"[String: \"{decoded}\"]");
                        summary.StringsAndCryptoAnnotated++;
                    }
                }
                strBuffer.Clear();
                runStartRowIdx = -1;
                runNextAddr = 0;
            }

            for (int i = 0; i < rows.Count; i++)
            {
                var row = rows[i];

                // 1. Check Crypto magic constants in Disasm immediates
                CheckDisasmCryptoConstants(row, state, summary);

                // 2. Check Memory values for crypto constants & inline strings
                if (row.Mem != null && row.Mem.Count > 0)
                {
                    for (int m = 0; m < row.Mem.Count; m++)
                    {
                        var mem = row.Mem[m];
                        if (_cryptoConstants64.TryGetValue(mem.Value, out var name64))
                        {
                            state.AppendComment(row, $"[Crypto: {name64}]");
                            summary.StringsAndCryptoAnnotated++;
                        }
                        else if (_cryptoConstants32.TryGetValue((uint)mem.Value, out var name32))
                        {
                            state.AppendComment(row, $"[Crypto: {name32}]");
                            summary.StringsAndCryptoAnnotated++;
                        }

                        int sz = mem.size is 1 or 2 or 4 or 8 ? mem.size : BackwardSlicer.InferSizeFromDisasm(row.Disasm, 8);
                        sz = Math.Clamp(sz, 1, 8);

                        // Accumulate contiguous byte runs across consecutive steps
                        if (runStartRowIdx >= 0 && mem.IsWrite == runIsWrite && mem.Address == runNextAddr && strBuffer.Count + sz <= 64)
                        {
                            AppendValueBytes(strBuffer, mem.Value, sz);
                            runNextAddr += (ulong)sz;
                        }
                        else
                        {
                            FlushStringRun();
                            runStartAddr = mem.Address;
                            runNextAddr = mem.Address + (ulong)sz;
                            runStartRowIdx = i;
                            runIsWrite = mem.IsWrite;
                            AppendValueBytes(strBuffer, mem.Value, sz);
                        }
                    }
                }
                else if (runStartRowIdx >= 0 && i - runStartRowIdx > 4)
                {
                    FlushStringRun();
                }
            }

            FlushStringRun();
        }

        private static void CheckDisasmCryptoConstants(TraceRow row, AdvancedAnalysisState state, AdvancedAnalysisSummary summary)
        {
            string d = row.Disasm;
            int idx = 0;
            while ((idx = d.IndexOf("0x", idx, StringComparison.OrdinalIgnoreCase)) >= 0)
            {
                int start = idx + 2;
                int end = start;
                while (end < d.Length && IsHexChar(d[end]))
                    end++;

                int hexLen = end - start;
                if (hexLen >= 7 && hexLen <= 16 &&
                    ulong.TryParse(d.AsSpan(start, hexLen), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ulong val))
                {
                    if (_cryptoConstants64.TryGetValue(val, out var c64))
                    {
                        state.AppendComment(row, $"[Crypto: {c64}]");
                        summary.StringsAndCryptoAnnotated++;
                    }
                    else if (val <= uint.MaxValue && _cryptoConstants32.TryGetValue((uint)val, out var c32))
                    {
                        state.AppendComment(row, $"[Crypto: {c32}]");
                        summary.StringsAndCryptoAnnotated++;
                    }
                }
                idx = end;
            }
        }

        private static void AppendValueBytes(List<byte> dest, ulong value, int size)
        {
            for (int k = 0; k < size; k++)
                dest.Add((byte)(value >> (k * 8)));
        }

        private static string? TryDecodePrintableString(List<byte> bytes)
        {
            // Trim trailing null terminator(s)
            int len = bytes.Count;
            while (len > 0 && bytes[len - 1] == 0)
                len--;
            if (len < 4) return null;

            // Check ASCII
            bool allAscii = true;
            for (int i = 0; i < len; i++)
            {
                byte b = bytes[i];
                if (b < 0x20 || b > 0x7E)
                {
                    allAscii = false;
                    break;
                }
            }

            if (allAscii)
            {
                var sb = new StringBuilder(Math.Min(len, 48));
                int take = Math.Min(len, 48);
                for (int i = 0; i < take; i++)
                    sb.Append((char)bytes[i]);
                if (len > 48) sb.Append("...");
                return sb.ToString();
            }

            // Check UTF-16LE (ASCII chars interleaved with 0x00)
            if (bytes.Count >= 8)
            {
                var sb = new StringBuilder(32);
                for (int i = 0; i + 1 < bytes.Count; i += 2)
                {
                    byte lo = bytes[i];
                    byte hi = bytes[i + 1];
                    if (lo == 0 && hi == 0) break;
                    if (hi != 0 || lo < 0x20 || lo > 0x7E)
                    {
                        sb.Clear();
                        break;
                    }
                    sb.Append((char)lo);
                    if (sb.Length >= 48)
                    {
                        sb.Append("...");
                        break;
                    }
                }
                if (sb.Length >= 4)
                    return sb.ToString();
            }

            return null;
        }

        private static void RunAntiDebugAndExternalCalls(
            List<TraceRow> rows,
            AdvancedAnalysisState state,
            AdvancedAnalysisSummary summary)
        {
            var pebPtrFamilies = new HashSet<string>();
            int count = rows.Count;

            for (int i = 0; i < count; i++)
            {
                var row = rows[i];
                string dis = row.Disasm;
                string[] parts = DeObfus.ParseDisassembly(dis);
                if (parts.Length == 0) continue;

                string mnem = parts[0].ToLowerInvariant();
                string op1 = parts.Length > 1 ? parts[1].ToLowerInvariant() : "";
                string op2 = parts.Length > 2 ? parts[2].ToLowerInvariant() : "";
                string disCompact = dis.Replace(" ", "").ToLowerInvariant();

                if (mnem is "rdtsc" or "rdtscp")
                {
                    state.AppendComment(row, $"[Anti-Debug: Timing Check ({mnem.ToUpperInvariant()})]");
                    summary.AntiDebugAndCallsAnnotated++;
                }
                else if (mnem == "cpuid")
                {
                    state.AppendComment(row, "[Anti-VM: CPUID]");
                    summary.AntiDebugAndCallsAnnotated++;
                }
                else if (mnem is "int3" or "int1" or "icebp" ||
                         (mnem == "int" && op1 is "0x2d" or "2d" or "0x3" or "3" or "0x1" or "1"))
                {
                    state.AppendComment(row, "[Anti-Debug: Exception Trap]");
                    summary.AntiDebugAndCallsAnnotated++;
                }
                else if (mnem is "syscall" or "sysenter")
                {
                    ulong eax = BackwardSlicer.GetRegisterValue(row, "eax");
                    state.AppendComment(row, $"[Syscall: EAX=0x{eax:X}]");
                    summary.AntiDebugAndCallsAnnotated++;
                }
                else if (mnem is "sidt" or "sgdt" or "sldt" or "str" or "vmcall" or "vmmcall" or "in")
                {
                    state.AppendComment(row, $"[Anti-VM: {mnem.ToUpperInvariant()}]");
                    summary.AntiDebugAndCallsAnnotated++;
                }

                // PEB / TEB access detection
                if (disCompact.Contains("gs:[0x60]") || disCompact.Contains("gs:[60]") ||
                    disCompact.Contains("fs:[0x30]") || disCompact.Contains("fs:[30]"))
                {
                    state.AppendComment(row, "[Anti-Debug: PEB Access]");
                    summary.AntiDebugAndCallsAnnotated++;
                    if (DeObfus._regToFamily.TryGetValue(op1, out var pebFam))
                        pebPtrFamilies.Add(pebFam);
                }
                else if (disCompact.Contains("gs:[0x30]") || disCompact.Contains("gs:[30]") ||
                         disCompact.Contains("fs:[0x18]") || disCompact.Contains("fs:[18]"))
                {
                    state.AppendComment(row, "[TEB Access]");
                    summary.AntiDebugAndCallsAnnotated++;
                }
                else if (pebPtrFamilies.Count > 0)
                {
                    if (op2.Contains('['))
                    {
                        foreach (var pf in pebPtrFamilies)
                        {
                            if (DeObfus.registerFamilies.TryGetValue(pf, out var members) &&
                                members.Any(m => op2.Contains(m, StringComparison.OrdinalIgnoreCase)))
                            {
                                if (op2.Contains("0x2]") || op2.Contains("+2]"))
                                {
                                    state.AppendComment(row, "[Anti-Debug: PEB.BeingDebugged]");
                                    summary.AntiDebugAndCallsAnnotated++;
                                }
                                else if (op2.Contains("0xbc]") || op2.Contains("+188]"))
                                {
                                    state.AppendComment(row, "[Anti-Debug: PEB.NtGlobalFlag]");
                                    summary.AntiDebugAndCallsAnnotated++;
                                }
                                break;
                            }
                        }
                    }

                    if (!string.IsNullOrEmpty(op1) && !op1.Contains('[') &&
                        DeObfus._regToFamily.TryGetValue(op1, out var writtenFam) &&
                        !disCompact.Contains("gs:[0x60]") && !disCompact.Contains("fs:[0x30]"))
                    {
                        pebPtrFamilies.Remove(writtenFam);
                    }
                }

                // Inter-module external call / jump detection (> 16 MB IP jump)
                if (i + 1 < count && mnem is "call" or "jmp")
                {
                    long delta = unchecked((long)(rows[i + 1].Ip - row.Ip));
                    if (Math.Abs(delta) > 0x01000000L)
                    {
                        string kind = mnem == "call" ? "Call" : "Jump";
                        state.AppendComment(row, $"[External {kind} -> 0x{rows[i + 1].Ip:X}]");
                        summary.AntiDebugAndCallsAnnotated++;
                    }
                }
            }
        }

        private static bool IsFamilyDeadInWindow(List<TraceRow> rows, int startIdx, string family, int lookahead)
        {
            int end = Math.Min(rows.Count, startIdx + lookahead);
            for (int i = startIdx; i < end; i++)
            {
                var row = rows[i];
                string mnem = ExtractMnemonicLower(row.Disasm);
                if (_cfAndSpecialMnemonics.Contains(mnem))
                    return false;

                var desc = DeObfus.SliceASM(row);
                for (int r = 0; r < desc.read_from.Count; r++)
                {
                    if (DeObfus._regToFamily.TryGetValue(desc.read_from[r].ToLowerInvariant(), out var rFam) && rFam == family)
                        return false;
                }

                if (desc.type == DisasmType.Setter &&
                    !string.IsNullOrEmpty(desc.write_to) &&
                    DeObfus._regToFamily.TryGetValue(desc.write_to.ToLowerInvariant(), out var wFam) &&
                    wFam == family &&
                    BackwardSlicer.IsFullOverwrite(desc.write_to))
                {
                    return true;
                }
            }
            return false;
        }

        private static int GetRegisterBits(string regName)
        {
            if (DeObfus._regToFamilyIndex.TryGetValue(regName.ToLowerInvariant(), out int idx))
            {
                return idx switch
                {
                    0 => 64,
                    1 => 32,
                    2 => 16,
                    _ => 8
                };
            }
            return 0;
        }

        private static bool TryParseImmediate(string s, out ulong value)
        {
            value = 0;
            if (string.IsNullOrWhiteSpace(s)) return false;
            s = s.Trim();
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                return ulong.TryParse(s.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);
            if (s.EndsWith("h", StringComparison.OrdinalIgnoreCase))
                return ulong.TryParse(s.AsSpan(0, s.Length - 1), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);
            return ulong.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
        }

        private static string ExtractMnemonicLower(string disasm)
        {
            if (string.IsNullOrWhiteSpace(disasm)) return "";
            int space = disasm.IndexOf(' ');
            return (space < 0 ? disasm : disasm[..space]).ToLowerInvariant();
        }

        private static ulong ReadU64(byte[] bytes)
            => bytes != null && bytes.Length >= 8 ? BitConverter.ToUInt64(bytes, 0) : 0;

        private static bool IsHexChar(char c) =>
            c is (>= '0' and <= '9') or (>= 'a' and <= 'f') or (>= 'A' and <= 'F');
    }
}
