using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using Gee.External.Capstone.X86;

namespace TraceViewer.Core.Analysis.Devirtualizer
{
    /// <summary>
    /// High-precision Per-Handler Semantic Classifier and VM Description Language (VMDL) builder.
    /// Resolves rolling VIP/VSP/VKEY roles per segment, partitions VSP/VMContext/External/Flags writes,
    /// canonicalizes simplified IR expressions across mutated VMProtect duplicates, and emits a durable VMDL.
    /// </summary>
    public static class VmHandlerAnalyzer
    {
        private sealed class BytecodeFetchObs
        {
            public ulong Address { get; init; }
            public int SizeBytes { get; init; }
            public ulong ObservedValue { get; init; }
            public int BaseRegIdx { get; init; }
            public int RowIndex { get; init; }
        }

        private sealed class CanonicalSummary
        {
            public bool ReadsVsp { get; set; }
            public bool ReadsVreg { get; set; }
            public bool ReadsIndirectMem { get; set; }
            public bool RefsVspReg { get; set; }
            public bool RefsVkey { get; set; }
            public bool RefsRflags { get; set; }
            public bool HasLoad { get; set; }
            public string? MemSegment { get; set; }
        }

        private sealed class AnalyzedGroupInfo
        {
            public VMHandlerGroup Group { get; init; } = null!;
            public string Opcode { get; set; } = "vDispatch";
            public string Category { get; set; } = "DISPATCH";
            public int BitWidth { get; set; } = 64;
            public double Confidence { get; set; } = 0.80;
            public long VspDelta { get; set; }
            public long VipDelta { get; set; }
            public string VipDirection { get; set; } = "unknown";
            public string VipReg { get; set; } = "—";
            public string VspReg { get; set; } = "—";
            public string? VkeyReg { get; set; }
            public bool PushesFlags { get; set; }
            public bool ReadsFlags { get; set; }
            public string UpdatesVip { get; set; } = "delta";
            public string UpdatesVsp { get; set; } = "delta";
            public string Formula { get; set; } = "";
            public string CanonicalSignature { get; set; } = "";
            public List<VmOperandFetchSpec> OperandFetches { get; } = [];
            public List<VmSemanticEffect> Effects { get; } = [];
        }

        public static void ClassifyGroups(
            TraceData traceData,
            List<VMHandlerGroup> groups,
            VmLayoutInfo vmLayout,
            X86InstructionCache decoder)
        {
            AnalyzeInternal(traceData, vmLayout, groups, decoder, out _);
        }

        public static VmDescription AnalyzeAndBuildDescription(
            TraceData traceData,
            VmLayoutInfo vmLayout,
            List<VMHandlerExecution> executions,
            List<VMHandlerGroup> groups,
            X86InstructionCache decoder)
        {
            var analyzed = AnalyzeInternal(traceData, vmLayout, groups, decoder, out ulong imageBase);
            return BuildVmDescription(traceData, vmLayout, executions, analyzed, imageBase);
        }

        internal static ulong InferImageBase(TraceData traceData, VmLayoutInfo vmLayout, List<VMHandlerExecution> executions)
        {
            var addrs = new List<ulong>();
            var rows = traceData.Trace;
            if (rows != null && rows.Count > 0)
            {
                var (spanStart, _) = SymbolicTraceLifter.FindLongestContiguousSpan(rows);
                addrs.Add(rows[spanStart].Ip);
            }
            foreach (var e in executions)
                addrs.Add(e.HandlerAddress);
            foreach (var r in vmLayout.BytecodeRanges)
            {
                addrs.Add(r.Start);
                addrs.Add(r.End);
            }

            if (addrs.Count == 0)
                return 0;

            addrs.Sort();
            ulong median = addrs[addrs.Count / 2];
            ulong minClose = addrs.Where(a => (a >= median ? a - median : median - a) <= 0x10000000UL).DefaultIfEmpty(median).Min();
            return minClose & ~0xFFFFUL;
        }

        private static List<AnalyzedGroupInfo> AnalyzeInternal(
            TraceData traceData,
            VmLayoutInfo vmLayout,
            List<VMHandlerGroup> groups,
            X86InstructionCache decoder,
            out ulong imageBase)
        {
            var analyzedList = new List<AnalyzedGroupInfo>(groups.Count);
            var rows = traceData.Trace;
            if (rows == null || rows.Count < 2)
            {
                imageBase = 0;
                return analyzedList;
            }

            var dummyExecs = groups.SelectMany(g => g.Instances).ToList();
            imageBase = InferImageBase(traceData, vmLayout, dummyExecs);
            var sw = Stopwatch.StartNew();

            foreach (var group in groups.Take(1000))
            {
                if (sw.ElapsedMilliseconds > 2500)
                    break;
                if (group.Instances.Count == 0)
                    continue;

                var rep = group.Instances[0];
                if (rep.StartRowIndex < 0 || rep.EndRowIndex >= rows.Count - 1)
                    continue;

                var info = AnalyzeSingleGroup(traceData, group, rep, vmLayout, decoder);
                group.SemanticOpcode = info.Opcode;
                group.SemanticCategory = info.Category;
                group.SemanticFormula = info.Formula;
                group.Confidence = info.Confidence;
                group.PatternId = VmHandlerPattern.ComputePatternId(info.Opcode, info.CanonicalSignature);
                analyzedList.Add(info);
            }

            return analyzedList;
        }

        private static AnalyzedGroupInfo AnalyzeSingleGroup(
            TraceData traceData,
            VMHandlerGroup group,
            VMHandlerExecution rep,
            VmLayoutInfo vmLayout,
            X86InstructionCache decoder)
        {
            var rows = traceData.Trace;
            ResolveSegmentRoles(
                rows, rep, vmLayout, decoder,
                out int vipIdx, out int vspIdx,
                out ulong vspStart, out ulong vspEnd,
                out long vspDelta, out long vipDelta,
                out string vipDir, out List<BytecodeFetchObs> bcReads);

            int liftVipIdx = vipIdx >= 0 ? vipIdx : ResolveRegIndex(vmLayout.PrimaryVipRegister);
            int liftVspIdx = vspIdx >= 0 ? vspIdx : ResolveRegIndex(vmLayout.PrimaryVspRegister);

            var snap = SymbolicTraceLifter.LiftHandlerSegment(
                traceData, rep, vmLayout, decoder, liftVipIdx, liftVspIdx, maxInstructions: 800);
            var arena = snap.Arena;

            string vipName = vipIdx >= 0 ? X86InstructionCache.Gpr64Names[vipIdx] : "";
            string vspName = vspIdx >= 0 ? X86InstructionCache.Gpr64Names[vspIdx] : "";
            string? vkeyName = DetectVkeyRegister(rows, rep, vmLayout, decoder, vipIdx, vspIdx);

            var allStores = snap.Memory.GetAllHandlerStores(arena, snap.EndRsp, vspStart, vspEnd);

            var extStores = new List<LiveMemoryStore>();
            var vspStores = new List<LiveMemoryStore>();
            var ctxStores = new List<LiveMemoryStore>();

            ulong vspMin = Math.Min(vspStart, vspEnd);
            ulong vspMax = Math.Max(vspStart, vspEnd);

            foreach (var s in allStores)
            {
                bool indirectPtr = vspIdx >= 0 && ExprDependsOnVspLoad(s.AddrExpr, vspStart, vspName);
                if (indirectPtr)
                {
                    extStores.Add(s);
                    continue;
                }

                bool inVspWindow = vspIdx >= 0 &&
                    s.ConcreteAddress >= (vspMin > 0x20 ? vspMin - 0x20 : 0) &&
                    s.ConcreteAddress <= vspMax + 0x40 &&
                    s.ConcreteAddress != snap.StartRsp;
                if (inVspWindow)
                {
                    vspStores.Add(s);
                    continue;
                }

                bool inVmCtxWindow = s.ConcreteAddress >= snap.StartRsp && s.ConcreteAddress <= snap.StartRsp + 0x300;
                if (inVmCtxWindow)
                {
                    ctxStores.Add(s);
                    continue;
                }

                extStores.Add(s);
            }

            var flagsVspStores = new List<LiveMemoryStore>();
            var dataVspStores = new List<LiveMemoryStore>();
            foreach (var vs in vspStores)
            {
                if (IsFlagsExpression(vs.ValueExpr, vs.OriginRowId, snap.PushFlagsRowIds))
                    flagsVspStores.Add(vs);
                else
                    dataVspStores.Add(vs);
            }

            dataVspStores = dataVspStores
                .OrderBy(s => Math.Abs(unchecked((long)(s.ConcreteAddress - vspEnd))))
                .ThenBy(s => s.ConcreteAddress)
                .ToList();

            var info = new AnalyzedGroupInfo
            {
                Group = group,
                VspDelta = vspDelta,
                VipDelta = vipDelta,
                VipDirection = vipDir,
                VipReg = vipIdx >= 0 ? X86InstructionCache.Gpr64Names[vipIdx].ToUpperInvariant() : "—",
                VspReg = vspIdx >= 0 ? X86InstructionCache.Gpr64Names[vspIdx].ToUpperInvariant() : "—",
                VkeyReg = vkeyName?.ToUpperInvariant(),
                PushesFlags = flagsVspStores.Count > 0 || snap.PushFlagsRowIds.Count > 0,
                ReadsFlags = snap.PopFlagsRowIds.Count > 0
            };

            // Determine exit kind & operand fetches from bytecode reads
            var lastInsn = decoder.Decode(rows[rep.EndRowIndex]);
            bool isRetExit = lastInsn.Mnemonic is "ret" or "retn";
            ulong vipStart = vipIdx >= 0 ? X86InstructionCache.GetReg64(rows[rep.StartRowIndex], vipIdx) : 0;

            for (int f = 0; f < bcReads.Count; f++)
            {
                var bc = bcReads[f];
                bool isLast = f == bcReads.Count - 1;
                string role = isLast && bc.SizeBytes is 4 or 8 && (isRetExit || lastInsn.Mnemonic == "jmp")
                    ? "next_handler"
                    : bc.SizeBytes == 1 ? "vreg_offset" : "imm";

                info.OperandFetches.Add(new VmOperandFetchSpec
                {
                    Role = role,
                    SizeBytes = bc.SizeBytes,
                    VipRelativeOffset = vipIdx >= 0 ? unchecked((long)(bc.Address - vipStart)) : 0
                });
            }

            long rspDelta = unchecked((long)(snap.EndRsp - snap.StartRsp));
            bool vspReassigned = vspIdx >= 0 && ExprDependsOnVspLoad(snap.FinalGprs[vspIdx], vspStart, vspName);
            IrExpr? vspDrivenVipBranch = snap.VirtualBranches
                .Select(b => b.Condition)
                .FirstOrDefault(c => ExprDependsOnVspLoad(c, vspStart, vspName));
            bool vipReassigned = (vipIdx >= 0 && ExprDependsOnVspLoad(snap.FinalGprs[vipIdx], vspStart, vspName)) ||
                                 vspDrivenVipBranch != null;

            // Classification priority matrix
            if (rep.Index == 0 && (rows[0].Ip != rows[rep.StartRowIndex].Ip || rep.InstructionCount > 60))
            {
                info.Opcode = "vVmEnter";
                info.Category = "LIFECYCLE";
                info.BitWidth = 64;
                info.Confidence = 0.99;
                info.VspDelta = 0;
                info.UpdatesVsp = "frame";
                info.Formula = $"Init VM state ({ctxStores.Count + vspStores.Count} stack pushes)";
                info.Effects.Add(new VmSemanticEffect { Target = "vm", Expr = "enter(context_push)" });
            }
            else if (rep.StartRowIndex > 0 && isRetExit && rspDelta >= 0x40)
            {
                info.Opcode = "vVmExit";
                info.Category = "LIFECYCLE";
                info.BitWidth = 64;
                info.Confidence = 0.99;
                info.VspDelta = 0;
                info.UpdatesVip = "fixed";
                info.Formula = "Restore native GPRs + RFLAGS & RET";
                info.Effects.Add(new VmSemanticEffect { Target = "vm", Expr = "exit(ret)" });
            }
            else if (vspReassigned)
            {
                info.Opcode = "vSetVsp";
                info.Category = "STACK";
                info.BitWidth = 64;
                info.Confidence = 0.96;
                info.VspDelta = 0;
                info.UpdatesVsp = "from_vsp";
                var simpVsp = MbaSimplifier.Simplify(arena, snap.FinalGprs[vspIdx]);
                var sum = new CanonicalSummary();
                string norm = CanonicalizeExpr(simpVsp, vspStart, snap.StartRsp, vspName, vipName, vkeyName, sum, new Dictionary<int, string>());
                info.Formula = $"VSP = {norm}";
                info.Effects.Add(new VmSemanticEffect { Target = "vsp", Expr = norm });
            }
            else if (vipReassigned)
            {
                info.Opcode = "vSetVip";
                info.Category = "FLOW";
                info.BitWidth = 64;
                info.Confidence = 0.96;
                info.VipDelta = 0;
                info.UpdatesVip = "from_vsp";
                IrExpr rawVip = (vipIdx >= 0 && ExprDependsOnVspLoad(snap.FinalGprs[vipIdx], vspStart, vspName))
                    ? snap.FinalGprs[vipIdx]
                    : (vspDrivenVipBranch?.A ?? vspDrivenVipBranch!);
                var simpVip = MbaSimplifier.Simplify(arena, rawVip);
                var sum = new CanonicalSummary();
                string norm = CanonicalizeExpr(simpVip, vspStart, snap.StartRsp, vspName, vipName, vkeyName, sum, new Dictionary<int, string>());
                info.Formula = $"VSP{(vspDelta >= 0 ? "+" : "")}{vspDelta}: VIP = {norm}";
                info.Effects.Add(new VmSemanticEffect { Target = "vip", Expr = norm });
            }
            else if (extStores.Count > 0)
            {
                var st = extStores[0];
                int w = st.SizeBytes * 8;
                var simpAddr = MbaSimplifier.Simplify(arena, st.AddrExpr);
                var simpVal = MbaSimplifier.Simplify(arena, st.ValueExpr);
                var aSum = new CanonicalSummary();
                var vSum = new CanonicalSummary();
                string addrNorm = CanonicalizeExpr(simpAddr, vspStart, snap.StartRsp, vspName, vipName, vkeyName, aSum, new Dictionary<int, string>());
                string valNorm = CanonicalizeExpr(simpVal, vspStart, snap.StartRsp, vspName, vipName, vkeyName, vSum, new Dictionary<int, string>());
                string segTag = !string.IsNullOrEmpty(aSum.MemSegment)
                    ? char.ToUpperInvariant(aSum.MemSegment[0]) + aSum.MemSegment[1..].ToLowerInvariant()
                    : "";

                info.Opcode = $"vWriteMem{w}{segTag}";
                info.Category = "MEM";
                info.BitWidth = w;
                info.Confidence = 0.98;
                info.Formula = $"VSP{(vspDelta >= 0 ? "+" : "")}{vspDelta}: *(u{w}*)({addrNorm}) = {valNorm}";
                info.Effects.Add(new VmSemanticEffect { Target = $"*({addrNorm}):u{w}", Expr = valNorm });
            }
            else if (dataVspStores.Count > 0)
            {
                var top = dataVspStores[0];
                int w = top.SizeBytes * 8;
                var simpVal = MbaSimplifier.Simplify(arena, top.ValueExpr);
                var sum = new CanonicalSummary();
                string norm = CanonicalizeExpr(simpVal, vspStart, snap.StartRsp, vspName, vipName, vkeyName, sum, new Dictionary<int, string>());
                info.BitWidth = w;
                info.ReadsFlags = info.ReadsFlags || sum.RefsRflags;

                ClassifyVspStore(info, simpVal, norm, sum, w, vspDelta, snap, vspStart);
                info.Effects.Add(new VmSemanticEffect { Target = "vsp[0]", Expr = norm });
                if (info.PushesFlags)
                    info.Effects.Add(new VmSemanticEffect { Target = "vsp_flags", Expr = "rflags" });

                if (info.Opcode.StartsWith("vPushImm", StringComparison.Ordinal))
                {
                    var immFetch = info.OperandFetches.FirstOrDefault(f => f.Role == "imm")
                        ?? info.OperandFetches.FirstOrDefault(f => f.Role != "next_handler");
                    if (immFetch != null)
                        immFetch.DecryptExpr = norm;
                }
            }
            else if (ctxStores.Count > 0)
            {
                var cs = ctxStores[0];
                int w = cs.SizeBytes * 8;
                var simpVal = MbaSimplifier.Simplify(arena, cs.ValueExpr);
                var simpAddr = MbaSimplifier.Simplify(arena, cs.AddrExpr);
                var vSum = new CanonicalSummary();
                var aSum = new CanonicalSummary();
                string valNorm = CanonicalizeExpr(simpVal, vspStart, snap.StartRsp, vspName, vipName, vkeyName, vSum, new Dictionary<int, string>());
                string addrNorm = CanonicalizeExpr(simpAddr, vspStart, snap.StartRsp, vspName, vipName, vkeyName, aSum, new Dictionary<int, string>());

                info.Opcode = $"vPopVReg{w}";
                info.Category = "VREG";
                info.BitWidth = w;
                info.Confidence = 0.98;
                info.Formula = $"VSP{(vspDelta >= 0 ? "+" : "")}{vspDelta}: VReg[{addrNorm}] = {valNorm}";
                info.Effects.Add(new VmSemanticEffect { Target = $"vreg[{addrNorm}]", Expr = valNorm });

                var vregFetch = info.OperandFetches.FirstOrDefault(f => f.Role == "vreg_offset");
                if (vregFetch != null)
                    vregFetch.DecryptExpr = addrNorm;
            }
            else if (flagsVspStores.Count > 0 && vspDelta < 0)
            {
                info.Opcode = "vPushFlags";
                info.Category = "FLAGS";
                info.BitWidth = 64;
                info.Confidence = 0.96;
                info.Formula = $"VSP{vspDelta}: *(u64*)VSP = rflags";
                info.Effects.Add(new VmSemanticEffect { Target = "vsp[0]", Expr = "rflags" });
            }
            else if (snap.PopFlagsRowIds.Count > 0 && vspDelta > 0)
            {
                info.Opcode = "vPopFlags";
                info.Category = "FLAGS";
                info.BitWidth = 64;
                info.Confidence = 0.96;
                info.Formula = $"VSP+{vspDelta}: rflags = pop()";
                info.Effects.Add(new VmSemanticEffect { Target = "rflags", Expr = "vsp[0]" });
            }
            else if (snap.ExecutedMnemonics.Contains("cpuid"))
            {
                info.Opcode = "vCpuid";
                info.Category = "SYS";
                info.Confidence = 0.98;
                info.Formula = $"VSP{(vspDelta >= 0 ? "+" : "")}{vspDelta}: cpuid";
                info.Effects.Add(new VmSemanticEffect { Target = "vm", Expr = "cpuid" });
            }
            else if (snap.ExecutedMnemonics.Contains("rdtsc"))
            {
                info.Opcode = "vRdtsc";
                info.Category = "SYS";
                info.Confidence = 0.98;
                info.Formula = $"VSP{(vspDelta >= 0 ? "+" : "")}{vspDelta}: rdtsc";
                info.Effects.Add(new VmSemanticEffect { Target = "vm", Expr = "rdtsc" });
            }
            else if (snap.ExecutedMnemonics.Contains("syscall"))
            {
                info.Opcode = "vSyscall";
                info.Category = "SYS";
                info.Confidence = 0.98;
                info.Formula = $"VSP{(vspDelta >= 0 ? "+" : "")}{vspDelta}: syscall";
                info.Effects.Add(new VmSemanticEffect { Target = "vm", Expr = "syscall" });
            }
            else if (vspDelta > 0)
            {
                info.Opcode = "vPopDiscard";
                info.Category = "STACK";
                info.BitWidth = (int)Math.Min(64, vspDelta * 8);
                info.Confidence = 0.90;
                info.Formula = $"VSP+{vspDelta}: discard";
                info.Effects.Add(new VmSemanticEffect { Target = "vsp", Expr = $"vsp + {vspDelta}" });
            }
            else
            {
                info.Opcode = "vDispatch";
                info.Category = "DISPATCH";
                info.Confidence = 0.80;
                info.Formula = $"VSP{(vspDelta >= 0 ? "+" : "")}{vspDelta}";
                info.Effects.Add(new VmSemanticEffect { Target = "vm", Expr = "nop_dispatch" });
            }

            string effectsSig = string.Join(";", info.Effects.Select(e => $"{e.Target}={e.Expr}"));
            info.CanonicalSignature = $"{info.Opcode}|w={info.BitWidth}|dvsp={info.VspDelta}|flags={(info.PushesFlags ? 1 : 0)}|{effectsSig}";
            return info;
        }

        private static void ClassifyVspStore(
            AnalyzedGroupInfo info,
            IrExpr simp,
            string norm,
            CanonicalSummary sum,
            int w,
            long vspDelta,
            SymbolicTraceLifter.HandlerLiftSnapshot snap,
            ulong vspStart)
        {
            IrExpr core = UnwrapExt(simp);
            string dvspStr = $"VSP{(vspDelta >= 0 ? "+" : "")}{vspDelta}";

            // Indirect memory read *(VSP[0])
            if (simp.Op == IrOp.Load && ExprDependsOnVspLoad(simp.A, vspStart, info.VspReg.ToLowerInvariant()))
            {
                info.Opcode = $"vReadMem{w}";
                info.Category = "MEM";
                info.Confidence = 0.98;
                info.Formula = $"{dvspStr}: *(u{w}*)VSP = {norm}";
                return;
            }
            if (sum.ReadsIndirectMem && core.Op == IrOp.Load)
            {
                info.Opcode = $"vReadMem{w}";
                info.Category = "MEM";
                info.Confidence = 0.96;
                info.Formula = $"{dvspStr}: *(u{w}*)VSP = {norm}";
                return;
            }

            // vPushVReg{W}: reading VMContext ([rsp + ...]) and pushing to VSP
            if (vspDelta < 0 && core.Op == IrOp.Load && IsVmContextLoad(core, snap.StartRsp))
            {
                info.Opcode = $"vPushVReg{w}";
                info.Category = "VREG";
                info.Confidence = 0.98;
                info.Formula = $"{dvspStr}: *(u{w}*)VSP = {norm}";
                return;
            }

            // vPushVsp{W}: pushing current VSP address itself onto stack
            if (vspDelta < 0 && !sum.ReadsVsp && !sum.ReadsVreg && sum.RefsVspReg)
            {
                info.Opcode = $"vPushVsp{w}";
                info.Category = "STACK";
                info.Confidence = 0.98;
                info.Formula = $"{dvspStr}: *(u{w}*)VSP = {norm}";
                return;
            }

            // Double shifts (SHLD / SHRD) must be checked before generic Or
            if (sum.ReadsVsp && (IsDoubleShiftExpr(core, isLeft: true) || (snap.ExecutedMnemonics.Contains("shld") && core.Op == IrOp.Or)))
            {
                info.Opcode = $"vShld{w}";
                info.Category = "SHIFT";
                info.Confidence = 0.97;
                info.Formula = $"{dvspStr}: *(u{w}*)VSP = {norm}";
                return;
            }
            if (sum.ReadsVsp && (IsDoubleShiftExpr(core, isLeft: false) || (snap.ExecutedMnemonics.Contains("shrd") && core.Op == IrOp.Or)))
            {
                info.Opcode = $"vShrd{w}";
                info.Category = "SHIFT";
                info.Confidence = 0.97;
                info.Formula = $"{dvspStr}: *(u{w}*)VSP = {norm}";
                return;
            }

            if (sum.ReadsVsp)
            {
                if (core.Op == IrOp.Add) { info.Opcode = $"vAdd{w}"; info.Category = "ALU"; info.Confidence = 0.98; }
                else if (core.Op == IrOp.Sub) { info.Opcode = $"vSub{w}"; info.Category = "ALU"; info.Confidence = 0.98; }
                else if (core.Op == IrOp.Not && core.A?.Op == IrOp.Or) { info.Opcode = $"vNor{w}"; info.Category = "BITWISE"; info.Confidence = 0.98; }
                else if (core.Op == IrOp.And && core.A?.Op == IrOp.Not && core.B?.Op == IrOp.Not) { info.Opcode = $"vNor{w}"; info.Category = "BITWISE"; info.Confidence = 0.98; }
                else if (core.Op == IrOp.Not && core.A?.Op == IrOp.And) { info.Opcode = $"vNand{w}"; info.Category = "BITWISE"; info.Confidence = 0.98; }
                else if (core.Op == IrOp.Or && core.A?.Op == IrOp.Not && core.B?.Op == IrOp.Not) { info.Opcode = $"vNand{w}"; info.Category = "BITWISE"; info.Confidence = 0.98; }
                else if (core.Op == IrOp.Xor) { info.Opcode = $"vXor{w}"; info.Category = "BITWISE"; info.Confidence = 0.97; }
                else if (core.Op == IrOp.And) { info.Opcode = $"vAnd{w}"; info.Category = "BITWISE"; info.Confidence = 0.97; }
                else if (core.Op == IrOp.Or) { info.Opcode = $"vOr{w}"; info.Category = "BITWISE"; info.Confidence = 0.97; }
                else if (core.Op == IrOp.Not) { info.Opcode = $"vNot{w}"; info.Category = "BITWISE"; info.Confidence = 0.97; }
                else if (core.Op == IrOp.Neg) { info.Opcode = $"vNeg{w}"; info.Category = "ALU"; info.Confidence = 0.97; }
                else if (core.Op == IrOp.Bswap) { info.Opcode = $"vBswap{w}"; info.Category = "ALU"; info.Confidence = 0.97; }
                else if (core.Op == IrOp.Shl) { info.Opcode = $"vShl{w}"; info.Category = "SHIFT"; info.Confidence = 0.97; }
                else if (core.Op == IrOp.LShr) { info.Opcode = $"vShr{w}"; info.Category = "SHIFT"; info.Confidence = 0.97; }
                else if (core.Op == IrOp.AShr) { info.Opcode = $"vSar{w}"; info.Category = "SHIFT"; info.Confidence = 0.97; }
                else if (core.Op == IrOp.Rol) { info.Opcode = $"vRol{w}"; info.Category = "SHIFT"; info.Confidence = 0.97; }
                else if (core.Op == IrOp.Ror) { info.Opcode = $"vRor{w}"; info.Category = "SHIFT"; info.Confidence = 0.97; }
                else if (core.Op is IrOp.Mul or IrOp.UMulHi) { info.Opcode = $"vMul{w}"; info.Category = "ALU"; info.Confidence = 0.97; }
                else if (core.Op == IrOp.SMulHi) { info.Opcode = $"vImul{w}"; info.Category = "ALU"; info.Confidence = 0.97; }
                else if (core.Op is IrOp.UDiv or IrOp.URem) { info.Opcode = $"vDiv{w}"; info.Category = "ALU"; info.Confidence = 0.97; }
                else if (core.Op is IrOp.SDiv or IrOp.SRem) { info.Opcode = $"vIdiv{w}"; info.Category = "ALU"; info.Confidence = 0.97; }
                else if (core.Op == IrOp.Load && vspDelta < 0) { info.Opcode = $"vDup{w}"; info.Category = "STACK"; info.Confidence = 0.95; }
                else { info.Opcode = $"vAlu{w}"; info.Category = "ALU"; info.Confidence = 0.85; }

                info.Formula = $"{dvspStr}: *(u{w}*)VSP = {norm}";
                return;
            }

            // vPushImm{W}: pushing bytecode-decrypted or constant immediate onto VSP
            if (vspDelta < 0 && !sum.ReadsVsp && !sum.ReadsVreg && !sum.ReadsIndirectMem && !sum.RefsVspReg)
            {
                info.Opcode = $"vPushImm{w}";
                info.Category = "IMM";
                info.Confidence = core.Op == IrOp.Const ? 0.99 : 0.95;
                info.Formula = $"{dvspStr}: *(u{w}*)VSP = {norm}";
                return;
            }

            if (vspDelta < 0 && core.Op == IrOp.SymReg)
            {
                info.Opcode = $"vPushReg{w}";
                info.Category = "STACK";
                info.Confidence = 0.90;
                info.Formula = $"{dvspStr}: *(u{w}*)VSP = {norm}";
                return;
            }

            info.Opcode = $"vPush{w}";
            info.Category = "STACK";
            info.Confidence = 0.78;
            info.Formula = $"{dvspStr}: *(u{w}*)VSP = {norm}";
        }

        private static VmDescription BuildVmDescription(
            TraceData traceData,
            VmLayoutInfo vmLayout,
            List<VMHandlerExecution> executions,
            List<AnalyzedGroupInfo> analyzed,
            ulong imageBase)
        {
            string moduleName = !string.IsNullOrWhiteSpace(traceData.TargetModulePath)
                ? Path.GetFileName(traceData.TargetModulePath)
                : "";
            string traceName = !string.IsNullOrWhiteSpace(traceData.Filename)
                ? Path.GetFileName(traceData.Filename)
                : "trace";

            var desc = new VmDescription
            {
                Schema = "traceviewer.vmdl/1.0",
                TargetModule = new VmTargetModule
                {
                    Name = moduleName,
                    Arch = string.IsNullOrWhiteSpace(traceData.Arch) ? "x64" : traceData.Arch,
                    ImageBase = imageBase
                }
            };

            desc.SourceTraces.Add(new VmSourceTraceInfo
            {
                FileName = traceName,
                ImageBase = imageBase,
                TotalRows = traceData.Trace.Count,
                HandlerExecutions = executions.Count,
                UniqueHandlers = analyzed.Count
            });

            // Infer VmContexts grouped by (VipReg, VspReg, VipDirection)
            var contextMap = new Dictionary<string, VmContextProfile>(StringComparer.OrdinalIgnoreCase);
            var vkeyVotes = new Dictionary<string, Dictionary<string, int>>(StringComparer.OrdinalIgnoreCase);

            foreach (var a in analyzed)
            {
                string key = $"{a.VipReg}|{a.VspReg}|{a.VipDirection}";
                if (!contextMap.TryGetValue(key, out var ctx))
                {
                    ctx = new VmContextProfile
                    {
                        VipRegister = a.VipReg,
                        VspRegister = a.VspReg,
                        VmContextRegister = vmLayout.PrimaryVmContextRegister ?? "RSP",
                        VipDirection = a.VipDirection
                    };
                    contextMap[key] = ctx;
                    vkeyVotes[key] = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                }
                ctx.ExecutionCount += a.Group.ExecutionCount;
                if (!string.IsNullOrWhiteSpace(a.VkeyReg))
                    vkeyVotes[key][a.VkeyReg] = vkeyVotes[key].GetValueOrDefault(a.VkeyReg) + a.Group.ExecutionCount;
            }

            var orderedContexts = contextMap
                .OrderByDescending(kv => kv.Value.ExecutionCount)
                .ToList();

            var keyToCtxId = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < orderedContexts.Count; i++)
            {
                var (key, ctx) = orderedContexts[i];
                ctx.Id = $"ctx_{i}";
                keyToCtxId[key] = ctx.Id;
                if (vkeyVotes.TryGetValue(key, out var votes) && votes.Count > 0)
                    ctx.VkeyRegister = votes.OrderByDescending(x => x.Value).First().Key;
                desc.VmContexts.Add(ctx);
            }

            if (desc.VmContexts.Count > 0)
            {
                foreach (var br in vmLayout.BytecodeRanges)
                {
                    desc.VmContexts[0].BytecodeRanges.Add(new VmBytecodeRange
                    {
                        StartRva = ToRva(br.Start, imageBase),
                        EndRva = ToRva(br.End, imageBase),
                        LastStartVa = br.Start,
                        LastEndVa = br.End
                    });
                }
            }

            // Build Patterns + Handlers
            var patterns = new Dictionary<string, VmHandlerPattern>(StringComparer.Ordinal);
            foreach (var a in analyzed)
            {
                var rep = a.Group.Instances[0];
                string ctxKey = $"{a.VipReg}|{a.VspReg}|{a.VipDirection}";
                string ctxId = keyToCtxId.GetValueOrDefault(ctxKey, "ctx_0");
                string patId = a.Group.PatternId;
                ulong handlerRva = ToRva(a.Group.HandlerAddress, imageBase);
                ulong exitRva = ToRva(rep.DispatcherExitAddress, imageBase);

                if (!patterns.TryGetValue(patId, out var pat))
                {
                    pat = new VmHandlerPattern
                    {
                        PatternId = patId,
                        Opcode = a.Opcode,
                        Category = a.Category,
                        BitWidth = a.BitWidth,
                        VspDelta = a.VspDelta,
                        PushesFlags = a.PushesFlags,
                        ReadsFlags = a.ReadsFlags,
                        UpdatesVip = a.UpdatesVip,
                        UpdatesVsp = a.UpdatesVsp,
                        OperandFetches = a.OperandFetches,
                        Effects = a.Effects,
                        CanonicalSignature = a.CanonicalSignature
                    };
                    patterns[patId] = pat;
                }

                if (!pat.HandlerRvas.Contains(handlerRva))
                    pat.HandlerRvas.Add(handlerRva);
                pat.TotalExecutions += a.Group.ExecutionCount;

                desc.Handlers.Add(new VmHandlerDescriptor
                {
                    Rva = handlerRva,
                    LastVa = a.Group.HandlerAddress,
                    ExitRva = exitRva,
                    ExitKind = rep.DispatcherExitDisasm,
                    ContextId = ctxId,
                    PatternId = patId,
                    Opcode = a.Opcode,
                    Category = a.Category,
                    BitWidth = a.BitWidth,
                    Confidence = Math.Round(a.Confidence, 2),
                    VspDelta = a.VspDelta,
                    VipDelta = a.VipDelta,
                    AvgInstructions = a.Group.AvgInstructionCount,
                    ObservationCount = a.Group.ExecutionCount,
                    OperandFetches = a.OperandFetches,
                    Formula = a.Formula,
                    ObservedInTraces = [traceName]
                });
            }

            foreach (var p in patterns.Values)
                p.HandlerRvas.Sort();

            desc.Patterns = patterns.Values
                .OrderByDescending(p => p.TotalExecutions)
                .ThenBy(p => p.Opcode, StringComparer.Ordinal)
                .ToList();

            desc.Handlers = desc.Handlers
                .OrderByDescending(h => h.ObservationCount)
                .ThenBy(h => h.Rva)
                .ToList();

            // Infer VmFamily
            int vmp3Signals = analyzed.Count(a => a.Opcode.StartsWith("vNor", StringComparison.Ordinal) ||
                                                  a.Opcode.StartsWith("vNand", StringComparison.Ordinal) ||
                                                  a.Opcode.StartsWith("vPopVReg", StringComparison.Ordinal) ||
                                                  a.Opcode.StartsWith("vPushVReg", StringComparison.Ordinal));
            if (desc.VmContexts.Count > 1 || (analyzed.Count > 0 && vmp3Signals * 10 >= analyzed.Count * 3))
                desc.VmFamily = "VMProtect3-x64";
            else if (desc.Handlers.Select(h => h.ExitRva).Distinct().Count() <= 3 && desc.Handlers.Count > 10)
                desc.VmFamily = "VMProtect2/Themida-x64";
            else
                desc.VmFamily = "Generic-VM-x64";

            return desc;
        }

        private static ulong ToRva(ulong va, ulong imageBase) =>
            imageBase != 0 && va >= imageBase && va - imageBase < 0x10000000UL ? va - imageBase : va;

        private static void ResolveSegmentRoles(
            List<TraceRow> rows,
            VMHandlerExecution rep,
            VmLayoutInfo vmLayout,
            X86InstructionCache decoder,
            out int vipIdx,
            out int vspIdx,
            out ulong vspStart,
            out ulong vspEnd,
            out long vspDelta,
            out long vipDelta,
            out string vipDir,
            out List<BytecodeFetchObs> bcReads)
        {
            var startRow = rows[rep.StartRowIndex];
            var endRow = rows[Math.Min(rep.EndRowIndex + 1, rows.Count - 1)];
            ulong rspStart = X86InstructionCache.GetReg64(startRow, 4);

            int[] stackScores = new int[16];
            int[] bcScores = new int[16];
            bcReads = [];
            var seenBc = new HashSet<(ulong Addr, int Size)>();

            for (int r = rep.StartRowIndex; r <= rep.EndRowIndex && r < rows.Count - 1; r++)
            {
                var row = rows[r];
                if (row.Mem.Count == 0) continue;
                var insn = decoder.Decode(row);
                for (int opIdx = 0; opIdx < insn.Operands.Length; opIdx++)
                {
                    var op = insn.Operands[opIdx];
                    if (op.Type != X86OperandType.Memory) continue;
                    ulong addr = EvalMemConcrete(row, op.Mem, insn.ByteLength);
                    if (op.Mem.Base is { IsGpr: true } b && b.BaseIdx != 4)
                    {
                        ulong baseVal = X86InstructionCache.GetReg64(row, b.BaseIdx);
                        if (Math.Abs(unchecked((long)(baseVal - rspStart))) < 0x20000 &&
                            !op.Mem.Index.HasValue && Math.Abs(op.Mem.Displacement) <= 0x40)
                        {
                            stackScores[b.BaseIdx]++;
                        }
                    }

                    if (vmLayout.IsBytecodeAddress(addr) && op.Mem.Base is { IsGpr: true } bcBase && bcBase.BaseIdx != 4)
                    {
                        bcScores[bcBase.BaseIdx]++;
                        if (seenBc.Add((addr, op.ByteSize)))
                        {
                            ulong obs = 0;
                            foreach (var m in row.Mem)
                            {
                                if (m.Address == addr) { obs = m.Value; break; }
                            }
                            bcReads.Add(new BytecodeFetchObs
                            {
                                Address = addr,
                                SizeBytes = Math.Max(1, op.ByteSize),
                                ObservedValue = obs,
                                BaseRegIdx = bcBase.BaseIdx,
                                RowIndex = r
                            });
                        }
                    }
                }
            }

            // Pick VSP
            vspIdx = -1;
            int repVsp = ResolveRegIndex(rep.VspRegister);
            if (repVsp >= 0 && repVsp != 4)
            {
                ulong vs = X86InstructionCache.GetReg64(startRow, repVsp);
                ulong ve = X86InstructionCache.GetReg64(endRow, repVsp);
                if (Math.Abs(unchecked((long)(vs - rspStart))) < 0x20000 &&
                    (Math.Abs(unchecked((long)(ve - vs))) <= 0x200 || stackScores[repVsp] > 0))
                {
                    vspIdx = repVsp;
                }
            }
            if (vspIdx < 0)
            {
                int best = 0;
                for (int i = 0; i < 16; i++)
                {
                    if (i == 4) continue;
                    ulong rs = X86InstructionCache.GetReg64(startRow, i);
                    if (Math.Abs(unchecked((long)(rs - rspStart))) < 0x20000 && stackScores[i] > best)
                    {
                        best = stackScores[i];
                        vspIdx = i;
                    }
                }
            }
            if (vspIdx < 0)
            {
                int pVsp = ResolveRegIndex(vmLayout.PrimaryVspRegister);
                if (pVsp >= 0 && pVsp != 4 && Math.Abs(unchecked((long)(X86InstructionCache.GetReg64(startRow, pVsp) - rspStart))) < 0x20000)
                    vspIdx = pVsp;
            }

            vspStart = vspIdx >= 0 ? X86InstructionCache.GetReg64(startRow, vspIdx) : 0;
            vspEnd = vspIdx >= 0 ? X86InstructionCache.GetReg64(endRow, vspIdx) : 0;
            long rawVspDelta = vspIdx >= 0 ? unchecked((long)(vspEnd - vspStart)) : 0;
            vspDelta = Math.Abs(rawVspDelta) <= 0x200 ? rawVspDelta : 0;

            // Pick VIP
            vipIdx = -1;
            int bestBc = 0;
            for (int i = 0; i < 16; i++)
            {
                if (i == 4 || i == vspIdx) continue;
                if (bcScores[i] > bestBc)
                {
                    bestBc = bcScores[i];
                    vipIdx = i;
                }
            }
            if (vipIdx < 0)
            {
                int repVip = ResolveRegIndex(rep.VipRegister);
                if (repVip >= 0 && repVip != 4 && repVip != vspIdx) vipIdx = repVip;
            }
            if (vipIdx < 0)
            {
                int pVip = ResolveRegIndex(vmLayout.PrimaryVipRegister);
                if (pVip >= 0 && pVip != 4 && pVip != vspIdx) vipIdx = pVip;
            }

            ulong vipStart = vipIdx >= 0 ? X86InstructionCache.GetReg64(startRow, vipIdx) : 0;
            ulong vipEnd = vipIdx >= 0 ? X86InstructionCache.GetReg64(endRow, vipIdx) : 0;
            long rawVipDelta = vipIdx >= 0 ? unchecked((long)(vipEnd - vipStart)) : 0;
            vipDelta = Math.Abs(rawVipDelta) <= 0x1000 ? rawVipDelta : 0;
            vipDir = vipDelta > 0 ? "forward" : vipDelta < 0 ? "backward" : "mixed";
        }

        private static string? DetectVkeyRegister(
            List<TraceRow> rows,
            VMHandlerExecution rep,
            VmLayoutInfo vmLayout,
            X86InstructionCache decoder,
            int vipIdx,
            int vspIdx)
        {
            // Look at instruction immediately updating VIP or VMContext key transform, or dominant 3rd register used in xor/sub with bytecode fetch
            int[] scores = new int[16];
            bool sawBytecodeRead = false;
            for (int r = rep.StartRowIndex; r <= rep.EndRowIndex && r < rows.Count - 1; r++)
            {
                var row = rows[r];
                var insn = decoder.Decode(row);
                foreach (var op in insn.Operands)
                {
                    if (op.Type == X86OperandType.Memory && vmLayout.IsBytecodeAddress(EvalMemConcrete(row, op.Mem, insn.ByteLength)))
                        sawBytecodeRead = true;
                }
                if (sawBytecodeRead && insn.Mnemonic is "xor" or "add" or "sub")
                {
                    foreach (var op in insn.Operands)
                    {
                        if (op.Type == X86OperandType.Register && op.Reg is { IsGpr: true } reg)
                        {
                            int idx = reg.BaseIdx;
                            if (idx != 4 && idx != vipIdx && idx != vspIdx)
                                scores[idx]++;
                        }
                    }
                }
            }

            int bestIdx = -1;
            int best = 0;
            for (int i = 0; i < 16; i++)
            {
                if (scores[i] > best) { best = scores[i]; bestIdx = i; }
            }
            return bestIdx >= 0 ? X86InstructionCache.Gpr64Names[bestIdx] : null;
        }

        private static ulong EvalMemConcrete(TraceRow row, DecodedMemOperand mem, int insnLen)
        {
            ulong addr = 0;
            if (mem.Base.HasValue)
            {
                if (mem.Base.Value.IsRip) addr += row.Ip + (ulong)insnLen;
                else if (mem.Base.Value.IsGpr) addr += X86InstructionCache.GetReg64(row, mem.Base.Value.BaseIdx);
            }
            if (mem.Index.HasValue && mem.Index.Value.IsGpr)
                addr += X86InstructionCache.GetReg64(row, mem.Index.Value.BaseIdx) * (ulong)mem.Scale;
            return unchecked(addr + (ulong)mem.Displacement);
        }

        private static int ResolveRegIndex(string? name)
        {
            if (string.IsNullOrWhiteSpace(name)) return -1;
            return X86InstructionCache.RegSlices.TryGetValue(name, out var s) && s.IsGpr ? s.BaseIdx : -1;
        }

        private static IrExpr UnwrapExt(IrExpr e)
        {
            var cur = e;
            int g = 0;
            while (g++ < 8 && cur.Op is IrOp.ZExt or IrOp.SExt or IrOp.Extract && cur.A != null)
                cur = cur.A;
            return cur;
        }

        private static bool ExprDependsOnVspLoad(IrExpr? expr, ulong vspStart, string vspName)
        {
            if (expr == null) return false;
            var visited = new HashSet<int>();
            var stack = new Stack<IrExpr>();
            stack.Push(expr);
            while (stack.Count > 0 && visited.Count < 256)
            {
                var n = stack.Pop();
                if (!visited.Add(n.Id)) continue;
                if (n.Op == IrOp.Load)
                {
                    if (n.ConcreteAddress >= (vspStart > 0x20 ? vspStart - 0x20 : 0) &&
                        n.ConcreteAddress <= vspStart + 0x60 &&
                        !(n.A?.Op == IrOp.SymReg && string.Equals(n.A.Name, "rsp", StringComparison.OrdinalIgnoreCase)))
                    {
                        return true;
                    }
                    if (!string.IsNullOrEmpty(vspName) && n.A != null && ExprMentionsReg(n.A, vspName))
                        return true;
                }
                if (n.A != null) stack.Push(n.A);
                if (n.B != null) stack.Push(n.B);
                if (n.C != null) stack.Push(n.C);
            }
            return false;
        }

        private static bool ExprMentionsReg(IrExpr e, string regName)
        {
            var visited = new HashSet<int>();
            var stack = new Stack<IrExpr>();
            stack.Push(e);
            while (stack.Count > 0 && visited.Count < 128)
            {
                var n = stack.Pop();
                if (!visited.Add(n.Id)) continue;
                if (n.Op == IrOp.SymReg && string.Equals(n.Name, regName, StringComparison.OrdinalIgnoreCase))
                    return true;
                if (n.A != null) stack.Push(n.A);
                if (n.B != null) stack.Push(n.B);
                if (n.C != null) stack.Push(n.C);
            }
            return false;
        }

        private static bool IsVmContextLoad(IrExpr e, ulong startRsp) =>
            e.Op == IrOp.Load &&
            e.ConcreteAddress >= startRsp &&
            e.ConcreteAddress <= startRsp + 0x300 &&
            (e.A == null || ExprMentionsReg(e.A, "rsp"));

        private static bool IsFlagsExpression(IrExpr expr, int originRowId, HashSet<int> pushFlagsRowIds)
        {
            if (pushFlagsRowIds.Contains(originRowId))
                return true;

            var visited = new HashSet<int>();
            var stack = new Stack<IrExpr>();
            stack.Push(expr);
            while (stack.Count > 0 && visited.Count < 128)
            {
                var n = stack.Pop();
                if (!visited.Add(n.Id)) continue;
                if (n.Op == IrOp.SymReg && string.Equals(n.Name, "rflags", StringComparison.OrdinalIgnoreCase))
                    return true;
                if (n.Op == IrOp.Parity)
                    return true;
                if (n.A != null) stack.Push(n.A);
                if (n.B != null) stack.Push(n.B);
                if (n.C != null) stack.Push(n.C);
            }
            return false;
        }

        private static bool IsDoubleShiftExpr(IrExpr core, bool isLeft)
        {
            if (core.Op != IrOp.Or || core.A == null || core.B == null)
                return false;
            bool hasShl = core.A.Op == IrOp.Shl || core.B.Op == IrOp.Shl;
            bool hasLShr = core.A.Op == IrOp.LShr || core.B.Op == IrOp.LShr;
            if (!hasShl || !hasLShr) return false;
            return isLeft
                ? (core.A.Op == IrOp.Shl && core.B.Op == IrOp.LShr) || (core.B.Op == IrOp.Shl && core.A.Op == IrOp.LShr)
                : (core.A.Op == IrOp.LShr && core.B.Op == IrOp.Shl) || (core.B.Op == IrOp.LShr && core.A.Op == IrOp.Shl);
        }

        private static string CanonicalizeExpr(
            IrExpr e,
            ulong vspStart,
            ulong startRsp,
            string vspName,
            string vipName,
            string? vkeyName,
            CanonicalSummary summary,
            Dictionary<int, string> memo,
            int depth = 0)
        {
            if (memo.TryGetValue(e.Id, out string? cached))
                return cached;
            if (depth > 14)
                return "...";

            string res;
            switch (e.Op)
            {
                case IrOp.Const:
                    res = e.ConcreteValue < 10 ? e.ConcreteValue.ToString() : $"0x{e.ConcreteValue:X}";
                    break;

                case IrOp.SymReg:
                    string rn = e.Name ?? "sym";
                    if (rn.Equals("rflags", StringComparison.OrdinalIgnoreCase))
                    {
                        summary.RefsRflags = true;
                        res = "rflags";
                    }
                    else if (!string.IsNullOrEmpty(vspName) && rn.Equals(vspName, StringComparison.OrdinalIgnoreCase))
                    {
                        summary.RefsVspReg = true;
                        res = "vsp";
                    }
                    else if (!string.IsNullOrEmpty(vipName) && rn.Equals(vipName, StringComparison.OrdinalIgnoreCase))
                    {
                        res = "vip";
                    }
                    else if (!string.IsNullOrEmpty(vkeyName) && rn.Equals(vkeyName, StringComparison.OrdinalIgnoreCase))
                    {
                        summary.RefsVkey = true;
                        res = "vkey";
                    }
                    else
                    {
                        res = rn;
                    }
                    break;

                case IrOp.Load:
                    summary.HasLoad = true;
                    if (!string.IsNullOrEmpty(e.Segment))
                        summary.MemSegment = e.Segment;

                    if (e.ConcreteAddress >= (vspStart > 0x20 ? vspStart - 0x20 : 0) &&
                        e.ConcreteAddress <= vspStart + 0x40 &&
                        !(e.A?.Op == IrOp.SymReg && string.Equals(e.A.Name, "rsp", StringComparison.OrdinalIgnoreCase)))
                    {
                        summary.ReadsVsp = true;
                        long off = unchecked((long)(e.ConcreteAddress - vspStart));
                        string offStr = off >= 0 ? $"0x{off:X}" : $"-0x{-off:X}";
                        res = $"vsp[{offStr}]:u{e.Bits}";
                    }
                    else if (e.A != null && ExprDependsOnVspLoad(e.A, vspStart, vspName))
                    {
                        summary.ReadsIndirectMem = true;
                        string inner = CanonicalizeExpr(e.A, vspStart, startRsp, vspName, vipName, vkeyName, summary, memo, depth + 1);
                        string segPre = string.IsNullOrEmpty(e.Segment) ? "" : $"{e.Segment}:";
                        res = $"{segPre}mem[{inner}]:u{e.Bits}";
                    }
                    else if (IsVmContextLoad(e, startRsp))
                    {
                        summary.ReadsVreg = true;
                        string addrCanon = e.A != null
                            ? CanonicalizeExpr(e.A, vspStart, startRsp, vspName, vipName, vkeyName, summary, memo, depth + 1)
                            : $"0x{e.ConcreteAddress - startRsp:X}";
                        res = addrCanon.Contains("vkey", StringComparison.Ordinal) || addrCanon.Contains("bc", StringComparison.Ordinal)
                            ? $"vreg[idx]:u{e.Bits}"
                            : $"vreg[0x{e.ConcreteAddress - startRsp:X}]:u{e.Bits}";
                    }
                    else
                    {
                        string inner = e.A != null
                            ? CanonicalizeExpr(e.A, vspStart, startRsp, vspName, vipName, vkeyName, summary, memo, depth + 1)
                            : $"0x{e.ConcreteAddress:X}";
                        string segPre = string.IsNullOrEmpty(e.Segment) ? "" : $"{e.Segment}:";
                        res = $"{segPre}mem[{inner}]:u{e.Bits}";
                    }
                    break;

                case IrOp.Not:
                    res = $"~({CanonicalizeExpr(e.A!, vspStart, startRsp, vspName, vipName, vkeyName, summary, memo, depth + 1)})";
                    break;
                case IrOp.Neg:
                    res = $"-({CanonicalizeExpr(e.A!, vspStart, startRsp, vspName, vipName, vkeyName, summary, memo, depth + 1)})";
                    break;
                case IrOp.Bswap:
                    res = $"bswap{e.Bits}({CanonicalizeExpr(e.A!, vspStart, startRsp, vspName, vipName, vkeyName, summary, memo, depth + 1)})";
                    break;
                case IrOp.Extract:
                {
                    string a = CanonicalizeExpr(e.A!, vspStart, startRsp, vspName, vipName, vkeyName, summary, memo, depth + 1);
                    res = e.Offset == 0 && e.Bits == e.A!.Bits ? a : $"{a}[{e.Offset + e.Bits - 1}:{e.Offset}]";
                    break;
                }
                case IrOp.ZExt:
                    res = $"zext{e.Bits}({CanonicalizeExpr(e.A!, vspStart, startRsp, vspName, vipName, vkeyName, summary, memo, depth + 1)})";
                    break;
                case IrOp.SExt:
                    res = $"sext{e.Bits}({CanonicalizeExpr(e.A!, vspStart, startRsp, vspName, vipName, vkeyName, summary, memo, depth + 1)})";
                    break;

                case IrOp.Add or IrOp.Mul or IrOp.And or IrOp.Or or IrOp.Xor:
                {
                    string sa = CanonicalizeExpr(e.A!, vspStart, startRsp, vspName, vipName, vkeyName, summary, memo, depth + 1);
                    string sb = CanonicalizeExpr(e.B!, vspStart, startRsp, vspName, vipName, vkeyName, summary, memo, depth + 1);
                    if (string.CompareOrdinal(sa, sb) > 0) (sa, sb) = (sb, sa);
                    string opSym = e.Op switch
                    {
                        IrOp.Add => "+",
                        IrOp.Mul => "*",
                        IrOp.And => "&",
                        IrOp.Or => "|",
                        _ => "^"
                    };
                    res = $"({sa} {opSym} {sb})";
                    break;
                }

                case IrOp.Sub or IrOp.Shl or IrOp.LShr or IrOp.AShr or IrOp.Rol or IrOp.Ror or IrOp.UDiv or IrOp.SDiv or IrOp.URem or IrOp.SRem:
                {
                    string sa = CanonicalizeExpr(e.A!, vspStart, startRsp, vspName, vipName, vkeyName, summary, memo, depth + 1);
                    string sb = CanonicalizeExpr(e.B!, vspStart, startRsp, vspName, vipName, vkeyName, summary, memo, depth + 1);
                    string opSym = e.Op switch
                    {
                        IrOp.Sub => "-",
                        IrOp.Shl => "<<",
                        IrOp.LShr => ">>",
                        IrOp.AShr => ">>s",
                        IrOp.Rol => "rol",
                        IrOp.Ror => "ror",
                        IrOp.UDiv => "/u",
                        IrOp.SDiv => "/s",
                        IrOp.URem => "%u",
                        _ => "%s"
                    };
                    res = e.Op is IrOp.Rol or IrOp.Ror ? $"{opSym}({sa}, {sb})" : $"({sa} {opSym} {sb})";
                    break;
                }

                default:
                    res = e.ToString();
                    break;
            }

            memo[e.Id] = res;
            return res;
        }
    }
}
