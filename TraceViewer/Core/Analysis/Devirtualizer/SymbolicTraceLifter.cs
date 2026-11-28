using System;
using System.Collections.Generic;
using System.Linq;
using Gee.External.Capstone.X86;

namespace TraceViewer.Core.Analysis.Devirtualizer
{
    public sealed class BranchEffect
    {
        public IrExpr Condition { get; set; } = null!;
        public bool Taken { get; init; }
        public ulong TargetIp { get; init; }
        public ulong FallthroughIp { get; init; }
        public int OriginRowId { get; init; }
        public bool IsVirtualBranch { get; init; }
    }

    public sealed class ExternalCallEffect
    {
        public ulong CallSiteIp { get; init; }
        public ulong TargetIp { get; init; }
        public int OriginRowId { get; init; }
        public bool IsSyscall { get; init; }
        public List<(string RegName, IrExpr Value)> Args { get; } = [];
        public List<(int RegIndex, string RegName, IrExpr ResultExpr)> ModifiedOutputs { get; } = [];
    }

    public sealed class LiftedTraceState
    {
        public IrArena Arena { get; } = new();
        public ByteMemorySsa Memory { get; } = new();

        public IrExpr[] InitialGprs { get; } = new IrExpr[16];
        public IrExpr InitialRflags { get; set; } = null!;

        public IrExpr[] FinalGprs { get; } = new IrExpr[16];
        public IrExpr FinalRflags { get; set; } = null!;

        public ulong InitialRsp { get; set; }
        public ulong FinalRsp { get; set; }
        public ulong EntryIp { get; set; }
        public ulong ExitIp { get; set; }
        public int StartIndex { get; set; }
        public int EndStateIndex { get; set; } // Index of post-state TraceRow

        public List<BranchEffect> Branches { get; } = [];
        public List<ExternalCallEffect> ExternalCalls { get; } = [];
        public List<LiveMemoryStore> LiveStores { get; } = [];
        public Dictionary<int, HashSet<int>> MemoryWriteDepsByRowId { get; } = new();
        public OracleVerificationReport Verification { get; } = new();
    }

    /// <summary>
    /// Module 3: Bit-accurate Concolic Symbolic Trace Lifter with Concrete Oracle Verification.
    /// Executes every trace instruction symbolically over IrArena + ByteMemorySsa, checking
    /// all 16 GPRs and defined RFLAGS bits against the trace's post-instruction register dump
    /// after EVERY instruction.
    /// </summary>
    public static class SymbolicTraceLifter
    {
        private sealed class CpuState
        {
            public IrExpr[] Gprs = new IrExpr[16];
            public IrExpr CF = null!;
            public IrExpr PF = null!;
            public IrExpr AF = null!;
            public IrExpr ZF = null!;
            public IrExpr SF = null!;
            public IrExpr DF = null!;
            public IrExpr OF = null!;
            public IrExpr MidFlags = null!; // bits 8..9
            public IrExpr HiFlags = null!;  // bits 12..63

            public void InitFromRow(IrArena arena, TraceRow row)
            {
                for (int i = 0; i < 16; i++)
                {
                    ulong val = X86InstructionCache.GetReg64(row, i);
                    Gprs[i] = arena.SymReg(X86InstructionCache.Gpr64Names[i], 64, val, row.Id);
                }

                ulong rflagsVal = X86InstructionCache.GetReg64(row, 17);
                var symFlags = arena.SymReg("rflags", 64, rflagsVal, row.Id);
                UnpackRflags(arena, symFlags, row.Id);
            }

            public void UnpackRflags(IrArena arena, IrExpr flags64, int rowId)
            {
                CF = arena.Extract(flags64, 0, 1, rowId);
                PF = arena.Extract(flags64, 2, 1, rowId);
                AF = arena.Extract(flags64, 4, 1, rowId);
                ZF = arena.Extract(flags64, 6, 1, rowId);
                SF = arena.Extract(flags64, 7, 1, rowId);
                MidFlags = arena.Extract(flags64, 8, 2, rowId);
                DF = arena.Extract(flags64, 10, 1, rowId);
                OF = arena.Extract(flags64, 11, 1, rowId);
                HiFlags = arena.Extract(flags64, 12, 52, rowId);
            }

            public IrExpr PackRflags(IrArena arena, int rowId)
            {
                var c1 = arena.Const(1, 1, rowId);
                var c0 = arena.Const(0, 1, rowId);
                // Bits [63:12] [11:OF] [10:DF] [9:8 Mid] [7:SF] [6:ZF] [5:0] [4:AF] [3:0] [2:PF] [1:1] [0:CF]
                IrExpr lo8 = arena.Concat(SF,
                             arena.Concat(ZF,
                             arena.Concat(c0,
                             arena.Concat(AF,
                             arena.Concat(c0,
                             arena.Concat(PF,
                             arena.Concat(c1, CF, rowId), rowId), rowId), rowId), rowId), rowId), rowId);
                IrExpr lo12 = arena.Concat(OF, arena.Concat(DF, arena.Concat(MidFlags, lo8, rowId), rowId), rowId);
                return arena.Concat(HiFlags, lo12, rowId);
            }

            public IrExpr ReadSlice(IrArena arena, RegSlice slice, int rowId)
            {
                if (slice.IsRflags)
                {
                    var packed = PackRflags(arena, rowId);
                    return slice.BitWidth == 64 ? packed : arena.Extract(packed, 0, slice.BitWidth, rowId);
                }
                if (slice.IsGpr)
                {
                    return arena.Extract(Gprs[slice.BaseIdx], slice.BitOffset, slice.BitWidth, rowId);
                }
                return arena.Const(0, slice.BitWidth, rowId);
            }

            public void WriteSlice(IrArena arena, RegSlice slice, IrExpr val, int rowId)
            {
                if (slice.IsRflags)
                {
                    if (slice.BitWidth == 64)
                        UnpackRflags(arena, val, rowId);
                    else
                    {
                        var cur = PackRflags(arena, rowId);
                        var hi = arena.Extract(cur, 32, 32, rowId);
                        UnpackRflags(arena, arena.Concat(hi, arena.ZExt(val, 32, rowId), rowId), rowId);
                    }
                    return;
                }

                if (!slice.IsGpr) return;

                IrExpr old64 = Gprs[slice.BaseIdx];
                if (slice.BitWidth == 64)
                {
                    Gprs[slice.BaseIdx] = val;
                }
                else if (slice.BitWidth == 32)
                {
                    // x86-64 32-bit write zero-extends to 64 bits
                    Gprs[slice.BaseIdx] = arena.ZExt(val, 64, rowId);
                }
                else if (slice.BitOffset == 0 && slice.BitWidth == 16)
                {
                    var hi48 = arena.Extract(old64, 16, 48, rowId);
                    Gprs[slice.BaseIdx] = arena.Concat(hi48, val, rowId);
                }
                else if (slice.BitOffset == 0 && slice.BitWidth == 8)
                {
                    var hi56 = arena.Extract(old64, 8, 56, rowId);
                    Gprs[slice.BaseIdx] = arena.Concat(hi56, val, rowId);
                }
                else if (slice.BitOffset == 8 && slice.BitWidth == 8)
                {
                    var hi48 = arena.Extract(old64, 16, 48, rowId);
                    var lo8 = arena.Extract(old64, 0, 8, rowId);
                    Gprs[slice.BaseIdx] = arena.Concat(hi48, arena.Concat(val, lo8, rowId), rowId);
                }
            }
        }

        [Flags]
        private enum FlagMask
        {
            None = 0,
            CF = 1 << 0,
            PF = 1 << 2,
            AF = 1 << 4,
            ZF = 1 << 6,
            SF = 1 << 7,
            DF = 1 << 10,
            OF = 1 << 11,
            AllArith = CF | PF | AF | ZF | SF | OF,
            NoCF = PF | AF | ZF | SF | OF,
            Szp = ZF | SF | PF
        }

        /// <summary>
        /// Finds the longest execution span with contiguous RSP (no abrupt &gt;1 MB thread/stack restart).
        /// Returns (StartIdx, EndIdx) where instructions run StartIdx..EndIdx-1 and rows[EndIdx] is the final post-state row.
        /// </summary>
        public static (int StartIdx, int EndIdx) FindLongestContiguousSpan(IReadOnlyList<TraceRow> rows)
        {
            if (rows == null || rows.Count == 0)
                return (0, 0);
            if (rows.Count == 1)
                return (0, 0);

            int bestStart = 0;
            int bestEnd = 0;
            int curStart = 0;

            for (int i = 0; i < rows.Count - 1; i++)
            {
                ulong rspCur = X86InstructionCache.GetReg64(rows[i], 4);
                ulong rspNext = X86InstructionCache.GetReg64(rows[i + 1], 4);
                ulong delta = rspNext >= rspCur ? rspNext - rspCur : rspCur - rspNext;
                if (delta > 0x100000UL)
                {
                    if (i - curStart >= bestEnd - bestStart)
                    {
                        bestStart = curStart;
                        bestEnd = i;
                    }
                    curStart = i + 1;
                }
            }

            int lastIdx = rows.Count - 1;
            if (lastIdx - curStart >= bestEnd - bestStart)
            {
                bestStart = curStart;
                bestEnd = lastIdx;
            }

            return (bestStart, bestEnd);
        }

        public static LiftedTraceState LiftTrace(
            TraceData traceData,
            VmLayoutInfo vmLayout,
            X86InstructionCache decoder,
            DevirtualizationOptions options)
        {
            var result = new LiftedTraceState();
            var rows = traceData.Trace;
            if (rows == null || rows.Count < 2)
                return result;

            var (spanStart, spanEnd) = FindLongestContiguousSpan(rows);
            if (spanEnd - spanStart < 1)
                return result;

            int endStateIdx = DetermineEndStateIndex(rows, decoder, spanStart, spanEnd, options.StopAtMatchingRet);
            result.StartIndex = spanStart;
            result.EndStateIndex = endStateIdx;
            result.EntryIp = rows[spanStart].Ip;
            result.ExitIp = rows[endStateIdx].Ip;
            result.InitialRsp = X86InstructionCache.GetReg64(rows[spanStart], 4);
            result.FinalRsp = X86InstructionCache.GetReg64(rows[endStateIdx], 4);

            var arena = result.Arena;
            var mem = result.Memory;
            var cpu = new CpuState();
            cpu.InitFromRow(arena, rows[spanStart]);

            for (int i = 0; i < 16; i++)
                result.InitialGprs[i] = cpu.Gprs[i];
            result.InitialRflags = cpu.PackRflags(arena, rows[spanStart].Id);

            // Track call stack for distinguishing real calls/rets from VM trampolines
            var callStack = new Stack<ulong>();
            var recordedCondIds = new HashSet<int>();
            int vipRegIdx = ResolveRegIndex(vmLayout.PrimaryVipRegister);
            int vspRegIdx = ResolveRegIndex(vmLayout.PrimaryVspRegister);

            for (int i = spanStart; i < endStateIdx; i++)
            {
                var row = rows[i];
                var nextRow = rows[i + 1];
                var insn = decoder.Decode(row);
                int rowId = row.Id;

                FlagMask undefinedFlags = LiftInstruction(
                    row, nextRow, insn, arena, mem, cpu, vmLayout, options, callStack,
                    vipRegIdx, vspRegIdx, result, recordedCondIds);

                VerifyAndSyncOracle(row, nextRow, insn.Mnemonic, arena, cpu, undefinedFlags, result.Verification);
                result.Verification.TotalInstructionsLifted++;
            }

            // Capture final symbolic state
            for (int i = 0; i < 16; i++)
                result.FinalGprs[i] = cpu.Gprs[i];
            result.FinalRflags = cpu.PackRflags(arena, rows[endStateIdx].Id);
            result.LiveStores.AddRange(mem.GetFinalLiveStores(arena, result.InitialRsp, result.FinalRsp));

            // Final verification summary across all 16 GPRs + RFLAGS at endStateIdx
            VerifyFinalSummary(rows[endStateIdx], result);

            return result;
        }

        private static int DetermineEndStateIndex(
            List<TraceRow> rows,
            X86InstructionCache decoder,
            int startIdx,
            int maxEndIdx,
            bool stopAtMatchingRet)
        {
            if (!stopAtMatchingRet || maxEndIdx - startIdx < 2)
                return maxEndIdx;

            var firstInsn = decoder.Decode(rows[startIdx]);
            if (firstInsn.Mnemonic != "call")
                return maxEndIdx;

            ulong topReturnAddr = rows[startIdx].Ip + (ulong)firstInsn.ByteLength;
            if (rows[startIdx + 1].Ip == topReturnAddr)
                return maxEndIdx; // Call was stepped over

            int depth = 1;
            for (int i = startIdx + 1; i < maxEndIdx; i++)
            {
                var insn = decoder.Decode(rows[i]);
                if (insn.Mnemonic == "call")
                {
                    ulong retAddr = rows[i].Ip + (ulong)insn.ByteLength;
                    if (rows[i + 1].Ip != retAddr)
                        depth++;
                }
                else if (insn.Mnemonic is "ret" or "retn")
                {
                    if (depth == 1 && rows[i + 1].Ip == topReturnAddr)
                        return i + 1;
                    if (depth > 1)
                        depth--;
                }
            }

            return maxEndIdx;
        }

        private static bool IsRmwMemoryInstruction(string mnem) =>
            mnem is "add" or "sub" or "adc" or "sbb" or "inc" or "dec" or "neg" or "not"
                or "and" or "or" or "xor" or "shl" or "sal" or "shr" or "sar"
                or "rol" or "ror" or "rcl" or "rcr" or "shld" or "shrd"
                or "bts" or "btr" or "btc" or "xchg" or "xadd" or "cmpxchg";

        private static int ResolveRegIndex(string? name)
        {
            if (string.IsNullOrWhiteSpace(name)) return -1;
            if (X86InstructionCache.RegSlices.TryGetValue(name, out var s) && s.IsGpr)
                return s.BaseIdx;
            return -1;
        }

        private static void ConcretizeControlFlow(
            IrExpr symCtrl,
            ulong concreteTarget,
            int rowId,
            int baseRegIdx,
            ulong baseRegConcrete,
            IrArena arena,
            ByteMemorySsa mem,
            CpuState cpu,
            LiftedTraceState state,
            HashSet<int>? recordedCondIds)
        {
            var replacements = new Dictionary<int, IrExpr>();

            // 1. Walk invertible/extension spine of unsimplified symCtrl so derived copy/VKEY chains collapse
            IrExpr? cur = symCtrl;
            int guard = 0;
            while (cur != null && guard++ < 64)
            {
                if (cur.Op is not (IrOp.Const or IrOp.SymReg or IrOp.Load or IrOp.CallResult))
                    replacements[cur.Id] = arena.Const(cur.ConcreteValue, cur.Bits, rowId);

                if (cur.Op is IrOp.Add or IrOp.Sub or IrOp.Xor)
                {
                    if (cur.B != null && cur.B.IsConst) { cur = cur.A; continue; }
                    if (cur.A != null && cur.A.IsConst && cur.Op is IrOp.Add or IrOp.Xor) { cur = cur.B; continue; }
                    break;
                }
                if (cur.Op is IrOp.Neg or IrOp.Not or IrOp.Bswap or IrOp.ZExt or IrOp.SExt)
                {
                    cur = cur.A;
                    continue;
                }
                if (cur.Op == IrOp.Extract && cur.Offset == 0 && cur.A != null && cur.Bits == cur.A.Bits)
                {
                    cur = cur.A;
                    continue;
                }
                if (cur.Op is IrOp.Rol or IrOp.Ror && cur.B != null && cur.B.IsConst)
                {
                    cur = cur.A;
                    continue;
                }
                break;
            }

            // Bounded scan of symCtrl for Select / 1-bit mask nodes (SExt(bit1), Neg(ZExt(bit1)))
            var visited = new HashSet<int>();
            var stack = new Stack<IrExpr>();
            stack.Push(symCtrl);
            while (stack.Count > 0 && visited.Count < 128)
            {
                var n = stack.Pop();
                if (!visited.Add(n.Id)) continue;
                if (n.Op == IrOp.Select ||
                    (n.Op == IrOp.SExt && n.A?.Bits == 1) ||
                    (n.Op == IrOp.Neg && n.A is { Op: IrOp.ZExt } z && z.A?.Bits == 1))
                {
                    replacements[n.Id] = arena.Const(n.ConcreteValue, n.Bits, rowId);
                }
                if (n.A != null) stack.Push(n.A);
                if (n.B != null) stack.Push(n.B);
                if (n.C != null) stack.Push(n.C);
            }

            // 2. Simplify control-flow expression and extract clean vJCC guard & untaken target
            IrExpr simpCtrl = MbaSimplifier.Simplify(arena, symCtrl);
            IrExpr unwrapped = simpCtrl;
            ulong target = concreteTarget;
            int uGuard = 0;
            while (uGuard++ < 32)
            {
                if (unwrapped.Op == IrOp.Add && unwrapped.B != null && unwrapped.B.IsConst && unwrapped.A != null)
                {
                    target = unchecked(target - unwrapped.B.ConcreteValue) & IrBitMath.Mask(unwrapped.A.Bits);
                    unwrapped = unwrapped.A;
                    continue;
                }
                if (unwrapped.Op == IrOp.Add && unwrapped.A != null && unwrapped.A.IsConst && unwrapped.B != null)
                {
                    target = unchecked(target - unwrapped.A.ConcreteValue) & IrBitMath.Mask(unwrapped.B.Bits);
                    unwrapped = unwrapped.B;
                    continue;
                }
                if (unwrapped.Op == IrOp.Sub && unwrapped.B != null && unwrapped.B.IsConst && unwrapped.A != null)
                {
                    target = unchecked(target + unwrapped.B.ConcreteValue) & IrBitMath.Mask(unwrapped.A.Bits);
                    unwrapped = unwrapped.A;
                    continue;
                }
                if (unwrapped.Op == IrOp.Sub && unwrapped.A != null && unwrapped.A.IsConst && unwrapped.B != null)
                {
                    target = unchecked(unwrapped.A.ConcreteValue - target) & IrBitMath.Mask(unwrapped.B.Bits);
                    unwrapped = unwrapped.B;
                    continue;
                }
                if (unwrapped.Op == IrOp.Xor && unwrapped.B != null && unwrapped.B.IsConst && unwrapped.A != null)
                {
                    target = (target ^ unwrapped.B.ConcreteValue) & IrBitMath.Mask(unwrapped.A.Bits);
                    unwrapped = unwrapped.A;
                    continue;
                }
                if (unwrapped.Op == IrOp.Xor && unwrapped.A != null && unwrapped.A.IsConst && unwrapped.B != null)
                {
                    target = (target ^ unwrapped.A.ConcreteValue) & IrBitMath.Mask(unwrapped.B.Bits);
                    unwrapped = unwrapped.B;
                    continue;
                }
                if (unwrapped.Op == IrOp.Neg && unwrapped.A != null)
                {
                    target = unchecked(0UL - target) & IrBitMath.Mask(unwrapped.A.Bits);
                    unwrapped = unwrapped.A;
                    continue;
                }
                if (unwrapped.Op == IrOp.Not && unwrapped.A != null)
                {
                    target = (~target) & IrBitMath.Mask(unwrapped.A.Bits);
                    unwrapped = unwrapped.A;
                    continue;
                }
                if (unwrapped.Op is IrOp.ZExt or IrOp.SExt && unwrapped.A != null)
                {
                    target &= IrBitMath.Mask(unwrapped.A.Bits);
                    unwrapped = unwrapped.A;
                    continue;
                }
                break;
            }

            ulong untakenTarget = concreteTarget;
            if (unwrapped.Op == IrOp.Select && unwrapped.A != null && unwrapped.B != null && unwrapped.C != null)
            {
                replacements[unwrapped.Id] = arena.Const(unwrapped.ConcreteValue, unwrapped.Bits, rowId);
                ulong otherArm = unwrapped.A.ConcreteValue != 0 ? unwrapped.C.ConcreteValue : unwrapped.B.ConcreteValue;
                var untakenExpr = arena.Substitute(
                    simpCtrl,
                    new Dictionary<int, IrExpr> { [unwrapped.Id] = arena.Const(otherArm, unwrapped.Bits, rowId) },
                    new Dictionary<int, IrExpr>());
                untakenTarget = untakenExpr.ConcreteValue;
            }

            var condRaw = arena.Eq(unwrapped, arena.Const(target, unwrapped.Bits, rowId), rowId);
            var cleanCond = MbaSimplifier.Simplify(arena, condRaw);
            if (cleanCond.HasSymbolicInput && (recordedCondIds == null || recordedCondIds.Add(cleanCond.Id)))
            {
                state.Branches.Add(new BranchEffect
                {
                    Condition = cleanCond,
                    Taken = true,
                    TargetIp = concreteTarget,
                    FallthroughIp = untakenTarget,
                    OriginRowId = rowId,
                    IsVirtualBranch = true
                });
            }

            // 3. Substitute across all GPRs, flags, and ByteMemorySsa to collapse rolling VIP/VKEY chains
            if (replacements.Count > 0)
            {
                var memo = new Dictionary<int, IrExpr>();
                for (int i = 0; i < 16; i++)
                {
                    if (cpu.Gprs[i].HasSymbolicInput)
                        cpu.Gprs[i] = arena.Substitute(cpu.Gprs[i], replacements, memo);
                }
                if (cpu.CF.HasSymbolicInput) cpu.CF = arena.Substitute(cpu.CF, replacements, memo);
                if (cpu.PF.HasSymbolicInput) cpu.PF = arena.Substitute(cpu.PF, replacements, memo);
                if (cpu.AF.HasSymbolicInput) cpu.AF = arena.Substitute(cpu.AF, replacements, memo);
                if (cpu.ZF.HasSymbolicInput) cpu.ZF = arena.Substitute(cpu.ZF, replacements, memo);
                if (cpu.SF.HasSymbolicInput) cpu.SF = arena.Substitute(cpu.SF, replacements, memo);
                if (cpu.DF.HasSymbolicInput) cpu.DF = arena.Substitute(cpu.DF, replacements, memo);
                if (cpu.OF.HasSymbolicInput) cpu.OF = arena.Substitute(cpu.OF, replacements, memo);
                if (cpu.MidFlags.HasSymbolicInput) cpu.MidFlags = arena.Substitute(cpu.MidFlags, replacements, memo);
                if (cpu.HiFlags.HasSymbolicInput) cpu.HiFlags = arena.Substitute(cpu.HiFlags, replacements, memo);
                mem.SubstituteAll(arena, replacements, memo);
            }

            if (baseRegIdx is >= 0 and < 16 && cpu.Gprs[baseRegIdx].HasSymbolicInput)
                cpu.Gprs[baseRegIdx] = arena.Const(baseRegConcrete, 64, rowId);
        }

        private static FlagMask LiftInstruction(
            TraceRow row,
            TraceRow nextRow,
            DecodedInsn insn,
            IrArena arena,
            ByteMemorySsa mem,
            CpuState cpu,
            VmLayoutInfo vmLayout,
            DevirtualizationOptions options,
            Stack<ulong> callStack,
            int vipRegIdx,
            int vspRegIdx,
            LiftedTraceState state,
            HashSet<int>? recordedCondIds = null)
        {
            int rowId = row.Id;
            string m = insn.Mnemonic;
            var ops = insn.Operands;
            int insnLen = insn.ByteLength;
            ulong fallthroughIp = row.Ip + (ulong)insnLen;

            // Helper to read an operand
            IrExpr ReadOp(int idx, int overrideBits = 0)
            {
                var op = ops[idx];
                int bits = overrideBits > 0 ? overrideBits : Math.Max(1, op.ByteSize * 8);
                switch (op.Type)
                {
                    case X86OperandType.Immediate:
                        return arena.Const(unchecked((ulong)op.Immediate), bits, rowId);
                    case X86OperandType.Register:
                        return cpu.ReadSlice(arena, op.Reg!.Value, rowId);
                    case X86OperandType.Memory:
                        bool isRmw = idx == 0 && IsRmwMemoryInstruction(m);
                        return ReadMemOperand(op, bits, isRmw);
                    default:
                        return arena.Const(0, bits, rowId);
                }
            }

            IrExpr ReadMemOperand(DecodedOperand op, int bits, bool isRmwRead)
            {
                var (addrExpr, concreteAddr, seg) = EvalMemAddress(row, op.Mem, fallthroughIp, arena, cpu, rowId);
                ulong observed = FindObservedMemValue(row, concreteAddr);
                int byteSize = Math.Max(1, bits / 8);

                bool isBytecode = vmLayout.IsBytecodeAddress(concreteAddr);
                if (!isBytecode && options.FoldAllConstantMemoryReads && !addrExpr.HasSymbolicInput)
                    isBytecode = true;

                // Virtualized branch detection: if bytecode address became symbolic, emit BranchEffect and concretize VIP/VKEY
                if (isBytecode && addrExpr.HasSymbolicInput)
                {
                    int baseIdx = op.Mem.Base is { IsGpr: true } b && op.Mem.Index == null ? b.BaseIdx : vipRegIdx;
                    ulong baseVal = baseIdx >= 0 ? X86InstructionCache.GetReg64(row, baseIdx) : 0;
                    ConcretizeControlFlow(addrExpr, concreteAddr, rowId, baseIdx, baseVal, arena, mem, cpu, state, recordedCondIds);
                }

                // On RMW instructions (e.g. xor [rsp], r9d), x64dbg trace rows store the POST-write value in row.Mem,
                // not the pre-write value — so skip observed-value verification on the pre-read when all bytes are in SSA!
                var val = mem.Read(arena, concreteAddr, addrExpr, byteSize, observed, rowId, isBytecode, seg,
                    out bool resync, out var writeDeps, verifyWithObserved: !isRmwRead);
                if (resync)
                    state.Verification.MemoryOracleResyncs++;
                if (writeDeps.Count > 0)
                {
                    if (!state.MemoryWriteDepsByRowId.TryGetValue(rowId, out var set))
                    {
                        set = new HashSet<int>();
                        state.MemoryWriteDepsByRowId[rowId] = set;
                    }
                    foreach (int wd in writeDeps) set.Add(wd);
                }
                return val;
            }

            void WriteOp(int idx, IrExpr val)
            {
                var op = ops[idx];
                if (op.Type == X86OperandType.Register && op.Reg.HasValue)
                {
                    cpu.WriteSlice(arena, op.Reg.Value, val, rowId);
                }
                else if (op.Type == X86OperandType.Memory)
                {
                    var (addrExpr, concreteAddr, _) = EvalMemAddress(row, op.Mem, fallthroughIp, arena, cpu, rowId);
                    int byteSize = Math.Max(1, op.ByteSize);
                    bool isStackFrame = IsStackOrVmFrameAddr(concreteAddr, state.InitialRsp, X86InstructionCache.GetReg64(row, 4));
                    mem.Write(arena, concreteAddr, addrExpr, val, byteSize, rowId, isStackFrame);
                }
            }

            // ==================== INSTRUCTIONS ====================

            switch (m)
            {
                case "nop" or "fnop" or "endbr64" or "endbr32" or "pause" or "lfence" or "mfence" or "sfence":
                    return FlagMask.None;

                case "clc": cpu.CF = arena.Const(0, 1, rowId); return FlagMask.None;
                case "stc": cpu.CF = arena.Const(1, 1, rowId); return FlagMask.None;
                case "cmc": cpu.CF = arena.Not(cpu.CF, rowId); return FlagMask.None;
                case "cld": cpu.DF = arena.Const(0, 1, rowId); return FlagMask.None;
                case "std": cpu.DF = arena.Const(1, 1, rowId); return FlagMask.None;

                case "mov" or "movabs":
                    WriteOp(0, ReadOp(1, Math.Max(1, ops[0].ByteSize * 8)));
                    return FlagMask.None;

                case "movzx":
                    WriteOp(0, arena.ZExt(ReadOp(1), ops[0].ByteSize * 8, rowId));
                    return FlagMask.None;

                case "movsx" or "movsxd":
                    WriteOp(0, arena.SExt(ReadOp(1), ops[0].ByteSize * 8, rowId));
                    return FlagMask.None;

                case "movbe":
                    WriteOp(0, arena.Bswap(ReadOp(1), rowId));
                    return FlagMask.None;

                case "lea":
                {
                    var (addrExpr, _, _) = EvalMemAddress(row, ops[1].Mem, fallthroughIp, arena, cpu, rowId);
                    int dstBits = ops[0].ByteSize * 8;
                    WriteOp(0, dstBits < 64 ? arena.Extract(addrExpr, 0, dstBits, rowId) : addrExpr);
                    return FlagMask.None;
                }

                case "xchg":
                {
                    var v0 = ReadOp(0);
                    var v1 = ReadOp(1);
                    WriteOp(0, v1);
                    WriteOp(1, v0);
                    return FlagMask.None;
                }

                case "cbw":
                    cpu.WriteSlice(arena, X86InstructionCache.RegSlices["ax"],
                        arena.SExt(cpu.ReadSlice(arena, X86InstructionCache.RegSlices["al"], rowId), 16, rowId), rowId);
                    return FlagMask.None;
                case "cwde":
                    cpu.WriteSlice(arena, X86InstructionCache.RegSlices["eax"],
                        arena.SExt(cpu.ReadSlice(arena, X86InstructionCache.RegSlices["ax"], rowId), 32, rowId), rowId);
                    return FlagMask.None;
                case "cdqe":
                    cpu.Gprs[0] = arena.SExt(arena.Extract(cpu.Gprs[0], 0, 32, rowId), 64, rowId);
                    return FlagMask.None;
                case "cwd":
                {
                    var ext = arena.SExt(arena.Extract(cpu.Gprs[0], 0, 16, rowId), 32, rowId);
                    cpu.WriteSlice(arena, X86InstructionCache.RegSlices["dx"], arena.Extract(ext, 16, 16, rowId), rowId);
                    return FlagMask.None;
                }
                case "cdq":
                {
                    var ext = arena.SExt(arena.Extract(cpu.Gprs[0], 0, 32, rowId), 64, rowId);
                    cpu.WriteSlice(arena, X86InstructionCache.RegSlices["edx"], arena.Extract(ext, 32, 32, rowId), rowId);
                    return FlagMask.None;
                }
                case "cqo":
                {
                    var sign = arena.Extract(cpu.Gprs[0], 63, 1, rowId);
                    cpu.Gprs[2] = arena.SExt(sign, 64, rowId);
                    return FlagMask.None;
                }

                case "push":
                {
                    int w = Math.Max(2, ops[0].ByteSize);
                    if (w == 4) w = 8; // 64-bit mode pushes 8 bytes for imm/reg unless 16-bit prefix
                    var val = ReadOp(0, w * 8);
                    var rspSlice = X86InstructionCache.RegSlices["rsp"];
                    var newRsp = arena.Sub(cpu.Gprs[4], arena.Const((ulong)w, 64, rowId), rowId);
                    cpu.WriteSlice(arena, rspSlice, newRsp, rowId);
                    ulong concreteNewRsp = newRsp.ConcreteValue;
                    mem.Write(arena, concreteNewRsp, newRsp, val, w, rowId, isStackOrVmFrame: true);
                    return FlagMask.None;
                }

                case "pop":
                {
                    int w = Math.Max(2, ops[0].ByteSize);
                    if (w == 4) w = 8;
                    ulong oldRspConcrete = cpu.Gprs[4].ConcreteValue;
                    var oldRspExpr = cpu.Gprs[4];
                    ulong observed = FindObservedMemValue(row, oldRspConcrete);
                    var popped = mem.Read(arena, oldRspConcrete, oldRspExpr, w, observed, rowId, false, null, out bool resync, out var writeDeps);
                    if (resync) state.Verification.MemoryOracleResyncs++;
                    RecordMemDeps(state, rowId, writeDeps);

                    cpu.Gprs[4] = arena.Add(oldRspExpr, arena.Const((ulong)w, 64, rowId), rowId);
                    // Note: pop [rsp + ...] evaluates effective address AFTER rsp increment!
                    WriteOp(0, popped);
                    return FlagMask.None;
                }

                case "pushfq" or "pushf":
                {
                    int w = m == "pushf" ? 2 : 8;
                    var flags = cpu.PackRflags(arena, rowId);
                    if (w == 2) flags = arena.Extract(flags, 0, 16, rowId);
                    var newRsp = arena.Sub(cpu.Gprs[4], arena.Const((ulong)w, 64, rowId), rowId);
                    cpu.Gprs[4] = newRsp;
                    ulong observedPushed = FindObservedMemValue(row, newRsp.ConcreteValue);
                    if (row.Mem.Count > 0 && ((observedPushed ^ flags.ConcreteValue) & 0x100UL) != 0)
                    {
                        if ((observedPushed & 0x100UL) != 0)
                            flags = arena.Or(flags, arena.Const(0x100UL, flags.Bits, rowId), rowId);
                        else
                            flags = arena.And(flags, arena.Const(~0x100UL & IrBitMath.Mask(flags.Bits), flags.Bits, rowId), rowId);
                    }
                    mem.Write(arena, newRsp.ConcreteValue, newRsp, flags, w, rowId, isStackOrVmFrame: true);
                    return FlagMask.None;
                }

                case "popfq" or "popf":
                {
                    int w = m == "popf" ? 2 : 8;
                    ulong oldRspConcrete = cpu.Gprs[4].ConcreteValue;
                    var oldRspExpr = cpu.Gprs[4];
                    ulong observed = FindObservedMemValue(row, oldRspConcrete);
                    var popped = mem.Read(arena, oldRspConcrete, oldRspExpr, w, observed, rowId, false, null, out bool resync, out var writeDeps);
                    if (resync) state.Verification.MemoryOracleResyncs++;
                    RecordMemDeps(state, rowId, writeDeps);

                    cpu.Gprs[4] = arena.Add(oldRspExpr, arena.Const((ulong)w, 64, rowId), rowId);
                    if (w == 8)
                        cpu.UnpackRflags(arena, popped, rowId);
                    else
                    {
                        var hi = arena.Extract(cpu.PackRflags(arena, rowId), 16, 48, rowId);
                        cpu.UnpackRflags(arena, arena.Concat(hi, popped, rowId), rowId);
                    }
                    // RF/VM/VIF/VIP bits in HiFlags can differ from pushed image on x86 popfq
                    return FlagMask.None;
                }

                case "lahf":
                {
                    var c1 = arena.Const(1, 1, rowId);
                    var c0 = arena.Const(0, 1, rowId);
                    var ah = arena.Concat(cpu.SF,
                             arena.Concat(cpu.ZF,
                             arena.Concat(c0,
                             arena.Concat(cpu.AF,
                             arena.Concat(c0,
                             arena.Concat(cpu.PF,
                             arena.Concat(c1, cpu.CF, rowId), rowId), rowId), rowId), rowId), rowId), rowId);
                    cpu.WriteSlice(arena, X86InstructionCache.RegSlices["ah"], ah, rowId);
                    return FlagMask.None;
                }

                case "sahf":
                {
                    var ah = cpu.ReadSlice(arena, X86InstructionCache.RegSlices["ah"], rowId);
                    cpu.CF = arena.Extract(ah, 0, 1, rowId);
                    cpu.PF = arena.Extract(ah, 2, 1, rowId);
                    cpu.AF = arena.Extract(ah, 4, 1, rowId);
                    cpu.ZF = arena.Extract(ah, 6, 1, rowId);
                    cpu.SF = arena.Extract(ah, 7, 1, rowId);
                    return FlagMask.None;
                }

                case "leave":
                {
                    cpu.Gprs[4] = cpu.Gprs[5]; // rsp = rbp
                    ulong oldRspConcrete = cpu.Gprs[4].ConcreteValue;
                    ulong observed = FindObservedMemValue(row, oldRspConcrete);
                    var popped = mem.Read(arena, oldRspConcrete, cpu.Gprs[4], 8, observed, rowId, false, null, out bool resync, out var writeDeps);
                    if (resync) state.Verification.MemoryOracleResyncs++;
                    RecordMemDeps(state, rowId, writeDeps);
                    cpu.Gprs[4] = arena.Add(cpu.Gprs[4], arena.Const(8, 64, rowId), rowId);
                    cpu.Gprs[5] = popped;
                    return FlagMask.None;
                }

                case "add":
                {
                    var a = ReadOp(0);
                    var b = ReadOp(1, a.Bits);
                    var res = arena.Add(a, b, rowId);
                    WriteOp(0, res);
                    SetAddFlags(arena, cpu, a, b, res, rowId);
                    return FlagMask.None;
                }

                case "adc":
                {
                    var a = ReadOp(0);
                    var b = ReadOp(1, a.Bits);
                    var cf = cpu.CF;
                    var sum1 = arena.Add(a, b, rowId);
                    var res = arena.Add(sum1, arena.ZExt(cf, a.Bits, rowId), rowId);
                    WriteOp(0, res);
                    SetAdcFlags(arena, cpu, a, b, cf, res, rowId);
                    return FlagMask.None;
                }

                case "xadd":
                {
                    var a = ReadOp(0);
                    var b = ReadOp(1);
                    var res = arena.Add(a, b, rowId);
                    WriteOp(1, a);
                    WriteOp(0, res);
                    SetAddFlags(arena, cpu, a, b, res, rowId);
                    return FlagMask.None;
                }

                case "sub" or "cmp":
                {
                    var a = ReadOp(0);
                    var b = ReadOp(1, a.Bits);
                    var res = arena.Sub(a, b, rowId);
                    if (m == "sub") WriteOp(0, res);
                    SetSubFlags(arena, cpu, a, b, res, rowId);
                    return FlagMask.None;
                }

                case "sbb":
                {
                    var a = ReadOp(0);
                    var b = ReadOp(1, a.Bits);
                    var cf = cpu.CF;
                    var diff1 = arena.Sub(a, b, rowId);
                    var res = arena.Sub(diff1, arena.ZExt(cf, a.Bits, rowId), rowId);
                    WriteOp(0, res);
                    SetSbbFlags(arena, cpu, a, b, cf, res, rowId);
                    return FlagMask.None;
                }

                case "inc":
                {
                    var a = ReadOp(0);
                    var one = arena.Const(1, a.Bits, rowId);
                    var res = arena.Add(a, one, rowId);
                    WriteOp(0, res);
                    var savedCf = cpu.CF;
                    SetAddFlags(arena, cpu, a, one, res, rowId);
                    cpu.CF = savedCf; // inc preserves CF
                    return FlagMask.None;
                }

                case "dec":
                {
                    var a = ReadOp(0);
                    var one = arena.Const(1, a.Bits, rowId);
                    var res = arena.Sub(a, one, rowId);
                    WriteOp(0, res);
                    var savedCf = cpu.CF;
                    SetSubFlags(arena, cpu, a, one, res, rowId);
                    cpu.CF = savedCf; // dec preserves CF
                    return FlagMask.None;
                }

                case "neg":
                {
                    var a = ReadOp(0);
                    var zero = arena.Const(0, a.Bits, rowId);
                    var res = arena.Neg(a, rowId);
                    WriteOp(0, res);
                    SetSubFlags(arena, cpu, zero, a, res, rowId);
                    return FlagMask.None;
                }

                case "not":
                    WriteOp(0, arena.Not(ReadOp(0), rowId));
                    return FlagMask.None;

                case "and" or "test":
                {
                    var a = ReadOp(0);
                    var b = ReadOp(1, a.Bits);
                    var res = arena.And(a, b, rowId);
                    if (m == "and") WriteOp(0, res);
                    SetLogicFlags(arena, cpu, res, rowId);
                    return FlagMask.AF;
                }

                case "or":
                {
                    var a = ReadOp(0);
                    var b = ReadOp(1, a.Bits);
                    var res = arena.Or(a, b, rowId);
                    WriteOp(0, res);
                    SetLogicFlags(arena, cpu, res, rowId);
                    return FlagMask.AF;
                }

                case "xor":
                {
                    var a = ReadOp(0);
                    var b = ReadOp(1, a.Bits);
                    var res = arena.Xor(a, b, rowId);
                    WriteOp(0, res);
                    SetLogicFlags(arena, cpu, res, rowId);
                    return FlagMask.AF;
                }

                case "bswap":
                {
                    var a = ReadOp(0);
                    WriteOp(0, arena.Bswap(a, rowId));
                    return FlagMask.None;
                }

                case "popcnt":
                {
                    var a = ReadOp(1);
                    var res = arena.Popcnt(a, rowId);
                    WriteOp(0, res);
                    cpu.CF = arena.Const(0, 1, rowId);
                    cpu.OF = arena.Const(0, 1, rowId);
                    cpu.SF = arena.Const(0, 1, rowId);
                    cpu.AF = arena.Const(0, 1, rowId);
                    cpu.PF = arena.Const(0, 1, rowId);
                    cpu.ZF = arena.Eq(a, arena.Const(0, a.Bits, rowId), rowId);
                    return FlagMask.None;
                }

                case "bsf" or "bsr":
                {
                    var src = ReadOp(1);
                    cpu.ZF = arena.Eq(src, arena.Const(0, src.Bits, rowId), rowId);
                    if (src.ConcreteValue == 0)
                    {
                        // Destination is architecturally undefined when src == 0; hardware preserves all 64 bits
                        if (ops[0].Type == X86OperandType.Register && ops[0].Reg is { IsGpr: true } bsfReg)
                        {
                            ulong actual64 = X86InstructionCache.GetReg64(nextRow, bsfReg.BaseIdx);
                            if (actual64 != cpu.Gprs[bsfReg.BaseIdx].ConcreteValue)
                                cpu.Gprs[bsfReg.BaseIdx] = arena.Opaque(m, 64, actual64, rowId, [src]);
                        }
                    }
                    else
                    {
                        WriteOp(0, m == "bsf" ? arena.Bsf(src, rowId) : arena.Bsr(src, rowId));
                    }
                    return FlagMask.CF | FlagMask.OF | FlagMask.SF | FlagMask.AF | FlagMask.PF;
                }

                case "bt" or "bts" or "btr" or "btc":
                {
                    var dst = ReadOp(0);
                    int w = dst.Bits;
                    var idxOp = ReadOp(1);
                    ulong concreteIdx = idxOp.ConcreteValue & (ulong)(w - 1);
                    IrExpr bitIdx = idxOp.IsConst
                        ? arena.Const(concreteIdx, w, rowId)
                        : arena.And(arena.ZExt(idxOp, w, rowId), arena.Const((ulong)(w - 1), w, rowId), rowId);

                    IrExpr bitVal = bitIdx.IsConst
                        ? arena.Extract(dst, (int)concreteIdx, 1, rowId)
                        : arena.Extract(arena.LShr(dst, bitIdx, rowId), 0, 1, rowId);
                    cpu.CF = bitVal;

                    if (m != "bt")
                    {
                        IrExpr maskBit = arena.Shl(arena.Const(1, w, rowId), bitIdx, rowId);
                        IrExpr newDst = m switch
                        {
                            "bts" => arena.Or(dst, maskBit, rowId),
                            "btr" => arena.And(dst, arena.Not(maskBit, rowId), rowId),
                            "btc" => arena.Xor(dst, maskBit, rowId),
                            _ => dst
                        };
                        WriteOp(0, newDst);
                    }
                    return FlagMask.OF | FlagMask.SF | FlagMask.AF | FlagMask.PF;
                }

                case "shl" or "sal" or "shr" or "sar":
                    return LiftShift(rowId, m, ReadOp, WriteOp, arena, cpu);

                case "rol" or "ror":
                    return LiftRotate(rowId, m, ReadOp, WriteOp, arena, cpu);

                case "rcl" or "rcr":
                    return LiftRotateCarry(rowId, nextRow, m, ops, ReadOp, WriteOp, arena, cpu);

                case "shld" or "shrd":
                    return LiftDoubleShift(rowId, nextRow, m, ops, ReadOp, WriteOp, arena, cpu);

                case "mul":
                {
                    var src = ReadOp(0);
                    int w = src.Bits;
                    if (w == 8)
                    {
                        var al = cpu.ReadSlice(arena, X86InstructionCache.RegSlices["al"], rowId);
                        var prod = arena.Mul(arena.ZExt(al, 16, rowId), arena.ZExt(src, 16, rowId), rowId);
                        cpu.WriteSlice(arena, X86InstructionCache.RegSlices["ax"], prod, rowId);
                        var hi = arena.Extract(prod, 8, 8, rowId);
                        var nz = arena.Ne(hi, arena.Const(0, 8, rowId), rowId);
                        cpu.CF = nz; cpu.OF = nz;
                    }
                    else
                    {
                        var a = arena.Extract(cpu.Gprs[0], 0, w, rowId);
                        var lo = arena.Mul(a, src, rowId);
                        var hi = arena.UMulHi(a, src, rowId);
                        WriteMulPair(arena, cpu, w, lo, hi, rowId);
                        var nz = arena.Ne(hi, arena.Const(0, w, rowId), rowId);
                        cpu.CF = nz; cpu.OF = nz;
                    }
                    return FlagMask.SF | FlagMask.ZF | FlagMask.AF | FlagMask.PF;
                }

                case "imul":
                {
                    if (ops.Length == 1)
                    {
                        var src = ReadOp(0);
                        int w = src.Bits;
                        if (w == 8)
                        {
                            var al = cpu.ReadSlice(arena, X86InstructionCache.RegSlices["al"], rowId);
                            var prod = arena.Mul(arena.SExt(al, 16, rowId), arena.SExt(src, 16, rowId), rowId);
                            cpu.WriteSlice(arena, X86InstructionCache.RegSlices["ax"], prod, rowId);
                            var sextLow = arena.SExt(arena.Extract(prod, 0, 8, rowId), 16, rowId);
                            var ov = arena.Ne(prod, sextLow, rowId);
                            cpu.CF = ov; cpu.OF = ov;
                        }
                        else
                        {
                            var a = arena.Extract(cpu.Gprs[0], 0, w, rowId);
                            var lo = arena.Mul(a, src, rowId);
                            var hi = arena.SMulHi(a, src, rowId);
                            WriteMulPair(arena, cpu, w, lo, hi, rowId);
                            var expectedHi = arena.SExt(arena.Extract(lo, w - 1, 1, rowId), w, rowId);
                            var ov = arena.Ne(hi, expectedHi, rowId);
                            cpu.CF = ov; cpu.OF = ov;
                        }
                    }
                    else
                    {
                        var a = ops.Length == 2 ? ReadOp(0) : ReadOp(1);
                        var b = ops.Length == 2 ? ReadOp(1, a.Bits) : ReadOp(2, a.Bits);
                        int w = a.Bits;
                        var lo = arena.Mul(a, b, rowId);
                        var hi = arena.SMulHi(a, b, rowId);
                        WriteOp(0, lo);
                        var expectedHi = arena.SExt(arena.Extract(lo, w - 1, 1, rowId), w, rowId);
                        var ov = arena.Ne(hi, expectedHi, rowId);
                        cpu.CF = ov; cpu.OF = ov;
                    }
                    return FlagMask.SF | FlagMask.ZF | FlagMask.AF | FlagMask.PF;
                }

                case "div" or "idiv":
                {
                    var divisor = ReadOp(0);
                    int w = divisor.Bits;
                    bool signed = m == "idiv";
                    if (w == 8)
                    {
                        var ax = cpu.ReadSlice(arena, X86InstructionCache.RegSlices["ax"], rowId);
                        ulong concQ = X86InstructionCache.GetReg64(nextRow, 0) & 0xFF;
                        ulong concR = (X86InstructionCache.GetReg64(nextRow, 0) >> 8) & 0xFF;
                        var q = signed ? arena.SDiv(ax, arena.SExt(divisor, 16, rowId), concQ, rowId) : arena.UDiv(ax, arena.ZExt(divisor, 16, rowId), concQ, rowId);
                        var rem = signed ? arena.SRem(ax, arena.SExt(divisor, 16, rowId), concR, rowId) : arena.URem(ax, arena.ZExt(divisor, 16, rowId), concR, rowId);
                        cpu.WriteSlice(arena, X86InstructionCache.RegSlices["al"], arena.Extract(q, 0, 8, rowId), rowId);
                        cpu.WriteSlice(arena, X86InstructionCache.RegSlices["ah"], arena.Extract(rem, 0, 8, rowId), rowId);
                    }
                    else
                    {
                        var lo = arena.Extract(cpu.Gprs[0], 0, w, rowId);
                        var hi = arena.Extract(cpu.Gprs[2], 0, w, rowId);
                        ulong concQ = X86InstructionCache.GetReg64(nextRow, 0) & IrBitMath.Mask(w);
                        ulong concR = X86InstructionCache.GetReg64(nextRow, 2) & IrBitMath.Mask(w);
                        IrExpr dividend = w < 64 ? arena.Concat(hi, lo, rowId) : lo;
                        IrExpr divOp = w < 64 ? (signed ? arena.SExt(divisor, w * 2, rowId) : arena.ZExt(divisor, w * 2, rowId)) : divisor;
                        var q = signed ? arena.SDiv(dividend, divOp, concQ, rowId) : arena.UDiv(dividend, divOp, concQ, rowId);
                        var rem = signed ? arena.SRem(dividend, divOp, concR, rowId) : arena.URem(dividend, divOp, concR, rowId);
                        WriteMulPair(arena, cpu, w, arena.Extract(q, 0, w, rowId), arena.Extract(rem, 0, w, rowId), rowId);
                    }
                    return FlagMask.AllArith;
                }

                case var s when s.StartsWith("set", StringComparison.Ordinal) && s.Length > 3:
                {
                    var cond = EvalConditionCode(arena, cpu, s[3..], rowId);
                    WriteOp(0, arena.ZExt(cond, 8, rowId));
                    return FlagMask.None;
                }

                case var cm when cm.StartsWith("cmov", StringComparison.Ordinal):
                {
                    var cond = EvalConditionCode(arena, cpu, cm[4..], rowId);
                    var dst = ReadOp(0);
                    var src = ReadOp(1);
                    WriteOp(0, arena.Select(cond, src, dst, rowId));
                    return FlagMask.None;
                }

                case "jmp":
                {
                    if (ops.Length > 0 && ops[0].Type != X86OperandType.Immediate)
                    {
                        var targetExpr = ReadOp(0);
                        if (targetExpr.HasSymbolicInput)
                        {
                            int jReg = ops[0].Type == X86OperandType.Register && ops[0].Reg is { IsGpr: true } jr ? jr.BaseIdx : -1;
                            ulong jVal = jReg >= 0 ? X86InstructionCache.GetReg64(row, jReg) : 0;
                            ConcretizeControlFlow(targetExpr, nextRow.Ip, rowId, jReg, jVal, arena, mem, cpu, state, recordedCondIds);
                        }
                    }
                    return FlagMask.None;
                }

                case var j when j.StartsWith('j') && j != "jmp":
                {
                    var cond = EvalJcc(arena, cpu, j, rowId);
                    ulong targetIp = ops.Length > 0 && ops[0].Type == X86OperandType.Immediate
                        ? unchecked((ulong)ops[0].Immediate)
                        : nextRow.Ip;
                    bool taken = nextRow.Ip == targetIp && targetIp != fallthroughIp;
                    if (j is "jrcxz" or "jecxz" or "jcxz")
                        taken = nextRow.Ip == targetIp;

                    if (cond.HasSymbolicInput && !IsInternalVmStackCheck(cond))
                    {
                        state.Branches.Add(new BranchEffect
                        {
                            Condition = cond,
                            Taken = taken,
                            TargetIp = targetIp,
                            FallthroughIp = fallthroughIp,
                            OriginRowId = rowId,
                            IsVirtualBranch = false
                        });
                    }
                    return FlagMask.None;
                }

                case "call":
                {
                    var retExpr = arena.Const(fallthroughIp, 64, rowId);
                    ulong targetIp = ops.Length > 0 && ops[0].Type == X86OperandType.Immediate
                        ? unchecked((ulong)ops[0].Immediate)
                        : ReadOp(0).ConcreteValue;

                    bool steppedOver = nextRow.Ip != targetIp;
                    if (steppedOver)
                    {
                        // External API / stepped-over call: capture ABI arguments and symbolize changed registers
                        var callEff = new ExternalCallEffect
                        {
                            CallSiteIp = row.Ip,
                            TargetIp = targetIp,
                            OriginRowId = rowId,
                            IsSyscall = false
                        };

                        int[] abiArgs = [1, 2, 8, 9]; // rcx, rdx, r8, r9
                        foreach (int argIdx in abiArgs)
                        {
                            callEff.Args.Add((X86InstructionCache.Gpr64Names[argIdx], cpu.Gprs[argIdx]));
                        }

                        ulong curRsp = X86InstructionCache.GetReg64(row, 4);
                        ulong nextRsp = X86InstructionCache.GetReg64(nextRow, 4);
                        if (nextRsp != curRsp)
                        {
                            ulong delta = unchecked(nextRsp - curRsp);
                            cpu.Gprs[4] = Math.Abs(unchecked((long)delta)) <= 0x100000
                                ? arena.Add(cpu.Gprs[4], arena.Const(delta, 64, rowId), rowId)
                                : arena.Opaque("call_rsp", 64, nextRsp, rowId, [cpu.Gprs[4]]);
                        }

                        var argExprs = callEff.Args.Select(a => a.Value).ToArray();
                        for (int r = 0; r < 16; r++)
                        {
                            if (r == 4) continue; // rsp preserved across call step-over
                            ulong oldVal = X86InstructionCache.GetReg64(row, r);
                            ulong newVal = X86InstructionCache.GetReg64(nextRow, r);
                            if (oldVal != newVal || r == 0)
                            {
                                string cName = $"call_0x{targetIp:X}_{X86InstructionCache.Gpr64Names[r]}";
                                var resExpr = arena.CallResult(cName, 64, newVal, rowId, argExprs);
                                cpu.Gprs[r] = resExpr;
                                callEff.ModifiedOutputs.Add((r, X86InstructionCache.Gpr64Names[r], resExpr));
                            }
                        }

                        state.ExternalCalls.Add(callEff);
                        return FlagMask.AllArith;
                    }
                    else
                    {
                        // Internal traced call: push return address onto stack & callStack
                        var newRsp = arena.Sub(cpu.Gprs[4], arena.Const(8, 64, rowId), rowId);
                        cpu.Gprs[4] = newRsp;
                        mem.Write(arena, newRsp.ConcreteValue, newRsp, retExpr, 8, rowId, isStackOrVmFrame: true);
                        callStack.Push(fallthroughIp);
                        return FlagMask.None;
                    }
                }

                case "ret" or "retn":
                {
                    ulong oldRspConcrete = cpu.Gprs[4].ConcreteValue;
                    ulong observed = FindObservedMemValue(row, oldRspConcrete);
                    var retTarget = mem.Read(arena, oldRspConcrete, cpu.Gprs[4], 8, observed, rowId, false, null, out bool resync, out var writeDeps);
                    if (resync) state.Verification.MemoryOracleResyncs++;
                    RecordMemDeps(state, rowId, writeDeps);

                    int immBytes = ops.Length > 0 && ops[0].Type == X86OperandType.Immediate ? (int)ops[0].Immediate : 0;
                    cpu.Gprs[4] = arena.Add(cpu.Gprs[4], arena.Const((ulong)(8 + immBytes), 64, rowId), rowId);

                    if (callStack.Count > 0 && callStack.Peek() == nextRow.Ip)
                    {
                        callStack.Pop();
                    }
                    else if (retTarget.HasSymbolicInput)
                    {
                        // Trampoline ret with symbolic target -> virtual branch / dispatcher exit
                        ConcretizeControlFlow(retTarget, nextRow.Ip, rowId, -1, 0, arena, mem, cpu, state, recordedCondIds);
                    }
                    return FlagMask.None;
                }

                case "syscall" or "sysenter":
                {
                    var callEff = new ExternalCallEffect
                    {
                        CallSiteIp = row.Ip,
                        TargetIp = 0,
                        OriginRowId = rowId,
                        IsSyscall = true
                    };
                    int[] sysArgs = [0, 10, 2, 8, 9];
                    foreach (int argIdx in sysArgs)
                        callEff.Args.Add((X86InstructionCache.Gpr64Names[argIdx], cpu.Gprs[argIdx]));

                    var argExprs = callEff.Args.Select(a => a.Value).ToArray();
                    for (int r = 0; r < 16; r++)
                    {
                        ulong oldVal = X86InstructionCache.GetReg64(row, r);
                        ulong newVal = X86InstructionCache.GetReg64(nextRow, r);
                        if (oldVal != newVal || r == 0)
                        {
                            var resExpr = arena.CallResult($"syscall_{X86InstructionCache.Gpr64Names[r]}", 64, newVal, rowId, argExprs);
                            cpu.Gprs[r] = resExpr;
                            callEff.ModifiedOutputs.Add((r, X86InstructionCache.Gpr64Names[r], resExpr));
                        }
                    }
                    state.ExternalCalls.Add(callEff);
                    return FlagMask.AllArith;
                }

                case "lodsb" or "lodsw" or "lodsd" or "lodsq":
                {
                    int w = m[^1] switch { 'b' => 1, 'w' => 2, 'd' => 4, _ => 8 };
                    ulong addr = cpu.Gprs[6].ConcreteValue;
                    ulong obs = FindObservedMemValue(row, addr);
                    bool isBc = vmLayout.IsBytecodeAddress(addr);
                    var loaded = mem.Read(arena, addr, cpu.Gprs[6], w, obs, rowId, isBc, null, out bool resync, out var writeDeps);
                    if (resync) state.Verification.MemoryOracleResyncs++;
                    RecordMemDeps(state, rowId, writeDeps);

                    string dstReg = w switch { 1 => "al", 2 => "ax", 4 => "eax", _ => "rax" };
                    cpu.WriteSlice(arena, X86InstructionCache.RegSlices[dstReg], loaded, rowId);
                    IrExpr step = arena.Const((ulong)w, 64, rowId);
                    cpu.Gprs[6] = cpu.DF.ConcreteValue == 0
                        ? arena.Add(cpu.Gprs[6], step, rowId)
                        : arena.Sub(cpu.Gprs[6], step, rowId);
                    return FlagMask.None;
                }

                default:
                {
                    // Fallback for any unhandled exotic instruction (SIMD, x87, etc.): sync changed GPRs & flags via Opaque
                    for (int r = 0; r < 16; r++)
                    {
                        ulong oldVal = X86InstructionCache.GetReg64(row, r);
                        ulong newVal = X86InstructionCache.GetReg64(nextRow, r);
                        if (oldVal != newVal)
                            cpu.Gprs[r] = arena.Opaque(m, 64, newVal, rowId, [cpu.Gprs[r]]);
                    }
                    return FlagMask.AllArith;
                }
            }
        }

        private static FlagMask LiftShift(
            int rowId,
            string m,
            Func<int, int, IrExpr> ReadOp,
            Action<int, IrExpr> WriteOp,
            IrArena arena,
            CpuState cpu)
        {
            var a = ReadOp(0, 0);
            int w = a.Bits;
            var rawCnt = ReadOp(1, 0);
            int cntMask = w == 64 ? 0x3F : 0x1F;
            ulong effConcrete = rawCnt.ConcreteValue & (ulong)cntMask;

            if (effConcrete == 0 && rawCnt.IsConst)
            {
                if (w == 32) WriteOp(0, a); // 32-bit dest still zero-extends to 64-bit
                return FlagMask.None; // Count 0 leaves flags untouched!
            }

            IrExpr shiftExpr = rawCnt.IsConst
                ? arena.Const(effConcrete, w, rowId)
                : arena.And(arena.ZExt(rawCnt, w, rowId), arena.Const((ulong)cntMask, w, rowId), rowId);

            if (effConcrete == 0)
            {
                if (w == 32) WriteOp(0, a);
                return FlagMask.None;
            }

            IrExpr res = m switch
            {
                "shl" or "sal" => arena.Shl(a, shiftExpr, rowId),
                "shr" => arena.LShr(a, shiftExpr, rowId),
                "sar" => arena.AShr(a, shiftExpr, rowId),
                _ => a
            };
            WriteOp(0, res);

            // Flags
            cpu.ZF = arena.Eq(res, arena.Const(0, w, rowId), rowId);
            cpu.SF = arena.Extract(res, w - 1, 1, rowId);
            cpu.PF = arena.Parity(res, rowId);

            FlagMask undef = FlagMask.AF;
            if (effConcrete <= (ulong)w)
            {
                if (m is "shl" or "sal")
                {
                    cpu.CF = shiftExpr.IsConst
                        ? arena.Extract(a, w - (int)effConcrete, 1, rowId)
                        : arena.Extract(arena.LShr(a, arena.Sub(arena.Const((ulong)w, w, rowId), shiftExpr, rowId), rowId), 0, 1, rowId);
                    if (effConcrete == 1)
                        cpu.OF = arena.Xor(arena.Extract(res, w - 1, 1, rowId), cpu.CF, rowId);
                    else
                        undef |= FlagMask.OF;
                }
                else if (m == "shr")
                {
                    cpu.CF = shiftExpr.IsConst
                        ? arena.Extract(a, (int)effConcrete - 1, 1, rowId)
                        : arena.Extract(arena.LShr(a, arena.Sub(shiftExpr, arena.Const(1, w, rowId), rowId), rowId), 0, 1, rowId);
                    if (effConcrete == 1)
                        cpu.OF = arena.Extract(a, w - 1, 1, rowId);
                    else
                        undef |= FlagMask.OF;
                }
                else // sar
                {
                    cpu.CF = shiftExpr.IsConst
                        ? arena.Extract(a, (int)effConcrete - 1, 1, rowId)
                        : arena.Extract(arena.AShr(a, arena.Sub(shiftExpr, arena.Const(1, w, rowId), rowId), rowId), 0, 1, rowId);
                    if (effConcrete == 1)
                        cpu.OF = arena.Const(0, 1, rowId);
                    else
                        undef |= FlagMask.OF;
                }
            }
            else
            {
                if (m == "sar")
                {
                    cpu.CF = arena.Extract(a, w - 1, 1, rowId);
                }
                else
                {
                    undef |= FlagMask.CF;
                }
                undef |= FlagMask.OF;
            }

            return undef;
        }

        private static FlagMask LiftRotate(
            int rowId,
            string m,
            Func<int, int, IrExpr> ReadOp,
            Action<int, IrExpr> WriteOp,
            IrArena arena,
            CpuState cpu)
        {
            var a = ReadOp(0, 0);
            int w = a.Bits;
            var rawCnt = ReadOp(1, 0);
            int cntMask = w == 64 ? 0x3F : 0x1F;
            ulong rawMasked = rawCnt.ConcreteValue & (ulong)cntMask;

            if (rawMasked == 0)
            {
                if (w == 32) WriteOp(0, a); // 32-bit dest still zero-extends to 64-bit
                return FlagMask.None;
            }

            ulong rotAmt = rawMasked % (ulong)w;
            IrExpr res;
            if (rawCnt.IsConst)
            {
                var amtExpr = arena.Const(rotAmt, w, rowId);
                res = m == "rol" ? arena.Rol(a, amtExpr, rowId) : arena.Ror(a, amtExpr, rowId);
            }
            else
            {
                var maskedExpr = arena.And(arena.ZExt(rawCnt, w, rowId), arena.Const((ulong)cntMask, w, rowId), rowId);
                res = m == "rol" ? arena.Rol(a, maskedExpr, rowId) : arena.Ror(a, maskedExpr, rowId);
            }

            WriteOp(0, res);

            // Note: when rotAmt == 0 (e.g., rol al, 8), CF is STILL set on x86!
            if (m == "rol")
            {
                cpu.CF = arena.Extract(res, 0, 1, rowId);
                if (rawMasked == 1)
                    cpu.OF = arena.Xor(arena.Extract(res, w - 1, 1, rowId), cpu.CF, rowId);
                else
                    return FlagMask.OF;
            }
            else
            {
                cpu.CF = arena.Extract(res, w - 1, 1, rowId);
                if (rawMasked == 1)
                    cpu.OF = arena.Xor(arena.Extract(res, w - 1, 1, rowId), arena.Extract(res, w - 2, 1, rowId), rowId);
                else
                    return FlagMask.OF;
            }

            return FlagMask.None;
        }

        private static FlagMask LiftRotateCarry(
            int rowId,
            TraceRow nextRow,
            string m,
            DecodedOperand[] ops,
            Func<int, int, IrExpr> ReadOp,
            Action<int, IrExpr> WriteOp,
            IrArena arena,
            CpuState cpu)
        {
            var a = ReadOp(0, 0);
            int w = a.Bits;
            var rawCnt = ReadOp(1, 0);
            int cntMask = w == 64 ? 0x3F : 0x1F;
            ulong rawMasked = rawCnt.ConcreteValue & (ulong)cntMask;

            if (rawMasked == 0)
            {
                if (w == 32) WriteOp(0, a); // 32-bit dest still zero-extends to 64-bit
                return FlagMask.None;
            }

            ulong mod = (ulong)(w + 1);
            ulong eff = rawMasked % mod;
            if (eff == 0)
            {
                if (w == 32) WriteOp(0, a);
                return rawMasked == 1 ? FlagMask.None : FlagMask.OF;
            }

            if (!rawCnt.IsConst)
            {
                // Symbolic rotate-through-carry count: track conservatively via Opaque
                if (ops[0].Type == X86OperandType.Register && ops[0].Reg is { } rcReg)
                {
                    ulong actual = ExtractConcreteFromRow(nextRow, rcReg);
                    WriteOp(0, arena.Opaque(m, w, actual, rowId, [a, rawCnt, cpu.CF]));
                }
                return FlagMask.CF | FlagMask.OF;
            }

            int e = (int)eff;
            IrExpr cf = cpu.CF;
            IrExpr cfExt = arena.ZExt(cf, w, rowId);
            IrExpr res;
            IrExpr newCf;

            if (m == "rcl")
            {
                newCf = arena.Extract(a, w - e, 1, rowId);
                IrExpr part1 = e < w ? arena.Shl(a, arena.Const((ulong)e, w, rowId), rowId) : arena.Const(0, w, rowId);
                IrExpr part2 = arena.Shl(cfExt, arena.Const((ulong)(e - 1), w, rowId), rowId);
                IrExpr part3 = e > 1 ? arena.LShr(a, arena.Const((ulong)(w + 1 - e), w, rowId), rowId) : arena.Const(0, w, rowId);
                res = arena.Or(arena.Or(part1, part2, rowId), part3, rowId);
                WriteOp(0, res);
                cpu.CF = newCf;
                if (rawMasked == 1)
                    cpu.OF = arena.Xor(arena.Extract(res, w - 1, 1, rowId), newCf, rowId);
                else
                    return FlagMask.OF;
            }
            else // rcr
            {
                newCf = arena.Extract(a, e - 1, 1, rowId);
                IrExpr part1 = e < w ? arena.LShr(a, arena.Const((ulong)e, w, rowId), rowId) : arena.Const(0, w, rowId);
                IrExpr part2 = arena.Shl(cfExt, arena.Const((ulong)(w - e), w, rowId), rowId);
                IrExpr part3 = e > 1 ? arena.Shl(a, arena.Const((ulong)(w + 1 - e), w, rowId), rowId) : arena.Const(0, w, rowId);
                res = arena.Or(arena.Or(part1, part2, rowId), part3, rowId);
                WriteOp(0, res);
                cpu.CF = newCf;
                if (rawMasked == 1)
                    cpu.OF = arena.Xor(arena.Extract(res, w - 1, 1, rowId), arena.Extract(res, w - 2, 1, rowId), rowId);
                else
                    return FlagMask.OF;
            }

            return FlagMask.None;
        }

        private static FlagMask LiftDoubleShift(
            int rowId,
            TraceRow nextRow,
            string m,
            DecodedOperand[] ops,
            Func<int, int, IrExpr> ReadOp,
            Action<int, IrExpr> WriteOp,
            IrArena arena,
            CpuState cpu)
        {
            var dst = ReadOp(0, 0);
            var src = ReadOp(1, 0);
            var rawCnt = ReadOp(2, 0);
            int w = dst.Bits;
            int cntMask = w == 64 ? 0x3F : 0x1F;
            ulong eff = rawCnt.ConcreteValue & (ulong)cntMask;

            if (eff == 0)
            {
                if (w == 32) WriteOp(0, dst);
                return FlagMask.None;
            }

            if (eff > (ulong)w || !rawCnt.IsConst)
            {
                // Architecturally undefined if count > w (e.g., shld r16, r16, 28) -> sync from oracle
                if (ops[0].Type == X86OperandType.Register && ops[0].Reg is { } dsReg)
                {
                    ulong actual = ExtractConcreteFromRow(nextRow, dsReg);
                    WriteOp(0, arena.Opaque(m, w, actual, rowId, [dst, src, rawCnt]));
                }
                return FlagMask.AllArith;
            }

            int k = (int)eff;
            IrExpr res;
            if (m == "shld")
            {
                cpu.CF = arena.Extract(dst, w - k, 1, rowId);
                res = k == w
                    ? src
                    : arena.Or(arena.Shl(dst, arena.Const((ulong)k, w, rowId), rowId),
                               arena.LShr(src, arena.Const((ulong)(w - k), w, rowId), rowId), rowId);
                WriteOp(0, res);
                cpu.ZF = arena.Eq(res, arena.Const(0, w, rowId), rowId);
                cpu.SF = arena.Extract(res, w - 1, 1, rowId);
                cpu.PF = arena.Parity(res, rowId);
                if (k == 1)
                    cpu.OF = arena.Xor(arena.Extract(res, w - 1, 1, rowId), cpu.CF, rowId);
                return k == 1 ? FlagMask.AF : (FlagMask.AF | FlagMask.OF);
            }
            else // shrd
            {
                cpu.CF = arena.Extract(dst, k - 1, 1, rowId);
                res = k == w
                    ? src
                    : arena.Or(arena.LShr(dst, arena.Const((ulong)k, w, rowId), rowId),
                               arena.Shl(src, arena.Const((ulong)(w - k), w, rowId), rowId), rowId);
                WriteOp(0, res);
                cpu.ZF = arena.Eq(res, arena.Const(0, w, rowId), rowId);
                cpu.SF = arena.Extract(res, w - 1, 1, rowId);
                cpu.PF = arena.Parity(res, rowId);
                if (k == 1)
                    cpu.OF = arena.Xor(arena.Extract(dst, w - 1, 1, rowId), arena.Extract(res, w - 1, 1, rowId), rowId);
                return k == 1 ? FlagMask.AF : (FlagMask.AF | FlagMask.OF);
            }
        }

        private static void WriteMulPair(IrArena arena, CpuState cpu, int w, IrExpr lo, IrExpr hi, int rowId)
        {
            if (w == 16)
            {
                cpu.WriteSlice(arena, X86InstructionCache.RegSlices["ax"], lo, rowId);
                cpu.WriteSlice(arena, X86InstructionCache.RegSlices["dx"], hi, rowId);
            }
            else if (w == 32)
            {
                cpu.Gprs[0] = arena.ZExt(lo, 64, rowId);
                cpu.Gprs[2] = arena.ZExt(hi, 64, rowId);
            }
            else
            {
                cpu.Gprs[0] = lo;
                cpu.Gprs[2] = hi;
            }
        }

        private static void SetAddFlags(IrArena arena, CpuState cpu, IrExpr a, IrExpr b, IrExpr res, int rowId)
        {
            int w = a.Bits;
            cpu.CF = arena.Ult(res, a, rowId);
            cpu.ZF = arena.Eq(res, arena.Const(0, w, rowId), rowId);
            cpu.SF = arena.Extract(res, w - 1, 1, rowId);
            cpu.PF = arena.Parity(res, rowId);
            cpu.OF = arena.Extract(arena.And(arena.Xor(res, a, rowId), arena.Xor(res, b, rowId), rowId), w - 1, 1, rowId);
            cpu.AF = w >= 8
                ? arena.Extract(arena.Xor(arena.Xor(a, b, rowId), res, rowId), 4, 1, rowId)
                : arena.Const(0, 1, rowId);
        }

        private static void SetAdcFlags(IrArena arena, CpuState cpu, IrExpr a, IrExpr b, IrExpr cfIn, IrExpr res, int rowId)
        {
            int w = a.Bits;
            cpu.CF = arena.Select(cfIn, arena.Ule(res, a, rowId), arena.Ult(res, a, rowId), rowId);
            cpu.ZF = arena.Eq(res, arena.Const(0, w, rowId), rowId);
            cpu.SF = arena.Extract(res, w - 1, 1, rowId);
            cpu.PF = arena.Parity(res, rowId);
            cpu.OF = arena.Extract(arena.And(arena.Xor(res, a, rowId), arena.Xor(res, b, rowId), rowId), w - 1, 1, rowId);
            cpu.AF = w >= 8
                ? arena.Extract(arena.Xor(arena.Xor(a, b, rowId), res, rowId), 4, 1, rowId)
                : arena.Const(0, 1, rowId);
        }

        private static void SetSubFlags(IrArena arena, CpuState cpu, IrExpr a, IrExpr b, IrExpr res, int rowId)
        {
            int w = a.Bits;
            cpu.CF = arena.Ult(a, b, rowId);
            cpu.ZF = arena.Eq(a, b, rowId);
            cpu.SF = arena.Extract(res, w - 1, 1, rowId);
            cpu.PF = arena.Parity(res, rowId);
            cpu.OF = arena.Extract(arena.And(arena.Xor(a, b, rowId), arena.Xor(a, res, rowId), rowId), w - 1, 1, rowId);
            cpu.AF = w >= 8
                ? arena.Extract(arena.Xor(arena.Xor(a, b, rowId), res, rowId), 4, 1, rowId)
                : arena.Const(0, 1, rowId);
        }

        private static void SetSbbFlags(IrArena arena, CpuState cpu, IrExpr a, IrExpr b, IrExpr cfIn, IrExpr res, int rowId)
        {
            int w = a.Bits;
            cpu.CF = arena.Select(cfIn, arena.Ule(a, b, rowId), arena.Ult(a, b, rowId), rowId);
            cpu.ZF = arena.Eq(res, arena.Const(0, w, rowId), rowId);
            cpu.SF = arena.Extract(res, w - 1, 1, rowId);
            cpu.PF = arena.Parity(res, rowId);
            cpu.OF = arena.Extract(arena.And(arena.Xor(a, b, rowId), arena.Xor(a, res, rowId), rowId), w - 1, 1, rowId);
            cpu.AF = w >= 8
                ? arena.Extract(arena.Xor(arena.Xor(a, b, rowId), res, rowId), 4, 1, rowId)
                : arena.Const(0, 1, rowId);
        }

        private static void SetLogicFlags(IrArena arena, CpuState cpu, IrExpr res, int rowId)
        {
            int w = res.Bits;
            cpu.CF = arena.Const(0, 1, rowId);
            cpu.OF = arena.Const(0, 1, rowId);
            cpu.ZF = arena.Eq(res, arena.Const(0, w, rowId), rowId);
            cpu.SF = arena.Extract(res, w - 1, 1, rowId);
            cpu.PF = arena.Parity(res, rowId);
        }

        private static IrExpr EvalJcc(IrArena arena, CpuState cpu, string jcc, int rowId)
        {
            if (jcc == "jrcxz") return arena.Eq(cpu.Gprs[1], arena.Const(0, 64, rowId), rowId);
            if (jcc == "jecxz") return arena.Eq(arena.Extract(cpu.Gprs[1], 0, 32, rowId), arena.Const(0, 32, rowId), rowId);
            if (jcc == "jcxz") return arena.Eq(arena.Extract(cpu.Gprs[1], 0, 16, rowId), arena.Const(0, 16, rowId), rowId);
            if (jcc.Length > 1 && jcc[0] == 'j')
                return EvalConditionCode(arena, cpu, jcc[1..], rowId);
            return arena.Const(0, 1, rowId);
        }

        private static IrExpr EvalConditionCode(IrArena arena, CpuState cpu, string cc, int rowId)
        {
            return cc switch
            {
                "o" => cpu.OF,
                "no" => arena.Not(cpu.OF, rowId),
                "b" or "c" or "nae" => cpu.CF,
                "ae" or "nb" or "nc" => arena.Not(cpu.CF, rowId),
                "e" or "z" => cpu.ZF,
                "ne" or "nz" => arena.Not(cpu.ZF, rowId),
                "be" or "na" => arena.Or(cpu.CF, cpu.ZF, rowId),
                "a" or "nbe" => arena.And(arena.Not(cpu.CF, rowId), arena.Not(cpu.ZF, rowId), rowId),
                "s" => cpu.SF,
                "ns" => arena.Not(cpu.SF, rowId),
                "p" or "pe" => cpu.PF,
                "np" or "po" => arena.Not(cpu.PF, rowId),
                "l" or "nge" => arena.Xor(cpu.SF, cpu.OF, rowId),
                "ge" or "nl" => arena.Not(arena.Xor(cpu.SF, cpu.OF, rowId), rowId),
                "le" or "ng" => arena.Or(arena.Xor(cpu.SF, cpu.OF, rowId), cpu.ZF, rowId),
                "g" or "nle" => arena.And(arena.Not(arena.Xor(cpu.SF, cpu.OF, rowId), rowId), arena.Not(cpu.ZF, rowId), rowId),
                _ => arena.Const(0, 1, rowId)
            };
        }

        private static (IrExpr Expr, ulong ConcreteAddr, string? Segment) EvalMemAddress(
            TraceRow row,
            DecodedMemOperand mem,
            ulong ripNext,
            IrArena arena,
            CpuState cpu,
            int rowId)
        {
            // FS/GS have non-zero segment bases; obtain concrete linear address from row.Mem
            if (mem.Segment is "fs" or "gs")
            {
                ulong conc = row.Mem.Count > 0 ? row.Mem[0].Address : 0;
                return (arena.Const(conc, 64, rowId), conc, mem.Segment);
            }

            IrExpr? addrExpr = null;
            if (mem.Base.HasValue)
            {
                if (mem.Base.Value.IsRip)
                    addrExpr = arena.Const(ripNext, 64, rowId);
                else if (mem.Base.Value.IsGpr)
                    addrExpr = cpu.ReadSlice(arena, mem.Base.Value, rowId);

                if (addrExpr != null && addrExpr.Bits < 64)
                    addrExpr = arena.ZExt(addrExpr, 64, rowId);
            }

            if (mem.Index.HasValue && mem.Index.Value.IsGpr)
            {
                var idxExpr = cpu.ReadSlice(arena, mem.Index.Value, rowId);
                if (idxExpr.Bits < 64) idxExpr = arena.ZExt(idxExpr, 64, rowId);
                if (mem.Scale > 1)
                    idxExpr = arena.Mul(idxExpr, arena.Const((ulong)mem.Scale, 64, rowId), rowId);

                addrExpr = addrExpr == null ? idxExpr : arena.Add(addrExpr, idxExpr, rowId);
            }

            if (mem.Displacement != 0 || addrExpr == null)
            {
                var disp = arena.Const(unchecked((ulong)mem.Displacement), 64, rowId);
                addrExpr = addrExpr == null ? disp : arena.Add(addrExpr, disp, rowId);
            }

            return (addrExpr, addrExpr.ConcreteValue, mem.Segment);
        }

        private static ulong FindObservedMemValue(TraceRow row, ulong concreteAddr)
        {
            for (int i = 0; i < row.Mem.Count; i++)
            {
                if (row.Mem[i].Address == concreteAddr)
                    return row.Mem[i].Value;
            }
            return row.Mem.Count > 0 ? row.Mem[0].Value : 0;
        }

        private static bool IsStackOrVmFrameAddr(ulong addr, ulong initRsp, ulong curRsp)
        {
            long d1 = unchecked((long)(addr - initRsp));
            long d2 = unchecked((long)(addr - curRsp));
            return (d1 <= 0x200 && d1 >= -0x200000) || (d2 <= 0x200 && d2 >= -0x200000);
        }

        private static bool IsInternalVmStackCheck(IrExpr cond)
        {
            // Detect VM stack overflow/bounds checks comparing two SymReg(rsp) pointers
            var syms = new HashSet<string>();
            CollectSymRegs(cond, syms, new HashSet<int>());
            return syms.Count == 1 && syms.Contains("rsp");
        }

        private static void CollectSymRegs(IrExpr e, HashSet<string> syms, HashSet<int> visited)
        {
            if (!visited.Add(e.Id)) return;
            if (e.Op == IrOp.SymReg && e.Name != null) { syms.Add(e.Name); return; }
            if (e.Op is IrOp.Load or IrOp.CallResult or IrOp.Opaque) { syms.Add(e.Op.ToString()); return; }
            if (e.A != null) CollectSymRegs(e.A, syms, visited);
            if (e.B != null) CollectSymRegs(e.B, syms, visited);
            if (e.C != null) CollectSymRegs(e.C, syms, visited);
        }

        private static void RecordMemDeps(LiftedTraceState state, int rowId, List<int> writeDeps)
        {
            if (writeDeps.Count == 0) return;
            if (!state.MemoryWriteDepsByRowId.TryGetValue(rowId, out var set))
            {
                set = new HashSet<int>();
                state.MemoryWriteDepsByRowId[rowId] = set;
            }
            foreach (int wd in writeDeps) set.Add(wd);
        }

        private static ulong ExtractConcreteFromRow(TraceRow row, RegSlice slice)
        {
            ulong full = X86InstructionCache.GetReg64(row, slice.BaseIdx);
            return (full >> slice.BitOffset) & IrBitMath.Mask(slice.BitWidth);
        }

        private static void VerifyAndSyncOracle(
            TraceRow row,
            TraceRow nextRow,
            string mnemonic,
            IrArena arena,
            CpuState cpu,
            FlagMask undefinedFlags,
            OracleVerificationReport report)
        {
            // 1. Verify all 16 GPRs
            for (int r = 0; r < 16; r++)
            {
                ulong actual = X86InstructionCache.GetReg64(nextRow, r);
                ulong symConc = cpu.Gprs[r].ConcreteValue;
                if (actual != symConc)
                {
                    report.OracleMismatches++;
                    if (report.Mismatches.Count < 100)
                    {
                        report.Mismatches.Add(new OracleMismatch
                        {
                            RowId = row.Id,
                            Ip = row.Ip,
                            Disasm = row.Disasm,
                            TargetName = X86InstructionCache.Gpr64Names[r],
                            ExpectedConcrete = actual,
                            ActualSymbolicConcrete = symConc
                        });
                    }
                    // Resync so subsequent instructions remain accurate
                    cpu.Gprs[r] = arena.Opaque($"resync_{mnemonic}_{X86InstructionCache.Gpr64Names[r]}", 64, actual, row.Id, [cpu.Gprs[r]]);
                }
            }

            // 2. Verify defined RFLAGS bits & sync undefined RFLAGS bits from nextRow
            ulong actualFlags = X86InstructionCache.GetReg64(nextRow, 17);
            CheckOrSyncFlag(ref cpu.CF, FlagMask.CF, 0, "CF");
            CheckOrSyncFlag(ref cpu.PF, FlagMask.PF, 2, "PF");
            CheckOrSyncFlag(ref cpu.AF, FlagMask.AF, 4, "AF");
            CheckOrSyncFlag(ref cpu.ZF, FlagMask.ZF, 6, "ZF");
            CheckOrSyncFlag(ref cpu.SF, FlagMask.SF, 7, "SF");
            CheckOrSyncFlag(ref cpu.DF, FlagMask.DF, 10, "DF");
            CheckOrSyncFlag(ref cpu.OF, FlagMask.OF, 11, "OF");

            void CheckOrSyncFlag(ref IrExpr flagExpr, FlagMask maskBit, int bitPos, string fName)
            {
                ulong actualBit = (actualFlags >> bitPos) & 1UL;
                if ((undefinedFlags & maskBit) != 0)
                {
                    if (flagExpr.ConcreteValue != actualBit)
                        flagExpr = arena.Const(actualBit, 1, row.Id);
                    return;
                }

                if (flagExpr.ConcreteValue != actualBit)
                {
                    report.OracleMismatches++;
                    if (report.Mismatches.Count < 100)
                    {
                        report.Mismatches.Add(new OracleMismatch
                        {
                            RowId = row.Id,
                            Ip = row.Ip,
                            Disasm = row.Disasm,
                            TargetName = fName,
                            ExpectedConcrete = actualBit,
                            ActualSymbolicConcrete = flagExpr.ConcreteValue
                        });
                    }
                    flagExpr = arena.Const(actualBit, 1, row.Id);
                }
            }

            // Sync MidFlags / HiFlags if OS/trap/interrupt bits changed (e.g., popfq)
            ulong midActual = (actualFlags >> 8) & 0x3UL;
            if (cpu.MidFlags.ConcreteValue != midActual)
                cpu.MidFlags = arena.Const(midActual, 2, row.Id);
            ulong hiActual = (actualFlags >> 12) & IrBitMath.Mask(52);
            if (cpu.HiFlags.ConcreteValue != hiActual)
                cpu.HiFlags = arena.Const(hiActual, 52, row.Id);
        }

        private static void VerifyFinalSummary(TraceRow finalRow, LiftedTraceState state)
        {
            bool allOk = state.Verification.OracleMismatches == 0;
            for (int r = 0; r < 16; r++)
            {
                ulong expected = X86InstructionCache.GetReg64(finalRow, r);
                ulong actual = state.FinalGprs[r].ConcreteValue;
                bool ok = expected == actual;
                if (!ok) allOk = false;
                state.Verification.RegisterChecks.Add(
                    $"{X86InstructionCache.Gpr64Names[r].ToUpperInvariant(),-4}: expected=0x{expected:X16}  symbolic=0x{actual:X16}  [{(ok ? "OK" : "MISMATCH")}]");
            }
            ulong expF = X86InstructionCache.GetReg64(finalRow, 17);
            ulong actF = state.FinalRflags.ConcreteValue;
            bool fOk = expF == actF;
            if (!fOk) allOk = false;
            state.Verification.RegisterChecks.Add(
                $"RFLG: expected=0x{expF:X16}  symbolic=0x{actF:X16}  [{(fOk ? "OK" : "MISMATCH")}]");
            state.Verification.AllFinalRegistersVerified = allOk;
        }

        // =========================================================================
        // PER-HANDLER SEMANTIC LIFTER (BACKING VmHandlerAnalyzer & VMDL)
        // =========================================================================

        internal sealed class HandlerLiftSnapshot
        {
            public IrArena Arena { get; init; } = new();
            public ByteMemorySsa Memory { get; init; } = new();
            public IrExpr[] InitialGprs { get; init; } = new IrExpr[16];
            public IrExpr[] FinalGprs { get; init; } = new IrExpr[16];
            public IrExpr InitialRflags { get; set; } = null!;
            public IrExpr FinalRflags { get; set; } = null!;
            public ulong StartRsp { get; init; }
            public ulong EndRsp { get; init; }
            public HashSet<int> PushFlagsRowIds { get; } = [];
            public HashSet<int> PopFlagsRowIds { get; } = [];
            public HashSet<string> ExecutedMnemonics { get; } = new(StringComparer.OrdinalIgnoreCase);
            public List<BranchEffect> VirtualBranches { get; } = [];
            public int OracleMismatches { get; init; }
        }

        internal static HandlerLiftSnapshot LiftHandlerSegment(
            TraceData traceData,
            VMHandlerExecution rep,
            VmLayoutInfo vmLayout,
            X86InstructionCache decoder,
            int vipIdx,
            int vspIdx,
            int maxInstructions = 800)
        {
            var rows = traceData.Trace;
            var arena = new IrArena();
            var mem = new ByteMemorySsa();
            var cpu = new CpuState();

            var startRow = rows[rep.StartRowIndex];
            ulong startRsp = X86InstructionCache.GetReg64(startRow, 4);
            cpu.InitFromRow(arena, startRow);

            var snapshot = new HandlerLiftSnapshot
            {
                Arena = arena,
                Memory = mem,
                StartRsp = startRsp
            };
            for (int i = 0; i < 16; i++)
                snapshot.InitialGprs[i] = cpu.Gprs[i];
            snapshot.InitialRflags = cpu.PackRflags(arena, startRow.Id);

            var localState = new LiftedTraceState { InitialRsp = startRsp };
            var dummyStack = new Stack<ulong>();
            var condIds = new HashSet<int>();
            var liftOpts = new DevirtualizationOptions { FoldAllConstantMemoryReads = false };

            int endBound = Math.Min(rep.EndRowIndex, rep.StartRowIndex + Math.Max(1, maxInstructions) - 1);
            int lastExecuted = rep.StartRowIndex - 1;
            for (int r = rep.StartRowIndex; r <= endBound && r < rows.Count - 1; r++)
            {
                var row = rows[r];
                var nextRow = rows[r + 1];
                var insn = decoder.Decode(row);
                snapshot.ExecutedMnemonics.Add(insn.Mnemonic);
                if (insn.Mnemonic is "pushfq" or "pushf")
                    snapshot.PushFlagsRowIds.Add(row.Id);
                else if (insn.Mnemonic is "popfq" or "popf")
                    snapshot.PopFlagsRowIds.Add(row.Id);

                FlagMask undef = LiftInstruction(
                    row, nextRow, insn, arena, mem, cpu, vmLayout, liftOpts,
                    dummyStack, vipIdx, vspIdx, localState, condIds);
                VerifyAndSyncOracle(row, nextRow, insn.Mnemonic, arena, cpu, undef, localState.Verification);
                lastExecuted = r;
            }

            int postIdx = Math.Min(lastExecuted + 1, rows.Count - 1);
            var endRow = rows[postIdx];
            for (int i = 0; i < 16; i++)
                snapshot.FinalGprs[i] = cpu.Gprs[i];
            snapshot.FinalRflags = cpu.PackRflags(arena, endRow.Id);

            return new HandlerLiftSnapshot
            {
                Arena = arena,
                Memory = mem,
                InitialGprs = snapshot.InitialGprs,
                FinalGprs = snapshot.FinalGprs,
                InitialRflags = snapshot.InitialRflags,
                FinalRflags = snapshot.FinalRflags,
                StartRsp = startRsp,
                EndRsp = X86InstructionCache.GetReg64(endRow, 4),
                OracleMismatches = localState.Verification.OracleMismatches
            }.CopyTrackingFrom(snapshot, localState.Branches);
        }

        private static HandlerLiftSnapshot CopyTrackingFrom(this HandlerLiftSnapshot dst, HandlerLiftSnapshot src, List<BranchEffect> branches)
        {
            foreach (int id in src.PushFlagsRowIds) dst.PushFlagsRowIds.Add(id);
            foreach (int id in src.PopFlagsRowIds) dst.PopFlagsRowIds.Add(id);
            foreach (string m in src.ExecutedMnemonics) dst.ExecutedMnemonics.Add(m);
            foreach (var b in branches)
            {
                if (b.IsVirtualBranch)
                    dst.VirtualBranches.Add(b);
            }
            return dst;
        }

        public static void ClassifyHandlerGroups(
            TraceData traceData,
            List<VMHandlerGroup> groups,
            VmLayoutInfo vmLayout,
            X86InstructionCache decoder)
        {
            VmHandlerAnalyzer.ClassifyGroups(traceData, groups, vmLayout, decoder);
        }
    }
}
