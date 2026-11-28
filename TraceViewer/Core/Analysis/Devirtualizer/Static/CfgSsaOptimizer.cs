using System;
using System.Collections.Generic;
using System.Linq;

namespace TraceViewer.Core.Analysis.Devirtualizer.Static
{
    /// <summary>
    /// VTIL-inspired Inter-Block SSA Optimizer for recovered SPESQ CFGs:
    ///   1. Reachability &amp; CFG edge reconstruction
    ///   2. Single-predecessor slot forwarding
    ///   3. Multi-predecessor trivial-Phi elimination (collapsing preserved callee-saved regs)
    ///   4. Constant condition folding &amp; short-circuit boolean branch fusion
    ///   5. Empty jump contraction &amp; sequential block fusion
    ///   6. Global backward liveness &amp; shadowed store elimination
    ///   7. Caller-stack RSP-relative address normalization
    /// </summary>
    public static class CfgSsaOptimizer
    {
        private static readonly HashSet<int> VolatileReturnIgnoreGprs = [1, 2, 8, 9, 10, 11]; // rcx,rdx,r8..r11

        public static List<StaticBasicBlock> Optimize(
            IrArena arena,
            List<StaticBasicBlock> rawBlocks,
            StaticDevirtualizationOptions options)
        {
            if (rawBlocks.Count == 0)
                return rawBlocks;

            var blocks = rawBlocks;

            for (int iter = 0; iter < 16; iter++)
            {
                bool changed = false;

                blocks = FilterReachableAndRebuildEdges(blocks);
                var byId = blocks.ToDictionary(b => b.Id);

                if (ForwardSinglePredecessors(arena, blocks, byId))
                    changed = true;

                if (EliminateTrivialPhis(arena, blocks, byId))
                    changed = true;

                if (FoldConstantTerminators(arena, blocks))
                    changed = true;

                blocks = FilterReachableAndRebuildEdges(blocks);
                byId = blocks.ToDictionary(b => b.Id);

                if (FuseShortCircuitBranches(arena, blocks, byId))
                    changed = true;

                blocks = FilterReachableAndRebuildEdges(blocks);
                byId = blocks.ToDictionary(b => b.Id);

                if (FuseSequentialBlocks(blocks, byId))
                    changed = true;

                blocks = FilterReachableAndRebuildEdges(blocks);
                byId = blocks.ToDictionary(b => b.Id);

                if (RunGlobalLivenessAndDeadSlotElimination(arena, blocks, byId, options))
                    changed = true;

                if (!changed)
                    break;
            }

            blocks = FilterReachableAndRebuildEdges(blocks);
            NormalizeCallerStackAddresses(arena, blocks);
            EliminateShadowedStores(blocks, options);
            RecomputePhisForAllBlocks(arena, blocks);
            AssignCleanLabels(blocks);

            return blocks;
        }

        private static List<StaticBasicBlock> FilterReachableAndRebuildEdges(List<StaticBasicBlock> blocks)
        {
            if (blocks.Count == 0) return blocks;
            var byId = blocks.ToDictionary(b => b.Id);

            foreach (var b in blocks)
            {
                b.Predecessors.Clear();
                b.Successors.Clear();
                switch (b.Terminator.Kind)
                {
                    case TerminatorKind.Jump:
                        if (byId.ContainsKey(b.Terminator.TargetBlockId))
                            b.Successors.Add(b.Terminator.TargetBlockId);
                        break;
                    case TerminatorKind.CondBranch:
                        if (byId.ContainsKey(b.Terminator.TrueBlockId))
                            b.Successors.Add(b.Terminator.TrueBlockId);
                        if (b.Terminator.FalseBlockId != b.Terminator.TrueBlockId &&
                            byId.ContainsKey(b.Terminator.FalseBlockId))
                            b.Successors.Add(b.Terminator.FalseBlockId);
                        break;
                    case TerminatorKind.MultiBranch:
                        foreach (var (_, tid, _) in b.Terminator.MultiArms)
                        {
                            if (byId.ContainsKey(tid) && !b.Successors.Contains(tid))
                                b.Successors.Add(tid);
                        }
                        break;
                }
            }

            var visited = new HashSet<int>();
            var queue = new Queue<int>();
            visited.Add(blocks[0].Id);
            queue.Enqueue(blocks[0].Id);

            while (queue.Count > 0)
            {
                int id = queue.Dequeue();
                if (!byId.TryGetValue(id, out var b)) continue;
                foreach (int s in b.Successors)
                {
                    if (visited.Add(s))
                        queue.Enqueue(s);
                }
            }

            var live = blocks.Where(b => visited.Contains(b.Id)).ToList();
            foreach (var b in live)
            {
                foreach (int s in b.Successors)
                {
                    if (byId.TryGetValue(s, out var sb) && !sb.Predecessors.Contains(b.Id))
                        sb.Predecessors.Add(b.Id);
                }
            }
            return live;
        }

        private static bool ForwardSinglePredecessors(
            IrArena arena,
            List<StaticBasicBlock> blocks,
            Dictionary<int, StaticBasicBlock> byId)
        {
            bool changed = false;
            foreach (var b in blocks)
            {
                if (b.Id == blocks[0].Id || b.Predecessors.Count != 1)
                    continue;
                int predId = b.Predecessors[0];
                if (predId == b.Id || !byId.TryGetValue(predId, out var pred))
                    continue;

                if (b.InputVmSlots.Count == 0 && b.InputGprs.Count == 0 && b.InputRflags == null)
                    continue;

                var subs = new Dictionary<int, IrExpr>();
                foreach (var (off, sym) in b.InputVmSlots)
                    subs[sym.Id] = pred.OutputVmSlots.TryGetValue(off, out var pv) ? pv : arena.Const(0, 64);

                foreach (var (r, sym) in b.InputGprs)
                    subs[sym.Id] = pred.OutputGprs.TryGetValue(r, out var pg)
                        ? pg
                        : arena.SymInput(X86InstructionCache.Gpr64Names[r], 64);

                if (b.InputRflags != null && pred.OutputRflags != null)
                    subs[b.InputRflags.Id] = pred.OutputRflags;

                if (subs.Count > 0)
                {
                    foreach (var target in blocks)
                        SubstituteBlock(arena, target, subs);
                    b.InputVmSlots.Clear();
                    b.InputGprs.Clear();
                    b.InputRflags = null;
                    b.ResolvedVmPhis.Clear();
                    b.ResolvedGprPhis.Clear();
                    changed = true;
                }
            }
            return changed;
        }

        private static bool EliminateTrivialPhis(
            IrArena arena,
            List<StaticBasicBlock> blocks,
            Dictionary<int, StaticBasicBlock> byId)
        {
            bool changed = false;
            var globalSubs = new Dictionary<int, IrExpr>();

            foreach (var b in blocks)
            {
                if (b.Predecessors.Count < 2)
                    continue;

                foreach (var (off, sym) in b.InputVmSlots.ToList())
                {
                    IrExpr? unique = null;
                    bool trivial = true;
                    foreach (int predId in b.Predecessors)
                    {
                        var pred = byId[predId];
                        IrExpr incoming = pred.OutputVmSlots.TryGetValue(off, out var pv) ? pv : arena.Const(0, 64);
                        if (incoming.Id == sym.Id)
                            continue;
                        if (unique == null)
                            unique = incoming;
                        else if (unique.Id != incoming.Id)
                        {
                            trivial = false;
                            break;
                        }
                    }

                    if (trivial && unique != null)
                    {
                        globalSubs[sym.Id] = unique;
                        b.InputVmSlots.Remove(off);
                        b.ResolvedVmPhis.Remove(off);
                        changed = true;
                    }
                }

                foreach (var (r, sym) in b.InputGprs.ToList())
                {
                    IrExpr? unique = null;
                    bool trivial = true;
                    foreach (int predId in b.Predecessors)
                    {
                        var pred = byId[predId];
                        IrExpr incoming = pred.OutputGprs.TryGetValue(r, out var pg)
                            ? pg
                            : arena.SymInput(X86InstructionCache.Gpr64Names[r], 64);
                        if (incoming.Id == sym.Id)
                            continue;
                        if (unique == null)
                            unique = incoming;
                        else if (unique.Id != incoming.Id)
                        {
                            trivial = false;
                            break;
                        }
                    }

                    if (trivial && unique != null)
                    {
                        globalSubs[sym.Id] = unique;
                        b.InputGprs.Remove(r);
                        b.ResolvedGprPhis.Remove(r);
                        changed = true;
                    }
                }

                if (b.InputRflags != null)
                {
                    IrExpr? unique = null;
                    bool trivial = true;
                    foreach (int predId in b.Predecessors)
                    {
                        var pred = byId[predId];
                        if (pred.OutputRflags == null) { trivial = false; break; }
                        if (pred.OutputRflags.Id == b.InputRflags.Id) continue;
                        if (unique == null) unique = pred.OutputRflags;
                        else if (unique.Id != pred.OutputRflags.Id) { trivial = false; break; }
                    }
                    if (trivial && unique != null)
                    {
                        globalSubs[b.InputRflags.Id] = unique;
                        b.InputRflags = null;
                        changed = true;
                    }
                }
            }

            if (globalSubs.Count > 0)
            {
                foreach (var b in blocks)
                    SubstituteBlock(arena, b, globalSubs);
            }

            return changed;
        }

        private static bool FoldConstantTerminators(IrArena arena, List<StaticBasicBlock> blocks)
        {
            bool changed = false;
            foreach (var b in blocks)
            {
                if (b.Terminator.Kind == TerminatorKind.CondBranch && b.Terminator.Condition != null)
                {
                    var simp = MbaSimplifier.Simplify(arena, b.Terminator.Condition);
                    if (simp.Id != b.Terminator.Condition.Id)
                    {
                        b.Terminator.Condition = simp;
                        changed = true;
                    }
                    if (simp.IsConst)
                    {
                        int targetId = simp.IsOne ? b.Terminator.TrueBlockId : b.Terminator.FalseBlockId;
                        ulong targetVa = simp.IsOne ? b.Terminator.TrueVa : b.Terminator.FalseVa;
                        b.Terminator = new StaticBlockTerminator
                        {
                            Kind = TerminatorKind.Jump,
                            TargetBlockId = targetId,
                            TargetVa = targetVa
                        };
                        changed = true;
                    }
                    else if (b.Terminator.TrueBlockId == b.Terminator.FalseBlockId)
                    {
                        b.Terminator = new StaticBlockTerminator
                        {
                            Kind = TerminatorKind.Jump,
                            TargetBlockId = b.Terminator.TrueBlockId,
                            TargetVa = b.Terminator.TrueVa
                        };
                        changed = true;
                    }
                }
            }
            return changed;
        }

        private static bool FuseShortCircuitBranches(
            IrArena arena,
            List<StaticBasicBlock> blocks,
            Dictionary<int, StaticBasicBlock> byId)
        {
            bool changed = false;
            foreach (var a in blocks)
            {
                if (a.Terminator.Kind != TerminatorKind.CondBranch || a.Terminator.Condition == null)
                    continue;

                int t1 = a.Terminator.TrueBlockId;
                int f1 = a.Terminator.FalseBlockId;

                if (TryFuseWithArm(arena, a, f1, isFalseArm: true, t1, byId) ||
                    TryFuseWithArm(arena, a, t1, isFalseArm: false, f1, byId))
                {
                    changed = true;
                }
            }
            return changed;
        }

        private static bool TryFuseWithArm(
            IrArena arena,
            StaticBasicBlock a,
            int midId,
            bool isFalseArm,
            int otherArmId,
            Dictionary<int, StaticBasicBlock> byId)
        {
            if (midId == a.Id || !byId.TryGetValue(midId, out var b))
                return false;
            if (b.Statements.Count != 0 || b.Predecessors.Count != 1 || b.Predecessors[0] != a.Id)
                return false;
            if (b.Terminator.Kind != TerminatorKind.CondBranch || b.Terminator.Condition == null)
                return false;
            if (b.InputVmSlots.Count != 0 || b.InputGprs.Count != 0)
                return false;

            // Ensure B has no side-effecting slot mutations that differ from A when reaching otherArmId
            var otherArm = byId.GetValueOrDefault(otherArmId);
            if (otherArm != null)
            {
                var zero64 = arena.Const(0, 64);
                foreach (var (off, _) in otherArm.InputVmSlots)
                {
                    int aValId = a.OutputVmSlots.TryGetValue(off, out var av) ? av.Id : zero64.Id;
                    int bValId = b.OutputVmSlots.TryGetValue(off, out var bv) ? bv.Id : zero64.Id;
                    if (aValId != bValId)
                        return false;
                }
                foreach (var (r, _) in otherArm.InputGprs)
                {
                    int aValId = a.OutputGprs.TryGetValue(r, out var av) ? av.Id : -1;
                    int bValId = b.OutputGprs.TryGetValue(r, out var bv) ? bv.Id : -1;
                    if (aValId != bValId)
                        return false;
                }
            }

            var c1 = a.Terminator.Condition!;
            var c2 = b.Terminator.Condition!;
            int t2 = b.Terminator.TrueBlockId;
            int f2 = b.Terminator.FalseBlockId;

            if (isFalseArm)
            {
                // A: c1 ? otherArmId : B
                if (t2 == otherArmId)
                {
                    a.Terminator = new StaticBlockTerminator
                    {
                        Kind = TerminatorKind.CondBranch,
                        Condition = MbaSimplifier.Simplify(arena, arena.Or(c1, c2)),
                        TrueBlockId = otherArmId,
                        FalseBlockId = f2,
                        TrueVa = a.Terminator.TrueVa,
                        FalseVa = b.Terminator.FalseVa
                    };
                    CopyOutputs(b, a);
                    return true;
                }
                if (f2 == otherArmId)
                {
                    a.Terminator = new StaticBlockTerminator
                    {
                        Kind = TerminatorKind.CondBranch,
                        Condition = MbaSimplifier.Simplify(arena, arena.Or(c1, arena.Not(c2))),
                        TrueBlockId = otherArmId,
                        FalseBlockId = t2,
                        TrueVa = a.Terminator.TrueVa,
                        FalseVa = b.Terminator.TrueVa
                    };
                    CopyOutputs(b, a);
                    return true;
                }
            }
            else
            {
                // A: c1 ? B : otherArmId
                if (f2 == otherArmId)
                {
                    a.Terminator = new StaticBlockTerminator
                    {
                        Kind = TerminatorKind.CondBranch,
                        Condition = MbaSimplifier.Simplify(arena, arena.And(c1, c2)),
                        TrueBlockId = t2,
                        FalseBlockId = otherArmId,
                        TrueVa = b.Terminator.TrueVa,
                        FalseVa = a.Terminator.FalseVa
                    };
                    CopyOutputs(b, a);
                    return true;
                }
                if (t2 == otherArmId)
                {
                    a.Terminator = new StaticBlockTerminator
                    {
                        Kind = TerminatorKind.CondBranch,
                        Condition = MbaSimplifier.Simplify(arena, arena.And(c1, arena.Not(c2))),
                        TrueBlockId = f2,
                        FalseBlockId = otherArmId,
                        TrueVa = b.Terminator.FalseVa,
                        FalseVa = a.Terminator.FalseVa
                    };
                    CopyOutputs(b, a);
                    return true;
                }
            }

            return false;
        }

        private static void CopyOutputs(StaticBasicBlock src, StaticBasicBlock dst)
        {
            foreach (var kv in src.OutputVmSlots) dst.OutputVmSlots[kv.Key] = kv.Value;
            foreach (var kv in src.OutputGprs) dst.OutputGprs[kv.Key] = kv.Value;
            if (src.OutputRflags != null) dst.OutputRflags = src.OutputRflags;
        }

        private static bool FuseSequentialBlocks(
            List<StaticBasicBlock> blocks,
            Dictionary<int, StaticBasicBlock> byId)
        {
            bool changed = false;
            foreach (var a in blocks)
            {
                if (a.Terminator.Kind != TerminatorKind.Jump)
                    continue;
                int bId = a.Terminator.TargetBlockId;
                if (bId == a.Id || bId == blocks[0].Id || !byId.TryGetValue(bId, out var b))
                    continue;
                if (b.Predecessors.Count != 1 || b.Predecessors[0] != a.Id)
                    continue;
                if (b.InputVmSlots.Count != 0 || b.InputGprs.Count != 0 || b.InputRflags != null)
                    continue;

                a.Statements.AddRange(b.Statements);
                a.Terminator = b.Terminator;
                a.OutputVmSlots.Clear();
                foreach (var kv in b.OutputVmSlots) a.OutputVmSlots[kv.Key] = kv.Value;
                a.OutputGprs.Clear();
                foreach (var kv in b.OutputGprs) a.OutputGprs[kv.Key] = kv.Value;
                a.OutputRflags = b.OutputRflags;
                a.HostInstructionsExecuted += b.HostInstructionsExecuted;
                a.HandlersExecuted += b.HandlersExecuted;
                changed = true;
                break;
            }
            return changed;
        }

        private static bool RunGlobalLivenessAndDeadSlotElimination(
            IrArena arena,
            List<StaticBasicBlock> blocks,
            Dictionary<int, StaticBasicBlock> byId,
            StaticDevirtualizationOptions options)
        {
            // Map every block-entry symbol Id to (BlockId, IsGpr, SlotKey)
            var symOwner = new Dictionary<int, (int BlockId, bool IsGpr, long Key)>();
            foreach (var b in blocks)
            {
                foreach (var (off, sym) in b.InputVmSlots)
                    symOwner[sym.Id] = (b.Id, false, off);
                foreach (var (r, sym) in b.InputGprs)
                    symOwner[sym.Id] = (b.Id, true, r);
            }

            var liveVmIn = blocks.ToDictionary(b => b.Id, _ => new HashSet<long>());
            var liveGprIn = blocks.ToDictionary(b => b.Id, _ => new HashSet<int>());

            void MarkExprLive(IrExpr? e, int inBlockId, HashSet<long> vmSet, HashSet<int> gprSet, HashSet<int> visited)
            {
                if (e == null || !visited.Add(e.Id)) return;
                if (e.Op == IrOp.SymReg && symOwner.TryGetValue(e.Id, out var owner))
                {
                    if (owner.IsGpr) liveGprIn[owner.BlockId].Add((int)owner.Key);
                    else liveVmIn[owner.BlockId].Add(owner.Key);
                }
                MarkExprLive(e.A, inBlockId, vmSet, gprSet, visited);
                MarkExprLive(e.B, inBlockId, vmSet, gprSet, visited);
                MarkExprLive(e.C, inBlockId, vmSet, gprSet, visited);
                if (e.ExtraArgs != null)
                {
                    foreach (var arg in e.ExtraArgs)
                        MarkExprLive(arg, inBlockId, vmSet, gprSet, visited);
                }
            }

            // Seed liveness from statements, terminators, and live exit GPRs
            foreach (var b in blocks)
            {
                var visited = new HashSet<int>();
                var vmSet = liveVmIn[b.Id];
                var gprSet = liveGprIn[b.Id];

                foreach (var st in b.Statements)
                {
                    if (st.Kind == StaticStatementKind.Store)
                    {
                        MarkExprLive(st.Addr, b.Id, vmSet, gprSet, visited);
                        MarkExprLive(st.Value, b.Id, vmSet, gprSet, visited);
                    }
                    else
                    {
                        foreach (var (_, argVal) in st.CallArgs)
                            MarkExprLive(argVal, b.Id, vmSet, gprSet, visited);
                    }
                }

                switch (b.Terminator.Kind)
                {
                    case TerminatorKind.CondBranch:
                        MarkExprLive(b.Terminator.Condition, b.Id, vmSet, gprSet, visited);
                        break;
                    case TerminatorKind.MultiBranch:
                        foreach (var (g, _, _) in b.Terminator.MultiArms)
                            MarkExprLive(g, b.Id, vmSet, gprSet, visited);
                        break;
                    case TerminatorKind.Exit when b.Terminator.FinalGprs != null:
                        for (int r = 0; r < 16; r++)
                        {
                            if (r == 4) continue;
                            if (VolatileReturnIgnoreGprs.Contains(r)) continue;
                            var fg = b.Terminator.FinalGprs[r];
                            // Only live if callee-saved wasn't restored to initial SymInput OR rax
                            if (r == 0 || fg.Op != IrOp.SymReg || fg.Name != X86InstructionCache.Gpr64Names[r])
                                MarkExprLive(fg, b.Id, vmSet, gprSet, visited);
                        }
                        break;
                }
            }

            // Propagate backward across Phi inputs
            bool prog = true;
            while (prog)
            {
                prog = false;
                foreach (var b in blocks)
                {
                    var visited = new HashSet<int>();
                    foreach (long off in liveVmIn[b.Id].ToList())
                    {
                        foreach (int predId in b.Predecessors)
                        {
                            var pred = byId[predId];
                            if (pred.OutputVmSlots.TryGetValue(off, out var pv))
                            {
                                int prevCnt = liveVmIn.Values.Sum(x => x.Count) + liveGprIn.Values.Sum(x => x.Count);
                                MarkExprLive(pv, predId, liveVmIn[predId], liveGprIn[predId], visited);
                                int newCnt = liveVmIn.Values.Sum(x => x.Count) + liveGprIn.Values.Sum(x => x.Count);
                                if (newCnt > prevCnt) prog = true;
                            }
                        }
                    }
                    foreach (int r in liveGprIn[b.Id].ToList())
                    {
                        foreach (int predId in b.Predecessors)
                        {
                            var pred = byId[predId];
                            if (pred.OutputGprs.TryGetValue(r, out var pg))
                            {
                                int prevCnt = liveVmIn.Values.Sum(x => x.Count) + liveGprIn.Values.Sum(x => x.Count);
                                MarkExprLive(pg, predId, liveVmIn[predId], liveGprIn[predId], visited);
                                int newCnt = liveVmIn.Values.Sum(x => x.Count) + liveGprIn.Values.Sum(x => x.Count);
                                if (newCnt > prevCnt) prog = true;
                            }
                        }
                    }
                }
            }

            bool removedAny = false;
            foreach (var b in blocks)
            {
                var neededVmOut = new HashSet<long>();
                var neededGprOut = new HashSet<int>();
                foreach (int sId in b.Successors)
                {
                    if (!byId.ContainsKey(sId)) continue;
                    foreach (long off in liveVmIn[sId]) neededVmOut.Add(off);
                    foreach (int r in liveGprIn[sId]) neededGprOut.Add(r);
                }

                foreach (long off in b.OutputVmSlots.Keys.ToList())
                {
                    if (!neededVmOut.Contains(off))
                    {
                        b.OutputVmSlots.Remove(off);
                        removedAny = true;
                    }
                }
                foreach (long off in b.InputVmSlots.Keys.ToList())
                {
                    if (!liveVmIn[b.Id].Contains(off))
                    {
                        b.InputVmSlots.Remove(off);
                        b.ResolvedVmPhis.Remove(off);
                        removedAny = true;
                    }
                }

                foreach (int r in b.OutputGprs.Keys.ToList())
                {
                    if (!neededGprOut.Contains(r))
                    {
                        b.OutputGprs.Remove(r);
                        removedAny = true;
                    }
                }
                foreach (int r in b.InputGprs.Keys.ToList())
                {
                    if (!liveGprIn[b.Id].Contains(r))
                    {
                        b.InputGprs.Remove(r);
                        b.ResolvedGprPhis.Remove(r);
                        removedAny = true;
                    }
                }
            }

            return removedAny;
        }

        private static void NormalizeCallerStackAddresses(IrArena arena, List<StaticBasicBlock> blocks)
        {
            var rspSym = arena.SymReg("rsp", 64, StaticPartialEvaluator.SyntheticRsp0);

            IrExpr NormExpr(IrExpr e, Dictionary<int, IrExpr> memo)
            {
                if (memo.TryGetValue(e.Id, out var cached))
                    return cached;

                IrExpr? nA = e.A != null ? NormExpr(e.A, memo) : null;
                IrExpr? nB = e.B != null ? NormExpr(e.B, memo) : null;
                IrExpr? nC = e.C != null ? NormExpr(e.C, memo) : null;

                IrExpr res = e;
                if (e.Op == IrOp.Load && nA != null && nA.IsConst &&
                    nA.ConcreteValue >= StaticPartialEvaluator.SyntheticRsp0 &&
                    nA.ConcreteValue < StaticPartialEvaluator.CallerStackHigh)
                {
                    ulong disp = nA.ConcreteValue - StaticPartialEvaluator.SyntheticRsp0;
                    var symAddr = disp == 0 ? rspSym : arena.Add(rspSym, arena.Const(disp, 64));
                    res = arena.Load(symAddr, nA.ConcreteValue, e.Bits, e.ConcreteValue, e.OriginRowId, e.Segment);
                }
                else if (nA?.Id != e.A?.Id || nB?.Id != e.B?.Id || nC?.Id != e.C?.Id)
                {
                    res = RebuildExpr(arena, e, nA, nB, nC);
                }

                memo[e.Id] = res;
                return res;
            }

            var globalMemo = new Dictionary<int, IrExpr>();
            foreach (var b in blocks)
            {
                foreach (var st in b.Statements)
                {
                    if (st.Kind == StaticStatementKind.Store)
                    {
                        if (st.Addr != null && st.Addr.IsConst &&
                            st.Addr.ConcreteValue >= StaticPartialEvaluator.SyntheticRsp0 &&
                            st.Addr.ConcreteValue < StaticPartialEvaluator.CallerStackHigh)
                        {
                            ulong disp = st.Addr.ConcreteValue - StaticPartialEvaluator.SyntheticRsp0;
                            st.Addr = disp == 0 ? rspSym : arena.Add(rspSym, arena.Const(disp, 64));
                        }
                        else if (st.Addr != null)
                        {
                            st.Addr = NormExpr(st.Addr, globalMemo);
                        }
                        if (st.Value != null)
                            st.Value = MbaSimplifier.Simplify(arena, NormExpr(st.Value, globalMemo));
                    }
                    else
                    {
                        for (int i = 0; i < st.CallArgs.Count; i++)
                        {
                            var (rn, rv) = st.CallArgs[i];
                            st.CallArgs[i] = (rn, MbaSimplifier.Simplify(arena, NormExpr(rv, globalMemo)));
                        }
                    }
                }

                if (b.Terminator.Condition != null)
                    b.Terminator.Condition = MbaSimplifier.Simplify(arena, NormExpr(b.Terminator.Condition, globalMemo));

                foreach (long k in b.OutputVmSlots.Keys.ToList())
                    b.OutputVmSlots[k] = MbaSimplifier.Simplify(arena, NormExpr(b.OutputVmSlots[k], globalMemo));

                if (b.Terminator.Kind == TerminatorKind.Exit && b.Terminator.FinalGprs != null)
                {
                    for (int r = 0; r < 16; r++)
                        b.Terminator.FinalGprs[r] = MbaSimplifier.Simplify(arena, NormExpr(b.Terminator.FinalGprs[r], globalMemo));
                }
            }
        }

        private static void EliminateShadowedStores(List<StaticBasicBlock> blocks, StaticDevirtualizationOptions options)
        {
            foreach (var b in blocks)
            {
                var deadIndices = new HashSet<int>();
                var pending = new Dictionary<(int AddrId, int Size), int>();

                for (int i = 0; i < b.Statements.Count; i++)
                {
                    var st = b.Statements[i];
                    if (st.Kind == StaticStatementKind.Call)
                    {
                        pending.Clear();
                        continue;
                    }

                    if (st.Addr == null) continue;

                    // If st.Value reads a Load, conservatively clear matching/any pending if it could alias
                    if (st.Value != null && ExprHasLoad(st.Value))
                    {
                        var loadedAddrs = CollectLoadAddrIds(st.Value);
                        foreach (var key in pending.Keys.ToList())
                        {
                            if (loadedAddrs.Contains(key.AddrId) || loadedAddrs.Contains(-1))
                                pending.Remove(key);
                        }
                    }

                    var k = (st.Addr.Id, st.SizeBytes);
                    if (pending.TryGetValue(k, out int prevIdx))
                        deadIndices.Add(prevIdx);
                    pending[k] = i;
                }

                if (deadIndices.Count > 0 || options.HideShadowSpaceSpills)
                {
                    // Collect all Load concrete/normalized addr IDs across the whole CFG to check dead shadow spills
                    HashSet<int>? allLoadedIds = null;
                    if (options.HideShadowSpaceSpills)
                    {
                        allLoadedIds = new HashSet<int>();
                        foreach (var blk in blocks)
                        {
                            foreach (var stmt in blk.Statements)
                            {
                                if (stmt.Value != null) foreach (int id in CollectLoadAddrIds(stmt.Value)) allLoadedIds.Add(id);
                                if (stmt.Addr != null && stmt.Addr.Op == IrOp.Load) allLoadedIds.Add(stmt.Addr.Id);
                            }
                            if (blk.Terminator.Condition != null)
                                foreach (int id in CollectLoadAddrIds(blk.Terminator.Condition)) allLoadedIds.Add(id);
                            foreach (var v in blk.OutputVmSlots.Values)
                                foreach (int id in CollectLoadAddrIds(v)) allLoadedIds.Add(id);
                            if (blk.Terminator.FinalGprs != null)
                            {
                                foreach (var fg in blk.Terminator.FinalGprs)
                                    foreach (int id in CollectLoadAddrIds(fg)) allLoadedIds.Add(id);
                            }
                        }
                    }

                    var filtered = new List<StaticBlockStatement>(b.Statements.Count);
                    for (int i = 0; i < b.Statements.Count; i++)
                    {
                        if (deadIndices.Contains(i)) continue;
                        var stmt = b.Statements[i];
                        if (options.HideShadowSpaceSpills && stmt.IsShadowSpaceSpill &&
                            stmt.Addr != null && allLoadedIds != null &&
                            !allLoadedIds.Contains(stmt.Addr.Id) && !allLoadedIds.Contains(-1))
                        {
                            continue;
                        }
                        filtered.Add(stmt);
                    }
                    b.Statements.Clear();
                    b.Statements.AddRange(filtered);
                }
            }
        }

        private static bool ExprHasLoad(IrExpr e, HashSet<int>? visited = null)
        {
            visited ??= new HashSet<int>();
            if (!visited.Add(e.Id)) return false;
            if (e.Op == IrOp.Load) return true;
            if (e.A != null && ExprHasLoad(e.A, visited)) return true;
            if (e.B != null && ExprHasLoad(e.B, visited)) return true;
            if (e.C != null && ExprHasLoad(e.C, visited)) return true;
            return false;
        }

        private static HashSet<int> CollectLoadAddrIds(IrExpr e)
        {
            var ids = new HashSet<int>();
            var visited = new HashSet<int>();
            void Walk(IrExpr? n)
            {
                if (n == null || !visited.Add(n.Id)) return;
                if (n.Op == IrOp.Load)
                    ids.Add(n.A != null ? n.A.Id : -1);
                Walk(n.A);
                Walk(n.B);
                Walk(n.C);
            }
            Walk(e);
            return ids;
        }

        private static void RecomputePhisForAllBlocks(IrArena arena, List<StaticBasicBlock> blocks)
        {
            var byId = blocks.ToDictionary(b => b.Id);
            foreach (var b in blocks)
            {
                b.ResolvedVmPhis.Clear();
                b.ResolvedGprPhis.Clear();
                if (b.Predecessors.Count < 2) continue;

                foreach (var (off, _) in b.InputVmSlots)
                {
                    var arms = new List<(int, IrExpr)>();
                    foreach (int predId in b.Predecessors)
                    {
                        var pred = byId[predId];
                        arms.Add((predId, pred.OutputVmSlots.TryGetValue(off, out var pv) ? pv : arena.Const(0, 64)));
                    }
                    b.ResolvedVmPhis[off] = arms;
                }

                foreach (var (r, _) in b.InputGprs)
                {
                    var arms = new List<(int, IrExpr)>();
                    foreach (int predId in b.Predecessors)
                    {
                        var pred = byId[predId];
                        arms.Add((predId, pred.OutputGprs.TryGetValue(r, out var pg)
                            ? pg
                            : arena.SymInput(X86InstructionCache.Gpr64Names[r], 64)));
                    }
                    b.ResolvedGprPhis[r] = arms;
                }
            }
        }

        private static void AssignCleanLabels(List<StaticBasicBlock> blocks)
        {
            for (int i = 0; i < blocks.Count; i++)
            {
                var b = blocks[i];
                if (i == 0)
                    b.Label = "entry";
                else if (b.Predecessors.Any(p => p >= b.Id))
                    b.Label = $"loop_{b.Id}";
                else if (b.Terminator.Kind == TerminatorKind.Exit)
                    b.Label = $"exit_{b.Id}";
                else
                    b.Label = $"loc_{b.Id}";
            }
        }

        private static void SubstituteBlock(IrArena arena, StaticBasicBlock b, Dictionary<int, IrExpr> subs)
        {
            var memo = new Dictionary<int, IrExpr>();

            IrExpr Sub(IrExpr e)
            {
                if (!e.HasSymbolicInput) return e;
                var s = arena.Substitute(e, subs, memo);
                return MbaSimplifier.Simplify(arena, s);
            }

            foreach (var st in b.Statements)
            {
                if (st.Kind == StaticStatementKind.Store)
                {
                    if (st.Addr != null) st.Addr = Sub(st.Addr);
                    if (st.Value != null) st.Value = Sub(st.Value);
                }
                else
                {
                    for (int i = 0; i < st.CallArgs.Count; i++)
                        st.CallArgs[i] = (st.CallArgs[i].RegName, Sub(st.CallArgs[i].Value));
                }
            }

            if (b.Terminator.Condition != null)
                b.Terminator.Condition = Sub(b.Terminator.Condition);
            for (int i = 0; i < b.Terminator.MultiArms.Count; i++)
            {
                var arm = b.Terminator.MultiArms[i];
                b.Terminator.MultiArms[i] = (Sub(arm.Guard), arm.TargetBlockId, arm.TargetVa);
            }
            if (b.Terminator.FinalGprs != null)
            {
                for (int r = 0; r < 16; r++)
                    b.Terminator.FinalGprs[r] = Sub(b.Terminator.FinalGprs[r]);
            }
            if (b.Terminator.FinalRflags != null)
                b.Terminator.FinalRflags = Sub(b.Terminator.FinalRflags);

            foreach (long k in b.OutputVmSlots.Keys.ToList())
                b.OutputVmSlots[k] = Sub(b.OutputVmSlots[k]);
            foreach (int r in b.OutputGprs.Keys.ToList())
                b.OutputGprs[r] = Sub(b.OutputGprs[r]);
            if (b.OutputRflags != null)
                b.OutputRflags = Sub(b.OutputRflags);
        }

        private static IrExpr RebuildExpr(IrArena arena, IrExpr orig, IrExpr? a, IrExpr? b, IrExpr? c)
        {
            int r = orig.OriginRowId;
            return orig.Op switch
            {
                IrOp.Load => arena.Load(a, orig.ConcreteAddress, orig.Bits, orig.ConcreteValue, r, orig.Segment),
                IrOp.Not => arena.Not(a!, r),
                IrOp.Neg => arena.Neg(a!, r),
                IrOp.Bswap => arena.Bswap(a!, r),
                IrOp.Popcnt => arena.Popcnt(a!, r),
                IrOp.Bsf => arena.Bsf(a!, r),
                IrOp.Bsr => arena.Bsr(a!, r),
                IrOp.Parity => arena.Parity(a!, r),
                IrOp.Extract => arena.Extract(a!, orig.Offset, orig.Bits, r),
                IrOp.ZExt => arena.ZExt(a!, orig.Bits, r),
                IrOp.SExt => arena.SExt(a!, orig.Bits, r),
                IrOp.Concat => arena.Concat(a!, b!, r),
                IrOp.Add => arena.Add(a!, b!, r),
                IrOp.Sub => arena.Sub(a!, b!, r),
                IrOp.Mul => arena.Mul(a!, b!, r),
                IrOp.UMulHi => arena.UMulHi(a!, b!, r),
                IrOp.SMulHi => arena.SMulHi(a!, b!, r),
                IrOp.UDiv => arena.UDiv(a!, b!, orig.ConcreteValue, r),
                IrOp.SDiv => arena.SDiv(a!, b!, orig.ConcreteValue, r),
                IrOp.URem => arena.URem(a!, b!, orig.ConcreteValue, r),
                IrOp.SRem => arena.SRem(a!, b!, orig.ConcreteValue, r),
                IrOp.And => arena.And(a!, b!, r),
                IrOp.Or => arena.Or(a!, b!, r),
                IrOp.Xor => arena.Xor(a!, b!, r),
                IrOp.Shl => arena.Shl(a!, b!, r),
                IrOp.LShr => arena.LShr(a!, b!, r),
                IrOp.AShr => arena.AShr(a!, b!, r),
                IrOp.Rol => arena.Rol(a!, b!, r),
                IrOp.Ror => arena.Ror(a!, b!, r),
                IrOp.Eq => arena.Eq(a!, b!, r),
                IrOp.Ne => arena.Ne(a!, b!, r),
                IrOp.Ult => arena.Ult(a!, b!, r),
                IrOp.Ule => arena.Ule(a!, b!, r),
                IrOp.Slt => arena.Slt(a!, b!, r),
                IrOp.Sle => arena.Sle(a!, b!, r),
                IrOp.Select => arena.Select(a!, b!, c!, r),
                _ => orig
            };
        }
    }
}
