using System;
using System.Collections.Generic;
using System.Linq;

namespace TraceViewer.Core.Analysis.Devirtualizer.Static
{
    public sealed record TargetArm(
        IrExpr Guard,
        ulong ConcreteValue,
        Dictionary<int, IrExpr> DecisionSubs);

    /// <summary>
    /// Extracts all concrete target addresses and exact 1-bit branch predicates from a
    /// symbolic expression (e.g. VMProtect vJcc VIP/VKEY selection trees).
    /// </summary>
    public static class BranchTargetExtractor
    {
        public static bool TrySplitControlTargets(
            IrArena arena,
            IrExpr expr,
            IStaticMemoryImage image,
            ulong syntheticRetAddr,
            int maxDecisions,
            out List<TargetArm> arms)
        {
            if (!TrySplitSymbolicValue(arena, expr, maxDecisions, out arms))
                return false;

            foreach (var arm in arms)
            {
                ulong t = arm.ConcreteValue;
                if (t == syntheticRetAddr)
                    continue;
                if (!image.IsImmutableReadOnlyAddress(t) &&
                    !image.IsExecutableAddress(t) &&
                    !image.TryResolveImportAddress(t, out _))
                    return false;
            }
            return arms.Count > 0;
        }

        public static bool TrySplitSymbolicValue(
            IrArena arena,
            IrExpr expr,
            int maxDecisions,
            out List<TargetArm> arms)
        {
            arms = [];
            var simp = MbaSimplifier.Simplify(arena, expr);

            if (simp.IsConst)
            {
                arms.Add(new TargetArm(
                    arena.Const(1, 1),
                    simp.ConcreteValue,
                    new Dictionary<int, IrExpr>()));
                return true;
            }

            // Fast path: pure Select tree
            if (simp.Op == IrOp.Select && TrySplitSelectTree(arena, simp, maxDecisions, out arms))
                return true;

            arms = [];

            // General path: collect canonical 1-bit decision groups (merging x, !x, Eq/Ne pairs) and enumerate 2^k combinations
            var groups = CollectDecisionGroups(arena, simp, maxGroups: 8);
            if (groups.Count == 0)
                return false;

            int maxK = Math.Min(maxDecisions, groups.Count);
            for (int k = 1; k <= maxK; k++)
            {
                if (TrySplitWithKDecisions(arena, simp, groups, k, out arms))
                    return true;
            }

            return false;
        }

        private sealed class DecisionGroup
        {
            public IrExpr Canonical { get; init; } = null!;
            public List<IrExpr> TrueNodes { get; } = [];
            public List<IrExpr> FalseNodes { get; } = [];
        }

        private static bool TrySplitWithKDecisions(
            IrArena arena,
            IrExpr expr,
            List<DecisionGroup> groups,
            int k,
            out List<TargetArm> arms)
        {
            var foundArms = new List<TargetArm>();
            var chosen = new DecisionGroup[k];

            bool SearchCombo(int startIdx, int depth)
            {
                if (depth == k)
                    return EvaluateAssignments(arena, expr, chosen, out foundArms);

                int limit = groups.Count - (k - depth);
                for (int i = startIdx; i <= limit; i++)
                {
                    chosen[depth] = groups[i];
                    if (SearchCombo(i + 1, depth + 1))
                        return true;
                }
                return false;
            }

            bool ok = SearchCombo(0, 0);
            arms = foundArms;
            return ok;
        }

        private static bool EvaluateAssignments(
            IrArena arena,
            IrExpr expr,
            DecisionGroup[] decisions,
            out List<TargetArm> arms)
        {
            int k = decisions.Length;
            int total = 1 << k;
            var raw = new List<TargetArm>(total);
            var c1 = arena.Const(1, 1);
            var c0 = arena.Const(0, 1);

            for (int mask = 0; mask < total; mask++)
            {
                var subs = new Dictionary<int, IrExpr>(k * 2);
                IrExpr guard = arena.Const(1, 1);

                for (int i = 0; i < k; i++)
                {
                    bool bit = ((mask >> i) & 1) != 0;
                    var grp = decisions[i];
                    IrExpr tVal = bit ? c1 : c0;
                    IrExpr fVal = bit ? c0 : c1;
                    foreach (var tn in grp.TrueNodes)
                        subs[tn.Id] = tn.Bits == 1 ? tVal : arena.Const(bit ? 1UL : 0UL, tn.Bits);
                    foreach (var fn in grp.FalseNodes)
                        subs[fn.Id] = fn.Bits == 1 ? fVal : arena.Const(bit ? 0UL : 1UL, fn.Bits);
                    guard = arena.And(guard, bit ? grp.Canonical : arena.Not(grp.Canonical));
                }

                var subbed = arena.Substitute(expr, subs, new Dictionary<int, IrExpr>());
                var simp = MbaSimplifier.Simplify(arena, subbed);
                if (!simp.IsConst)
                {
                    arms = [];
                    return false;
                }

                raw.Add(new TargetArm(
                    MbaSimplifier.Simplify(arena, guard),
                    simp.ConcreteValue,
                    subs));
            }

            arms = MergeIdenticalTargets(arena, raw);
            return arms.Count > 0;
        }

        private static bool TrySplitSelectTree(
            IrArena arena,
            IrExpr root,
            int maxDepth,
            out List<TargetArm> arms)
        {
            var raw = new List<TargetArm>();
            var subs = new Dictionary<int, IrExpr>();

            bool Walk(IrExpr node, IrExpr guard, int depth)
            {
                if (node.IsConst)
                {
                    raw.Add(new TargetArm(
                        MbaSimplifier.Simplify(arena, guard),
                        node.ConcreteValue,
                        new Dictionary<int, IrExpr>(subs)));
                    return true;
                }
                if (node.Op != IrOp.Select || node.A == null || node.B == null || node.C == null || depth >= maxDepth)
                    return false;

                var cond = node.A;
                var c1 = arena.Const(1, 1);
                var c0 = arena.Const(0, 1);

                // If cond was already fixed in an outer arm, follow that arm only
                if (subs.TryGetValue(cond.Id, out var fixedVal))
                    return Walk(fixedVal.IsOne ? node.B : node.C, guard, depth);

                subs[cond.Id] = c1;
                var trueSub = arena.Substitute(node.B, subs, new Dictionary<int, IrExpr>());
                bool okT = Walk(trueSub, arena.And(guard, cond), depth + 1);
                subs.Remove(cond.Id);
                if (!okT) return false;

                subs[cond.Id] = c0;
                var falseSub = arena.Substitute(node.C, subs, new Dictionary<int, IrExpr>());
                bool okF = Walk(falseSub, arena.And(guard, arena.Not(cond)), depth + 1);
                subs.Remove(cond.Id);
                return okF;
            }

            if (!Walk(root, arena.Const(1, 1), 0))
            {
                arms = [];
                return false;
            }

            arms = MergeIdenticalTargets(arena, raw);
            return arms.Count > 0;
        }

        private static List<TargetArm> MergeIdenticalTargets(IrArena arena, List<TargetArm> raw)
        {
            var grouped = new Dictionary<ulong, List<TargetArm>>();
            var order = new List<ulong>();
            foreach (var arm in raw)
            {
                if (!grouped.TryGetValue(arm.ConcreteValue, out var list))
                {
                    list = [];
                    grouped[arm.ConcreteValue] = list;
                    order.Add(arm.ConcreteValue);
                }
                list.Add(arm);
            }

            var merged = new List<TargetArm>(order.Count);
            foreach (ulong val in order)
            {
                var list = grouped[val];
                IrExpr guard = list[0].Guard;
                for (int i = 1; i < list.Count; i++)
                    guard = arena.Or(guard, list[i].Guard);
                guard = MbaSimplifier.Simplify(arena, guard);

                var commonSubs = new Dictionary<int, IrExpr>();
                foreach (var kv in list[0].DecisionSubs)
                {
                    if (list.All(a => a.DecisionSubs.TryGetValue(kv.Key, out var v) && v.Id == kv.Value.Id))
                        commonSubs[kv.Key] = kv.Value;
                }

                if (guard.Bits == 1 && guard.HasSymbolicInput)
                {
                    if (guard.Op == IrOp.Not && guard.A != null)
                        commonSubs.TryAdd(guard.A.Id, arena.Const(0, 1));
                    else
                        commonSubs.TryAdd(guard.Id, arena.Const(1, 1));
                }

                merged.Add(new TargetArm(guard, val, commonSubs));
            }

            return merged;
        }

        private static List<DecisionGroup> CollectDecisionGroups(IrArena arena, IrExpr root, int maxGroups)
        {
            var groups = new List<DecisionGroup>();
            var groupByKey = new Dictionary<(IrOp Op, int A, int B), DecisionGroup>();
            var visited = new HashSet<int>();
            var queue = new Queue<IrExpr>();
            queue.Enqueue(root);

            void AddCandidate(IrExpr? c, IrExpr? extraZeroOneNode = null)
            {
                if (c == null || c.Bits != 1 || !c.HasSymbolicInput)
                    return;

                bool inverted = false;
                var inner = c;
                while (inner.Op == IrOp.Not && inner.A != null)
                {
                    inverted = !inverted;
                    inner = inner.A;
                }

                (IrOp Op, int A, int B) key;
                if (inner.Op == IrOp.Eq && inner.A != null && inner.B != null)
                {
                    key = (IrOp.Eq, Math.Min(inner.A.Id, inner.B.Id), Math.Max(inner.A.Id, inner.B.Id));
                }
                else if (inner.Op == IrOp.Ne && inner.A != null && inner.B != null)
                {
                    key = (IrOp.Eq, Math.Min(inner.A.Id, inner.B.Id), Math.Max(inner.A.Id, inner.B.Id));
                    inverted = !inverted;
                }
                else if (inner.Op == IrOp.Ule && inner.A != null && inner.B != null)
                {
                    if (inner.B.IsZero)
                    {
                        // (x <=u 0) === (x == 0)
                        key = (IrOp.Eq, Math.Min(inner.A.Id, inner.B.Id), Math.Max(inner.A.Id, inner.B.Id));
                    }
                    else
                    {
                        // (a <=u b) === !(b <u a)
                        key = (IrOp.Ult, inner.B.Id, inner.A.Id);
                        inverted = !inverted;
                    }
                }
                else if (inner.Op == IrOp.Ult && inner.A != null && inner.B != null)
                {
                    if (inner.A.IsZero)
                    {
                        // (0 <u x) === (x != 0)
                        key = (IrOp.Eq, Math.Min(inner.A.Id, inner.B.Id), Math.Max(inner.A.Id, inner.B.Id));
                        inverted = !inverted;
                    }
                    else
                    {
                        key = (IrOp.Ult, inner.A.Id, inner.B.Id);
                    }
                }
                else if (inner.Op == IrOp.Sle && inner.A != null && inner.B != null)
                {
                    // (a <=s b) === !(b <s a)
                    key = (IrOp.Slt, inner.B.Id, inner.A.Id);
                    inverted = !inverted;
                }
                else if (inner.Op == IrOp.Slt && inner.A != null && inner.B != null)
                {
                    key = (IrOp.Slt, inner.A.Id, inner.B.Id);
                }
                else
                {
                    key = (inner.Op, inner.Id, 0);
                }

                if (!groupByKey.TryGetValue(key, out var grp))
                {
                    if (groups.Count >= maxGroups)
                        return;
                    grp = new DecisionGroup { Canonical = inverted ? c : inner };
                    // Prefer non-inverted inner expression as canonical when first seen via inner
                    if (inverted && inner.Op == IrOp.Ne)
                        grp = new DecisionGroup { Canonical = inner };
                    groupByKey[key] = grp;
                    groups.Add(grp);
                }

                if (inverted)
                {
                    if (!grp.FalseNodes.Any(x => x.Id == c.Id)) grp.FalseNodes.Add(c);
                    if (!grp.TrueNodes.Any(x => x.Id == inner.Id))
                    {
                        if (c.Op == IrOp.Not) grp.TrueNodes.Add(inner);
                    }
                    if (extraZeroOneNode != null && !grp.FalseNodes.Any(x => x.Id == extraZeroOneNode.Id))
                        grp.FalseNodes.Add(extraZeroOneNode);
                }
                else
                {
                    if (!grp.TrueNodes.Any(x => x.Id == c.Id)) grp.TrueNodes.Add(c);
                    if (extraZeroOneNode != null && !grp.TrueNodes.Any(x => x.Id == extraZeroOneNode.Id))
                        grp.TrueNodes.Add(extraZeroOneNode);
                }
            }

            while (queue.Count > 0 && visited.Count < 8192)
            {
                var n = queue.Dequeue();
                if (!visited.Add(n.Id)) continue;

                if (n.Op == IrOp.Select && n.A != null)
                    AddCandidate(n.A);
                else if (n.Op is IrOp.SExt or IrOp.ZExt && n.A is { Bits: 1 })
                    AddCandidate(n.A);
                else if (n.Bits == 1 && n.Op is IrOp.Eq or IrOp.Ne or IrOp.Ult or IrOp.Ule or IrOp.Slt or IrOp.Sle or IrOp.Parity)
                    AddCandidate(n);
                else if (n.Bits == 1 && n.Op == IrOp.Extract && n.HasSymbolicInput)
                    AddCandidate(n);
                else if (n.Bits > 1 && n.HasSymbolicInput &&
                         n.Op != IrOp.ZExt &&
                         (~n.KnownZero & IrBitMath.Mask(n.Bits)) == 1UL)
                {
                    var bit1 = MbaSimplifier.Simplify(arena, arena.Extract(n, 0, 1));
                    AddCandidate(bit1, n);
                }

                if (n.A != null) queue.Enqueue(n.A);
                if (n.B != null) queue.Enqueue(n.B);
                if (n.C != null) queue.Enqueue(n.C);
            }

            return groups;
        }
    }
}
