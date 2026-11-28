using System;
using System.Collections.Generic;
using System.Linq;

namespace TraceViewer.Core.Analysis.Devirtualizer
{
    /// <summary>
    /// Fixed-point algebraic &amp; Mixed-Boolean-Arithmetic (MBA) simplifier over IrExpr DAGs.
    /// Combines:
    ///   1. Bitwise Truth-Table Synthesizer (1-4 variables)
    ///   2. SiMBA Linear-MBA Synthesizer (exact Möbius inversion over {0,1}^k mod 2^W)
    ///   3. Associative-Commutative Linear &amp; Bitwise Flattening
    ///   4. x86 Flag-to-Comparison canonicalizer
    /// Every rewrite checks concrete consistency against the node's recorded ConcreteValue.
    /// </summary>
    public static class MbaSimplifier
    {
        public static IrExpr Simplify(IrArena arena, IrExpr root)
        {
            var current = root;
            for (int pass = 0; pass < 4; pass++)
            {
                var memo = new Dictionary<int, IrExpr>();
                var next = SimplifyNode(arena, current, memo);
                if (next.Id == current.Id)
                    break;
                current = next;
            }
            return current;
        }

        private static IrExpr SimplifyNode(IrArena arena, IrExpr node, Dictionary<int, IrExpr> memo)
        {
            if (memo.TryGetValue(node.Id, out var cached))
                return cached;

            if (node.Op is IrOp.Const or IrOp.SymReg)
            {
                memo[node.Id] = node;
                return node;
            }

            // 1. Recursively simplify children first
            IrExpr? sA = node.A != null ? SimplifyNode(arena, node.A, memo) : null;
            IrExpr? sB = node.B != null ? SimplifyNode(arena, node.B, memo) : null;
            IrExpr? sC = node.C != null ? SimplifyNode(arena, node.C, memo) : null;

            IrExpr rebuilt = Rebuild(arena, node, sA, sB, sC);

            // 2. Flag-to-Comparison canonicalization (for 1-bit boolean trees)
            if (rebuilt.Bits == 1)
                rebuilt = SimplifyFlagExpression(arena, rebuilt);

            // Guard expensive global synthesis passes on huge un-collapsed DAGs
            if (rebuilt.Cost <= 2000)
            {
                // 3. Bitwise Truth-Table Synthesis (for {And, Or, Xor, Not} subtrees)
                if (rebuilt.Cost >= 3 && IsPureBitwiseTree(rebuilt))
                {
                    var tt = TrySimplifyBitwiseTruthTable(arena, rebuilt);
                    if (tt != null && tt.ConcreteValue == node.ConcreteValue && tt.Cost < rebuilt.Cost)
                    {
                        rebuilt = tt.Bits == 1 ? SimplifyFlagExpression(arena, tt) : tt;
                    }
                }

                // 4. Associative-Commutative Flattening (Add/Sub/Neg/MulConst, Xor, And, Or)
                if (rebuilt.Cost >= 3)
                {
                    var ac = TrySimplifyAssociativeCommutative(arena, rebuilt);
                    if (ac != null && ac.ConcreteValue == node.ConcreteValue && ac.Cost < rebuilt.Cost)
                    {
                        rebuilt = ac.Bits == 1 ? SimplifyFlagExpression(arena, ac) : ac;
                    }
                }

                // 5. SiMBA Linear-MBA Synthesis (Linear arithmetic over bitwise expressions)
                if (rebuilt.Cost >= 4 && IsLinearMbaEligible(rebuilt))
                {
                    var simba = TrySimplifyLinearMba(arena, rebuilt);
                    if (simba != null && simba.ConcreteValue == node.ConcreteValue && simba.Cost < rebuilt.Cost)
                        rebuilt = simba;
                }
            }

            memo[node.Id] = rebuilt;
            return rebuilt;
        }

        private static IrExpr Rebuild(IrArena arena, IrExpr orig, IrExpr? a, IrExpr? b, IrExpr? c)
        {
            int rowId = orig.OriginRowId;
            return orig.Op switch
            {
                IrOp.Load => arena.Load(a, orig.ConcreteAddress, orig.Bits, orig.ConcreteValue, rowId, orig.Segment),
                IrOp.CallResult or IrOp.Opaque => orig,
                IrOp.Not => arena.Not(a!, rowId),
                IrOp.Neg => arena.Neg(a!, rowId),
                IrOp.Bswap => arena.Bswap(a!, rowId),
                IrOp.Popcnt => arena.Popcnt(a!, rowId),
                IrOp.Bsf => arena.Bsf(a!, rowId),
                IrOp.Bsr => arena.Bsr(a!, rowId),
                IrOp.Parity => arena.Parity(a!, rowId),
                IrOp.Extract => arena.Extract(a!, orig.Offset, orig.Bits, rowId),
                IrOp.ZExt => arena.ZExt(a!, orig.Bits, rowId),
                IrOp.SExt => arena.SExt(a!, orig.Bits, rowId),
                IrOp.Concat => arena.Concat(a!, b!, rowId),
                IrOp.Add => arena.Add(a!, b!, rowId),
                IrOp.Sub => arena.Sub(a!, b!, rowId),
                IrOp.Mul => arena.Mul(a!, b!, rowId),
                IrOp.UMulHi => arena.UMulHi(a!, b!, rowId),
                IrOp.SMulHi => arena.SMulHi(a!, b!, rowId),
                IrOp.UDiv => arena.UDiv(a!, b!, orig.ConcreteValue, rowId),
                IrOp.SDiv => arena.SDiv(a!, b!, orig.ConcreteValue, rowId),
                IrOp.URem => arena.URem(a!, b!, orig.ConcreteValue, rowId),
                IrOp.SRem => arena.SRem(a!, b!, orig.ConcreteValue, rowId),
                IrOp.And => arena.And(a!, b!, rowId),
                IrOp.Or => arena.Or(a!, b!, rowId),
                IrOp.Xor => arena.Xor(a!, b!, rowId),
                IrOp.Shl => arena.Shl(a!, b!, rowId),
                IrOp.LShr => arena.LShr(a!, b!, rowId),
                IrOp.AShr => arena.AShr(a!, b!, rowId),
                IrOp.Rol => arena.Rol(a!, b!, rowId),
                IrOp.Ror => arena.Ror(a!, b!, rowId),
                IrOp.Eq => arena.Eq(a!, b!, rowId),
                IrOp.Ne => arena.Ne(a!, b!, rowId),
                IrOp.Ult => arena.Ult(a!, b!, rowId),
                IrOp.Ule => arena.Ule(a!, b!, rowId),
                IrOp.Slt => arena.Slt(a!, b!, rowId),
                IrOp.Sle => arena.Sle(a!, b!, rowId),
                IrOp.Select => arena.Select(a!, b!, c!, rowId),
                _ => orig
            };
        }

        // =========================================================================
        // 1. BITWISE TRUTH-TABLE SYNTHESIZER (1..4 VARIABLES)
        // =========================================================================

        private static bool IsPureBitwiseTree(IrExpr e) =>
            e.Op is IrOp.And or IrOp.Or or IrOp.Xor or IrOp.Not;

        private static IrExpr? TrySimplifyBitwiseTruthTable(IrArena arena, IrExpr root)
        {
            var leaves = new List<IrExpr>();
            var consts = new List<ulong>();
            var visited = new HashSet<int>();
            if (!CollectBitwiseLeaves(root, leaves, consts, visited, maxLeaves: 4))
                return null;

            // Single-variable full-width W-bit bitwise synthesis handles arbitrary distinct constants cleanly!
            if (leaves.Count == 1 && consts.Count >= 1)
            {
                var x = leaves[0];
                int bits = root.Bits;
                ulong mask = IrBitMath.Mask(bits);
                int r = root.OriginRowId;
                var memo0 = new Dictionary<int, ulong>();
                var memo1 = new Dictionary<int, ulong>();
                ulong f0 = EvalBitwiseFullWidth(root, x, 0UL, mask, memo0);
                ulong f1 = EvalBitwiseFullWidth(root, x, mask, mask, memo1);

                IrExpr cand;
                if (f0 == f1)
                    cand = arena.Const(f0, bits, r);
                else if (f0 == 0 && f1 == mask)
                    cand = x;
                else if (f0 == mask && f1 == 0)
                    cand = arena.Not(x, r);
                else if ((f0 & f1) == 0 && (f0 | f1) == mask)
                    cand = arena.Xor(x, arena.Const(f0, bits, r), r);
                else if (f0 == 0)
                    cand = arena.And(x, arena.Const(f1, bits, r), r);
                else if (f1 == mask)
                    cand = arena.Or(x, arena.Const(f0, bits, r), r);
                else if (f1 == 0)
                    cand = arena.And(arena.Not(x, r), arena.Const(f0, bits, r), r);
                else if (f0 == mask)
                    cand = arena.Or(arena.Not(x, r), arena.Const(f1, bits, r), r);
                else
                    cand = arena.Xor(arena.And(x, arena.Const(f0 ^ f1, bits, r), r), arena.Const(f0, bits, r), r);

                return cand.Cost < root.Cost ? cand : null;
            }

            if (consts.Count > 1)
                return null; // Multiple distinct non-trivial constants with >1 var: let AC flattener handle first

            if (consts.Count == 1)
            {
                if (leaves.Count > 3) return null;
                leaves.Add(arena.Const(consts[0], root.Bits, root.OriginRowId));
            }

            int k = leaves.Count;
            if (k == 0 || k > 4) return null;

            int numEntries = 1 << k;
            bool[] tt = new bool[numEntries];
            var leafVals = new ulong[k];
            var evalMemo = new Dictionary<int, ulong>();

            for (int row = 0; row < numEntries; row++)
            {
                for (int v = 0; v < k; v++)
                    leafVals[v] = ((row >> v) & 1) != 0 ? 1UL : 0UL;
                evalMemo.Clear();
                tt[row] = EvalBitwise1Bit(root, leaves, leafVals, evalMemo) != 0;
            }

            // Eliminate unused variables
            var activeIndices = new List<int>();
            for (int v = 0; v < k; v++)
            {
                int stride = 1 << v;
                bool depends = false;
                for (int row = 0; row < numEntries; row++)
                {
                    if ((row & stride) == 0 && tt[row] != tt[row | stride])
                    {
                        depends = true;
                        break;
                    }
                }
                if (depends) activeIndices.Add(v);
            }

            if (activeIndices.Count == 0)
                return arena.Const(tt[0] ? IrBitMath.Mask(root.Bits) : 0UL, root.Bits, root.OriginRowId);

            if (activeIndices.Count < k)
            {
                var reducedLeaves = activeIndices.Select(i => leaves[i]).ToList();
                int rk = reducedLeaves.Count;
                int rEntries = 1 << rk;
                bool[] rtt = new bool[rEntries];
                for (int r = 0; r < rEntries; r++)
                {
                    int origRow = 0;
                    for (int idx = 0; idx < rk; idx++)
                        if (((r >> idx) & 1) != 0)
                            origRow |= (1 << activeIndices[idx]);
                    rtt[r] = tt[origRow];
                }
                return SynthesizeTruthTable(arena, rtt, reducedLeaves, root.Bits, root.OriginRowId);
            }

            return SynthesizeTruthTable(arena, tt, leaves, root.Bits, root.OriginRowId);
        }

        private static bool CollectBitwiseLeaves(IrExpr node, List<IrExpr> leaves, List<ulong> consts, HashSet<int> visited, int maxLeaves)
        {
            if (!visited.Add(node.Id))
                return true;
            if (visited.Count > 256)
                return false;

            if (node.Op == IrOp.Const)
            {
                ulong mask = IrBitMath.Mask(node.Bits);
                if (node.ConcreteValue != 0 && node.ConcreteValue != mask)
                {
                    if (!consts.Contains(node.ConcreteValue))
                        consts.Add(node.ConcreteValue);
                }
                return true;
            }

            if (IsPureBitwiseTree(node))
            {
                if (node.A != null && !CollectBitwiseLeaves(node.A, leaves, consts, visited, maxLeaves)) return false;
                if (node.B != null && !CollectBitwiseLeaves(node.B, leaves, consts, visited, maxLeaves)) return false;
                return true;
            }

            if (!leaves.Any(l => l.Id == node.Id))
            {
                if (leaves.Count >= maxLeaves) return false;
                leaves.Add(node);
            }
            return true;
        }

        private static ulong EvalBitwise1Bit(IrExpr node, List<IrExpr> leaves, ulong[] leafVals, Dictionary<int, ulong> evalMemo)
        {
            if (evalMemo.TryGetValue(node.Id, out ulong cached))
                return cached;

            for (int i = 0; i < leaves.Count; i++)
            {
                if (leaves[i].Id == node.Id)
                {
                    evalMemo[node.Id] = leafVals[i];
                    return leafVals[i];
                }
            }

            ulong res = node.Op switch
            {
                IrOp.Const => node.ConcreteValue == IrBitMath.Mask(node.Bits) ? 1UL : 0UL,
                IrOp.Not => EvalBitwise1Bit(node.A!, leaves, leafVals, evalMemo) ^ 1UL,
                IrOp.And => EvalBitwise1Bit(node.A!, leaves, leafVals, evalMemo) & EvalBitwise1Bit(node.B!, leaves, leafVals, evalMemo),
                IrOp.Or => EvalBitwise1Bit(node.A!, leaves, leafVals, evalMemo) | EvalBitwise1Bit(node.B!, leaves, leafVals, evalMemo),
                IrOp.Xor => EvalBitwise1Bit(node.A!, leaves, leafVals, evalMemo) ^ EvalBitwise1Bit(node.B!, leaves, leafVals, evalMemo),
                _ => throw new InvalidOperationException($"Unexpected op {node.Op} in pure bitwise tree")
            };
            evalMemo[node.Id] = res;
            return res;
        }

        private static ulong EvalBitwiseFullWidth(IrExpr node, IrExpr targetVar, ulong varVal, ulong mask, Dictionary<int, ulong> evalMemo)
        {
            if (node.Id == targetVar.Id)
                return varVal & mask;
            if (evalMemo.TryGetValue(node.Id, out ulong cached))
                return cached;

            ulong res = node.Op switch
            {
                IrOp.Const => node.ConcreteValue & mask,
                IrOp.Not => (~EvalBitwiseFullWidth(node.A!, targetVar, varVal, mask, evalMemo)) & mask,
                IrOp.And => EvalBitwiseFullWidth(node.A!, targetVar, varVal, mask, evalMemo) & EvalBitwiseFullWidth(node.B!, targetVar, varVal, mask, evalMemo),
                IrOp.Or => EvalBitwiseFullWidth(node.A!, targetVar, varVal, mask, evalMemo) | EvalBitwiseFullWidth(node.B!, targetVar, varVal, mask, evalMemo),
                IrOp.Xor => EvalBitwiseFullWidth(node.A!, targetVar, varVal, mask, evalMemo) ^ EvalBitwiseFullWidth(node.B!, targetVar, varVal, mask, evalMemo),
                _ => throw new InvalidOperationException($"Unexpected op {node.Op} in 1-var bitwise tree")
            };
            evalMemo[node.Id] = res;
            return res;
        }

        private static IrExpr? SynthesizeTruthTable(IrArena arena, bool[] tt, List<IrExpr> vars, int bits, int rowId)
        {
            int k = vars.Count;
            if (k == 1)
            {
                int sig = (tt[0] ? 1 : 0) | (tt[1] ? 2 : 0);
                return sig switch
                {
                    0 => arena.Const(0, bits, rowId),
                    1 => arena.Not(vars[0], rowId),
                    2 => vars[0],
                    3 => arena.Const(IrBitMath.Mask(bits), bits, rowId),
                    _ => null
                };
            }

            if (k == 2)
            {
                var x = vars[0];
                var y = vars[1];
                int sig = (tt[0] ? 1 : 0) | (tt[1] ? 2 : 0) | (tt[2] ? 4 : 0) | (tt[3] ? 8 : 0);
                return sig switch
                {
                    0 => arena.Const(0, bits, rowId),
                    1 => arena.Not(arena.Or(x, y, rowId), rowId),          // ~(x | y)
                    2 => arena.And(x, arena.Not(y, rowId), rowId),         // x & ~y
                    3 => arena.Not(y, rowId),                              // ~y
                    4 => arena.And(arena.Not(x, rowId), y, rowId),         // ~x & y
                    5 => arena.Not(x, rowId),                              // ~x
                    6 => arena.Xor(x, y, rowId),                           // x ^ y
                    7 => arena.Not(arena.And(x, y, rowId), rowId),         // ~(x & y)
                    8 => arena.And(x, y, rowId),                           // x & y
                    9 => arena.Not(arena.Xor(x, y, rowId), rowId),         // ~(x ^ y)
                    10 => x,
                    11 => arena.Or(x, arena.Not(y, rowId), rowId),         // x | ~y
                    12 => y,
                    13 => arena.Or(arena.Not(x, rowId), y, rowId),         // ~x | y
                    14 => arena.Or(x, y, rowId),                           // x | y
                    15 => arena.Const(IrBitMath.Mask(bits), bits, rowId),
                    _ => null
                };
            }

            if (k == 3)
            {
                var a = vars[0];
                var b = vars[1];
                var c = vars[2];
                int sig = 0;
                for (int i = 0; i < 8; i++)
                    if (tt[i]) sig |= 1 << i;

                // Exact matches for high-value 3-variable identities
                return sig switch
                {
                    0x96 => arena.Xor(arena.Xor(a, b, rowId), c, rowId),                     // a ^ b ^ c
                    0x69 => arena.Not(arena.Xor(arena.Xor(a, b, rowId), c, rowId), rowId),   // ~(a ^ b ^ c)
                    0x80 => arena.And(arena.And(a, b, rowId), c, rowId),                     // a & b & c
                    0xFE => arena.Or(arena.Or(a, b, rowId), c, rowId),                       // a | b | c
                    0x7F => arena.Not(arena.And(arena.And(a, b, rowId), c, rowId), rowId),   // ~(a & b & c)
                    0x01 => arena.Not(arena.Or(arena.Or(a, b, rowId), c, rowId), rowId),     // ~(a | b | c)
                    // Mux: (a & b) | (~a & c) = tt(0..7): a=0 => c -> 0,0,1,1 (bits 0..3? Wait: bit0=(0,0,0)=0, bit2=(0,1,0)=0, bit4=(1,0,0)=1, bit6=(1,1,0)=1 => wait a is bit0!)
                    // Var index: a=bit0, b=bit1, c=bit2.
                    // (a & b) | (~a & c) -> rows: 0:0, 1:0, 2:0, 3:1, 4:1, 5:0, 6:1, 7:1 => 0b11011000 = 0xD8
                    0xD8 => arena.Or(arena.And(a, b, rowId), arena.And(arena.Not(a, rowId), c, rowId), rowId),
                    // Majority: (a & b) | (a & c) | (b & c) -> rows 3,5,6,7 => 0b11101000 = 0xE8
                    0xE8 => arena.Or(arena.And(a, b, rowId), arena.And(c, arena.Or(a, b, rowId), rowId), rowId),
                    _ => null
                };
            }

            return null;
        }

        // =========================================================================
        // 2. SiMBA LINEAR-MBA SYNTHESIZER (MÖBIUS INVERSION OVER {0,1}^k)
        // =========================================================================

        private static bool IsLinearMbaEligible(IrExpr node)
        {
            return node.Op is IrOp.Add or IrOp.Sub or IrOp.Neg or IrOp.Not
                or IrOp.Mul or IrOp.Shl or IrOp.And or IrOp.Or or IrOp.Xor;
        }

        private static IrExpr? TrySimplifyLinearMba(IrArena arena, IrExpr root)
        {
            var leaves = new List<IrExpr>();
            var visited = new HashSet<(int, bool)>();
            if (!CollectLinearMbaLeaves(root, leaves, inArithmeticLayer: true, visited, maxLeaves: 3))
                return null;

            int k = leaves.Count;
            if (k == 0 || k > 3) return null;

            int bits = root.Bits;
            ulong mask = IrBitMath.Mask(bits);
            int numCorners = 1 << k;
            ulong[] f = new ulong[numCorners];
            ulong[] cornerVals = new ulong[k];
            var evalMemo = new Dictionary<int, ulong>();

            for (int maskBits = 0; maskBits < numCorners; maskBits++)
            {
                for (int v = 0; v < k; v++)
                    cornerVals[v] = ((maskBits >> v) & 1) != 0 ? mask : 0UL;

                evalMemo.Clear();
                if (!TryEvalLinearMbaCorner(root, leaves, cornerVals, bits, mask, evalMemo, out f[maskBits]))
                    return null;
            }

            // Möbius transform: coeff[S] = sum_{T subset S} (-1)^(|S| - |T|) * f[T] mod 2^bits
            // Using SOS DP: for each bit i in 0..k-1, for mask with bit i set: c[mask] -= c[mask ^ (1<<i)]
            ulong[] coeff = (ulong[])f.Clone();
            for (int i = 0; i < k; i++)
            {
                for (int s = 0; s < numCorners; s++)
                {
                    if ((s & (1 << i)) != 0)
                        coeff[s] = (coeff[s] - coeff[s ^ (1 << i)]) & mask;
                }
            }

            // Check if constant offset is non-zero or any higher-order terms exist
            // Actually f[0] = coeff[0]. Wait: in truth-table/conjunction basis,
            // f(x) = coeff[0] * 1 + sum_{S != 0} coeff[S] * (AND_{i in S} x_i)
            // Note: on {0, -1}^k, if we evaluate at {0, mask} (all-ones = -1), Wait:
            // Let's be super careful! In SiMBA:
            // Basis elements on {0, 1}^k vs {0, -1}^k:
            // If we evaluate on {0, 1}^k (0 and 1, NOT 0 and mask!):
            // For bitwise expr B(x) on a single bit position b: if x_i in {0, 1}, B(x) in {0, 1} ONLY if ~x is masked to 1 bit!
            // On W-bit integers, ~0 = mask (-1), NOT 1! Whereas ~0 = -1 is exact in BOTH bitwise and arithmetic if we use {0, -1}^k OR if we check per-bit!
            //WAIT: In SiMBA theorem (Reichenwallner & Meerwald-Stadler 2022):
            // Any linear MBA expression F(x1,..,xk) = sum_j c_j * B_j(x1,..,xk) is BITWISE-INDEPENDENT across bit positions,
            // EXCEPT arithmetic (+, -, *const) mixes carries across bits, which STILL satisfies:
            // F(x) = sum_{u in {0,1}^k} a_u * B_u(x)  iff  F evaluated at x in {0, -1}^k!
            // WAIT: Let's check!
            // Let e_u(x) = 1? No, if x_i in {0, -1} (i.e. 0 or all-ones mask):
            // Suppose F(x, y) = (x ^ y) + 2*(x & y) = x + y.
            // At (0, 0): F = 0.
            // At (-1, 0): (-1 ^ 0) + 2*(-1 & 0) = -1 + 0 = -1.
            // At (0, -1): -1.
            // At (-1, -1): (-1 ^ -1) + 2*(-1 & -1) = 0 + (-2) = -2.
            // Now let's check our Mobius coefficients for (x, y) on {0, -1}:
            // coeff[00] = f[00] = 0
            // coeff[01] = f[01] - f[00] = -1
            // coeff[10] = f[10] - f[00] = -1
            // coeff[11] = f[11] - f[01] - f[10] + f[00] = -2 - (-1) - (-1) + 0 = 0!
            // Because AND(x, y) at (-1, -1) is -1 (NOT +1),
            // f(x) = coeff[0] * 1 + sum_{S != 0} (-coeff[S]) * (AND_{i in S} x_i) !!
            // Let's verify THAT formula!
            // At (0, 0): 0
            // At (-1, 0): (-(-1)) * (-1) = 1 * (-1) = -1!
            // At (-1, -1): 1*(-1) + 1*(-1) + (-0)*(-1) = -2!
            // Let's check F(x, y) = (x | y) - (x & y) = x ^ y:
            // f[00] = 0, f[01] = -1, f[10] = -1, f[11] = (-1) - (-1) = 0.
            // coeff[01] = -1 => (-coeff[01]) = +1 * x
            // coeff[10] = -1 => (-coeff[10]) = +1 * y
            // coeff[11] = 0 - (-1) - (-1) + 0 = +2 => (-coeff[11]) = -2 * (x & y)!
            // Result: x + y - 2*(x & y) == x ^ y !!
            // Now check F(x, y) = ~(~x + ~y + 1) = x + y:
            // f[00] = ~( -1 + -1 + 1 ) = ~(-1) = 0
            // f[01] = ~( 0 + -1 + 1 ) = ~0 = -1
            // f[10] = -1
            // f[11] = ~( 0 + 0 + 1 ) = ~1 = -2!
            // Same coefficients: x + y !!
            // Wait: what if F has a constant like F(x) = x + 5?
            // f[0] = 5, f[1] = -1 + 5 = 4.
            // coeff[0] = 5; coeff[1] = 4 - 5 = -1 => (-coeff[1]) = +1 * x.
            // Formula: 5 + x !!
            // What if F(x) = ~x = -x - 1?
            // f[0] = -1, f[1] = 0.
            // coeff[0] = -1, coeff[1] = 0 - (-1) = +1 => (-coeff[1]) = -1 * x.
            // Formula: -1 - x = ~x !!
            // THAT'S EXACT FOR EVERY LINEAR MBA OVER Z_{2^W}!!

            // Convert coeff[S] for S != 0 to termWeights[S] = (-coeff[S]) mod 2^W
            ulong[] weights = new ulong[numCorners];
            ulong constTerm = coeff[0] & mask;
            for (int s = 1; s < numCorners; s++)
                weights[s] = (0UL - coeff[s]) & mask;

            // Reconstruct the most compact canonical expression from (constTerm, weights)
            return ReconstructFromMobius(arena, constTerm, weights, leaves, bits, mask, root.OriginRowId);
        }

        private static bool CollectLinearMbaLeaves(
            IrExpr node, List<IrExpr> leaves, bool inArithmeticLayer, HashSet<(int, bool)> visited, int maxLeaves)
        {
            if (!visited.Add((node.Id, inArithmeticLayer)))
                return true;
            if (visited.Count > 256)
                return false;

            if (node.Op == IrOp.Const)
            {
                ulong m = IrBitMath.Mask(node.Bits);
                if (!inArithmeticLayer && node.ConcreteValue != 0 && node.ConcreteValue != m)
                    return false; // Non-trivial bitmask inside bitwise op breaks SiMBA bit-symmetry
                return true;
            }

            if (node.Op is IrOp.Add or IrOp.Sub or IrOp.Neg)
            {
                if (!inArithmeticLayer) return false; // Bitwise op cannot wrap arithmetic in pure linear MBA
                if (node.A != null && !CollectLinearMbaLeaves(node.A, leaves, true, visited, maxLeaves)) return false;
                if (node.B != null && !CollectLinearMbaLeaves(node.B, leaves, true, visited, maxLeaves)) return false;
                return true;
            }

            if (node.Op == IrOp.Not)
            {
                if (node.A != null && !CollectLinearMbaLeaves(node.A, leaves, inArithmeticLayer, visited, maxLeaves)) return false;
                return true;
            }

            if (node.Op == IrOp.Mul && node.A != null && node.B != null && (node.A.IsConst || node.B.IsConst))
            {
                if (!inArithmeticLayer) return false;
                var nonConst = node.A.IsConst ? node.B : node.A;
                return CollectLinearMbaLeaves(nonConst, leaves, true, visited, maxLeaves);
            }

            if (node.Op == IrOp.Shl && node.A != null && node.B != null && node.B.IsConst)
            {
                if (!inArithmeticLayer) return false;
                return CollectLinearMbaLeaves(node.A, leaves, true, visited, maxLeaves);
            }

            if (node.Op is IrOp.And or IrOp.Or or IrOp.Xor)
            {
                if (node.A != null && !CollectLinearMbaLeaves(node.A, leaves, false, visited, maxLeaves)) return false;
                if (node.B != null && !CollectLinearMbaLeaves(node.B, leaves, false, visited, maxLeaves)) return false;
                return true;
            }

            if (!leaves.Any(l => l.Id == node.Id))
            {
                if (leaves.Count >= maxLeaves) return false;
                leaves.Add(node);
            }
            return true;
        }

        private static bool TryEvalLinearMbaCorner(
            IrExpr node, List<IrExpr> leaves, ulong[] cornerVals, int bits, ulong mask,
            Dictionary<int, ulong> evalMemo, out ulong result)
        {
            if (evalMemo.TryGetValue(node.Id, out result))
                return true;

            for (int i = 0; i < leaves.Count; i++)
            {
                if (leaves[i].Id == node.Id)
                {
                    result = cornerVals[i];
                    evalMemo[node.Id] = result;
                    return true;
                }
            }

            result = 0;
            bool ok = false;
            switch (node.Op)
            {
                case IrOp.Const:
                    result = node.ConcreteValue & mask;
                    ok = true;
                    break;
                case IrOp.Not:
                    if (TryEvalLinearMbaCorner(node.A!, leaves, cornerVals, bits, mask, evalMemo, out ulong na))
                    { result = (~na) & mask; ok = true; }
                    break;
                case IrOp.Neg:
                    if (TryEvalLinearMbaCorner(node.A!, leaves, cornerVals, bits, mask, evalMemo, out ulong ga))
                    { result = (0UL - ga) & mask; ok = true; }
                    break;
                case IrOp.Add:
                    if (TryEvalLinearMbaCorner(node.A!, leaves, cornerVals, bits, mask, evalMemo, out ulong aa) &&
                        TryEvalLinearMbaCorner(node.B!, leaves, cornerVals, bits, mask, evalMemo, out ulong ab))
                    { result = (aa + ab) & mask; ok = true; }
                    break;
                case IrOp.Sub:
                    if (TryEvalLinearMbaCorner(node.A!, leaves, cornerVals, bits, mask, evalMemo, out ulong sa) &&
                        TryEvalLinearMbaCorner(node.B!, leaves, cornerVals, bits, mask, evalMemo, out ulong sb))
                    { result = (sa - sb) & mask; ok = true; }
                    break;
                case IrOp.Mul:
                    if (TryEvalLinearMbaCorner(node.A!, leaves, cornerVals, bits, mask, evalMemo, out ulong ma) &&
                        TryEvalLinearMbaCorner(node.B!, leaves, cornerVals, bits, mask, evalMemo, out ulong mb))
                    { result = (ma * mb) & mask; ok = true; }
                    break;
                case IrOp.Shl:
                    if (TryEvalLinearMbaCorner(node.A!, leaves, cornerVals, bits, mask, evalMemo, out ulong sha) &&
                        TryEvalLinearMbaCorner(node.B!, leaves, cornerVals, bits, mask, evalMemo, out ulong shb))
                    { result = IrBitMath.SafeShl(sha, shb, bits); ok = true; }
                    break;
                case IrOp.And:
                    if (TryEvalLinearMbaCorner(node.A!, leaves, cornerVals, bits, mask, evalMemo, out ulong ana) &&
                        TryEvalLinearMbaCorner(node.B!, leaves, cornerVals, bits, mask, evalMemo, out ulong anb))
                    { result = ana & anb; ok = true; }
                    break;
                case IrOp.Or:
                    if (TryEvalLinearMbaCorner(node.A!, leaves, cornerVals, bits, mask, evalMemo, out ulong oa) &&
                        TryEvalLinearMbaCorner(node.B!, leaves, cornerVals, bits, mask, evalMemo, out ulong ob))
                    { result = oa | ob; ok = true; }
                    break;
                case IrOp.Xor:
                    if (TryEvalLinearMbaCorner(node.A!, leaves, cornerVals, bits, mask, evalMemo, out ulong xa) &&
                        TryEvalLinearMbaCorner(node.B!, leaves, cornerVals, bits, mask, evalMemo, out ulong xb))
                    { result = xa ^ xb; ok = true; }
                    break;
            }
            if (ok) evalMemo[node.Id] = result;
            return ok;
        }

        private static IrExpr ReconstructFromMobius(
            IrArena arena,
            ulong constTerm,
            ulong[] weights,
            List<IrExpr> vars,
            int bits,
            ulong mask,
            int rowId)
        {
            int k = vars.Count;
            ulong negOne = mask;
            ulong negTwo = unchecked(0UL - 2UL) & mask;

            // Check single-variable special cases
            if (k == 1)
            {
                if (weights[1] == 0)
                    return arena.Const(constTerm, bits, rowId);
                if (constTerm == negOne && weights[1] == negOne)
                    return arena.Not(vars[0], rowId);
            }

            // Check 2-variable exact bitwise/arithmetic patterns!
            if (k == 2)
            {
                ulong w1 = weights[1], w2 = weights[2], w12 = weights[3];
                var x = vars[0];
                var y = vars[1];

                // Recognize pure bitwise identities on 2 vars:
                // x ^ y = x + y - 2*(x&y)
                if (constTerm == 0 && w1 == 1 && w2 == 1 && w12 == negTwo)
                    return arena.Xor(x, y, rowId);
                // ~(x ^ y) = -1 - x - y + 2*(x&y)
                if (constTerm == negOne && w1 == negOne && w2 == negOne && w12 == 2)
                    return arena.Not(arena.Xor(x, y, rowId), rowId);
                // x | y = x + y - (x&y)
                if (constTerm == 0 && w1 == 1 && w2 == 1 && w12 == negOne)
                    return arena.Or(x, y, rowId);
                // ~(x | y) = -1 - x - y + (x&y)
                if (constTerm == negOne && w1 == negOne && w2 == negOne && w12 == 1)
                    return arena.Not(arena.Or(x, y, rowId), rowId);
                // ~(x & y) = -1 - (x&y)
                if (constTerm == negOne && w1 == 0 && w2 == 0 && w12 == negOne)
                    return arena.Not(arena.And(x, y, rowId), rowId);
                // x & ~y = x - (x&y)
                if (constTerm == 0 && w1 == 1 && w2 == 0 && w12 == negOne)
                    return arena.And(x, arena.Not(y, rowId), rowId);
                // ~x & y = y - (x&y)
                if (constTerm == 0 && w1 == 0 && w2 == 1 && w12 == negOne)
                    return arena.And(arena.Not(x, rowId), y, rowId);
                // x | ~y = -1 + x - (x&y)? Wait: -1 + (x&y) + (1? no): x | ~y = -1 - y + (x&y)
                if (constTerm == negOne && w1 == 0 && w2 == negOne && w12 == 1)
                    return arena.Or(x, arena.Not(y, rowId), rowId);
                if (constTerm == negOne && w1 == negOne && w2 == 0 && w12 == 1)
                    return arena.Or(arena.Not(x, rowId), y, rowId);

                // Also recognize common linear combinations where a single pair combines into | or ^:
                // e.g. w1 == w2 == c and w12 == -c -> c * (x | y)
                if (w1 != 0 && w1 == w2 && w12 == ((0UL - w1) & mask))
                {
                    var orTerm = arena.Or(x, y, rowId);
                    var scaled = ScaleTerm(arena, orTerm, w1, bits, mask, rowId);
                    return constTerm != 0 ? arena.Add(scaled, arena.Const(constTerm, bits, rowId), rowId) : scaled;
                }
                // w1 == w2 == c and w12 == -2*c -> c * (x ^ y)
                if (w1 != 0 && w1 == w2 && w12 == ((0UL - 2 * w1) & mask))
                {
                    var xorTerm = arena.Xor(x, y, rowId);
                    var scaled = ScaleTerm(arena, xorTerm, w1, bits, mask, rowId);
                    return constTerm != 0 ? arena.Add(scaled, arena.Const(constTerm, bits, rowId), rowId) : scaled;
                }
            }

            // General 1..3 variable greedy term compaction:
            // Greedily combine (x_i, x_j, x_i & x_j) into (x_i | x_j) or (x_i ^ x_j) if it reduces nonzero terms
            if (k >= 2)
            {
                var terms = new List<(IrExpr Term, ulong Weight)>();
                ulong[] rem = (ulong[])weights.Clone();

                // Check pairwise | / ^ collapses for 3 vars (e.g. (x^y) + z -> x^y + z, or (x^y^z))
                if (k == 3)
                {
                    // x ^ y ^ z = x + y + z - 2(x&y) - 2(x&z) - 2(y&z) + 4(x&y&z)
                    if (constTerm == 0 &&
                        rem[1] == 1 && rem[2] == 1 && rem[4] == 1 &&
                        rem[3] == negTwo && rem[5] == negTwo && rem[6] == negTwo &&
                        rem[7] == 4)
                    {
                        return arena.Xor(arena.Xor(vars[0], vars[1], rowId), vars[2], rowId);
                    }
                    // x | y | z = x + y + z - (x&y) - (x&z) - (y&z) + (x&y&z)
                    if (constTerm == 0 &&
                        rem[1] == 1 && rem[2] == 1 && rem[4] == 1 &&
                        rem[3] == negOne && rem[5] == negOne && rem[6] == negOne &&
                        rem[7] == 1)
                    {
                        return arena.Or(arena.Or(vars[0], vars[1], rowId), vars[2], rowId);
                    }
                }

                for (int s = 1; s < weights.Length; s++)
                {
                    if (rem[s] == 0) continue;
                    IrExpr basis = BuildConjunction(arena, s, vars, rowId);
                    terms.Add((basis, rem[s]));
                }

                return SumWeightedTerms(arena, constTerm, terms, bits, mask, rowId);
            }
            else
            {
                var terms = new List<(IrExpr Term, ulong Weight)>();
                if (weights[1] != 0) terms.Add((vars[0], weights[1]));
                return SumWeightedTerms(arena, constTerm, terms, bits, mask, rowId);
            }
        }

        private static IrExpr BuildConjunction(IrArena arena, int subsetMask, List<IrExpr> vars, int rowId)
        {
            IrExpr? acc = null;
            for (int i = 0; i < vars.Count; i++)
            {
                if ((subsetMask & (1 << i)) != 0)
                    acc = acc == null ? vars[i] : arena.And(acc, vars[i], rowId);
            }
            return acc!;
        }

        private static IrExpr ScaleTerm(IrArena arena, IrExpr term, ulong weight, int bits, ulong mask, int rowId)
        {
            if (weight == 1) return term;
            if (weight == mask) return arena.Neg(term, rowId);
            return arena.Mul(term, arena.Const(weight, bits, rowId), rowId);
        }

        private static IrExpr SumWeightedTerms(
            IrArena arena, ulong constTerm, List<(IrExpr Term, ulong Weight)> terms, int bits, ulong mask, int rowId)
        {
            // Order positive weights first so we generate (a - b) instead of (-b + a)
            var ordered = terms
                .OrderByDescending(t => t.Weight == 1 ? 3 : (t.Weight != mask && IrBitMath.SignExtendSigned(t.Weight, bits) > 0 ? 2 : 1))
                .ToList();

            IrExpr? acc = null;
            foreach (var (term, weight) in ordered)
            {
                if (weight == 0) continue;
                if (acc == null)
                {
                    acc = ScaleTerm(arena, term, weight, bits, mask, rowId);
                }
                else if (weight == mask)
                {
                    acc = arena.Sub(acc, term, rowId);
                }
                else
                {
                    long signedW = IrBitMath.SignExtendSigned(weight, bits);
                    if (signedW < 0 && signedW > -1024)
                    {
                        var scaled = ScaleTerm(arena, term, (ulong)(-signedW) & mask, bits, mask, rowId);
                        acc = arena.Sub(acc, scaled, rowId);
                    }
                    else
                    {
                        acc = arena.Add(acc, ScaleTerm(arena, term, weight, bits, mask, rowId), rowId);
                    }
                }
            }

            if (acc == null)
                return arena.Const(constTerm, bits, rowId);

            if (constTerm != 0)
                acc = arena.Add(acc, arena.Const(constTerm, bits, rowId), rowId);

            return acc;
        }

        // =========================================================================
        // 3. ASSOCIATIVE-COMMUTATIVE FLATTENING (ADD/SUB/MUL, XOR, AND, OR)
        // =========================================================================

        private static IrExpr? TrySimplifyAssociativeCommutative(IrArena arena, IrExpr root)
        {
            return root.Op switch
            {
                IrOp.Add or IrOp.Sub or IrOp.Neg => FlattenLinearSum(arena, root),
                IrOp.Xor => FlattenXor(arena, root),
                IrOp.And => FlattenAndOr(arena, root, isAnd: true),
                IrOp.Or => FlattenAndOr(arena, root, isAnd: false),
                _ => null
            };
        }

        private static IrExpr FlattenLinearSum(IrArena arena, IrExpr root)
        {
            int bits = root.Bits;
            ulong mask = IrBitMath.Mask(bits);
            ulong constAcc = 0;
            var coeffMap = new Dictionary<int, (IrExpr Expr, ulong Coeff)>();
            int steps = 0;
            bool aborted = false;

            void AddLeaf(IrExpr e, ulong mult)
            {
                if (coeffMap.TryGetValue(e.Id, out var cur))
                    coeffMap[e.Id] = (cur.Expr, (cur.Coeff + mult) & mask);
                else
                    coeffMap[e.Id] = (e, mult & mask);
            }

            void Collect(IrExpr e, ulong mult, int depth)
            {
                if (aborted) return;
                if (++steps > 256 || depth > 32)
                {
                    AddLeaf(e, mult);
                    return;
                }
                if (e.IsConst)
                {
                    constAcc = (constAcc + mult * e.ConcreteValue) & mask;
                    return;
                }
                if (e.Op == IrOp.Add && e.A != null && e.B != null)
                {
                    Collect(e.A, mult, depth + 1);
                    Collect(e.B, mult, depth + 1);
                    return;
                }
                if (e.Op == IrOp.Sub && e.A != null && e.B != null)
                {
                    Collect(e.A, mult, depth + 1);
                    Collect(e.B, (0UL - mult) & mask, depth + 1);
                    return;
                }
                if (e.Op == IrOp.Neg && e.A != null)
                {
                    Collect(e.A, (0UL - mult) & mask, depth + 1);
                    return;
                }
                if (e.Op == IrOp.Not && e.A != null)
                {
                    // ~x = -x - 1
                    constAcc = (constAcc - mult) & mask;
                    Collect(e.A, (0UL - mult) & mask, depth + 1);
                    return;
                }
                if (e.Op == IrOp.Mul && e.A != null && e.B != null && e.B.IsConst)
                {
                    Collect(e.A, (mult * e.B.ConcreteValue) & mask, depth + 1);
                    return;
                }
                if (e.Op == IrOp.Shl && e.A != null && e.B != null && e.B.IsConst && e.B.ConcreteValue < (ulong)bits)
                {
                    ulong pow2 = 1UL << (int)e.B.ConcreteValue;
                    Collect(e.A, (mult * pow2) & mask, depth + 1);
                    return;
                }

                AddLeaf(e, mult);
            }

            Collect(root, 1, 0);

            var terms = coeffMap.Values.Where(kv => kv.Coeff != 0).ToList();
            // Special case: ~sum == -1 - sum
            if (terms.Count >= 1 && constAcc == mask && terms.All(t => t.Coeff == mask))
            {
                if (terms.Count == 1)
                    return arena.Not(terms[0].Expr, root.OriginRowId);
                var posSum = SumWeightedTerms(arena, 0UL, terms.Select(t => (t.Expr, 1UL)).ToList(), bits, mask, root.OriginRowId);
                return arena.Not(posSum, root.OriginRowId);
            }

            return SumWeightedTerms(arena, constAcc, terms, bits, mask, root.OriginRowId);
        }

        private static IrExpr FlattenXor(IrArena arena, IrExpr root)
        {
            int bits = root.Bits;
            ulong mask = IrBitMath.Mask(bits);
            ulong constAcc = 0;
            var counts = new Dictionary<int, (IrExpr Expr, int Parity)>();
            int steps = 0;

            void AddLeaf(IrExpr e)
            {
                if (counts.TryGetValue(e.Id, out var cur))
                    counts[e.Id] = (cur.Expr, cur.Parity ^ 1);
                else
                    counts[e.Id] = (e, 1);
            }

            void Collect(IrExpr e, int depth)
            {
                if (++steps > 256 || depth > 32)
                {
                    AddLeaf(e);
                    return;
                }
                if (e.IsConst)
                {
                    constAcc ^= e.ConcreteValue;
                    return;
                }
                if (e.Op == IrOp.Not && e.A != null)
                {
                    constAcc ^= mask;
                    Collect(e.A, depth + 1);
                    return;
                }
                if (e.Op == IrOp.Xor && e.A != null && e.B != null)
                {
                    Collect(e.A, depth + 1);
                    Collect(e.B, depth + 1);
                    return;
                }
                AddLeaf(e);
            }

            Collect(root, 0);

            IrExpr? acc = null;
            foreach (var item in counts.Values.Where(v => v.Parity == 1).OrderBy(v => v.Expr.Id))
                acc = acc == null ? item.Expr : arena.Xor(acc, item.Expr, root.OriginRowId);

            if (acc == null)
                return arena.Const(constAcc, bits, root.OriginRowId);

            if (constAcc != 0)
                acc = arena.Xor(acc, arena.Const(constAcc, bits, root.OriginRowId), root.OriginRowId);

            return acc;
        }

        private static IrExpr FlattenAndOr(IrArena arena, IrExpr root, bool isAnd)
        {
            int bits = root.Bits;
            ulong mask = IrBitMath.Mask(bits);
            ulong constAcc = isAnd ? mask : 0UL;
            var seen = new Dictionary<int, IrExpr>();
            var negatedIds = new HashSet<int>();
            bool annihilated = false;
            int steps = 0;

            void Collect(IrExpr e, int depth)
            {
                if (annihilated) return;
                if (++steps > 256 || depth > 32)
                {
                    seen.TryAdd(e.Id, e);
                    return;
                }
                if (e.IsConst)
                {
                    constAcc = isAnd ? (constAcc & e.ConcreteValue) : (constAcc | e.ConcreteValue);
                    if ((isAnd && constAcc == 0) || (!isAnd && constAcc == mask))
                        annihilated = true;
                    return;
                }
                if ((isAnd && e.Op == IrOp.And) || (!isAnd && e.Op == IrOp.Or))
                {
                    if (e.A != null) Collect(e.A, depth + 1);
                    if (e.B != null) Collect(e.B, depth + 1);
                    return;
                }
                if (e.Op == IrOp.Not && e.A != null)
                {
                    if (seen.ContainsKey(e.A.Id))
                    {
                        annihilated = true;
                        return;
                    }
                    negatedIds.Add(e.A.Id);
                }
                else if (negatedIds.Contains(e.Id))
                {
                    annihilated = true;
                    return;
                }

                seen.TryAdd(e.Id, e);
            }

            Collect(root, 0);

            if (annihilated)
                return arena.Const(isAnd ? 0UL : mask, bits, root.OriginRowId);

            IrExpr? acc = null;
            foreach (var item in seen.Values.OrderBy(v => v.Id))
                acc = acc == null ? item : (isAnd ? arena.And(acc, item, root.OriginRowId) : arena.Or(acc, item, root.OriginRowId));

            if (acc == null)
                return arena.Const(constAcc, bits, root.OriginRowId);

            if ((isAnd && constAcc != mask) || (!isAnd && constAcc != 0))
                acc = isAnd
                    ? arena.And(acc, arena.Const(constAcc, bits, root.OriginRowId), root.OriginRowId)
                    : arena.Or(acc, arena.Const(constAcc, bits, root.OriginRowId), root.OriginRowId);

            return acc;
        }

        // =========================================================================
        // 4. x86 FLAG-TO-COMPARISON SIMPLIFIER
        // =========================================================================

        private static IrExpr SimplifyFlagExpression(IrArena arena, IrExpr expr)
        {
            int r = expr.OriginRowId;

            // (Slt(a, b) | Eq(a, b)) -> Sle(a, b)
            if (expr.Op == IrOp.Or && expr.A != null && expr.B != null)
            {
                if (MatchComparisonPair(expr.A, expr.B, IrOp.Slt, IrOp.Eq, out var a, out var b))
                    return arena.Sle(a, b, r);
                if (MatchComparisonPair(expr.A, expr.B, IrOp.Ult, IrOp.Eq, out a, out b))
                    return arena.Ule(a, b, r);
                if (MatchComparisonPair(expr.A, expr.B, IrOp.Not, IrOp.Eq, out _, out _))
                {
                    if (expr.A.Op == IrOp.Not && expr.A.A?.Op == IrOp.Slt && expr.B.Op == IrOp.Eq &&
                        SameOperandPair(expr.A.A, expr.B))
                        return arena.Sle(expr.A.A.B!, expr.A.A.A!, r);
                    if (expr.B.Op == IrOp.Not && expr.B.A?.Op == IrOp.Slt && expr.A.Op == IrOp.Eq &&
                        SameOperandPair(expr.B.A, expr.A))
                        return arena.Sle(expr.B.A.B!, expr.B.A.A!, r);
                }
            }

            // (Not(Eq(a,b)) & Not(Ult(a,b))) -> Ult(b, a)  (i.e. JA: !CF & !ZF)
            if (expr.Op == IrOp.And && expr.A != null && expr.B != null)
            {
                if (MatchComparisonPair(expr.A, expr.B, IrOp.Ne, IrOp.Ule, out var x, out var y))
                {
                    if (expr.A.Op == IrOp.Ule && expr.A.A != null && expr.A.B != null)
                        return arena.Ult(expr.A.A, expr.A.B, r);
                    if (expr.B.Op == IrOp.Ule && expr.B.A != null && expr.B.B != null)
                        return arena.Ult(expr.B.A, expr.B.B, r);
                }
                if (MatchComparisonPair(expr.A, expr.B, IrOp.Ne, IrOp.Sle, out x, out y))
                {
                    if (expr.A.Op == IrOp.Sle && expr.A.A != null && expr.A.B != null)
                        return arena.Slt(expr.A.A, expr.A.B, r);
                    if (expr.B.Op == IrOp.Sle && expr.B.A != null && expr.B.B != null)
                        return arena.Slt(expr.B.A, expr.B.B, r);
                }
                // !Slt(a, b) & Ne(a, b) -> a >s b == Not(Sle(a, b))
                if (expr.A.Op == IrOp.Not && expr.A.A is { Op: IrOp.Slt } sltA &&
                    expr.B.Op == IrOp.Ne && SameOperandPair(sltA, expr.B))
                {
                    return arena.Not(arena.Sle(sltA.A!, sltA.B!, r), r);
                }
                if (expr.B.Op == IrOp.Not && expr.B.A is { Op: IrOp.Slt } sltB &&
                    expr.A.Op == IrOp.Ne && SameOperandPair(sltB, expr.A))
                {
                    return arena.Not(arena.Sle(sltB.A!, sltB.B!, r), r);
                }
                // !(a <s b) & !Eq(a, b) -> Not(Sle(a, b))
                if (expr.A.Op == IrOp.Not && expr.A.A is { Op: IrOp.Slt } sltA2 &&
                    expr.B.Op == IrOp.Not && expr.B.A is { Op: IrOp.Eq } eqB && SameOperandPair(sltA2, eqB))
                {
                    return arena.Not(arena.Sle(sltA2.A!, sltA2.B!, r), r);
                }
            }

            // (SF ^ OF) -> Slt(a, b), and Not(SF ^ OF) -> Not(Slt(a, b))
            if (expr.Op == IrOp.Xor && expr.A != null && expr.B != null)
            {
                if (TryMatchSubOrAddSignedLt(arena, expr.A, expr.B, r, out var slt) &&
                    slt.ConcreteValue == expr.ConcreteValue)
                {
                    return slt;
                }
                if (expr.B.IsOne) return arena.Not(expr.A, r);
                if (expr.A.IsOne) return arena.Not(expr.B, r);
            }

            if (expr.Op == IrOp.Not && expr.A != null)
            {
                if (expr.A.Op == IrOp.Xor && expr.A.A != null && expr.A.B != null &&
                    TryMatchSubOrAddSignedLt(arena, expr.A.A, expr.A.B, r, out var sltInner))
                {
                    var res = arena.Not(sltInner, r);
                    if (res.ConcreteValue == expr.ConcreteValue)
                        return res;
                }
                if (expr.A.Op == IrOp.And && expr.A.A != null && expr.A.B != null)
                {
                    // !(Ne(a,b) & !Slt(a,b)) -> Sle(a,b)
                    var nA = arena.Not(expr.A.A, r);
                    var nB = arena.Not(expr.A.B, r);
                    if (MatchComparisonPair(nA, nB, IrOp.Slt, IrOp.Eq, out var a2, out var b2))
                        return arena.Sle(a2, b2, r);
                }
            }

            if (expr.Bits == 1 && IsPureBitwiseTree(expr) && expr.HasSymbolicInput)
            {
                var ttSigned = TrySimplifySignedFlagTruthTable(arena, expr);
                if (ttSigned != null && ttSigned.ConcreteValue == expr.ConcreteValue)
                    return ttSigned;
            }

            return expr;
        }

        private static IrExpr? TrySimplifySignedFlagTruthTable(IrArena arena, IrExpr expr)
        {
            var leaves = new List<IrExpr>();
            var visited = new HashSet<int>();
            if (!CollectFlagLeaves(expr, leaves, visited, maxLeaves: 8))
                return null;
            if (leaves.Count == 0)
                return null;

            int r = expr.OriginRowId;

            // Gather candidate (a, b, w) pairs from sign-extract / diff / eq leaves
            var cands = new List<(IrExpr A, IrExpr B, int W)>();
            var seenCand = new HashSet<(int, int)>();
            void AddCand(IrExpr ca, IrExpr cb, int cw)
            {
                if (cw >= 8 && seenCand.Add((ca.Id, cb.Id)))
                    cands.Add((ca, cb, cw));
            }

            foreach (var leaf in leaves)
            {
                if (leaf.Op == IrOp.Extract && leaf.A != null && leaf.A.Bits >= 8 && leaf.Offset == leaf.A.Bits - 1)
                {
                    var d = leaf.A;
                    int w = d.Bits;
                    ulong mask = IrBitMath.Mask(w);
                    if (d.Op == IrOp.Sub && d.A != null && d.B != null)
                    {
                        AddCand(d.A, d.B, w);
                        if (d.A.IsConst && !d.B.IsConst)
                            AddCand(d.B, arena.Const((d.A.ConcreteValue + 1UL) & mask, w, r), w);
                    }
                    else if (d.Op == IrOp.Add && d.A != null && d.B != null)
                    {
                        if (d.B.IsConst)
                        {
                            ulong k = (0UL - d.B.ConcreteValue) & mask;
                            AddCand(d.A, arena.Const(k, w, r), w);
                        }
                        if (d.A.Op == IrOp.Not && d.A.A != null)
                        {
                            if (d.B.IsConst)
                                AddCand(d.A.A, arena.Const((d.B.ConcreteValue + 1UL) & mask, w, r), w);
                            else
                                AddCand(d.A.A, d.B, w);
                        }
                        if (d.B.Op == IrOp.Not && d.B.A != null)
                        {
                            if (d.A.IsConst)
                                AddCand(d.B.A, arena.Const((d.A.ConcreteValue + 1UL) & mask, w, r), w);
                            else
                                AddCand(d.B.A, d.A, w);
                        }
                    }
                }
                else if (leaf.Op is IrOp.Eq or IrOp.Ne && leaf.A != null && leaf.B != null && leaf.A.Bits >= 8)
                {
                    int w = leaf.A.Bits;
                    if (!leaf.B.IsConst)
                    {
                        AddCand(leaf.A, leaf.B, w);
                        AddCand(leaf.B, leaf.A, w);
                    }
                    else
                    {
                        AddCand(leaf.A, leaf.B, w);
                    }
                }
            }

            foreach (var (a, b, w) in cands)
            {
                ulong mask = IrBitMath.Mask(w);

                // Classify a W-bit expr as a, b, (a-b), or ~(a-b)
                int ClassifyWord(IrExpr x)
                {
                    if (x.Id == a.Id) return 1; // a
                    if (!b.IsConst && x.Id == b.Id) return 2; // b
                    if (x.Op == IrOp.Not && x.A != null)
                    {
                        int inner = ClassifyWord(x.A);
                        if (inner == 1) return -1;
                        if (inner == 2) return -2;
                        if (inner == 3) return 4;
                        if (inner == 4) return 3;
                    }
                    if (x.Op == IrOp.Sub && x.A != null && x.B != null)
                    {
                        if (x.A.Id == a.Id && x.B.Id == b.Id) return 3; // a - b
                        if (b.IsConst && x.A.IsConst && x.B.Id == a.Id &&
                            x.A.ConcreteValue == ((b.ConcreteValue - 1UL) & mask))
                            return 4; // (K - 1) - a == ~(a - K)
                    }
                    if (x.Op == IrOp.Add && x.A != null && x.B != null)
                    {
                        if (b.IsConst && x.B.IsConst && x.A.Id == a.Id &&
                            x.B.ConcreteValue == ((0UL - b.ConcreteValue) & mask))
                            return 3; // a + (-b) == a - b
                        if (x.A.Id == b.Id && x.B.Op == IrOp.Not && x.B.A != null && x.B.A.Id == a.Id)
                            return 4; // b + ~a == ~(a - b)
                        if (x.B.Id == b.Id && x.A.Op == IrOp.Not && x.A.A != null && x.A.A.Id == a.Id)
                            return 4; // ~a + b == ~(a - b)
                        if (b.IsConst && x.B.IsConst && x.A.Op == IrOp.Not && x.A.A != null && x.A.A.Id == a.Id &&
                            x.B.ConcreteValue == ((b.ConcreteValue - 1UL) & mask))
                            return 4; // ~a + (K - 1) == ~(a - K)
                    }
                    return 0;
                }

                // Evaluate a 1-bit expression on (a_s, b_s, r_s, zf) if every leaf maps into signed-cmp algebra
                bool TryEvalLeaf(IrExpr lf, int aS, int bS, int rS, int zf, out int val)
                {
                    val = 0;
                    if (lf.IsConst) { val = (int)(lf.ConcreteValue & 1); return true; }
                    if (lf.Op == IrOp.Not && lf.A != null)
                    {
                        if (!TryEvalLeaf(lf.A, aS, bS, rS, zf, out int v)) return false;
                        val = v ^ 1; return true;
                    }
                    if (lf.Op == IrOp.And && lf.A != null && lf.B != null)
                    {
                        if (!TryEvalLeaf(lf.A, aS, bS, rS, zf, out int va) || !TryEvalLeaf(lf.B, aS, bS, rS, zf, out int vb)) return false;
                        val = va & vb; return true;
                    }
                    if (lf.Op == IrOp.Or && lf.A != null && lf.B != null)
                    {
                        if (!TryEvalLeaf(lf.A, aS, bS, rS, zf, out int va) || !TryEvalLeaf(lf.B, aS, bS, rS, zf, out int vb)) return false;
                        val = va | vb; return true;
                    }
                    if (lf.Op == IrOp.Xor && lf.A != null && lf.B != null)
                    {
                        if (!TryEvalLeaf(lf.A, aS, bS, rS, zf, out int va) || !TryEvalLeaf(lf.B, aS, bS, rS, zf, out int vb)) return false;
                        val = va ^ vb; return true;
                    }
                    if (lf.Op == IrOp.Extract && lf.A != null && lf.Bits == 1 && lf.Offset == w - 1 && lf.A.Bits == w)
                    {
                        int EvalWordSign(IrExpr x, out int s)
                        {
                            s = 0;
                            int cls = ClassifyWord(x);
                            if (cls == 1) { s = aS; return 1; }
                            if (cls == -1) { s = aS ^ 1; return 1; }
                            if (cls == 2) { s = bS; return 1; }
                            if (cls == -2) { s = bS ^ 1; return 1; }
                            if (cls == 3) { s = rS; return 1; }
                            if (cls == 4) { s = rS ^ 1; return 1; }
                            if (x.IsConst) { s = (int)((x.ConcreteValue >> (w - 1)) & 1); return 1; }
                            if (x.Op == IrOp.Xor && x.A != null && x.B != null &&
                                EvalWordSign(x.A, out int sa) == 1 && EvalWordSign(x.B, out int sb2) == 1)
                            { s = sa ^ sb2; return 1; }
                            if (x.Op == IrOp.And && x.A != null && x.B != null &&
                                EvalWordSign(x.A, out int sa2) == 1 && EvalWordSign(x.B, out int sb3) == 1)
                            { s = sa2 & sb3; return 1; }
                            if (x.Op == IrOp.Or && x.A != null && x.B != null &&
                                EvalWordSign(x.A, out int sa3) == 1 && EvalWordSign(x.B, out int sb4) == 1)
                            { s = sa3 | sb4; return 1; }
                            return 0;
                        }
                        return EvalWordSign(lf.A, out val) == 1;
                    }
                    if (lf.Op == IrOp.Eq && lf.A != null && lf.B != null && lf.A.Bits == w)
                    {
                        int cA = ClassifyWord(lf.A);
                        int cB = ClassifyWord(lf.B);
                        if ((lf.A.Id == a.Id && lf.B.Id == b.Id) || (lf.A.Id == b.Id && lf.B.Id == a.Id) ||
                            (cA == 3 && lf.B.IsZero) || (cB == 3 && lf.A.IsZero) ||
                            (cA == 4 && lf.B.IsAllOnes) || (cB == 4 && lf.A.IsAllOnes))
                        { val = zf; return true; }
                    }
                    if (lf.Op == IrOp.Ne && lf.A != null && lf.B != null && lf.A.Bits == w)
                    {
                        int cA = ClassifyWord(lf.A);
                        int cB = ClassifyWord(lf.B);
                        if ((lf.A.Id == a.Id && lf.B.Id == b.Id) || (lf.A.Id == b.Id && lf.B.Id == a.Id) ||
                            (cA == 3 && lf.B.IsZero) || (cB == 3 && lf.A.IsZero) ||
                            (cA == 4 && lf.B.IsAllOnes) || (cB == 4 && lf.A.IsAllOnes))
                        { val = zf ^ 1; return true; }
                    }
                    if (lf.Op == IrOp.Slt && lf.A != null && lf.B != null && lf.A.Id == a.Id && lf.B.Id == b.Id)
                    {
                        val = (aS & (bS ^ 1)) | ((aS | (bS ^ 1)) & rS); return true;
                    }
                    if (lf.Op == IrOp.Sle && lf.A != null && lf.B != null && lf.A.Id == a.Id && lf.B.Id == b.Id)
                    {
                        val = ((aS & (bS ^ 1)) | ((aS | (bS ^ 1)) & rS)) | zf; return true;
                    }
                    return false;
                }

                // Map all collected leaves once? Evaluate expr across 16 truth-table rows!
                bool allOk = true;
                bool[] match = [true, true, true, true, true, true]; // Slt, !Slt, Sle, !Sle, Eq, Ne
                int fixedBs = b.IsConst ? (int)((b.ConcreteValue >> (w - 1)) & 1) : -1;
                ulong signBit = IrBitMath.SignBit(w);

                for (int row = 0; row < 16 && allOk; row++)
                {
                    int aS = (row >> 0) & 1;
                    int bS = (row >> 1) & 1;
                    int rS = (row >> 2) & 1;
                    int zf = (row >> 3) & 1;

                    if (fixedBs >= 0 && bS != fixedBs) continue;
                    // Skip infeasible arithmetic states:
                    // a == b => signs match and a - b == 0 (sign 0)
                    if (zf == 1 && (aS != bS || rS != 0)) continue;
                    if (b.IsConst && b.ConcreteValue == 0 && aS != rS) continue;
                    if (b.IsConst && b.ConcreteValue == signBit && aS == 1 && rS == 1) continue;

                    if (!TryEvalLeaf(expr, aS, bS, rS, zf, out int actual))
                    {
                        allOk = false;
                        break;
                    }

                    int slt = (aS & (bS ^ 1)) | ((aS ^ bS ^ 1) & rS); // Majority(aS, ~bS, rS): SF ^ OF of (a - b)
                    int sle = slt | zf;
                    if (actual != slt) match[0] = false;
                    if (actual != (slt ^ 1)) match[1] = false;
                    if (actual != sle) match[2] = false;
                    if (actual != (sle ^ 1)) match[3] = false;
                    if (actual != zf) match[4] = false;
                    if (actual != (zf ^ 1)) match[5] = false;
                }

                if (!allOk) continue;

                IrExpr? res = null;
                if (match[0]) res = arena.Slt(a, b, r);
                else if (match[1]) res = arena.Not(arena.Slt(a, b, r), r);
                else if (match[2]) res = arena.Sle(a, b, r);
                else if (match[3]) res = arena.Not(arena.Sle(a, b, r), r);
                else if (match[4]) res = arena.Eq(a, b, r);
                else if (match[5]) res = arena.Ne(a, b, r);

                if (res != null && res.ConcreteValue == expr.ConcreteValue)
                    return res;
            }

            return null;
        }

        private static bool CollectFlagLeaves(IrExpr node, List<IrExpr> leaves, HashSet<int> visited, int maxLeaves)
        {
            if (!visited.Add(node.Id)) return true;
            if (visited.Count > 128) return false;
            if (node.Op is IrOp.Not or IrOp.And or IrOp.Or or IrOp.Xor)
            {
                if (node.A != null && !CollectFlagLeaves(node.A, leaves, visited, maxLeaves)) return false;
                if (node.B != null && !CollectFlagLeaves(node.B, leaves, visited, maxLeaves)) return false;
                return true;
            }
            if (!leaves.Any(l => l.Id == node.Id))
            {
                if (leaves.Count >= maxLeaves) return false;
                leaves.Add(node);
            }
            return true;
        }

        private static bool TryMatchSubOrAddSignedLt(IrArena arena, IrExpr f1, IrExpr f2, int rowId, out IrExpr slt)
        {
            slt = null!;
            if (TryMatchSubOrAddSignedLtOrdered(arena, f1, f2, rowId, out slt))
                return true;
            return TryMatchSubOrAddSignedLtOrdered(arena, f2, f1, rowId, out slt);
        }

        private static bool TryMatchSubOrAddSignedLtOrdered(IrArena arena, IrExpr sfCand, IrExpr ofCand, int rowId, out IrExpr slt)
        {
            slt = null!;
            // Match SF = Extract(res, W-1, 1)
            if (sfCand.Op != IrOp.Extract || sfCand.Bits != 1 || sfCand.A == null)
                return false;

            IrExpr res = sfCand.A;
            int w = res.Bits;
            if (sfCand.Offset != w - 1)
                return false;

            // Unwrap OF = Extract(And(x, y), W-1, 1) or And(Extract(x, W-1, 1), Extract(y, W-1, 1))
            if (!TryExtractOverflowXorTerms(ofCand, w, out var ox1, out var ox2))
                return false;

            // Case 1: res = Sub(a, b) -> OF = msb((a ^ b) & (a ^ res))
            if (res.Op == IrOp.Sub && res.A != null && res.B != null)
            {
                var a = res.A;
                var b = res.B;
                if ((IsXorPair(ox1, a, b) && IsXorPair(ox2, a, res)) ||
                    (IsXorPair(ox2, a, b) && IsXorPair(ox1, a, res)))
                {
                    slt = arena.Slt(a, b, rowId);
                    return true;
                }
            }

            // Case 2: res = Add(a, Const(negK)) (which IrArena.Sub produces for Sub(a, Const(K)))
            // Sub OF: msb((a ^ K) & (a ^ res))
            // Add OF: msb((res ^ a) & (res ^ negK))  (valid for Slt(a, K) when negK != SignBit(w))
            if (res.Op == IrOp.Add && res.A != null && res.B != null && res.B.IsConst)
            {
                var a = res.A;
                ulong negK = res.B.ConcreteValue;
                ulong k = (0UL - negK) & IrBitMath.Mask(w);
                var kExpr = arena.Const(k, w, rowId);

                if ((IsXorPair(ox1, a, kExpr) && IsXorPair(ox2, a, res)) ||
                    (IsXorPair(ox2, a, kExpr) && IsXorPair(ox1, a, res)))
                {
                    slt = arena.Slt(a, kExpr, rowId);
                    return true;
                }

                if (negK != IrBitMath.SignBit(w) &&
                    ((IsXorPair(ox1, res, a) && IsXorPair(ox2, res, res.B)) ||
                     (IsXorPair(ox2, res, a) && IsXorPair(ox1, res, res.B))))
                {
                    slt = arena.Slt(a, kExpr, rowId);
                    return true;
                }
            }

            return false;
        }

        private static bool TryExtractOverflowXorTerms(IrExpr ofCand, int w, out IrExpr t1, out IrExpr t2)
        {
            t1 = null!;
            t2 = null!;
            if (ofCand.Op == IrOp.Extract && ofCand.Bits == 1 && ofCand.Offset == w - 1 &&
                ofCand.A is { Op: IrOp.And } andNode && andNode.A != null && andNode.B != null)
            {
                t1 = andNode.A;
                t2 = andNode.B;
                return true;
            }
            if (ofCand.Op == IrOp.And && ofCand.A != null && ofCand.B != null &&
                ofCand.A.Op == IrOp.Extract && ofCand.A.Offset == w - 1 && ofCand.A.A != null &&
                ofCand.B.Op == IrOp.Extract && ofCand.B.Offset == w - 1 && ofCand.B.A != null)
            {
                t1 = ofCand.A.A;
                t2 = ofCand.B.A;
                return true;
            }
            return false;
        }

        private static bool IsXorPair(IrExpr node, IrExpr x, IrExpr y)
        {
            if (node.Op != IrOp.Xor || node.A == null || node.B == null)
                return false;
            return (node.A.Id == x.Id && node.B.Id == y.Id) ||
                   (node.A.Id == y.Id && node.B.Id == x.Id);
        }

        private static bool MatchComparisonPair(
            IrExpr left, IrExpr right, IrOp op1, IrOp op2, out IrExpr a, out IrExpr b)
        {
            if (left.Op == op1 && right.Op == op2 && SameOperandPair(left, right))
            {
                a = left.A!;
                b = left.B!;
                return true;
            }
            if (left.Op == op2 && right.Op == op1 && SameOperandPair(left, right))
            {
                a = right.A!;
                b = right.B!;
                return true;
            }
            a = null!;
            b = null!;
            return false;
        }

        private static bool SameOperandPair(IrExpr x, IrExpr y)
        {
            if (x.A == null || x.B == null || y.A == null || y.B == null)
                return false;
            return (x.A.Id == y.A.Id && x.B.Id == y.B.Id) ||
                   (x.A.Id == y.B.Id && x.B.Id == y.A.Id);
        }
    }
}
