using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace TraceViewer.Core.Analysis.Devirtualizer.Static
{
    /// <summary>
    /// Recovers Dominators, Natural Loops, and structured Pseudo-C (while / if-else)
    /// from an optimized SPESQ Control Flow Graph.
    /// </summary>
    public static class CfgPseudoCEmitter
    {
        public static (string PseudoC, int LoopCount) Emit(
            List<StaticBasicBlock> blocks,
            ulong functionRva,
            string moduleName)
        {
            if (blocks.Count == 0)
                return ("// Empty CFG", 0);

            var byId = blocks.ToDictionary(b => b.Id);
            var idom = ComputeDominators(blocks, byId);
            var naturalLoops = FindNaturalLoops(blocks, byId, idom);

            var sb = new StringBuilder();
            sb.AppendLine($"// Static SPESQ Devirtualized Pseudo-C ({moduleName} + 0x{functionRva:X})");
            sb.AppendLine($"// CFG Blocks: {blocks.Count} | Natural Loops: {naturalLoops.Count}");
            sb.AppendLine();

            // Declare local aliases for stack slots & global variables referenced
            var stackOffsets = new SortedSet<ulong>();
            var globalAddrs = new SortedSet<(ulong Addr, int Bits)>();
            CollectReferencedMemory(blocks, stackOffsets, globalAddrs);

            foreach (var (gAddr, gBits) in globalAddrs)
            {
                string cType = BitsToCType(gBits, signed: false);
                sb.AppendLine($"#define g_{gAddr:X} (*({cType}*)0x{gAddr:X}ULL)");
            }
            if (globalAddrs.Count > 0) sb.AppendLine();

            sb.AppendLine($"uint64_t sub_{functionRva:X}(uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9)");
            sb.AppendLine("{");
            foreach (ulong off in stackOffsets)
                sb.AppendLine($"    uint64_t local_{off:X} = 0;");
            foreach (var b in blocks)
            {
                foreach (var (off, sym) in b.InputVmSlots)
                    sb.AppendLine($"    uint64_t phi_{b.Id}_vm_{(-off):X} = 0;");
                foreach (var (r, sym) in b.InputGprs)
                    sb.AppendLine($"    uint64_t phi_{b.Id}_{X86InstructionCache.Gpr64Names[r]} = 0;");
            }
            if (stackOffsets.Count > 0 || blocks.Any(b => b.InputVmSlots.Count > 0 || b.InputGprs.Count > 0))
                sb.AppendLine();

            var phiNames = BuildPhiNameMap(blocks);
            var emitted = new HashSet<int>();
            var loopByHeader = naturalLoops.ToDictionary(l => l.HeaderId);
            var activeLoopStop = new Stack<int>();

            void EmitStructured(int blockId, int indent, int stopAtBlockId)
            {
                while (blockId >= 0 && blockId != stopAtBlockId && byId.TryGetValue(blockId, out var blk))
                {
                    if (!emitted.Add(blockId))
                    {
                        sb.AppendLine($"{Ind(indent)}goto {blk.Label};");
                        return;
                    }

                    // Check if block is a natural loop header
                    if (loopByHeader.TryGetValue(blockId, out var loop) &&
                        (!activeLoopStop.Contains(blockId)))
                    {
                        EmitNaturalLoop(blk, loop, indent);
                        // After loop finishes, continue at loop exit block (outside loop body)
                        int exitId = FindLoopExitBlock(loop, byId);
                        blockId = exitId;
                        continue;
                    }

                    EmitBlockStatements(blk, indent, phiNames, sb);

                    switch (blk.Terminator.Kind)
                    {
                        case TerminatorKind.Jump:
                        {
                            int nextId = blk.Terminator.TargetBlockId;
                            if (byId.TryGetValue(nextId, out var nb))
                                EmitPhiCopies(blk, nb, indent, phiNames, sb);
                            if (activeLoopStop.Count > 0 && nextId == activeLoopStop.Peek())
                                return; // Implicit back-edge
                            blockId = nextId;
                            break;
                        }

                        case TerminatorKind.CondBranch:
                        {
                            int tId = blk.Terminator.TrueBlockId;
                            int fId = blk.Terminator.FalseBlockId;
                            string condStr = FormatExprC(blk.Terminator.Condition!, phiNames);

                            // Check if this is an if/else diamond or if-then (respecting loop headers so back-edges don't wrap)
                            int joinId = FindImmediateJoin(blk, byId, activeLoopStop);
                            bool tBack = activeLoopStop.Contains(tId);
                            bool fBack = activeLoopStop.Contains(fId);

                            if (tBack && !fBack)
                            {
                                sb.AppendLine($"{Ind(indent)}if ({condStr}) continue;");
                                blockId = fId;
                            }
                            else if (fBack && !tBack)
                            {
                                sb.AppendLine($"{Ind(indent)}if (!({condStr})) continue;");
                                blockId = tId;
                            }
                            else if (tId == joinId && fId != joinId)
                            {
                                sb.AppendLine($"{Ind(indent)}if ({FormatNegatedCondC(blk.Terminator.Condition!, phiNames)}) {{");
                                if (byId.TryGetValue(fId, out var fb))
                                    EmitPhiCopies(blk, fb, indent + 1, phiNames, sb);
                                EmitStructured(fId, indent + 1, joinId);
                                sb.AppendLine($"{Ind(indent)}}}");
                                blockId = joinId;
                            }
                            else
                            {
                                sb.AppendLine($"{Ind(indent)}if ({condStr}) {{");
                                if (byId.TryGetValue(tId, out var tb))
                                    EmitPhiCopies(blk, tb, indent + 1, phiNames, sb);
                                EmitStructured(tId, indent + 1, joinId);
                                sb.AppendLine($"{Ind(indent)}}}");

                                if (fId != joinId)
                                {
                                    sb.AppendLine($"{Ind(indent)}else {{");
                                    if (byId.TryGetValue(fId, out var fb))
                                        EmitPhiCopies(blk, fb, indent + 1, phiNames, sb);
                                    EmitStructured(fId, indent + 1, joinId);
                                    sb.AppendLine($"{Ind(indent)}}}");
                                }

                                blockId = joinId;
                            }
                            break;
                        }

                        case TerminatorKind.Exit:
                        {
                            string retExpr = blk.Terminator.FinalGprs != null
                                ? FormatExprC(blk.Terminator.FinalGprs[0], phiNames)
                                : "0";
                            sb.AppendLine($"{Ind(indent)}return {retExpr};");
                            return;
                        }

                        default:
                            sb.AppendLine($"{Ind(indent)}// {blk.Terminator.Kind}");
                            return;
                    }
                }
            }

            void EmitNaturalLoop(StaticBasicBlock header, NaturalLoop loop, int indent)
            {
                activeLoopStop.Push(header.Id);

                // If header is a CondBranch exiting the loop, emit `while (cond)` cleanly!
                if (header.Statements.Count == 0 &&
                    header.Terminator.Kind == TerminatorKind.CondBranch)
                {
                    int tId = header.Terminator.TrueBlockId;
                    int fId = header.Terminator.FalseBlockId;
                    bool tIn = loop.BodyIds.Contains(tId);
                    bool fIn = loop.BodyIds.Contains(fId);

                    if (tIn && !fIn)
                    {
                        string condStr = FormatExprC(header.Terminator.Condition!, phiNames);
                        sb.AppendLine($"{Ind(indent)}while ({condStr}) {{");
                        EmitStructured(tId, indent + 1, header.Id);
                        sb.AppendLine($"{Ind(indent)}}}");
                        activeLoopStop.Pop();
                        return;
                    }
                    if (fIn && !tIn)
                    {
                        string condStr = FormatNegatedCondC(header.Terminator.Condition!, phiNames);
                        sb.AppendLine($"{Ind(indent)}while ({condStr}) {{");
                        EmitStructured(fId, indent + 1, header.Id);
                        sb.AppendLine($"{Ind(indent)}}}");
                        activeLoopStop.Pop();
                        return;
                    }
                }

                // General loop (`while (1)`)
                sb.AppendLine($"{Ind(indent)}while (1) {{");
                EmitBlockStatements(header, indent + 1, phiNames, sb);
                if (header.Terminator.Kind == TerminatorKind.CondBranch)
                {
                    int tId = header.Terminator.TrueBlockId;
                    int fId = header.Terminator.FalseBlockId;
                    bool tIn = loop.BodyIds.Contains(tId);
                    bool fIn = loop.BodyIds.Contains(fId);
                    if (!tIn && fIn)
                    {
                        sb.AppendLine($"{Ind(indent + 1)}if ({FormatExprC(header.Terminator.Condition!, phiNames)}) break;");
                        EmitStructured(fId, indent + 1, header.Id);
                    }
                    else if (!fIn && tIn)
                    {
                        sb.AppendLine($"{Ind(indent + 1)}if ({FormatNegatedCondC(header.Terminator.Condition!, phiNames)}) break;");
                        EmitStructured(tId, indent + 1, header.Id);
                    }
                    else
                    {
                        sb.AppendLine($"{Ind(indent + 1)}if ({FormatExprC(header.Terminator.Condition!, phiNames)}) {{");
                        EmitStructured(tId, indent + 2, header.Id);
                        sb.AppendLine($"{Ind(indent + 1)}}} else {{");
                        EmitStructured(fId, indent + 2, header.Id);
                        sb.AppendLine($"{Ind(indent + 1)}}}");
                    }
                }
                else if (header.Terminator.Kind == TerminatorKind.Jump)
                {
                    EmitStructured(header.Terminator.TargetBlockId, indent + 1, header.Id);
                }
                sb.AppendLine($"{Ind(indent)}}}");
                activeLoopStop.Pop();
            }

            EmitStructured(blocks[0].Id, indent: 1, stopAtBlockId: -1);
            sb.AppendLine("}");
            return (sb.ToString(), naturalLoops.Count);
        }

        private sealed class NaturalLoop
        {
            public int HeaderId { get; init; }
            public HashSet<int> BodyIds { get; } = [];
        }

        private static Dictionary<int, int> ComputeDominators(
            List<StaticBasicBlock> blocks,
            Dictionary<int, StaticBasicBlock> byId)
        {
            // Cooper-Harvey-Kennedy iterative dominator algorithm
            var rpo = new List<StaticBasicBlock>(blocks.Count);
            var visited = new HashSet<int>();
            void Dfs(int id)
            {
                if (!visited.Add(id) || !byId.TryGetValue(id, out var b)) return;
                foreach (int s in b.Successors) Dfs(s);
                rpo.Add(b);
            }
            Dfs(blocks[0].Id);
            rpo.Reverse();

            var rpoNum = new Dictionary<int, int>();
            for (int i = 0; i < rpo.Count; i++) rpoNum[rpo[i].Id] = i;

            var idom = new Dictionary<int, int>();
            int entryId = blocks[0].Id;
            idom[entryId] = entryId;

            int Intersect(int b1, int b2)
            {
                int f1 = b1, f2 = b2;
                while (f1 != f2)
                {
                    while (rpoNum[f1] > rpoNum[f2]) f1 = idom[f1];
                    while (rpoNum[f2] > rpoNum[f1]) f2 = idom[f2];
                }
                return f1;
            }

            bool changed = true;
            while (changed)
            {
                changed = false;
                for (int i = 1; i < rpo.Count; i++)
                {
                    var b = rpo[i];
                    int newIdom = -1;
                    foreach (int p in b.Predecessors)
                    {
                        if (idom.ContainsKey(p))
                        {
                            newIdom = newIdom == -1 ? p : Intersect(p, newIdom);
                        }
                    }
                    if (newIdom != -1 && (!idom.TryGetValue(b.Id, out int cur) || cur != newIdom))
                    {
                        idom[b.Id] = newIdom;
                        changed = true;
                    }
                }
            }

            return idom;
        }

        private static bool Dominates(int a, int b, Dictionary<int, int> idom, int entryId)
        {
            int cur = b;
            int guard = 0;
            while (guard++ < 1024)
            {
                if (cur == a) return true;
                if (cur == entryId) return a == entryId;
                if (!idom.TryGetValue(cur, out int parent) || parent == cur) return false;
                cur = parent;
            }
            return false;
        }

        private static List<NaturalLoop> FindNaturalLoops(
            List<StaticBasicBlock> blocks,
            Dictionary<int, StaticBasicBlock> byId,
            Dictionary<int, int> idom)
        {
            int entryId = blocks[0].Id;
            var loopsByHeader = new Dictionary<int, NaturalLoop>();

            foreach (var u in blocks)
            {
                foreach (int h in u.Successors)
                {
                    if (!Dominates(h, u.Id, idom, entryId))
                        continue;

                    if (!loopsByHeader.TryGetValue(h, out var loop))
                    {
                        loop = new NaturalLoop { HeaderId = h };
                        loop.BodyIds.Add(h);
                        loopsByHeader[h] = loop;
                    }

                    var stack = new Stack<int>();
                    if (loop.BodyIds.Add(u.Id))
                        stack.Push(u.Id);
                    while (stack.Count > 0)
                    {
                        int cur = stack.Pop();
                        if (!byId.TryGetValue(cur, out var cb)) continue;
                        foreach (int p in cb.Predecessors)
                        {
                            if (loop.BodyIds.Add(p))
                                stack.Push(p);
                        }
                    }
                }
            }

            return loopsByHeader.Values.ToList();
        }

        private static int FindLoopExitBlock(NaturalLoop loop, Dictionary<int, StaticBasicBlock> byId)
        {
            if (byId.TryGetValue(loop.HeaderId, out var hdr))
            {
                foreach (int s in hdr.Successors)
                {
                    if (!loop.BodyIds.Contains(s))
                        return s;
                }
            }
            foreach (int bid in loop.BodyIds)
            {
                if (!byId.TryGetValue(bid, out var b)) continue;
                foreach (int s in b.Successors)
                {
                    if (!loop.BodyIds.Contains(s))
                        return s;
                }
            }
            return -1;
        }

        private static int FindImmediateJoin(
            StaticBasicBlock branchBlk,
            Dictionary<int, StaticBasicBlock> byId,
            Stack<int> activeLoopStop)
        {
            if (branchBlk.Terminator.Kind != TerminatorKind.CondBranch) return -1;
            int t = branchBlk.Terminator.TrueBlockId;
            int f = branchBlk.Terminator.FalseBlockId;

            var reachT = CollectReachable(t, byId, activeLoopStop);
            var reachF = CollectReachable(f, byId, activeLoopStop);
            foreach (int id in reachT)
            {
                if (reachF.Contains(id) && id != branchBlk.Id)
                    return id;
            }
            return -1;
        }

        private static List<int> CollectReachable(int start, Dictionary<int, StaticBasicBlock> byId, Stack<int> activeLoopStop)
        {
            var list = new List<int>();
            var seen = new HashSet<int>();
            var q = new Queue<int>();
            if (!activeLoopStop.Contains(start) && seen.Add(start)) q.Enqueue(start);
            while (q.Count > 0)
            {
                int cur = q.Dequeue();
                list.Add(cur);
                if (!byId.TryGetValue(cur, out var b)) continue;
                foreach (int s in b.Successors)
                {
                    if (!activeLoopStop.Contains(s) && seen.Add(s)) q.Enqueue(s);
                }
            }
            return list;
        }

        private static void EmitBlockStatements(
            StaticBasicBlock blk,
            int indent,
            Dictionary<int, string> phiNames,
            StringBuilder sb)
        {
            foreach (var st in blk.Statements)
            {
                if (st.Kind == StaticStatementKind.Call)
                {
                    string fn = !string.IsNullOrEmpty(st.TargetName) ? st.TargetName : $"sub_{st.TargetVa:X}";
                    string args = string.Join(", ", st.CallArgs.Select(a => FormatExprC(a.Value, phiNames)));
                    sb.AppendLine($"{Ind(indent)}{fn}({args});");
                }
                else if (st.Kind == StaticStatementKind.Store && st.Addr != null && st.Value != null)
                {
                    if (TryGetStackLocalOffset(st.Addr, out ulong off))
                    {
                        string valStr = FormatExprC(st.Value, phiNames);
                        string cast = st.SizeBytes < 8 ? $"({BitsToCType(st.SizeBytes * 8, signed: true)})" : "";
                        sb.AppendLine($"{Ind(indent)}local_{off:X} = {cast}{valStr};");
                    }
                    else if (st.Addr.IsConst)
                    {
                        sb.AppendLine($"{Ind(indent)}g_{st.Addr.ConcreteValue:X} = {FormatExprC(st.Value, phiNames)};");
                    }
                    else
                    {
                        string cType = BitsToCType(st.SizeBytes * 8, signed: false);
                        sb.AppendLine($"{Ind(indent)}*({cType}*)({FormatExprC(st.Addr, phiNames)}) = {FormatExprC(st.Value, phiNames)};");
                    }
                }
            }
        }

        private static void EmitPhiCopies(
            StaticBasicBlock pred,
            StaticBasicBlock succ,
            int indent,
            Dictionary<int, string> phiNames,
            StringBuilder sb)
        {
            foreach (var (off, sym) in succ.InputVmSlots)
            {
                if (pred.OutputVmSlots.TryGetValue(off, out var val) && val.Id != sym.Id)
                    sb.AppendLine($"{Ind(indent)}{phiNames[sym.Id]} = {FormatExprC(val, phiNames)};");
            }
            foreach (var (r, sym) in succ.InputGprs)
            {
                if (pred.OutputGprs.TryGetValue(r, out var val) && val.Id != sym.Id)
                    sb.AppendLine($"{Ind(indent)}{phiNames[sym.Id]} = {FormatExprC(val, phiNames)};");
            }
        }

        private static Dictionary<int, string> BuildPhiNameMap(List<StaticBasicBlock> blocks)
        {
            var map = new Dictionary<int, string>();
            foreach (var b in blocks)
            {
                foreach (var (off, sym) in b.InputVmSlots)
                    map[sym.Id] = $"phi_{b.Id}_vm_{(-off):X}";
                foreach (var (r, sym) in b.InputGprs)
                    map[sym.Id] = $"phi_{b.Id}_{X86InstructionCache.Gpr64Names[r]}";
            }
            return map;
        }

        private static void CollectReferencedMemory(
            List<StaticBasicBlock> blocks,
            SortedSet<ulong> stackOffsets,
            SortedSet<(ulong Addr, int Bits)> globalAddrs)
        {
            var visited = new HashSet<int>();
            void Walk(IrExpr? e)
            {
                if (e == null || !visited.Add(e.Id)) return;
                if (e.Op == IrOp.Load)
                {
                    if (e.A != null && TryGetStackLocalOffset(e.A, out ulong off))
                        stackOffsets.Add(off);
                    else if (e.A != null && e.A.IsConst)
                        globalAddrs.Add((e.A.ConcreteValue, e.Bits));
                    else if (e.A == null && e.ConcreteAddress != 0)
                        globalAddrs.Add((e.ConcreteAddress, e.Bits));
                }
                Walk(e.A);
                Walk(e.B);
                Walk(e.C);
            }

            foreach (var b in blocks)
            {
                foreach (var st in b.Statements)
                {
                    if (st.Addr != null)
                    {
                        if (TryGetStackLocalOffset(st.Addr, out ulong off))
                            stackOffsets.Add(off);
                        else if (st.Addr.IsConst)
                            globalAddrs.Add((st.Addr.ConcreteValue, st.SizeBytes * 8));
                    }
                    Walk(st.Addr);
                    Walk(st.Value);
                    foreach (var (_, av) in st.CallArgs) Walk(av);
                }
                Walk(b.Terminator.Condition);
                if (b.Terminator.FinalGprs != null)
                {
                    foreach (var fg in b.Terminator.FinalGprs) Walk(fg);
                }
            }
        }

        private static bool TryGetStackLocalOffset(IrExpr addr, out ulong offset)
        {
            if (addr.Op == IrOp.SymReg && addr.Name == "rsp")
            {
                offset = 0;
                return true;
            }
            if (addr.Op == IrOp.Add && addr.A is { Op: IrOp.SymReg, Name: "rsp" } && addr.B is { IsConst: true })
            {
                offset = addr.B.ConcreteValue;
                return true;
            }
            offset = 0;
            return false;
        }

        private static string FormatNegatedCondC(IrExpr cond, Dictionary<int, string> phiNames)
        {
            if (cond.Op == IrOp.Not && cond.A != null)
                return FormatExprC(cond.A, phiNames);
            if (cond.Op == IrOp.Slt && cond.A != null && cond.B != null)
                return $"((int{cond.A.Bits}_t){FormatExprC(cond.A, phiNames)} >= (int{cond.B.Bits}_t){FormatExprC(cond.B, phiNames)})";
            if (cond.Op == IrOp.Sle && cond.A != null && cond.B != null)
                return $"((int{cond.A.Bits}_t){FormatExprC(cond.A, phiNames)} > (int{cond.B.Bits}_t){FormatExprC(cond.B, phiNames)})";
            if (cond.Op == IrOp.Ult && cond.A != null && cond.B != null)
                return $"({FormatExprC(cond.A, phiNames)} >= {FormatExprC(cond.B, phiNames)})";
            if (cond.Op == IrOp.Ule && cond.A != null && cond.B != null)
                return $"({FormatExprC(cond.A, phiNames)} > {FormatExprC(cond.B, phiNames)})";
            if (cond.Op == IrOp.Eq && cond.A != null && cond.B != null)
                return $"({FormatExprC(cond.A, phiNames)} != {FormatExprC(cond.B, phiNames)})";
            if (cond.Op == IrOp.Ne && cond.A != null && cond.B != null)
                return $"({FormatExprC(cond.A, phiNames)} == {FormatExprC(cond.B, phiNames)})";
            return $"!({FormatExprC(cond, phiNames)})";
        }

        private static string FormatExprC(IrExpr e, Dictionary<int, string> phiNames)
        {
            if (phiNames.TryGetValue(e.Id, out string? pn))
                return pn;
            if (e.IsConst)
                return e.ConcreteValue <= 9 ? e.ConcreteValue.ToString() : $"0x{e.ConcreteValue:X}";
            if (e.Op == IrOp.SymReg)
                return e.Name ?? "sym";
            if (e.Op == IrOp.Load)
            {
                if (e.A != null && TryGetStackLocalOffset(e.A, out ulong off))
                    return e.Bits < 64 ? $"({BitsToCType(e.Bits, false)})local_{off:X}" : $"local_{off:X}";
                if (e.A != null && e.A.IsConst)
                    return $"g_{e.A.ConcreteValue:X}";
                return $"*({BitsToCType(e.Bits, false)}*)({FormatExprC(e.A!, phiNames)})";
            }
            if (e.Op == IrOp.Extract && e.Offset == 0 && e.A != null)
            {
                string inner = FormatExprC(e.A, phiNames);
                if (e.A.Op == IrOp.Load && e.A.Bits == e.Bits) return inner;
                return $"(uint{e.Bits}_t)({inner})";
            }
            if (e.Op == IrOp.ZExt && e.A != null)
            {
                if (e.A.Op == IrOp.Load || e.A.Op == IrOp.SymReg)
                    return FormatExprC(e.A, phiNames);
                return $"(uint{e.Bits}_t)({FormatExprC(e.A, phiNames)})";
            }
            if (e.Op == IrOp.SExt && e.A != null)
                return $"(int{e.Bits}_t)(int{e.A.Bits}_t)({FormatExprC(e.A, phiNames)})";
            if (e.Op == IrOp.Not && e.A != null)
            {
                if (e.A.Op == IrOp.Slt && e.A.A != null && e.A.B != null)
                    return $"((int{e.A.A.Bits}_t){FormatExprC(e.A.A, phiNames)} >= (int{e.A.B.Bits}_t){FormatExprC(e.A.B, phiNames)})";
                if (e.A.Op == IrOp.Sle && e.A.A != null && e.A.B != null)
                    return $"((int{e.A.A.Bits}_t){FormatExprC(e.A.A, phiNames)} > (int{e.A.B.Bits}_t){FormatExprC(e.A.B, phiNames)})";
                return e.Bits == 1 ? $"!({FormatExprC(e.A, phiNames)})" : $"~({FormatExprC(e.A, phiNames)})";
            }
            if (e.Op == IrOp.Neg && e.A != null)
                return $"-({FormatExprC(e.A, phiNames)})";

            if (e.Op == IrOp.Slt && e.A != null && e.B != null)
                return $"((int{e.A.Bits}_t){FormatExprC(e.A, phiNames)} < (int{e.B.Bits}_t){FormatExprC(e.B, phiNames)})";
            if (e.Op == IrOp.Sle && e.A != null && e.B != null)
                return $"((int{e.A.Bits}_t){FormatExprC(e.A, phiNames)} <= (int{e.B.Bits}_t){FormatExprC(e.B, phiNames)})";

            if (e.A != null && e.B != null)
            {
                string op = e.Op switch
                {
                    IrOp.Add => " + ",
                    IrOp.Sub => " - ",
                    IrOp.Mul => " * ",
                    IrOp.And => e.Bits == 1 ? " && " : " & ",
                    IrOp.Or => e.Bits == 1 ? " || " : " | ",
                    IrOp.Xor => " ^ ",
                    IrOp.Shl => " << ",
                    IrOp.LShr or IrOp.AShr => " >> ",
                    IrOp.Eq => " == ",
                    IrOp.Ne => " != ",
                    IrOp.Ult => " < ",
                    IrOp.Ule => " <= ",
                    _ => $" {e.Op} "
                };
                return $"({FormatExprC(e.A, phiNames)}{op}{FormatExprC(e.B, phiNames)})";
            }

            if (e.Op == IrOp.Select && e.A != null && e.B != null && e.C != null)
                return $"({FormatExprC(e.A, phiNames)} ? {FormatExprC(e.B, phiNames)} : {FormatExprC(e.C, phiNames)})";

            return e.ToString();
        }

        private static string BitsToCType(int bits, bool signed) => (bits, signed) switch
        {
            (8, true) => "int8_t",
            (8, false) => "uint8_t",
            (16, true) => "int16_t",
            (16, false) => "uint16_t",
            (32, true) => "int32_t",
            (32, false) => "uint32_t",
            (_, true) => "int64_t",
            _ => "uint64_t"
        };

        private static string Ind(int level) => new string(' ', level * 4);
    }
}
