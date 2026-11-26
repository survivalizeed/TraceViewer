using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace TraceViewer.Core.Analysis.Devirtualizer.Static
{
    /// <summary>
    /// Emits clean, labeled multi-block x86-64 assembly from an optimized SPESQ CFG,
    /// using Reverse Post-Order layout, fallthrough optimization, and flag-to-jcc lowering.
    /// </summary>
    public static class CfgNativeCodeGen
    {
        private static readonly string[] ScratchPool = ["eax", "ecx", "edx", "r8d", "r9d", "r10d", "r11d"];
        private static readonly string[] ScratchPool64 = ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"];
        private static readonly string[] PhiRegPool64 = ["r12", "r13", "r14", "r15", "rbx", "rbp", "rsi", "rdi"];

        public static (List<DevirtualizedInstruction> Instructions, string Text) Emit(
            List<StaticBasicBlock> blocks,
            StaticDevirtualizationOptions options)
        {
            var output = new List<DevirtualizedInstruction>();
            if (blocks.Count == 0)
                return (output, "");

            var byId = blocks.ToDictionary(b => b.Id);
            var ordered = ComputeLayoutOrder(blocks, byId);

            // Assign home registers to any surviving multi-predecessor Phis
            var phiHome = new Dictionary<int, string>();
            int phiIdx = 0;
            foreach (var b in ordered)
            {
                foreach (var (_, sym) in b.InputVmSlots.OrderBy(kv => kv.Key))
                    phiHome[sym.Id] = phiIdx < PhiRegPool64.Length ? PhiRegPool64[phiIdx++] : $"vreg_{(-b.Id):X}";
                foreach (var (r, sym) in b.InputGprs.OrderBy(kv => kv.Key))
                    phiHome[sym.Id] = phiIdx < PhiRegPool64.Length ? PhiRegPool64[phiIdx++] : X86InstructionCache.Gpr64Names[r];
            }

            int idx = 0;
            ulong currentBlockVa = 0;
            void EmitLine(string asm, string comment, string cat, ulong originVa = 0)
            {
                output.Add(new DevirtualizedInstruction
                {
                    Index = idx++,
                    Assembly = asm,
                    Comment = comment,
                    OriginRowId = -1,
                    OriginVa = originVa != 0 ? originVa : currentBlockVa,
                    Category = cat
                });
            }

            for (int i = 0; i < ordered.Count; i++)
            {
                var blk = ordered[i];
                var nextBlk = i + 1 < ordered.Count ? ordered[i + 1] : null;
                currentBlockVa = blk.EntryVa;

                EmitLine($"{blk.Label}:", $"0x{blk.EntryVa:X} ({blk.HandlersExecuted} handlers, {blk.HostInstructionsExecuted} insns)", "LABEL", blk.EntryVa);

                // Emit block body statements
                foreach (var st in blk.Statements)
                {
                    if (st.Kind == StaticStatementKind.Call)
                    {
                        string target = !string.IsNullOrEmpty(st.TargetName) ? st.TargetName : $"0x{st.TargetVa:X}";
                        string args = string.Join(", ", st.CallArgs.Select(a => $"{a.RegName}={FormatExprShort(a.Value, phiHome)}"));
                        EmitLine($"    call {target}", args, "CALL", st.OriginVa);
                        continue;
                    }

                    if (st.Kind == StaticStatementKind.Store && st.Addr != null && st.Value != null)
                        EmitStore(st.Addr, st.Value, st.SizeBytes, st.OriginVa, phiHome, EmitLine);
                }

                // Emit terminator with fallthrough optimization
                switch (blk.Terminator.Kind)
                {
                    case TerminatorKind.Jump:
                    {
                        int tId = blk.Terminator.TargetBlockId;
                        if (byId.TryGetValue(tId, out var target))
                        {
                            EmitPhiEdgeCopies(blk, target, phiHome, EmitLine);
                            if (nextBlk == null || nextBlk.Id != target.Id)
                                EmitLine($"    jmp {target.Label}", "", "BRANCH");
                        }
                        break;
                    }

                    case TerminatorKind.CondBranch:
                    {
                        var cond = blk.Terminator.Condition!;
                        var tBlk = byId.GetValueOrDefault(blk.Terminator.TrueBlockId);
                        var fBlk = byId.GetValueOrDefault(blk.Terminator.FalseBlockId);

                        // Prefer falling through to FalseBlock; if TrueBlock is immediately next, invert condition!
                        bool invert = nextBlk != null && tBlk != null && nextBlk.Id == tBlk.Id && fBlk != null && fBlk.Id != tBlk.Id;
                        var jumpTarget = invert ? fBlk! : tBlk;
                        var fallTarget = invert ? tBlk! : fBlk;

                        if (tBlk != null && tBlk.ResolvedVmPhis.Count > 0)
                            EmitPhiEdgeCopies(blk, tBlk, phiHome, EmitLine);
                        if (fBlk != null && fBlk.ResolvedVmPhis.Count > 0 && fBlk.Id != tBlk?.Id)
                            EmitPhiEdgeCopies(blk, fBlk, phiHome, EmitLine);

                        EmitCondJump(cond, invert, jumpTarget?.Label ?? $"loc_{blk.Terminator.TrueBlockId}", phiHome, EmitLine);
                        if (fallTarget != null && (nextBlk == null || nextBlk.Id != fallTarget.Id))
                            EmitLine($"    jmp {fallTarget.Label}", "", "BRANCH");
                        break;
                    }

                    case TerminatorKind.MultiBranch:
                    {
                        foreach (var (guard, tid, _) in blk.Terminator.MultiArms)
                        {
                            string lbl = byId.TryGetValue(tid, out var tb) ? tb.Label : $"loc_{tid}";
                            EmitCondJump(guard, false, lbl, phiHome, EmitLine);
                        }
                        break;
                    }

                    case TerminatorKind.Exit:
                    {
                        if (blk.Terminator.FinalGprs != null)
                        {
                            var rax = blk.Terminator.FinalGprs[0];
                            if (!(rax.Op == IrOp.SymReg && rax.Name == "rax"))
                            {
                                MaterializeIntoReg(rax, "rax", phiHome, EmitLine, ["rcx", "rdx", "r10", "r11"]);
                            }
                        }
                        EmitLine("    ret", "", "RET");
                        break;
                    }

                    case TerminatorKind.Unresolved:
                        EmitLine($"    ; UNRESOLVED: {blk.Terminator.UnresolvedReason}", $"0x{blk.Terminator.AtVa:X}", "BRANCH");
                        break;
                }
            }

            var sb = new StringBuilder();
            foreach (var ins in output)
                sb.AppendLine(string.IsNullOrEmpty(ins.Comment) ? ins.Assembly : $"{ins.Assembly,-42} ; {ins.Comment}");

            return (output, sb.ToString());
        }

        private static List<StaticBasicBlock> ComputeLayoutOrder(
            List<StaticBasicBlock> blocks,
            Dictionary<int, StaticBasicBlock> byId)
        {
            // Reverse post-order favoring false/fallthrough branch first in DFS so true/loop stays natural
            var visited = new HashSet<int>();
            var post = new List<StaticBasicBlock>(blocks.Count);

            void Dfs(int id)
            {
                if (!visited.Add(id) || !byId.TryGetValue(id, out var b))
                    return;

                if (b.Terminator.Kind == TerminatorKind.CondBranch)
                {
                    Dfs(b.Terminator.TrueBlockId);
                    Dfs(b.Terminator.FalseBlockId);
                }
                else
                {
                    foreach (int s in b.Successors)
                        Dfs(s);
                }
                post.Add(b);
            }

            Dfs(blocks[0].Id);
            post.Reverse();
            return post;
        }

        private static void EmitPhiEdgeCopies(
            StaticBasicBlock pred,
            StaticBasicBlock succ,
            Dictionary<int, string> phiHome,
            Action<string, string, string, ulong> emit)
        {
            foreach (var (off, sym) in succ.InputVmSlots)
            {
                if (!phiHome.TryGetValue(sym.Id, out string? dstReg)) continue;
                if (!pred.OutputVmSlots.TryGetValue(off, out var val)) continue;
                if (val.Id == sym.Id) continue;
                MaterializeIntoReg(val, dstReg, phiHome, emit, ["r10", "r11"]);
            }
            foreach (var (r, sym) in succ.InputGprs)
            {
                if (!phiHome.TryGetValue(sym.Id, out string? dstReg)) continue;
                if (!pred.OutputGprs.TryGetValue(r, out var val)) continue;
                if (val.Id == sym.Id) continue;
                MaterializeIntoReg(val, dstReg, phiHome, emit, ["r10", "r11"]);
            }
        }

        private static void EmitStore(
            IrExpr addr,
            IrExpr val,
            int sizeBytes,
            ulong originVa,
            Dictionary<int, string> phiHome,
            Action<string, string, string, ulong> emit)
        {
            string ptrType = sizeBytes switch
            {
                1 => "byte ptr",
                2 => "word ptr",
                4 => "dword ptr",
                _ => "qword ptr"
            };
            string addrAsm = FormatMemAddrAsm(addr, phiHome);
            int bits = sizeBytes * 8;

            if (val.IsConst)
            {
                emit($"    mov {ptrType} [{addrAsm}], 0x{val.ConcreteValue:X}", "", "MEM", originVa);
                return;
            }
            if (TryGetDirectRegOperand(val, bits, phiHome, out string? directReg))
            {
                emit($"    mov {ptrType} [{addrAsm}], {directReg}", "", "MEM", originVa);
                return;
            }

            MaterializeIntoReg(val, "rax", phiHome, emit, ["rcx", "rdx", "r10", "r11"], forceBits: bits);
            emit($"    mov {ptrType} [{addrAsm}], {GetSubRegName("rax", bits)}", "", "MEM", originVa);
        }

        private static void EmitCondJump(
            IrExpr cond,
            bool invert,
            string targetLabel,
            Dictionary<int, string> phiHome,
            Action<string, string, string, ulong> emit)
        {
            var c = cond;
            bool neg = invert;
            while (c.Op == IrOp.Not && c.A != null)
            {
                neg = !neg;
                c = c.A;
            }

            if (c.A != null && c.B != null &&
                c.Op is IrOp.Eq or IrOp.Ne or IrOp.Ult or IrOp.Ule or IrOp.Slt or IrOp.Sle)
            {
                var lhs = c.A;
                var rhs = c.B;
                string cc = (c.Op, neg) switch
                {
                    (IrOp.Eq, false) => "je",
                    (IrOp.Eq, true) => "jne",
                    (IrOp.Ne, false) => "jne",
                    (IrOp.Ne, true) => "je",
                    (IrOp.Ult, false) => "jb",
                    (IrOp.Ult, true) => "jae",
                    (IrOp.Ule, false) => "jbe",
                    (IrOp.Ule, true) => "ja",
                    (IrOp.Slt, false) => "jl",
                    (IrOp.Slt, true) => "jge",
                    (IrOp.Sle, false) => "jle",
                    (IrOp.Sle, true) => "jg",
                    _ => "jne"
                };

                int w = lhs.Bits;
                // Idiomatic cmp [mem], reg/imm or cmp reg, imm
                if (lhs.Op == IrOp.Load && rhs.IsConst && FitsSignedImm32(rhs.ConcreteValue, w))
                {
                    string ptr = SizePrefix(w / 8);
                    string addrStr = FormatLoadMemAsm(lhs, phiHome);
                    emit($"    cmp {ptr} [{addrStr}], 0x{rhs.ConcreteValue:X}", "", "BRANCH", 0);
                    emit($"    {cc} {targetLabel}", "", "BRANCH", 0);
                    return;
                }
                if (lhs.Op == IrOp.Load && TryGetDirectRegOperand(rhs, w, phiHome, out string? rhsReg))
                {
                    string ptr = SizePrefix(w / 8);
                    string addrStr = FormatLoadMemAsm(lhs, phiHome);
                    emit($"    cmp {ptr} [{addrStr}], {rhsReg}", "", "BRANCH", 0);
                    emit($"    {cc} {targetLabel}", "", "BRANCH", 0);
                    return;
                }

                // Materialize lhs (and rhs if needed)
                string lhsReg = "rax";
                if (TryGetDirectRegOperand(lhs, 64, phiHome, out string? existingLhs))
                    lhsReg = existingLhs;
                else
                    MaterializeIntoReg(lhs, "rax", phiHome, emit, ["rcx", "rdx", "r10", "r11"], forceBits: w);

                string lhsSub = GetSubRegName(lhsReg, w);
                if (rhs.IsConst && FitsSignedImm32(rhs.ConcreteValue, w))
                {
                    emit($"    cmp {lhsSub}, 0x{rhs.ConcreteValue:X}", "", "BRANCH", 0);
                }
                else if (rhs.Op == IrOp.Load)
                {
                    string ptr = SizePrefix(w / 8);
                    string addrStr = FormatLoadMemAsm(rhs, phiHome);
                    emit($"    cmp {lhsSub}, {ptr} [{addrStr}]", "", "BRANCH", 0);
                }
                else if (TryGetDirectRegOperand(rhs, w, phiHome, out string? rhsSub))
                {
                    emit($"    cmp {lhsSub}, {rhsSub}", "", "BRANCH", 0);
                }
                else
                {
                    string rReg = lhsReg.Equals("rcx", StringComparison.OrdinalIgnoreCase) ? "rdx" : "rcx";
                    MaterializeIntoReg(rhs, rReg, phiHome, emit, ["r10", "r11"], forceBits: w);
                    emit($"    cmp {lhsSub}, {GetSubRegName(rReg, w)}", "", "BRANCH", 0);
                }

                emit($"    {cc} {targetLabel}", "", "BRANCH", 0);
                return;
            }

            // Fallback: evaluate 1-bit cond into al and test al, al
            MaterializeIntoReg(c, "rax", phiHome, emit, ["rcx", "rdx", "r10", "r11"], forceBits: 8);
            emit("    test al, al", "", "BRANCH", 0);
            emit($"    {(neg ? "je" : "jne")} {targetLabel}", "", "BRANCH", 0);
        }

        private static void MaterializeIntoReg(
            IrExpr expr,
            string dst64,
            Dictionary<int, string> phiHome,
            Action<string, string, string, ulong> emit,
            string[] scratchRegs,
            int forceBits = 0)
        {
            int width = forceBits > 0 ? forceBits : expr.Bits;
            if (width <= 0) width = 64;
            string dstSub = GetSubRegName(dst64, width);

            // Unwrap ZExt(x, 64) when x is 32-bit
            if (expr.Op == IrOp.ZExt && expr.A != null && expr.A.Bits == 32)
            {
                MaterializeIntoReg(expr.A, dst64, phiHome, emit, scratchRegs, 32);
                return;
            }
            if (expr.Op == IrOp.Extract && expr.Offset == 0 && expr.A != null &&
                (expr.A.Op == IrOp.Load || expr.A.Op == IrOp.SymReg))
            {
                if (expr.A.Op == IrOp.SymReg && TryGetDirectRegOperand(expr.A, width, phiHome, out string? sreg))
                {
                    if (!sreg.Equals(dstSub, StringComparison.OrdinalIgnoreCase))
                        emit($"    mov {dstSub}, {sreg}", "", "ALU", 0);
                    return;
                }
                if (expr.A.Op == IrOp.Load && expr.A.Bits >= width)
                {
                    string ptr = SizePrefix(Math.Max(1, width / 8));
                    string addrStr = FormatLoadMemAsm(expr.A, phiHome);
                    if (width is 8 or 16)
                        emit($"    movzx {GetSubRegName(dst64, 32)}, {ptr} [{addrStr}]", "", "MEM", 0);
                    else
                        emit($"    mov {dstSub}, {ptr} [{addrStr}]", "", "MEM", 0);
                    return;
                }
            }

            if (expr.IsConst)
            {
                if (expr.ConcreteValue == 0)
                    emit($"    xor {GetSubRegName(dst64, 32)}, {GetSubRegName(dst64, 32)}", "", "ALU", 0);
                else if (width <= 32 || expr.ConcreteValue <= uint.MaxValue)
                    emit($"    mov {GetSubRegName(dst64, Math.Min(32, width))}, 0x{expr.ConcreteValue:X}", "", "ALU", 0);
                else
                    emit($"    movabs {dst64}, 0x{expr.ConcreteValue:X}", "", "ALU", 0);
                return;
            }

            if (TryGetDirectRegOperand(expr, width, phiHome, out string? direct))
            {
                if (!direct.Equals(dstSub, StringComparison.OrdinalIgnoreCase))
                    emit($"    mov {dstSub}, {direct}", "", "ALU", 0);
                return;
            }

            if (expr.Op == IrOp.Load)
            {
                string ptr = SizePrefix(Math.Max(1, width / 8));
                string addrStr = FormatLoadMemAsm(expr, phiHome);
                if (width is 8 or 16)
                    emit($"    movzx {GetSubRegName(dst64, 32)}, {ptr} [{addrStr}]", "", "MEM", 0);
                else
                    emit($"    mov {dstSub}, {ptr} [{addrStr}]", "", "MEM", 0);
                return;
            }

            if (expr.Op == IrOp.SExt && expr.A != null)
            {
                MaterializeIntoReg(expr.A, dst64, phiHome, emit, scratchRegs, expr.A.Bits);
                if (expr.A.Bits == 32 && width == 64)
                    emit($"    movsxd {dst64}, {GetSubRegName(dst64, 32)}", "", "ALU", 0);
                else
                    emit($"    movsx {dstSub}, {GetSubRegName(dst64, expr.A.Bits)}", "", "ALU", 0);
                return;
            }

            if (expr.Op == IrOp.ZExt && expr.A != null && expr.A.Bits is 8 or 16)
            {
                MaterializeIntoReg(expr.A, dst64, phiHome, emit, scratchRegs, expr.A.Bits);
                emit($"    movzx {GetSubRegName(dst64, 32)}, {GetSubRegName(dst64, expr.A.Bits)}", "", "ALU", 0);
                return;
            }

            if (expr.Op is IrOp.Not or IrOp.Neg or IrOp.Bswap && expr.A != null)
            {
                MaterializeIntoReg(expr.A, dst64, phiHome, emit, scratchRegs, width);
                string mnem = expr.Op == IrOp.Not ? "not" : expr.Op == IrOp.Neg ? "neg" : "bswap";
                emit($"    {mnem} {dstSub}", "", "ALU", 0);
                return;
            }

            if (expr.A != null && expr.B != null)
            {
                string? mnem = expr.Op switch
                {
                    IrOp.Add => "add",
                    IrOp.Sub => "sub",
                    IrOp.And => "and",
                    IrOp.Or => "or",
                    IrOp.Xor => "xor",
                    IrOp.Mul => "imul",
                    IrOp.Shl => "shl",
                    IrOp.LShr => "shr",
                    IrOp.AShr => "sar",
                    IrOp.Rol => "rol",
                    IrOp.Ror => "ror",
                    _ => null
                };
                if (mnem != null)
                {
                    string scratch64 = scratchRegs.FirstOrDefault(s => !s.Equals(dst64, StringComparison.OrdinalIgnoreCase)) ?? "r11";
                    var nextScratch = scratchRegs.Where(s => !s.Equals(scratch64, StringComparison.OrdinalIgnoreCase)).ToArray();
                    if (nextScratch.Length == 0) nextScratch = ["r10"];

                    MaterializeIntoReg(expr.A, dst64, phiHome, emit, scratchRegs, width);
                    if (expr.B.IsConst && FitsSignedImm32(expr.B.ConcreteValue, width))
                    {
                        if (expr.Op == IrOp.Mul)
                            emit($"    imul {dstSub}, {dstSub}, 0x{expr.B.ConcreteValue:X}", "", "ALU", 0);
                        else
                            emit($"    {mnem} {dstSub}, 0x{expr.B.ConcreteValue:X}", "", "ALU", 0);
                        return;
                    }
                    if (expr.B.Op == IrOp.Load && expr.Op != IrOp.Shl && expr.Op != IrOp.LShr && expr.Op != IrOp.AShr)
                    {
                        string ptr = SizePrefix(Math.Max(1, width / 8));
                        string addrStr = FormatLoadMemAsm(expr.B, phiHome);
                        emit($"    {mnem} {dstSub}, {ptr} [{addrStr}]", "", "ALU", 0);
                        return;
                    }
                    MaterializeIntoReg(expr.B, scratch64, phiHome, emit, nextScratch, width);
                    emit($"    {mnem} {dstSub}, {GetSubRegName(scratch64, width)}", "", "ALU", 0);
                    return;
                }
            }

            emit($"    ; {dstSub} = {FormatExprShort(expr, phiHome)}", "", "ALU", 0);
        }

        private static bool TryGetDirectRegOperand(
            IrExpr expr,
            int width,
            Dictionary<int, string> phiHome,
            out string regName)
        {
            if (phiHome.TryGetValue(expr.Id, out string? home))
            {
                regName = GetSubRegName(home, width);
                return true;
            }
            if (expr.Op == IrOp.SymReg && expr.Name != null &&
                X86InstructionCache.RegSlices.TryGetValue(expr.Name, out var sl) && sl.IsGpr)
            {
                regName = GetSubRegName(expr.Name, width);
                return true;
            }
            if (expr.Op == IrOp.Extract && expr.Offset == 0 && expr.A != null)
                return TryGetDirectRegOperand(expr.A, width, phiHome, out regName);

            regName = "";
            return false;
        }

        private static string FormatLoadMemAsm(IrExpr load, Dictionary<int, string> phiHome)
        {
            if (load.A != null)
                return FormatMemAddrAsm(load.A, phiHome);
            return $"0x{load.ConcreteAddress:X}";
        }

        private static string FormatMemAddrAsm(IrExpr addr, Dictionary<int, string> phiHome)
        {
            if (addr.IsConst)
                return $"0x{addr.ConcreteValue:X}";
            if (phiHome.TryGetValue(addr.Id, out string? h))
                return h;
            if (addr.Op == IrOp.SymReg && addr.Name != null)
                return addr.Name;
            if (addr.Op == IrOp.Add && addr.A != null && addr.B != null && addr.B.IsConst)
            {
                long disp = unchecked((long)addr.B.ConcreteValue);
                string bStr = FormatMemAddrAsm(addr.A, phiHome);
                return disp >= 0 ? $"{bStr} + 0x{disp:X}" : $"{bStr} - 0x{-disp:X}";
            }
            return FormatExprShort(addr, phiHome);
        }

        private static string FormatExprShort(IrExpr e, Dictionary<int, string> phiHome)
        {
            if (phiHome.TryGetValue(e.Id, out string? h)) return h;
            if (e.IsConst) return $"0x{e.ConcreteValue:X}";
            if (e.Op == IrOp.SymReg) return e.Name ?? "sym";
            if (e.Op == IrOp.Load) return $"*(u{e.Bits}*)({FormatLoadMemAsm(e, phiHome)})";
            return e.ToString();
        }

        private static string SizePrefix(int bytes) => bytes switch
        {
            1 => "byte ptr",
            2 => "word ptr",
            4 => "dword ptr",
            _ => "qword ptr"
        };

        private static bool FitsSignedImm32(ulong val, int width)
        {
            if (width <= 32) return true;
            long s = unchecked((long)val);
            return s >= int.MinValue && s <= int.MaxValue;
        }

        private static string GetSubRegName(string reg64, int bits)
        {
            if (bits == 64) return reg64;
            if (!X86InstructionCache.RegSlices.TryGetValue(reg64, out var s) || !s.IsGpr)
                return reg64;
            return X86InstructionCache.TryGetSliceName(s.BaseIdx, 0, bits, out string sub) ? sub : reg64;
        }
    }
}
