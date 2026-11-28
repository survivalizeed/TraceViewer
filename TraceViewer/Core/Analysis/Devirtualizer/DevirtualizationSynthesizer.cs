using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace TraceViewer.Core.Analysis.Devirtualizer
{
    /// <summary>
    /// Module 4 &amp; 5: Simplifies lifted symbolic state via MbaSimplifier and synthesizes:
    ///   1. Idiomatic, conflict-free Native x86-64 Assembly
    ///   2. Clean Pseudo-C decompilation
    ///   3. Exact SSA IR &amp; Concrete Oracle Verification Report
    ///   4. Exact Semantic Core Row / Dead Row sets for TraceViewer dimming
    /// </summary>
    public static class DevirtualizationSynthesizer
    {
        private sealed class LiveGprOutput
        {
            public int RegIndex { get; init; }
            public string RegName { get; init; } = "";
            public IrExpr SimplifiedExpr { get; init; } = null!;
            public ulong ConcreteValue { get; init; }
        }

        private sealed class LiveMemOutput
        {
            public LiveMemoryStore Store { get; init; } = null!;
            public IrExpr SimplifiedAddr { get; init; } = null!;
            public IrExpr SimplifiedValue { get; init; } = null!;
        }

        public static void Synthesize(
            TraceData traceData,
            LiftedTraceState lifted,
            DevirtualizationOptions options,
            VmDevirtualizationResult result)
        {
            var arena = lifted.Arena;
            var rows = traceData.Trace;
            if (rows == null || rows.Count == 0)
                return;

            // 1. Simplify all live outputs via MbaSimplifier
            foreach (var br in lifted.Branches)
                br.Condition = MbaSimplifier.Simplify(arena, br.Condition);

            var liveMemOutputs = new List<LiveMemOutput>();
            foreach (var st in lifted.LiveStores)
            {
                if (options.HideShadowSpaceSpills && st.IsShadowSpaceSpill)
                    continue;

                var simpAddr = MbaSimplifier.Simplify(arena, st.AddrExpr);
                var simpVal = MbaSimplifier.Simplify(arena, st.ValueExpr);

                // Skip trivial self-store: *(T*)addr = Load(addr)
                if (simpVal.Op == IrOp.Load && simpVal.A != null && simpVal.A.Id == simpAddr.Id && simpVal.Bits == st.SizeBytes * 8)
                    continue;

                liveMemOutputs.Add(new LiveMemOutput
                {
                    Store = st,
                    SimplifiedAddr = simpAddr,
                    SimplifiedValue = simpVal
                });
            }

            var liveGprOutputs = new List<LiveGprOutput>();
            for (int r = 0; r < 16; r++)
            {
                var simp = MbaSimplifier.Simplify(arena, lifted.FinalGprs[r]);
                if (simp.Id != lifted.InitialGprs[r].Id)
                {
                    liveGprOutputs.Add(new LiveGprOutput
                    {
                        RegIndex = r,
                        RegName = X86InstructionCache.Gpr64Names[r],
                        SimplifiedExpr = simp,
                        ConcreteValue = simp.ConcreteValue
                    });
                }
            }

            var simplifiedFlags = MbaSimplifier.Simplify(arena, lifted.FinalRflags);
            bool flagsChanged = simplifiedFlags.Id != lifted.InitialRflags.Id;

            // 2. Compute semantic core rows & dead rows
            ComputeDeadAndCoreRows(traceData, lifted, liveGprOutputs, liveMemOutputs, result);

            // 3. Generate Native x86-64 Assembly
            EmitNativeAssembly(lifted, liveGprOutputs, liveMemOutputs, simplifiedFlags, flagsChanged, options, result.NativeInstructions);

            // 4. Generate Pseudo-C
            result.PseudoCode = EmitPseudoC(lifted, liveGprOutputs, liveMemOutputs, result);

            // 5. Generate SSA IR & Oracle Verification Report
            result.SsaIrReport = EmitSsaIrReport(lifted, liveGprOutputs, liveMemOutputs, simplifiedFlags, flagsChanged, result);
        }

        // =========================================================================
        // PROVENANCE & DEAD-ROW COMPUTATION
        // =========================================================================

        private static void ComputeDeadAndCoreRows(
            TraceData traceData,
            LiftedTraceState lifted,
            List<LiveGprOutput> liveGprs,
            List<LiveMemOutput> liveMems,
            VmDevirtualizationResult result)
        {
            var coreRowIds = result.CoreSemanticRowIds;
            var visited = new HashSet<int>();

            void WalkExpr(IrExpr? e)
            {
                if (e == null || !visited.Add(e.Id))
                    return;

                // SymReg at entry row 0 is just initial state, not a transforming instruction
                if (e.Op != IrOp.SymReg && e.OriginRowId >= 0)
                {
                    coreRowIds.Add(e.OriginRowId);
                    if (lifted.MemoryWriteDepsByRowId.TryGetValue(e.OriginRowId, out var writeDeps))
                    {
                        foreach (int wd in writeDeps)
                            coreRowIds.Add(wd);
                    }
                }

                WalkExpr(e.A);
                WalkExpr(e.B);
                WalkExpr(e.C);
                if (e.ExtraArgs != null)
                {
                    foreach (var arg in e.ExtraArgs)
                        WalkExpr(arg);
                }
            }

            foreach (var g in liveGprs)
                WalkExpr(g.SimplifiedExpr);

            foreach (var m in liveMems)
            {
                if (m.Store.OriginRowId >= 0)
                    coreRowIds.Add(m.Store.OriginRowId);
                WalkExpr(m.SimplifiedAddr);
                WalkExpr(m.SimplifiedValue);
            }

            foreach (var br in lifted.Branches)
            {
                if (br.OriginRowId >= 0)
                    coreRowIds.Add(br.OriginRowId);
                WalkExpr(br.Condition);
            }

            foreach (var call in lifted.ExternalCalls)
            {
                coreRowIds.Add(call.OriginRowId);
                foreach (var (_, arg) in call.Args)
                    WalkExpr(arg);
            }

            // Always keep the contiguous-span entry row and the final ret row (endStateIndex - 1) if stopped at ret
            if (lifted.StartIndex >= 0 && lifted.StartIndex < traceData.Trace.Count)
                coreRowIds.Add(traceData.Trace[lifted.StartIndex].Id);
            if (lifted.EndStateIndex > 0 && lifted.EndStateIndex < traceData.Trace.Count)
                coreRowIds.Add(traceData.Trace[lifted.EndStateIndex - 1].Id);

            // Mark every row NOT in coreRowIds as dead (within lifted range or pre-restart prefix)
            var rows = traceData.Trace;
            for (int i = 0; i < rows.Count; i++)
            {
                if (!coreRowIds.Contains(rows[i].Id) && i < lifted.EndStateIndex)
                    result.DeadRowIndices.Add(i);
            }
        }

        // =========================================================================
        // NATIVE x86-64 RE-SYNTHESIZER
        // =========================================================================

        private static void EmitNativeAssembly(
            LiftedTraceState lifted,
            List<LiveGprOutput> liveGprs,
            List<LiveMemOutput> liveMems,
            IrExpr simplifiedFlags,
            bool flagsChanged,
            DevirtualizationOptions options,
            List<DevirtualizedInstruction> output)
        {
            int idx = 0;
            void Emit(string asm, string comment, int originRowId, string cat)
            {
                output.Add(new DevirtualizedInstruction
                {
                    Index = idx++,
                    Assembly = asm,
                    Comment = comment,
                    OriginRowId = originRowId,
                    Category = cat
                });
            }

            // 1. Emit recovered branch constraints (e.g., virtualized JCC)
            foreach (var br in lifted.Branches)
            {
                if (!br.IsVirtualBranch)
                {
                    string condC = FormatExprPseudoC(br.Condition);
                    Emit(
                        $"; branch {(br.Taken ? "TAKEN" : "NOT TAKEN")}: {condC}",
                        $"Row #{br.OriginRowId} -> 0x{(br.Taken ? br.TargetIp : br.FallthroughIp):X}",
                        br.OriginRowId,
                        "BRANCH");
                }
                else
                {
                    var cond = br.Condition;
                    string pred = cond.Op == IrOp.Eq && cond.A != null && cond.A.Op == IrOp.Select && cond.A.A != null
                        ? FormatExprPseudoC(cond.A.A)
                        : FormatExprPseudoC(cond);
                    Emit(
                        $"; vJCC taken ({pred})",
                        $"Virtual branch target 0x{br.TargetIp:X} (alt 0x{br.FallthroughIp:X}) at Row #{br.OriginRowId}",
                        br.OriginRowId,
                        "BRANCH");
                }
            }

            // 2. Emit external calls / syscalls
            foreach (var call in lifted.ExternalCalls)
            {
                string targetStr = call.IsSyscall ? "syscall" : $"call 0x{call.TargetIp:X}";
                string argsSummary = string.Join(", ", call.Args.Select(a => $"{a.RegName}={FormatExprPseudoC(a.Value)}"));
                Emit(targetStr, argsSummary, call.OriginRowId, "CALL");
            }

            // 3. Emit live memory stores (ordered by origin row)
            foreach (var m in liveMems.OrderBy(x => x.Store.OriginRowId))
            {
                string sizePrefix = m.Store.SizeBytes switch
                {
                    1 => "byte ptr",
                    2 => "word ptr",
                    4 => "dword ptr",
                    _ => "qword ptr"
                };
                string addrText = FormatMemAddressAsm(m.SimplifiedAddr);
                string valText = FormatOperandOrImmediate(m.SimplifiedValue, m.Store.SizeBytes * 8);
                string tag = m.Store.IsShadowSpaceSpill ? "shadow-space home spill" : $"store -> 0x{m.Store.ConcreteAddress:X}";
                Emit(
                    $"mov {sizePrefix} [{addrText}], {valText}",
                    $"{tag} (val=0x{m.SimplifiedValue.ConcreteValue:X})",
                    m.Store.OriginRowId,
                    "MEM");
            }

            // 4. Schedule live GPR computations with conflict-free register allocation & CSE
            // Map of IrExpr.Id -> register name currently holding its exact 64-bit value
            var exprHolder = new Dictionary<int, string>();
            for (int r = 0; r < 16; r++)
                exprHolder[lifted.InitialGprs[r].Id] = X86InstructionCache.Gpr64Names[r];

            // Track which entry SymReg IDs are still needed by remaining live GPR outputs
            var pending = new List<LiveGprOutput>(liveGprs);
            var scratchPool = new[] { "r11", "r10", "r9", "r8", "rbx", "rdi", "rsi", "rbp", "r12", "r13", "r14", "r15" };

            HashSet<string> GetActiveInputRegs(LiveGprOutput? exclude)
            {
                var needed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var p in pending)
                {
                    if (ReferenceEquals(p, exclude)) continue;
                    CollectReferencedInputRegs(p.SimplifiedExpr, exprHolder, needed);
                }
                return needed;
            }

            // Save any entry register that WILL be clobbered before all its readers finish
            var pendingTargetNames = new HashSet<string>(pending.Select(p => p.RegName), StringComparer.OrdinalIgnoreCase);

            // Topological / dependency-aware ordering:
            // Prefer outputs whose target register is NOT read by any other pending output,
            // or whose expression already sits in exprHolder (CSE mov)!
            while (pending.Count > 0)
            {
                LiveGprOutput? chosen = null;

                // Priority 1: Expression already computed in another register (CSE) and target isn't needed by others
                foreach (var p in pending)
                {
                    if (exprHolder.ContainsKey(p.SimplifiedExpr.Id))
                    {
                        var neededByOthers = GetActiveInputRegs(p);
                        if (!neededByOthers.Contains(p.RegName))
                        {
                            chosen = p;
                            break;
                        }
                    }
                }

                // Priority 2: Output whose target register is NOT read by any other pending output
                if (chosen == null)
                {
                    foreach (var p in pending)
                    {
                        var neededByOthers = GetActiveInputRegs(p);
                        if (!neededByOthers.Contains(p.RegName))
                        {
                            chosen = p;
                            break;
                        }
                    }
                }

                // Priority 3: Cycle (e.g. rcx <- rdx, rdx <- rcx, or both read each other):
                // Preserve clobbered register into a free scratch register first!
                if (chosen == null)
                {
                    chosen = pending[0];
                    var allNeeded = GetActiveInputRegs(null);
                    string? freeScratch = scratchPool.FirstOrDefault(s =>
                        !allNeeded.Contains(s) && !pending.Any(p => p.RegName.Equals(s, StringComparison.OrdinalIgnoreCase)));

                    if (freeScratch != null)
                    {
                        // Find the SymReg id for chosen.RegName and save it to freeScratch
                        int initId = lifted.InitialGprs[chosen.RegIndex].Id;
                        Emit($"mov {freeScratch}, {chosen.RegName}", $"preserve entry {chosen.RegName.ToUpperInvariant()} for dependent computation", -1, "ALU");
                        exprHolder[initId] = freeScratch;
                    }
                }

                pending.Remove(chosen);
                var stillNeededAfter = GetActiveInputRegs(null);

                // Synthesize chosen.SimplifiedExpr into chosen.RegName
                EmitExprIntoReg(
                    chosen.SimplifiedExpr,
                    chosen.RegName,
                    chosen.ConcreteValue,
                    exprHolder,
                    stillNeededAfter,
                    scratchPool,
                    Emit);

                // Register this computed value for CSE reuse!
                exprHolder[chosen.SimplifiedExpr.Id] = chosen.RegName;
            }

            // 5. Emit return if trace ended on a function return
            var endRowIdx = lifted.EndStateIndex > 0 ? lifted.EndStateIndex - 1 : -1;
            if (options.StopAtMatchingRet && endRowIdx >= 0)
            {
                Emit("ret", $"return to 0x{lifted.ExitIp:X}", endRowIdx, "RET");
            }
        }

        private static void EmitExprIntoReg(
            IrExpr expr,
            string dst64,
            ulong finalConc,
            Dictionary<int, string> exprHolder,
            HashSet<string> protectedRegs,
            string[] scratchPool,
            Action<string, string, int, string> emit)
        {
            int rowId = expr.OriginRowId;

            // 1. Direct CSE hit
            if (exprHolder.TryGetValue(expr.Id, out string? existingReg))
            {
                if (!existingReg.Equals(dst64, StringComparison.OrdinalIgnoreCase))
                    emit($"mov {dst64}, {existingReg}", $"0x{finalConc:X}", rowId, "ALU");
                return;
            }

            // 2. Constant
            if (expr.IsConst)
            {
                if (expr.ConcreteValue == 0)
                    emit($"xor {GetSubRegName(dst64, 32)}, {GetSubRegName(dst64, 32)}", "0x0", rowId, "ALU");
                else if (expr.ConcreteValue <= uint.MaxValue)
                    emit($"mov {GetSubRegName(dst64, 32)}, 0x{expr.ConcreteValue:X}", $"0x{finalConc:X}", rowId, "ALU");
                else
                    emit($"movabs {dst64}, 0x{expr.ConcreteValue:X}", $"0x{finalConc:X}", rowId, "ALU");
                return;
            }

            // 3. ZExt(Op32(a, b), 64) -> emit 32-bit instruction directly into dst32!
            if (expr.Op == IrOp.ZExt && expr.A != null && expr.A.Bits == 32)
            {
                if (exprHolder.TryGetValue(expr.A.Id, out string? existing32))
                {
                    emit($"mov {GetSubRegName(dst64, 32)}, {GetSubRegName(existing32, 32)}", $"0x{finalConc:X}", rowId, "ALU");
                    return;
                }
                if (TryEmitSimpleBinary(expr.A, dst64, 32, finalConc, exprHolder, protectedRegs, scratchPool, emit))
                    return;
                if (TryEmitSimpleUnary(expr.A, dst64, 32, finalConc, exprHolder, emit))
                    return;
                EmitComplexRecursive(expr.A, dst64, 32, finalConc, exprHolder, protectedRegs, scratchPool, emit);
                return;
            }

            // 4. SExt(a, 64)
            if (expr.Op == IrOp.SExt && expr.A != null)
            {
                string srcReg = MaterializeOperand(expr.A, dst64, exprHolder, protectedRegs, scratchPool, emit);
                string dst = expr.A.Bits == 32 ? dst64 : dst64;
                string srcSub = GetSubRegName(srcReg, expr.A.Bits);
                emit(expr.A.Bits == 32 ? $"movsxd {dst}, {srcSub}" : $"movsx {dst}, {srcSub}", $"0x{finalConc:X}", rowId, "ALU");
                return;
            }

            // 5. ZExt(a, 64) where a.Bits is 8 or 16
            if (expr.Op == IrOp.ZExt && expr.A != null && expr.A.Bits is 8 or 16)
            {
                string srcReg = MaterializeOperand(expr.A, dst64, exprHolder, protectedRegs, scratchPool, emit);
                emit($"movzx {GetSubRegName(dst64, 32)}, {GetSubRegName(srcReg, expr.A.Bits)}", $"0x{finalConc:X}", rowId, "ALU");
                return;
            }

            // 6. Direct binary / unary ops using expr.Bits
            if (TryEmitSimpleBinary(expr, dst64, expr.Bits, finalConc, exprHolder, protectedRegs, scratchPool, emit))
                return;
            if (TryEmitSimpleUnary(expr, dst64, expr.Bits, finalConc, exprHolder, emit))
                return;

            // 7. Load
            if (expr.Op == IrOp.Load)
            {
                string addrAsm = expr.A != null ? FormatMemAddressAsm(expr.A, exprHolder) : $"0x{expr.ConcreteAddress:X}";
                string ptrType = expr.Bits switch { 8 => "byte ptr", 16 => "word ptr", 32 => "dword ptr", _ => "qword ptr" };
                string dstSub = expr.Bits == 32 ? GetSubRegName(dst64, 32) : dst64;
                if (expr.Bits is 8 or 16)
                    emit($"movzx {GetSubRegName(dst64, 32)}, {ptrType} [{addrAsm}]", $"0x{finalConc:X}", rowId, "MEM");
                else
                    emit($"mov {dstSub}, {ptrType} [{addrAsm}]", $"0x{finalConc:X}", rowId, "MEM");
                return;
            }

            // 8. General recursive expression fallback
            EmitComplexRecursive(expr, dst64, expr.Bits, finalConc, exprHolder, protectedRegs, scratchPool, emit);
        }

        private static bool TryEmitSimpleUnary(
            IrExpr expr,
            string dst64,
            int width,
            ulong finalConc,
            Dictionary<int, string> exprHolder,
            Action<string, string, int, string> emit)
        {
            if (expr.A == null) return false;
            string dstSub = GetSubRegName(dst64, width);

            if (expr.Op == IrOp.Not)
            {
                if (TryGetRegForExpr(expr.A, exprHolder, out string src))
                {
                    if (!src.Equals(dst64, StringComparison.OrdinalIgnoreCase))
                        emit($"mov {dstSub}, {GetSubRegName(src, width)}", "", expr.OriginRowId, "ALU");
                    emit($"not {dstSub}", $"0x{finalConc:X}", expr.OriginRowId, "ALU");
                    return true;
                }
            }
            if (expr.Op == IrOp.Neg)
            {
                if (TryGetRegForExpr(expr.A, exprHolder, out string src))
                {
                    if (!src.Equals(dst64, StringComparison.OrdinalIgnoreCase))
                        emit($"mov {dstSub}, {GetSubRegName(src, width)}", "", expr.OriginRowId, "ALU");
                    emit($"neg {dstSub}", $"0x{finalConc:X}", expr.OriginRowId, "ALU");
                    return true;
                }
            }
            if (expr.Op == IrOp.Bswap && width is 32 or 64)
            {
                if (TryGetRegForExpr(expr.A, exprHolder, out string src))
                {
                    if (!src.Equals(dst64, StringComparison.OrdinalIgnoreCase))
                        emit($"mov {dstSub}, {GetSubRegName(src, width)}", "", expr.OriginRowId, "ALU");
                    emit($"bswap {dstSub}", $"0x{finalConc:X}", expr.OriginRowId, "ALU");
                    return true;
                }
            }
            return false;
        }

        private static bool TryEmitSimpleBinary(
            IrExpr expr,
            string dst64,
            int width,
            ulong finalConc,
            Dictionary<int, string> exprHolder,
            HashSet<string> protectedRegs,
            string[] scratchPool,
            Action<string, string, int, string> emit)
        {
            if (expr.A == null || expr.B == null)
                return false;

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
            if (mnem == null) return false;

            string dstSub = GetSubRegName(dst64, width);

            // Special LEA pattern: Add(regA, regB) when neither is dst64!
            if (expr.Op == IrOp.Add && width is 32 or 64 &&
                TryGetRegForExpr(expr.A, exprHolder, out string rA) &&
                TryGetRegForExpr(expr.B, exprHolder, out string rB) &&
                !rA.Equals(dst64, StringComparison.OrdinalIgnoreCase) &&
                !rB.Equals(dst64, StringComparison.OrdinalIgnoreCase))
            {
                emit($"lea {dstSub}, [{GetSubRegName(rA, width)} + {GetSubRegName(rB, width)}]", $"0x{finalConc:X}", expr.OriginRowId, "ALU");
                return true;
            }

            // Add(regA, smallSignedImm) when rA != dst64 -> lea dst, [rA + imm]
            if (expr.Op == IrOp.Add && width is 32 or 64 && expr.B.IsConst &&
                TryGetRegForExpr(expr.A, exprHolder, out string rA2) &&
                !rA2.Equals(dst64, StringComparison.OrdinalIgnoreCase))
            {
                long sImm = IrBitMath.SignExtendSigned(expr.B.ConcreteValue, width);
                if (sImm >= int.MinValue && sImm <= int.MaxValue)
                {
                    string disp = sImm >= 0 ? $"+ 0x{sImm:X}" : $"- 0x{-sImm:X}";
                    emit($"lea {dstSub}, [{GetSubRegName(rA2, width)} {disp}]", $"0x{finalConc:X}", expr.OriginRowId, "ALU");
                    return true;
                }
            }

            // Standard two-operand form
            string lhsReg = MaterializeOperand(expr.A, dst64, exprHolder, protectedRegs, scratchPool, emit);

            if (expr.B.IsConst && FitsSignedImm32(expr.B.ConcreteValue, width))
            {
                if (expr.Op == IrOp.Mul)
                {
                    emit($"imul {dstSub}, {GetSubRegName(lhsReg, width)}, 0x{expr.B.ConcreteValue:X}", $"0x{finalConc:X}", expr.OriginRowId, "ALU");
                    return true;
                }
                if (!lhsReg.Equals(dst64, StringComparison.OrdinalIgnoreCase))
                    emit($"mov {dstSub}, {GetSubRegName(lhsReg, width)}", "", expr.OriginRowId, "ALU");
                emit($"{mnem} {dstSub}, 0x{expr.B.ConcreteValue:X}", $"0x{finalConc:X}", expr.OriginRowId, "ALU");
                return true;
            }

            bool isCommutative = expr.Op is IrOp.Add or IrOp.And or IrOp.Or or IrOp.Xor or IrOp.Mul;
            if (TryGetRegForExpr(expr.B, exprHolder, out string rhsReg))
            {
                if (isCommutative && rhsReg.Equals(dst64, StringComparison.OrdinalIgnoreCase) && !lhsReg.Equals(dst64, StringComparison.OrdinalIgnoreCase))
                {
                    emit($"{mnem} {dstSub}, {GetSubRegName(lhsReg, width)}", $"0x{finalConc:X}", expr.OriginRowId, "ALU");
                    return true;
                }
                if (!lhsReg.Equals(dst64, StringComparison.OrdinalIgnoreCase))
                    emit($"mov {dstSub}, {GetSubRegName(lhsReg, width)}", "", expr.OriginRowId, "ALU");
                emit($"{mnem} {dstSub}, {GetSubRegName(rhsReg, width)}", $"0x{finalConc:X}", expr.OriginRowId, "ALU");
                return true;
            }

            return false;
        }

        private static void EmitComplexRecursive(
            IrExpr expr,
            string dst64,
            int width,
            ulong finalConc,
            Dictionary<int, string> exprHolder,
            HashSet<string> protectedRegs,
            string[] scratchPool,
            Action<string, string, int, string> emit,
            int depth = 0)
        {
            if (TryGetRegForExpr(expr, exprHolder, out string reg))
            {
                if (!reg.Equals(dst64, StringComparison.OrdinalIgnoreCase))
                    emit($"mov {GetSubRegName(dst64, width)}, {GetSubRegName(reg, width)}", $"0x{finalConc:X}", expr.OriginRowId, "ALU");
                return;
            }

            if (depth > 16)
            {
                emit($"; {dst64} = {FormatExprPseudoC(expr)}", $"0x{finalConc:X}", expr.OriginRowId, "ALU");
                return;
            }

            if (expr.Op == IrOp.Select && expr.A != null && expr.B != null && expr.C != null)
            {
                string fReg = MaterializeOperand(expr.C, dst64, exprHolder, protectedRegs, scratchPool, emit);
                string tReg = MaterializeOperand(expr.B, AllocateScratch(dst64, protectedRegs, exprHolder, scratchPool), exprHolder, protectedRegs, scratchPool, emit);
                string dstSub = GetSubRegName(dst64, width);
                if (!fReg.Equals(dst64, StringComparison.OrdinalIgnoreCase))
                    emit($"mov {dstSub}, {GetSubRegName(fReg, width)}", "", expr.OriginRowId, "ALU");
                EmitCmpForCondition(expr.A, exprHolder, out string cc, emit);
                emit($"cmov{cc} {dstSub}, {GetSubRegName(tReg, width)}", $"0x{finalConc:X}", expr.OriginRowId, "ALU");
                return;
            }

            if (expr.A != null && expr.B != null && TryEmitSimpleBinary(expr, dst64, width, finalConc, exprHolder, protectedRegs, scratchPool, emit))
                return;

            // Materialize children into scratch registers and retry
            if (expr.A != null && expr.B != null)
            {
                string scratch = AllocateScratch(dst64, protectedRegs, exprHolder, scratchPool);
                string rB = MaterializeOperand(expr.B, scratch, exprHolder, protectedRegs, scratchPool, emit);
                exprHolder[expr.B.Id] = rB;
                if (TryEmitSimpleBinary(expr, dst64, width, finalConc, exprHolder, protectedRegs, scratchPool, emit))
                    return;
                var newProtected = new HashSet<string>(protectedRegs, StringComparer.OrdinalIgnoreCase) { rB };
                EmitComplexRecursive(expr.A, dst64, width, expr.A.ConcreteValue, exprHolder, newProtected, scratchPool, emit, depth + 1);
                exprHolder[expr.A.Id] = dst64;

                if (!TryEmitSimpleBinary(expr, dst64, width, finalConc, exprHolder, protectedRegs, scratchPool, emit))
                    emit($"; {dst64} = {FormatExprPseudoC(expr)}", $"0x{finalConc:X}", expr.OriginRowId, "ALU");
                return;
            }

            emit($"; {dst64} = {FormatExprPseudoC(expr)}", $"0x{finalConc:X}", expr.OriginRowId, "ALU");
        }

        private static void EmitCmpForCondition(
            IrExpr cond,
            Dictionary<int, string> exprHolder,
            out string cc,
            Action<string, string, int, string> emit)
        {
            cc = "ne";
            if (cond.A != null && cond.B != null)
            {
                cc = cond.Op switch
                {
                    IrOp.Eq => "e",
                    IrOp.Ne => "ne",
                    IrOp.Ult => "b",
                    IrOp.Ule => "be",
                    IrOp.Slt => "l",
                    IrOp.Sle => "le",
                    _ => "ne"
                };
                if (TryGetRegForExpr(cond.A, exprHolder, out string rA))
                {
                    string aSub = GetSubRegName(rA, cond.A.Bits);
                    if (cond.B.IsConst)
                    {
                        emit($"cmp {aSub}, 0x{cond.B.ConcreteValue:X}", "", cond.OriginRowId, "ALU");
                        return;
                    }
                    if (TryGetRegForExpr(cond.B, exprHolder, out string rB))
                    {
                        emit($"cmp {aSub}, {GetSubRegName(rB, cond.B.Bits)}", "", cond.OriginRowId, "ALU");
                        return;
                    }
                }
            }
            emit($"; test ({FormatExprPseudoC(cond)})", "", cond.OriginRowId, "ALU");
        }

        private static string MaterializeOperand(
            IrExpr expr,
            string preferredReg,
            Dictionary<int, string> exprHolder,
            HashSet<string> protectedRegs,
            string[] scratchPool,
            Action<string, string, int, string> emit)
        {
            if (TryGetRegForExpr(expr, exprHolder, out string hit))
                return hit;

            string target = !protectedRegs.Contains(preferredReg)
                ? preferredReg
                : AllocateScratch(preferredReg, protectedRegs, exprHolder, scratchPool);

            EmitExprIntoReg(expr, target, expr.ConcreteValue, exprHolder, protectedRegs, scratchPool, emit);
            exprHolder[expr.Id] = target;
            return target;
        }

        private static string AllocateScratch(
            string fallback,
            HashSet<string> protectedRegs,
            Dictionary<int, string> exprHolder,
            string[] scratchPool)
        {
            foreach (var s in scratchPool)
            {
                if (!protectedRegs.Contains(s) && !s.Equals(fallback, StringComparison.OrdinalIgnoreCase))
                    return s;
            }
            return fallback;
        }

        private static bool TryGetRegForExpr(IrExpr expr, Dictionary<int, string> exprHolder, out string reg64)
        {
            if (exprHolder.TryGetValue(expr.Id, out reg64!))
                return true;

            // Extract(x, 0, 8/16/32) shares the same underlying 64-bit register if x is in exprHolder!
            if (expr.Op == IrOp.Extract && expr.Offset == 0 && expr.A != null &&
                exprHolder.TryGetValue(expr.A.Id, out reg64!))
                return true;

            reg64 = "";
            return false;
        }

        private static void CollectReferencedInputRegs(IrExpr expr, Dictionary<int, string> exprHolder, HashSet<string> regs, HashSet<int>? visited = null)
        {
            visited ??= new HashSet<int>();
            if (!visited.Add(expr.Id))
                return;
            if (exprHolder.TryGetValue(expr.Id, out string? holder))
            {
                regs.Add(holder);
                return;
            }
            if (expr.Op == IrOp.SymReg && expr.Name != null)
            {
                regs.Add(expr.Name);
                return;
            }
            if (expr.A != null) CollectReferencedInputRegs(expr.A, exprHolder, regs, visited);
            if (expr.B != null) CollectReferencedInputRegs(expr.B, exprHolder, regs, visited);
            if (expr.C != null) CollectReferencedInputRegs(expr.C, exprHolder, regs, visited);
        }

        private static bool FitsSignedImm32(ulong val, int width)
        {
            if (width <= 32) return true;
            long s = unchecked((long)val);
            return s >= int.MinValue && s <= int.MaxValue;
        }

        private static string GetSubRegName(string reg64, int bits)
        {
            if (bits == 64) return reg64;
            if (!X86InstructionCache.RegSlices.TryGetValue(reg64, out var baseSlice) || !baseSlice.IsGpr)
                return reg64;

            if (X86InstructionCache.TryGetSliceName(baseSlice.BaseIdx, 0, bits, out string sub))
                return sub;
            return reg64;
        }

        private static string FormatOperandOrImmediate(IrExpr expr, int bits)
        {
            if (expr.IsConst)
                return $"0x{expr.ConcreteValue:X}";
            if (expr.Op == IrOp.SymReg && expr.Name != null)
                return GetSubRegName(expr.Name, bits);
            if (expr.Op == IrOp.Extract && expr.Offset == 0 && expr.A?.Op == IrOp.SymReg && expr.A.Name != null)
                return GetSubRegName(expr.A.Name, bits);
            return FormatExprPseudoC(expr);
        }

        private static string FormatMemAddressAsm(IrExpr addr, Dictionary<int, string>? exprHolder = null)
        {
            if (addr.IsConst)
                return $"0x{addr.ConcreteValue:X}";
            if (exprHolder != null && exprHolder.TryGetValue(addr.Id, out string? r))
                return r;
            if (addr.Op == IrOp.SymReg && addr.Name != null)
                return addr.Name;
            if (addr.Op == IrOp.Add && addr.A != null && addr.B != null && addr.B.IsConst)
            {
                long disp = unchecked((long)addr.B.ConcreteValue);
                string baseStr = FormatMemAddressAsm(addr.A, exprHolder);
                return disp >= 0 ? $"{baseStr} + 0x{disp:X}" : $"{baseStr} - 0x{-disp:X}";
            }
            return FormatExprPseudoC(addr);
        }

        // =========================================================================
        // PSEUDO-C DECOMPILER
        // =========================================================================

        private static string EmitPseudoC(
            LiftedTraceState lifted,
            List<LiveGprOutput> liveGprs,
            List<LiveMemOutput> liveMems,
            VmDevirtualizationResult result)
        {
            var sb = new StringBuilder();
            sb.AppendLine($"// Devirtualized trace: 0x{lifted.EntryIp:X} -> 0x{lifted.ExitIp:X}");
            sb.AppendLine($"// Reduced {result.TotalTraceInstructions:N0} VM trace instructions -> {result.NativeInstructions.Count} native ops ({result.ReductionPercent:0.#}% eliminated)");
            sb.AppendLine($"// Oracle verification: {result.Verification.OracleMismatches} mismatches across {result.Verification.TotalInstructionsLifted:N0} instructions");
            sb.AppendLine();

            var retGpr = liveGprs.FirstOrDefault(g => g.RegName == "rax");
            string retType = retGpr != null && retGpr.SimplifiedExpr.Op == IrOp.ZExt && retGpr.SimplifiedExpr.A?.Bits == 32
                ? "uint32_t"
                : "uint64_t";

            sb.AppendLine($"{retType} devirt_fn(uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9)");
            sb.AppendLine("{");

            foreach (var br in lifted.Branches)
            {
                string kind = br.IsVirtualBranch ? "vJCC" : "JCC";
                sb.AppendLine($"    // [{kind} @ row #{br.OriginRowId}] guard: {FormatExprPseudoC(br.Condition)} == {(br.Taken ? 1 : 0)}");
            }

            foreach (var call in lifted.ExternalCalls)
            {
                string args = string.Join(", ", call.Args.Select(a => $"{a.RegName}: {FormatExprPseudoC(a.Value)}"));
                sb.AppendLine($"    call_0x{call.TargetIp:X}({args}); // row #{call.OriginRowId}");
            }

            foreach (var m in liveMems.OrderBy(x => x.Store.OriginRowId))
            {
                string cType = m.Store.SizeBytes switch { 1 => "uint8_t", 2 => "uint16_t", 4 => "uint32_t", _ => "uint64_t" };
                string spillNote = m.Store.IsShadowSpaceSpill ? " /* ABI shadow-space spill */" : "";
                sb.AppendLine($"    *({cType}*)({FormatExprPseudoC(m.SimplifiedAddr)}) = {FormatExprPseudoC(m.SimplifiedValue)};{spillNote} // = 0x{m.SimplifiedValue.ConcreteValue:X}");
            }

            foreach (var g in liveGprs)
            {
                if (g.RegName == "rax") continue;
                sb.AppendLine($"    {g.RegName} = {FormatExprPseudoC(g.SimplifiedExpr)}; // = 0x{g.ConcreteValue:X}");
            }

            if (retGpr != null)
            {
                string valExpr = retGpr.SimplifiedExpr.Op == IrOp.ZExt && retGpr.SimplifiedExpr.A != null
                    ? FormatExprPseudoC(retGpr.SimplifiedExpr.A)
                    : FormatExprPseudoC(retGpr.SimplifiedExpr);
                sb.AppendLine($"    return {valExpr}; // = 0x{retGpr.ConcreteValue:X}");
            }
            else
            {
                sb.AppendLine($"    return rax; // unchanged = 0x{lifted.FinalGprs[0].ConcreteValue:X}");
            }

            sb.AppendLine("}");
            return sb.ToString();
        }

        public static string FormatExprPseudoC(IrExpr e)
        {
            int budget = 160;
            return FormatExprPseudoCCore(e, 0, ref budget);
        }

        private static string FormatExprPseudoCCore(IrExpr e, int depth, ref int budget)
        {
            if (e.Op == IrOp.Const)
                return e.ConcreteValue < 10 ? e.ConcreteValue.ToString() : $"0x{e.ConcreteValue:X}";
            if (e.Op == IrOp.SymReg)
                return e.Name ?? "sym";
            if (e.Op == IrOp.CallResult)
                return e.Name ?? "call_ret";
            if (e.Op == IrOp.Opaque)
                return e.Name ?? "opaque";

            if (depth > 16 || budget <= 0)
                return "...";
            budget--;

            switch (e.Op)
            {
                case IrOp.Load:
                {
                    string cType = e.Bits switch { 8 => "uint8_t", 16 => "uint16_t", 32 => "uint32_t", _ => "uint64_t" };
                    string addr = e.A != null ? FormatExprPseudoCCore(e.A, depth + 1, ref budget) : $"0x{e.ConcreteAddress:X}";
                    return $"*({cType}*)({addr})";
                }
                case IrOp.Not:
                    return $"~{WrapIfComplex(e.A!, depth + 1, ref budget)}";
                case IrOp.Neg:
                    return $"-{WrapIfComplex(e.A!, depth + 1, ref budget)}";
                case IrOp.Bswap:
                    return $"bswap{e.Bits}({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)})";
                case IrOp.Popcnt:
                    return $"popcnt({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)})";
                case IrOp.Bsf:
                    return $"ctz({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)})";
                case IrOp.Bsr:
                    return $"bsr({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)})";
                case IrOp.Parity:
                    return $"parity8({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)})";
                case IrOp.Extract:
                    if (e.Offset == 0 && e.A?.Op == IrOp.SymReg && e.A.Name != null)
                        return GetSubRegName(e.A.Name, e.Bits);
                    if (e.Offset == 0)
                        return $"(uint{e.Bits}_t){WrapIfComplex(e.A!, depth + 1, ref budget)}";
                    return $"(({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} >> {e.Offset}) & 0x{IrBitMath.Mask(e.Bits):X})";
                case IrOp.ZExt:
                    return e.A!.Bits == 32 && e.Bits == 64
                        ? $"(uint64_t){WrapIfComplex(e.A, depth + 1, ref budget)}"
                        : $"(uint{e.Bits}_t){WrapIfComplex(e.A, depth + 1, ref budget)}";
                case IrOp.SExt:
                    return $"(int{e.Bits}_t)(int{e.A!.Bits}_t){WrapIfComplex(e.A, depth + 1, ref budget)}";
                case IrOp.Concat:
                    return $"concat({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)}, {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.Add:
                    if (e.B!.IsConst)
                    {
                        long s = IrBitMath.SignExtendSigned(e.B.ConcreteValue, e.Bits);
                        if (s < 0 && s > -0x100000)
                            return $"({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} - 0x{-s:X})";
                    }
                    return $"({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} + {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.Sub:
                    return $"({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} - {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.Mul:
                    return $"({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} * {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.UDiv:
                    return $"({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} / {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.SDiv:
                    return $"((int{e.Bits}_t){FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} / (int{e.Bits}_t){FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.URem:
                    return $"({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} % {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.SRem:
                    return $"((int{e.Bits}_t){FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} % (int{e.Bits}_t){FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.And:
                    return $"({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} & {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.Or:
                    return $"({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} | {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.Xor:
                    return $"({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} ^ {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.Shl:
                    return $"({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} << {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.LShr:
                    return $"({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} >> {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.AShr:
                    return $"((int{e.Bits}_t){FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} >> {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.Rol:
                    return $"rol{e.Bits}({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)}, {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.Ror:
                    return $"ror{e.Bits}({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)}, {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.Eq:
                    return $"({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} == {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.Ne:
                    return $"({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} != {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.Ult:
                    return $"({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} < {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.Ule:
                    return $"({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} <= {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)})";
                case IrOp.Slt:
                    return $"((int{e.A!.Bits}_t){FormatExprPseudoCCore(e.A, depth + 1, ref budget)} < (int{e.B!.Bits}_t){FormatExprPseudoCCore(e.B, depth + 1, ref budget)})";
                case IrOp.Sle:
                    return $"((int{e.A!.Bits}_t){FormatExprPseudoCCore(e.A, depth + 1, ref budget)} <= (int{e.B!.Bits}_t){FormatExprPseudoCCore(e.B, depth + 1, ref budget)})";
                case IrOp.Select:
                    return $"({FormatExprPseudoCCore(e.A!, depth + 1, ref budget)} ? {FormatExprPseudoCCore(e.B!, depth + 1, ref budget)} : {FormatExprPseudoCCore(e.C!, depth + 1, ref budget)})";
                default:
                    return e.ToString();
            }
        }

        private static string WrapIfComplex(IrExpr e, int depth, ref int budget)
        {
            string s = FormatExprPseudoCCore(e, depth, ref budget);
            if (e.Op is IrOp.Const or IrOp.SymReg or IrOp.Load || (s.StartsWith('(') && s.EndsWith(')')))
                return s;
            return $"({s})";
        }

        // =========================================================================
        // SSA IR & ORACLE REPORT
        // =========================================================================

        private static string EmitSsaIrReport(
            LiftedTraceState lifted,
            List<LiveGprOutput> liveGprs,
            List<LiveMemOutput> liveMems,
            IrExpr simplifiedFlags,
            bool flagsChanged,
            VmDevirtualizationResult result)
        {
            var sb = new StringBuilder();
            sb.AppendLine("=== VM ARCHITECTURE SUMMARY ===");
            sb.AppendLine($"  Primary VIP     : {result.PrimaryVipRegister ?? "—"}");
            sb.AppendLine($"  Primary VSP     : {result.PrimaryVspRegister ?? "—"}");
            sb.AppendLine($"  VMContext Base  : {result.PrimaryVmContextRegister ?? "—"}");
            sb.AppendLine($"  Dispatcher Exits: {result.DispatcherExitAddresses.Count} ({result.Executions.Count} handler segments, {result.HandlerGroups.Count} unique)");
            sb.AppendLine($"  Bytecode Ranges : {(result.BytecodeRanges.Count > 0 ? string.Join(", ", result.BytecodeRanges) : "None detected")}");
            sb.AppendLine($"  Core Rows / All : {result.CoreSemanticRowIds.Count} / {result.TotalTraceInstructions} ({result.ReductionPercent:0.#}% eliminated)");
            sb.AppendLine();

            sb.AppendLine("=== SIMPLIFIED OUTPUT REGISTERS (SSA ROOTS) ===");
            if (liveGprs.Count == 0)
                sb.AppendLine("  (No GPRs modified)");
            foreach (var g in liveGprs)
            {
                sb.AppendLine($"  {g.RegName.ToUpperInvariant(),-4} = {FormatExprPseudoC(g.SimplifiedExpr)}");
                sb.AppendLine($"         [IR: {g.SimplifiedExpr}]  (concrete = 0x{g.ConcreteValue:X})");
            }
            if (flagsChanged)
                sb.AppendLine($"  RFLG = {simplifiedFlags}  (concrete = 0x{simplifiedFlags.ConcreteValue:X})");
            sb.AppendLine();

            sb.AppendLine("=== LIVE MEMORY OUTPUTS ===");
            if (liveMems.Count == 0)
                sb.AppendLine("  (No live external/caller-frame writes)");
            foreach (var m in liveMems.OrderBy(x => x.Store.ConcreteAddress))
            {
                string tag = m.Store.IsShadowSpaceSpill ? " [shadow spill]" : "";
                sb.AppendLine($"  [0x{m.Store.ConcreteAddress:X}:{m.Store.SizeBytes * 8}]{tag} ({FormatExprPseudoC(m.SimplifiedAddr)}) = {FormatExprPseudoC(m.SimplifiedValue)}  (0x{m.SimplifiedValue.ConcreteValue:X})");
            }
            sb.AppendLine();

            sb.AppendLine("=== CONCRETE ORACLE VERIFICATION ===");
            sb.AppendLine($"  Lifted Instructions   : {result.Verification.TotalInstructionsLifted:N0}");
            sb.AppendLine($"  Per-Instruction Errors: {result.Verification.OracleMismatches}");
            sb.AppendLine($"  Memory Oracle Resyncs : {result.Verification.MemoryOracleResyncs}");
            sb.AppendLine($"  Final State Verified  : {(result.Verification.AllFinalRegistersVerified ? "PASS (100% BIT-EXACT)" : "FAIL")}");
            foreach (var line in result.Verification.RegisterChecks)
                sb.AppendLine($"    {line}");

            if (result.Verification.Mismatches.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine("  First Mismatches:");
                foreach (var mm in result.Verification.Mismatches.Take(20))
                    sb.AppendLine($"    Row #{mm.RowId} 0x{mm.Ip:X} ({mm.Disasm}) [{mm.TargetName}]: expected 0x{mm.ExpectedConcrete:X}, got 0x{mm.ActualSymbolicConcrete:X}");
            }

            return sb.ToString();
        }
    }
}
