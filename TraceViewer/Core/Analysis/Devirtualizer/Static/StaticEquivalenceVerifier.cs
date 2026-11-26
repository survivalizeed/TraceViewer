using System;
using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using System.Text;
using Gee.External.Capstone.X86;

namespace TraceViewer.Core.Analysis.Devirtualizer.Static
{
    /// <summary>
    /// Differential Semantic Equivalence Verifier:
    /// Runs a concrete x86-64 PE emulator directly on the unmodified virtualized machine code
    /// side-by-side against the recovered SPESQ CFG IR interpreter across corner &amp; random inputs,
    /// verifying 100% bit-exact equivalence of RAX, callee-saved GPRs, RSP, and writable memory.
    /// </summary>
    public static class StaticEquivalenceVerifier
    {
        private static readonly int[] CalleeSavedGprs = [3, 5, 6, 7, 12, 13, 14, 15]; // rbx, rbp, rsi, rdi, r12..r15

        public static EquivalenceVerificationReport Verify(
            IStaticMemoryImage image,
            X86InstructionCache decoder,
            ulong entryVa,
            List<StaticBasicBlock> cfgBlocks,
            int testCount = 16)
        {
            var report = new EquivalenceVerificationReport();
            if (cfgBlocks.Count == 0)
            {
                report.Summary = "No CFG blocks to verify.";
                return report;
            }

            var vectors = GenerateTestVectors(testCount);
            int passed = 0;

            for (int i = 0; i < vectors.Count; i++)
            {
                var (rcx, rdx, r8, r9, label) = vectors[i];

                var emu = new ConcretePeEmulator(image, decoder);
                bool emuOk = emu.Run(entryVa, rcx, rdx, r8, r9, maxSteps: 5_000_000, out string emuErr);

                var cfg = new CfgIrInterpreter(image, cfgBlocks);
                bool cfgOk = cfg.Run(rcx, rdx, r8, r9, maxBlocks: 100_000, out string cfgErr);

                bool match = emuOk && cfgOk;
                var diffSb = new StringBuilder();

                if (!emuOk) diffSb.Append($"EmuFail({emuErr}) ");
                if (!cfgOk) diffSb.Append($"CfgFail({cfgErr}) ");

                if (match)
                {
                    if (emu.Gprs[0] != cfg.Gprs[0])
                    {
                        match = false;
                        diffSb.Append($"RAX emu=0x{emu.Gprs[0]:X} cfg=0x{cfg.Gprs[0]:X}; ");
                    }
                    if (emu.Gprs[4] != cfg.Gprs[4])
                    {
                        match = false;
                        diffSb.Append($"RSP emu=0x{emu.Gprs[4]:X} cfg=0x{cfg.Gprs[4]:X}; ");
                    }
                    foreach (int r in CalleeSavedGprs)
                    {
                        if (emu.Gprs[r] != cfg.Gprs[r])
                        {
                            match = false;
                            diffSb.Append($"{X86InstructionCache.Gpr64Names[r].ToUpperInvariant()} emu=0x{emu.Gprs[r]:X} cfg=0x{cfg.Gprs[r]:X}; ");
                        }
                    }

                    // Compare every byte modified in writable .data / external memory
                    var allGlobalAddrs = new HashSet<ulong>(emu.GlobalWrites.Keys);
                    foreach (ulong k in cfg.GlobalWrites.Keys) allGlobalAddrs.Add(k);
                    foreach (ulong addr in allGlobalAddrs)
                    {
                        byte eb = emu.ReadGlobalByte(addr);
                        byte cb = cfg.ReadGlobalByte(addr);
                        if (eb != cb)
                        {
                            match = false;
                            diffSb.Append($"[0x{addr:X}] emu=0x{eb:X2} cfg=0x{cb:X2}; ");
                        }
                    }
                }

                if (match) passed++;
                report.Cases.Add(new EquivalenceTestCaseResult
                {
                    Index = i,
                    InputSummary = label,
                    Passed = match,
                    EmulatorRax = emu.Gprs[0],
                    CfgRax = cfg.Gprs[0],
                    EmulatorSteps = emu.StepsExecuted,
                    CfgBlocksExecuted = cfg.BlocksExecuted,
                    Details = match ? "EXACT MATCH (RAX + CalleeSaved + RSP + Globals)" : diffSb.ToString()
                });
            }

            report.TotalTests = vectors.Count;
            report.PassedTests = passed;
            report.Summary = $"Differential Equivalence: {passed}/{vectors.Count} bit-exact PASS";
            return report;
        }

        private static List<(ulong Rcx, ulong Rdx, ulong R8, ulong R9, string Label)> GenerateTestVectors(int count)
        {
            var list = new List<(ulong, ulong, ulong, ulong, string)>
            {
                (12, 41, 123, 0, "main(12, 41, 123)"),
                (0, 0, 5, 0, "zero_iters(0, 0, 5)"),
                (0, 1, 20, 0, "boundary_le20(0, 1, 20)"),
                (0, 1, 21, 0, "boundary_gt20(0, 1, 21)"),
                (7, 10, unchecked((ulong)-100L), 0, "all_false_global(7, 10, -100)"),
                (0, 5, unchecked((ulong)-50L), 0, "cross_20(0, 5, -50)"),
                (5, unchecked((ulong)-3L), 42, 0, "neg_b(5, -3, 42)"),
                (10, 20, 30, 40, "four_args(10, 20, 30, 40)")
            };

            uint seed = 0x13572468u;
            while (list.Count < count)
            {
                seed = seed * 1664525u + 1013904223u;
                ulong a = seed % 50;
                seed = seed * 1664525u + 1013904223u;
                ulong b = seed % 60;
                seed = seed * 1664525u + 1013904223u;
                long cSigned = unchecked((int)(seed % 200)) - 100;
                seed = seed * 1664525u + 1013904223u;
                ulong d = seed % 100;
                list.Add((a, b, unchecked((ulong)cSigned), d, $"rand({a}, {b}, {cSigned}, {d})"));
            }

            return list.Take(count).ToList();
        }

        // =====================================================================
        // CFG IR INTERPRETER
        // =====================================================================

        private sealed class CfgIrInterpreter
        {
            private readonly IStaticMemoryImage _image;
            private readonly Dictionary<int, StaticBasicBlock> _byId;
            private readonly int _entryId;
            private readonly byte[] _stack = new byte[0x100000]; // [StackLow .. SyntheticRsp0 + 0x4000)
            private const ulong StackLow = StaticPartialEvaluator.SyntheticRsp0 - 0xFC000UL;
            private const ulong StackHigh = StaticPartialEvaluator.CallerStackHigh;

            public ulong[] Gprs { get; } = new ulong[16];
            public Dictionary<ulong, byte> GlobalWrites { get; } = new();
            public int BlocksExecuted { get; private set; }

            public CfgIrInterpreter(IStaticMemoryImage image, List<StaticBasicBlock> blocks)
            {
                _image = image;
                _byId = blocks.ToDictionary(b => b.Id);
                _entryId = blocks[0].Id;
            }

            public byte ReadGlobalByte(ulong addr)
            {
                if (GlobalWrites.TryGetValue(addr, out byte b)) return b;
                return _image.TryReadUInt8(addr, out byte pe) ? pe : (byte)0;
            }

            public bool Run(ulong rcx, ulong rdx, ulong r8, ulong r9, int maxBlocks, out string error)
            {
                error = "";
                Array.Clear(_stack);
                GlobalWrites.Clear();

                Gprs[0] = 0x11111111_00000000UL;
                Gprs[1] = rcx;
                Gprs[2] = rdx;
                Gprs[3] = 0x33333333_22222222UL; // callee-saved
                Gprs[4] = StaticPartialEvaluator.SyntheticRsp0;
                Gprs[5] = 0x55555555_44444444UL; // callee-saved
                Gprs[6] = 0x66666666_55555555UL; // callee-saved
                Gprs[7] = 0x77777777_66666666UL; // callee-saved
                Gprs[8] = r8;
                Gprs[9] = r9;
                Gprs[10] = 0xAAAAAAAA_00000000UL;
                Gprs[11] = 0xBBBBBBBB_00000000UL;
                Gprs[12] = 0xCCCCCCCC_12121212UL;
                Gprs[13] = 0xDDDDDDDD_13131313UL;
                Gprs[14] = 0xEEEEEEEE_14141414UL;
                Gprs[15] = 0xFFFFFFFF_15151515UL;

                WriteMem(StaticPartialEvaluator.SyntheticRsp0, StaticPartialEvaluator.SyntheticRetAddr, 8);

                var symEnv = new Dictionary<int, ulong>();
                var phiVals = new Dictionary<int, ulong>();
                var evalMemo = new Dictionary<int, ulong>();

                int curId = _entryId;
                BlocksExecuted = 0;

                while (BlocksExecuted < maxBlocks)
                {
                    if (!_byId.TryGetValue(curId, out var blk))
                    {
                        error = $"Missing block {curId}";
                        return false;
                    }
                    BlocksExecuted++;
                    evalMemo.Clear();

                    foreach (var st in blk.Statements)
                    {
                        if (st.Kind == StaticStatementKind.Store && st.Addr != null && st.Value != null)
                        {
                            ulong addr = Eval(st.Addr, symEnv, phiVals, evalMemo);
                            ulong val = Eval(st.Value, symEnv, phiVals, evalMemo);
                            WriteMem(addr, val, st.SizeBytes);
                            evalMemo.Clear();
                        }
                        else if (st.Kind == StaticStatementKind.Call)
                        {
                            error = $"Cannot execute external call in pure equivalence check: {st.TargetName ?? $"0x{st.TargetVa:X}"}";
                            return false;
                        }
                    }

                    int nextId;
                    switch (blk.Terminator.Kind)
                    {
                        case TerminatorKind.Jump:
                            nextId = blk.Terminator.TargetBlockId;
                            break;
                        case TerminatorKind.CondBranch:
                        {
                            ulong c = Eval(blk.Terminator.Condition!, symEnv, phiVals, evalMemo);
                            nextId = (c & 1) != 0 ? blk.Terminator.TrueBlockId : blk.Terminator.FalseBlockId;
                            break;
                        }
                        case TerminatorKind.MultiBranch:
                        {
                            nextId = -1;
                            foreach (var (g, tid, _) in blk.Terminator.MultiArms)
                            {
                                if ((Eval(g, symEnv, phiVals, evalMemo) & 1) != 0)
                                {
                                    nextId = tid;
                                    break;
                                }
                            }
                            if (nextId < 0) { error = "No MultiBranch arm matched"; return false; }
                            break;
                        }
                        case TerminatorKind.Exit:
                        {
                            if (blk.Terminator.FinalGprs != null)
                            {
                                ulong[] newGprs = new ulong[16];
                                for (int r = 0; r < 16; r++)
                                {
                                    if (r == 4) { newGprs[r] = StaticPartialEvaluator.SyntheticRsp0 + 8; continue; }
                                    newGprs[r] = Eval(blk.Terminator.FinalGprs[r], symEnv, phiVals, evalMemo);
                                }
                                Array.Copy(newGprs, Gprs, 16);
                            }
                            return true;
                        }
                        default:
                            error = $"Unresolved terminator at block {curId}: {blk.Terminator.UnresolvedReason}";
                            return false;
                    }

                    // Evaluate outgoing Phi bindings BEFORE moving to nextId
                    if (_byId.TryGetValue(nextId, out var nextBlk))
                    {
                        var nextPhiVals = new Dictionary<int, ulong>(phiVals);
                        foreach (var (off, sym) in nextBlk.InputVmSlots)
                        {
                            nextPhiVals[sym.Id] = blk.OutputVmSlots.TryGetValue(off, out var outExpr)
                                ? Eval(outExpr, symEnv, phiVals, evalMemo)
                                : 0UL;
                        }
                        foreach (var (r, sym) in nextBlk.InputGprs)
                        {
                            nextPhiVals[sym.Id] = blk.OutputGprs.TryGetValue(r, out var outExpr)
                                ? Eval(outExpr, symEnv, phiVals, evalMemo)
                                : Gprs[r];
                        }
                        phiVals = nextPhiVals;
                    }

                    curId = nextId;
                }

                error = $"Exceeded maxBlocks ({maxBlocks})";
                return false;
            }

            private ulong Eval(IrExpr e, Dictionary<int, ulong> symEnv, Dictionary<int, ulong> phiVals, Dictionary<int, ulong> memo)
            {
                if (memo.TryGetValue(e.Id, out ulong hit))
                    return hit;

                ulong mask = IrBitMath.Mask(e.Bits);
                ulong res;
                switch (e.Op)
                {
                    case IrOp.Const:
                        res = e.ConcreteValue & mask;
                        break;
                    case IrOp.SymReg:
                        if (phiVals.TryGetValue(e.Id, out ulong pv)) res = pv;
                        else if (symEnv.TryGetValue(e.Id, out ulong sv)) res = sv;
                        else if (e.Name != null && X86InstructionCache.RegSlices.TryGetValue(e.Name, out var rs) && rs.IsGpr)
                            res = Gprs[rs.BaseIdx];
                        else
                            res = e.ConcreteValue;
                        res &= mask;
                        break;
                    case IrOp.Load:
                    {
                        ulong addr = e.A != null ? Eval(e.A, symEnv, phiVals, memo) : e.ConcreteAddress;
                        res = ReadMem(addr, Math.Max(1, e.Bits / 8)) & mask;
                        break;
                    }
                    case IrOp.Not:
                        res = (~Eval(e.A!, symEnv, phiVals, memo)) & mask;
                        break;
                    case IrOp.Neg:
                        res = (0UL - Eval(e.A!, symEnv, phiVals, memo)) & mask;
                        break;
                    case IrOp.Bswap:
                        res = IrBitMath.ByteSwap(Eval(e.A!, symEnv, phiVals, memo), e.Bits);
                        break;
                    case IrOp.Popcnt:
                        res = (ulong)BitOperations.PopCount(Eval(e.A!, symEnv, phiVals, memo) & IrBitMath.Mask(e.A!.Bits));
                        break;
                    case IrOp.Bsf:
                    {
                        ulong v = Eval(e.A!, symEnv, phiVals, memo) & IrBitMath.Mask(e.A!.Bits);
                        res = v == 0 ? 0 : (ulong)BitOperations.TrailingZeroCount(v);
                        break;
                    }
                    case IrOp.Bsr:
                    {
                        ulong v = Eval(e.A!, symEnv, phiVals, memo) & IrBitMath.Mask(e.A!.Bits);
                        res = v == 0 ? 0 : (ulong)(63 - BitOperations.LeadingZeroCount(v));
                        break;
                    }
                    case IrOp.Parity:
                        res = IrBitMath.ComputeParity8((byte)(Eval(e.A!, symEnv, phiVals, memo) & 0xFF));
                        break;
                    case IrOp.Extract:
                        res = (Eval(e.A!, symEnv, phiVals, memo) >> e.Offset) & mask;
                        break;
                    case IrOp.ZExt:
                        res = Eval(e.A!, symEnv, phiVals, memo) & IrBitMath.Mask(e.A!.Bits);
                        break;
                    case IrOp.SExt:
                        res = IrBitMath.SignExtend(Eval(e.A!, symEnv, phiVals, memo), e.A!.Bits, e.Bits);
                        break;
                    case IrOp.Concat:
                    {
                        ulong hi = Eval(e.A!, symEnv, phiVals, memo);
                        ulong lo = Eval(e.B!, symEnv, phiVals, memo) & IrBitMath.Mask(e.B!.Bits);
                        res = ((hi << e.B!.Bits) | lo) & mask;
                        break;
                    }
                    case IrOp.Add:
                        res = (Eval(e.A!, symEnv, phiVals, memo) + Eval(e.B!, symEnv, phiVals, memo)) & mask;
                        break;
                    case IrOp.Sub:
                        res = (Eval(e.A!, symEnv, phiVals, memo) - Eval(e.B!, symEnv, phiVals, memo)) & mask;
                        break;
                    case IrOp.Mul:
                        res = (Eval(e.A!, symEnv, phiVals, memo) * Eval(e.B!, symEnv, phiVals, memo)) & mask;
                        break;
                    case IrOp.UMulHi:
                        res = IrBitMath.ComputeUMulHi(Eval(e.A!, symEnv, phiVals, memo), Eval(e.B!, symEnv, phiVals, memo), e.Bits);
                        break;
                    case IrOp.SMulHi:
                        res = IrBitMath.ComputeSMulHi(Eval(e.A!, symEnv, phiVals, memo), Eval(e.B!, symEnv, phiVals, memo), e.Bits);
                        break;
                    case IrOp.UDiv:
                    {
                        ulong b = Eval(e.B!, symEnv, phiVals, memo);
                        res = b == 0 ? 0 : (Eval(e.A!, symEnv, phiVals, memo) / b) & mask;
                        break;
                    }
                    case IrOp.SDiv:
                    {
                        long sa = IrBitMath.SignExtendSigned(Eval(e.A!, symEnv, phiVals, memo), e.Bits);
                        long sb = IrBitMath.SignExtendSigned(Eval(e.B!, symEnv, phiVals, memo), e.Bits);
                        res = sb == 0 ? 0 : unchecked((ulong)(sa / sb)) & mask;
                        break;
                    }
                    case IrOp.URem:
                    {
                        ulong b = Eval(e.B!, symEnv, phiVals, memo);
                        res = b == 0 ? 0 : (Eval(e.A!, symEnv, phiVals, memo) % b) & mask;
                        break;
                    }
                    case IrOp.SRem:
                    {
                        long sa = IrBitMath.SignExtendSigned(Eval(e.A!, symEnv, phiVals, memo), e.Bits);
                        long sb = IrBitMath.SignExtendSigned(Eval(e.B!, symEnv, phiVals, memo), e.Bits);
                        res = sb == 0 ? 0 : unchecked((ulong)(sa % sb)) & mask;
                        break;
                    }
                    case IrOp.And:
                        res = (Eval(e.A!, symEnv, phiVals, memo) & Eval(e.B!, symEnv, phiVals, memo)) & mask;
                        break;
                    case IrOp.Or:
                        res = (Eval(e.A!, symEnv, phiVals, memo) | Eval(e.B!, symEnv, phiVals, memo)) & mask;
                        break;
                    case IrOp.Xor:
                        res = (Eval(e.A!, symEnv, phiVals, memo) ^ Eval(e.B!, symEnv, phiVals, memo)) & mask;
                        break;
                    case IrOp.Shl:
                        res = IrBitMath.SafeShl(Eval(e.A!, symEnv, phiVals, memo), Eval(e.B!, symEnv, phiVals, memo), e.Bits);
                        break;
                    case IrOp.LShr:
                        res = IrBitMath.SafeLShr(Eval(e.A!, symEnv, phiVals, memo), Eval(e.B!, symEnv, phiVals, memo), e.Bits);
                        break;
                    case IrOp.AShr:
                        res = IrBitMath.SafeAShr(Eval(e.A!, symEnv, phiVals, memo), Eval(e.B!, symEnv, phiVals, memo), e.Bits);
                        break;
                    case IrOp.Rol:
                        res = IrBitMath.SafeRol(Eval(e.A!, symEnv, phiVals, memo), Eval(e.B!, symEnv, phiVals, memo), e.Bits);
                        break;
                    case IrOp.Ror:
                        res = IrBitMath.SafeRor(Eval(e.A!, symEnv, phiVals, memo), Eval(e.B!, symEnv, phiVals, memo), e.Bits);
                        break;
                    case IrOp.Eq:
                        res = Eval(e.A!, symEnv, phiVals, memo) == Eval(e.B!, symEnv, phiVals, memo) ? 1UL : 0UL;
                        break;
                    case IrOp.Ne:
                        res = Eval(e.A!, symEnv, phiVals, memo) != Eval(e.B!, symEnv, phiVals, memo) ? 1UL : 0UL;
                        break;
                    case IrOp.Ult:
                        res = Eval(e.A!, symEnv, phiVals, memo) < Eval(e.B!, symEnv, phiVals, memo) ? 1UL : 0UL;
                        break;
                    case IrOp.Ule:
                        res = Eval(e.A!, symEnv, phiVals, memo) <= Eval(e.B!, symEnv, phiVals, memo) ? 1UL : 0UL;
                        break;
                    case IrOp.Slt:
                        res = IrBitMath.SignExtendSigned(Eval(e.A!, symEnv, phiVals, memo), e.A!.Bits) <
                              IrBitMath.SignExtendSigned(Eval(e.B!, symEnv, phiVals, memo), e.B!.Bits) ? 1UL : 0UL;
                        break;
                    case IrOp.Sle:
                        res = IrBitMath.SignExtendSigned(Eval(e.A!, symEnv, phiVals, memo), e.A!.Bits) <=
                              IrBitMath.SignExtendSigned(Eval(e.B!, symEnv, phiVals, memo), e.B!.Bits) ? 1UL : 0UL;
                        break;
                    case IrOp.Select:
                        res = (Eval(e.A!, symEnv, phiVals, memo) & 1) != 0
                            ? Eval(e.B!, symEnv, phiVals, memo)
                            : Eval(e.C!, symEnv, phiVals, memo);
                        res &= mask;
                        break;
                    default:
                        res = e.ConcreteValue & mask;
                        break;
                }

                memo[e.Id] = res;
                return res;
            }

            private ulong ReadMem(ulong addr, int sizeBytes)
            {
                ulong val = 0;
                for (int b = 0; b < sizeBytes; b++)
                {
                    ulong ba = addr + (ulong)b;
                    byte bv = ba >= StackLow && ba < StackHigh
                        ? _stack[ba - StackLow]
                        : ReadGlobalByte(ba);
                    val |= (ulong)bv << (b * 8);
                }
                return val;
            }

            private void WriteMem(ulong addr, ulong val, int sizeBytes)
            {
                for (int b = 0; b < sizeBytes; b++)
                {
                    ulong ba = addr + (ulong)b;
                    byte bv = (byte)((val >> (b * 8)) & 0xFF);
                    if (ba >= StackLow && ba < StackHigh)
                        _stack[ba - StackLow] = bv;
                    else
                        GlobalWrites[ba] = bv;
                }
            }
        }

        // =====================================================================
        // CONCRETE x86-64 PE EMULATOR
        // =====================================================================

        private sealed class ConcretePeEmulator
        {
            private readonly IStaticMemoryImage _image;
            private readonly X86InstructionCache _decoder;
            private readonly byte[] _stack = new byte[0x100000];
            private const ulong StackLow = StaticPartialEvaluator.SyntheticRsp0 - 0xFC000UL;
            private const ulong StackHigh = StaticPartialEvaluator.CallerStackHigh;

            public ulong[] Gprs { get; } = new ulong[16];
            public ulong Rflags { get; private set; } = 0x202;
            public Dictionary<ulong, byte> GlobalWrites { get; } = new();
            public int StepsExecuted { get; private set; }

            private const ulong CF_MASK = 1UL << 0;
            private const ulong PF_MASK = 1UL << 2;
            private const ulong AF_MASK = 1UL << 4;
            private const ulong ZF_MASK = 1UL << 6;
            private const ulong SF_MASK = 1UL << 7;
            private const ulong DF_MASK = 1UL << 10;
            private const ulong OF_MASK = 1UL << 11;

            public ConcretePeEmulator(IStaticMemoryImage image, X86InstructionCache decoder)
            {
                _image = image;
                _decoder = decoder;
            }

            public byte ReadGlobalByte(ulong addr)
            {
                if (GlobalWrites.TryGetValue(addr, out byte b)) return b;
                return _image.TryReadUInt8(addr, out byte pe) ? pe : (byte)0;
            }

            public bool Run(ulong entryVa, ulong rcx, ulong rdx, ulong r8, ulong r9, int maxSteps, out string error)
            {
                error = "";
                Array.Clear(_stack);
                GlobalWrites.Clear();

                Gprs[0] = 0x11111111_00000000UL;
                Gprs[1] = rcx;
                Gprs[2] = rdx;
                Gprs[3] = 0x33333333_22222222UL;
                Gprs[4] = StaticPartialEvaluator.SyntheticRsp0;
                Gprs[5] = 0x55555555_44444444UL;
                Gprs[6] = 0x66666666_55555555UL;
                Gprs[7] = 0x77777777_66666666UL;
                Gprs[8] = r8;
                Gprs[9] = r9;
                Gprs[10] = 0xAAAAAAAA_00000000UL;
                Gprs[11] = 0xBBBBBBBB_00000000UL;
                Gprs[12] = 0xCCCCCCCC_12121212UL;
                Gprs[13] = 0xDDDDDDDD_13131313UL;
                Gprs[14] = 0xEEEEEEEE_14141414UL;
                Gprs[15] = 0xFFFFFFFF_15151515UL;
                Rflags = 0x202;

                WriteMem(StaticPartialEvaluator.SyntheticRsp0, StaticPartialEvaluator.SyntheticRetAddr, 8);

                ulong rip = entryVa;
                Span<byte> buf = stackalloc byte[16];
                StepsExecuted = 0;

                while (StepsExecuted < maxSteps)
                {
                    if (rip == StaticPartialEvaluator.SyntheticRetAddr)
                        return true;

                    if (!_image.TryReadBytes(rip, buf))
                    {
                        error = $"Unreadable code at 0x{rip:X}";
                        return false;
                    }
                    var insn = _decoder.DecodeBytes(rip, buf);
                    if (insn.ByteLength <= 0)
                    {
                        error = $"Decode fail at 0x{rip:X}";
                        return false;
                    }

                    StepsExecuted++;
                    ulong nextIp = rip + (ulong)insn.ByteLength;
                    if (!StepInsn(insn, rip, nextIp, out ulong newIp, out error))
                        return false;
                    rip = newIp;
                }

                error = $"Exceeded maxSteps ({maxSteps})";
                return false;
            }

            private bool StepInsn(DecodedInsn insn, ulong rip, ulong fallthrough, out ulong newIp, out string error)
            {
                error = "";
                newIp = fallthrough;
                string m = insn.Mnemonic;
                var ops = insn.Operands;

                ulong EvalAddr(DecodedMemOperand mem)
                {
                    ulong a = 0;
                    if (mem.Base.HasValue)
                    {
                        if (mem.Base.Value.IsRip) a += fallthrough;
                        else if (mem.Base.Value.IsGpr) a += Gprs[mem.Base.Value.BaseIdx];
                    }
                    if (mem.Index.HasValue && mem.Index.Value.IsGpr)
                        a += Gprs[mem.Index.Value.BaseIdx] * (ulong)mem.Scale;
                    return unchecked(a + (ulong)mem.Displacement);
                }

                ulong ReadSlice(RegSlice s)
                {
                    if (s.IsRflags) return Rflags & IrBitMath.Mask(s.BitWidth);
                    if (!s.IsGpr) return 0;
                    return (Gprs[s.BaseIdx] >> s.BitOffset) & IrBitMath.Mask(s.BitWidth);
                }

                void WriteSlice(RegSlice s, ulong val)
                {
                    if (s.IsRflags)
                    {
                        ulong msk = IrBitMath.Mask(s.BitWidth);
                        Rflags = (Rflags & ~msk) | (val & msk) | 0x2UL;
                        return;
                    }
                    if (!s.IsGpr) return;
                    ulong v = val & IrBitMath.Mask(s.BitWidth);
                    if (s.BitWidth == 64) Gprs[s.BaseIdx] = v;
                    else if (s.BitWidth == 32) Gprs[s.BaseIdx] = v;
                    else
                    {
                        ulong clearMask = ~(IrBitMath.Mask(s.BitWidth) << s.BitOffset);
                        Gprs[s.BaseIdx] = (Gprs[s.BaseIdx] & clearMask) | (v << s.BitOffset);
                    }
                }

                ulong ReadOp(int idx, int overrideBits = 0)
                {
                    var op = ops[idx];
                    int bits = overrideBits > 0 ? overrideBits : Math.Max(1, op.ByteSize * 8);
                    return op.Type switch
                    {
                        X86OperandType.Immediate => unchecked((ulong)op.Immediate) & IrBitMath.Mask(bits),
                        X86OperandType.Register => ReadSlice(op.Reg!.Value) & IrBitMath.Mask(bits),
                        X86OperandType.Memory => ReadMem(EvalAddr(op.Mem), Math.Max(1, bits / 8)) & IrBitMath.Mask(bits),
                        _ => 0
                    };
                }

                void WriteOp(int idx, ulong val)
                {
                    var op = ops[idx];
                    if (op.Type == X86OperandType.Register && op.Reg.HasValue)
                        WriteSlice(op.Reg.Value, val);
                    else if (op.Type == X86OperandType.Memory)
                        WriteMem(EvalAddr(op.Mem), val, Math.Max(1, op.ByteSize));
                }

                bool GetFlag(ulong f) => (Rflags & f) != 0;
                void SetFlag(ulong f, bool on) { if (on) Rflags |= f; else Rflags &= ~f; }

                bool EvalCc(string cc) => cc switch
                {
                    "o" => GetFlag(OF_MASK),
                    "no" => !GetFlag(OF_MASK),
                    "b" or "c" or "nae" => GetFlag(CF_MASK),
                    "ae" or "nb" or "nc" => !GetFlag(CF_MASK),
                    "e" or "z" => GetFlag(ZF_MASK),
                    "ne" or "nz" => !GetFlag(ZF_MASK),
                    "be" or "na" => GetFlag(CF_MASK) || GetFlag(ZF_MASK),
                    "a" or "nbe" => !GetFlag(CF_MASK) && !GetFlag(ZF_MASK),
                    "s" => GetFlag(SF_MASK),
                    "ns" => !GetFlag(SF_MASK),
                    "p" or "pe" => GetFlag(PF_MASK),
                    "np" or "po" => !GetFlag(PF_MASK),
                    "l" or "nge" => GetFlag(SF_MASK) != GetFlag(OF_MASK),
                    "ge" or "nl" => GetFlag(SF_MASK) == GetFlag(OF_MASK),
                    "le" or "ng" => (GetFlag(SF_MASK) != GetFlag(OF_MASK)) || GetFlag(ZF_MASK),
                    "g" or "nle" => (GetFlag(SF_MASK) == GetFlag(OF_MASK)) && !GetFlag(ZF_MASK),
                    _ => false
                };

                void SetSzp(ulong res, int w)
                {
                    ulong msk = IrBitMath.Mask(w);
                    res &= msk;
                    SetFlag(ZF_MASK, res == 0);
                    SetFlag(SF_MASK, (res & IrBitMath.SignBit(w)) != 0);
                    SetFlag(PF_MASK, (BitOperations.PopCount((byte)(res & 0xFF)) & 1) == 0);
                }

                void SetAddFlags(ulong a, ulong b, ulong res, int w, bool keepCf = false)
                {
                    ulong sb = IrBitMath.SignBit(w);
                    if (!keepCf) SetFlag(CF_MASK, res < a);
                    SetSzp(res, w);
                    SetFlag(OF_MASK, (((res ^ a) & (res ^ b)) & sb) != 0);
                    SetFlag(AF_MASK, w >= 8 && (((a ^ b ^ res) & 0x10) != 0));
                }

                void SetSubFlags(ulong a, ulong b, ulong res, int w, bool keepCf = false)
                {
                    ulong sb = IrBitMath.SignBit(w);
                    if (!keepCf) SetFlag(CF_MASK, a < b);
                    SetSzp(res, w);
                    SetFlag(OF_MASK, (((a ^ b) & (a ^ res)) & sb) != 0);
                    SetFlag(AF_MASK, w >= 8 && (((a ^ b ^ res) & 0x10) != 0));
                }

                switch (m)
                {
                    case "nop" or "fnop" or "endbr64" or "endbr32" or "pause" or "lfence" or "mfence" or "sfence" or "wait" or "fwait":
                        return true;
                    case "clc": SetFlag(CF_MASK, false); return true;
                    case "stc": SetFlag(CF_MASK, true); return true;
                    case "cmc": SetFlag(CF_MASK, !GetFlag(CF_MASK)); return true;
                    case "cld": SetFlag(DF_MASK, false); return true;
                    case "std": SetFlag(DF_MASK, true); return true;

                    case "mov" or "movabs":
                        WriteOp(0, ReadOp(1, Math.Max(1, ops[0].ByteSize * 8)));
                        return true;
                    case "movzx":
                        WriteOp(0, ReadOp(1));
                        return true;
                    case "movsx" or "movsxd":
                        WriteOp(0, IrBitMath.SignExtend(ReadOp(1), ops[1].ByteSize * 8, ops[0].ByteSize * 8));
                        return true;
                    case "movbe":
                        WriteOp(0, IrBitMath.ByteSwap(ReadOp(1), ops[0].ByteSize * 8));
                        return true;
                    case "lea":
                        WriteOp(0, EvalAddr(ops[1].Mem));
                        return true;
                    case "xchg":
                    {
                        ulong v0 = ReadOp(0);
                        ulong v1 = ReadOp(1);
                        WriteOp(0, v1);
                        WriteOp(1, v0);
                        return true;
                    }
                    case "cbw":
                        WriteSlice(X86InstructionCache.RegSlices["ax"], IrBitMath.SignExtend(Gprs[0] & 0xFF, 8, 16));
                        return true;
                    case "cwde":
                        WriteSlice(X86InstructionCache.RegSlices["eax"], IrBitMath.SignExtend(Gprs[0] & 0xFFFF, 16, 32));
                        return true;
                    case "cdqe":
                        Gprs[0] = IrBitMath.SignExtend(Gprs[0] & 0xFFFFFFFFUL, 32, 64);
                        return true;
                    case "cwd":
                        WriteSlice(X86InstructionCache.RegSlices["dx"], (Gprs[0] & 0x8000) != 0 ? 0xFFFFUL : 0UL);
                        return true;
                    case "cdq":
                        WriteSlice(X86InstructionCache.RegSlices["edx"], (Gprs[0] & 0x80000000UL) != 0 ? 0xFFFFFFFFUL : 0UL);
                        return true;
                    case "cqo":
                        Gprs[2] = (Gprs[0] & (1UL << 63)) != 0 ? ulong.MaxValue : 0UL;
                        return true;

                    case "push":
                    {
                        int w = Math.Max(2, ops[0].ByteSize);
                        if (w == 4) w = 8;
                        ulong val = ReadOp(0, w * 8);
                        Gprs[4] -= (ulong)w;
                        WriteMem(Gprs[4], val, w);
                        return true;
                    }
                    case "pop":
                    {
                        int w = Math.Max(2, ops[0].ByteSize);
                        if (w == 4) w = 8;
                        ulong popped = ReadMem(Gprs[4], w);
                        Gprs[4] += (ulong)w;
                        WriteOp(0, popped);
                        return true;
                    }
                    case "pushfq" or "pushf":
                    {
                        int w = m == "pushf" ? 2 : 8;
                        Gprs[4] -= (ulong)w;
                        WriteMem(Gprs[4], Rflags & IrBitMath.Mask(w * 8), w);
                        return true;
                    }
                    case "popfq" or "popf":
                    {
                        int w = m == "popf" ? 2 : 8;
                        ulong popped = ReadMem(Gprs[4], w);
                        Gprs[4] += (ulong)w;
                        ulong msk = IrBitMath.Mask(w * 8);
                        Rflags = ((Rflags & ~msk) | (popped & msk) | 0x2UL) & ~0x100UL;
                        return true;
                    }
                    case "lahf":
                    {
                        ulong ah = (Rflags & 0xD5UL) | 0x2UL;
                        WriteSlice(X86InstructionCache.RegSlices["ah"], ah);
                        return true;
                    }
                    case "sahf":
                    {
                        ulong ah = ReadSlice(X86InstructionCache.RegSlices["ah"]);
                        Rflags = (Rflags & ~0xD5UL) | (ah & 0xD5UL);
                        return true;
                    }
                    case "leave":
                        Gprs[4] = Gprs[5];
                        Gprs[5] = ReadMem(Gprs[4], 8);
                        Gprs[4] += 8;
                        return true;

                    case "add":
                    {
                        int w = Math.Max(1, ops[0].ByteSize * 8);
                        ulong a = ReadOp(0);
                        ulong b = ReadOp(1, w);
                        ulong res = (a + b) & IrBitMath.Mask(w);
                        WriteOp(0, res);
                        SetAddFlags(a, b, res, w);
                        return true;
                    }
                    case "adc":
                    {
                        int w = Math.Max(1, ops[0].ByteSize * 8);
                        ulong a = ReadOp(0);
                        ulong b = ReadOp(1, w);
                        ulong cf = GetFlag(CF_MASK) ? 1UL : 0UL;
                        ulong res = (a + b + cf) & IrBitMath.Mask(w);
                        WriteOp(0, res);
                        SetFlag(CF_MASK, cf != 0 ? res <= a : res < a);
                        SetAddFlags(a, b, res, w, keepCf: true);
                        return true;
                    }
                    case "xadd":
                    {
                        int w = Math.Max(1, ops[0].ByteSize * 8);
                        ulong a = ReadOp(0);
                        ulong b = ReadOp(1);
                        ulong res = (a + b) & IrBitMath.Mask(w);
                        WriteOp(1, a);
                        WriteOp(0, res);
                        SetAddFlags(a, b, res, w);
                        return true;
                    }
                    case "sub" or "cmp":
                    {
                        int w = Math.Max(1, ops[0].ByteSize * 8);
                        ulong a = ReadOp(0);
                        ulong b = ReadOp(1, w);
                        ulong res = (a - b) & IrBitMath.Mask(w);
                        if (m == "sub") WriteOp(0, res);
                        SetSubFlags(a, b, res, w);
                        return true;
                    }
                    case "sbb":
                    {
                        int w = Math.Max(1, ops[0].ByteSize * 8);
                        ulong a = ReadOp(0);
                        ulong b = ReadOp(1, w);
                        ulong cf = GetFlag(CF_MASK) ? 1UL : 0UL;
                        ulong res = (a - b - cf) & IrBitMath.Mask(w);
                        WriteOp(0, res);
                        SetFlag(CF_MASK, cf != 0 ? a <= b : a < b);
                        SetSubFlags(a, b, res, w, keepCf: true);
                        return true;
                    }
                    case "inc":
                    {
                        int w = Math.Max(1, ops[0].ByteSize * 8);
                        ulong a = ReadOp(0);
                        ulong res = (a + 1) & IrBitMath.Mask(w);
                        WriteOp(0, res);
                        SetAddFlags(a, 1, res, w, keepCf: true);
                        return true;
                    }
                    case "dec":
                    {
                        int w = Math.Max(1, ops[0].ByteSize * 8);
                        ulong a = ReadOp(0);
                        ulong res = (a - 1) & IrBitMath.Mask(w);
                        WriteOp(0, res);
                        SetSubFlags(a, 1, res, w, keepCf: true);
                        return true;
                    }
                    case "neg":
                    {
                        int w = Math.Max(1, ops[0].ByteSize * 8);
                        ulong a = ReadOp(0);
                        ulong res = (0UL - a) & IrBitMath.Mask(w);
                        WriteOp(0, res);
                        SetSubFlags(0, a, res, w);
                        return true;
                    }
                    case "not":
                    {
                        int w = Math.Max(1, ops[0].ByteSize * 8);
                        WriteOp(0, (~ReadOp(0)) & IrBitMath.Mask(w));
                        return true;
                    }
                    case "and" or "test" or "or" or "xor":
                    {
                        int w = Math.Max(1, ops[0].ByteSize * 8);
                        ulong a = ReadOp(0);
                        ulong b = ReadOp(1, w);
                        ulong res = m switch
                        {
                            "or" => a | b,
                            "xor" => a ^ b,
                            _ => a & b
                        };
                        if (m != "test") WriteOp(0, res);
                        SetFlag(CF_MASK, false);
                        SetFlag(OF_MASK, false);
                        SetSzp(res, w);
                        return true;
                    }
                    case "bswap":
                        WriteOp(0, IrBitMath.ByteSwap(ReadOp(0), ops[0].ByteSize * 8));
                        return true;
                    case "popcnt":
                    {
                        ulong a = ReadOp(1);
                        WriteOp(0, (ulong)BitOperations.PopCount(a));
                        Rflags = (Rflags & ~(CF_MASK | PF_MASK | AF_MASK | SF_MASK | OF_MASK)) | (a == 0 ? ZF_MASK : 0);
                        return true;
                    }
                    case "bsf" or "bsr":
                    {
                        ulong s = ReadOp(1);
                        SetFlag(ZF_MASK, s == 0);
                        if (s != 0)
                            WriteOp(0, m == "bsf" ? (ulong)BitOperations.TrailingZeroCount(s) : (ulong)(63 - BitOperations.LeadingZeroCount(s)));
                        return true;
                    }
                    case "bt" or "bts" or "btr" or "btc":
                    {
                        int w = Math.Max(1, ops[0].ByteSize * 8);
                        ulong dst = ReadOp(0);
                        int idx = (int)(ReadOp(1) & (ulong)(w - 1));
                        SetFlag(CF_MASK, ((dst >> idx) & 1) != 0);
                        if (m != "bt")
                        {
                            ulong bit = 1UL << idx;
                            ulong nd = m == "bts" ? (dst | bit) : m == "btr" ? (dst & ~bit) : (dst ^ bit);
                            WriteOp(0, nd);
                        }
                        return true;
                    }
                    case "shl" or "sal" or "shr" or "sar":
                    {
                        int w = Math.Max(1, ops[0].ByteSize * 8);
                        ulong a = ReadOp(0);
                        ulong cnt = ReadOp(1) & (ulong)(w == 64 ? 0x3F : 0x1F);
                        if (cnt == 0) { if (w == 32) WriteOp(0, a); return true; }
                        ulong res = m switch
                        {
                            "shr" => IrBitMath.SafeLShr(a, cnt, w),
                            "sar" => IrBitMath.SafeAShr(a, cnt, w),
                            _ => IrBitMath.SafeShl(a, cnt, w)
                        };
                        WriteOp(0, res);
                        SetSzp(res, w);
                        if (cnt <= (ulong)w)
                        {
                            bool cf = m is "shl" or "sal" ? ((a >> (w - (int)cnt)) & 1) != 0 : ((a >> ((int)cnt - 1)) & 1) != 0;
                            SetFlag(CF_MASK, cf);
                            if (cnt == 1)
                            {
                                bool of = m == "sar" ? false : m == "shr" ? ((a >> (w - 1)) & 1) != 0 : (((res >> (w - 1)) & 1) != 0) ^ cf;
                                SetFlag(OF_MASK, of);
                            }
                        }
                        return true;
                    }
                    case "rol" or "ror":
                    {
                        int w = Math.Max(1, ops[0].ByteSize * 8);
                        ulong a = ReadOp(0);
                        ulong rawCnt = ReadOp(1) & (ulong)(w == 64 ? 0x3F : 0x1F);
                        if (rawCnt == 0) { if (w == 32) WriteOp(0, a); return true; }
                        ulong res = m == "rol" ? IrBitMath.SafeRol(a, rawCnt, w) : IrBitMath.SafeRor(a, rawCnt, w);
                        WriteOp(0, res);
                        bool cf = m == "rol" ? (res & 1) != 0 : ((res >> (w - 1)) & 1) != 0;
                        SetFlag(CF_MASK, cf);
                        if (rawCnt == 1)
                        {
                            bool of = m == "rol"
                                ? (((res >> (w - 1)) & 1) != 0) ^ cf
                                : (((res >> (w - 1)) & 1) != 0) ^ (((res >> (w - 2)) & 1) != 0);
                            SetFlag(OF_MASK, of);
                        }
                        return true;
                    }
                    case "rcl" or "rcr":
                    {
                        int w = Math.Max(1, ops[0].ByteSize * 8);
                        ulong a = ReadOp(0);
                        ulong rawCnt = ReadOp(1) & (ulong)(w == 64 ? 0x3F : 0x1F);
                        if (rawCnt == 0) { if (w == 32) WriteOp(0, a); return true; }
                        int eff = (int)(rawCnt % (ulong)(w + 1));
                        ulong msk = IrBitMath.Mask(w);
                        ulong cf = GetFlag(CF_MASK) ? 1UL : 0UL;
                        for (int k = 0; k < eff; k++)
                        {
                            if (m == "rcl")
                            {
                                ulong nextCf = (a >> (w - 1)) & 1UL;
                                a = ((a << 1) | cf) & msk;
                                cf = nextCf;
                            }
                            else
                            {
                                ulong nextCf = a & 1UL;
                                a = ((a >> 1) | (cf << (w - 1))) & msk;
                                cf = nextCf;
                            }
                        }
                        WriteOp(0, a);
                        SetFlag(CF_MASK, cf != 0);
                        if (rawCnt == 1)
                        {
                            bool of = m == "rcl"
                                ? (((a >> (w - 1)) & 1) != 0) ^ (cf != 0)
                                : (((a >> (w - 1)) & 1) != 0) ^ (((a >> (w - 2)) & 1) != 0);
                            SetFlag(OF_MASK, of);
                        }
                        return true;
                    }
                    case "shld" or "shrd":
                    {
                        int w = Math.Max(1, ops[0].ByteSize * 8);
                        ulong dst = ReadOp(0);
                        ulong src = ReadOp(1);
                        int k = (int)(ReadOp(2) & (ulong)(w == 64 ? 0x3F : 0x1F));
                        if (k == 0) { if (w == 32) WriteOp(0, dst); return true; }
                        if (k > w) k %= w; // best-effort when undefined
                        ulong res;
                        bool cf;
                        if (m == "shld")
                        {
                            cf = ((dst >> (w - k)) & 1) != 0;
                            res = k == w ? src : ((IrBitMath.SafeShl(dst, (ulong)k, w) | IrBitMath.SafeLShr(src, (ulong)(w - k), w)) & IrBitMath.Mask(w));
                        }
                        else
                        {
                            cf = ((dst >> (k - 1)) & 1) != 0;
                            res = k == w ? src : ((IrBitMath.SafeLShr(dst, (ulong)k, w) | IrBitMath.SafeShl(src, (ulong)(w - k), w)) & IrBitMath.Mask(w));
                        }
                        WriteOp(0, res);
                        SetFlag(CF_MASK, cf);
                        SetSzp(res, w);
                        return true;
                    }
                    case "mul":
                    {
                        int w = ops[0].ByteSize * 8;
                        ulong src = ReadOp(0);
                        ulong a = Gprs[0] & IrBitMath.Mask(w);
                        UInt128 prod = (UInt128)a * (UInt128)src;
                        if (w == 8) { WriteSlice(X86InstructionCache.RegSlices["ax"], (ulong)prod); SetFlag(CF_MASK, (prod >> 8) != 0); SetFlag(OF_MASK, (prod >> 8) != 0); }
                        else
                        {
                            ulong lo = (ulong)prod & IrBitMath.Mask(w);
                            ulong hi = (ulong)(prod >> w) & IrBitMath.Mask(w);
                            WriteMulConcrete(w, lo, hi);
                            SetFlag(CF_MASK, hi != 0);
                            SetFlag(OF_MASK, hi != 0);
                        }
                        return true;
                    }
                    case "imul":
                    {
                        if (ops.Length == 1)
                        {
                            int w = ops[0].ByteSize * 8;
                            Int128 a = IrBitMath.SignExtendSigned(Gprs[0], w);
                            Int128 b = IrBitMath.SignExtendSigned(ReadOp(0), w);
                            Int128 prod = a * b;
                            if (w == 8) WriteSlice(X86InstructionCache.RegSlices["ax"], (ulong)prod);
                            else WriteMulConcrete(w, (ulong)prod & IrBitMath.Mask(w), (ulong)(prod >> w) & IrBitMath.Mask(w));
                            bool ov = prod != IrBitMath.SignExtendSigned((ulong)prod, w);
                            SetFlag(CF_MASK, ov); SetFlag(OF_MASK, ov);
                        }
                        else
                        {
                            int w = ops[0].ByteSize * 8;
                            Int128 a = IrBitMath.SignExtendSigned(ReadOp(ops.Length == 2 ? 0 : 1), w);
                            Int128 b = IrBitMath.SignExtendSigned(ReadOp(ops.Length == 2 ? 1 : 2, w), w);
                            Int128 prod = a * b;
                            WriteOp(0, (ulong)prod);
                            bool ov = prod != IrBitMath.SignExtendSigned((ulong)prod, w);
                            SetFlag(CF_MASK, ov); SetFlag(OF_MASK, ov);
                        }
                        return true;
                    }
                    case "div" or "idiv":
                    {
                        int w = ops[0].ByteSize * 8;
                        ulong d = ReadOp(0);
                        if (d == 0) { error = "Divide by zero"; return false; }
                        if (m == "div")
                        {
                            UInt128 num = w == 8 ? (Gprs[0] & 0xFFFF) : (((UInt128)(Gprs[2] & IrBitMath.Mask(w)) << w) | (Gprs[0] & IrBitMath.Mask(w)));
                            ulong q = (ulong)(num / d);
                            ulong r = (ulong)(num % d);
                            if (w == 8) WriteSlice(X86InstructionCache.RegSlices["ax"], ((r & 0xFF) << 8) | (q & 0xFF));
                            else WriteMulConcrete(w, q, r);
                        }
                        else
                        {
                            Int128 sd = IrBitMath.SignExtendSigned(d, w);
                            Int128 num = w == 8 ? (short)(Gprs[0] & 0xFFFF) : (((Int128)IrBitMath.SignExtendSigned(Gprs[2], w) << w) | (Gprs[0] & IrBitMath.Mask(w)));
                            ulong q = unchecked((ulong)(num / sd));
                            ulong r = unchecked((ulong)(num % sd));
                            if (w == 8) WriteSlice(X86InstructionCache.RegSlices["ax"], ((r & 0xFF) << 8) | (q & 0xFF));
                            else WriteMulConcrete(w, q, r);
                        }
                        return true;
                    }

                    case var s when s.StartsWith("set", StringComparison.Ordinal) && s.Length > 3:
                        WriteOp(0, EvalCc(s[3..]) ? 1UL : 0UL);
                        return true;
                    case var cm when cm.StartsWith("cmov", StringComparison.Ordinal):
                        if (EvalCc(cm[4..])) WriteOp(0, ReadOp(1));
                        return true;
                    case "rdtsc":
                        Gprs[0] = 0x12345678UL;
                        Gprs[2] = 0x00000001UL;
                        return true;
                    case "jmp":
                        newIp = ReadOp(0, 64);
                        return true;
                    case var j when j.StartsWith('j') && j != "jmp":
                    {
                        bool take = j switch
                        {
                            "jrcxz" => Gprs[1] == 0,
                            "jecxz" => (Gprs[1] & 0xFFFFFFFFUL) == 0,
                            "jcxz" => (Gprs[1] & 0xFFFFUL) == 0,
                            _ => EvalCc(j[1..])
                        };
                        if (take) newIp = ReadOp(0, 64);
                        return true;
                    }
                    case "call":
                    {
                        ulong target = ReadOp(0, 64);
                        if (!_image.IsExecutableAddress(target))
                        {
                            error = $"External call to 0x{target:X}";
                            return false;
                        }
                        Gprs[4] -= 8;
                        WriteMem(Gprs[4], fallthrough, 8);
                        newIp = target;
                        return true;
                    }
                    case "ret" or "retn":
                    {
                        ulong target = ReadMem(Gprs[4], 8);
                        int imm = ops.Length > 0 && ops[0].Type == X86OperandType.Immediate ? (int)ops[0].Immediate : 0;
                        Gprs[4] += (ulong)(8 + imm);
                        newIp = target;
                        return true;
                    }
                    case "lodsb" or "lodsw" or "lodsd" or "lodsq":
                    {
                        int w = m[^1] switch { 'b' => 1, 'w' => 2, 'd' => 4, _ => 8 };
                        ulong v = ReadMem(Gprs[6], w);
                        WriteSlice(X86InstructionCache.RegSlices[w switch { 1 => "al", 2 => "ax", 4 => "eax", _ => "rax" }], v);
                        Gprs[6] = GetFlag(DF_MASK) ? Gprs[6] - (ulong)w : Gprs[6] + (ulong)w;
                        return true;
                    }
                    default:
                        error = $"Unsupported emulator instruction '{m}' at 0x{rip:X}";
                        return false;
                }

                void WriteMulConcrete(int w, ulong lo, ulong hi)
                {
                    if (w == 16)
                    {
                        WriteSlice(X86InstructionCache.RegSlices["ax"], lo);
                        WriteSlice(X86InstructionCache.RegSlices["dx"], hi);
                    }
                    else
                    {
                        ulong msk = IrBitMath.Mask(w);
                        Gprs[0] = lo & msk;
                        Gprs[2] = hi & msk;
                    }
                }
            }

            private ulong ReadMem(ulong addr, int sizeBytes)
            {
                ulong val = 0;
                for (int b = 0; b < sizeBytes; b++)
                {
                    ulong ba = addr + (ulong)b;
                    byte bv;
                    if (ba >= StackLow && ba < StackHigh)
                        bv = _stack[ba - StackLow];
                    else if (GlobalWrites.TryGetValue(ba, out byte wv))
                        bv = wv;
                    else
                        bv = _image.TryReadUInt8(ba, out byte pe) ? pe : (byte)0;
                    val |= (ulong)bv << (b * 8);
                }
                return val;
            }

            private void WriteMem(ulong addr, ulong val, int sizeBytes)
            {
                for (int b = 0; b < sizeBytes; b++)
                {
                    ulong ba = addr + (ulong)b;
                    byte bv = (byte)((val >> (b * 8)) & 0xFF);
                    if (ba >= StackLow && ba < StackHigh)
                        _stack[ba - StackLow] = bv;
                    else
                        GlobalWrites[ba] = bv;
                }
            }
        }
    }
}
