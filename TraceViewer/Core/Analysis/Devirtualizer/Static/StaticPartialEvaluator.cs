using System;
using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using Gee.External.Capstone.X86;

namespace TraceViewer.Core.Analysis.Devirtualizer.Static
{
    /// <summary>
    /// SPESQ Engine (Static Partial Evaluation &amp; State-Space Quotienting):
    /// Explores ALL feasible paths of a virtualized function directly from a PE64 image (without traces),
    /// collapsing VM dispatchers, rolling keys, register rolling, dead code, and opaque predicates via
    /// partial evaluation, while building a complete multi-block SSA CFG across loops and branches.
    /// </summary>
    public sealed class StaticPartialEvaluator
    {
        public const ulong SyntheticRsp0 = 0x00007FFF_1000_0008UL;
        public const ulong SyntheticRetAddr = 0x0000DEAD_BEEF_0000UL;
        public const ulong VmFrameLow = SyntheticRsp0 - 0x80000UL;
        public const ulong CallerStackHigh = SyntheticRsp0 + 0x4000UL;
        private const uint GprDepsMask = 0xFFFFu;
        private const uint DepFromVmMem = 1u << 16;
        private const uint DepFromPeMem = 1u << 17;
        private const ulong NativeCheckpointMask = 0x8000_0000UL;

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
            Szp = ZF | SF | PF
        }

        private sealed class ExecState
        {
            public ulong Rip;
            public IrExpr[] Gprs = new IrExpr[16];
            public IrExpr[] XmmLo = new IrExpr[16];
            public IrExpr[] XmmHi = new IrExpr[16];
            public IrExpr CF = null!;
            public IrExpr PF = null!;
            public IrExpr AF = null!;
            public IrExpr ZF = null!;
            public IrExpr SF = null!;
            public IrExpr DF = null!;
            public IrExpr OF = null!;
            public IrExpr MidFlags = null!;
            public IrExpr HiFlags = null!;

            public Dictionary<ulong, IrExpr> VmBytes = new();
            public Dictionary<ulong, IrExpr> ExtBytes = new();
            public Stack<ulong> CallStack = new();

            // Handler-level 16-bit entry-GPR provenance for ControlMask inference
            public uint[] GprDeps = new uint[16];
            public uint FlagDeps;
            public Dictionary<ulong, uint> ScratchStackDeps = new();
            public bool InHandler;
            public ulong HandlerEntryRip;
            public bool HandlerFetchesBytecode;
            public bool HandlerLoadsVipFromVmMem;
            public ulong FirstBytecodeVa;
            public uint HandlerCtrlMask;
            public ulong HandlerVspCandidate;
            public ulong LastKnownVsp;
            public int CurrentVspReg = -1;
            public ulong HandlerEntryRsp;
            public ulong HandlerEntryVsp;
            public uint HandlerEntryConcreteMask;
            public ulong[] HandlerEntryConcreteGprs = new ulong[16];
            public bool CheckExternalOnEntry;

            public ExecState Clone()
            {
                var c = new ExecState
                {
                    Rip = Rip,
                    CF = CF,
                    PF = PF,
                    AF = AF,
                    ZF = ZF,
                    SF = SF,
                    DF = DF,
                    OF = OF,
                    MidFlags = MidFlags,
                    HiFlags = HiFlags,
                    VmBytes = new Dictionary<ulong, IrExpr>(VmBytes),
                    ExtBytes = new Dictionary<ulong, IrExpr>(ExtBytes),
                    CallStack = new Stack<ulong>(CallStack.Reverse()),
                    FlagDeps = FlagDeps,
                    ScratchStackDeps = new Dictionary<ulong, uint>(ScratchStackDeps),
                    InHandler = InHandler,
                    HandlerEntryRip = HandlerEntryRip,
                    HandlerFetchesBytecode = HandlerFetchesBytecode,
                    HandlerLoadsVipFromVmMem = HandlerLoadsVipFromVmMem,
                    FirstBytecodeVa = FirstBytecodeVa,
                    HandlerCtrlMask = HandlerCtrlMask,
                    HandlerVspCandidate = HandlerVspCandidate,
                    LastKnownVsp = LastKnownVsp,
                    CurrentVspReg = CurrentVspReg,
                    HandlerEntryRsp = HandlerEntryRsp,
                    HandlerEntryVsp = HandlerEntryVsp,
                    HandlerEntryConcreteMask = HandlerEntryConcreteMask,
                    CheckExternalOnEntry = CheckExternalOnEntry
                };
                Array.Copy(Gprs, c.Gprs, 16);
                Array.Copy(XmmLo, c.XmmLo, 16);
                Array.Copy(XmmHi, c.XmmHi, 16);
                Array.Copy(GprDeps, c.GprDeps, 16);
                Array.Copy(HandlerEntryConcreteGprs, c.HandlerEntryConcreteGprs, 16);
                return c;
            }

            public void UnpackRflags(IrArena arena, IrExpr flags64)
            {
                CF = arena.Extract(flags64, 0, 1);
                PF = arena.Extract(flags64, 2, 1);
                AF = arena.Extract(flags64, 4, 1);
                ZF = arena.Extract(flags64, 6, 1);
                SF = arena.Extract(flags64, 7, 1);
                MidFlags = arena.Extract(flags64, 8, 2);
                DF = arena.Extract(flags64, 10, 1);
                OF = arena.Extract(flags64, 11, 1);
                HiFlags = arena.Extract(flags64, 12, 52);
            }

            public IrExpr PackRflags(IrArena arena)
            {
                var c1 = arena.Const(1, 1);
                var c0 = arena.Const(0, 1);
                IrExpr lo8 = arena.Concat(SF,
                             arena.Concat(ZF,
                             arena.Concat(c0,
                             arena.Concat(AF,
                             arena.Concat(c0,
                             arena.Concat(PF,
                             arena.Concat(c1, CF)))))));
                IrExpr lo12 = arena.Concat(OF, arena.Concat(DF, arena.Concat(MidFlags, lo8)));
                return arena.Concat(HiFlags, lo12);
            }

            public IrExpr ReadSlice(IrArena arena, RegSlice slice)
            {
                if (slice.IsRflags)
                {
                    var packed = PackRflags(arena);
                    return slice.BitWidth == 64 ? packed : arena.Extract(packed, 0, slice.BitWidth);
                }
                if (slice.IsGpr)
                    return arena.Extract(Gprs[slice.BaseIdx], slice.BitOffset, slice.BitWidth);
                return arena.Const(0, slice.BitWidth);
            }

            public void WriteSlice(IrArena arena, RegSlice slice, IrExpr val)
            {
                if (slice.IsRflags)
                {
                    if (slice.BitWidth == 64)
                        UnpackRflags(arena, val);
                    else
                    {
                        var cur = PackRflags(arena);
                        var hi = arena.Extract(cur, 32, 32);
                        UnpackRflags(arena, arena.Concat(hi, arena.ZExt(val, 32)));
                    }
                    return;
                }
                if (!slice.IsGpr) return;

                IrExpr old64 = Gprs[slice.BaseIdx];
                if (slice.BitWidth == 64)
                    Gprs[slice.BaseIdx] = val;
                else if (slice.BitWidth == 32)
                    Gprs[slice.BaseIdx] = arena.ZExt(val, 64);
                else if (slice.BitOffset == 0 && slice.BitWidth == 16)
                    Gprs[slice.BaseIdx] = arena.Concat(arena.Extract(old64, 16, 48), val);
                else if (slice.BitOffset == 0 && slice.BitWidth == 8)
                    Gprs[slice.BaseIdx] = arena.Concat(arena.Extract(old64, 8, 56), val);
                else if (slice.BitOffset == 8 && slice.BitWidth == 8)
                {
                    var hi48 = arena.Extract(old64, 16, 48);
                    var lo8 = arena.Extract(old64, 0, 8);
                    Gprs[slice.BaseIdx] = arena.Concat(hi48, arena.Concat(val, lo8));
                }
            }
        }

        private sealed class HandlerProfile
        {
            public ulong HandlerRip { get; init; }
            public uint ControlMask { get; set; }
            public bool FetchesBytecode { get; set; }
            public bool LoadsVipFromVmMem { get; set; }
            public int VspRegIdx { get; set; } = -1;
        }

        private static ulong ResolveCurrentVsp(ExecState st)
        {
            if (st.CurrentVspReg >= 0 && st.CurrentVspReg < 16 &&
                st.Gprs[st.CurrentVspReg].IsConst &&
                IsVmFrameAddr(st.Gprs[st.CurrentVspReg].ConcreteValue))
            {
                return st.Gprs[st.CurrentVspReg].ConcreteValue;
            }
            return st.LastKnownVsp;
        }

        private readonly IStaticMemoryImage _image;
        private readonly X86InstructionCache _decoder;
        private readonly StaticDevirtualizationOptions _options;
        private readonly IrArena _arena = new();

        private readonly List<StaticBasicBlock> _blocks = [];
        private readonly Dictionary<ControlCheckpointKey, int> _checkpointToBlockId = new();
        private readonly Dictionary<ulong, HandlerProfile> _handlerProfiles = new();
        private readonly Dictionary<ControlCheckpointKey, (int BlockId, int Step)> _activeCheckpoints = new();
        private readonly Dictionary<int, List<ControlCheckpointKey>> _blockOwnedCheckpoints = new();
        private readonly HashSet<ControlCheckpointKey> _mandatorySplitPoints = [];
        private readonly Dictionary<int, ExecState> _blockEntrySeeds = new();
        private readonly HashSet<int> _deadBlocks = [];
        private readonly Dictionary<int, List<int>> _ownedForkChildren = new();
        private readonly PriorityQueue<int, int> _worklist = new();
        private readonly HashSet<int> _inWorklist = [];
        private int _totalHostInsns;
        private int _totalHandlers;
        private ulong _targetEntryVa;
        private bool _hasTargetBounds;
        private ulong _targetFuncBeginVa;
        private ulong _targetFuncEndVa;

        public StaticPartialEvaluator(
            IStaticMemoryImage image,
            X86InstructionCache decoder,
            StaticDevirtualizationOptions options)
        {
            _image = image;
            _decoder = decoder;
            _options = options;
        }

        private IrExpr SimplifyFast(IrExpr e) => e.HasSymbolicInput ? MbaSimplifier.Simplify(_arena, e) : e;

        public (IrArena Arena, List<StaticBasicBlock> Blocks, int TotalHostInsns, int TotalHandlers) Run(ulong entryVa)
        {
            entryVa = TryUnwrapCallSiteEntry(entryVa);
            _targetEntryVa = entryVa;
            _hasTargetBounds = _image.TryGetFunctionBounds(entryVa, out _targetFuncBeginVa, out _targetFuncEndVa);

            var initState = CreateInitialEntryState(entryVa);
            var entryBlock = new StaticBasicBlock
            {
                Id = 0,
                Label = "entry",
                EntryVa = entryVa,
                EntryCheckpoint = null
            };
            _blocks.Add(entryBlock);
            _blockEntrySeeds[0] = initState;
            Enqueue(0);

            while (_worklist.Count > 0 && _totalHostInsns < _options.MaxTotalHostInstructions)
            {
                int blockId = _worklist.Dequeue();
                _inWorklist.Remove(blockId);
                if (_deadBlocks.Contains(blockId))
                    continue;
                ExecuteBlock(_blocks[blockId]);
            }

            return (_arena, _blocks, _totalHostInsns, _totalHandlers);
        }

        private ulong TryUnwrapCallSiteEntry(ulong va)
        {
            Span<byte> buf = stackalloc byte[16];
            if (!_image.TryReadBytes(va, buf))
                return va;

            var insn = _decoder.DecodeBytes(va, buf);
            if (insn.ByteLength <= 0 || insn.Mnemonic != "call" ||
                insn.Operands.Length == 0 || insn.Operands[0].Type != X86OperandType.Immediate)
            {
                return va;
            }

            ulong calleeVa = unchecked((ulong)insn.Operands[0].Immediate);
            if (!_image.IsPrimaryCodeAddress(calleeVa) || _image.TryResolveImportThunk(calleeVa) != null)
                return va;

            // Condition A: callee enters secondary VM section early in its prologue
            ulong probeVa = calleeVa;
            for (int step = 0; step < 16; step++)
            {
                if (!_image.TryReadBytes(probeVa, buf))
                    break;
                var subInsn = _decoder.DecodeBytes(probeVa, buf);
                if (subInsn.ByteLength <= 0)
                    break;
                if ((subInsn.Mnemonic.StartsWith('j') || subInsn.Mnemonic == "call") &&
                    subInsn.Operands.Length > 0 && subInsn.Operands[0].Type == X86OperandType.Immediate)
                {
                    ulong tgt = unchecked((ulong)subInsn.Operands[0].Immediate);
                    if (_image.IsSecondaryExecutableAddress(tgt))
                        return calleeVa;
                }
                if (subInsn.Mnemonic is "ret" or "retn" or "int3")
                    break;
                probeVa += (ulong)subInsn.ByteLength;
            }

            // Condition B: entryVa is mid-function inside a caller while calleeVa starts its own .pdata entry
            if (_image.TryGetFunctionBounds(va, out ulong callerBeg, out _) && va > callerBeg &&
                _image.TryGetFunctionBounds(calleeVa, out ulong calleeBeg, out _) && calleeVa == calleeBeg)
            {
                return calleeVa;
            }

            return va;
        }

        private bool IsExternalCallTarget(ulong targetVa, out string calleeName)
        {
            if (_image.TryResolveImportAddress(targetVa, out string? imp) && !string.IsNullOrEmpty(imp))
            {
                calleeName = imp;
                return true;
            }

            string? thunkName = _image.TryResolveImportThunk(targetVa);
            if (!string.IsNullOrEmpty(thunkName))
            {
                calleeName = thunkName;
                return true;
            }

            if (_image.TryReadUInt8(targetVa, out byte firstOp) && firstOp == 0xCC)
            {
                calleeName = "";
                return false;
            }

            if (_image.IsPrimaryCodeAddress(targetVa) && targetVa != _targetEntryVa)
            {
                bool outside = _hasTargetBounds
                    ? (targetVa < _targetFuncBeginVa || targetVa >= _targetFuncEndVa)
                    : (targetVa < _targetEntryVa || targetVa >= _targetEntryVa + 0x80);
                if (outside)
                {
                    if (IsSmallLeafIatWrapper(targetVa))
                    {
                        calleeName = "";
                        return false;
                    }
                    calleeName = $"sub_{targetVa:X}";
                    return true;
                }
            }

            calleeName = "";
            return false;
        }

        private bool IsSmallLeafIatWrapper(ulong targetVa)
        {
            if (!_image.TryGetFunctionBounds(targetVa, out ulong wBeg, out ulong wEnd) ||
                targetVa != wBeg || wEnd - wBeg > 0x30)
            {
                return false;
            }

            Span<byte> buf = stackalloc byte[16];
            ulong cur = wBeg;
            bool hasIatCall = false;
            bool hasRet = false;
            for (int step = 0; step < 16 && cur < wEnd; step++)
            {
                if (!_image.TryReadBytes(cur, buf))
                    return false;
                var insn = _decoder.DecodeBytes(cur, buf);
                if (insn.ByteLength <= 0)
                    return false;
                if (insn.Mnemonic == "call")
                {
                    if (insn.Operands.Length > 0 && insn.Operands[0].Type == X86OperandType.Memory &&
                        insn.Operands[0].Mem.Base is { IsRip: true })
                    {
                        hasIatCall = true;
                    }
                    else
                    {
                        return false;
                    }
                }
                else if (insn.Mnemonic.StartsWith('j') || insn.Mnemonic.StartsWith("loop", StringComparison.Ordinal))
                {
                    return false;
                }
                else if (insn.Mnemonic is "ret" or "retn")
                {
                    hasRet = true;
                    break;
                }
                cur += (ulong)insn.ByteLength;
            }
            return hasIatCall && hasRet;
        }

        private string? ResolveCallDisplayName(ulong targetVa)
        {
            if (_image.TryResolveImportThunk(targetVa) is { } thunk)
                return thunk;
            if (_image.IsPrimaryCodeAddress(targetVa))
                return $"sub_{targetVa:X}";
            return _image.DescribeAddress(targetVa);
        }

        private ExecState CreateInitialEntryState(ulong entryVa)
        {
            var st = new ExecState { Rip = entryVa };
            for (int i = 0; i < 16; i++)
            {
                st.Gprs[i] = i == 4
                    ? _arena.Const(SyntheticRsp0, 64)
                    : _arena.SymInput(X86InstructionCache.Gpr64Names[i], 64);
                st.GprDeps[i] = 1u << i;
                st.XmmLo[i] = _arena.SymInput($"xmm{i}_lo", 64);
                st.XmmHi[i] = _arena.SymInput($"xmm{i}_hi", 64);
            }

            var initFlags = _arena.SymInput("rflags_init", 64);
            st.UnpackRflags(_arena, initFlags);
            // Windows x64 ABI guarantees DF == 0 on function entry
            st.DF = _arena.Const(0, 1);
            st.MidFlags = _arena.Const(0x2, 2); // IF/reserved bit pattern

            // Push synthetic return address at [SyntheticRsp0 .. SyntheticRsp0 + 7]
            var retAddrConst = _arena.Const(SyntheticRetAddr, 64);
            WriteExternalBytes(st, SyntheticRsp0, retAddrConst, 8);
            return st;
        }

        private void Enqueue(int blockId)
        {
            if (_inWorklist.Add(blockId))
                _worklist.Enqueue(blockId, blockId);
        }

        private void RegisterActiveCheckpoint(ControlCheckpointKey key, int blockId, int step, bool overwrite)
        {
            if (!overwrite && _activeCheckpoints.ContainsKey(key))
                return;
            _activeCheckpoints[key] = (blockId, step);
            if (!_blockOwnedCheckpoints.TryGetValue(blockId, out var list))
            {
                list = [];
                _blockOwnedCheckpoints[blockId] = list;
            }
            list.Add(key);
        }

        private void ClearBlockActiveCheckpoints(int blockId)
        {
            if (_blockOwnedCheckpoints.TryGetValue(blockId, out var list))
            {
                foreach (var k in list)
                {
                    if (_activeCheckpoints.TryGetValue(k, out var owner) && owner.BlockId == blockId)
                        _activeCheckpoints.Remove(k);
                }
                list.Clear();
            }
        }

        private int GetOrCreateBlockForEdge(
            ControlCheckpointKey? key,
            ulong entryVa,
            ExecState outgoingState,
            bool forceNewBlock = false,
            int? parentBlockId = null)
        {
            if (!forceNewBlock && key != null && _checkpointToBlockId.TryGetValue(key, out int existingId))
            {
                var target = _blocks[existingId];
                if (MergeEdgeStateIntoBlock(target, outgoingState))
                    Enqueue(existingId);
                return existingId;
            }

            if (_blocks.Count >= _options.MaxBlocks)
            {
                // Return a synthetic unresolved block when budget exceeded
                int capId = _blocks.Count;
                var capBlock = new StaticBasicBlock
                {
                    Id = capId,
                    Label = $"loc_{capId}",
                    EntryVa = entryVa,
                    EntryCheckpoint = key,
                    Terminator = new StaticBlockTerminator
                    {
                        Kind = TerminatorKind.Unresolved,
                        UnresolvedReason = "MaxBlocks budget reached",
                        AtVa = entryVa
                    }
                };
                _blocks.Add(capBlock);
                return capId;
            }

            int id = _blocks.Count;
            var blk = new StaticBasicBlock
            {
                Id = id,
                Label = $"loc_{id}",
                EntryVa = entryVa,
                EntryCheckpoint = key
            };
            _blocks.Add(blk);
            if (key != null)
            {
                _checkpointToBlockId[key] = id;
                InitializeBlockEntrySeed(blk, outgoingState);
            }
            else if (forceNewBlock)
            {
                // Preserve exact symbolic state across single-predecessor branch forks (so nested Select / vJcc chains survive)
                var armSeed = outgoingState.Clone();
                armSeed.Rip = entryVa;
                _blockEntrySeeds[id] = armSeed;
                if (parentBlockId.HasValue)
                {
                    if (!_ownedForkChildren.TryGetValue(parentBlockId.Value, out var list))
                    {
                        list = [];
                        _ownedForkChildren[parentBlockId.Value] = list;
                    }
                    list.Add(id);
                }
            }
            else
            {
                InitializeBlockEntrySeed(blk, outgoingState);
            }

            Enqueue(id);
            return id;
        }

        private void MarkSubtreeDead(int blockId)
        {
            var stack = new Stack<int>();
            stack.Push(blockId);
            while (stack.Count > 0)
            {
                int id = stack.Pop();
                if (!_deadBlocks.Add(id))
                    continue;
                if (_ownedForkChildren.TryGetValue(id, out var children))
                {
                    foreach (int ch in children)
                        stack.Push(ch);
                    children.Clear();
                }
                ClearBlockActiveCheckpoints(id);
            }
        }

        private void InitializeBlockEntrySeed(StaticBasicBlock blk, ExecState incoming)
        {
            var seed = new ExecState
            {
                Rip = blk.EntryVa,
                LastKnownVsp = incoming.LastKnownVsp,
                CurrentVspReg = incoming.CurrentVspReg
            };
            seed.CallStack = new Stack<ulong>(incoming.CallStack.Reverse());
            for (int r = 0; r < 16; r++)
                seed.GprDeps[r] = 1u << r;

            uint ctrlMask = (uint)(blk.EntryCheckpoint?.ControlMask ?? 0);

            // Normalize GPRs: control registers stay concrete; others keep Const unless widened, else block-entry SymInput
            for (int r = 0; r < 16; r++)
            {
                var val = incoming.Gprs[r];
                bool isCtrl = r == 4 || ((ctrlMask & (1u << r)) != 0 && val.IsConst);
                if (isCtrl)
                {
                    seed.Gprs[r] = val;
                    continue;
                }

                if (val.IsConst && !blk.WidenedGprs.Contains(r))
                {
                    blk.InitialConcreteGprs[r] = val.ConcreteValue;
                    seed.Gprs[r] = val;
                }
                else
                {
                    blk.WidenedGprs.Add(r);
                    var sym = _arena.SymInput($"b{blk.Id}_gpr_{X86InstructionCache.Gpr64Names[r]}", 64);
                    blk.InputGprs[r] = sym;
                    seed.Gprs[r] = sym;
                }
            }

            for (int x = 0; x < 16; x++)
            {
                seed.XmmLo[x] = incoming.XmmLo[x].IsConst
                    ? incoming.XmmLo[x]
                    : _arena.SymInput($"xmm{x}_lo", 64);
                seed.XmmHi[x] = incoming.XmmHi[x].IsConst
                    ? incoming.XmmHi[x]
                    : _arena.SymInput($"xmm{x}_hi", 64);
            }

            var packedFlags = SimplifyFast(incoming.PackRflags(_arena));
            if (packedFlags.IsConst && !blk.WidenedRflags)
            {
                blk.InitialConcreteRflags = packedFlags.ConcreteValue;
                seed.UnpackRflags(_arena, packedFlags);
            }
            else
            {
                blk.WidenedRflags = true;
                var symF = _arena.SymInput($"b{blk.Id}_rflags", 64);
                blk.InputRflags = symF;
                seed.UnpackRflags(_arena, symF);
            }

            // Normalize VM-frame memory into 8-byte aligned slots for clean inter-block SSA Phis
            var vmSlots = GroupVmBytesToQwordSlots(incoming.VmBytes);
            foreach (var (slotOffset, slotVal) in vmSlots)
            {
                ulong baseAddr = unchecked(SyntheticRsp0 + (ulong)slotOffset);
                var simpVal = SimplifyFast(slotVal);
                if (simpVal.IsConst && !blk.WidenedVmSlots.Contains(slotOffset))
                {
                    blk.InitialConcreteVmSlots[slotOffset] = simpVal.ConcreteValue;
                    WriteVmQword(seed, baseAddr, simpVal);
                }
                else
                {
                    blk.WidenedVmSlots.Add(slotOffset);
                    var sym = _arena.SymInput($"b{blk.Id}_vm_{(-slotOffset):X}", 64);
                    blk.InputVmSlots[slotOffset] = sym;
                    WriteVmQword(seed, baseAddr, sym);
                }
            }

            // External caller stack & .data must NEVER persist across block boundaries except synthetic return address
            var retConst = _arena.Const(SyntheticRetAddr, 64);
            WriteExternalBytes(seed, SyntheticRsp0, retConst, 8);
            CaptureHandlerEntrySnapshot(seed, blk.EntryVa);
            seed.InHandler = incoming.InHandler;
            seed.HandlerEntryRip = incoming.InHandler ? blk.EntryVa : 0;

            _blockEntrySeeds[blk.Id] = seed;
        }

        private bool MergeEdgeStateIntoBlock(StaticBasicBlock blk, ExecState incoming)
        {
            bool widened = false;
            uint ctrlMask = (uint)(blk.EntryCheckpoint?.ControlMask ?? 0);

            for (int r = 0; r < 16; r++)
            {
                if (r == 4 || ((ctrlMask & (1u << r)) != 0 && incoming.Gprs[r].IsConst))
                    continue;
                if (blk.WidenedGprs.Contains(r))
                    continue;

                var val = incoming.Gprs[r];
                if (!val.IsConst ||
                    !blk.InitialConcreteGprs.TryGetValue(r, out ulong expected) ||
                    expected != val.ConcreteValue)
                {
                    blk.WidenedGprs.Add(r);
                    widened = true;
                }
            }

            if (!blk.WidenedRflags)
            {
                var pf = SimplifyFast(incoming.PackRflags(_arena));
                if (!pf.IsConst || !blk.InitialConcreteRflags.HasValue || blk.InitialConcreteRflags.Value != pf.ConcreteValue)
                {
                    blk.WidenedRflags = true;
                    widened = true;
                }
            }

            var vmSlots = GroupVmBytesToQwordSlots(incoming.VmBytes);
            foreach (var (slotOffset, slotVal) in vmSlots)
            {
                if (blk.WidenedVmSlots.Contains(slotOffset))
                    continue;

                var simp = SimplifyFast(slotVal);
                if (!simp.IsConst ||
                    !blk.InitialConcreteVmSlots.TryGetValue(slotOffset, out ulong expected) ||
                    expected != simp.ConcreteValue)
                {
                    blk.WidenedVmSlots.Add(slotOffset);
                    widened = true;
                }
            }

            foreach (long oldSlot in blk.InitialConcreteVmSlots.Keys.ToList())
            {
                if (!vmSlots.ContainsKey(oldSlot) && !blk.WidenedVmSlots.Contains(oldSlot))
                {
                    blk.WidenedVmSlots.Add(oldSlot);
                    widened = true;
                }
            }

            if (widened)
            {
                // Merge incoming into a widened union seed preserving all seen slots
                var prevSeed = _blockEntrySeeds[blk.Id];
                var merged = incoming.Clone();
                foreach (var kv in prevSeed.VmBytes)
                    merged.VmBytes.TryAdd(kv.Key, kv.Value);
                InitializeBlockEntrySeed(blk, merged);
            }

            return widened;
        }

        private SortedDictionary<long, IrExpr> GroupVmBytesToQwordSlots(Dictionary<ulong, IrExpr> vmBytes)
        {
            var slotBytes = new SortedDictionary<long, IrExpr[]>();
            foreach (var (addr, byteExpr) in vmBytes)
            {
                long rel = unchecked((long)(addr - SyntheticRsp0));
                long qwordBase = rel & ~7L;
                int byteIdx = (int)(rel - qwordBase);
                if (!slotBytes.TryGetValue(qwordBase, out var arr))
                {
                    arr = new IrExpr[8];
                    slotBytes[qwordBase] = arr;
                }
                arr[byteIdx] = byteExpr;
            }

            var result = new SortedDictionary<long, IrExpr>();
            foreach (var (qwordOffset, arr) in slotBytes)
            {
                IrExpr? acc = null;
                for (int b = 7; b >= 0; b--)
                {
                    IrExpr be = arr[b] ?? _arena.Const(0, 8);
                    acc = acc == null ? be : _arena.Concat(acc, be);
                }
                result[qwordOffset] = acc!;
            }
            return result;
        }

        private void WriteVmQword(ExecState st, ulong baseAddr, IrExpr qwordVal)
        {
            for (int b = 0; b < 8; b++)
                st.VmBytes[baseAddr + (ulong)b] = _arena.Extract(qwordVal, b * 8, 8);
        }

        private void WriteExternalBytes(ExecState st, ulong addr, IrExpr val, int sizeBytes)
        {
            for (int b = 0; b < sizeBytes; b++)
            {
                st.ExtBytes[addr + (ulong)b] = sizeBytes == 1
                    ? _arena.Extract(val, 0, 8)
                    : _arena.Extract(val, b * 8, 8);
            }
        }

        private void ExecuteBlock(StaticBasicBlock blk)
        {
            if (_deadBlocks.Contains(blk.Id))
                return;

            // Kill any previously owned branch fork subtrees before re-executing this block (on checkpoint split)
            if (_ownedForkChildren.TryGetValue(blk.Id, out var oldChildren))
            {
                foreach (int childId in oldChildren)
                    MarkSubtreeDead(childId);
                oldChildren.Clear();
            }

            // Clear stale activeCheckpoints owned by this block before re-executing
            ClearBlockActiveCheckpoints(blk.Id);

            blk.Statements.Clear();
            blk.OutputVmSlots.Clear();
            blk.OutputGprs.Clear();
            blk.OutputRflags = null;
            blk.Successors.Clear();
            blk.HostInstructionsExecuted = 0;
            blk.HandlersExecuted = 0;

            var st = _blockEntrySeeds[blk.Id].Clone();
            Span<byte> insnBuf = stackalloc byte[16];
            int handlerStep = 0;

            for (int step = 0; step < _options.MaxInstructionsPerBlock; step++)
            {
                if (_totalHostInsns >= _options.MaxTotalHostInstructions)
                {
                    blk.Terminator = new StaticBlockTerminator
                    {
                        Kind = TerminatorKind.Unresolved,
                        UnresolvedReason = "MaxTotalHostInstructions reached",
                        AtVa = st.Rip
                    };
                    break;
                }

                if (st.Rip == SyntheticRetAddr)
                {
                    FinalizeExitBlock(blk, st);
                    return;
                }

                bool checkExt = st.CheckExternalOnEntry;
                st.CheckExternalOnEntry = false;

                if ((_image.TryResolveImportAddress(st.Rip, out string? extCallee) ||
                     (checkExt && IsExternalCallTarget(st.Rip, out extCallee))) &&
                    !string.IsNullOrEmpty(extCallee))
                {
                    if (HandleExternalImportCall(blk, st, st.Rip, extCallee))
                    {
                        if (blk.Terminator.Kind != TerminatorKind.Exit)
                            FinalizeBlockOutputs(blk, st);
                        return;
                    }
                    continue;
                }

                if (!st.InHandler && _handlerProfiles.Count == 0 && st.CallStack.Count == 0 && st.Gprs[4].IsConst && _image.IsPrimaryCodeAddress(st.Rip))
                {
                    var nativeKey = new ControlCheckpointKey(st.Rip, st.Gprs[4].ConcreteValue, 0, NativeCheckpointMask, Array.Empty<ulong>());
                    if (step == 0)
                    {
                        if (blk.EntryCheckpoint == null)
                            RegisterActiveCheckpoint(nativeKey, blk.Id, handlerStep, overwrite: false);
                    }
                    else if (TryMergeOrSplitAtCheckpoint(blk, st, nativeKey, st.Rip, handlerStep))
                    {
                        FinalizeBlockOutputs(blk, st);
                        return;
                    }
                }

                if (!_image.TryReadBytes(st.Rip, insnBuf))
                {
                    if (TryHandleProtectedExternalCall(blk, st, st.Rip, st.Rip, st.Rip == 0 ? "vmp_imp_null" : $"vmp_imp_{st.Rip:X}", out bool extTerm))
                    {
                        if (extTerm)
                        {
                            if (blk.Terminator.Kind != TerminatorKind.Exit)
                                FinalizeBlockOutputs(blk, st);
                            return;
                        }
                        continue;
                    }
                    if (st.Rip == 0)
                    {
                        FinalizeExitBlock(blk, st);
                        return;
                    }
                    blk.Terminator = new StaticBlockTerminator
                    {
                        Kind = TerminatorKind.Unresolved,
                        UnresolvedReason = $"Unreadable code at 0x{st.Rip:X}",
                        AtVa = st.Rip
                    };
                    break;
                }

                var insn = _decoder.DecodeBytes(st.Rip, insnBuf);
                if (insn.ByteLength <= 0)
                {
                    blk.Terminator = new StaticBlockTerminator
                    {
                        Kind = TerminatorKind.Unresolved,
                        UnresolvedReason = $"Decode failed at 0x{st.Rip:X}",
                        AtVa = st.Rip
                    };
                    break;
                }

                blk.HostInstructionsExecuted++;
                _totalHostInsns++;

                bool terminated = ExecuteInstruction(blk, st, insn, ref handlerStep);
                if (terminated)
                {
                    FinalizeBlockOutputs(blk, st);
                    return;
                }
            }

            if (blk.Terminator.Kind == TerminatorKind.Unresolved &&
                string.IsNullOrEmpty(blk.Terminator.UnresolvedReason))
            {
                blk.Terminator.UnresolvedReason = "MaxInstructionsPerBlock reached";
                blk.Terminator.AtVa = st.Rip;
            }
            FinalizeBlockOutputs(blk, st);
        }

        private void FinalizeExitBlock(StaticBasicBlock blk, ExecState st)
        {
            var finalGprs = new IrExpr[16];
            for (int r = 0; r < 16; r++)
                finalGprs[r] = SimplifyFast(st.Gprs[r]);
            var finalFlags = SimplifyFast(st.PackRflags(_arena));

            blk.Terminator = new StaticBlockTerminator
            {
                Kind = TerminatorKind.Exit,
                FinalGprs = finalGprs,
                FinalRflags = finalFlags
            };
            FinalizeBlockOutputs(blk, st);
        }

        private void FinalizeBlockOutputs(StaticBasicBlock blk, ExecState st)
        {
            var vmSlots = GroupVmBytesToQwordSlots(st.VmBytes);
            foreach (var (off, val) in vmSlots)
                blk.OutputVmSlots[off] = SimplifyFast(val);

            for (int r = 0; r < 16; r++)
                blk.OutputGprs[r] = SimplifyFast(st.Gprs[r]);

            blk.OutputRflags = SimplifyFast(st.PackRflags(_arena));
        }

        private bool ExecuteInstruction(StaticBasicBlock blk, ExecState st, DecodedInsn insn, ref int handlerStep)
        {
            ulong curIp = st.Rip;
            ulong fallthroughIp = curIp + (ulong)insn.ByteLength;
            string m = insn.Mnemonic;
            var ops = insn.Operands;

            // Helper for memory effective address
            (IrExpr AddrExpr, uint AddrDeps, string? Seg) EvalAddr(DecodedMemOperand mem)
            {
                if (mem.Segment is "fs" or "gs")
                {
                    var sym = _arena.SymInput($"{mem.Segment}_ptr_0x{curIp:X}", 64);
                    return (sym, 0, mem.Segment);
                }

                IrExpr? expr = null;
                uint deps = 0;
                if (mem.Base.HasValue)
                {
                    if (mem.Base.Value.IsRip)
                    {
                        expr = _arena.Const(fallthroughIp, 64);
                    }
                    else if (mem.Base.Value.IsGpr)
                    {
                        int bIdx = mem.Base.Value.BaseIdx;
                        expr = st.ReadSlice(_arena, mem.Base.Value);
                        deps |= st.GprDeps[bIdx];
                    }
                    if (expr != null && expr.Bits < 64)
                        expr = _arena.ZExt(expr, 64);
                }

                if (mem.Index.HasValue && mem.Index.Value.IsGpr)
                {
                    int iIdx = mem.Index.Value.BaseIdx;
                    var idxExpr = st.ReadSlice(_arena, mem.Index.Value);
                    deps |= st.GprDeps[iIdx];
                    if (idxExpr.Bits < 64) idxExpr = _arena.ZExt(idxExpr, 64);
                    if (mem.Scale > 1)
                        idxExpr = _arena.Mul(idxExpr, _arena.Const((ulong)mem.Scale, 64));
                    expr = expr == null ? idxExpr : _arena.Add(expr, idxExpr);
                }

                if (mem.Displacement != 0 || expr == null)
                {
                    var disp = _arena.Const(unchecked((ulong)mem.Displacement), 64);
                    expr = expr == null ? disp : _arena.Add(expr, disp);
                }

                return (expr, deps, mem.Segment);
            }

            bool TryReadMemOrSplit(IrExpr addrExpr, uint addrDeps, int byteSize, string? seg, DecodedMemOperand? splitMem, out IrExpr value, out uint memDeps, out bool forked)
            {
                forked = false;
                value = null!;
                memDeps = addrDeps;

                // Record VSP/bytecode provenance for current handler
                if (addrExpr.IsConst)
                {
                    ulong cAddr = addrExpr.ConcreteValue;
                    if (IsVmFrameAddr(cAddr))
                    {
                        uint gprAddrDeps = addrDeps & GprDepsMask;
                        uint nonRspVspDeps = gprAddrDeps & ~(1u << 4);
                        if (nonRspVspDeps != 0)
                        {
                            st.HandlerCtrlMask |= gprAddrDeps;
                            st.HandlerVspCandidate = cAddr;
                            st.LastKnownVsp = cAddr;
                            if (BitOperations.PopCount(nonRspVspDeps) == 1)
                                st.CurrentVspReg = BitOperations.TrailingZeroCount(nonRspVspDeps);
                        }
                        bool anyStored = false;
                        uint storedDeps = 0;
                        for (int b = 0; b < byteSize; b++)
                        {
                            if (st.ScratchStackDeps.TryGetValue(cAddr + (ulong)b, out uint sd))
                            {
                                anyStored = true;
                                storedDeps |= sd;
                            }
                        }
                        memDeps = anyStored ? storedDeps : (addrDeps | DepFromVmMem);
                        value = ReadVmBytes(st, cAddr, byteSize);
                        return true;
                    }
                    if (_image.IsImmutableReadOnlyAddress(cAddr))
                    {
                        if ((addrDeps & DepFromVmMem) != 0)
                            st.HandlerLoadsVipFromVmMem = true;
                        uint gprAddrDeps = addrDeps & GprDepsMask;
                        if ((gprAddrDeps & ~(1u << 4)) != 0)
                        {
                            st.HandlerFetchesBytecode = true;
                            if (st.InHandler && st.FirstBytecodeVa == 0)
                                st.FirstBytecodeVa = cAddr;
                            st.HandlerCtrlMask |= gprAddrDeps;
                        }
                        value = ReadImmutablePeBytes(cAddr, byteSize);
                        memDeps = addrDeps | DepFromPeMem;
                        return true;
                    }
                    // Writable PE global or caller stack
                    value = ReadExternalBytes(st, cAddr, byteSize, seg);
                    return true;
                }

                // Symbolic address! Check if it splits cleanly into concrete targets (e.g. vJcc bytecode fetch or [VSP + sel*8])
                var simpAddr = SimplifyFast(addrExpr);
                if (BranchTargetExtractor.TrySplitSymbolicValue(_arena, simpAddr, maxDecisions: 3, out var arms))
                {
                    if (arms.All(a => IsVmFrameAddr(a.ConcreteValue)))
                    {
                        IrExpr? acc = null;
                        for (int i = arms.Count - 1; i >= 0; i--)
                        {
                            var armVal = ReadVmBytes(st, arms[i].ConcreteValue, byteSize);
                            acc = acc == null ? armVal : _arena.Select(arms[i].Guard, armVal, acc);
                        }
                        value = acc!;
                        return true;
                    }

                    if (arms.Count >= 2 && arms.All(a => _image.IsImmutableReadOnlyAddress(a.ConcreteValue)))
                    {
                        // Virtualized conditional branch (vJcc)! Split block BEFORE reading [VIP]
                        ForkSymbolicBranch(blk, st, curIp, arms, directTargetsOverride: false, splitMem: splitMem);
                        forked = true;
                        return false;
                    }

                    if (arms.Count >= 2 && arms.All(a => IsExternalStackOrGlobalAddr(a.ConcreteValue)))
                    {
                        IrExpr? acc = null;
                        for (int i = arms.Count - 1; i >= 0; i--)
                        {
                            var armVal = ReadExternalBytes(st, arms[i].ConcreteValue, byteSize, seg);
                            acc = acc == null ? armVal : _arena.Select(arms[i].Guard, armVal, acc);
                        }
                        value = acc!;
                        return true;
                    }
                }

                // General symbolic memory read
                value = _arena.Load(simpAddr, simpAddr.ConcreteValue, byteSize * 8, 0, -1, seg);
                return true;
            }

            void WriteMem(IrExpr addrExpr, uint addrDeps, int byteSize, IrExpr val, uint valDeps)
            {
                var simpAddr = SimplifyFast(addrExpr);
                if (simpAddr.IsConst)
                {
                    ulong cAddr = simpAddr.ConcreteValue;
                    if (IsVmFrameAddr(cAddr))
                    {
                        uint gprAddrDeps = addrDeps & GprDepsMask;
                        uint nonRspVspDeps = gprAddrDeps & ~(1u << 4);
                        if (nonRspVspDeps != 0)
                        {
                            st.HandlerCtrlMask |= gprAddrDeps;
                            st.HandlerVspCandidate = cAddr;
                            st.LastKnownVsp = cAddr;
                            if (BitOperations.PopCount(nonRspVspDeps) == 1)
                                st.CurrentVspReg = BitOperations.TrailingZeroCount(nonRspVspDeps);
                        }
                        for (int b = 0; b < byteSize; b++)
                            st.ScratchStackDeps[cAddr + (ulong)b] = valDeps;
                        WriteVmBytes(st, cAddr, val, byteSize);
                        return;
                    }
                    // External memory write (caller stack >= SyntheticRsp0 + 8 or writable .data)
                    // Invalidate per-block forwarding cache for written bytes so later reads emit true Loads,
                    // while preserving SyntheticRetAddr at [SyntheticRsp0 .. SyntheticRsp0 + 7] if overwritten intentionally.
                    for (int b = 0; b < byteSize; b++)
                        st.ExtBytes.Remove(cAddr + (ulong)b);
                    if (cAddr < SyntheticRsp0 + 8 && cAddr + (ulong)byteSize > SyntheticRsp0)
                        WriteExternalBytes(st, cAddr, val, byteSize);
                    bool isShadow = cAddr >= SyntheticRsp0 + 8 && cAddr < SyntheticRsp0 + 0x28;
                    blk.Statements.Add(new StaticBlockStatement
                    {
                        Kind = StaticStatementKind.Store,
                        OriginVa = curIp,
                        Addr = simpAddr,
                        Value = SimplifyFast(val),
                        SizeBytes = byteSize,
                        IsShadowSpaceSpill = isShadow
                    });
                    return;
                }

                // Symbolic store -> flush external forwarding cache to avoid stale aliasing, preserving return address
                st.ExtBytes.Clear();
                WriteExternalBytes(st, SyntheticRsp0, _arena.Const(SyntheticRetAddr, 64), 8);
                blk.Statements.Add(new StaticBlockStatement
                {
                    Kind = StaticStatementKind.Store,
                    OriginVa = curIp,
                    Addr = simpAddr,
                    Value = SimplifyFast(val),
                    SizeBytes = byteSize,
                    IsShadowSpaceSpill = false
                });
            }

            bool TryReadOp(int idx, int overrideBits, out IrExpr val, out uint deps, out bool forked)
            {
                forked = false;
                var op = ops[idx];
                int bits = overrideBits > 0 ? overrideBits : Math.Max(1, op.ByteSize * 8);
                switch (op.Type)
                {
                    case X86OperandType.Immediate:
                        val = _arena.Const(unchecked((ulong)op.Immediate), bits);
                        deps = 0;
                        return true;
                    case X86OperandType.Register:
                        val = st.ReadSlice(_arena, op.Reg!.Value);
                        deps = op.Reg.Value.IsGpr ? st.GprDeps[op.Reg.Value.BaseIdx]
                             : op.Reg.Value.IsRflags ? st.FlagDeps
                             : 0;
                        return true;
                    case X86OperandType.Memory:
                    {
                        var (addrExpr, addrDeps, seg) = EvalAddr(op.Mem);
                        return TryReadMemOrSplit(addrExpr, addrDeps, Math.Max(1, bits / 8), seg, op.Mem, out val, out deps, out forked);
                    }
                    default:
                        val = _arena.Const(0, bits);
                        deps = 0;
                        return true;
                }
            }

            void WriteOp(int idx, IrExpr val, uint srcDeps)
            {
                var op = ops[idx];
                if (op.Type == X86OperandType.Register && op.Reg.HasValue)
                {
                    var rs = op.Reg.Value;
                    st.WriteSlice(_arena, rs, val);
                    if (rs.IsGpr)
                    {
                        if (rs.BitWidth >= 32)
                            st.GprDeps[rs.BaseIdx] = srcDeps;
                        else
                            st.GprDeps[rs.BaseIdx] |= srcDeps;
                    }
                    else if (rs.IsRflags)
                    {
                        st.FlagDeps = srcDeps;
                    }
                }
                else if (op.Type == X86OperandType.Memory)
                {
                    var (addrExpr, addrDeps, _) = EvalAddr(op.Mem);
                    WriteMem(addrExpr, addrDeps, Math.Max(1, op.ByteSize), val, srcDeps);
                }
            }

            int GetXmmIdx(int opIdx)
            {
                if (opIdx < 0 || opIdx >= ops.Length) return -1;
                var op = ops[opIdx];
                if (op.Type != X86OperandType.Register || !op.Reg.HasValue) return -1;
                int bi = op.Reg.Value.BaseIdx;
                if (bi is >= 24 and < 40) return bi - 24;
                if (bi is >= 40 and < 56) return bi - 40;
                return -1;
            }

            bool TryReadMemExpr(int opIdx, int byteSize, out IrExpr val, out bool forked)
            {
                var (addrExpr, addrDeps, seg) = EvalAddr(ops[opIdx].Mem);
                return TryReadMemOrSplit(addrExpr, addrDeps, byteSize, seg, ops[opIdx].Mem, out val, out _, out forked);
            }

            void WriteMemExpr(int opIdx, int byteSize, IrExpr val)
            {
                var (addrExpr, addrDeps, _) = EvalAddr(ops[opIdx].Mem);
                WriteMem(addrExpr, addrDeps, byteSize, val, 0);
            }

            bool TryReadXmm128(int opIdx, out IrExpr lo, out IrExpr hi, out bool forked)
            {
                forked = false;
                int x = GetXmmIdx(opIdx);
                if (x >= 0)
                {
                    lo = st.XmmLo[x];
                    hi = st.XmmHi[x];
                    return true;
                }
                if (ops[opIdx].Type == X86OperandType.Memory)
                {
                    var (addrExpr, addrDeps, seg) = EvalAddr(ops[opIdx].Mem);
                    if (!TryReadMemOrSplit(addrExpr, addrDeps, 8, seg, ops[opIdx].Mem, out lo, out _, out forked))
                    {
                        hi = _arena.Const(0, 64);
                        return false;
                    }
                    var addrHi = _arena.Add(addrExpr, _arena.Const(8, 64));
                    if (!TryReadMemOrSplit(addrHi, addrDeps, 8, seg, null, out hi, out _, out forked))
                        return false;
                    return true;
                }
                lo = _arena.Const(0, 64);
                hi = _arena.Const(0, 64);
                return true;
            }

            void WriteXmm128(int opIdx, IrExpr lo, IrExpr hi)
            {
                int x = GetXmmIdx(opIdx);
                if (x >= 0)
                {
                    st.XmmLo[x] = lo;
                    st.XmmHi[x] = hi;
                    return;
                }
                if (ops[opIdx].Type == X86OperandType.Memory)
                {
                    var (addrExpr, addrDeps, _) = EvalAddr(ops[opIdx].Mem);
                    WriteMem(addrExpr, addrDeps, 8, lo, 0);
                    WriteMem(_arena.Add(addrExpr, _arena.Const(8, 64)), addrDeps, 8, hi, 0);
                }
            }

            bool TryReadScalarSse(int opIdx, int scalarBits, out IrExpr val, out bool forked)
            {
                forked = false;
                int x = GetXmmIdx(opIdx);
                if (x >= 0)
                {
                    val = scalarBits == 32 ? _arena.Extract(st.XmmLo[x], 0, 32) : st.XmmLo[x];
                    return true;
                }
                return TryReadMemExpr(opIdx, scalarBits / 8, out val, out forked);
            }

            // ==================== EXECUTION SWITCH ====================

            switch (m)
            {
                case "nop" or "fnop" or "endbr64" or "endbr32" or "pause" or "lfence" or "mfence" or "sfence" or "wait" or "fwait":
                    st.Rip = fallthroughIp;
                    return false;

                case "clc": st.CF = _arena.Const(0, 1); st.FlagDeps = 0; st.Rip = fallthroughIp; return false;
                case "stc": st.CF = _arena.Const(1, 1); st.FlagDeps = 0; st.Rip = fallthroughIp; return false;
                case "cmc": st.CF = _arena.Not(st.CF); st.Rip = fallthroughIp; return false;
                case "cld": st.DF = _arena.Const(0, 1); st.Rip = fallthroughIp; return false;
                case "std": st.DF = _arena.Const(1, 1); st.Rip = fallthroughIp; return false;

                case "mov" or "movabs":
                {
                    if (!TryReadOp(1, Math.Max(1, ops[0].ByteSize * 8), out var v, out uint d, out bool fk))
                        return fk;
                    WriteOp(0, v, d);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "movzx":
                {
                    if (!TryReadOp(1, 0, out var v, out uint d, out bool fk)) return fk;
                    WriteOp(0, _arena.ZExt(v, ops[0].ByteSize * 8), d);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "movsx" or "movsxd":
                {
                    if (!TryReadOp(1, 0, out var v, out uint d, out bool fk)) return fk;
                    WriteOp(0, _arena.SExt(v, ops[0].ByteSize * 8), d);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "movbe":
                {
                    if (!TryReadOp(1, 0, out var v, out uint d, out bool fk)) return fk;
                    WriteOp(0, _arena.Bswap(v), d);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "lea":
                {
                    var (addrExpr, addrDeps, _) = EvalAddr(ops[1].Mem);
                    int dstBits = ops[0].ByteSize * 8;
                    IrExpr res = dstBits < 64 ? _arena.Extract(addrExpr, 0, dstBits) : addrExpr;
                    WriteOp(0, res, addrDeps);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "xchg":
                {
                    if (!TryReadOp(0, 0, out var v0, out uint d0, out bool fk0)) return fk0;
                    if (!TryReadOp(1, 0, out var v1, out uint d1, out bool fk1)) return fk1;
                    WriteOp(0, v1, d1);
                    WriteOp(1, v0, d0);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "cbw":
                    st.WriteSlice(_arena, X86InstructionCache.RegSlices["ax"],
                        _arena.SExt(st.ReadSlice(_arena, X86InstructionCache.RegSlices["al"]), 16));
                    st.Rip = fallthroughIp;
                    return false;
                case "cwde":
                    st.WriteSlice(_arena, X86InstructionCache.RegSlices["eax"],
                        _arena.SExt(st.ReadSlice(_arena, X86InstructionCache.RegSlices["ax"]), 32));
                    st.Rip = fallthroughIp;
                    return false;
                case "cdqe":
                    st.Gprs[0] = _arena.SExt(_arena.Extract(st.Gprs[0], 0, 32), 64);
                    st.Rip = fallthroughIp;
                    return false;
                case "cwd":
                {
                    var ext = _arena.SExt(_arena.Extract(st.Gprs[0], 0, 16), 32);
                    st.WriteSlice(_arena, X86InstructionCache.RegSlices["dx"], _arena.Extract(ext, 16, 16));
                    st.GprDeps[2] |= st.GprDeps[0];
                    st.Rip = fallthroughIp;
                    return false;
                }
                case "cdq":
                {
                    var ext = _arena.SExt(_arena.Extract(st.Gprs[0], 0, 32), 64);
                    st.WriteSlice(_arena, X86InstructionCache.RegSlices["edx"], _arena.Extract(ext, 32, 32));
                    st.GprDeps[2] = st.GprDeps[0];
                    st.Rip = fallthroughIp;
                    return false;
                }
                case "cqo":
                {
                    var sign = _arena.Extract(st.Gprs[0], 63, 1);
                    st.Gprs[2] = _arena.SExt(sign, 64);
                    st.GprDeps[2] = st.GprDeps[0];
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "push":
                {
                    int w = Math.Max(2, ops[0].ByteSize);
                    if (w == 4) w = 8;
                    if (!TryReadOp(0, w * 8, out var val, out uint d, out bool fk)) return fk;
                    var newRsp = _arena.Sub(st.Gprs[4], _arena.Const((ulong)w, 64));
                    st.Gprs[4] = newRsp;
                    WriteMem(newRsp, st.GprDeps[4], w, val, d);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "pop":
                {
                    int w = Math.Max(2, ops[0].ByteSize);
                    if (w == 4) w = 8;
                    var oldRsp = st.Gprs[4];
                    if (!TryReadMemOrSplit(oldRsp, st.GprDeps[4], w, null, null, out var popped, out uint stackDep, out bool fk))
                        return fk;
                    st.Gprs[4] = _arena.Add(oldRsp, _arena.Const((ulong)w, 64));
                    WriteOp(0, popped, stackDep);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "pushfq" or "pushf":
                {
                    int w = m == "pushf" ? 2 : 8;
                    var flags = st.PackRflags(_arena);
                    if (w == 2) flags = _arena.Extract(flags, 0, 16);
                    var newRsp = _arena.Sub(st.Gprs[4], _arena.Const((ulong)w, 64));
                    st.Gprs[4] = newRsp;
                    WriteMem(newRsp, st.GprDeps[4], w, flags, st.FlagDeps);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "popfq" or "popf":
                {
                    int w = m == "popf" ? 2 : 8;
                    var oldRsp = st.Gprs[4];
                    if (!TryReadMemOrSplit(oldRsp, st.GprDeps[4], w, null, null, out var popped, out uint stackDep, out bool fk))
                        return fk;
                    st.Gprs[4] = _arena.Add(oldRsp, _arena.Const((ulong)w, 64));
                    st.FlagDeps = stackDep;
                    if (w == 8)
                        st.UnpackRflags(_arena, popped);
                    else
                    {
                        var hi = _arena.Extract(st.PackRflags(_arena), 16, 48);
                        st.UnpackRflags(_arena, _arena.Concat(hi, popped));
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "lahf":
                {
                    var c1 = _arena.Const(1, 1);
                    var c0 = _arena.Const(0, 1);
                    var ah = _arena.Concat(st.SF,
                             _arena.Concat(st.ZF,
                             _arena.Concat(c0,
                             _arena.Concat(st.AF,
                             _arena.Concat(c0,
                             _arena.Concat(st.PF,
                             _arena.Concat(c1, st.CF)))))));
                    st.WriteSlice(_arena, X86InstructionCache.RegSlices["ah"], ah);
                    st.GprDeps[0] |= st.FlagDeps;
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "sahf":
                {
                    var ah = st.ReadSlice(_arena, X86InstructionCache.RegSlices["ah"]);
                    st.CF = _arena.Extract(ah, 0, 1);
                    st.PF = _arena.Extract(ah, 2, 1);
                    st.AF = _arena.Extract(ah, 4, 1);
                    st.ZF = _arena.Extract(ah, 6, 1);
                    st.SF = _arena.Extract(ah, 7, 1);
                    st.FlagDeps = st.GprDeps[0];
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "leave":
                {
                    st.Gprs[4] = st.Gprs[5];
                    st.GprDeps[4] = st.GprDeps[5];
                    if (!TryReadMemOrSplit(st.Gprs[4], st.GprDeps[4], 8, null, null, out var popped, out uint stackDep, out bool fk))
                        return fk;
                    st.Gprs[4] = _arena.Add(st.Gprs[4], _arena.Const(8, 64));
                    st.Gprs[5] = popped;
                    st.GprDeps[5] = stackDep;
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "add":
                {
                    if (!TryReadOp(0, 0, out var a, out uint da, out bool fk0)) return fk0;
                    if (!TryReadOp(1, a.Bits, out var b, out uint db, out bool fk1)) return fk1;
                    var res = _arena.Add(a, b);
                    WriteOp(0, res, da | db);
                    SetAddFlags(st, a, b, res);
                    st.FlagDeps = da | db;
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "adc":
                {
                    if (!TryReadOp(0, 0, out var a, out uint da, out bool fk0)) return fk0;
                    if (!TryReadOp(1, a.Bits, out var b, out uint db, out bool fk1)) return fk1;
                    var cf = st.CF;
                    uint allDeps = da | db | st.FlagDeps;
                    var res = _arena.Add(_arena.Add(a, b), _arena.ZExt(cf, a.Bits));
                    WriteOp(0, res, allDeps);
                    SetAdcFlags(st, a, b, cf, res);
                    st.FlagDeps = allDeps;
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "xadd":
                {
                    if (!TryReadOp(0, 0, out var a, out uint da, out bool fk0)) return fk0;
                    if (!TryReadOp(1, 0, out var b, out uint db, out bool fk1)) return fk1;
                    var res = _arena.Add(a, b);
                    WriteOp(1, a, da);
                    WriteOp(0, res, da | db);
                    SetAddFlags(st, a, b, res);
                    st.FlagDeps = da | db;
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "sub" or "cmp":
                {
                    if (!TryReadOp(0, 0, out var a, out uint da, out bool fk0)) return fk0;
                    if (!TryReadOp(1, a.Bits, out var b, out uint db, out bool fk1)) return fk1;

                    // Detect vCheckVsp (`cmp vspReg, rspDerived`) to tag VSP register for ControlMask
                    if (m == "cmp" && st.InHandler && a.IsConst && b.IsConst &&
                        IsVmFrameAddr(a.ConcreteValue) && IsVmFrameAddr(b.ConcreteValue))
                    {
                        uint nonRspA = da & GprDepsMask & ~(1u << 4);
                        uint nonRspB = db & GprDepsMask & ~(1u << 4);
                        if (nonRspA != 0 && (db & (1u << 4)) != 0)
                        {
                            st.HandlerCtrlMask |= (da & GprDepsMask);
                            st.HandlerVspCandidate = a.ConcreteValue;
                            st.LastKnownVsp = a.ConcreteValue;
                            if (BitOperations.PopCount(nonRspA) == 1)
                                st.CurrentVspReg = BitOperations.TrailingZeroCount(nonRspA);
                        }
                        else if (nonRspB != 0 && (da & (1u << 4)) != 0)
                        {
                            st.HandlerCtrlMask |= (db & GprDepsMask);
                            st.HandlerVspCandidate = b.ConcreteValue;
                            st.LastKnownVsp = b.ConcreteValue;
                            if (BitOperations.PopCount(nonRspB) == 1)
                                st.CurrentVspReg = BitOperations.TrailingZeroCount(nonRspB);
                        }
                    }

                    uint dep = (ops[0].Type == X86OperandType.Register && ops[1].Type == X86OperandType.Register &&
                                ops[0].Reg!.Value.BaseIdx == ops[1].Reg!.Value.BaseIdx)
                        ? 0u
                        : (da | db);
                    var res = _arena.Sub(a, b);
                    if (m == "sub")
                        WriteOp(0, res, dep);
                    SetSubFlags(st, a, b, res);
                    st.FlagDeps = dep;
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "sbb":
                {
                    if (!TryReadOp(0, 0, out var a, out uint da, out bool fk0)) return fk0;
                    if (!TryReadOp(1, a.Bits, out var b, out uint db, out bool fk1)) return fk1;
                    var cf = st.CF;
                    uint allDeps = da | db | st.FlagDeps;
                    var res = _arena.Sub(_arena.Sub(a, b), _arena.ZExt(cf, a.Bits));
                    WriteOp(0, res, allDeps);
                    SetSbbFlags(st, a, b, cf, res);
                    st.FlagDeps = allDeps;
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "inc":
                {
                    if (!TryReadOp(0, 0, out var a, out uint da, out bool fk)) return fk;
                    var one = _arena.Const(1, a.Bits);
                    var res = _arena.Add(a, one);
                    WriteOp(0, res, da);
                    var savedCf = st.CF;
                    SetAddFlags(st, a, one, res);
                    st.CF = savedCf;
                    st.FlagDeps |= da;
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "dec":
                {
                    if (!TryReadOp(0, 0, out var a, out uint da, out bool fk)) return fk;
                    var one = _arena.Const(1, a.Bits);
                    var res = _arena.Sub(a, one);
                    WriteOp(0, res, da);
                    var savedCf = st.CF;
                    SetSubFlags(st, a, one, res);
                    st.CF = savedCf;
                    st.FlagDeps |= da;
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "neg":
                {
                    if (!TryReadOp(0, 0, out var a, out uint da, out bool fk)) return fk;
                    var zero = _arena.Const(0, a.Bits);
                    var res = _arena.Neg(a);
                    WriteOp(0, res, da);
                    SetSubFlags(st, zero, a, res);
                    st.FlagDeps = da;
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "not":
                {
                    if (!TryReadOp(0, 0, out var a, out uint da, out bool fk)) return fk;
                    WriteOp(0, _arena.Not(a), da);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "and" or "test":
                {
                    if (!TryReadOp(0, 0, out var a, out uint da, out bool fk0)) return fk0;
                    if (!TryReadOp(1, a.Bits, out var b, out uint db, out bool fk1)) return fk1;
                    var res = _arena.And(a, b);
                    uint andDep = (ops[1].Type == X86OperandType.Immediate && ops[1].Immediate == 0) ? 0u : (da | db);
                    if (m == "and") WriteOp(0, res, andDep);
                    SetLogicFlags(st, res);
                    st.FlagDeps = andDep;
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "or":
                {
                    if (!TryReadOp(0, 0, out var a, out uint da, out bool fk0)) return fk0;
                    if (!TryReadOp(1, a.Bits, out var b, out uint db, out bool fk1)) return fk1;
                    var res = _arena.Or(a, b);
                    WriteOp(0, res, da | db);
                    SetLogicFlags(st, res);
                    st.FlagDeps = da | db;
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "xor":
                {
                    if (!TryReadOp(0, 0, out var a, out uint da, out bool fk0)) return fk0;
                    if (!TryReadOp(1, a.Bits, out var b, out uint db, out bool fk1)) return fk1;
                    var res = _arena.Xor(a, b);
                    uint dep = (ops[0].Type == X86OperandType.Register && ops[1].Type == X86OperandType.Register &&
                                ops[0].Reg!.Value.BaseIdx == ops[1].Reg!.Value.BaseIdx)
                        ? 0u
                        : (da | db);
                    WriteOp(0, res, dep);
                    SetLogicFlags(st, res);
                    st.FlagDeps = dep;
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "bswap":
                {
                    if (!TryReadOp(0, 0, out var a, out uint da, out bool fk)) return fk;
                    WriteOp(0, _arena.Bswap(a), da);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "popcnt":
                {
                    if (!TryReadOp(1, 0, out var a, out uint da, out bool fk)) return fk;
                    var res = _arena.Popcnt(a);
                    WriteOp(0, res, da);
                    st.CF = _arena.Const(0, 1);
                    st.OF = _arena.Const(0, 1);
                    st.SF = _arena.Const(0, 1);
                    st.AF = _arena.Const(0, 1);
                    st.PF = _arena.Const(0, 1);
                    st.ZF = _arena.Eq(a, _arena.Const(0, a.Bits));
                    st.FlagDeps = da;
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "bsf" or "bsr":
                {
                    if (!TryReadOp(1, 0, out var src, out uint ds, out bool fk)) return fk;
                    st.ZF = _arena.Eq(src, _arena.Const(0, src.Bits));
                    st.FlagDeps = ds;
                    if (src.IsConst)
                    {
                        if (src.ConcreteValue != 0)
                            WriteOp(0, m == "bsf" ? _arena.Bsf(src) : _arena.Bsr(src), ds);
                        // If src == 0, destination is undefined -> preserve current value concretely
                    }
                    else
                    {
                        if (!TryReadOp(0, 0, out var oldDst, out uint dd, out bool fk0)) return fk0;
                        var bval = m == "bsf" ? _arena.Bsf(src) : _arena.Bsr(src);
                        WriteOp(0, _arena.Select(st.ZF, oldDst, bval), ds | dd);
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "bt" or "bts" or "btr" or "btc":
                {
                    if (!TryReadOp(0, 0, out var dst, out uint dd, out bool fk0)) return fk0;
                    int w = dst.Bits;
                    if (!TryReadOp(1, 0, out var idxOp, out uint di, out bool fk1)) return fk1;
                    IrExpr bitIdx = idxOp.IsConst
                        ? _arena.Const(idxOp.ConcreteValue & (ulong)(w - 1), w)
                        : _arena.And(_arena.ZExt(idxOp, w), _arena.Const((ulong)(w - 1), w));

                    IrExpr bitVal = bitIdx.IsConst
                        ? _arena.Extract(dst, (int)bitIdx.ConcreteValue, 1)
                        : _arena.Extract(_arena.LShr(dst, bitIdx), 0, 1);
                    st.CF = bitVal;
                    st.FlagDeps = dd | di;

                    if (m != "bt")
                    {
                        IrExpr maskBit = _arena.Shl(_arena.Const(1, w), bitIdx);
                        IrExpr newDst = m switch
                        {
                            "bts" => _arena.Or(dst, maskBit),
                            "btr" => _arena.And(dst, _arena.Not(maskBit)),
                            "btc" => _arena.Xor(dst, maskBit),
                            _ => dst
                        };
                        WriteOp(0, newDst, dd | di);
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "shl" or "sal" or "shr" or "sar":
                    if (ExecuteShift(st, m, TryReadOp, WriteOp)) return true;
                    st.Rip = fallthroughIp;
                    return false;

                case "rol" or "ror":
                    if (ExecuteRotate(st, m, TryReadOp, WriteOp)) return true;
                    st.Rip = fallthroughIp;
                    return false;

                case "rcl" or "rcr":
                    if (ExecuteRotateCarry(st, m, TryReadOp, WriteOp)) return true;
                    st.Rip = fallthroughIp;
                    return false;

                case "shld" or "shrd":
                    if (ExecuteDoubleShift(st, m, TryReadOp, WriteOp)) return true;
                    st.Rip = fallthroughIp;
                    return false;

                case "mul":
                {
                    if (!TryReadOp(0, 0, out var src, out uint ds, out bool fk)) return fk;
                    int w = src.Bits;
                    if (w == 8)
                    {
                        var al = st.ReadSlice(_arena, X86InstructionCache.RegSlices["al"]);
                        var prod = _arena.Mul(_arena.ZExt(al, 16), _arena.ZExt(src, 16));
                        st.WriteSlice(_arena, X86InstructionCache.RegSlices["ax"], prod);
                        st.GprDeps[0] |= ds;
                        var hi = _arena.Extract(prod, 8, 8);
                        var nz = _arena.Ne(hi, _arena.Const(0, 8));
                        st.CF = nz; st.OF = nz;
                    }
                    else
                    {
                        var a = _arena.Extract(st.Gprs[0], 0, w);
                        var lo = _arena.Mul(a, src);
                        var hi = _arena.UMulHi(a, src);
                        WriteMulPair(st, w, lo, hi, st.GprDeps[0] | ds);
                        var nz = _arena.Ne(hi, _arena.Const(0, w));
                        st.CF = nz; st.OF = nz;
                    }
                    st.FlagDeps = st.GprDeps[0] | ds;
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "imul":
                {
                    if (ops.Length == 1)
                    {
                        if (!TryReadOp(0, 0, out var src, out uint ds, out bool fk)) return fk;
                        int w = src.Bits;
                        if (w == 8)
                        {
                            var al = st.ReadSlice(_arena, X86InstructionCache.RegSlices["al"]);
                            var prod = _arena.Mul(_arena.SExt(al, 16), _arena.SExt(src, 16));
                            st.WriteSlice(_arena, X86InstructionCache.RegSlices["ax"], prod);
                            st.GprDeps[0] |= ds;
                            var sextLo = _arena.SExt(_arena.Extract(prod, 0, 8), 16);
                            var ov = _arena.Ne(prod, sextLo);
                            st.CF = ov; st.OF = ov;
                        }
                        else
                        {
                            var a = _arena.Extract(st.Gprs[0], 0, w);
                            var lo = _arena.Mul(a, src);
                            var hi = _arena.SMulHi(a, src);
                            WriteMulPair(st, w, lo, hi, st.GprDeps[0] | ds);
                            var expectedHi = _arena.SExt(_arena.Extract(lo, w - 1, 1), w);
                            var ov = _arena.Ne(hi, expectedHi);
                            st.CF = ov; st.OF = ov;
                        }
                        st.FlagDeps = st.GprDeps[0] | ds;
                    }
                    else
                    {
                        if (!TryReadOp(ops.Length == 2 ? 0 : 1, 0, out var a, out uint da, out bool fk0)) return fk0;
                        if (!TryReadOp(ops.Length == 2 ? 1 : 2, a.Bits, out var b, out uint db, out bool fk1)) return fk1;
                        int w = a.Bits;
                        var lo = _arena.Mul(a, b);
                        var hi = _arena.SMulHi(a, b);
                        WriteOp(0, lo, da | db);
                        var expectedHi = _arena.SExt(_arena.Extract(lo, w - 1, 1), w);
                        var ov = _arena.Ne(hi, expectedHi);
                        st.CF = ov; st.OF = ov;
                        st.FlagDeps = da | db;
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "div" or "idiv":
                {
                    if (!TryReadOp(0, 0, out var divisor, out uint dd, out bool fk)) return fk;
                    int w = divisor.Bits;
                    bool signed = m == "idiv";
                    if (w == 8)
                    {
                        var ax = st.ReadSlice(_arena, X86InstructionCache.RegSlices["ax"]);
                        var extDiv = signed ? _arena.SExt(divisor, 16) : _arena.ZExt(divisor, 16);
                        var q = signed ? _arena.SDiv(ax, extDiv, 0) : _arena.UDiv(ax, extDiv, 0);
                        var r = signed ? _arena.SRem(ax, extDiv, 0) : _arena.URem(ax, extDiv, 0);
                        st.WriteSlice(_arena, X86InstructionCache.RegSlices["al"], _arena.Extract(q, 0, 8));
                        st.WriteSlice(_arena, X86InstructionCache.RegSlices["ah"], _arena.Extract(r, 0, 8));
                        st.GprDeps[0] |= dd;
                    }
                    else
                    {
                        var lo = _arena.Extract(st.Gprs[0], 0, w);
                        var hi = _arena.Extract(st.Gprs[2], 0, w);
                        IrExpr dividend = w < 64 ? _arena.Concat(hi, lo) : lo;
                        IrExpr divOp = w < 64 ? (signed ? _arena.SExt(divisor, w * 2) : _arena.ZExt(divisor, w * 2)) : divisor;
                        var q = signed ? _arena.SDiv(dividend, divOp, 0) : _arena.UDiv(dividend, divOp, 0);
                        var r = signed ? _arena.SRem(dividend, divOp, 0) : _arena.URem(dividend, divOp, 0);
                        WriteMulPair(st, w, _arena.Extract(q, 0, w), _arena.Extract(r, 0, w), st.GprDeps[0] | st.GprDeps[2] | dd);
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }

                case var s when s.StartsWith("set", StringComparison.Ordinal) && s.Length > 3:
                {
                    var cond = EvalConditionCode(st, s[3..]);
                    WriteOp(0, _arena.ZExt(cond, 8), st.FlagDeps);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case var cm when cm.StartsWith("cmov", StringComparison.Ordinal):
                {
                    var cond = EvalConditionCode(st, cm[4..]);
                    if (!TryReadOp(0, 0, out var dst, out uint dd, out bool fk0)) return fk0;
                    if (!TryReadOp(1, 0, out var src, out uint ds, out bool fk1)) return fk1;
                    var res = _arena.Select(cond, src, dst);
                    uint deps = cond.IsConst ? (cond.IsOne ? ds : dd) : (dd | ds | st.FlagDeps);
                    WriteOp(0, res, deps);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "rdtsc":
                {
                    st.Gprs[0] = _arena.SymInput($"rdtsc_lo_0x{curIp:X}", 64);
                    st.Gprs[2] = _arena.SymInput($"rdtsc_hi_0x{curIp:X}", 64);
                    st.GprDeps[0] = 0;
                    st.GprDeps[2] = 0;
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "cpuid":
                {
                    st.Gprs[0] = _arena.SymInput($"cpuid_eax_0x{curIp:X}", 64);
                    st.Gprs[3] = _arena.SymInput($"cpuid_ebx_0x{curIp:X}", 64);
                    st.Gprs[1] = _arena.SymInput($"cpuid_ecx_0x{curIp:X}", 64);
                    st.Gprs[2] = _arena.SymInput($"cpuid_edx_0x{curIp:X}", 64);
                    st.GprDeps[0] = st.GprDeps[1] = st.GprDeps[2] = st.GprDeps[3] = 0;
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "lodsb" or "lodsw" or "lodsd" or "lodsq":
                {
                    int w = m[^1] switch { 'b' => 1, 'w' => 2, 'd' => 4, _ => 8 };
                    if (!TryReadMemOrSplit(st.Gprs[6], st.GprDeps[6], w, null, null, out var loaded, out uint ldDeps, out bool fk))
                        return fk;
                    string dstReg = w switch { 1 => "al", 2 => "ax", 4 => "eax", _ => "rax" };
                    st.WriteSlice(_arena, X86InstructionCache.RegSlices[dstReg], loaded);
                    st.GprDeps[0] = w >= 4 ? ldDeps : (st.GprDeps[0] | ldDeps);
                    var step = _arena.Const((ulong)w, 64);
                    st.Gprs[6] = st.DF.ConcreteValue == 0
                        ? _arena.Add(st.Gprs[6], step)
                        : _arena.Sub(st.Gprs[6], step);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "movsb" or "movsw" or "movsq":
                {
                    int w = m[^1] switch { 'b' => 1, 'w' => 2, _ => 8 };
                    ulong count = insn.HasRepPrefix ? (st.Gprs[1].IsConst ? st.Gprs[1].ConcreteValue : 1) : 1;
                    if (insn.HasRepPrefix && !st.Gprs[1].IsConst)
                    {
                        blk.Terminator = new StaticBlockTerminator
                        {
                            Kind = TerminatorKind.Unresolved,
                            UnresolvedReason = $"Symbolic REP {m} count at 0x{curIp:X}",
                            AtVa = curIp
                        };
                        return true;
                    }
                    bool backward = st.DF.IsConst && st.DF.IsOne;
                    for (ulong iter = 0; iter < count && iter < 4096; iter++)
                    {
                        if (!TryReadMemOrSplit(st.Gprs[6], st.GprDeps[6], w, null, null, out var val, out uint mvDeps, out bool fk))
                            return fk;
                        WriteMem(st.Gprs[7], st.GprDeps[7], w, val, mvDeps);
                        var step = _arena.Const((ulong)w, 64);
                        st.Gprs[6] = backward ? _arena.Sub(st.Gprs[6], step) : _arena.Add(st.Gprs[6], step);
                        st.Gprs[7] = backward ? _arena.Sub(st.Gprs[7], step) : _arena.Add(st.Gprs[7], step);
                    }
                    if (insn.HasRepPrefix)
                    {
                        st.Gprs[1] = _arena.Const(0, 64);
                        st.GprDeps[1] = 0;
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "movsd" or "vmovsd":
                {
                    if (ops.Length >= 2)
                    {
                        bool zeroUpper = m == "vmovsd" || ops[1].Type == X86OperandType.Memory;
                        if (ops.Length >= 3)
                        {
                            if (!TryReadScalarSse(1, 64, out var hiSrc, out bool fk1)) return fk1;
                            if (!TryReadScalarSse(2, 64, out var loSrc, out bool fk2)) return fk2;
                            WriteXmm128(0, loSrc, _arena.Const(0, 64));
                        }
                        else if (ops[0].Type == X86OperandType.Memory)
                        {
                            if (!TryReadScalarSse(1, 64, out var s64, out bool fk)) return fk;
                            WriteMemExpr(0, 8, s64);
                        }
                        else
                        {
                            if (!TryReadScalarSse(1, 64, out var s64, out bool fk)) return fk;
                            int dx = GetXmmIdx(0);
                            if (dx >= 0)
                            {
                                st.XmmLo[dx] = s64;
                                if (zeroUpper) st.XmmHi[dx] = _arena.Const(0, 64);
                            }
                        }
                        st.Rip = fallthroughIp;
                        return false;
                    }

                    // 0-operand string movsd (dword copy)
                    int w = 4;
                    ulong count = insn.HasRepPrefix ? (st.Gprs[1].IsConst ? st.Gprs[1].ConcreteValue : 1) : 1;
                    if (insn.HasRepPrefix && !st.Gprs[1].IsConst)
                    {
                        blk.Terminator = new StaticBlockTerminator
                        {
                            Kind = TerminatorKind.Unresolved,
                            UnresolvedReason = $"Symbolic REP {m} count at 0x{curIp:X}",
                            AtVa = curIp
                        };
                        return true;
                    }
                    bool backward = st.DF.IsConst && st.DF.IsOne;
                    for (ulong iter = 0; iter < count && iter < 4096; iter++)
                    {
                        if (!TryReadMemOrSplit(st.Gprs[6], st.GprDeps[6], w, null, null, out var val, out uint mvDeps, out bool fk))
                            return fk;
                        WriteMem(st.Gprs[7], st.GprDeps[7], w, val, mvDeps);
                        var step = _arena.Const((ulong)w, 64);
                        st.Gprs[6] = backward ? _arena.Sub(st.Gprs[6], step) : _arena.Add(st.Gprs[6], step);
                        st.Gprs[7] = backward ? _arena.Sub(st.Gprs[7], step) : _arena.Add(st.Gprs[7], step);
                    }
                    if (insn.HasRepPrefix)
                    {
                        st.Gprs[1] = _arena.Const(0, 64);
                        st.GprDeps[1] = 0;
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "stosb" or "stosw" or "stosd" or "stosq":
                {
                    int w = m[^1] switch { 'b' => 1, 'w' => 2, 'd' => 4, _ => 8 };
                    ulong count = insn.HasRepPrefix ? (st.Gprs[1].IsConst ? st.Gprs[1].ConcreteValue : 1) : 1;
                    bool backward = st.DF.IsConst && st.DF.IsOne;
                    var fillVal = _arena.Extract(st.Gprs[0], 0, w * 8);
                    for (ulong iter = 0; iter < count && iter < 4096; iter++)
                    {
                        WriteMem(st.Gprs[7], st.GprDeps[7], w, fillVal, st.GprDeps[0]);
                        var step = _arena.Const((ulong)w, 64);
                        st.Gprs[7] = backward ? _arena.Sub(st.Gprs[7], step) : _arena.Add(st.Gprs[7], step);
                    }
                    if (insn.HasRepPrefix)
                    {
                        st.Gprs[1] = _arena.Const(0, 64);
                        st.GprDeps[1] = 0;
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "jmp":
                {
                    if (ops.Length > 0 && ops[0].Type == X86OperandType.Immediate)
                    {
                        st.Rip = unchecked((ulong)ops[0].Immediate);
                        st.CheckExternalOnEntry = true;
                        return false;
                    }

                    // Indirect JMP (VM handler dispatch or intra-handler constant jump)
                    if (!TryReadOp(0, 64, out var targetExpr, out uint tDeps, out bool fk))
                        return fk;

                    var simpTarget = SimplifyFast(targetExpr);
                    if (simpTarget.IsConst)
                    {
                        ulong target = simpTarget.ConcreteValue;
                        if (target == SyntheticRetAddr)
                        {
                            st.Rip = SyntheticRetAddr;
                            FinalizeExitBlock(blk, st);
                            return true;
                        }
                        if (st.InHandler && (tDeps & GprDepsMask & ~(1u << 4)) == 0 && (tDeps & (DepFromVmMem | DepFromPeMem)) == 0)
                        {
                            st.Rip = target;
                            st.CheckExternalOnEntry = true;
                            return false;
                        }
                        if ((tDeps & DepFromVmMem) != 0)
                            st.HandlerLoadsVipFromVmMem = true;
                        st.HandlerCtrlMask |= (tDeps & GprDepsMask);
                        st.CheckExternalOnEntry = true;
                        if (_image.TryResolveImportAddress(target, out _) || IsExternalCallTarget(target, out _))
                        {
                            st.Rip = target;
                            return false;
                        }
                        return HandleDispatchTransition(blk, st, target, ref handlerStep);
                    }

                    st.HandlerCtrlMask |= (tDeps & GprDepsMask);
                    if (BranchTargetExtractor.TrySplitControlTargets(_arena, simpTarget, _image, SyntheticRetAddr, 3, out var arms))
                    {
                        ForkSymbolicBranch(blk, st, curIp, arms, directTargetsOverride: true);
                        return true;
                    }

                    if (ContainsDynamicPointerSource(simpTarget) &&
                        TryHandleProtectedExternalCall(blk, st, 0, curIp, $"imp_dyn_{curIp:X}", out bool extTerm))
                    {
                        return extTerm;
                    }

                    if (ContainsDynamicPointerSource(simpTarget) &&
                        !ContainsPeCodeAddress(simpTarget))
                    {
                        EmitDynamicTailExit(blk, st, curIp, $"imp_tail_{curIp:X}");
                        return true;
                    }

                    blk.Terminator = new StaticBlockTerminator
                    {
                        Kind = TerminatorKind.Unresolved,
                        UnresolvedReason = $"Unsplit symbolic jmp {simpTarget} at 0x{curIp:X}",
                        AtVa = curIp
                    };
                    return true;
                }

                case var j when j.StartsWith('j') && j != "jmp":
                {
                    var rawCond = EvalJcc(st, j);
                    var cond = SimplifyFast(rawCond);
                    ulong targetIp = ops.Length > 0 && ops[0].Type == X86OperandType.Immediate
                        ? unchecked((ulong)ops[0].Immediate)
                        : fallthroughIp;

                    if (cond.IsConst)
                    {
                        st.Rip = cond.IsOne ? targetIp : fallthroughIp;
                        return false;
                    }

                    // Non-constant native JCC! Fork both arms cleanly
                    var tState = st.Clone();
                    tState.Rip = targetIp;
                    ApplyConditionTruth(tState, cond, isTrue: true);

                    var fState = st.Clone();
                    fState.Rip = fallthroughIp;
                    ApplyConditionTruth(fState, cond, isTrue: false);

                    int tId, fId;
                    if (!st.InHandler && _handlerProfiles.Count == 0 && st.CallStack.Count == 0 && st.Gprs[4].IsConst &&
                        _image.IsPrimaryCodeAddress(curIp) &&
                        _image.IsPrimaryCodeAddress(targetIp) &&
                        _image.IsPrimaryCodeAddress(fallthroughIp))
                    {
                        ulong rspC = st.Gprs[4].ConcreteValue;
                        var tKey = new ControlCheckpointKey(targetIp, rspC, 0, NativeCheckpointMask, Array.Empty<ulong>());
                        var fKey = new ControlCheckpointKey(fallthroughIp, rspC, 0, NativeCheckpointMask, Array.Empty<ulong>());
                        tId = GetOrCreateNativeEdgeTarget(tKey, targetIp, tState);
                        fId = GetOrCreateNativeEdgeTarget(fKey, fallthroughIp, fState);
                    }
                    else
                    {
                        tId = GetOrCreateBlockForEdge(null, targetIp, tState, forceNewBlock: true, parentBlockId: blk.Id);
                        fId = GetOrCreateBlockForEdge(null, fallthroughIp, fState, forceNewBlock: true, parentBlockId: blk.Id);
                    }

                    blk.Terminator = new StaticBlockTerminator
                    {
                        Kind = TerminatorKind.CondBranch,
                        Condition = cond,
                        TrueBlockId = tId,
                        FalseBlockId = fId,
                        TrueVa = targetIp,
                        FalseVa = fallthroughIp
                    };
                    blk.Successors.Add(tId);
                    if (fId != tId) blk.Successors.Add(fId);
                    return true;
                }

                case "call":
                {
                    ulong? immTarget = ops.Length > 0 && ops[0].Type == X86OperandType.Immediate
                        ? unchecked((ulong)ops[0].Immediate)
                        : null;

                    if (immTarget.HasValue && immTarget.Value != _targetEntryVa && _image.IsExecutableAddress(immTarget.Value) && !IsExternalCallTarget(immTarget.Value, out _))
                    {
                        // Internal call into target function or VM stub: push return address and step into!
                        var newRsp = _arena.Sub(st.Gprs[4], _arena.Const(8, 64));
                        st.Gprs[4] = newRsp;
                        WriteMem(newRsp, st.GprDeps[4], 8, _arena.Const(fallthroughIp, 64), 0);
                        st.CallStack.Push(fallthroughIp);
                        st.Rip = immTarget.Value;
                        return false;
                    }

                    ulong targetVa = immTarget ?? 0;
                    if (!immTarget.HasValue && ops.Length > 0 && ops[0].Type == X86OperandType.Register && ops[0].Reg is { } callReg)
                    {
                        var regTarget = SimplifyFast(st.ReadSlice(_arena, callReg));
                        if (regTarget.IsConst && regTarget.ConcreteValue != _targetEntryVa && _image.IsExecutableAddress(regTarget.ConcreteValue) && !IsExternalCallTarget(regTarget.ConcreteValue, out _))
                        {
                            var newRsp = _arena.Sub(st.Gprs[4], _arena.Const(8, 64));
                            st.Gprs[4] = newRsp;
                            WriteMem(newRsp, st.GprDeps[4], 8, _arena.Const(fallthroughIp, 64), 0);
                            st.CallStack.Push(fallthroughIp);
                            st.Rip = regTarget.ConcreteValue;
                            return false;
                        }
                        if (regTarget.IsConst)
                            targetVa = regTarget.ConcreteValue;
                        else if (regTarget.Op == IrOp.Load && regTarget.A != null && regTarget.A.IsConst)
                            targetVa = regTarget.A.ConcreteValue;
                    }
                    else if (!immTarget.HasValue && ops.Length > 0 && ops[0].Type == X86OperandType.Memory)
                    {
                        var (aExpr, _, _) = EvalAddr(ops[0].Mem);
                        var simpCallAddr = SimplifyFast(aExpr);
                        if (simpCallAddr.IsConst) targetVa = simpCallAddr.ConcreteValue;
                    }

                    string? resolvedName = ResolveCallDisplayName(targetVa);
                    var callStmt = new StaticBlockStatement
                    {
                        Kind = StaticStatementKind.Call,
                        OriginVa = curIp,
                        TargetVa = targetVa,
                        TargetName = resolvedName,
                        IsSyscall = false
                    };
                    foreach (int argReg in new[] { 1, 2, 8, 9 })
                    {
                        callStmt.CallArgs.Add((X86InstructionCache.Gpr64Names[argReg],
                            SimplifyFast(st.Gprs[argReg])));
                    }
                    blk.Statements.Add(callStmt);

                    string shortName = ShortenCalleeName(resolvedName, targetVa);
                    int callSeq = blk.Statements.Count;
                    SymbolizeLocalStackOutArgs(st, st.Gprs[4].IsConst ? st.Gprs[4].ConcreteValue + 0x20 : SyntheticRsp0, shortName, callSeq);
                    ClobberVolatileAbiRegisters(st, shortName, callSeq);
                    st.ExtBytes.Clear();
                    WriteExternalBytes(st, SyntheticRsp0, _arena.Const(SyntheticRetAddr, 64), 8);
                    if (_image.IsNoReturnFunction(targetVa))
                    {
                        FinalizeExitBlock(blk, st);
                        return true;
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "ret" or "retn":
                {
                    var oldRsp = st.Gprs[4];
                    if (!TryReadMemOrSplit(oldRsp, st.GprDeps[4], 8, null, null, out var retTarget, out uint retDeps, out bool fk))
                        return fk;

                    int immBytes = ops.Length > 0 && ops[0].Type == X86OperandType.Immediate ? (int)ops[0].Immediate : 0;
                    st.Gprs[4] = _arena.Add(oldRsp, _arena.Const((ulong)(8 + immBytes), 64));

                    var simpRet = SimplifyFast(retTarget);
                    if (simpRet.IsConst)
                    {
                        ulong target = simpRet.ConcreteValue;
                        if (target == SyntheticRetAddr)
                        {
                            st.Rip = SyntheticRetAddr;
                            FinalizeExitBlock(blk, st);
                            return true;
                        }
                        if (st.CallStack.Count > 0 && st.CallStack.Peek() == target)
                        {
                            st.CallStack.Pop();
                            st.Rip = target;
                            return false;
                        }
                        if (st.InHandler && (retDeps & GprDepsMask & ~(1u << 4)) == 0 && (retDeps & (DepFromVmMem | DepFromPeMem)) == 0)
                        {
                            st.Rip = target;
                            st.CheckExternalOnEntry = true;
                            return false;
                        }
                        if ((retDeps & DepFromVmMem) != 0)
                            st.HandlerLoadsVipFromVmMem = true;
                        st.HandlerCtrlMask |= (retDeps & GprDepsMask);
                        // VMProtect trampoline RET!
                        st.CheckExternalOnEntry = true;
                        if (_image.TryResolveImportAddress(target, out _) || IsExternalCallTarget(target, out _))
                        {
                            st.Rip = target;
                            return false;
                        }
                        return HandleDispatchTransition(blk, st, target, ref handlerStep);
                    }

                    st.HandlerCtrlMask |= (retDeps & GprDepsMask);
                    if (BranchTargetExtractor.TrySplitControlTargets(_arena, simpRet, _image, SyntheticRetAddr, 3, out var arms))
                    {
                        ForkSymbolicBranch(blk, st, curIp, arms, directTargetsOverride: true);
                        return true;
                    }

                    if (ContainsDynamicPointerSource(simpRet) &&
                        TryHandleProtectedExternalCall(blk, st, 0, curIp, $"imp_dyn_{curIp:X}", out bool extTerm))
                    {
                        return extTerm;
                    }

                    if (ContainsDynamicPointerSource(simpRet) &&
                        !ContainsPeCodeAddress(simpRet))
                    {
                        EmitDynamicTailExit(blk, st, curIp, $"imp_tail_{curIp:X}");
                        return true;
                    }

                    blk.Terminator = new StaticBlockTerminator
                    {
                        Kind = TerminatorKind.Unresolved,
                        UnresolvedReason = $"Unsplit symbolic ret {simpRet} at 0x{curIp:X}",
                        AtVa = curIp
                    };
                    return true;
                }

                case "movaps" or "movups" or "movapd" or "movupd" or "movdqa" or "movdqu" or "lddqu" or "movntps" or "movntpd" or "movntdq"
                  or "vmovaps" or "vmovups" or "vmovapd" or "vmovupd" or "vmovdqa" or "vmovdqu":
                {
                    if (!TryReadXmm128(1, out var lo, out var hi, out bool fk)) return fk;
                    WriteXmm128(0, lo, hi);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "movss" or "vmovss":
                {
                    if (ops.Length >= 3)
                    {
                        if (!TryReadXmm128(1, out var dstLo, out _, out bool fk1)) return fk1;
                        if (!TryReadScalarSse(2, 32, out var src32, out bool fk2)) return fk2;
                        IrExpr newLo = _arena.Concat(_arena.Extract(dstLo, 32, 32), src32);
                        WriteXmm128(0, newLo, _arena.Const(0, 64));
                    }
                    else if (ops[0].Type == X86OperandType.Memory)
                    {
                        if (!TryReadScalarSse(1, 32, out var src32, out bool fk)) return fk;
                        WriteMemExpr(0, 4, src32);
                    }
                    else
                    {
                        if (!TryReadScalarSse(1, 32, out var src32, out bool fk)) return fk;
                        int dx = GetXmmIdx(0);
                        if (dx >= 0)
                        {
                            if (ops[1].Type == X86OperandType.Memory)
                            {
                                st.XmmLo[dx] = _arena.ZExt(src32, 64);
                                st.XmmHi[dx] = _arena.Const(0, 64);
                            }
                            else
                            {
                                st.XmmLo[dx] = _arena.Concat(_arena.Extract(st.XmmLo[dx], 32, 32), src32);
                            }
                        }
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "movd" or "vmovd" or "movq" or "vmovq":
                {
                    int w = m.EndsWith('q') ? 64 : 32;
                    int x0 = GetXmmIdx(0);
                    int x1 = GetXmmIdx(1);
                    if (x0 >= 0 && x1 < 0)
                    {
                        if (!TryReadOp(1, w, out var src, out _, out bool fk)) return fk;
                        st.XmmLo[x0] = w == 32 ? _arena.ZExt(src, 64) : src;
                        st.XmmHi[x0] = _arena.Const(0, 64);
                    }
                    else if (x1 >= 0 && x0 < 0)
                    {
                        IrExpr src = w == 32 ? _arena.Extract(st.XmmLo[x1], 0, 32) : st.XmmLo[x1];
                        WriteOp(0, src, 0);
                    }
                    else if (x0 >= 0 && x1 >= 0)
                    {
                        st.XmmLo[x0] = st.XmmLo[x1];
                        st.XmmHi[x0] = _arena.Const(0, 64);
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "movlps" or "movlpd":
                {
                    if (ops[0].Type == X86OperandType.Memory)
                    {
                        if (!TryReadScalarSse(1, 64, out var lo, out bool fk)) return fk;
                        WriteMemExpr(0, 8, lo);
                    }
                    else
                    {
                        if (!TryReadScalarSse(1, 64, out var lo, out bool fk)) return fk;
                        int dx = GetXmmIdx(0);
                        if (dx >= 0) st.XmmLo[dx] = lo;
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "movhps" or "movhpd":
                {
                    if (ops[0].Type == X86OperandType.Memory)
                    {
                        int x1 = GetXmmIdx(1);
                        if (x1 >= 0) WriteMemExpr(0, 8, st.XmmHi[x1]);
                    }
                    else
                    {
                        if (!TryReadMemExpr(1, 8, out var hi, out bool fk)) return fk;
                        int dx = GetXmmIdx(0);
                        if (dx >= 0) st.XmmHi[dx] = hi;
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "movlhps":
                {
                    int dx = GetXmmIdx(0);
                    int sx = GetXmmIdx(1);
                    if (dx >= 0 && sx >= 0)
                        st.XmmHi[dx] = st.XmmLo[sx];
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "movhlps":
                {
                    int dx = GetXmmIdx(0);
                    int sx = GetXmmIdx(1);
                    if (dx >= 0 && sx >= 0)
                        st.XmmLo[dx] = st.XmmHi[sx];
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "xorps" or "xorpd" or "pxor" or "vxorps" or "vxorpd" or "vpxor"
                  or "orps" or "orpd" or "por" or "vorps" or "vorpd" or "vpor"
                  or "andps" or "andpd" or "pand" or "vandps" or "vandpd" or "vpand"
                  or "andnps" or "andnpd" or "pandn" or "vandnps" or "vandnpd" or "vpandn":
                {
                    int lhsIdx = ops.Length >= 3 ? 1 : 0;
                    int rhsIdx = ops.Length >= 3 ? 2 : 1;
                    if (!TryReadXmm128(lhsIdx, out var aLo, out var aHi, out bool fk0)) return fk0;
                    if (!TryReadXmm128(rhsIdx, out var bLo, out var bHi, out bool fk1)) return fk1;

                    IrExpr Combine64(IrExpr x, IrExpr y) => m switch
                    {
                        var k when k.Contains("xor") => _arena.Xor(x, y),
                        var k when k.Contains("andn") => _arena.And(_arena.Not(x), y),
                        var k when k.Contains("and") => _arena.And(x, y),
                        _ => _arena.Or(x, y)
                    };
                    WriteXmm128(0, Combine64(aLo, bLo), Combine64(aHi, bHi));
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "unpcklps" or "vunpcklps":
                {
                    int lhsIdx = ops.Length >= 3 ? 1 : 0;
                    int rhsIdx = ops.Length >= 3 ? 2 : 1;
                    if (!TryReadXmm128(lhsIdx, out var aLo, out _, out bool fk0)) return fk0;
                    if (!TryReadXmm128(rhsIdx, out var bLo, out _, out bool fk1)) return fk1;
                    var a0 = _arena.Extract(aLo, 0, 32);
                    var a1 = _arena.Extract(aLo, 32, 32);
                    var b0 = _arena.Extract(bLo, 0, 32);
                    var b1 = _arena.Extract(bLo, 32, 32);
                    WriteXmm128(0, _arena.Concat(b0, a0), _arena.Concat(b1, a1));
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "unpckhps" or "vunpckhps":
                {
                    int lhsIdx = ops.Length >= 3 ? 1 : 0;
                    int rhsIdx = ops.Length >= 3 ? 2 : 1;
                    if (!TryReadXmm128(lhsIdx, out _, out var aHi, out bool fk0)) return fk0;
                    if (!TryReadXmm128(rhsIdx, out _, out var bHi, out bool fk1)) return fk1;
                    var a2 = _arena.Extract(aHi, 0, 32);
                    var a3 = _arena.Extract(aHi, 32, 32);
                    var b2 = _arena.Extract(bHi, 0, 32);
                    var b3 = _arena.Extract(bHi, 32, 32);
                    WriteXmm128(0, _arena.Concat(b2, a2), _arena.Concat(b3, a3));
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "unpcklpd" or "punpcklqdq" or "vunpcklpd" or "vpunpcklqdq":
                {
                    int lhsIdx = ops.Length >= 3 ? 1 : 0;
                    int rhsIdx = ops.Length >= 3 ? 2 : 1;
                    if (!TryReadXmm128(lhsIdx, out var aLo, out _, out bool fk0)) return fk0;
                    if (!TryReadXmm128(rhsIdx, out var bLo, out _, out bool fk1)) return fk1;
                    WriteXmm128(0, aLo, bLo);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "unpckhpd" or "punpckhqdq" or "vunpckhpd" or "vpunpckhqdq":
                {
                    int lhsIdx = ops.Length >= 3 ? 1 : 0;
                    int rhsIdx = ops.Length >= 3 ? 2 : 1;
                    if (!TryReadXmm128(lhsIdx, out _, out var aHi, out bool fk0)) return fk0;
                    if (!TryReadXmm128(rhsIdx, out _, out var bHi, out bool fk1)) return fk1;
                    WriteXmm128(0, aHi, bHi);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "addss" or "subss" or "mulss" or "divss" or "minss" or "maxss"
                  or "vaddss" or "vsubss" or "vmulss" or "vdivss" or "vminss" or "vmaxss"
                  or "addsd" or "subsd" or "mulsd" or "divsd" or "minsd" or "maxsd"
                  or "vaddsd" or "vsubsd" or "vmulsd" or "vdivsd" or "vminsd" or "vmaxsd":
                {
                    bool isDouble = m.EndsWith("sd", StringComparison.Ordinal);
                    int bits = isDouble ? 64 : 32;
                    int lhsIdx = ops.Length >= 3 ? 1 : 0;
                    int rhsIdx = ops.Length >= 3 ? 2 : 1;
                    if (!TryReadScalarSse(lhsIdx, bits, out var lhsVal, out bool fk0)) return fk0;
                    if (!TryReadScalarSse(rhsIdx, bits, out var rhsVal, out bool fk1)) return fk1;

                    var sLhs = SimplifyFast(lhsVal);
                    var sRhs = SimplifyFast(rhsVal);
                    IrExpr fpRes;
                    if (sLhs.IsConst && sRhs.IsConst)
                    {
                        fpRes = _arena.Const(EvalScalarFpBinOp(m, isDouble, sLhs.ConcreteValue, sRhs.ConcreteValue), bits);
                    }
                    else
                    {
                        fpRes = _arena.Opaque(m, bits, 0, -1, [sLhs, sRhs]);
                    }

                    int dx = GetXmmIdx(0);
                    if (dx >= 0)
                    {
                        st.XmmLo[dx] = isDouble ? fpRes : _arena.Concat(_arena.Extract(st.XmmLo[dx], 32, 32), fpRes);
                        if (ops.Length >= 3) st.XmmHi[dx] = _arena.Const(0, 64);
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "sqrtss" or "sqrtsd" or "vsqrtss" or "vsqrtsd":
                {
                    bool isDouble = m.EndsWith("sd", StringComparison.Ordinal);
                    int bits = isDouble ? 64 : 32;
                    int srcIdx = ops.Length >= 3 ? 2 : 1;
                    if (!TryReadScalarSse(srcIdx, bits, out var srcVal, out bool fk)) return fk;
                    var sSrc = SimplifyFast(srcVal);
                    IrExpr fpRes = sSrc.IsConst
                        ? _arena.Const(isDouble
                            ? (ulong)BitConverter.DoubleToInt64Bits(Math.Sqrt(BitConverter.Int64BitsToDouble(unchecked((long)sSrc.ConcreteValue))))
                            : unchecked((uint)BitConverter.SingleToInt32Bits(MathF.Sqrt(BitConverter.Int32BitsToSingle(unchecked((int)sSrc.ConcreteValue))))), bits)
                        : _arena.Opaque(m, bits, 0, -1, [sSrc]);
                    int dx = GetXmmIdx(0);
                    if (dx >= 0)
                        st.XmmLo[dx] = isDouble ? fpRes : _arena.Concat(_arena.Extract(st.XmmLo[dx], 32, 32), fpRes);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "cvtsi2ss" or "cvtsi2sd" or "vcvtsi2ss" or "vcvtsi2sd":
                {
                    bool isDouble = m.EndsWith("sd", StringComparison.Ordinal);
                    int outBits = isDouble ? 64 : 32;
                    int srcIdx = ops.Length >= 3 ? 2 : 1;
                    if (!TryReadOp(srcIdx, 0, out var srcInt, out _, out bool fk)) return fk;
                    var sInt = SimplifyFast(srcInt);
                    IrExpr fpRes;
                    if (sInt.IsConst)
                    {
                        long sv = sInt.Bits == 32 ? unchecked((int)sInt.ConcreteValue) : unchecked((long)sInt.ConcreteValue);
                        fpRes = isDouble
                            ? _arena.Const(unchecked((ulong)BitConverter.DoubleToInt64Bits((double)sv)), 64)
                            : _arena.Const(unchecked((uint)BitConverter.SingleToInt32Bits((float)sv)), 32);
                    }
                    else
                    {
                        fpRes = _arena.Opaque(m, outBits, 0, -1, [sInt]);
                    }
                    int dx = GetXmmIdx(0);
                    if (dx >= 0)
                    {
                        st.XmmLo[dx] = isDouble ? fpRes : _arena.Concat(_arena.Extract(st.XmmLo[dx], 32, 32), fpRes);
                        if (ops.Length >= 3) st.XmmHi[dx] = _arena.Const(0, 64);
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "cvtss2si" or "cvttss2si" or "cvtsd2si" or "cvttsd2si"
                  or "vcvtss2si" or "vcvttss2si" or "vcvtsd2si" or "vcvttsd2si":
                {
                    bool fromDouble = m.Contains("sd", StringComparison.Ordinal);
                    int inBits = fromDouble ? 64 : 32;
                    int dstBits = Math.Max(32, ops[0].ByteSize * 8);
                    if (!TryReadScalarSse(1, inBits, out var srcFp, out bool fk)) return fk;
                    var sFp = SimplifyFast(srcFp);
                    IrExpr intRes;
                    if (sFp.IsConst)
                    {
                        double dv = fromDouble
                            ? BitConverter.Int64BitsToDouble(unchecked((long)sFp.ConcreteValue))
                            : BitConverter.Int32BitsToSingle(unchecked((int)sFp.ConcreteValue));
                        double rounded = m.Contains("tt", StringComparison.Ordinal) ? Math.Truncate(dv) : Math.Round(dv, MidpointRounding.ToEven);
                        ulong bitsOut = dstBits == 32 ? unchecked((ulong)(uint)(int)rounded) : unchecked((ulong)(long)rounded);
                        intRes = _arena.Const(bitsOut, dstBits);
                    }
                    else
                    {
                        intRes = _arena.Opaque(m, dstBits, 0, -1, [sFp]);
                    }
                    WriteOp(0, intRes, 0);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "cvtss2sd" or "cvtsd2ss" or "vcvtss2sd" or "vcvtsd2ss":
                {
                    bool toDouble = m.EndsWith("sd", StringComparison.Ordinal);
                    int inBits = toDouble ? 32 : 64;
                    int outBits = toDouble ? 64 : 32;
                    int srcIdx = ops.Length >= 3 ? 2 : 1;
                    if (!TryReadScalarSse(srcIdx, inBits, out var srcFp, out bool fk)) return fk;
                    var sFp = SimplifyFast(srcFp);
                    IrExpr fpRes;
                    if (sFp.IsConst)
                    {
                        fpRes = toDouble
                            ? _arena.Const(unchecked((ulong)BitConverter.DoubleToInt64Bits((double)BitConverter.Int32BitsToSingle(unchecked((int)sFp.ConcreteValue)))), 64)
                            : _arena.Const(unchecked((uint)BitConverter.SingleToInt32Bits((float)BitConverter.Int64BitsToDouble(unchecked((long)sFp.ConcreteValue)))), 32);
                    }
                    else
                    {
                        fpRes = _arena.Opaque(m, outBits, 0, -1, [sFp]);
                    }
                    int dx = GetXmmIdx(0);
                    if (dx >= 0)
                        st.XmmLo[dx] = toDouble ? fpRes : _arena.Concat(_arena.Extract(st.XmmLo[dx], 32, 32), fpRes);
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "ucomiss" or "comiss" or "ucomisd" or "comisd"
                  or "vucomiss" or "vcomiss" or "vucomisd" or "vcomisd":
                {
                    bool isDouble = m.EndsWith("sd", StringComparison.Ordinal);
                    int bits = isDouble ? 64 : 32;
                    if (!TryReadScalarSse(0, bits, out var aFp, out bool fk0)) return fk0;
                    if (!TryReadScalarSse(1, bits, out var bFp, out bool fk1)) return fk1;
                    var sA = SimplifyFast(aFp);
                    var sB = SimplifyFast(bFp);
                    st.OF = _arena.Const(0, 1);
                    st.SF = _arena.Const(0, 1);
                    st.AF = _arena.Const(0, 1);
                    if (sA.IsConst && sB.IsConst)
                    {
                        double da = isDouble ? BitConverter.Int64BitsToDouble(unchecked((long)sA.ConcreteValue)) : BitConverter.Int32BitsToSingle(unchecked((int)sA.ConcreteValue));
                        double db = isDouble ? BitConverter.Int64BitsToDouble(unchecked((long)sB.ConcreteValue)) : BitConverter.Int32BitsToSingle(unchecked((int)sB.ConcreteValue));
                        bool unordered = double.IsNaN(da) || double.IsNaN(db);
                        st.ZF = _arena.Const((unordered || da == db) ? 1UL : 0UL, 1);
                        st.PF = _arena.Const(unordered ? 1UL : 0UL, 1);
                        st.CF = _arena.Const((unordered || da < db) ? 1UL : 0UL, 1);
                        st.FlagDeps = 0;
                    }
                    else
                    {
                        st.ZF = _arena.Opaque($"{m}_zf", 1, 0, -1, [sA, sB]);
                        st.PF = _arena.Opaque($"{m}_pf", 1, 0, -1, [sA, sB]);
                        st.CF = _arena.Opaque($"{m}_cf", 1, 0, -1, [sA, sB]);
                        st.FlagDeps = 0;
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "pshufd" or "cvtdq2ps" or "cvtps2dq" or "cvttps2dq" or "shufps" or "addps" or "subps" or "mulps" or "divps"
                  or "vpshufd" or "vcvtdq2ps" or "vcvtps2dq" or "vcvttps2dq" or "vshufps" or "vaddps" or "vsubps" or "vmulps" or "vdivps":
                {
                    int x0 = GetXmmIdx(0);
                    if (x0 >= 0)
                    {
                        st.XmmLo[x0] = _arena.Opaque($"{m}_lo", 64, 0, -1, [st.XmmLo[x0]]);
                        st.XmmHi[x0] = _arena.Opaque($"{m}_hi", 64, 0, -1, [st.XmmHi[x0]]);
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "cmpxchg":
                {
                    if (!TryReadOp(0, 0, out var dst, out uint dd, out bool fk0)) return fk0;
                    if (!TryReadOp(1, 0, out var src, out uint ds, out bool fk1)) return fk1;
                    int w = dst.Bits;
                    var acc = _arena.Extract(st.Gprs[0], 0, w);
                    var eq = _arena.Eq(acc, dst);
                    st.ZF = eq;
                    SetSubFlags(st, acc, dst, _arena.Sub(acc, dst));
                    st.ZF = eq;
                    st.FlagDeps = dd | st.GprDeps[0];
                    WriteOp(0, _arena.Select(eq, src, dst), dd | ds);
                    st.WriteSlice(_arena, X86InstructionCache.RegSlices[w switch { 8 => "al", 16 => "ax", 32 => "eax", _ => "rax" }],
                        _arena.Select(eq, acc, dst));
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "tzcnt" or "lzcnt":
                {
                    if (!TryReadOp(1, 0, out var src, out uint ds, out bool fk)) return fk;
                    var res = m == "tzcnt" ? _arena.Bsf(src) : _arena.Opaque(m, src.Bits, 0, -1, [src]);
                    WriteOp(0, res, ds);
                    st.ZF = _arena.Eq(res, _arena.Const(0, src.Bits));
                    st.CF = _arena.Eq(src, _arena.Const(0, src.Bits));
                    st.FlagDeps = ds;
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "stmxcsr" or "ldmxcsr" or "vzeroupper" or "vzeroall" or "xgetbv"
                  or "prefetch" or "prefetcht0" or "prefetcht1" or "prefetcht2" or "prefetchnta" or "prefetchw"
                  or "clflush" or "clflushopt":
                {
                    if (m == "stmxcsr" && ops.Length > 0 && ops[0].Type == X86OperandType.Memory)
                        WriteMemExpr(0, 4, _arena.Const(0x1F80, 32));
                    else if (m == "xgetbv")
                    {
                        st.Gprs[0] = _arena.Opaque("xgetbv_eax", 64, 0, -1);
                        st.Gprs[2] = _arena.Opaque("xgetbv_edx", 64, 0, -1);
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }

                case "int3" or "ud2":
                {
                    FinalizeExitBlock(blk, st);
                    return true;
                }

                default:
                {
                    if (m.StartsWith('j') || m.StartsWith("loop", StringComparison.Ordinal) ||
                        m is "call" or "ret" or "retn" or "retf" or "iret" or "iretd" or "iretq" or "syscall" or "sysenter" or "int" or "into")
                    {
                        blk.Terminator = new StaticBlockTerminator
                        {
                            Kind = TerminatorKind.Unresolved,
                            UnresolvedReason = $"Unsupported control-flow mnemonic '{m}' at 0x{curIp:X}",
                            AtVa = curIp
                        };
                        return true;
                    }

                    // Safe over-approximation for unrecognized non-control-flow instruction:
                    // symbolize destination operand and continue cleanly.
                    if (ops.Length > 0)
                    {
                        int x0 = GetXmmIdx(0);
                        if (x0 >= 0)
                        {
                            st.XmmLo[x0] = _arena.Opaque($"{m}_lo", 64, 0, -1, [st.XmmLo[x0]]);
                            st.XmmHi[x0] = _arena.Opaque($"{m}_hi", 64, 0, -1, [st.XmmHi[x0]]);
                        }
                        else if (ops[0].Type == X86OperandType.Register && ops[0].Reg is { IsGpr: true } reg0 && reg0.BaseIdx != 4)
                        {
                            int bits = Math.Max(8, reg0.BitWidth);
                            WriteOp(0, _arena.Opaque(m, bits, 0, -1, [st.ReadSlice(_arena, reg0)]), 0);
                        }
                        else if (ops[0].Type == X86OperandType.Memory)
                        {
                            int sz = Math.Clamp(ops[0].ByteSize, 1, 8);
                            WriteMemExpr(0, sz, _arena.Opaque(m, sz * 8, 0, -1, [_arena.Const(curIp, 64)]));
                        }
                    }
                    st.Rip = fallthroughIp;
                    return false;
                }
            }
        }

        private bool HandleExternalImportCall(StaticBasicBlock blk, ExecState st, ulong importVa, string importName)
        {
            var callStmt = new StaticBlockStatement
            {
                Kind = StaticStatementKind.Call,
                OriginVa = importVa,
                TargetVa = importVa,
                TargetName = importName,
                IsSyscall = false
            };
            foreach (int argReg in new[] { 1, 2, 8, 9 })
            {
                callStmt.CallArgs.Add((X86InstructionCache.Gpr64Names[argReg],
                    SimplifyFast(st.Gprs[argReg])));
            }
            blk.Statements.Add(callStmt);

            if (!st.Gprs[4].IsConst)
            {
                blk.Terminator = new StaticBlockTerminator
                {
                    Kind = TerminatorKind.Unresolved,
                    UnresolvedReason = $"Non-constant RSP on import call {importName}",
                    AtVa = importVa
                };
                return true;
            }

            ulong rspVal = st.Gprs[4].ConcreteValue;
            IrExpr retExpr = IsVmFrameAddr(rspVal)
                ? ReadVmBytes(st, rspVal, 8)
                : ReadExternalBytes(st, rspVal, 8, null);
            st.Gprs[4] = _arena.Add(st.Gprs[4], _arena.Const(8, 64));

            string shortName = ShortenCalleeName(importName, importVa);
            int callSeq = blk.Statements.Count;

            SymbolizeLocalStackOutArgs(st, rspVal + 0x20, shortName, callSeq);
            ClobberVolatileAbiRegisters(st, shortName, callSeq);
            st.ExtBytes.Clear();
            WriteExternalBytes(st, SyntheticRsp0, _arena.Const(SyntheticRetAddr, 64), 8);
            st.InHandler = false;
            st.HandlerEntryRip = 0;

            if (_image.IsNoReturnFunction(importVa))
            {
                FinalizeExitBlock(blk, st);
                return true;
            }

            var simpRet = SimplifyFast(retExpr);
            if (!simpRet.IsConst)
            {
                blk.Terminator = new StaticBlockTerminator
                {
                    Kind = TerminatorKind.Unresolved,
                    UnresolvedReason = $"Symbolic return address after import {importName}: {simpRet}",
                    AtVa = importVa
                };
                return true;
            }

            ulong retVa = simpRet.ConcreteValue;
            if (st.CallStack.Count > 0 && st.CallStack.Peek() == retVa)
                st.CallStack.Pop();

            if (retVa == SyntheticRetAddr)
            {
                st.Rip = SyntheticRetAddr;
                FinalizeExitBlock(blk, st);
                return true;
            }

            st.Rip = retVa;
            return false;
        }

        private bool TryHandleProtectedExternalCall(
            StaticBasicBlock blk,
            ExecState st,
            ulong callTargetVa,
            ulong originVa,
            string calleeName,
            out bool terminated)
        {
            terminated = false;
            if (!st.Gprs[4].IsConst)
                return false;

            ulong rspVal = st.Gprs[4].ConcreteValue;
            IrExpr retExpr = IsVmFrameAddr(rspVal)
                ? ReadVmBytes(st, rspVal, 8)
                : ReadExternalBytes(st, rspVal, 8, null);
            var simpRet = SimplifyFast(retExpr);
            if (!simpRet.IsConst)
                return false;

            ulong retVa = simpRet.ConcreteValue;
            if (retVa != SyntheticRetAddr && !_image.IsExecutableAddress(retVa))
                return false;

            terminated = HandleExternalImportCall(blk, st, callTargetVa != 0 ? callTargetVa : originVa, calleeName);
            return true;
        }

        private static bool ContainsDynamicPointerSource(IrExpr root)
        {
            var stack = new Stack<IrExpr>();
            var visited = new HashSet<int>();
            stack.Push(root);
            while (stack.Count > 0 && visited.Count < 256)
            {
                var cur = stack.Pop();
                if (!visited.Add(cur.Id))
                    continue;
                if (cur.Op is IrOp.Load or IrOp.CallResult or IrOp.Opaque or IrOp.SymReg)
                    return true;
                if (cur.A != null) stack.Push(cur.A);
                if (cur.B != null) stack.Push(cur.B);
                if (cur.C != null) stack.Push(cur.C);
            }
            return false;
        }

        private bool ContainsPeCodeAddress(IrExpr root)
        {
            var stack = new Stack<IrExpr>();
            var visited = new HashSet<int>();
            stack.Push(root);
            while (stack.Count > 0 && visited.Count < 256)
            {
                var cur = stack.Pop();
                if (!visited.Add(cur.Id))
                    continue;
                if (cur.Op == IrOp.Const && _image.IsExecutableAddress(cur.ConcreteValue))
                    return true;
                if (cur.A != null) stack.Push(cur.A);
                if (cur.B != null) stack.Push(cur.B);
                if (cur.C != null) stack.Push(cur.C);
            }
            return false;
        }

        private void EmitDynamicTailExit(StaticBasicBlock blk, ExecState st, ulong originVa, string name)
        {
            var callStmt = new StaticBlockStatement
            {
                Kind = StaticStatementKind.Call,
                OriginVa = originVa,
                TargetVa = originVa,
                TargetName = name,
                IsSyscall = false
            };
            foreach (int argReg in new[] { 1, 2, 8, 9 })
                callStmt.CallArgs.Add((X86InstructionCache.Gpr64Names[argReg], SimplifyFast(st.Gprs[argReg])));
            blk.Statements.Add(callStmt);
            FinalizeExitBlock(blk, st);
        }

        private static string ShortenCalleeName(string? name, ulong targetVa)
        {
            if (string.IsNullOrWhiteSpace(name))
                return $"sub_{targetVa:X}";
            int bangIdx = name.IndexOf('!');
            return bangIdx >= 0 && bangIdx + 1 < name.Length
                ? name[(bangIdx + 1)..]
                : name;
        }

        private void ClobberVolatileAbiRegisters(ExecState st, string shortName, int callSeq)
        {
            foreach (int vReg in new[] { 0, 1, 2, 8, 9, 10, 11 })
            {
                string symName = vReg == 0
                    ? $"ret_{shortName}_{callSeq}"
                    : $"call_{shortName}_{X86InstructionCache.Gpr64Names[vReg]}_{callSeq}";
                st.Gprs[vReg] = _arena.SymInput(symName, 64);
                st.GprDeps[vReg] = 0;
            }
            for (int vx = 0; vx < 6; vx++)
            {
                st.XmmLo[vx] = _arena.SymInput($"call_{shortName}_xmm{vx}_lo_{callSeq}", 64);
                st.XmmHi[vx] = _arena.SymInput($"call_{shortName}_xmm{vx}_hi_{callSeq}", 64);
            }
        }

        private void SymbolizeLocalStackOutArgs(ExecState st, ulong minLocalAddr, string shortName, int callSeq)
        {
            void SymbolizePtr(ulong ptrAddr)
            {
                if (ptrAddr >= minLocalAddr && ptrAddr + 8 <= SyntheticRsp0 && IsVmFrameAddr(ptrAddr))
                {
                    WriteVmBytes(st, ptrAddr, _arena.SymInput($"out_{shortName}_{ptrAddr:X}_{callSeq}", 64), 8);
                }
            }

            foreach (int argReg in new[] { 1, 2, 8, 9 })
            {
                if (st.Gprs[argReg].IsConst)
                    SymbolizePtr(st.Gprs[argReg].ConcreteValue);
            }

            if (st.Gprs[4].IsConst)
            {
                ulong curRsp = st.Gprs[4].ConcreteValue;
                foreach (ulong off in new ulong[] { 0x20, 0x28 })
                {
                    ulong slotAddr = curRsp + off;
                    if (IsVmFrameAddr(slotAddr))
                    {
                        var val = ReadVmBytes(st, slotAddr, 8);
                        if (val.IsConst)
                            SymbolizePtr(val.ConcreteValue);
                    }
                }
            }
        }

        private static ulong EvalScalarFpBinOp(string m, bool isDouble, ulong lhsBits, ulong rhsBits)
        {
            if (isDouble)
            {
                double a = BitConverter.Int64BitsToDouble(unchecked((long)lhsBits));
                double b = BitConverter.Int64BitsToDouble(unchecked((long)rhsBits));
                double r = m switch
                {
                    "addsd" or "vaddsd" => a + b,
                    "subsd" or "vsubsd" => a - b,
                    "mulsd" or "vmulsd" => a * b,
                    "divsd" or "vdivsd" => a / b,
                    "minsd" or "vminsd" => Math.Min(a, b),
                    _ => Math.Max(a, b)
                };
                return unchecked((ulong)BitConverter.DoubleToInt64Bits(r));
            }
            else
            {
                float a = BitConverter.Int32BitsToSingle(unchecked((int)lhsBits));
                float b = BitConverter.Int32BitsToSingle(unchecked((int)rhsBits));
                float r = m switch
                {
                    "addss" or "vaddss" => a + b,
                    "subss" or "vsubss" => a - b,
                    "mulss" or "vmulss" => a * b,
                    "divss" or "vdivss" => a / b,
                    "minss" or "vminss" => MathF.Min(a, b),
                    _ => MathF.Max(a, b)
                };
                return unchecked((uint)BitConverter.SingleToInt32Bits(r));
            }
        }

        private void CaptureHandlerEntrySnapshot(ExecState st, ulong rip)
        {
            st.InHandler = true;
            st.HandlerEntryRip = rip;
            st.HandlerFetchesBytecode = false;
            st.HandlerLoadsVipFromVmMem = false;
            st.FirstBytecodeVa = 0;
            st.HandlerCtrlMask = 0;
            st.HandlerVspCandidate = 0;
            st.HandlerEntryRsp = st.Gprs[4].IsConst ? st.Gprs[4].ConcreteValue : 0;
            st.HandlerEntryVsp = ResolveCurrentVsp(st);
            st.FlagDeps = 0;
            st.ScratchStackDeps.Clear();
            RefreshEntrySnapshotConcreteValues(st);
        }

        private static void RefreshEntrySnapshotConcreteValues(ExecState st)
        {
            uint cm = 0;
            for (int r = 0; r < 16; r++)
            {
                st.GprDeps[r] = 1u << r;
                if (st.Gprs[r].IsConst)
                {
                    cm |= 1u << r;
                    st.HandlerEntryConcreteGprs[r] = st.Gprs[r].ConcreteValue;
                }
                else
                {
                    st.HandlerEntryConcreteGprs[r] = 0;
                }
            }
            st.HandlerEntryConcreteMask = cm;
        }

        private bool HandleDispatchTransition(StaticBasicBlock blk, ExecState st, ulong nextHandlerRip, ref int handlerStep)
        {
            // Finish profiling the handler we just left, and retroactively register its entry checkpoint on visit 1
            if (st.InHandler && st.HandlerEntryRip != 0)
            {
                if (!_handlerProfiles.TryGetValue(st.HandlerEntryRip, out var prof))
                {
                    prof = new HandlerProfile { HandlerRip = st.HandlerEntryRip };
                    _handlerProfiles[st.HandlerEntryRip] = prof;
                }
                prof.ControlMask |= (st.HandlerCtrlMask & GprDepsMask & ~(1u << 4));
                if (st.HandlerFetchesBytecode)
                    prof.FetchesBytecode = true;
                if (st.HandlerLoadsVipFromVmMem && !prof.LoadsVipFromVmMem)
                {
                    prof.LoadsVipFromVmMem = true;
                    foreach (var kv in _activeCheckpoints.Where(x => x.Key.HandlerRip == st.HandlerEntryRip).ToList())
                        _activeCheckpoints.Remove(kv.Key);
                }

                if (prof.FetchesBytecode && !prof.LoadsVipFromVmMem && prof.ControlMask != 0)
                {
                    var finishedKey = BuildControlCheckpointFromSnapshot(
                        st.HandlerEntryRip,
                        st.HandlerEntryRsp,
                        st.HandlerEntryVsp,
                        prof.ControlMask,
                        st.HandlerEntryConcreteMask,
                        st.HandlerEntryConcreteGprs);

                    if (finishedKey.MaskedRegValues.Length > 0 &&
                        !_checkpointToBlockId.ContainsKey(finishedKey) &&
                        !_mandatorySplitPoints.Contains(finishedKey))
                    {
                        RegisterActiveCheckpoint(finishedKey, blk.Id, handlerStep, overwrite: false);
                    }
                }
            }

            st.Rip = nextHandlerRip;
            blk.HandlersExecuted++;
            _totalHandlers++;
            handlerStep++;

            if (nextHandlerRip == SyntheticRetAddr)
            {
                FinalizeExitBlock(blk, st);
                return true;
            }

            // Reset per-handler provenance and snapshot concrete entry control registers for the new handler
            CaptureHandlerEntrySnapshot(st, nextHandlerRip);

            // If we have already profiled this handler RIP, we can check/split at its exact ControlCheckpointKey right now!
            if (_handlerProfiles.TryGetValue(nextHandlerRip, out var knownProf) &&
                knownProf.FetchesBytecode &&
                !knownProf.LoadsVipFromVmMem &&
                knownProf.ControlMask != 0)
            {
                var key = BuildControlCheckpoint(nextHandlerRip, st, knownProf.ControlMask);
                if (key.MaskedRegValues.Length > 0 &&
                    TryMergeOrSplitAtCheckpoint(blk, st, key, nextHandlerRip, handlerStep))
                {
                    return true;
                }
            }

            return false;
        }

        private bool TryMergeOrSplitAtCheckpoint(
            StaticBasicBlock blk,
            ExecState st,
            ControlCheckpointKey key,
            ulong targetRip,
            int handlerStep)
        {
            // Case 1: Known block start or mandatory split point -> terminate this block and jump!
            if (_checkpointToBlockId.ContainsKey(key) || _mandatorySplitPoints.Contains(key))
            {
                int targetId = GetOrCreateBlockForEdge(key, targetRip, st);
                blk.Terminator = new StaticBlockTerminator
                {
                    Kind = TerminatorKind.Jump,
                    TargetBlockId = targetId,
                    TargetVa = targetRip
                };
                blk.Successors.Add(targetId);
                return true;
            }

            // Case 2: Checkpoint was previously seen in the middle of a live block -> split on the fly!
            if (_activeCheckpoints.TryGetValue(key, out var owner))
            {
                if (_deadBlocks.Contains(owner.BlockId))
                {
                    RegisterActiveCheckpoint(key, blk.Id, handlerStep, overwrite: true);
                }
                else
                {
                    _mandatorySplitPoints.Add(key);
                    int splitBlockId = GetOrCreateBlockForEdge(key, targetRip, st);

                    blk.Terminator = new StaticBlockTerminator
                    {
                        Kind = TerminatorKind.Jump,
                        TargetBlockId = splitBlockId,
                        TargetVa = targetRip
                    };
                    blk.Successors.Add(splitBlockId);

                    // Re-run owner block so it terminates cleanly at `key` and jumps to `splitBlockId`
                    Enqueue(owner.BlockId);
                    return true;
                }
            }

            // Case 3: Record this checkpoint inside the current block
            RegisterActiveCheckpoint(key, blk.Id, handlerStep, overwrite: true);
            return false;
        }

        private int GetOrCreateNativeEdgeTarget(ControlCheckpointKey key, ulong targetVa, ExecState edgeState)
        {
            if (!_checkpointToBlockId.ContainsKey(key) &&
                _activeCheckpoints.TryGetValue(key, out var owner) &&
                !_deadBlocks.Contains(owner.BlockId))
            {
                _mandatorySplitPoints.Add(key);
                int splitId = GetOrCreateBlockForEdge(key, targetVa, edgeState, forceNewBlock: false);
                Enqueue(owner.BlockId);
                return splitId;
            }
            return GetOrCreateBlockForEdge(key, targetVa, edgeState, forceNewBlock: false);
        }

        private static ControlCheckpointKey BuildControlCheckpoint(ulong handlerRip, ExecState st, uint ctrlMask)
        {
            // Exclude RSP (bit 4) from MaskedRegValues since ConcreteRsp is an explicit field
            uint filteredMask = ctrlMask & ~(1u << 4);
            var vals = new List<ulong>(8);
            uint actualMask = 0;
            for (int r = 0; r < 16; r++)
            {
                if ((filteredMask & (1u << r)) != 0 && st.Gprs[r].IsConst)
                {
                    actualMask |= 1u << r;
                    vals.Add(st.Gprs[r].ConcreteValue);
                }
            }
            ulong rspVal = st.Gprs[4].IsConst ? st.Gprs[4].ConcreteValue : 0;
            return new ControlCheckpointKey(handlerRip, rspVal, ResolveCurrentVsp(st), actualMask, vals.ToArray());
        }

        private static ControlCheckpointKey BuildControlCheckpointFromSnapshot(
            ulong handlerRip,
            ulong rspVal,
            ulong vspVal,
            uint ctrlMask,
            uint concreteMask,
            ulong[] concreteGprs)
        {
            uint filteredMask = ctrlMask & concreteMask & ~(1u << 4);
            var vals = new List<ulong>(8);
            uint actualMask = 0;
            for (int r = 0; r < 16; r++)
            {
                if ((filteredMask & (1u << r)) != 0)
                {
                    actualMask |= 1u << r;
                    vals.Add(concreteGprs[r]);
                }
            }
            return new ControlCheckpointKey(handlerRip, rspVal, vspVal, actualMask, vals.ToArray());
        }

        private void ForkSymbolicBranch(
            StaticBasicBlock blk,
            ExecState preState,
            ulong branchAtIp,
            List<TargetArm> arms,
            bool directTargetsOverride = false,
            DecodedMemOperand? splitMem = null)
        {
            void ForceSplitRegIfSymbolic(ExecState armState, ulong armAddr)
            {
                if (!directTargetsOverride && splitMem is { Base: { IsGpr: true } baseReg, Index: null } sm &&
                    !armState.Gprs[baseReg.BaseIdx].IsConst)
                {
                    armState.Gprs[baseReg.BaseIdx] = _arena.Const(unchecked(armAddr - (ulong)sm.Displacement), 64);
                }
            }

            if (arms.Count == 2)
            {
                // Keep arm 0 as True and arm 1 as False
                var tState = preState.Clone();
                tState.Rip = directTargetsOverride ? arms[0].ConcreteValue : branchAtIp;
                tState.CheckExternalOnEntry = directTargetsOverride;
                ApplyArmDecisions(tState, arms[0]);
                ForceSplitRegIfSymbolic(tState, arms[0].ConcreteValue);

                var fState = preState.Clone();
                fState.Rip = directTargetsOverride ? arms[1].ConcreteValue : branchAtIp;
                fState.CheckExternalOnEntry = directTargetsOverride;
                ApplyArmDecisions(fState, arms[1]);
                ForceSplitRegIfSymbolic(fState, arms[1].ConcreteValue);

                int tId = GetOrCreateBlockForEdge(null, tState.Rip, tState, forceNewBlock: true, parentBlockId: blk.Id);
                int fId = GetOrCreateBlockForEdge(null, fState.Rip, fState, forceNewBlock: true, parentBlockId: blk.Id);

                blk.Terminator = new StaticBlockTerminator
                {
                    Kind = TerminatorKind.CondBranch,
                    Condition = SimplifyFast(arms[0].Guard),
                    TrueBlockId = tId,
                    FalseBlockId = fId,
                    TrueVa = arms[0].ConcreteValue,
                    FalseVa = arms[1].ConcreteValue
                };
                blk.Successors.Add(tId);
                if (fId != tId) blk.Successors.Add(fId);
                return;
            }

            var multiTerm = new StaticBlockTerminator { Kind = TerminatorKind.MultiBranch };
            foreach (var arm in arms)
            {
                var aState = preState.Clone();
                aState.Rip = directTargetsOverride ? arm.ConcreteValue : branchAtIp;
                aState.CheckExternalOnEntry = directTargetsOverride;
                ApplyArmDecisions(aState, arm);
                ForceSplitRegIfSymbolic(aState, arm.ConcreteValue);
                int aId = GetOrCreateBlockForEdge(null, aState.Rip, aState, forceNewBlock: true, parentBlockId: blk.Id);
                multiTerm.MultiArms.Add((SimplifyFast(arm.Guard), aId, arm.ConcreteValue));
                if (!blk.Successors.Contains(aId))
                    blk.Successors.Add(aId);
            }
            blk.Terminator = multiTerm;
        }

        private void ApplyArmDecisions(ExecState st, TargetArm arm)
        {
            if (arm.DecisionSubs.Count == 0)
            {
                if (arm.Guard.Bits == 1 && arm.Guard.HasSymbolicInput)
                    ApplyConditionTruth(st, arm.Guard, isTrue: true);
                return;
            }

            var expanded = new Dictionary<int, IrExpr>(arm.DecisionSubs);
            foreach (var kv in arm.DecisionSubs)
            {
                if (FindOrIgnore(kv.Key) is { } origNode)
                {
                    var simpKey = SimplifyFast(origNode);
                    if (simpKey.Id != kv.Key && simpKey.Bits == kv.Value.Bits)
                        expanded.TryAdd(simpKey.Id, kv.Value);
                    if (origNode.Bits == 1 && origNode.Op == IrOp.Not && origNode.A != null)
                        expanded.TryAdd(origNode.A.Id, _arena.Const(kv.Value.IsOne ? 0UL : 1UL, 1));
                    if (simpKey.Bits == 1 && simpKey.Op == IrOp.Not && simpKey.A != null)
                        expanded.TryAdd(simpKey.A.Id, _arena.Const(kv.Value.IsOne ? 0UL : 1UL, 1));
                }
            }

            SubstituteAcrossState(st, expanded);

            IrExpr? FindOrIgnore(int id)
            {
                return id > 0 && id <= _arena.AllNodes.Count ? _arena.AllNodes[id - 1] : null;
            }
        }

        private void ApplyConditionTruth(ExecState st, IrExpr cond, bool isTrue)
        {
            var subs = new Dictionary<int, IrExpr>();
            var cVal = _arena.Const(isTrue ? 1UL : 0UL, 1);
            subs[cond.Id] = cVal;
            if (cond.Op == IrOp.Not && cond.A != null)
                subs[cond.A.Id] = _arena.Const(isTrue ? 0UL : 1UL, 1);
            SubstituteAcrossState(st, subs);
        }

        private void SubstituteAcrossState(ExecState st, Dictionary<int, IrExpr> subs)
        {
            if (subs.Count == 0) return;
            var memo = new Dictionary<int, IrExpr>();

            IrExpr SubAndSimplify(IrExpr e)
            {
                if (!e.HasSymbolicInput) return e;
                var s = _arena.Substitute(e, subs, memo);
                if (s.HasSymbolicInput)
                {
                    var simp = MbaSimplifier.Simplify(_arena, s);
                    if (simp.Id != s.Id && simp.HasSymbolicInput)
                        s = _arena.Substitute(simp, subs, new Dictionary<int, IrExpr>());
                    else
                        s = simp;
                }
                return s;
            }

            for (int r = 0; r < 16; r++)
                st.Gprs[r] = SubAndSimplify(st.Gprs[r]);
            for (int x = 0; x < 16; x++)
            {
                st.XmmLo[x] = SubAndSimplify(st.XmmLo[x]);
                st.XmmHi[x] = SubAndSimplify(st.XmmHi[x]);
            }

            st.CF = SubAndSimplify(st.CF);
            st.PF = SubAndSimplify(st.PF);
            st.AF = SubAndSimplify(st.AF);
            st.ZF = SubAndSimplify(st.ZF);
            st.SF = SubAndSimplify(st.SF);
            st.DF = SubAndSimplify(st.DF);
            st.OF = SubAndSimplify(st.OF);
            st.MidFlags = SubAndSimplify(st.MidFlags);
            st.HiFlags = SubAndSimplify(st.HiFlags);

            foreach (ulong addr in st.VmBytes.Keys.ToList())
            {
                var orig = st.VmBytes[addr];
                if (orig.HasSymbolicInput)
                    st.VmBytes[addr] = SubAndSimplify(orig);
            }
            foreach (ulong addr in st.ExtBytes.Keys.ToList())
            {
                var orig = st.ExtBytes[addr];
                if (orig.HasSymbolicInput)
                    st.ExtBytes[addr] = SubAndSimplify(orig);
            }
        }

        private static bool IsVmFrameAddr(ulong addr) => addr >= VmFrameLow && addr < SyntheticRsp0;
        private static bool IsExternalStackOrGlobalAddr(ulong addr) =>
            (addr >= SyntheticRsp0 && addr < CallerStackHigh) || !IsVmFrameAddr(addr);

        private IrExpr ReadVmBytes(ExecState st, ulong addr, int sizeBytes)
        {
            IrExpr? combined = null;
            for (int b = sizeBytes - 1; b >= 0; b--)
            {
                ulong bAddr = addr + (ulong)b;
                IrExpr byteExpr = st.VmBytes.TryGetValue(bAddr, out var v) ? v : _arena.Const(0, 8);
                combined = combined == null ? byteExpr : _arena.Concat(combined, byteExpr);
            }
            return combined!;
        }

        private void WriteVmBytes(ExecState st, ulong addr, IrExpr val, int sizeBytes)
        {
            for (int b = 0; b < sizeBytes; b++)
            {
                st.VmBytes[addr + (ulong)b] = sizeBytes == 1
                    ? _arena.Extract(val, 0, 8)
                    : _arena.Extract(val, b * 8, 8);
            }
        }

        private IrExpr ReadImmutablePeBytes(ulong va, int sizeBytes)
        {
            ulong val = sizeBytes switch
            {
                1 => _image.TryReadUInt8(va, out byte b) ? b : 0UL,
                2 => _image.TryReadUInt16(va, out ushort w) ? w : 0UL,
                4 => _image.TryReadUInt32(va, out uint d) ? d : 0UL,
                _ => _image.TryReadUInt64(va, out ulong q) ? q : 0UL
            };
            return _arena.Const(val, sizeBytes * 8);
        }

        private IrExpr ReadExternalBytes(ExecState st, ulong addr, int sizeBytes, string? seg)
        {
            bool allInCache = true;
            for (int b = 0; b < sizeBytes; b++)
            {
                if (!st.ExtBytes.ContainsKey(addr + (ulong)b))
                {
                    allInCache = false;
                    break;
                }
            }
            if (allInCache)
            {
                IrExpr? combined = null;
                for (int b = sizeBytes - 1; b >= 0; b--)
                {
                    var be = st.ExtBytes[addr + (ulong)b];
                    combined = combined == null ? be : _arena.Concat(combined, be);
                }
                return combined!;
            }

            return _arena.Load(_arena.Const(addr, 64), addr, sizeBytes * 8, 0, -1, seg);
        }

        private delegate bool ReadOpDel(int idx, int overrideBits, out IrExpr val, out uint deps, out bool forked);
        private delegate void WriteOpDel(int idx, IrExpr val, uint srcDeps);

        private bool ExecuteShift(ExecState st, string m, ReadOpDel tryRead, WriteOpDel writeOp)
        {
            if (!tryRead(0, 0, out var a, out uint da, out bool fk0)) return fk0;
            int w = a.Bits;
            if (!tryRead(1, 0, out var rawCnt, out uint dc, out bool fk1)) return fk1;

            int cntMask = w == 64 ? 0x3F : 0x1F;
            uint dep = da | dc;
            if (rawCnt.IsConst)
            {
                ulong eff = rawCnt.ConcreteValue & (ulong)cntMask;
                if (eff == 0)
                {
                    if (w == 32) writeOp(0, a, dep);
                    return false;
                }

                var shiftConst = _arena.Const(eff, w);
                IrExpr res = m switch
                {
                    "shl" or "sal" => _arena.Shl(a, shiftConst),
                    "shr" => _arena.LShr(a, shiftConst),
                    "sar" => _arena.AShr(a, shiftConst),
                    _ => a
                };
                writeOp(0, res, dep);
                st.ZF = _arena.Eq(res, _arena.Const(0, w));
                st.SF = _arena.Extract(res, w - 1, 1);
                st.PF = _arena.Parity(res);
                st.FlagDeps = dep;

                if (eff <= (ulong)w)
                {
                    if (m is "shl" or "sal")
                    {
                        st.CF = _arena.Extract(a, w - (int)eff, 1);
                        if (eff == 1) st.OF = _arena.Xor(_arena.Extract(res, w - 1, 1), st.CF);
                    }
                    else if (m == "shr")
                    {
                        st.CF = _arena.Extract(a, (int)eff - 1, 1);
                        if (eff == 1) st.OF = _arena.Extract(a, w - 1, 1);
                    }
                    else
                    {
                        st.CF = _arena.Extract(a, (int)eff - 1, 1);
                        if (eff == 1) st.OF = _arena.Const(0, 1);
                    }
                }
                else if (m == "sar")
                {
                    st.CF = _arena.Extract(a, w - 1, 1);
                }
                return false;
            }

            // Symbolic shift count
            var shiftExpr = _arena.And(_arena.ZExt(rawCnt, w), _arena.Const((ulong)cntMask, w));
            IrExpr symRes = m switch
            {
                "shl" or "sal" => _arena.Shl(a, shiftExpr),
                "shr" => _arena.LShr(a, shiftExpr),
                "sar" => _arena.AShr(a, shiftExpr),
                _ => a
            };
            var nz = _arena.Ne(shiftExpr, _arena.Const(0, w));
            writeOp(0, symRes, dep);
            st.ZF = _arena.Select(nz, _arena.Eq(symRes, _arena.Const(0, w)), st.ZF);
            st.SF = _arena.Select(nz, _arena.Extract(symRes, w - 1, 1), st.SF);
            st.PF = _arena.Select(nz, _arena.Parity(symRes), st.PF);
            st.FlagDeps |= dep;
            return false;
        }

        private bool ExecuteRotate(ExecState st, string m, ReadOpDel tryRead, WriteOpDel writeOp)
        {
            if (!tryRead(0, 0, out var a, out uint da, out bool fk0)) return fk0;
            int w = a.Bits;
            if (!tryRead(1, 0, out var rawCnt, out uint dc, out bool fk1)) return fk1;

            int cntMask = w == 64 ? 0x3F : 0x1F;
            uint dep = da | dc;
            if (rawCnt.IsConst)
            {
                ulong rawMasked = rawCnt.ConcreteValue & (ulong)cntMask;
                if (rawMasked == 0)
                {
                    if (w == 32) writeOp(0, a, dep);
                    return false;
                }
                ulong rotAmt = rawMasked % (ulong)w;
                var amtExpr = _arena.Const(rotAmt, w);
                var res = m == "rol" ? _arena.Rol(a, amtExpr) : _arena.Ror(a, amtExpr);
                writeOp(0, res, dep);
                st.FlagDeps |= dep;
                if (m == "rol")
                {
                    st.CF = _arena.Extract(res, 0, 1);
                    if (rawMasked == 1) st.OF = _arena.Xor(_arena.Extract(res, w - 1, 1), st.CF);
                }
                else
                {
                    st.CF = _arena.Extract(res, w - 1, 1);
                    if (rawMasked == 1) st.OF = _arena.Xor(_arena.Extract(res, w - 1, 1), _arena.Extract(res, w - 2, 1));
                }
                return false;
            }

            var maskedExpr = _arena.And(_arena.ZExt(rawCnt, w), _arena.Const((ulong)cntMask, w));
            var symRes = m == "rol" ? _arena.Rol(a, maskedExpr) : _arena.Ror(a, maskedExpr);
            var nz = _arena.Ne(maskedExpr, _arena.Const(0, w));
            writeOp(0, symRes, dep);
            var newCf = m == "rol" ? _arena.Extract(symRes, 0, 1) : _arena.Extract(symRes, w - 1, 1);
            st.CF = _arena.Select(nz, newCf, st.CF);
            st.FlagDeps |= dep;
            return false;
        }

        private bool ExecuteRotateCarry(ExecState st, string m, ReadOpDel tryRead, WriteOpDel writeOp)
        {
            if (!tryRead(0, 0, out var a, out uint da, out bool fk0)) return fk0;
            int w = a.Bits;
            if (!tryRead(1, 0, out var rawCnt, out uint dc, out bool fk1)) return fk1;

            int cntMask = w == 64 ? 0x3F : 0x1F;
            uint dep = da | dc | st.FlagDeps;
            if (!rawCnt.IsConst)
            {
                writeOp(0, _arena.Opaque(m, w, 0, -1, [a, rawCnt, st.CF]), dep);
                return false;
            }

            ulong rawMasked = rawCnt.ConcreteValue & (ulong)cntMask;
            if (rawMasked == 0)
            {
                if (w == 32) writeOp(0, a, da | dc);
                return false;
            }
            ulong eff = rawMasked % (ulong)(w + 1);
            if (eff == 0)
            {
                if (w == 32) writeOp(0, a, da | dc);
                return false;
            }

            int e = (int)eff;
            IrExpr cf = st.CF;
            IrExpr cfExt = _arena.ZExt(cf, w);
            IrExpr res, newCf;
            if (m == "rcl")
            {
                newCf = _arena.Extract(a, w - e, 1);
                IrExpr p1 = e < w ? _arena.Shl(a, _arena.Const((ulong)e, w)) : _arena.Const(0, w);
                IrExpr p2 = _arena.Shl(cfExt, _arena.Const((ulong)(e - 1), w));
                IrExpr p3 = e > 1 ? _arena.LShr(a, _arena.Const((ulong)(w + 1 - e), w)) : _arena.Const(0, w);
                res = _arena.Or(_arena.Or(p1, p2), p3);
                writeOp(0, res, dep);
                st.CF = newCf;
                st.FlagDeps = dep;
                if (rawMasked == 1) st.OF = _arena.Xor(_arena.Extract(res, w - 1, 1), newCf);
            }
            else
            {
                newCf = _arena.Extract(a, e - 1, 1);
                IrExpr p1 = e < w ? _arena.LShr(a, _arena.Const((ulong)e, w)) : _arena.Const(0, w);
                IrExpr p2 = _arena.Shl(cfExt, _arena.Const((ulong)(w - e), w));
                IrExpr p3 = e > 1 ? _arena.Shl(a, _arena.Const((ulong)(w + 1 - e), w)) : _arena.Const(0, w);
                res = _arena.Or(_arena.Or(p1, p2), p3);
                writeOp(0, res, dep);
                st.CF = newCf;
                st.FlagDeps = dep;
                if (rawMasked == 1) st.OF = _arena.Xor(_arena.Extract(res, w - 1, 1), _arena.Extract(res, w - 2, 1));
            }
            return false;
        }

        private bool ExecuteDoubleShift(ExecState st, string m, ReadOpDel tryRead, WriteOpDel writeOp)
        {
            if (!tryRead(0, 0, out var dst, out uint dd, out bool fk0)) return fk0;
            if (!tryRead(1, 0, out var src, out uint ds, out bool fk1)) return fk1;
            if (!tryRead(2, 0, out var rawCnt, out uint dc, out bool fk2)) return fk2;

            int w = dst.Bits;
            int cntMask = w == 64 ? 0x3F : 0x1F;
            uint dep = dd | ds | dc;
            if (!rawCnt.IsConst)
            {
                writeOp(0, _arena.Opaque(m, w, 0, -1, [dst, src, rawCnt]), dep);
                return false;
            }

            ulong eff = rawCnt.ConcreteValue & (ulong)cntMask;
            if (eff == 0)
            {
                if (w == 32) writeOp(0, dst, dep);
                return false;
            }
            if (eff > (ulong)w)
            {
                writeOp(0, _arena.Opaque(m, w, 0, -1, [dst, src, rawCnt]), dep);
                return false;
            }

            int k = (int)eff;
            IrExpr res;
            if (m == "shld")
            {
                st.CF = _arena.Extract(dst, w - k, 1);
                res = k == w
                    ? src
                    : _arena.Or(_arena.Shl(dst, _arena.Const((ulong)k, w)),
                                _arena.LShr(src, _arena.Const((ulong)(w - k), w)));
                writeOp(0, res, dep);
                st.ZF = _arena.Eq(res, _arena.Const(0, w));
                st.SF = _arena.Extract(res, w - 1, 1);
                st.PF = _arena.Parity(res);
                if (k == 1) st.OF = _arena.Xor(_arena.Extract(res, w - 1, 1), st.CF);
            }
            else
            {
                st.CF = _arena.Extract(dst, k - 1, 1);
                res = k == w
                    ? src
                    : _arena.Or(_arena.LShr(dst, _arena.Const((ulong)k, w)),
                                _arena.Shl(src, _arena.Const((ulong)(w - k), w)));
                writeOp(0, res, dep);
                st.ZF = _arena.Eq(res, _arena.Const(0, w));
                st.SF = _arena.Extract(res, w - 1, 1);
                st.PF = _arena.Parity(res);
                if (k == 1) st.OF = _arena.Xor(_arena.Extract(dst, w - 1, 1), _arena.Extract(res, w - 1, 1));
            }
            st.FlagDeps = dep;
            return false;
        }

        private void WriteMulPair(ExecState st, int w, IrExpr lo, IrExpr hi, uint deps)
        {
            if (w == 16)
            {
                st.WriteSlice(_arena, X86InstructionCache.RegSlices["ax"], lo);
                st.WriteSlice(_arena, X86InstructionCache.RegSlices["dx"], hi);
                st.GprDeps[0] |= deps;
                st.GprDeps[2] |= deps;
            }
            else if (w == 32)
            {
                st.Gprs[0] = _arena.ZExt(lo, 64);
                st.Gprs[2] = _arena.ZExt(hi, 64);
                st.GprDeps[0] = deps;
                st.GprDeps[2] = deps;
            }
            else
            {
                st.Gprs[0] = lo;
                st.Gprs[2] = hi;
                st.GprDeps[0] = deps;
                st.GprDeps[2] = deps;
            }
        }

        private void SetAddFlags(ExecState st, IrExpr a, IrExpr b, IrExpr res)
        {
            int w = a.Bits;
            st.CF = _arena.Ult(res, a);
            st.ZF = _arena.Eq(res, _arena.Const(0, w));
            st.SF = _arena.Extract(res, w - 1, 1);
            st.PF = _arena.Parity(res);
            st.OF = _arena.Extract(_arena.And(_arena.Xor(res, a), _arena.Xor(res, b)), w - 1, 1);
            st.AF = w >= 8
                ? _arena.Extract(_arena.Xor(_arena.Xor(a, b), res), 4, 1)
                : _arena.Const(0, 1);
        }

        private void SetAdcFlags(ExecState st, IrExpr a, IrExpr b, IrExpr cfIn, IrExpr res)
        {
            int w = a.Bits;
            st.CF = _arena.Select(cfIn, _arena.Ule(res, a), _arena.Ult(res, a));
            st.ZF = _arena.Eq(res, _arena.Const(0, w));
            st.SF = _arena.Extract(res, w - 1, 1);
            st.PF = _arena.Parity(res);
            st.OF = _arena.Extract(_arena.And(_arena.Xor(res, a), _arena.Xor(res, b)), w - 1, 1);
            st.AF = w >= 8
                ? _arena.Extract(_arena.Xor(_arena.Xor(a, b), res), 4, 1)
                : _arena.Const(0, 1);
        }

        private void SetSubFlags(ExecState st, IrExpr a, IrExpr b, IrExpr res)
        {
            int w = a.Bits;
            st.CF = _arena.Ult(a, b);
            st.ZF = _arena.Eq(a, b);
            st.SF = _arena.Extract(res, w - 1, 1);
            st.PF = _arena.Parity(res);
            st.OF = _arena.Extract(_arena.And(_arena.Xor(a, b), _arena.Xor(a, res)), w - 1, 1);
            st.AF = w >= 8
                ? _arena.Extract(_arena.Xor(_arena.Xor(a, b), res), 4, 1)
                : _arena.Const(0, 1);
        }

        private void SetSbbFlags(ExecState st, IrExpr a, IrExpr b, IrExpr cfIn, IrExpr res)
        {
            int w = a.Bits;
            st.CF = _arena.Select(cfIn, _arena.Ule(a, b), _arena.Ult(a, b));
            st.ZF = _arena.Eq(res, _arena.Const(0, w));
            st.SF = _arena.Extract(res, w - 1, 1);
            st.PF = _arena.Parity(res);
            st.OF = _arena.Extract(_arena.And(_arena.Xor(a, b), _arena.Xor(a, res)), w - 1, 1);
            st.AF = w >= 8
                ? _arena.Extract(_arena.Xor(_arena.Xor(a, b), res), 4, 1)
                : _arena.Const(0, 1);
        }

        private void SetLogicFlags(ExecState st, IrExpr res)
        {
            int w = res.Bits;
            st.CF = _arena.Const(0, 1);
            st.OF = _arena.Const(0, 1);
            st.ZF = _arena.Eq(res, _arena.Const(0, w));
            st.SF = _arena.Extract(res, w - 1, 1);
            st.PF = _arena.Parity(res);
        }

        private IrExpr EvalJcc(ExecState st, string jcc)
        {
            if (jcc == "jrcxz") return _arena.Eq(st.Gprs[1], _arena.Const(0, 64));
            if (jcc == "jecxz") return _arena.Eq(_arena.Extract(st.Gprs[1], 0, 32), _arena.Const(0, 32));
            if (jcc == "jcxz") return _arena.Eq(_arena.Extract(st.Gprs[1], 0, 16), _arena.Const(0, 16));
            if (jcc.Length > 1 && jcc[0] == 'j')
                return EvalConditionCode(st, jcc[1..]);
            return _arena.Const(0, 1);
        }

        private IrExpr EvalConditionCode(ExecState st, string cc)
        {
            return cc switch
            {
                "o" => st.OF,
                "no" => _arena.Not(st.OF),
                "b" or "c" or "nae" => st.CF,
                "ae" or "nb" or "nc" => _arena.Not(st.CF),
                "e" or "z" => st.ZF,
                "ne" or "nz" => _arena.Not(st.ZF),
                "be" or "na" => _arena.Or(st.CF, st.ZF),
                "a" or "nbe" => _arena.And(_arena.Not(st.CF), _arena.Not(st.ZF)),
                "s" => st.SF,
                "ns" => _arena.Not(st.SF),
                "p" or "pe" => st.PF,
                "np" or "po" => _arena.Not(st.PF),
                "l" or "nge" => _arena.Xor(st.SF, st.OF),
                "ge" or "nl" => _arena.Not(_arena.Xor(st.SF, st.OF)),
                "le" or "ng" => _arena.Or(_arena.Xor(st.SF, st.OF), st.ZF),
                "g" or "nle" => _arena.And(_arena.Not(_arena.Xor(st.SF, st.OF)), _arena.Not(st.ZF)),
                _ => _arena.Const(0, 1)
            };
        }
    }
}
