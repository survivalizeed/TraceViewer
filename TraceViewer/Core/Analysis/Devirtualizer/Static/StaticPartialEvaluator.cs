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
                    HandlerEntryConcreteMask = HandlerEntryConcreteMask
                };
                Array.Copy(Gprs, c.Gprs, 16);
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
        private readonly HashSet<ControlCheckpointKey> _mandatorySplitPoints = [];
        private readonly Dictionary<int, ExecState> _blockEntrySeeds = new();
        private readonly HashSet<int> _deadBlocks = [];
        private readonly Dictionary<int, List<int>> _ownedForkChildren = new();
        private readonly Queue<int> _worklist = new();
        private readonly HashSet<int> _inWorklist = [];
        private int _totalHostInsns;
        private int _totalHandlers;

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

        private ExecState CreateInitialEntryState(ulong entryVa)
        {
            var st = new ExecState { Rip = entryVa };
            for (int i = 0; i < 16; i++)
            {
                st.Gprs[i] = i == 4
                    ? _arena.Const(SyntheticRsp0, 64)
                    : _arena.SymInput(X86InstructionCache.Gpr64Names[i], 64);
                st.GprDeps[i] = 1u << i;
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
                _worklist.Enqueue(blockId);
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
                foreach (var kv in _activeCheckpoints.Where(x => x.Value.BlockId == id).ToList())
                    _activeCheckpoints.Remove(kv.Key);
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
            foreach (var kv in _activeCheckpoints.Where(x => x.Value.BlockId == blk.Id).ToList())
                _activeCheckpoints.Remove(kv.Key);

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

                if (_image.TryResolveImportAddress(st.Rip, out string? importName) && importName != null)
                {
                    if (HandleExternalImportCall(blk, st, st.Rip, importName))
                    {
                        if (blk.Terminator.Kind != TerminatorKind.Exit)
                            FinalizeBlockOutputs(blk, st);
                        return;
                    }
                    continue;
                }

                if (!_image.TryReadBytes(st.Rip, insnBuf))
                {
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

                case "movsb" or "movsw" or "movsd" or "movsq":
                {
                    int w = m[^1] switch { 'b' => 1, 'w' => 2, 'd' => 4, _ => 8 };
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
                        if (st.InHandler && (tDeps & GprDepsMask & ~(1u << 4)) == 0 && (tDeps & DepFromVmMem) == 0)
                        {
                            st.Rip = target;
                            return false;
                        }
                        if ((tDeps & DepFromVmMem) != 0)
                            st.HandlerLoadsVipFromVmMem = true;
                        st.HandlerCtrlMask |= (tDeps & GprDepsMask);
                        return HandleDispatchTransition(blk, st, target, ref handlerStep);
                    }

                    st.HandlerCtrlMask |= (tDeps & GprDepsMask);
                    if (BranchTargetExtractor.TrySplitControlTargets(_arena, simpTarget, _image, SyntheticRetAddr, 3, out var arms))
                    {
                        ForkSymbolicBranch(blk, st, curIp, arms, directTargetsOverride: true);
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

                    int tId = GetOrCreateBlockForEdge(null, targetIp, tState, forceNewBlock: true, parentBlockId: blk.Id);
                    int fId = GetOrCreateBlockForEdge(null, fallthroughIp, fState, forceNewBlock: true, parentBlockId: blk.Id);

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

                    if (immTarget.HasValue && _image.IsExecutableAddress(immTarget.Value))
                    {
                        // Internal call into binary code (e.g. VM_ENTER stub): push return address and step into!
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
                        if (regTarget.IsConst && _image.IsExecutableAddress(regTarget.ConcreteValue))
                        {
                            var newRsp = _arena.Sub(st.Gprs[4], _arena.Const(8, 64));
                            st.Gprs[4] = newRsp;
                            WriteMem(newRsp, st.GprDeps[4], 8, _arena.Const(fallthroughIp, 64), 0);
                            st.CallStack.Push(fallthroughIp);
                            st.Rip = regTarget.ConcreteValue;
                            return false;
                        }
                        if (regTarget.IsConst && _image.TryResolveImportAddress(regTarget.ConcreteValue, out _))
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

                    // External API / IAT call: emit Call statement, invalidate volatile GPRs & ExtBytes
                    var callStmt = new StaticBlockStatement
                    {
                        Kind = StaticStatementKind.Call,
                        OriginVa = curIp,
                        TargetVa = targetVa,
                        TargetName = _image.DescribeAddress(targetVa),
                        IsSyscall = false
                    };
                    foreach (int argReg in new[] { 1, 2, 8, 9 })
                    {
                        callStmt.CallArgs.Add((X86InstructionCache.Gpr64Names[argReg],
                            SimplifyFast(st.Gprs[argReg])));
                    }
                    blk.Statements.Add(callStmt);

                    // Clobber volatile registers per Windows x64 ABI (rax, rcx, rdx, r8, r9, r10, r11)
                    foreach (int vReg in new[] { 0, 1, 2, 8, 9, 10, 11 })
                    {
                        st.Gprs[vReg] = _arena.SymInput($"call_{targetVa:X}_{X86InstructionCache.Gpr64Names[vReg]}_0x{curIp:X}", 64);
                        st.GprDeps[vReg] = 0;
                    }
                    st.ExtBytes.Clear();
                    WriteExternalBytes(st, SyntheticRsp0, _arena.Const(SyntheticRetAddr, 64), 8);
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
                        if (st.InHandler && (retDeps & GprDepsMask & ~(1u << 4)) == 0 && (retDeps & DepFromVmMem) == 0)
                        {
                            st.Rip = target;
                            return false;
                        }
                        if ((retDeps & DepFromVmMem) != 0)
                            st.HandlerLoadsVipFromVmMem = true;
                        st.HandlerCtrlMask |= (retDeps & GprDepsMask);
                        // VMProtect trampoline RET!
                        return HandleDispatchTransition(blk, st, target, ref handlerStep);
                    }

                    st.HandlerCtrlMask |= (retDeps & GprDepsMask);
                    if (BranchTargetExtractor.TrySplitControlTargets(_arena, simpRet, _image, SyntheticRetAddr, 3, out var arms))
                    {
                        ForkSymbolicBranch(blk, st, curIp, arms, directTargetsOverride: true);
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

                default:
                {
                    blk.Terminator = new StaticBlockTerminator
                    {
                        Kind = TerminatorKind.Unresolved,
                        UnresolvedReason = $"Unsupported mnemonic '{m}' at 0x{curIp:X}",
                        AtVa = curIp
                    };
                    return true;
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

            int bangIdx = importName.IndexOf('!');
            string shortName = bangIdx >= 0 && bangIdx + 1 < importName.Length
                ? importName[(bangIdx + 1)..]
                : importName;
            int callSeq = blk.Statements.Count;

            foreach (int vReg in new[] { 0, 1, 2, 8, 9, 10, 11 })
            {
                string symName = vReg == 0
                    ? $"ret_{shortName}_{callSeq}"
                    : $"call_{shortName}_{X86InstructionCache.Gpr64Names[vReg]}_{callSeq}";
                st.Gprs[vReg] = _arena.SymInput(symName, 64);
                st.GprDeps[vReg] = 0;
            }
            st.ExtBytes.Clear();
            WriteExternalBytes(st, SyntheticRsp0, _arena.Const(SyntheticRetAddr, 64), 8);
            st.InHandler = false;
            st.HandlerEntryRip = 0;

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
                        _activeCheckpoints.TryAdd(finishedKey, (blk.Id, handlerStep));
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
                if (key.MaskedRegValues.Length > 0)
                {
                    // Case 1: Known block start or mandatory split point -> terminate this block and jump!
                    if (_checkpointToBlockId.ContainsKey(key) || _mandatorySplitPoints.Contains(key))
                    {
                        int targetId = GetOrCreateBlockForEdge(key, nextHandlerRip, st);
                        blk.Terminator = new StaticBlockTerminator
                        {
                            Kind = TerminatorKind.Jump,
                            TargetBlockId = targetId,
                            TargetVa = nextHandlerRip
                        };
                        blk.Successors.Add(targetId);
                        return true;
                    }

                    // Case 2: Checkpoint was previously seen in the middle of a live block -> split on the fly!
                    if (_activeCheckpoints.TryGetValue(key, out var owner))
                    {
                        if (_deadBlocks.Contains(owner.BlockId))
                        {
                            _activeCheckpoints[key] = (blk.Id, handlerStep);
                        }
                        else
                        {
                            _mandatorySplitPoints.Add(key);
                            int splitBlockId = GetOrCreateBlockForEdge(key, nextHandlerRip, st);

                            blk.Terminator = new StaticBlockTerminator
                            {
                                Kind = TerminatorKind.Jump,
                                TargetBlockId = splitBlockId,
                                TargetVa = nextHandlerRip
                            };
                            blk.Successors.Add(splitBlockId);

                            // Re-run owner block so it terminates cleanly at `key` and jumps to `splitBlockId`
                            Enqueue(owner.BlockId);
                            return true;
                        }
                    }

                    // Record this checkpoint inside the current block
                    _activeCheckpoints[key] = (blk.Id, handlerStep);
                }
            }

            return false;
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
                ApplyArmDecisions(tState, arms[0]);
                ForceSplitRegIfSymbolic(tState, arms[0].ConcreteValue);

                var fState = preState.Clone();
                fState.Rip = directTargetsOverride ? arms[1].ConcreteValue : branchAtIp;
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
                    if (simpKey.Id != kv.Key)
                        expanded.TryAdd(simpKey.Id, kv.Value);
                    if (origNode.Op == IrOp.Not && origNode.A != null)
                        expanded.TryAdd(origNode.A.Id, _arena.Const(kv.Value.IsOne ? 0UL : 1UL, 1));
                    if (simpKey.Op == IrOp.Not && simpKey.A != null)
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
