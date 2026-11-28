using System;
using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using System.Text;
using Gee.External.Capstone.X86;

namespace TraceViewer.Core.Analysis.Devirtualizer.Static
{
    public sealed record DispatcherCallSiteInfo(
        ulong CallerBeginVa,
        ulong CallerEndVa,
        ulong CallSiteVa,
        ulong CalleeVa,
        ulong CalleeEndVa,
        HashSet<ulong> DispatcherLoopHeaders);

    /// <summary>
    /// General Static Dispatcher-Loop VM Specializer:
    /// For native .text bytecode VMs (e.g., Custom VMs invoked mid-function after setting up
    /// bytecode/register/API-table state in the caller), pre-evaluates caller setup up to the
    /// VM call-site, then partially evaluates the callee's dispatcher loop into the actual
    /// bytecode-driven CFG (OS/API calls, memory effects, branches/loops, return value).
    /// </summary>
    public sealed class DispatcherVmSpecializer
    {
        public const ulong SyntheticRsp0 = StaticPartialEvaluator.SyntheticRsp0;
        public const ulong SyntheticRetAddr = StaticPartialEvaluator.SyntheticRetAddr;
        private const ulong StackLow = SyntheticRsp0 - 0x100000UL;
        private const ulong StackHigh = SyntheticRsp0 + 0x4000UL;

        private const ulong SyntheticTeb = 0x00000100_0000_0000UL;
        private const ulong SyntheticPeb = 0x00000100_0001_0000UL;
        private const ulong SyntheticProcessHeap = 0x00000100_0002_0000UL;
        private const ulong SyntheticTlsArray = 0x00000100_0003_0000UL;
        private const ulong SyntheticTlsBlock = 0x00000100_0004_0000UL;
        private const ulong SyntheticSysRegionEnd = 0x00000100_0005_0000UL;

        private const ulong SyntheticHeapBase = 0x00000200_0000_0000UL;
        private const ulong SyntheticHeapEnd = 0x00000200_1000_0000UL;

        private const ulong SyntheticModBase = 0x00007FFD_0000_0000UL;
        private const ulong SyntheticModStep = 0x10000UL;

        private const ulong SyntheticDynImportBase = 0x00007FFE_8000_0000UL;
        private const ulong SyntheticDynImportStep = 0x10UL;

        private static readonly int[] CalleeSavedGprs = [3, 5, 6, 7, 12, 13, 14, 15];
        private static readonly int[] VolatileAbiGprs = [0, 1, 2, 8, 9, 10, 11];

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

            public Dictionary<ulong, IrExpr> Mem = new();
            public Stack<ulong> CallStack = new();
            public Stack<ulong> BytecodePtrStack = new();
            public ulong CurrentBytecodePtr;
            public bool HasSymbolicControl;
            public Dictionary<VipCheckpointKey, int> PathVipVisits = new();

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
                    Mem = new Dictionary<ulong, IrExpr>(Mem),
                    CallStack = new Stack<ulong>(CallStack.Reverse()),
                    BytecodePtrStack = new Stack<ulong>(BytecodePtrStack.Reverse()),
                    CurrentBytecodePtr = CurrentBytecodePtr,
                    HasSymbolicControl = HasSymbolicControl,
                    PathVipVisits = new Dictionary<VipCheckpointKey, int>(PathVipVisits)
                };
                Array.Copy(Gprs, c.Gprs, 16);
                Array.Copy(XmmLo, c.XmmLo, 16);
                Array.Copy(XmmHi, c.XmmHi, 16);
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

        private sealed class VipCheckpointKey : IEquatable<VipCheckpointKey>
        {
            public ulong Rip { get; }
            public int CallDepth { get; }
            public ulong CallStackHash { get; }
            public ulong BytecodePtr { get; }
            public ulong[] VipValues { get; }
            private readonly int _hash;

            public VipCheckpointKey(ulong rip, int callDepth, ulong callStackHash, ulong bytecodePtr, ulong[] vipValues)
            {
                Rip = rip;
                CallDepth = callDepth;
                CallStackHash = callStackHash;
                BytecodePtr = bytecodePtr;
                VipValues = vipValues;

                var hc = new HashCode();
                hc.Add(rip);
                hc.Add(callDepth);
                hc.Add(callStackHash);
                hc.Add(bytecodePtr);
                foreach (ulong v in vipValues) hc.Add(v);
                _hash = hc.ToHashCode();
            }

            public bool Equals(VipCheckpointKey? other)
            {
                if (other is null) return false;
                if (ReferenceEquals(this, other)) return true;
                if (Rip != other.Rip || CallDepth != other.CallDepth ||
                    CallStackHash != other.CallStackHash || BytecodePtr != other.BytecodePtr ||
                    VipValues.Length != other.VipValues.Length)
                    return false;
                for (int i = 0; i < VipValues.Length; i++)
                {
                    if (VipValues[i] != other.VipValues[i]) return false;
                }
                return true;
            }

            public override bool Equals(object? obj) => obj is VipCheckpointKey k && Equals(k);
            public override int GetHashCode() => _hash;
        }

        private readonly IStaticMemoryImage _image;
        private readonly X86InstructionCache _decoder;
        private readonly StaticDevirtualizationOptions _options;
        private readonly IrArena _arena = new();

        private ulong _nextHeapPtr = SyntheticHeapBase;
        private readonly Dictionary<ulong, ulong> _heapAllocSizes = new();
        private readonly List<(ulong Start, ulong End)> _executableHeapRanges = [];
        private readonly Dictionary<string, ulong> _modHandleByName = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<ulong, string> _modNameByHandle = new();
        private readonly Dictionary<string, ulong> _dynImportByKey = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<ulong, string> _dynImportNameByVa = new();
        private readonly HashSet<ulong> _crtTouchedGlobals = [];
        private readonly HashSet<ulong> _tlsInitializedGlobals = [];

        private readonly List<uint> _tlsSlots = [];
        private uint _nextTlsIdx = 1;
        private ulong _prngState = 0x5EED_CAFE_BABE_1234UL;
        private ulong _perfCounter = 0x00000100_00000000UL;
        private uint _lastError;

        private readonly List<StaticBasicBlock> _blocks = [];
        private readonly Dictionary<VipCheckpointKey, int> _vipCheckpoints = new();
        private readonly List<ulong> _discoveredVipMemSlots = [];
        private readonly List<int> _discoveredVipGprs = [];
        private readonly Dictionary<ulong, long> _slotToNegOffset = new();
        private long _nextNegSlotOffset = -8;

        private ulong _calleeVa;
        private ulong _calleeEntryRsp;
        private ulong[] _entryCalleeSavedGprs = new ulong[16];
        private int _totalHostInsns;
        private int _totalHandlers;
        private int _nextCallSeq = 1;

        public DispatcherVmSpecializer(
            IStaticMemoryImage image,
            X86InstructionCache decoder,
            StaticDevirtualizationOptions options)
        {
            _image = image;
            _decoder = decoder;
            _options = options;
        }

        // =====================================================================
        // 1. GENERAL DISPATCHER-LOOP CALL-SITE DETECTOR
        // =====================================================================

        public static bool IsDispatcherVmCallSite(
            IStaticMemoryImage image,
            X86InstructionCache decoder,
            ulong entryVa,
            out DispatcherCallSiteInfo? info)
        {
            info = null;
            if (!image.IsPrimaryCodeAddress(entryVa))
                return false;

            if (!image.TryGetFunctionBounds(entryVa, out ulong callerBeg, out ulong callerEnd))
                return false;
            if (entryVa <= callerBeg || entryVa >= callerEnd)
                return false;

            Span<byte> buf = stackalloc byte[16];
            ulong scanVa = entryVa;
            ulong callSiteVa = 0;
            ulong calleeVa = 0;

            for (int step = 0; step < 5 && scanVa < callerEnd; step++)
            {
                if (!image.TryReadBytes(scanVa, buf))
                    break;
                var insn = decoder.DecodeBytes(scanVa, buf);
                if (insn.ByteLength <= 0)
                    break;

                if (insn.Mnemonic == "call" && insn.Operands.Length > 0 &&
                    insn.Operands[0].Type == X86OperandType.Immediate)
                {
                    callSiteVa = scanVa;
                    calleeVa = unchecked((ulong)insn.Operands[0].Immediate);
                    break;
                }

                if (insn.Mnemonic.StartsWith('j') || insn.Mnemonic is "ret" or "retn" or "int3" or "ud2")
                    break;

                scanVa += (ulong)insn.ByteLength;
            }

            if (callSiteVa == 0 || calleeVa == 0)
                return false;

            if (!image.IsPrimaryCodeAddress(calleeVa))
                return false;
            if (image.TryResolveImportThunk(calleeVa) != null)
                return false;
            if (!image.TryGetFunctionBounds(calleeVa, out ulong calleeBeg, out ulong calleeEnd))
                return false;
            if (calleeBeg != calleeVa || calleeEnd <= calleeBeg)
                return false;

            var jccVas = new List<ulong>();
            var indJmpVas = new List<ulong>();
            var backEdges = new List<(ulong Target, ulong From)>();

            ulong cur = calleeBeg;
            for (int i = 0; i < 8000 && cur < calleeEnd; i++)
            {
                if (!image.TryReadBytes(cur, buf))
                {
                    cur++;
                    continue;
                }
                var insn = decoder.DecodeBytes(cur, buf);
                if (insn.ByteLength <= 0)
                {
                    cur++;
                    continue;
                }

                string m = insn.Mnemonic;
                if ((m == "call" || m.StartsWith('j')) && insn.Operands.Length > 0 &&
                    insn.Operands[0].Type == X86OperandType.Immediate)
                {
                    ulong tgt = unchecked((ulong)insn.Operands[0].Immediate);
                    if (image.IsSecondaryExecutableAddress(tgt))
                        return false;

                    if (m.StartsWith('j') && tgt >= calleeBeg && tgt < cur)
                        backEdges.Add((tgt, cur));
                }

                if (m.StartsWith('j') && m != "jmp")
                {
                    jccVas.Add(cur);
                }
                else if (m == "jmp" && insn.Operands.Length > 0 && insn.Operands[0].Type != X86OperandType.Immediate)
                {
                    indJmpVas.Add(cur);
                }

                cur += (ulong)insn.ByteLength;
            }

            var headers = new HashSet<ulong>();
            foreach (var (tgt, from) in backEdges)
            {
                int jccCount = jccVas.Count(v => v >= tgt && v <= from);
                int indCount = indJmpVas.Count(v => v >= tgt && v <= from);
                if (jccCount >= 5 || indCount >= 1)
                    headers.Add(tgt);
            }

            if (headers.Count == 0)
                return false;

            info = new DispatcherCallSiteInfo(callerBeg, callerEnd, callSiteVa, calleeVa, calleeEnd, headers);
            return true;
        }

        // =====================================================================
        // 2. TWO-PHASE SPECIALIZATION ENTRY POINT
        // =====================================================================

        public (bool Success, IrArena Arena, List<StaticBasicBlock> Blocks, int TotalHostInsns, int TotalHandlers, string? FailReason)
            TrySpecialize(DispatcherCallSiteInfo info)
        {
            _calleeVa = info.CalleeVa;
            var st = CreateInitialState(info.CallerBeginVa);

            // Phase 1: Pre-evaluate caller from function begin to callSiteVa
            if (!RunPhase1(st, info, out string? p1Fail))
                return (false, _arena, _blocks, _totalHostInsns, _totalHandlers, $"Phase 1 failed: {p1Fail}");

            // Step into the call at info.CallSiteVa
            var callInsn = DecodeInsn(st, info.CallSiteVa);
            if (callInsn.ByteLength <= 0 || callInsn.Mnemonic != "call")
                return (false, _arena, _blocks, _totalHostInsns, _totalHandlers, "Invalid call instruction at call-site.");

            st.CallStack.Clear();
            st.BytecodePtrStack.Clear();
            st.HasSymbolicControl = false;

            var newRsp = _arena.Sub(st.Gprs[4], _arena.Const(8, 64));
            st.Gprs[4] = newRsp;
            WriteMem(st, SimplifyFast(newRsp), _arena.Const(SyntheticRetAddr, 64), 8, null, 0, recordStore: false);
            st.Rip = info.CalleeVa;
            st.CurrentBytecodePtr = st.Gprs[2].IsConst ? st.Gprs[2].ConcreteValue : 0;

            _calleeEntryRsp = st.Gprs[4].IsConst ? st.Gprs[4].ConcreteValue : SyntheticRsp0 - 8;
            foreach (int r in CalleeSavedGprs)
                _entryCalleeSavedGprs[r] = st.Gprs[r].IsConst ? st.Gprs[r].ConcreteValue : 0;

            // Phase 2: Specialize the dispatcher loop and emit clean CFG
            var rootBlk = CreateBlock(info.CalleeVa, st, null);
            var worklist = new Queue<(int BlockId, ExecState State)>();
            worklist.Enqueue((rootBlk.Id, st));

            int maxBlocks = Math.Min(_options.MaxBlocks, 256);

            while (worklist.Count > 0 && _totalHostInsns < 15_000_000)
            {
                var (blkId, curState) = worklist.Dequeue();
                var blk = _blocks[blkId];
                if (blk.Terminator.Kind != TerminatorKind.Unresolved)
                    continue;

                if (!ExploreBlockPhase2(blk, curState, info, worklist, maxBlocks, out string? p2Fail))
                    return (false, _arena, _blocks, _totalHostInsns, _totalHandlers, $"Phase 2 failed: {p2Fail}");
            }

            if (_blocks.Count == 0 || _blocks.Any(b => b.Terminator.Kind == TerminatorKind.Unresolved))
                return (false, _arena, _blocks, _totalHostInsns, _totalHandlers, "Phase 2 left unresolved blocks.");

            return (true, _arena, _blocks, _totalHostInsns, _totalHandlers, null);
        }

        private ExecState CreateInitialState(ulong startRip)
        {
            var st = new ExecState { Rip = startRip };
            st.Gprs[0] = _arena.Const(0x11111111_00000000UL, 64);
            st.Gprs[1] = _arena.SymInput("rcx", 64);
            st.Gprs[2] = _arena.SymInput("rdx", 64);
            st.Gprs[3] = _arena.Const(0x33333333_22222222UL, 64);
            st.Gprs[4] = _arena.Const(SyntheticRsp0, 64);
            st.Gprs[5] = _arena.Const(0x55555555_44444444UL, 64);
            st.Gprs[6] = _arena.Const(0x66666666_55555555UL, 64);
            st.Gprs[7] = _arena.Const(0x77777777_66666666UL, 64);
            st.Gprs[8] = _arena.SymInput("r8", 64);
            st.Gprs[9] = _arena.SymInput("r9", 64);
            st.Gprs[10] = _arena.Const(0xAAAAAAAA_00000000UL, 64);
            st.Gprs[11] = _arena.Const(0xBBBBBBBB_00000000UL, 64);
            st.Gprs[12] = _arena.Const(0xCCCCCCCC_12121212UL, 64);
            st.Gprs[13] = _arena.Const(0xDDDDDDDD_13131313UL, 64);
            st.Gprs[14] = _arena.Const(0xEEEEEEEE_14141414UL, 64);
            st.Gprs[15] = _arena.Const(0xFFFFFFFF_15151515UL, 64);
            for (int x = 0; x < 16; x++)
            {
                st.XmmLo[x] = _arena.Const(0, 64);
                st.XmmHi[x] = _arena.Const(0, 64);
            }
            st.UnpackRflags(_arena, _arena.Const(0x202UL, 64));

            WriteMemConcrete(st, SyntheticRsp0, SyntheticRetAddr, 8);
            WriteMemConcrete(st, SyntheticTeb + 0x30, SyntheticTeb, 8);
            WriteMemConcrete(st, SyntheticTeb + 0x40, 0x1000, 4);
            WriteMemConcrete(st, SyntheticTeb + 0x48, 0x1004, 4);
            WriteMemConcrete(st, SyntheticTeb + 0x58, SyntheticTlsArray, 8);
            WriteMemConcrete(st, SyntheticTeb + 0x60, SyntheticPeb, 8);
            WriteMemConcrete(st, SyntheticPeb + 0x10, _image.ImageBase, 8);
            WriteMemConcrete(st, SyntheticPeb + 0x30, SyntheticProcessHeap, 8);
            WriteMemConcrete(st, SyntheticTlsArray, SyntheticTlsBlock, 8);

            InitializePeTlsData(st);

            // Register main executable handle under both empty/null and module name
            ulong mainHandle = _image.ImageBase;
            _modNameByHandle[mainHandle] = _image.ModuleName;
            _modHandleByName[_image.ModuleName] = mainHandle;

            return st;
        }

        private void InitializePeTlsData(ExecState st)
        {
            try
            {
                if (!_image.TryReadUInt32(_image.ImageBase + 0x3C, out uint eLfanew) || eLfanew > 0x2000)
                    return;
                ulong dirBase = _image.ImageBase + eLfanew + 24 + 112; // OptHeader64 + DataDirectory[0]
                if (!_image.TryReadUInt32(dirBase + 9 * 8, out uint tlsRva) ||
                    !_image.TryReadUInt32(dirBase + 9 * 8 + 4, out uint tlsSize) ||
                    tlsRva == 0 || tlsSize < 0x20)
                    return;

                ulong tlsVa = _image.ImageBase + tlsRva;
                if (_image.TryReadUInt64(tlsVa, out ulong startRaw) &&
                    _image.TryReadUInt64(tlsVa + 8, out ulong endRaw) &&
                    endRaw > startRaw && endRaw - startRaw <= 0x8000)
                {
                    ulong len = endRaw - startRaw;
                    for (ulong i = 0; i < len; i++)
                    {
                        if (_image.TryReadUInt8(startRaw + i, out byte b) && b != 0)
                            st.Mem[SyntheticTlsBlock + i] = _arena.Const(b, 8);
                    }
                }
            }
            catch
            {
                // Optional TLS template
            }
        }

        // =====================================================================
        // 3. PHASE 1: CALLER PRE-EVALUATION TO CALL-SITE
        // =====================================================================

        private bool RunPhase1(ExecState st, DispatcherCallSiteInfo info, out string? failReason)
        {
            failReason = null;
            var p1Loops = new Dictionary<(ulong Rip, ulong Rsp), int>();

            for (int step = 0; step < 5_000_000; step++)
            {
                _totalHostInsns++;
                if (st.Rip == info.CallSiteVa)
                    return true;
                if (st.Rip == SyntheticRetAddr)
                {
                    failReason = $"Caller returned unexpectedly before 0x{info.CallSiteVa:X}.";
                    return false;
                }

                // Check synthetic / IAT import thunk landing
                if (TryResolveAnyImport(st.Rip, out string? impName, out bool isDyn) && impName != null)
                {
                    if (!HandleImportCall(st, st.Rip, impName, isDyn, phase2Blk: null, isPhase2: false, out string? impErr))
                    {
                        failReason = impErr;
                        return false;
                    }
                    continue;
                }

                var insn = DecodeInsn(st, st.Rip);
                if (insn.ByteLength <= 0)
                {
                    var hex = new StringBuilder();
                    for (int bi = 0; bi < 16; bi++)
                    {
                        var be = ReadMem(st, st.Rip + (ulong)bi, 1, isPhase2: true);
                        hex.Append(be.IsConst ? $"{be.ConcreteValue:X2} " : "?? ");
                    }
                    string heapDump = "";
                    foreach (var (s, e) in _executableHeapRanges)
                    {
                        if (st.Rip >= s && st.Rip < e)
                        {
                            var hd = new StringBuilder();
                            ulong p = Math.Max(s, st.Rip >= 0x60 ? st.Rip - 0x60 : s);
                            hd.Append($" heap@0x{s:X}..0x{st.Rip:X}=[");
                            for (ulong a = s; a < Math.Min(e, s + 0x420); a++)
                            {
                                if (st.Mem.TryGetValue(a, out var mb))
                                    hd.Append(mb.IsConst ? $"{mb.ConcreteValue:X2}" : "??");
                                else
                                    hd.Append("..");
                            }
                            hd.Append(']');
                            heapDump = hd.ToString();
                            break;
                        }
                    }
                    string csInfo = st.CallStack.Count > 0 ? $" ret=0x{st.CallStack.Peek():X}" : "";
                    failReason = $"Decode failure at 0x{st.Rip:X} bytes=[{hex.ToString().TrimEnd()}]{csInfo}{heapDump}";
                    return false;
                }

                if (insn.Mnemonic.StartsWith('j') && insn.Mnemonic != "jmp")
                {
                    ulong rspVal = st.Gprs[4].IsConst ? st.Gprs[4].ConcreteValue : 0;
                    var lk = (st.Rip, rspVal);
                    p1Loops[lk] = p1Loops.TryGetValue(lk, out int n) ? n + 1 : 1;
                    if (p1Loops[lk] > 50_000)
                    {
                        failReason = $"Phase 1 exceeded loop bound at 0x{st.Rip:X}";
                        return false;
                    }
                }

                if (!StepInstruction(st, insn, info, phase2Blk: null, isPhase2: false, out bool blkDone, out string? stepErr))
                {
                    failReason = stepErr ?? $"Unsupported instruction '{insn.Mnemonic}' at 0x{st.Rip:X}";
                    return false;
                }
                if (blkDone)
                {
                    failReason = $"Unexpected block termination at 0x{st.Rip:X}";
                    return false;
                }
            }

            failReason = $"Phase 1 exceeded instruction budget (last RIP=0x{st.Rip:X}).";
            return false;
        }

        // =====================================================================
        // 4. PHASE 2: SPECIALIZED BYTECODE DEVITUALIZATION
        // =====================================================================

        private bool ExploreBlockPhase2(
            StaticBasicBlock blk,
            ExecState st,
            DispatcherCallSiteInfo info,
            Queue<(int BlockId, ExecState State)> worklist,
            int maxBlocks,
            out string? failReason)
        {
            failReason = null;
            int localSteps = 0;
            int maxLocalSteps = Math.Max(_options.MaxInstructionsPerBlock, 2_000_000);

            // Dispatcher VIP-discovery tracking window
            int fetchWindowRemaining = 0;
            var gprMemOrigin = new ulong[16];

            while (localSteps++ < maxLocalSteps && _totalHostInsns < 15_000_000)
            {
                if (st.Rip == SyntheticRetAddr)
                {
                    FinalizeExitBlock(blk, st);
                    return true;
                }

                if (TryResolveAnyImport(st.Rip, out string? impName, out bool isDyn) && impName != null)
                {
                    if (!HandleImportCall(st, st.Rip, impName, isDyn, blk, isPhase2: true, out string? impErr))
                    {
                        failReason = impErr;
                        return false;
                    }
                    if (blk.Terminator.Kind != TerminatorKind.Unresolved)
                        return true;
                    continue;
                }

                // Check dispatcher loop header checkpoint
                if (info.DispatcherLoopHeaders.Contains(st.Rip) &&
                    st.CallStack.Count <= 8)
                {
                    blk.HandlersExecuted++;
                    _totalHandlers++;
                    fetchWindowRemaining = 80;
                    Array.Clear(gprMemOrigin);

                    if (_totalHandlers > 50_000)
                    {
                        failReason = $"Exceeded 50,000 VM dispatch iterations at 0x{st.Rip:X}";
                        return false;
                    }

                    // Merge existing loop headers or widen true loops on symbolic/bounded concrete paths;
                    // do not split brand-new VIPs on first visit after a symbolic branch.
                    var key = BuildVipKey(st);
                    st.PathVipVisits[key] = st.PathVipVisits.TryGetValue(key, out int vc) ? vc + 1 : 1;

                    if (localSteps > 1 &&
                        (_vipCheckpoints.ContainsKey(key) ||
                         (st.HasSymbolicControl && st.PathVipVisits[key] >= 2) ||
                         (!st.HasSymbolicControl && st.PathVipVisits[key] >= 256)))
                    {
                        if (_vipCheckpoints.TryGetValue(key, out int existingId))
                        {
                            if (existingId != blk.Id)
                            {
                                blk.Terminator = new StaticBlockTerminator
                                {
                                    Kind = TerminatorKind.Jump,
                                    TargetBlockId = existingId,
                                    TargetVa = st.Rip
                                };
                                blk.Successors.Add(existingId);
                                RecordEdgeOutputs(blk, st);
                                WidenCheckpointIfNeeded(existingId, st, worklist);
                                return true;
                            }
                        }
                        else if (_blocks.Count < maxBlocks)
                        {
                            int nextId = CreateCheckpointBlock(key, st.Rip, st);
                            blk.Terminator = new StaticBlockTerminator
                            {
                                Kind = TerminatorKind.Jump,
                                TargetBlockId = nextId,
                                TargetVa = st.Rip
                            };
                            blk.Successors.Add(nextId);
                            RecordEdgeOutputs(blk, st);
                            worklist.Enqueue((nextId, st.Clone()));
                            return true;
                        }
                    }
                }

                var insn = DecodeInsn(st, st.Rip);
                if (insn.ByteLength <= 0)
                {
                    var hex = new StringBuilder();
                    for (int bi = 0; bi < 16; bi++)
                    {
                        var be = ReadMem(st, st.Rip + (ulong)bi, 1, isPhase2: true);
                        hex.Append(be.IsConst ? $"{be.ConcreteValue:X2} " : "?? ");
                    }
                    string heapDump = "";
                    foreach (var (s, e) in _executableHeapRanges)
                    {
                        if (st.Rip >= s && st.Rip < e)
                        {
                            var hd = new StringBuilder();
                            ulong p = Math.Max(s, st.Rip >= 0x60 ? st.Rip - 0x60 : s);
                            hd.Append($" heap@0x{s:X}..0x{st.Rip:X}=[");
                            for (ulong a = s; a < Math.Min(e, s + 0x420); a++)
                            {
                                if (st.Mem.TryGetValue(a, out var mb))
                                    hd.Append(mb.IsConst ? $"{mb.ConcreteValue:X2}" : "??");
                                else
                                    hd.Append("..");
                            }
                            hd.Append(']');
                            heapDump = hd.ToString();
                            break;
                        }
                    }
                    string csInfo = st.CallStack.Count > 0 ? $" ret=0x{st.CallStack.Peek():X}" : "";
                    failReason = $"Decode failure at 0x{st.Rip:X} bytes=[{hex.ToString().TrimEnd()}]{csInfo}{heapDump}";
                    return false;
                }

                // Track memory-resident VIP pointers during dispatcher fetch prefix
                if (fetchWindowRemaining > 0)
                {
                    fetchWindowRemaining--;
                    TrackVipProvenance(st, insn, gprMemOrigin);
                }

                blk.HostInstructionsExecuted++;
                _totalHostInsns++;

                // Intercept Phase-2 symbolic JCC before StepInstruction to cleanly fork CFG blocks
                if (insn.Mnemonic.StartsWith('j') && insn.Mnemonic != "jmp")
                {
                    var rawCond = EvalJcc(st, insn.Mnemonic);
                    var cond = SimplifyFast(rawCond);
                    ulong fallthrough = st.Rip + (ulong)insn.ByteLength;
                    ulong target = insn.Operands.Length > 0 && insn.Operands[0].Type == X86OperandType.Immediate
                        ? unchecked((ulong)insn.Operands[0].Immediate)
                        : fallthrough;

                    if (cond.IsConst)
                    {
                        st.Rip = cond.IsOne ? target : fallthrough;
                        continue;
                    }

                    if (_blocks.Count + 2 > maxBlocks)
                    {
                        failReason = $"Exceeded maxBlocks ({maxBlocks}) on symbolic branch at 0x{st.Rip:X}";
                        return false;
                    }

                    var tState = st.Clone();
                    tState.Rip = target;
                    tState.HasSymbolicControl = true;

                    var fState = st.Clone();
                    fState.Rip = fallthrough;
                    fState.HasSymbolicControl = true;

                    RecordEdgeOutputs(blk, st);
                    var tBlk = CreateBlock(target, tState, null);
                    var fBlk = CreateBlock(fallthrough, fState, null);

                    blk.Terminator = new StaticBlockTerminator
                    {
                        Kind = TerminatorKind.CondBranch,
                        Condition = cond,
                        TrueBlockId = tBlk.Id,
                        FalseBlockId = fBlk.Id,
                        TrueVa = target,
                        FalseVa = fallthrough
                    };
                    blk.Successors.Add(tBlk.Id);
                    blk.Successors.Add(fBlk.Id);

                    worklist.Enqueue((tBlk.Id, tState));
                    worklist.Enqueue((fBlk.Id, fState));
                    return true;
                }

                if (!StepInstruction(st, insn, info, blk, isPhase2: true, out bool blkTerminated, out string? stepErr))
                {
                    failReason = stepErr ?? $"Unsupported instruction '{insn.Mnemonic}' at 0x{st.Rip:X}";
                    return false;
                }

                if (blkTerminated)
                    return true;
            }

            failReason = $"Phase 2 exceeded per-block or total budget at 0x{st.Rip:X}";
            return false;
        }

        private void TrackVipProvenance(ExecState st, DecodedInsn insn, ulong[] gprMemOrigin)
        {
            string m = insn.Mnemonic;
            var ops = insn.Operands;
            if (ops.Length < 2)
                return;

            // If reading a memory operand whose base/index came from a tracked VM/stack slot,
            // that slot is very likely the interpreter's VIP / VPC!
            for (int i = 0; i < ops.Length; i++)
            {
                if (ops[i].Type == X86OperandType.Memory)
                {
                    var mem = ops[i].Mem;
                    if (mem.Base is { IsGpr: true } b && b.BaseIdx != 4 && gprMemOrigin[b.BaseIdx] != 0)
                        AddDiscoveredVipMemSlot(gprMemOrigin[b.BaseIdx]);
                    if (mem.Index is { IsGpr: true } idx && idx.BaseIdx != 4 && gprMemOrigin[idx.BaseIdx] != 0)
                        AddDiscoveredVipMemSlot(gprMemOrigin[idx.BaseIdx]);
                }
            }

            if (ops[0].Type != X86OperandType.Register || ops[0].Reg is not { IsGpr: true } dstReg || dstReg.BaseIdx == 4)
                return;

            int dst = dstReg.BaseIdx;
            if (m is "mov" or "movzx" or "movsx" or "movsxd")
            {
                if (ops[1].Type == X86OperandType.Memory && ops[1].Mem.Segment == null)
                {
                    if (TryEvalMemAddress(st, ops[1].Mem, out ulong memAddr) && IsTrackableSlot(memAddr))
                        gprMemOrigin[dst] = memAddr;
                    else
                        gprMemOrigin[dst] = 0;
                }
                else if (ops[1].Type == X86OperandType.Register && ops[1].Reg is { IsGpr: true } srcReg)
                {
                    gprMemOrigin[dst] = gprMemOrigin[srcReg.BaseIdx];
                }
                else
                {
                    gprMemOrigin[dst] = 0;
                }
            }
            else if (m is "lea" && ops[1].Type == X86OperandType.Memory)
            {
                var mem = ops[1].Mem;
                ulong orig = 0;
                if (mem.Base is { IsGpr: true } b && gprMemOrigin[b.BaseIdx] != 0) orig = gprMemOrigin[b.BaseIdx];
                else if (mem.Index is { IsGpr: true } ix && gprMemOrigin[ix.BaseIdx] != 0) orig = gprMemOrigin[ix.BaseIdx];
                gprMemOrigin[dst] = orig;
            }
            else if (m is not ("add" or "sub" or "inc" or "dec"))
            {
                gprMemOrigin[dst] = 0;
            }
        }

        private bool IsTrackableSlot(ulong addr)
        {
            return (addr >= StackLow && addr < StackHigh) ||
                   (addr >= SyntheticHeapBase && addr < _nextHeapPtr) ||
                   _image.IsWritableGlobalAddress(addr);
        }

        private void AddDiscoveredVipMemSlot(ulong addr)
        {
            if (!_discoveredVipMemSlots.Contains(addr) && _discoveredVipMemSlots.Count < 8)
                _discoveredVipMemSlots.Add(addr);
        }

        private VipCheckpointKey BuildVipKey(ExecState st)
        {
            ulong csHash = 14695981039346656037UL;
            foreach (ulong ra in st.CallStack)
            {
                csHash ^= ra;
                csHash *= 1099511628211UL;
            }

            var vals = new ulong[_discoveredVipMemSlots.Count + _discoveredVipGprs.Count];
            int k = 0;
            foreach (ulong s in _discoveredVipMemSlots)
            {
                var v = ReadMem(st, s, 8, isPhase2: true);
                vals[k++] = v.IsConst ? v.ConcreteValue : 0xDEAD_0000_0000_0001UL;
            }
            foreach (int r in _discoveredVipGprs)
                vals[k++] = st.Gprs[r].IsConst ? st.Gprs[r].ConcreteValue : 0xDEAD_0000_0000_0002UL;

            return new VipCheckpointKey(st.Rip, st.CallStack.Count, csHash, st.CurrentBytecodePtr, vals);
        }

        private StaticBasicBlock CreateBlock(ulong entryVa, ExecState st, VipCheckpointKey? key)
        {
            var b = new StaticBasicBlock
            {
                Id = _blocks.Count,
                Label = _blocks.Count == 0 ? $"entry_{entryVa:X}" : $"loc_{_blocks.Count}_{entryVa:X}",
                EntryVa = entryVa
            };
            _blocks.Add(b);
            if (key != null)
                _vipCheckpoints[key] = b.Id;
            foreach (ulong slotAddr in _discoveredVipMemSlots)
            {
                var curVal = ReadMem(st, slotAddr, 8, isPhase2: true);
                if (curVal.IsConst)
                    b.InitialConcreteVmSlots[GetOrAssignNegSlotOffset(slotAddr)] = curVal.ConcreteValue;
            }
            for (int r = 0; r < 16; r++)
            {
                if (st.Gprs[r].IsConst)
                    b.InitialConcreteGprs[r] = st.Gprs[r].ConcreteValue;
            }
            return b;
        }

        private int CreateCheckpointBlock(VipCheckpointKey key, ulong entryVa, ExecState st)
        {
            var b = CreateBlock(entryVa, st, key);
            return b.Id;
        }

        private void RecordEdgeOutputs(StaticBasicBlock pred, ExecState st)
        {
            foreach (ulong slotAddr in _discoveredVipMemSlots)
                pred.OutputVmSlots[GetOrAssignNegSlotOffset(slotAddr)] = ReadMem(st, slotAddr, 8, isPhase2: true);
            for (int r = 0; r < 16; r++)
                pred.OutputGprs[r] = SimplifyFast(st.Gprs[r]);
            pred.OutputRflags = SimplifyFast(st.PackRflags(_arena));
        }

        private void WidenCheckpointIfNeeded(int targetId, ExecState incomingState, Queue<(int BlockId, ExecState State)> worklist)
        {
            var target = _blocks[targetId];
            bool needReexplore = false;
            var wideState = incomingState.Clone();

            foreach (ulong slotAddr in _discoveredVipMemSlots)
            {
                long negOff = GetOrAssignNegSlotOffset(slotAddr);
                var incVal = ReadMem(incomingState, slotAddr, 8, isPhase2: true);
                if (target.InitialConcreteVmSlots.TryGetValue(negOff, out ulong initC) &&
                    (!incVal.IsConst || incVal.ConcreteValue != initC) &&
                    target.WidenedVmSlots.Add(negOff))
                {
                    needReexplore = true;
                }
                if (target.WidenedVmSlots.Contains(negOff))
                {
                    if (!target.InputVmSlots.TryGetValue(negOff, out var phiSym))
                    {
                        phiSym = _arena.SymInput($"phi_{target.Id}_vm_{(-negOff):X}", 64);
                        target.InputVmSlots[negOff] = phiSym;
                    }
                    WriteMem(wideState, _arena.Const(slotAddr, 64), phiSym, 8, null, 0, recordStore: false);
                }
            }

            if (needReexplore)
            {
                target.Statements.Clear();
                target.Successors.Clear();
                target.Terminator = new StaticBlockTerminator { Kind = TerminatorKind.Unresolved };
                worklist.Enqueue((targetId, wideState));
            }
        }

        private long GetOrAssignNegSlotOffset(ulong slotAddr)
        {
            if (!_slotToNegOffset.TryGetValue(slotAddr, out long neg))
            {
                neg = _nextNegSlotOffset;
                _nextNegSlotOffset -= 8;
                _slotToNegOffset[slotAddr] = neg;
            }
            return neg;
        }

        private void FinalizeExitBlock(StaticBasicBlock blk, ExecState st)
        {
            var finalGprs = new IrExpr[16];
            for (int r = 0; r < 16; r++)
            {
                if (r == 4)
                {
                    finalGprs[r] = _arena.Add(_arena.SymInput("rsp", 64), _arena.Const(8, 64));
                    continue;
                }
                var simp = SimplifyFast(st.Gprs[r]);
                if (CalleeSavedGprs.Contains(r) && simp.IsConst && simp.ConcreteValue == _entryCalleeSavedGprs[r])
                    finalGprs[r] = _arena.SymInput(X86InstructionCache.Gpr64Names[r], 64);
                else
                    finalGprs[r] = simp;
            }

            blk.Terminator = new StaticBlockTerminator
            {
                Kind = TerminatorKind.Exit,
                AtVa = st.Rip,
                FinalGprs = finalGprs,
                FinalRflags = SimplifyFast(st.PackRflags(_arena))
            };
        }

        // =====================================================================
        // 5. X86-64 INSTRUCTION EXECUTION
        // =====================================================================

        private DecodedInsn DecodeInsn(ExecState st, ulong rip)
        {
            if (rip >= SyntheticHeapBase && rip < _nextHeapPtr)
            {
                bool inExecHeap = false;
                foreach (var (s, e) in _executableHeapRanges)
                {
                    if (rip >= s && rip < e) { inExecHeap = true; break; }
                }
                if (inExecHeap)
                {
                    Span<byte> heapBuf = stackalloc byte[15];
                    int n = 0;
                    for (int i = 0; i < 15; i++)
                    {
                        if (st.Mem.TryGetValue(rip + (ulong)i, out var be))
                        {
                            if (!be.IsConst) break;
                            heapBuf[i] = (byte)be.ConcreteValue;
                            n++;
                        }
                        else if (n > 0)
                        {
                            // Zero-initialized heap tail byte within executable allocation
                            heapBuf[i] = 0;
                            n++;
                        }
                        else break;
                    }
                    if (n > 0)
                        return _decoder.DecodeBytesNoCache(rip, heapBuf[..n]);
                }
            }

            Span<byte> buf = stackalloc byte[16];
            if (!_image.TryReadBytes(rip, buf))
                return new DecodedInsn { Mnemonic = "invalid", ByteLength = 0 };
            return _decoder.DecodeBytes(rip, buf);
        }

        private bool StepInstruction(
            ExecState st,
            DecodedInsn insn,
            DispatcherCallSiteInfo info,
            StaticBasicBlock? phase2Blk,
            bool isPhase2,
            out bool blockTerminated,
            out string? error)
        {
            blockTerminated = false;
            error = null;
            string m = insn.Mnemonic;
            var ops = insn.Operands;
            ulong curIp = st.Rip;
            ulong fallthroughIp = curIp + (ulong)insn.ByteLength;

            // Handle REP/REPE/REPNE string prefixes first
            if ((insn.HasRepPrefix || insn.HasRepNePrefix) &&
                m is "movsb" or "movsw" or "movsd" or "movsq" or "stosb" or "stosw" or "stosd" or "stosq" or "cmpsb" or "scasb")
            {
                if (!ExecuteRepStringOp(st, insn, phase2Blk, isPhase2, out error))
                    return false;
                st.Rip = fallthroughIp;
                return true;
            }

            switch (m)
            {
                case "nop" or "endbr64" or "endbr32" or "pause" or "wait" or "fwait"
                  or "stmxcsr" or "ldmxcsr" or "vzeroupper" or "vzeroall"
                  or "prefetch" or "prefetcht0" or "prefetcht1" or "prefetcht2" or "prefetchnta" or "prefetchw"
                  or "clflush" or "clflushopt" or "lfence" or "mfence" or "sfence":
                {
                    if (m == "stmxcsr" && ops.Length > 0 && ops[0].Type == X86OperandType.Memory)
                        WriteMemOp(st, ops[0].Mem, _arena.Const(0x1F80, 32), 4, phase2Blk, curIp, isPhase2);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "clc": st.CF = _arena.Const(0, 1); st.Rip = fallthroughIp; return true;
                case "stc": st.CF = _arena.Const(1, 1); st.Rip = fallthroughIp; return true;
                case "cmc": st.CF = _arena.Not(st.CF); st.Rip = fallthroughIp; return true;
                case "cld": st.DF = _arena.Const(0, 1); st.Rip = fallthroughIp; return true;
                case "std": st.DF = _arena.Const(1, 1); st.Rip = fallthroughIp; return true;

                case "cpuid":
                {
                    uint leaf = st.Gprs[0].IsConst ? (uint)st.Gprs[0].ConcreteValue : 0;
                    uint sub = st.Gprs[1].IsConst ? (uint)st.Gprs[1].ConcreteValue : 0;
                    var (eax, ebx, ecx, edx) = EvalCpuid(leaf, sub);
                    st.Gprs[0] = _arena.Const(eax, 64);
                    st.Gprs[3] = _arena.Const(ebx, 64);
                    st.Gprs[1] = _arena.Const(ecx, 64);
                    st.Gprs[2] = _arena.Const(edx, 64);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "rdtsc":
                {
                    _perfCounter += 137;
                    st.Gprs[0] = _arena.Const(_perfCounter & 0xFFFFFFFFUL, 64);
                    st.Gprs[2] = _arena.Const(_perfCounter >> 32, 64);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "xgetbv":
                {
                    st.Gprs[0] = _arena.Const(7, 64);
                    st.Gprs[2] = _arena.Const(0, 64);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "mov" or "movabs":
                {
                    var val = ReadOp(st, insn, 1, 0, isPhase2);
                    WriteOp(st, insn, 0, val, phase2Blk, curIp, isPhase2);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "movzx" or "movsx" or "movsxd":
                {
                    int dstW = Math.Max(8, ops[0].ByteSize * 8);
                    int srcW = ops[1].ByteSize > 0 ? ops[1].ByteSize * 8 : (m == "movsxd" ? 32 : 8);
                    var raw = ReadOp(st, insn, 1, srcW, isPhase2);
                    var ext = m == "movzx" ? _arena.ZExt(raw, dstW) : _arena.SExt(raw, dstW);
                    WriteOp(st, insn, 0, ext, phase2Blk, curIp, isPhase2);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "lea":
                {
                    if (!TryEvalMemAddressExpr(st, insn, ops[1].Mem, out var addr))
                    {
                        error = $"Failed LEA address eval at 0x{curIp:X}";
                        return false;
                    }
                    int dw = Math.Max(16, ops[0].ByteSize * 8);
                    var trimmed = dw == 64 ? addr : _arena.Extract(addr, 0, dw);
                    WriteOp(st, insn, 0, trimmed, phase2Blk, curIp, isPhase2);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "xchg":
                {
                    int w = Math.Max(8, ops[0].ByteSize * 8);
                    var a = ReadOp(st, insn, 0, w, isPhase2);
                    var b = ReadOp(st, insn, 1, w, isPhase2);
                    WriteOp(st, insn, 0, b, phase2Blk, curIp, isPhase2);
                    WriteOp(st, insn, 1, a, phase2Blk, curIp, isPhase2);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "cbw":
                    st.WriteSlice(_arena, X86InstructionCache.RegSlices["ax"], _arena.SExt(_arena.Extract(st.Gprs[0], 0, 8), 16));
                    st.Rip = fallthroughIp;
                    return true;
                case "cwde":
                    st.Gprs[0] = _arena.ZExt(_arena.SExt(_arena.Extract(st.Gprs[0], 0, 16), 32), 64);
                    st.Rip = fallthroughIp;
                    return true;
                case "cdqe":
                    st.Gprs[0] = _arena.SExt(_arena.Extract(st.Gprs[0], 0, 32), 64);
                    st.Rip = fallthroughIp;
                    return true;
                case "cwd":
                    st.WriteSlice(_arena, X86InstructionCache.RegSlices["dx"], _arena.Extract(_arena.SExt(_arena.Extract(st.Gprs[0], 0, 16), 32), 16, 16));
                    st.Rip = fallthroughIp;
                    return true;
                case "cdq":
                    st.Gprs[2] = _arena.ZExt(_arena.Extract(_arena.SExt(_arena.Extract(st.Gprs[0], 0, 32), 64), 32, 32), 64);
                    st.Rip = fallthroughIp;
                    return true;
                case "cqo":
                    st.Gprs[2] = _arena.AShr(st.Gprs[0], _arena.Const(63, 64));
                    st.Rip = fallthroughIp;
                    return true;

                case "push":
                {
                    int w = ops[0].ByteSize == 2 ? 2 : 8;
                    var val = ReadOp(st, insn, 0, w * 8, isPhase2);
                    if (val.Bits < w * 8) val = _arena.SExt(val, w * 8);
                    var newRsp = SimplifyFast(_arena.Sub(st.Gprs[4], _arena.Const((ulong)w, 64)));
                    st.Gprs[4] = newRsp;
                    WriteMem(st, newRsp, val, w, phase2Blk, curIp, recordStore: isPhase2);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "pop":
                {
                    int w = ops[0].ByteSize == 2 ? 2 : 8;
                    var oldRsp = SimplifyFast(st.Gprs[4]);
                    var popped = ReadMemExpr(st, oldRsp, w, isPhase2);
                    st.Gprs[4] = SimplifyFast(_arena.Add(oldRsp, _arena.Const((ulong)w, 64)));
                    WriteOp(st, insn, 0, popped, phase2Blk, curIp, isPhase2);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "pushfq" or "pushf":
                {
                    int w = m == "pushf" ? 2 : 8;
                    var newRsp = SimplifyFast(_arena.Sub(st.Gprs[4], _arena.Const((ulong)w, 64)));
                    st.Gprs[4] = newRsp;
                    var flags = w == 8 ? st.PackRflags(_arena) : _arena.Extract(st.PackRflags(_arena), 0, 16);
                    WriteMem(st, newRsp, flags, w, phase2Blk, curIp, recordStore: false);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "popfq" or "popf":
                {
                    int w = m == "popf" ? 2 : 8;
                    var oldRsp = SimplifyFast(st.Gprs[4]);
                    var popped = ReadMemExpr(st, oldRsp, w, isPhase2);
                    st.Gprs[4] = SimplifyFast(_arena.Add(oldRsp, _arena.Const((ulong)w, 64)));
                    st.WriteSlice(_arena, new RegSlice(17, 0, w * 8, "rflags"), popped);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "leave":
                {
                    var framePtr = SimplifyFast(st.Gprs[5]);
                    var savedRbp = ReadMemExpr(st, framePtr, 8, isPhase2);
                    st.Gprs[5] = savedRbp;
                    st.Gprs[4] = SimplifyFast(_arena.Add(framePtr, _arena.Const(8, 64)));
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "add":
                {
                    int w = Math.Max(8, ops[0].ByteSize * 8);
                    var a = ReadOp(st, insn, 0, w, isPhase2);
                    var b = ReadOp(st, insn, 1, w, isPhase2);
                    var res = _arena.Add(a, b);
                    WriteOp(st, insn, 0, res, phase2Blk, curIp, isPhase2);
                    SetAddFlags(st, a, b, res);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "adc":
                {
                    int w = Math.Max(8, ops[0].ByteSize * 8);
                    var a = ReadOp(st, insn, 0, w, isPhase2);
                    var b = ReadOp(st, insn, 1, w, isPhase2);
                    var cfExt = _arena.ZExt(st.CF, w);
                    var res = _arena.Add(_arena.Add(a, b), cfExt);
                    WriteOp(st, insn, 0, res, phase2Blk, curIp, isPhase2);
                    st.CF = st.CF.IsZero ? _arena.Ult(res, a) : _arena.Select(st.CF, _arena.Ule(res, a), _arena.Ult(res, a));
                    SetAddFlags(st, a, b, res, keepCf: true);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "xadd":
                {
                    int w = Math.Max(8, ops[0].ByteSize * 8);
                    var a = ReadOp(st, insn, 0, w, isPhase2);
                    var b = ReadOp(st, insn, 1, w, isPhase2);
                    var res = _arena.Add(a, b);
                    WriteOp(st, insn, 1, a, phase2Blk, curIp, isPhase2);
                    WriteOp(st, insn, 0, res, phase2Blk, curIp, isPhase2);
                    SetAddFlags(st, a, b, res);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "sub" or "cmp":
                {
                    int w = Math.Max(8, ops[0].ByteSize * 8);
                    var a = ReadOp(st, insn, 0, w, isPhase2);
                    var b = ReadOp(st, insn, 1, w, isPhase2);
                    var res = _arena.Sub(a, b);
                    if (m == "sub")
                        WriteOp(st, insn, 0, res, phase2Blk, curIp, isPhase2);
                    SetSubFlags(st, a, b, res);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "sbb":
                {
                    int w = Math.Max(8, ops[0].ByteSize * 8);
                    var a = ReadOp(st, insn, 0, w, isPhase2);
                    var b = ReadOp(st, insn, 1, w, isPhase2);
                    var cfExt = _arena.ZExt(st.CF, w);
                    var res = _arena.Sub(_arena.Sub(a, b), cfExt);
                    WriteOp(st, insn, 0, res, phase2Blk, curIp, isPhase2);
                    st.CF = st.CF.IsZero ? _arena.Ult(a, b) : _arena.Select(st.CF, _arena.Ule(a, b), _arena.Ult(a, b));
                    SetSubFlags(st, a, b, res, keepCf: true);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "inc":
                {
                    int w = Math.Max(8, ops[0].ByteSize * 8);
                    var a = ReadOp(st, insn, 0, w, isPhase2);
                    var one = _arena.Const(1, w);
                    var res = _arena.Add(a, one);
                    WriteOp(st, insn, 0, res, phase2Blk, curIp, isPhase2);
                    SetAddFlags(st, a, one, res, keepCf: true);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "dec":
                {
                    int w = Math.Max(8, ops[0].ByteSize * 8);
                    var a = ReadOp(st, insn, 0, w, isPhase2);
                    var one = _arena.Const(1, w);
                    var res = _arena.Sub(a, one);
                    WriteOp(st, insn, 0, res, phase2Blk, curIp, isPhase2);
                    SetSubFlags(st, a, one, res, keepCf: true);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "neg":
                {
                    int w = Math.Max(8, ops[0].ByteSize * 8);
                    var a = ReadOp(st, insn, 0, w, isPhase2);
                    var zero = _arena.Const(0, w);
                    var res = _arena.Neg(a);
                    WriteOp(st, insn, 0, res, phase2Blk, curIp, isPhase2);
                    SetSubFlags(st, zero, a, res);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "not":
                {
                    int w = Math.Max(8, ops[0].ByteSize * 8);
                    var a = ReadOp(st, insn, 0, w, isPhase2);
                    WriteOp(st, insn, 0, _arena.Not(a), phase2Blk, curIp, isPhase2);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "and" or "test" or "or" or "xor":
                {
                    int w = Math.Max(8, ops[0].ByteSize * 8);
                    var a = ReadOp(st, insn, 0, w, isPhase2);
                    var b = ReadOp(st, insn, 1, w, isPhase2);
                    IrExpr res = m switch
                    {
                        "or" => _arena.Or(a, b),
                        "xor" => _arena.Xor(a, b),
                        _ => _arena.And(a, b)
                    };
                    if (m != "test")
                        WriteOp(st, insn, 0, res, phase2Blk, curIp, isPhase2);
                    st.CF = _arena.Const(0, 1);
                    st.OF = _arena.Const(0, 1);
                    st.AF = _arena.Const(0, 1);
                    SetSzpFlags(st, res);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "bswap":
                {
                    var a = ReadOp(st, insn, 0, 0, isPhase2);
                    WriteOp(st, insn, 0, _arena.Bswap(a), phase2Blk, curIp, isPhase2);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "popcnt":
                {
                    var a = ReadOp(st, insn, 1, 0, isPhase2);
                    WriteOp(st, insn, 0, _arena.Popcnt(a), phase2Blk, curIp, isPhase2);
                    st.ZF = _arena.Eq(a, _arena.Const(0, a.Bits));
                    st.CF = _arena.Const(0, 1);
                    st.OF = _arena.Const(0, 1);
                    st.SF = _arena.Const(0, 1);
                    st.PF = _arena.Const(0, 1);
                    st.AF = _arena.Const(0, 1);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "bsf" or "bsr":
                {
                    var src = ReadOp(st, insn, 1, 0, isPhase2);
                    st.ZF = _arena.Eq(src, _arena.Const(0, src.Bits));
                    var res = m == "bsf" ? _arena.Bsf(src) : _arena.Bsr(src);
                    if (src.IsZero)
                        res = ReadOp(st, insn, 0, src.Bits, isPhase2);
                    WriteOp(st, insn, 0, res, phase2Blk, curIp, isPhase2);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "bt" or "bts" or "btr" or "btc":
                {
                    int w = Math.Max(16, ops[0].ByteSize * 8);
                    var dst = ReadOp(st, insn, 0, w, isPhase2);
                    var idx = ReadOp(st, insn, 1, w, isPhase2);
                    var sh = _arena.And(idx, _arena.Const((ulong)(w - 1), w));
                    st.CF = _arena.Extract(_arena.LShr(dst, sh), 0, 1);
                    if (m != "bt")
                    {
                        var maskBit = _arena.Shl(_arena.Const(1, w), sh);
                        var nd = m == "bts" ? _arena.Or(dst, maskBit) :
                                 m == "btr" ? _arena.And(dst, _arena.Not(maskBit)) :
                                              _arena.Xor(dst, maskBit);
                        WriteOp(st, insn, 0, nd, phase2Blk, curIp, isPhase2);
                    }
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "shl" or "sal" or "shr" or "sar":
                {
                    int w = Math.Max(8, ops[0].ByteSize * 8);
                    var a = ReadOp(st, insn, 0, w, isPhase2);
                    var rawCnt = ops.Length >= 2 ? ReadOp(st, insn, 1, w, isPhase2) : _arena.Const(1, w);
                    ulong cntMask = w == 64 ? 0x3FUL : 0x1FUL;
                    var cnt = _arena.And(rawCnt, _arena.Const(cntMask, w));
                    var sA = SimplifyFast(a);
                    var sCnt = SimplifyFast(cnt);

                    if (sCnt.IsZero)
                    {
                        if (w == 32) WriteOp(st, insn, 0, sA, phase2Blk, curIp, isPhase2);
                        st.Rip = fallthroughIp;
                        return true;
                    }

                    var res = m switch
                    {
                        "shr" => _arena.LShr(sA, sCnt),
                        "sar" => _arena.AShr(sA, sCnt),
                        _ => _arena.Shl(sA, sCnt)
                    };
                    WriteOp(st, insn, 0, res, phase2Blk, curIp, isPhase2);
                    SetSzpFlags(st, res);

                    if (sCnt.IsConst)
                    {
                        int k = (int)sCnt.ConcreteValue;
                        if (k > 0 && k <= w)
                        {
                            st.CF = m is "shl" or "sal"
                                ? _arena.Extract(sA, w - k, 1)
                                : _arena.Extract(sA, k - 1, 1);
                            if (k == 1)
                            {
                                st.OF = m == "sar" ? _arena.Const(0, 1)
                                      : m == "shr" ? _arena.Extract(sA, w - 1, 1)
                                      : _arena.Xor(_arena.Extract(res, w - 1, 1), st.CF);
                            }
                        }
                    }
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "rol" or "ror":
                {
                    int w = Math.Max(8, ops[0].ByteSize * 8);
                    var a = ReadOp(st, insn, 0, w, isPhase2);
                    var rawCnt = ops.Length >= 2 ? ReadOp(st, insn, 1, w, isPhase2) : _arena.Const(1, w);
                    var cnt = _arena.And(rawCnt, _arena.Const(w == 64 ? 0x3FUL : 0x1FUL, w));
                    var res = m == "rol" ? _arena.Rol(a, cnt) : _arena.Ror(a, cnt);
                    WriteOp(st, insn, 0, res, phase2Blk, curIp, isPhase2);
                    if (!SimplifyFast(cnt).IsZero)
                    {
                        st.CF = m == "rol" ? _arena.Extract(res, 0, 1) : _arena.Extract(res, w - 1, 1);
                        if (SimplifyFast(cnt).IsOne)
                        {
                            st.OF = m == "rol"
                                ? _arena.Xor(_arena.Extract(res, w - 1, 1), st.CF)
                                : _arena.Xor(_arena.Extract(res, w - 1, 1), _arena.Extract(res, w - 2, 1));
                        }
                    }
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "shld" or "shrd":
                {
                    int w = Math.Max(16, ops[0].ByteSize * 8);
                    var dst = SimplifyFast(ReadOp(st, insn, 0, w, isPhase2));
                    var src = SimplifyFast(ReadOp(st, insn, 1, w, isPhase2));
                    var cnt = SimplifyFast(_arena.And(ReadOp(st, insn, 2, w, isPhase2), _arena.Const(w == 64 ? 0x3FUL : 0x1FUL, w)));
                    if (cnt.IsZero)
                    {
                        if (w == 32) WriteOp(st, insn, 0, dst, phase2Blk, curIp, isPhase2);
                        st.Rip = fallthroughIp;
                        return true;
                    }
                    IrExpr res;
                    if (cnt.IsConst && dst.IsConst && src.IsConst)
                    {
                        int k = (int)(cnt.ConcreteValue % (ulong)w);
                        if (k == 0) res = dst;
                        else
                        {
                            ulong rv = m == "shld"
                                ? (IrBitMath.SafeShl(dst.ConcreteValue, (ulong)k, w) | IrBitMath.SafeLShr(src.ConcreteValue, (ulong)(w - k), w))
                                : (IrBitMath.SafeLShr(dst.ConcreteValue, (ulong)k, w) | IrBitMath.SafeShl(src.ConcreteValue, (ulong)(w - k), w));
                            res = _arena.Const(rv, w);
                            st.CF = _arena.Const(m == "shld"
                                ? ((dst.ConcreteValue >> (w - k)) & 1)
                                : ((dst.ConcreteValue >> (k - 1)) & 1), 1);
                        }
                    }
                    else
                    {
                        res = _arena.Opaque(m, w, 0, -1, [dst, src, cnt]);
                    }
                    WriteOp(st, insn, 0, res, phase2Blk, curIp, isPhase2);
                    SetSzpFlags(st, res);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "mul":
                {
                    int w = Math.Max(8, ops[0].ByteSize * 8);
                    var s = SimplifyFast(ReadOp(st, insn, 0, w, isPhase2));
                    var a = SimplifyFast(_arena.Extract(st.Gprs[0], 0, w));
                    if (s.IsConst && a.IsConst)
                    {
                        UInt128 p = (UInt128)a.ConcreteValue * (UInt128)s.ConcreteValue;
                        ulong msk = IrBitMath.Mask(w);
                        ulong lo = (ulong)p & msk;
                        ulong hi = (ulong)(p >> w) & msk;
                        WriteMulResult(st, w, lo, hi);
                        var ov = _arena.Const(hi != 0 ? 1UL : 0UL, 1);
                        st.CF = ov; st.OF = ov;
                    }
                    else if (w == 8)
                    {
                        var p16 = _arena.Mul(_arena.ZExt(a, 16), _arena.ZExt(s, 16));
                        st.WriteSlice(_arena, X86InstructionCache.RegSlices["ax"], p16);
                        var ov = _arena.Ne(_arena.Extract(p16, 8, 8), _arena.Const(0, 8));
                        st.CF = ov; st.OF = ov;
                    }
                    else
                    {
                        var lo = _arena.Mul(a, s);
                        var hi = _arena.UMulHi(a, s);
                        if (w == 32) { st.Gprs[0] = _arena.ZExt(lo, 64); st.Gprs[2] = _arena.ZExt(hi, 64); }
                        else if (w == 64) { st.Gprs[0] = lo; st.Gprs[2] = hi; }
                        else { st.WriteSlice(_arena, X86InstructionCache.RegSlices["ax"], lo); st.WriteSlice(_arena, X86InstructionCache.RegSlices["dx"], hi); }
                        var ov = _arena.Ne(hi, _arena.Const(0, w));
                        st.CF = ov; st.OF = ov;
                    }
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "imul":
                {
                    int w = Math.Max(8, ops[0].ByteSize * 8);
                    if (ops.Length == 1)
                    {
                        var s = SimplifyFast(ReadOp(st, insn, 0, w, isPhase2));
                        var a = SimplifyFast(_arena.Extract(st.Gprs[0], 0, w));
                        if (s.IsConst && a.IsConst)
                        {
                            Int128 p = IrBitMath.SignExtendSigned(a.ConcreteValue, w) * IrBitMath.SignExtendSigned(s.ConcreteValue, w);
                            ulong msk = IrBitMath.Mask(w);
                            WriteMulResult(st, w, (ulong)p & msk, (ulong)(p >> w) & msk);
                            var ov = _arena.Const(p != IrBitMath.SignExtendSigned((ulong)p, w) ? 1UL : 0UL, 1);
                            st.CF = ov; st.OF = ov;
                        }
                        else
                        {
                            var lo = _arena.Mul(a, s);
                            var hi = _arena.SMulHi(a, s);
                            if (w == 8) st.WriteSlice(_arena, X86InstructionCache.RegSlices["ax"], _arena.Mul(_arena.SExt(a, 16), _arena.SExt(s, 16)));
                            else if (w == 32) { st.Gprs[0] = _arena.ZExt(lo, 64); st.Gprs[2] = _arena.ZExt(hi, 64); }
                            else if (w == 64) { st.Gprs[0] = lo; st.Gprs[2] = hi; }
                            else { st.WriteSlice(_arena, X86InstructionCache.RegSlices["ax"], lo); st.WriteSlice(_arena, X86InstructionCache.RegSlices["dx"], hi); }
                        }
                    }
                    else
                    {
                        var a = ReadOp(st, insn, ops.Length == 2 ? 0 : 1, w, isPhase2);
                        var b = ReadOp(st, insn, ops.Length == 2 ? 1 : 2, w, isPhase2);
                        WriteOp(st, insn, 0, _arena.Mul(a, b), phase2Blk, curIp, isPhase2);
                    }
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "div" or "idiv":
                {
                    int w = Math.Max(8, ops[0].ByteSize * 8);
                    var d = SimplifyFast(ReadOp(st, insn, 0, w, isPhase2));
                    var loIn = SimplifyFast(_arena.Extract(st.Gprs[0], 0, w == 8 ? 16 : w));
                    var hiIn = w == 8 ? _arena.Const(0, 8) : SimplifyFast(_arena.Extract(st.Gprs[2], 0, w));
                    if (d.IsConst && d.ConcreteValue != 0 && loIn.IsConst && hiIn.IsConst)
                    {
                        ulong q, rem;
                        if (m == "div")
                        {
                            UInt128 num = w == 8 ? loIn.ConcreteValue : (((UInt128)hiIn.ConcreteValue << w) | loIn.ConcreteValue);
                            q = (ulong)(num / d.ConcreteValue);
                            rem = (ulong)(num % d.ConcreteValue);
                        }
                        else
                        {
                            Int128 sd = IrBitMath.SignExtendSigned(d.ConcreteValue, w);
                            Int128 num = w == 8 ? (short)loIn.ConcreteValue : (((Int128)IrBitMath.SignExtendSigned(hiIn.ConcreteValue, w) << w) | loIn.ConcreteValue);
                            q = unchecked((ulong)(num / sd));
                            rem = unchecked((ulong)(num % sd));
                        }
                        if (w == 8) st.WriteSlice(_arena, X86InstructionCache.RegSlices["ax"], _arena.Const(((rem & 0xFF) << 8) | (q & 0xFF), 16));
                        else WriteMulResult(st, w, q & IrBitMath.Mask(w), rem & IrBitMath.Mask(w));
                    }
                    else if (w != 8 && hiIn.IsZero)
                    {
                        var q = m == "div" ? _arena.UDiv(loIn, d, 0) : _arena.SDiv(loIn, d, 0);
                        var rem = m == "div" ? _arena.URem(loIn, d, 0) : _arena.SRem(loIn, d, 0);
                        if (w == 32) { st.Gprs[0] = _arena.ZExt(q, 64); st.Gprs[2] = _arena.ZExt(rem, 64); }
                        else if (w == 64) { st.Gprs[0] = q; st.Gprs[2] = rem; }
                        else { st.WriteSlice(_arena, X86InstructionCache.RegSlices["ax"], q); st.WriteSlice(_arena, X86InstructionCache.RegSlices["dx"], rem); }
                    }
                    else
                    {
                        st.Gprs[0] = _arena.Opaque($"{m}_q", 64, 0, -1, [loIn, d]);
                        st.Gprs[2] = _arena.Opaque($"{m}_r", 64, 0, -1, [loIn, d]);
                    }
                    st.Rip = fallthroughIp;
                    return true;
                }

                case var setOp when setOp.StartsWith("set", StringComparison.Ordinal) && setOp.Length > 3:
                {
                    var bit = SimplifyFast(EvalCond(st, setOp[3..]));
                    WriteOp(st, insn, 0, _arena.ZExt(bit, 8), phase2Blk, curIp, isPhase2);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case var cmovOp when cmovOp.StartsWith("cmov", StringComparison.Ordinal):
                {
                    int w = Math.Max(16, ops[0].ByteSize * 8);
                    var cond = SimplifyFast(EvalCond(st, cmovOp[4..]));
                    var src = ReadOp(st, insn, 1, w, isPhase2);
                    var dst = ReadOp(st, insn, 0, w, isPhase2);
                    IrExpr res = cond.IsConst ? (cond.IsOne ? src : dst) : _arena.Select(cond, src, dst);
                    WriteOp(st, insn, 0, res, phase2Blk, curIp, isPhase2);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "cmpxchg":
                {
                    int w = Math.Max(8, ops[0].ByteSize * 8);
                    var dst = ReadOp(st, insn, 0, w, isPhase2);
                    var src = ReadOp(st, insn, 1, w, isPhase2);
                    var acc = _arena.Extract(st.Gprs[0], 0, w);
                    var eq = _arena.Eq(acc, dst);
                    SetSubFlags(st, acc, dst, _arena.Sub(acc, dst));
                    st.ZF = eq;
                    WriteOp(st, insn, 0, eq.IsConst ? (eq.IsOne ? src : dst) : _arena.Select(eq, src, dst), phase2Blk, curIp, isPhase2);
                    st.WriteSlice(_arena, X86InstructionCache.RegSlices[w switch { 8 => "al", 16 => "ax", 32 => "eax", _ => "rax" }],
                        eq.IsConst ? (eq.IsOne ? acc : dst) : _arena.Select(eq, acc, dst));
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "tzcnt" or "lzcnt":
                {
                    int w = Math.Max(16, ops[0].ByteSize * 8);
                    var src = SimplifyFast(ReadOp(st, insn, 1, w, isPhase2));
                    IrExpr res = src.IsConst
                        ? _arena.Const(m == "tzcnt"
                            ? (src.ConcreteValue == 0 ? (ulong)w : (ulong)BitOperations.TrailingZeroCount(src.ConcreteValue))
                            : (src.ConcreteValue == 0 ? (ulong)w : (ulong)(w - 1 - (63 - BitOperations.LeadingZeroCount(src.ConcreteValue)))), w)
                        : (m == "tzcnt" ? _arena.Bsf(src) : _arena.Opaque(m, w, 0, -1, [src]));
                    WriteOp(st, insn, 0, res, phase2Blk, curIp, isPhase2);
                    st.ZF = _arena.Eq(res, _arena.Const(0, w));
                    st.CF = _arena.Eq(src, _arena.Const(0, w));
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "jmp":
                {
                    var tgtExpr = SimplifyFast(ReadJumpOrCallTarget(st, insn, isPhase2));
                    if (!tgtExpr.IsConst)
                    {
                        error = $"Non-constant indirect jmp {tgtExpr} at 0x{curIp:X}";
                        return false;
                    }
                    ulong tgt = tgtExpr.ConcreteValue;
                    if (TryResolveAnyImport(tgt, out string? impName, out bool isDyn) && impName != null)
                    {
                        if (!HandleImportCall(st, tgt, impName, isDyn, phase2Blk, isPhase2, out error))
                            return false;
                        if (phase2Blk != null && phase2Blk.Terminator.Kind != TerminatorKind.Unresolved)
                            blockTerminated = true;
                        return true;
                    }
                    st.Rip = tgt;
                    return true;
                }

                case var j when j.StartsWith('j') && j != "jmp":
                {
                    // Phase 1 only (Phase 2 forks symbolic jcc before StepInstruction)
                    var cond = SimplifyFast(EvalJcc(st, j));
                    ulong targetIp = ops.Length > 0 && ops[0].Type == X86OperandType.Immediate
                        ? unchecked((ulong)ops[0].Immediate)
                        : fallthroughIp;
                    if (cond.IsConst)
                    {
                        st.Rip = cond.IsOne ? targetIp : fallthroughIp;
                        return true;
                    }
                    // Heuristic in Phase 1: prefer arm inside [CallerBeginVa, CallSiteVa] or fallthrough
                    bool tInCaller = targetIp >= info.CallerBeginVa && targetIp <= info.CallSiteVa;
                    bool fInCaller = fallthroughIp >= info.CallerBeginVa && fallthroughIp <= info.CallSiteVa;
                    st.Rip = (tInCaller && !fInCaller) || (targetIp <= info.CallSiteVa && targetIp > curIp && !fInCaller)
                        ? targetIp
                        : fallthroughIp;
                    return true;
                }

                case "call":
                {
                    var tgtExpr = SimplifyFast(ReadJumpOrCallTarget(st, insn, isPhase2));
                    if (!tgtExpr.IsConst)
                    {
                        if (!isPhase2)
                        {
                            ClobberVolatileRegs(st, "ind", _nextCallSeq++);
                            st.Rip = fallthroughIp;
                            return true;
                        }
                        if (phase2Blk != null)
                        {
                            EmitExternalCallStatement(phase2Blk, st, curIp, 0, $"ind_{curIp:X}");
                            ClobberVolatileRegs(st, $"ind_{curIp:X}", _nextCallSeq++);
                        }
                        st.Rip = fallthroughIp;
                        return true;
                    }

                    ulong tgt = tgtExpr.ConcreteValue;

                    // External/synthetic/IAT import call
                    if (TryResolveAnyImport(tgt, out string? impName, out bool isDyn) && impName != null)
                    {
                        var newRsp = SimplifyFast(_arena.Sub(st.Gprs[4], _arena.Const(8, 64)));
                        st.Gprs[4] = newRsp;
                        WriteMem(st, newRsp, _arena.Const(fallthroughIp, 64), 8, phase2Blk, curIp, recordStore: false);
                        if (!HandleImportCall(st, tgt, impName, isDyn, phase2Blk, isPhase2, out error))
                            return false;
                        if (phase2Blk != null && phase2Blk.Terminator.Kind != TerminatorKind.Unresolved)
                            blockTerminated = true;
                        return true;
                    }

                    // Internal PE executable function OR VirtualAlloc executable heap page: inline it!
                    if (_image.IsExecutableAddress(tgt) || IsExecutableHeapAddress(st, tgt))
                    {
                        bool allowCall = st.CallStack.Count < 32;
                        if (isPhase2 && tgt == _calleeVa)
                        {
                            ulong nextBc = st.Gprs[2].IsConst ? st.Gprs[2].ConcreteValue : 0;
                            allowCall = st.BytecodePtrStack.Count < 8 && nextBc != st.CurrentBytecodePtr && !st.BytecodePtrStack.Contains(nextBc);
                        }

                        if (allowCall)
                        {
                            var newRsp = SimplifyFast(_arena.Sub(st.Gprs[4], _arena.Const(8, 64)));
                            st.Gprs[4] = newRsp;
                            WriteMem(st, newRsp, _arena.Const(fallthroughIp, 64), 8, phase2Blk, curIp, recordStore: false);
                            st.CallStack.Push(fallthroughIp);
                            if (isPhase2 && tgt == _calleeVa)
                            {
                                st.BytecodePtrStack.Push(st.CurrentBytecodePtr);
                                st.CurrentBytecodePtr = st.Gprs[2].IsConst ? st.Gprs[2].ConcreteValue : 0;
                            }
                            st.Rip = tgt;
                            return true;
                        }
                    }

                    // Fallback external call
                    if (phase2Blk != null)
                        EmitExternalCallStatement(phase2Blk, st, curIp, tgt, _image.DescribeAddress(tgt) ?? $"sub_{tgt:X}");
                    ClobberVolatileRegs(st, $"sub_{tgt:X}", _nextCallSeq++);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "ret" or "retn":
                {
                    var oldRsp = SimplifyFast(st.Gprs[4]);
                    var retExpr = SimplifyFast(ReadMemExpr(st, oldRsp, 8, isPhase2));
                    int immBytes = ops.Length > 0 && ops[0].Type == X86OperandType.Immediate ? (int)ops[0].Immediate : 0;
                    st.Gprs[4] = SimplifyFast(_arena.Add(oldRsp, _arena.Const((ulong)(8 + immBytes), 64)));

                    if (!retExpr.IsConst)
                    {
                        error = $"Symbolic return address {retExpr} at 0x{curIp:X}";
                        return false;
                    }
                    ulong retVa = retExpr.ConcreteValue;
                    if (retVa == SyntheticRetAddr)
                    {
                        st.Rip = SyntheticRetAddr;
                        if (phase2Blk != null)
                        {
                            FinalizeExitBlock(phase2Blk, st);
                            blockTerminated = true;
                        }
                        return true;
                    }
                    if (st.CallStack.Count > 0 && st.CallStack.Peek() == retVa)
                    {
                        st.CallStack.Pop();
                        if (isPhase2 && st.BytecodePtrStack.Count > 0 && st.CallStack.Count < 32)
                        {
                            // Restore bytecode ptr when returning from recursive VM invocation
                            if (_image.TryGetFunctionBounds(curIp, out ulong fnBeg, out _) && fnBeg == _calleeVa &&
                                _image.TryGetFunctionBounds(retVa, out ulong rBeg, out _) && rBeg == _calleeVa)
                            {
                                st.CurrentBytecodePtr = st.BytecodePtrStack.Pop();
                            }
                        }
                    }
                    st.Rip = retVa;
                    return true;
                }

                case "syscall":
                {
                    uint ssn = st.Gprs[0].IsConst ? (uint)st.Gprs[0].ConcreteValue : 0;
                    int seq = _nextCallSeq++;
                    if (isPhase2 && phase2Blk != null)
                    {
                        var scStmt = new StaticBlockStatement
                        {
                            Kind = StaticStatementKind.Call,
                            OriginVa = curIp,
                            TargetVa = curIp,
                            TargetName = $"syscall_0x{ssn:X}",
                            IsSyscall = true
                        };
                        foreach (int argReg in new[] { 10, 2, 8, 9 }) // r10, rdx, r8, r9
                        {
                            var argExpr = SimplifyFast(st.Gprs[argReg]);
                            if (argExpr.IsConst && argExpr.ConcreteValue > 0x10000 &&
                                TryDetectReadableStringArg(st, argExpr.ConcreteValue, out string strLit))
                            {
                                argExpr = _arena.SymInput(strLit, 64);
                            }
                            scStmt.CallArgs.Add((X86InstructionCache.Gpr64Names[argReg], argExpr));
                        }
                        phase2Blk.Statements.Add(scStmt);
                    }

                    // General NtQuery*-style output-buffer symbolization when calling into kernel
                    if (st.Gprs[8].IsConst && st.Gprs[9].IsConst)
                    {
                        ulong outBuf = st.Gprs[8].ConcreteValue;
                        ulong outLen = st.Gprs[9].ConcreteValue;
                        if (((outBuf >= SyntheticHeapBase && outBuf < _nextHeapPtr) || (outBuf >= StackLow && outBuf < StackHigh)) &&
                            outLen is >= 1 and <= 8)
                        {
                            var outSym = _arena.SymInput($"out_syscall_{ssn:X}_{seq}", (int)outLen * 8);
                            WriteMem(st, _arena.Const(outBuf, 64), outSym, (int)outLen, null, 0, recordStore: false);
                        }
                        if (st.Gprs[4].IsConst)
                        {
                            var retLenPtr = SimplifyFast(ReadMem(st, st.Gprs[4].ConcreteValue + 0x28, 8, isPhase2));
                            if (retLenPtr.IsConst)
                            {
                                ulong rlp = retLenPtr.ConcreteValue;
                                if ((rlp >= SyntheticHeapBase && rlp < _nextHeapPtr) || (rlp >= StackLow && rlp < StackHigh))
                                    WriteMemConcrete(st, rlp, outLen, 4);
                            }
                        }
                    }

                    st.Gprs[0] = _arena.SymInput($"ret_syscall_{ssn:X}_{seq}", 64);
                    st.Gprs[1] = _arena.SymInput($"call_syscall_rcx_{seq}", 64);
                    st.Gprs[11] = _arena.SymInput($"call_syscall_r11_{seq}", 64);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "int3" or "ud2":
                {
                    if (phase2Blk != null)
                    {
                        FinalizeExitBlock(phase2Blk, st);
                        blockTerminated = true;
                        return true;
                    }
                    error = $"Trap instruction '{m}' at 0x{curIp:X}";
                    return false;
                }

                default:
                {
                    if (TryStepSimdOrFp(st, insn, phase2Blk, isPhase2, fallthroughIp))
                        return true;

                    if (m.StartsWith('j') || m.StartsWith("loop", StringComparison.Ordinal) ||
                        m is "call" or "ret" or "retn" or "retf" or "syscall" or "sysenter" or "int")
                    {
                        error = $"Unsupported control-flow '{m}' at 0x{curIp:X}";
                        return false;
                    }

                    // Safe symbolic over-approximation for unrecognized non-control-flow instruction
                    if (ops.Length > 0)
                    {
                        int x0 = GetXmmIdx(ops[0]);
                        if (x0 >= 0)
                        {
                            st.XmmLo[x0] = _arena.Opaque($"{m}_lo", 64, 0, -1, [st.XmmLo[x0]]);
                            st.XmmHi[x0] = _arena.Opaque($"{m}_hi", 64, 0, -1, [st.XmmHi[x0]]);
                        }
                        else if (ops[0].Type == X86OperandType.Register && ops[0].Reg is { IsGpr: true } reg0 && reg0.BaseIdx != 4)
                        {
                            int bits = Math.Max(8, reg0.BitWidth);
                            WriteOp(st, insn, 0, _arena.Opaque(m, bits, 0, -1, [st.ReadSlice(_arena, reg0)]), phase2Blk, curIp, isPhase2);
                        }
                        else if (ops[0].Type == X86OperandType.Memory)
                        {
                            int sz = Math.Clamp(ops[0].ByteSize, 1, 8);
                            WriteMemOp(st, ops[0].Mem, _arena.Opaque(m, sz * 8, 0, -1, [_arena.Const(curIp, 64)]), sz, phase2Blk, curIp, isPhase2);
                        }
                    }
                    st.Rip = fallthroughIp;
                    return true;
                }
            }
        }

        private bool ExecuteRepStringOp(ExecState st, DecodedInsn insn, StaticBasicBlock? phase2Blk, bool isPhase2, out string? error)
        {
            error = null;
            string m = insn.Mnemonic;
            int w = m[^1] switch { 'b' => 1, 'w' => 2, 'd' => 4, _ => 8 };
            ulong stepDir = st.DF.IsOne ? unchecked((ulong)-(long)w) : (ulong)w;

            if (!st.Gprs[1].IsConst)
            {
                error = $"Symbolic RCX on {m} at 0x{st.Rip:X}";
                return false;
            }
            ulong count = st.Gprs[1].ConcreteValue;
            if (count > 0x200000)
            {
                error = $"Excessive string op count 0x{count:X} at 0x{st.Rip:X}";
                return false;
            }

            ulong rdi = st.Gprs[7].IsConst ? st.Gprs[7].ConcreteValue : 0;
            ulong rsi = st.Gprs[6].IsConst ? st.Gprs[6].ConcreteValue : 0;

            if (m.StartsWith("stos", StringComparison.Ordinal))
            {
                if (!st.Gprs[7].IsConst) { error = "Symbolic RDI on stos"; return false; }
                var fillVal = _arena.Extract(st.Gprs[0], 0, w * 8);
                for (ulong i = 0; i < count; i++)
                {
                    WriteMem(st, _arena.Const(rdi, 64), fillVal, w, phase2Blk, st.Rip, recordStore: isPhase2 && count <= 16);
                    rdi = unchecked(rdi + stepDir);
                }
                st.Gprs[7] = _arena.Const(rdi, 64);
                st.Gprs[1] = _arena.Const(0, 64);
                return true;
            }

            if (m.StartsWith("movs", StringComparison.Ordinal))
            {
                if (!st.Gprs[7].IsConst || !st.Gprs[6].IsConst) { error = "Symbolic pointer on movs"; return false; }
                for (ulong i = 0; i < count; i++)
                {
                    var val = ReadMem(st, rsi, w, isPhase2);
                    WriteMem(st, _arena.Const(rdi, 64), val, w, phase2Blk, st.Rip, recordStore: isPhase2 && count <= 16);
                    rsi = unchecked(rsi + stepDir);
                    rdi = unchecked(rdi + stepDir);
                }
                st.Gprs[6] = _arena.Const(rsi, 64);
                st.Gprs[7] = _arena.Const(rdi, 64);
                st.Gprs[1] = _arena.Const(0, 64);
                return true;
            }

            // cmpsb / scasb
            if (m == "scasb")
            {
                if (!st.Gprs[7].IsConst) { error = "Symbolic RDI on scasb"; return false; }
                byte al = (byte)st.Gprs[0].ConcreteValue;
                while (count > 0)
                {
                    var bExpr = ReadMem(st, rdi, 1, isPhase2);
                    byte b = bExpr.IsConst ? (byte)bExpr.ConcreteValue : (byte)0;
                    rdi = unchecked(rdi + stepDir);
                    count--;
                    bool eq = al == b;
                    SetSubFlags(st, _arena.Const(al, 8), _arena.Const(b, 8), _arena.Const((byte)(al - b), 8));
                    if (insn.HasRepPrefix && !eq) break;
                    if (insn.HasRepNePrefix && eq) break;
                }
                st.Gprs[7] = _arena.Const(rdi, 64);
                st.Gprs[1] = _arena.Const(count, 64);
                return true;
            }

            if (m == "cmpsb")
            {
                if (!st.Gprs[7].IsConst || !st.Gprs[6].IsConst) { error = "Symbolic pointer on cmpsb"; return false; }
                while (count > 0)
                {
                    var aExpr = ReadMem(st, rsi, 1, isPhase2);
                    var bExpr = ReadMem(st, rdi, 1, isPhase2);
                    byte a = aExpr.IsConst ? (byte)aExpr.ConcreteValue : (byte)0;
                    byte b = bExpr.IsConst ? (byte)bExpr.ConcreteValue : (byte)0;
                    rsi = unchecked(rsi + stepDir);
                    rdi = unchecked(rdi + stepDir);
                    count--;
                    bool eq = a == b;
                    SetSubFlags(st, _arena.Const(a, 8), _arena.Const(b, 8), _arena.Const((byte)(a - b), 8));
                    if (insn.HasRepPrefix && !eq) break;
                    if (insn.HasRepNePrefix && eq) break;
                }
                st.Gprs[6] = _arena.Const(rsi, 64);
                st.Gprs[7] = _arena.Const(rdi, 64);
                st.Gprs[1] = _arena.Const(count, 64);
                return true;
            }

            error = $"Unsupported rep instruction {m}";
            return false;
        }

        // =====================================================================
        // 6. SSE / SIMD / FLOATING-POINT SUPPORT (CRT + skCrypter SAFE)
        // =====================================================================

        private bool TryStepSimdOrFp(ExecState st, DecodedInsn insn, StaticBasicBlock? phase2Blk, bool isPhase2, ulong fallthroughIp)
        {
            string m = insn.Mnemonic;
            var ops = insn.Operands;

            switch (m)
            {
                case "movaps" or "movups" or "movapd" or "movupd" or "movdqa" or "movdqu" or "lddqu" or "movntps" or "movntpd" or "movntdq"
                  or "vmovaps" or "vmovups" or "vmovapd" or "vmovupd" or "vmovdqa" or "vmovdqu":
                {
                    var (lo, hi) = ReadXmm128(st, insn, 1, isPhase2);
                    WriteXmm128(st, insn, 0, lo, hi, phase2Blk, isPhase2);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "movss" or "vmovss":
                {
                    if (ops.Length >= 3)
                    {
                        var (dstLo, _) = ReadXmm128(st, insn, 1, isPhase2);
                        var src32 = ReadScalarSse(st, insn, 2, 32, isPhase2);
                        WriteXmm128(st, insn, 0, _arena.Concat(_arena.Extract(dstLo, 32, 32), src32), _arena.Const(0, 64), phase2Blk, isPhase2);
                    }
                    else if (ops[0].Type == X86OperandType.Memory)
                    {
                        var src32 = ReadScalarSse(st, insn, 1, 32, isPhase2);
                        WriteMemOp(st, ops[0].Mem, src32, 4, phase2Blk, st.Rip, isPhase2);
                    }
                    else
                    {
                        var src32 = ReadScalarSse(st, insn, 1, 32, isPhase2);
                        int dx = GetXmmIdx(ops[0]);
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
                    return true;
                }

                case "movsd" or "vmovsd" when ops.Length >= 2:
                {
                    if (ops.Length >= 3)
                    {
                        var src64 = ReadScalarSse(st, insn, 2, 64, isPhase2);
                        WriteXmm128(st, insn, 0, src64, _arena.Const(0, 64), phase2Blk, isPhase2);
                    }
                    else if (ops[0].Type == X86OperandType.Memory)
                    {
                        var src64 = ReadScalarSse(st, insn, 1, 64, isPhase2);
                        WriteMemOp(st, ops[0].Mem, src64, 8, phase2Blk, st.Rip, isPhase2);
                    }
                    else
                    {
                        var src64 = ReadScalarSse(st, insn, 1, 64, isPhase2);
                        int dx = GetXmmIdx(ops[0]);
                        if (dx >= 0)
                        {
                            st.XmmLo[dx] = src64;
                            if (ops[1].Type == X86OperandType.Memory)
                                st.XmmHi[dx] = _arena.Const(0, 64);
                        }
                    }
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "movd" or "vmovd" or "movq" or "vmovq":
                {
                    int w = m.EndsWith('q') ? 64 : 32;
                    int x0 = GetXmmIdx(ops[0]);
                    int x1 = GetXmmIdx(ops[1]);
                    if (x0 >= 0 && x1 < 0)
                    {
                        var src = ReadOp(st, insn, 1, w, isPhase2);
                        st.XmmLo[x0] = w == 32 ? _arena.ZExt(src, 64) : src;
                        st.XmmHi[x0] = _arena.Const(0, 64);
                    }
                    else if (x1 >= 0 && x0 < 0)
                    {
                        var src = w == 32 ? _arena.Extract(st.XmmLo[x1], 0, 32) : st.XmmLo[x1];
                        WriteOp(st, insn, 0, src, phase2Blk, st.Rip, isPhase2);
                    }
                    else if (x0 >= 0 && x1 >= 0)
                    {
                        st.XmmLo[x0] = st.XmmLo[x1];
                        st.XmmHi[x0] = _arena.Const(0, 64);
                    }
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "movlps" or "movlpd" or "movhps" or "movhpd":
                {
                    bool hiHalf = m.Contains("hp", StringComparison.Ordinal);
                    if (ops[0].Type == X86OperandType.Memory)
                    {
                        int x1 = GetXmmIdx(ops[1]);
                        if (x1 >= 0)
                            WriteMemOp(st, ops[0].Mem, hiHalf ? st.XmmHi[x1] : st.XmmLo[x1], 8, phase2Blk, st.Rip, isPhase2);
                    }
                    else
                    {
                        var v = ReadScalarSse(st, insn, 1, 64, isPhase2);
                        int dx = GetXmmIdx(ops[0]);
                        if (dx >= 0)
                        {
                            if (hiHalf) st.XmmHi[dx] = v;
                            else st.XmmLo[dx] = v;
                        }
                    }
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "movlhps":
                {
                    int dx = GetXmmIdx(ops[0]), sx = GetXmmIdx(ops[1]);
                    if (dx >= 0 && sx >= 0) st.XmmHi[dx] = st.XmmLo[sx];
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "movhlps":
                {
                    int dx = GetXmmIdx(ops[0]), sx = GetXmmIdx(ops[1]);
                    if (dx >= 0 && sx >= 0) st.XmmLo[dx] = st.XmmHi[sx];
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "xorps" or "xorpd" or "pxor" or "vxorps" or "vxorpd" or "vpxor"
                  or "orps" or "orpd" or "por" or "vorps" or "vorpd" or "vpor"
                  or "andps" or "andpd" or "pand" or "vandps" or "vandpd" or "vpand"
                  or "andnps" or "andnpd" or "pandn" or "vandnps" or "vandnpd" or "vpandn":
                {
                    int lhsIdx = ops.Length >= 3 ? 1 : 0;
                    int rhsIdx = ops.Length >= 3 ? 2 : 1;
                    int dx = GetXmmIdx(ops[0]);
                    if (dx >= 0 && lhsIdx == 0 && GetXmmIdx(ops[rhsIdx]) == dx && m.Contains("xor"))
                    {
                        st.XmmLo[dx] = _arena.Const(0, 64);
                        st.XmmHi[dx] = _arena.Const(0, 64);
                        st.Rip = fallthroughIp;
                        return true;
                    }
                    var (aLo, aHi) = ReadXmm128(st, insn, lhsIdx, isPhase2);
                    var (bLo, bHi) = ReadXmm128(st, insn, rhsIdx, isPhase2);
                    IrExpr Combine(IrExpr x, IrExpr y) => m switch
                    {
                        var k when k.Contains("xor") => _arena.Xor(x, y),
                        var k when k.Contains("andn") => _arena.And(_arena.Not(x), y),
                        var k when k.Contains("and") => _arena.And(x, y),
                        _ => _arena.Or(x, y)
                    };
                    WriteXmm128(st, insn, 0, Combine(aLo, bLo), Combine(aHi, bHi), phase2Blk, isPhase2);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "punpcklpd" or "punpcklqdq" or "vpunpcklqdq" or "unpcklpd":
                {
                    int lIdx = ops.Length >= 3 ? 1 : 0, rIdx = ops.Length >= 3 ? 2 : 1;
                    var (aLo, _) = ReadXmm128(st, insn, lIdx, isPhase2);
                    var (bLo, _) = ReadXmm128(st, insn, rIdx, isPhase2);
                    WriteXmm128(st, insn, 0, aLo, bLo, phase2Blk, isPhase2);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "punpckhpd" or "punpckhqdq" or "vpunpckhqdq" or "unpckhpd":
                {
                    int lIdx = ops.Length >= 3 ? 1 : 0, rIdx = ops.Length >= 3 ? 2 : 1;
                    var (_, aHi) = ReadXmm128(st, insn, lIdx, isPhase2);
                    var (_, bHi) = ReadXmm128(st, insn, rIdx, isPhase2);
                    WriteXmm128(st, insn, 0, aHi, bHi, phase2Blk, isPhase2);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "pshufd" or "vpshufd" or "pshuflw" or "pshufhw" or "pshufb" or "vpshufb"
                  or "punpcklbw" or "punpcklwd" or "punpckldq" or "punpckhbw" or "punpckhwd" or "punpckhdq"
                  or "unpcklps" or "unpckhps"
                  or "paddb" or "paddw" or "paddd" or "paddq" or "psubb" or "psubw" or "psubd" or "psubq"
                  or "pcmpeqb" or "pcmpeqw" or "pcmpeqd" or "pcmpgtb" or "pcmpgtw" or "pcmpgtd"
                  or "psllw" or "pslld" or "psllq" or "psrlw" or "psrld" or "psrlq" or "psraw" or "psrad" or "pslldq" or "psrldq":
                {
                    int lIdx = ops.Length >= 3 && ops[2].Type != X86OperandType.Immediate ? 1 : 0;
                    var (aLo, aHi) = ReadXmm128(st, insn, lIdx, isPhase2);
                    ulong bLoVal = 0, bHiVal = 0;
                    bool bConst = true;
                    if (ops.Length > lIdx + 1)
                    {
                        if (ops[lIdx + 1].Type == X86OperandType.Immediate)
                            bLoVal = unchecked((ulong)ops[lIdx + 1].Immediate);
                        else
                        {
                            var (bLo, bHi) = ReadXmm128(st, insn, lIdx + 1, isPhase2);
                            var sbLo = SimplifyFast(bLo);
                            var sbHi = SimplifyFast(bHi);
                            bConst = sbLo.IsConst && sbHi.IsConst;
                            bLoVal = sbLo.ConcreteValue;
                            bHiVal = sbHi.ConcreteValue;
                        }
                    }
                    var saLo = SimplifyFast(aLo);
                    var saHi = SimplifyFast(aHi);
                    if (saLo.IsConst && saHi.IsConst && bConst)
                    {
                        byte imm = ops[^1].Type == X86OperandType.Immediate ? (byte)ops[^1].Immediate : (byte)0;
                        var (rLo, rHi) = EvalConcreteSseInt(m, saLo.ConcreteValue, saHi.ConcreteValue, bLoVal, bHiVal, imm);
                        WriteXmm128(st, insn, 0, _arena.Const(rLo, 64), _arena.Const(rHi, 64), phase2Blk, isPhase2);
                    }
                    else
                    {
                        int x0 = GetXmmIdx(ops[0]);
                        if (x0 >= 0)
                        {
                            st.XmmLo[x0] = _arena.Opaque($"{m}_lo", 64, 0, -1, [saLo]);
                            st.XmmHi[x0] = _arena.Opaque($"{m}_hi", 64, 0, -1, [saHi]);
                        }
                    }
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "pmovmskb" or "vpmovmskb":
                {
                    var (aLo, aHi) = ReadXmm128(st, insn, 1, isPhase2);
                    var sLo = SimplifyFast(aLo);
                    var sHi = SimplifyFast(aHi);
                    if (sLo.IsConst && sHi.IsConst)
                    {
                        uint mask = 0;
                        ulong lo = sLo.ConcreteValue, hi = sHi.ConcreteValue;
                        for (int b = 0; b < 8; b++)
                        {
                            if (((lo >> (b * 8 + 7)) & 1) != 0) mask |= 1u << b;
                            if (((hi >> (b * 8 + 7)) & 1) != 0) mask |= 1u << (8 + b);
                        }
                        WriteOp(st, insn, 0, _arena.Const(mask, 32), phase2Blk, st.Rip, isPhase2);
                    }
                    else
                    {
                        WriteOp(st, insn, 0, _arena.Opaque("pmovmskb", 32, 0, -1, [sLo, sHi]), phase2Blk, st.Rip, isPhase2);
                    }
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "pextrw" or "pextrd" or "pextrq" or "pextrb":
                {
                    var (aLo, aHi) = ReadXmm128(st, insn, 1, isPhase2);
                    byte idx = ops.Length > 2 && ops[2].Type == X86OperandType.Immediate ? (byte)ops[2].Immediate : (byte)0;
                    int bits = m[^1] switch { 'b' => 8, 'w' => 16, 'd' => 32, _ => 64 };
                    int lane = idx % (128 / bits);
                    int bitOff = lane * bits;
                    var elem = bitOff < 64 ? _arena.Extract(aLo, bitOff, bits) : _arena.Extract(aHi, bitOff - 64, bits);
                    int dstBits = Math.Max(bits, ops[0].ByteSize * 8);
                    WriteOp(st, insn, 0, elem.Bits < dstBits ? _arena.ZExt(elem, dstBits) : elem, phase2Blk, st.Rip, isPhase2);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "pinsrw" or "pinsrd" or "pinsrq" or "pinsrb":
                {
                    int dx = GetXmmIdx(ops[0]);
                    if (dx >= 0)
                    {
                        int bits = m[^1] switch { 'b' => 8, 'w' => 16, 'd' => 32, _ => 64 };
                        byte idx = ops.Length > 2 && ops[2].Type == X86OperandType.Immediate ? (byte)ops[2].Immediate : (byte)0;
                        int lane = idx % (128 / bits);
                        var src = SimplifyFast(ReadOp(st, insn, 1, bits, isPhase2));
                        var sLo = SimplifyFast(st.XmmLo[dx]);
                        var sHi = SimplifyFast(st.XmmHi[dx]);
                        if (src.IsConst && sLo.IsConst && sHi.IsConst)
                        {
                            ulong mask = IrBitMath.Mask(bits);
                            int off = lane * bits;
                            if (off < 64)
                                st.XmmLo[dx] = _arena.Const((sLo.ConcreteValue & ~(mask << off)) | ((src.ConcreteValue & mask) << off), 64);
                            else
                                st.XmmHi[dx] = _arena.Const((sHi.ConcreteValue & ~(mask << (off - 64))) | ((src.ConcreteValue & mask) << (off - 64)), 64);
                        }
                        else
                        {
                            st.XmmLo[dx] = _arena.Opaque($"{m}_lo", 64, 0, -1, [sLo, src]);
                        }
                    }
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "addss" or "subss" or "mulss" or "divss" or "minss" or "maxss"
                  or "vaddss" or "vsubss" or "vmulss" or "vdivss" or "vminss" or "vmaxss"
                  or "addsd" or "subsd" or "mulsd" or "divsd" or "minsd" or "maxsd"
                  or "vaddsd" or "vsubsd" or "vmulsd" or "vdivsd" or "vminsd" or "vmaxsd":
                {
                    bool isDouble = m.EndsWith("sd", StringComparison.Ordinal);
                    int bits = isDouble ? 64 : 32;
                    int lIdx = ops.Length >= 3 ? 1 : 0, rIdx = ops.Length >= 3 ? 2 : 1;
                    var sA = SimplifyFast(ReadScalarSse(st, insn, lIdx, bits, isPhase2));
                    var sB = SimplifyFast(ReadScalarSse(st, insn, rIdx, bits, isPhase2));
                    IrExpr fpRes;
                    if (sA.IsConst && sB.IsConst)
                    {
                        ulong resBits;
                        if (isDouble)
                        {
                            double da = BitConverter.Int64BitsToDouble(unchecked((long)sA.ConcreteValue));
                            double db = BitConverter.Int64BitsToDouble(unchecked((long)sB.ConcreteValue));
                            double dr = m.Contains("add") ? da + db : m.Contains("sub") ? da - db : m.Contains("mul") ? da * db : m.Contains("div") ? da / db : m.Contains("min") ? Math.Min(da, db) : Math.Max(da, db);
                            resBits = unchecked((ulong)BitConverter.DoubleToInt64Bits(dr));
                        }
                        else
                        {
                            float fa = BitConverter.Int32BitsToSingle(unchecked((int)sA.ConcreteValue));
                            float fb = BitConverter.Int32BitsToSingle(unchecked((int)sB.ConcreteValue));
                            float fr = m.Contains("add") ? fa + fb : m.Contains("sub") ? fa - fb : m.Contains("mul") ? fa * fb : m.Contains("div") ? fa / fb : m.Contains("min") ? MathF.Min(fa, fb) : MathF.Max(fa, fb);
                            resBits = unchecked((uint)BitConverter.SingleToInt32Bits(fr));
                        }
                        fpRes = _arena.Const(resBits, bits);
                    }
                    else
                    {
                        fpRes = _arena.Opaque(m, bits, 0, -1, [sA, sB]);
                    }
                    int dx = GetXmmIdx(ops[0]);
                    if (dx >= 0)
                    {
                        st.XmmLo[dx] = isDouble ? fpRes : _arena.Concat(_arena.Extract(st.XmmLo[dx], 32, 32), fpRes);
                        if (ops.Length >= 3) st.XmmHi[dx] = _arena.Const(0, 64);
                    }
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "cvtsi2ss" or "cvtsi2sd" or "vcvtsi2ss" or "vcvtsi2sd":
                {
                    bool isDouble = m.EndsWith("sd", StringComparison.Ordinal);
                    int sIdx = ops.Length >= 3 ? 2 : 1;
                    var sInt = SimplifyFast(ReadOp(st, insn, sIdx, 0, isPhase2));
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
                        fpRes = _arena.Opaque(m, isDouble ? 64 : 32, 0, -1, [sInt]);
                    }
                    int dx = GetXmmIdx(ops[0]);
                    if (dx >= 0)
                    {
                        st.XmmLo[dx] = isDouble ? fpRes : _arena.Concat(_arena.Extract(st.XmmLo[dx], 32, 32), fpRes);
                        if (ops.Length >= 3) st.XmmHi[dx] = _arena.Const(0, 64);
                    }
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "cvtss2si" or "cvttss2si" or "cvtsd2si" or "cvttsd2si" or "vcvtss2si" or "vcvttss2si" or "vcvtsd2si" or "vcvttsd2si":
                {
                    bool fromDouble = m.Contains("sd", StringComparison.Ordinal);
                    int inBits = fromDouble ? 64 : 32;
                    int dstBits = Math.Max(32, ops[0].ByteSize * 8);
                    var sFp = SimplifyFast(ReadScalarSse(st, insn, 1, inBits, isPhase2));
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
                    WriteOp(st, insn, 0, intRes, phase2Blk, st.Rip, isPhase2);
                    st.Rip = fallthroughIp;
                    return true;
                }

                case "ucomiss" or "comiss" or "ucomisd" or "comisd" or "vucomiss" or "vcomiss" or "vucomisd" or "vcomisd":
                {
                    bool isDouble = m.EndsWith("sd", StringComparison.Ordinal);
                    int bits = isDouble ? 64 : 32;
                    var sA = SimplifyFast(ReadScalarSse(st, insn, 0, bits, isPhase2));
                    var sB = SimplifyFast(ReadScalarSse(st, insn, 1, bits, isPhase2));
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
                    }
                    else
                    {
                        st.ZF = _arena.Opaque($"{m}_zf", 1, 0, -1, [sA, sB]);
                        st.PF = _arena.Opaque($"{m}_pf", 1, 0, -1, [sA, sB]);
                        st.CF = _arena.Opaque($"{m}_cf", 1, 0, -1, [sA, sB]);
                    }
                    st.Rip = fallthroughIp;
                    return true;
                }
            }
            return false;
        }

        private static (ulong Lo, ulong Hi) EvalConcreteSseInt(string m, ulong aLo, ulong aHi, ulong bLo, ulong bHi, byte imm)
        {
            Span<byte> a = stackalloc byte[16];
            Span<byte> b = stackalloc byte[16];
            Span<byte> r = stackalloc byte[16];
            BitConverter.TryWriteBytes(a[..8], aLo);
            BitConverter.TryWriteBytes(a[8..], aHi);
            BitConverter.TryWriteBytes(b[..8], bLo);
            BitConverter.TryWriteBytes(b[8..], bHi);

            switch (m)
            {
                case "pshufd" or "vpshufd":
                    for (int i = 0; i < 4; i++)
                    {
                        int s = (imm >> (i * 2)) & 3;
                        a.Slice(s * 4, 4).CopyTo(r.Slice(i * 4, 4));
                    }
                    break;
                case "pshuflw":
                    for (int i = 0; i < 4; i++)
                    {
                        int s = (imm >> (i * 2)) & 3;
                        a.Slice(s * 2, 2).CopyTo(r.Slice(i * 2, 2));
                    }
                    a[8..].CopyTo(r[8..]);
                    break;
                case "pshufhw":
                    a[..8].CopyTo(r[..8]);
                    for (int i = 0; i < 4; i++)
                    {
                        int s = (imm >> (i * 2)) & 3;
                        a.Slice(8 + s * 2, 2).CopyTo(r.Slice(8 + i * 2, 2));
                    }
                    break;
                case "pshufb" or "vpshufb":
                    for (int i = 0; i < 16; i++)
                        r[i] = (b[i] & 0x80) != 0 ? (byte)0 : a[b[i] & 0x0F];
                    break;
                case "punpcklbw":
                    for (int i = 0; i < 8; i++) { r[2 * i] = a[i]; r[2 * i + 1] = b[i]; }
                    break;
                case "punpckhbw":
                    for (int i = 0; i < 8; i++) { r[2 * i] = a[8 + i]; r[2 * i + 1] = b[8 + i]; }
                    break;
                case "punpcklwd":
                    for (int i = 0; i < 4; i++) { a.Slice(i * 2, 2).CopyTo(r.Slice(i * 4, 2)); b.Slice(i * 2, 2).CopyTo(r.Slice(i * 4 + 2, 2)); }
                    break;
                case "punpckhwd":
                    for (int i = 0; i < 4; i++) { a.Slice(8 + i * 2, 2).CopyTo(r.Slice(i * 4, 2)); b.Slice(8 + i * 2, 2).CopyTo(r.Slice(i * 4 + 2, 2)); }
                    break;
                case "punpckldq" or "unpcklps":
                    a[..4].CopyTo(r[..4]); b[..4].CopyTo(r[4..8]); a[4..8].CopyTo(r[8..12]); b[4..8].CopyTo(r[12..16]);
                    break;
                case "punpckhdq" or "unpckhps":
                    a[8..12].CopyTo(r[..4]); b[8..12].CopyTo(r[4..8]); a[12..16].CopyTo(r[8..12]); b[12..16].CopyTo(r[12..16]);
                    break;
                case "paddb" or "psubb" or "pcmpeqb" or "pcmpgtb":
                    for (int i = 0; i < 16; i++)
                        r[i] = m == "paddb" ? (byte)(a[i] + b[i]) : m == "psubb" ? (byte)(a[i] - b[i]) :
                               m == "pcmpeqb" ? (a[i] == b[i] ? (byte)0xFF : (byte)0) : ((sbyte)a[i] > (sbyte)b[i] ? (byte)0xFF : (byte)0);
                    break;
                case "paddw" or "psubw" or "pcmpeqw" or "pcmpgtw":
                    for (int i = 0; i < 8; i++)
                    {
                        ushort va = BitConverter.ToUInt16(a[(i * 2)..]), vb = BitConverter.ToUInt16(b[(i * 2)..]);
                        ushort vr = m == "paddw" ? (ushort)(va + vb) : m == "psubw" ? (ushort)(va - vb) :
                                    m == "pcmpeqw" ? (va == vb ? (ushort)0xFFFF : (ushort)0) : ((short)va > (short)vb ? (ushort)0xFFFF : (ushort)0);
                        BitConverter.TryWriteBytes(r[(i * 2)..], vr);
                    }
                    break;
                case "paddd" or "psubd" or "pcmpeqd" or "pcmpgtd":
                    for (int i = 0; i < 4; i++)
                    {
                        uint va = BitConverter.ToUInt32(a[(i * 4)..]), vb = BitConverter.ToUInt32(b[(i * 4)..]);
                        uint vr = m == "paddd" ? (va + vb) : m == "psubd" ? (va - vb) :
                                  m == "pcmpeqd" ? (va == vb ? 0xFFFFFFFFu : 0u) : ((int)va > (int)vb ? 0xFFFFFFFFu : 0u);
                        BitConverter.TryWriteBytes(r[(i * 4)..], vr);
                    }
                    break;
                case "paddq" or "psubq":
                    return m == "paddq" ? (unchecked(aLo + bLo), unchecked(aHi + bHi)) : (unchecked(aLo - bLo), unchecked(aHi - bHi));
                case "pslldq":
                {
                    int sh = imm;
                    if (sh >= 16) return (0, 0);
                    UInt128 v = (((UInt128)aHi << 64) | aLo) << (sh * 8);
                    return ((ulong)v, (ulong)(v >> 64));
                }
                case "psrldq":
                {
                    int sh = imm;
                    if (sh >= 16) return (0, 0);
                    UInt128 v = (((UInt128)aHi << 64) | aLo) >> (sh * 8);
                    return ((ulong)v, (ulong)(v >> 64));
                }
                case "psllq" or "psrlq":
                {
                    int sh = imm != 0 ? imm : (int)bLo;
                    if (sh >= 64) return (0, 0);
                    return m == "psllq" ? (aLo << sh, aHi << sh) : (aLo >> sh, aHi >> sh);
                }
                case "pslld" or "psrld" or "psrad":
                {
                    int sh = imm != 0 ? imm : (int)bLo;
                    for (int i = 0; i < 4; i++)
                    {
                        uint va = BitConverter.ToUInt32(a[(i * 4)..]);
                        uint vr = sh >= 32
                            ? (m == "psrad" && (int)va < 0 ? 0xFFFFFFFFu : 0u)
                            : (m == "pslld" ? va << sh : m == "psrld" ? va >> sh : unchecked((uint)((int)va >> sh)));
                        BitConverter.TryWriteBytes(r[(i * 4)..], vr);
                    }
                    break;
                }
                case "psllw" or "psrlw" or "psraw":
                {
                    int sh = imm != 0 ? imm : (int)bLo;
                    for (int i = 0; i < 8; i++)
                    {
                        ushort va = BitConverter.ToUInt16(a[(i * 2)..]);
                        ushort vr = sh >= 16
                            ? (m == "psraw" && (short)va < 0 ? (ushort)0xFFFF : (ushort)0)
                            : (m == "psllw" ? (ushort)(va << sh) : m == "psrlw" ? (ushort)(va >> sh) : (ushort)((short)va >> sh));
                        BitConverter.TryWriteBytes(r[(i * 2)..], vr);
                    }
                    break;
                }
            }

            return (BitConverter.ToUInt64(r[..8]), BitConverter.ToUInt64(r[8..]));
        }

        // =====================================================================
        // 7. GENERAL WINDOWS OS / IAT API MODELS & CALL RECORDING
        // =====================================================================

        private bool TryResolveAnyImport(ulong va, out string? fullName, out bool isDynamic)
        {
            if (_dynImportNameByVa.TryGetValue(va, out fullName))
            {
                isDynamic = true;
                return true;
            }
            if (_image.TryResolveImportAddress(va, out fullName) && !string.IsNullOrEmpty(fullName))
            {
                isDynamic = false;
                return true;
            }
            string? thunk = _image.TryResolveImportThunk(va);
            if (!string.IsNullOrEmpty(thunk))
            {
                fullName = thunk;
                isDynamic = false;
                return true;
            }
            fullName = null;
            isDynamic = false;
            return false;
        }

        private bool HandleImportCall(
            ExecState st,
            ulong importVa,
            string fullName,
            bool isDynamic,
            StaticBasicBlock? phase2Blk,
            bool isPhase2,
            out string? error)
        {
            error = null;
            string api = ShortenName(fullName);

            ulong rsp = st.Gprs[4].IsConst ? st.Gprs[4].ConcreteValue : 0;
            if (rsp == 0)
            {
                error = $"Non-constant RSP on import call {fullName}";
                return false;
            }
            var retExpr = SimplifyFast(ReadMem(st, rsp, 8, isPhase2));
            if (!retExpr.IsConst)
            {
                error = $"Non-constant return address on {fullName}";
                return false;
            }
            ulong retVa = retExpr.ConcreteValue;
            ulong rcx = st.Gprs[1].IsConst ? st.Gprs[1].ConcreteValue : 0;
            ulong rdx = st.Gprs[2].IsConst ? st.Gprs[2].ConcreteValue : 0;
            ulong r8 = st.Gprs[8].IsConst ? st.Gprs[8].ConcreteValue : 0;
            ulong r9 = st.Gprs[9].IsConst ? st.Gprs[9].ConcreteValue : 0;

            bool isInternalOsPlumbing = IsInternalOsPlumbingApi(api);
            bool isDualAllocApi = api is "VirtualAlloc" or "VirtualProtect" or "VirtualFree"
                                      or "RtlQueryPerformanceCounter" or "NtQueryPerformanceCounter" or "ZwQueryPerformanceCounter";

            if (isPhase2 && phase2Blk != null && (!isInternalOsPlumbing && (!isDualAllocApi || isDynamic)))
            {
                EmitExternalCallStatement(phase2Blk, st, importVa, importVa, fullName);
            }

            // Pop return address before executing API semantics
            st.Gprs[4] = _arena.Const(rsp + 8, 64);

            if (TryEmulateWindowsApi(st, api, fullName, rcx, rdx, r8, r9, out ulong retVal, out bool noReturn))
            {
                ClobberVolatileRegs(st, api, _nextCallSeq++);
                st.Gprs[0] = _arena.Const(retVal, 64);
            }
            else
            {
                ClobberVolatileRegs(st, api, _nextCallSeq++);
            }

            if (noReturn || _image.IsNoReturnFunction(importVa))
            {
                if (isPhase2 && phase2Blk != null)
                {
                    FinalizeExitBlock(phase2Blk, st);
                    return true;
                }
                error = $"No-return API {fullName} called during Phase 1";
                return false;
            }

            if (retVa == SyntheticRetAddr)
            {
                st.Rip = SyntheticRetAddr;
                if (isPhase2 && phase2Blk != null)
                    FinalizeExitBlock(phase2Blk, st);
                return true;
            }

            if (st.CallStack.Count > 0 && st.CallStack.Peek() == retVa)
                st.CallStack.Pop();
            st.Rip = retVa;
            return true;
        }

        private static bool IsInternalOsPlumbingApi(string api)
        {
            return api is
                "GetProcessHeap" or "HeapAlloc" or "HeapReAlloc" or "HeapFree" or "HeapSize" or
                "LocalAlloc" or "LocalFree" or "GlobalAlloc" or "GlobalFree" or "GlobalLock" or "GlobalUnlock" or
                "GetModuleHandleA" or "GetModuleHandleW" or "GetModuleHandleExA" or "GetModuleHandleExW" or
                "LoadLibraryA" or "LoadLibraryW" or "LoadLibraryExA" or "LoadLibraryExW" or "FreeLibrary" or
                "GetProcAddress" or "ProcessPrng" or "SystemFunction036" or "RtlGenRandom" or "BCryptGenRandom" or
                "EncodePointer" or "DecodePointer" or
                "TlsAlloc" or "TlsGetValue" or "TlsSetValue" or "TlsFree" or
                "FlsAlloc" or "FlsGetValue" or "FlsSetValue" or "FlsFree" or
                "InitializeCriticalSection" or "InitializeCriticalSectionAndSpinCount" or "InitializeCriticalSectionEx" or
                "EnterCriticalSection" or "LeaveCriticalSection" or "DeleteCriticalSection" or "InitializeSListHead" or
                "GetLastError" or "SetLastError" or "IsProcessorFeaturePresent" or
                "QueryPerformanceCounter" or "GetSystemTimeAsFileTime" or "GetTickCount" or "GetTickCount64" or
                "GetCurrentProcess" or "RtlCaptureContext" or "RtlLookupFunctionEntry" or "RtlVirtualUnwind" or
                "UnhandledExceptionFilter" or "SetUnhandledExceptionFilter" or "RtlPcToFileHeader";
        }

        private bool TryEmulateWindowsApi(
            ExecState st,
            string api,
            string fullName,
            ulong rcx,
            ulong rdx,
            ulong r8,
            ulong r9,
            out ulong retVal,
            out bool noReturn)
        {
            noReturn = api is "ExitProcess" or "TerminateProcess" or "abort" or "_exit" or "FatalExit" or "RaiseException"
                             or "RtlExitUserProcess" or "NtTerminateProcess" or "ZwTerminateProcess" or "RtlFastFail";
            retVal = 0;

            switch (api)
            {
                case "GetProcessHeap":
                    retVal = SyntheticProcessHeap;
                    return true;

                case "HeapAlloc" or "LocalAlloc" or "GlobalAlloc":
                {
                    ulong sz = api == "HeapAlloc" ? r8 : (api == "LocalAlloc" || api == "GlobalAlloc" ? rdx : 0x100);
                    retVal = AllocHeap(st, sz, zeroMem: true);
                    return true;
                }

                case "HeapReAlloc":
                {
                    ulong oldPtr = r8;
                    ulong newSz = r9;
                    ulong np = AllocHeap(st, newSz, zeroMem: true);
                    if (oldPtr != 0 && _heapAllocSizes.TryGetValue(oldPtr, out ulong oldSz))
                    {
                        ulong copyLen = Math.Min(oldSz, newSz);
                        for (ulong i = 0; i < copyLen; i++)
                        {
                            if (st.Mem.TryGetValue(oldPtr + i, out var bv))
                                st.Mem[np + i] = bv;
                        }
                    }
                    retVal = np;
                    return true;
                }

                case "HeapFree" or "LocalFree" or "GlobalFree" or "GlobalUnlock":
                    retVal = 1;
                    return true;

                case "HeapSize":
                    retVal = _heapAllocSizes.TryGetValue(r8, out ulong hsz) ? hsz : 0;
                    return true;

                case "VirtualAlloc":
                {
                    ulong sz = rdx == 0 ? 0x1000 : rdx;
                    retVal = AllocHeap(st, sz, zeroMem: true, pageAlign: true);
                    if ((r9 & 0xF0) != 0)
                        _executableHeapRanges.Add((retVal, retVal + Math.Max(sz, 0x1000UL)));
                    return true;
                }

                case "VirtualProtect":
                    if ((r8 & 0xF0) != 0 && rcx >= SyntheticHeapBase && rcx < SyntheticHeapEnd)
                        _executableHeapRanges.Add((rcx, rcx + Math.Max(rdx, 0x1000UL)));
                    if (r9 != 0)
                        WriteMemConcrete(st, r9, 0x40, 4);
                    retVal = 1;
                    return true;

                case "RtlQueryPerformanceCounter":
                    _perfCounter += 1000;
                    if (rcx != 0) WriteMemConcrete(st, rcx, _perfCounter, 8);
                    retVal = 1;
                    return true;

                case "NtQueryPerformanceCounter" or "ZwQueryPerformanceCounter":
                    _perfCounter += 1000;
                    if (rcx != 0) WriteMemConcrete(st, rcx, _perfCounter, 8);
                    if (rdx != 0) WriteMemConcrete(st, rdx, 10_000_000UL, 8);
                    retVal = 0;
                    return true;

                case "VirtualFree" or "FreeLibrary":
                    retVal = 1;
                    return true;

                case "GetModuleHandleA" or "GetModuleHandleW" or "LoadLibraryA" or "LoadLibraryW" or "LoadLibraryExA" or "LoadLibraryExW":
                {
                    bool wide = api.EndsWith('W');
                    if (rcx == 0)
                    {
                        retVal = _image.ImageBase;
                        return true;
                    }
                    string mod = wide ? ReadUtf16String(st, rcx) : ReadAsciiString(st, rcx);
                    retVal = GetOrRegisterModuleHandle(mod);
                    return true;
                }

                case "GetModuleHandleExA" or "GetModuleHandleExW":
                {
                    bool wide = api.EndsWith('W');
                    ulong hm = rdx == 0 ? _image.ImageBase : GetOrRegisterModuleHandle(wide ? ReadUtf16String(st, rdx) : ReadAsciiString(st, rdx));
                    if (r8 != 0)
                        WriteMemConcrete(st, r8, hm, 8);
                    retVal = 1;
                    return true;
                }

                case "GetProcAddress":
                {
                    string modName = _modNameByHandle.TryGetValue(rcx, out var mn) ? mn : "KERNEL32.dll";
                    string procName = rdx < 0x10000
                        ? $"#{rdx}"
                        : ReadAsciiString(st, rdx);
                    if (string.IsNullOrEmpty(procName))
                        procName = $"fn_{rdx:X}";
                    string key = $"{modName}!{procName}";
                    if (!_dynImportByKey.TryGetValue(key, out ulong synthVa))
                    {
                        synthVa = SyntheticDynImportBase + (ulong)_dynImportByKey.Count * SyntheticDynImportStep;
                        _dynImportByKey[key] = synthVa;
                        _dynImportNameByVa[synthVa] = key;
                    }
                    retVal = synthVa;
                    return true;
                }

                case "ProcessPrng" or "SystemFunction036" or "RtlGenRandom":
                {
                    ulong buf = rcx;
                    ulong len = rdx;
                    if (buf != 0 && len <= 0x10000)
                    {
                        for (ulong i = 0; i < len; i++)
                        {
                            _prngState ^= _prngState << 13;
                            _prngState ^= _prngState >> 7;
                            _prngState ^= _prngState << 17;
                            byte b = (byte)(_prngState & 0xFF);
                            if (b == 0) b = 0x5A;
                            st.Mem[buf + i] = _arena.Const(b, 8);
                        }
                    }
                    retVal = 1;
                    return true;
                }

                case "BCryptGenRandom":
                {
                    ulong buf = rdx;
                    ulong len = r8;
                    if (buf != 0 && len <= 0x10000)
                    {
                        for (ulong i = 0; i < len; i++)
                        {
                            _prngState ^= _prngState << 13;
                            _prngState ^= _prngState >> 7;
                            _prngState ^= _prngState << 17;
                            st.Mem[buf + i] = _arena.Const((byte)(_prngState & 0xFF), 8);
                        }
                    }
                    retVal = 0; // STATUS_SUCCESS
                    return true;
                }

                case "EncodePointer" or "DecodePointer":
                    retVal = rcx;
                    return true;

                case "TlsAlloc" or "FlsAlloc":
                {
                    uint idx = _nextTlsIdx++;
                    _tlsSlots.Add(idx);
                    WriteMemConcrete(st, SyntheticTlsBlock + 0x1000 + (ulong)idx * 8, 0, 8);
                    retVal = idx;
                    return true;
                }

                case "TlsGetValue" or "FlsGetValue":
                    retVal = rcx < 0x1000
                        ? ReadMemConcrete(st, SyntheticTlsBlock + 0x1000 + rcx * 8, 8)
                        : 0;
                    return true;

                case "TlsSetValue" or "FlsSetValue":
                    if (rcx < 0x1000)
                        WriteMemConcrete(st, SyntheticTlsBlock + 0x1000 + rcx * 8, rdx, 8);
                    retVal = 1;
                    return true;

                case "TlsFree" or "FlsFree":
                    retVal = 1;
                    return true;

                case "InitializeCriticalSection" or "InitializeCriticalSectionAndSpinCount" or "InitializeCriticalSectionEx"
                  or "EnterCriticalSection" or "LeaveCriticalSection" or "DeleteCriticalSection" or "InitializeSListHead":
                    retVal = 1;
                    return true;

                case "GetLastError":
                    retVal = _lastError;
                    return true;

                case "SetLastError":
                    _lastError = (uint)rcx;
                    retVal = 0;
                    return true;

                case "IsProcessorFeaturePresent":
                    // Support SSE/SSE2/CMOV/RDTSC (< 17), decline AVX2/AVX512 (>= 17) to keep CRT scalar/SSE2
                    retVal = rcx <= 14 ? 1UL : 0UL;
                    return true;

                case "QueryPerformanceCounter":
                    _perfCounter += 1000;
                    if (rcx != 0) WriteMemConcrete(st, rcx, _perfCounter, 8);
                    retVal = 1;
                    return true;

                case "GetSystemTimeAsFileTime":
                    if (rcx != 0) WriteMemConcrete(st, rcx, 0x01DB_0000_1234_5678UL, 8);
                    retVal = 0;
                    return true;

                case "GetTickCount" or "GetTickCount64":
                    _perfCounter += 100;
                    retVal = _perfCounter;
                    return true;

                case "GetCurrentProcess":
                    retVal = ulong.MaxValue;
                    return true;

                case "RtlPcToFileHeader":
                    if (rdx != 0) WriteMemConcrete(st, rdx, _image.ImageBase, 8);
                    retVal = _image.ImageBase;
                    return true;

                case "RtlCaptureContext" or "RtlLookupFunctionEntry" or "RtlVirtualUnwind" or "UnhandledExceptionFilter" or "SetUnhandledExceptionFilter":
                    retVal = 0;
                    return true;
            }

            return false;
        }

        private bool IsExecutableHeapAddress(ExecState st, ulong va)
        {
            if (va < SyntheticHeapBase || va >= _nextHeapPtr)
                return false;
            foreach (var (start, end) in _executableHeapRanges)
            {
                if (va >= start && va < end)
                {
                    if (!st.Mem.TryGetValue(va, out var b0) || !b0.IsConst)
                        return false;
                    byte v0 = (byte)b0.ConcreteValue;
                    byte v1 = st.Mem.TryGetValue(va + 1, out var b1) && b1.IsConst ? (byte)b1.ConcreteValue : (byte)0;
                    // Reject zero-filled memory (00 00 = add [rax], al) when stub copy failed/empty
                    if (v0 == 0 && v1 == 0)
                        return false;
                    return true;
                }
            }
            return false;
        }

        private ulong AllocHeap(ExecState st, ulong size, bool zeroMem, bool pageAlign = false)
        {
            ulong align = pageAlign ? 0x1000UL : 16UL;
            ulong ptr = (_nextHeapPtr + align - 1) & ~(align - 1);
            ulong allocSz = Math.Max(size, 16UL);
            ulong end = (ptr + allocSz + 15) & ~15UL;
            if (end >= SyntheticHeapEnd)
                end = ptr + 16;
            _nextHeapPtr = end + 0x20;
            _heapAllocSizes[ptr] = allocSz;
            if (zeroMem)
            {
                ulong clearLen = Math.Min(allocSz, 0x4000UL);
                for (ulong i = 0; i < clearLen; i++)
                    st.Mem.Remove(ptr + i);
            }
            return ptr;
        }

        private ulong GetOrRegisterModuleHandle(string name)
        {
            string norm = NormalizeModuleName(name);
            if (!_modHandleByName.TryGetValue(norm, out ulong handle))
            {
                handle = SyntheticModBase + (ulong)_modHandleByName.Count * SyntheticModStep;
                _modHandleByName[norm] = handle;
                _modNameByHandle[handle] = norm;
            }
            return handle;
        }

        private static string NormalizeModuleName(string name)
        {
            if (string.IsNullOrWhiteSpace(name))
                return "UNKNOWN.dll";
            int slash = Math.Max(name.LastIndexOf('\\'), name.LastIndexOf('/'));
            string clean = slash >= 0 ? name[(slash + 1)..] : name;
            return clean.Contains('.') ? clean : $"{clean}.dll";
        }

        private void EmitExternalCallStatement(StaticBasicBlock blk, ExecState st, ulong originVa, ulong targetVa, string name)
        {
            var callStmt = new StaticBlockStatement
            {
                Kind = StaticStatementKind.Call,
                OriginVa = originVa,
                TargetVa = targetVa,
                TargetName = name,
                IsSyscall = false
            };

            foreach (int argReg in new[] { 1, 2, 8, 9 })
            {
                var argExpr = SimplifyFast(st.Gprs[argReg]);
                if (argExpr.IsConst && argExpr.ConcreteValue > 0x10000)
                {
                    if (TryDetectReadableStringArg(st, argExpr.ConcreteValue, out string strLiteral))
                        argExpr = _arena.SymInput(strLiteral, 64);
                }
                callStmt.CallArgs.Add((X86InstructionCache.Gpr64Names[argReg], argExpr));
            }
            blk.Statements.Add(callStmt);
        }

        private bool TryDetectReadableStringArg(ExecState st, ulong ptr, out string literal)
        {
            literal = "";
            string ascii = ReadAsciiString(st, ptr, maxLen: 120, stopOnNonPrintable: true);
            if (ascii.Length >= 2)
            {
                literal = $"\"{EscapeC(ascii)}\"";
                return true;
            }
            string wide = ReadUtf16String(st, ptr, maxLen: 120, stopOnNonPrintable: true);
            if (wide.Length >= 2)
            {
                literal = $"L\"{EscapeC(wide)}\"";
                return true;
            }
            return false;
        }

        private static string EscapeC(string s) =>
            s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "\\r").Replace("\n", "\\n");

        private string ReadAsciiString(ExecState st, ulong va, int maxLen = 256, bool stopOnNonPrintable = false)
        {
            if (va < 0x10000) return "";
            var sb = new StringBuilder();
            for (int i = 0; i < maxLen; i++)
            {
                var be = ReadMem(st, va + (ulong)i, 1, isPhase2: true);
                if (!be.IsConst) return "";
                byte b = (byte)be.ConcreteValue;
                if (b == 0) return sb.ToString();
                if (stopOnNonPrintable && b != (byte)'\r' && b != (byte)'\n' && b != (byte)'\t' && (b < 0x20 || b > 0x7E))
                    return "";
                sb.Append((char)b);
            }
            return stopOnNonPrintable ? "" : sb.ToString();
        }

        private string ReadUtf16String(ExecState st, ulong va, int maxLen = 256, bool stopOnNonPrintable = false)
        {
            if (va < 0x10000) return "";
            var sb = new StringBuilder();
            for (int i = 0; i < maxLen; i++)
            {
                var we = ReadMem(st, va + (ulong)(i * 2), 2, isPhase2: true);
                if (!we.IsConst) return "";
                ushort w = (ushort)we.ConcreteValue;
                if (w == 0) return sb.ToString();
                if (stopOnNonPrintable && w != '\r' && w != '\n' && w != '\t' && (w < 0x20 || w > 0x7E))
                    return "";
                sb.Append((char)w);
            }
            return stopOnNonPrintable ? "" : sb.ToString();
        }

        private static string ShortenName(string fullName)
        {
            int bang = fullName.IndexOf('!');
            return bang >= 0 && bang + 1 < fullName.Length ? fullName[(bang + 1)..] : fullName;
        }

        private void ClobberVolatileRegs(ExecState st, string shortName, int callSeq)
        {
            foreach (int r in VolatileAbiGprs)
            {
                string sym = r == 0
                    ? $"ret_{shortName}_{callSeq}"
                    : $"call_{shortName}_{X86InstructionCache.Gpr64Names[r]}_{callSeq}";
                st.Gprs[r] = _arena.SymInput(sym, 64);
            }
            for (int vx = 0; vx < 6; vx++)
            {
                st.XmmLo[vx] = _arena.SymInput($"call_{shortName}_xmm{vx}_lo_{callSeq}", 64);
                st.XmmHi[vx] = _arena.SymInput($"call_{shortName}_xmm{vx}_hi_{callSeq}", 64);
            }
        }

        // =====================================================================
        // 8. MEMORY, OPERAND & CONDITION EVALUATION HELPERS
        // =====================================================================

        private static bool IsSyntheticZeroRegion(ulong addr)
        {
            return (addr >= StackLow && addr < StackHigh) ||
                   (addr >= SyntheticTeb && addr < SyntheticSysRegionEnd) ||
                   (addr >= SyntheticHeapBase && addr < SyntheticHeapEnd);
        }

        private ulong ReadMemConcrete(ExecState st, ulong addr, int sizeBytes)
        {
            var e = ReadMem(st, addr, sizeBytes, isPhase2: false);
            return e.ConcreteValue;
        }

        private void WriteMemConcrete(ExecState st, ulong addr, ulong val, int sizeBytes)
        {
            WriteMem(st, _arena.Const(addr, 64), _arena.Const(val, sizeBytes * 8), sizeBytes, null, 0, recordStore: false);
        }

        private IrExpr ReadMem(ExecState st, ulong addr, int sizeBytes, bool isPhase2)
        {
            IrExpr? acc = null;
            for (int b = sizeBytes - 1; b >= 0; b--)
            {
                ulong ba = addr + (ulong)b;
                IrExpr byteExpr;
                if (st.Mem.TryGetValue(ba, out var written))
                    byteExpr = written;
                else if (IsSyntheticZeroRegion(ba))
                    byteExpr = _arena.Const(0, 8);
                else if (_image.TryReadUInt8(ba, out byte pe))
                    byteExpr = _arena.Const(pe, 8);
                else
                    byteExpr = isPhase2 ? _arena.Load(_arena.Const(ba, 64), ba, 8, 0, -1) : _arena.Const(0, 8);

                acc = acc == null ? byteExpr : _arena.Concat(acc, byteExpr);
            }
            return SimplifyFast(acc ?? _arena.Const(0, sizeBytes * 8));
        }

        private IrExpr ReadMemExpr(ExecState st, IrExpr addrExpr, int sizeBytes, bool isPhase2)
        {
            var sa = SimplifyFast(addrExpr);
            if (sa.IsConst)
                return ReadMem(st, sa.ConcreteValue, sizeBytes, isPhase2);
            return _arena.Load(sa, 0, sizeBytes * 8, 0, -1);
        }

        private void WriteMem(
            ExecState st,
            IrExpr addrExpr,
            IrExpr val,
            int sizeBytes,
            StaticBasicBlock? phase2Blk,
            ulong originVa,
            bool recordStore)
        {
            var sa = SimplifyFast(addrExpr);
            var sv = SimplifyFast(val);
            if (!sa.IsConst)
            {
                if (recordStore && phase2Blk != null)
                {
                    phase2Blk.Statements.Add(new StaticBlockStatement
                    {
                        Kind = StaticStatementKind.Store,
                        OriginVa = originVa,
                        Addr = sa,
                        Value = sv,
                        SizeBytes = sizeBytes
                    });
                }
                return;
            }

            ulong addr = sa.ConcreteValue;
            for (int b = 0; b < sizeBytes; b++)
                st.Mem[addr + (ulong)b] = SimplifyFast(_arena.Extract(sv, b * 8, 8));

            if (recordStore && phase2Blk != null && _image.IsWritableGlobalAddress(addr))
            {
                phase2Blk.Statements.Add(new StaticBlockStatement
                {
                    Kind = StaticStatementKind.Store,
                    OriginVa = originVa,
                    Addr = _arena.Const(addr, 64),
                    Value = sv,
                    SizeBytes = sizeBytes
                });
            }
        }

        private bool TryEvalMemAddress(ExecState st, DecodedMemOperand mem, out ulong addr)
        {
            if (TryEvalMemAddressExpr(st, null, mem, out var expr))
            {
                var simp = SimplifyFast(expr);
                if (simp.IsConst)
                {
                    addr = simp.ConcreteValue;
                    return true;
                }
            }
            addr = 0;
            return false;
        }

        private bool TryEvalMemAddressExpr(ExecState st, DecodedInsn? insn, DecodedMemOperand mem, out IrExpr addr)
        {
            if (mem.Segment != null && mem.Segment.Equals("gs", StringComparison.OrdinalIgnoreCase))
            {
                ulong disp = unchecked((ulong)mem.Displacement);
                if (disp == 0x58) { addr = _arena.Const(SyntheticTeb + 0x58, 64); return true; }
                if (disp == 0x30) { addr = _arena.Const(SyntheticTeb + 0x30, 64); return true; }
                if (disp == 0x60) { addr = _arena.Const(SyntheticTeb + 0x60, 64); return true; }
                addr = _arena.Const(SyntheticTeb + disp, 64);
                return true;
            }

            IrExpr acc = _arena.Const(0, 64);
            if (mem.Base is { IsRip: true })
            {
                ulong baseVal = insn != null ? st.Rip + (ulong)insn.ByteLength : st.Rip;
                acc = _arena.Const(baseVal, 64);
            }
            else if (mem.Base is { IsGpr: true } b)
            {
                acc = st.Gprs[b.BaseIdx];
            }

            if (mem.Index is { IsGpr: true } idx)
            {
                var idxVal = st.Gprs[idx.BaseIdx];
                if (mem.Scale > 1)
                    idxVal = _arena.Mul(idxVal, _arena.Const((ulong)mem.Scale, 64));
                acc = _arena.Add(acc, idxVal);
            }

            if (mem.Displacement != 0)
                acc = _arena.Add(acc, _arena.Const(unchecked((ulong)mem.Displacement), 64));

            addr = SimplifyFast(acc);
            return true;
        }

        private IrExpr ReadOp(ExecState st, DecodedInsn insn, int opIdx, int widthBits, bool isPhase2)
        {
            var op = insn.Operands[opIdx];
            int w = widthBits > 0 ? widthBits : Math.Max(8, op.ByteSize * 8);
            switch (op.Type)
            {
                case X86OperandType.Immediate:
                    return _arena.Const(unchecked((ulong)op.Immediate), w);
                case X86OperandType.Register when op.Reg is { } r:
                    return st.ReadSlice(_arena, r);
                case X86OperandType.Memory:
                    TryEvalMemAddressExpr(st, insn, op.Mem, out var addr);
                    return ReadMemExpr(st, addr, Math.Clamp(w / 8, 1, 8), isPhase2);
                default:
                    return _arena.Const(0, w);
            }
        }

        private void WriteOp(ExecState st, DecodedInsn insn, int opIdx, IrExpr val, StaticBasicBlock? phase2Blk, ulong originVa, bool isPhase2)
        {
            var op = insn.Operands[opIdx];
            if (op.Type == X86OperandType.Register && op.Reg is { } r)
            {
                var v = val.Bits == r.BitWidth ? val : (val.Bits > r.BitWidth ? _arena.Extract(val, 0, r.BitWidth) : _arena.ZExt(val, r.BitWidth));
                st.WriteSlice(_arena, r, SimplifyFast(v));
            }
            else if (op.Type == X86OperandType.Memory)
            {
                WriteMemOp(st, op.Mem, val, Math.Clamp(op.ByteSize, 1, 8), phase2Blk, originVa, isPhase2, insn);
            }
        }

        private void WriteMemOp(ExecState st, DecodedMemOperand mem, IrExpr val, int sizeBytes, StaticBasicBlock? phase2Blk, ulong originVa, bool isPhase2, DecodedInsn? insn = null)
        {
            TryEvalMemAddressExpr(st, insn, mem, out var addr);
            WriteMem(st, addr, val, sizeBytes, phase2Blk, originVa, recordStore: isPhase2);
        }

        private IrExpr ReadJumpOrCallTarget(ExecState st, DecodedInsn insn, bool isPhase2)
        {
            var op = insn.Operands[0];
            if (op.Type == X86OperandType.Immediate)
                return _arena.Const(unchecked((ulong)op.Immediate), 64);
            return ReadOp(st, insn, 0, 64, isPhase2);
        }

        private (IrExpr Lo, IrExpr Hi) ReadXmm128(ExecState st, DecodedInsn insn, int opIdx, bool isPhase2)
        {
            var op = insn.Operands[opIdx];
            int x = GetXmmIdx(op);
            if (x >= 0) return (st.XmmLo[x], st.XmmHi[x]);
            if (op.Type == X86OperandType.Memory)
            {
                TryEvalMemAddressExpr(st, insn, op.Mem, out var addr);
                var lo = ReadMemExpr(st, addr, 8, isPhase2);
                var hi = ReadMemExpr(st, _arena.Add(addr, _arena.Const(8, 64)), 8, isPhase2);
                return (lo, hi);
            }
            return (_arena.Const(0, 64), _arena.Const(0, 64));
        }

        private void WriteXmm128(ExecState st, DecodedInsn insn, int opIdx, IrExpr lo, IrExpr hi, StaticBasicBlock? phase2Blk, bool isPhase2)
        {
            var op = insn.Operands[opIdx];
            int x = GetXmmIdx(op);
            if (x >= 0)
            {
                st.XmmLo[x] = SimplifyFast(lo);
                st.XmmHi[x] = SimplifyFast(hi);
            }
            else if (op.Type == X86OperandType.Memory)
            {
                TryEvalMemAddressExpr(st, insn, op.Mem, out var addr);
                WriteMem(st, addr, lo, 8, phase2Blk, st.Rip, recordStore: isPhase2);
                WriteMem(st, _arena.Add(addr, _arena.Const(8, 64)), hi, 8, phase2Blk, st.Rip, recordStore: isPhase2);
            }
        }

        private IrExpr ReadScalarSse(ExecState st, DecodedInsn insn, int opIdx, int bits, bool isPhase2)
        {
            var op = insn.Operands[opIdx];
            int x = GetXmmIdx(op);
            if (x >= 0) return bits == 64 ? st.XmmLo[x] : _arena.Extract(st.XmmLo[x], 0, 32);
            if (op.Type == X86OperandType.Memory)
            {
                TryEvalMemAddressExpr(st, insn, op.Mem, out var addr);
                return ReadMemExpr(st, addr, bits / 8, isPhase2);
            }
            return _arena.Const(0, bits);
        }

        private static int GetXmmIdx(DecodedOperand op)
        {
            if (op.Type == X86OperandType.Register && op.Reg is { } r)
            {
                if (r.BaseIdx >= 24 && r.BaseIdx < 40) return r.BaseIdx - 24;
                if (r.BaseIdx >= 40 && r.BaseIdx < 56) return r.BaseIdx - 40;
            }
            return -1;
        }

        private void WriteMulResult(ExecState st, int w, ulong lo, ulong hi)
        {
            if (w == 8) st.WriteSlice(_arena, X86InstructionCache.RegSlices["ax"], _arena.Const((hi << 8) | lo, 16));
            else if (w == 16)
            {
                st.WriteSlice(_arena, X86InstructionCache.RegSlices["ax"], _arena.Const(lo, 16));
                st.WriteSlice(_arena, X86InstructionCache.RegSlices["dx"], _arena.Const(hi, 16));
            }
            else if (w == 32)
            {
                st.Gprs[0] = _arena.Const(lo & 0xFFFFFFFFUL, 64);
                st.Gprs[2] = _arena.Const(hi & 0xFFFFFFFFUL, 64);
            }
            else
            {
                st.Gprs[0] = _arena.Const(lo, 64);
                st.Gprs[2] = _arena.Const(hi, 64);
            }
        }

        private void SetSzpFlags(ExecState st, IrExpr res)
        {
            int w = res.Bits;
            st.ZF = _arena.Eq(res, _arena.Const(0, w));
            st.SF = _arena.Extract(res, w - 1, 1);
            st.PF = _arena.Parity(_arena.Extract(res, 0, 8));
        }

        private void SetAddFlags(ExecState st, IrExpr a, IrExpr b, IrExpr res, bool keepCf = false)
        {
            int w = res.Bits;
            if (!keepCf)
                st.CF = _arena.Ult(res, a);
            st.OF = _arena.Extract(_arena.And(_arena.Xor(res, a), _arena.Xor(res, b)), w - 1, 1);
            st.AF = _arena.Extract(_arena.Xor(_arena.Xor(res, a), b), 4, 1);
            SetSzpFlags(st, res);
        }

        private void SetSubFlags(ExecState st, IrExpr a, IrExpr b, IrExpr res, bool keepCf = false)
        {
            int w = res.Bits;
            if (!keepCf)
                st.CF = _arena.Ult(a, b);
            st.OF = _arena.Extract(_arena.And(_arena.Xor(a, b), _arena.Xor(a, res)), w - 1, 1);
            st.AF = _arena.Extract(_arena.Xor(_arena.Xor(res, a), b), 4, 1);
            SetSzpFlags(st, res);
        }

        private IrExpr EvalJcc(ExecState st, string mnem) => mnem switch
        {
            "jrcxz" => _arena.Eq(st.Gprs[1], _arena.Const(0, 64)),
            "jecxz" => _arena.Eq(_arena.Extract(st.Gprs[1], 0, 32), _arena.Const(0, 32)),
            "jcxz" => _arena.Eq(_arena.Extract(st.Gprs[1], 0, 16), _arena.Const(0, 16)),
            _ => EvalCond(st, mnem[1..])
        };

        private IrExpr EvalCond(ExecState st, string cc) => cc switch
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
            "ge" or "nl" => _arena.Eq(st.SF, st.OF),
            "le" or "ng" => _arena.Or(st.ZF, _arena.Xor(st.SF, st.OF)),
            "g" or "nle" => _arena.And(_arena.Not(st.ZF), _arena.Eq(st.SF, st.OF)),
            _ => _arena.Const(0, 1)
        };

        private static (uint Eax, uint Ebx, uint Ecx, uint Edx) EvalCpuid(uint leaf, uint sub) => leaf switch
        {
            0 => (0x16u, 0x756E6547u, 0x6C65746Eu, 0x49656E69u), // GenuineIntel
            1 => (0x000906EAu, 0x00100800u, 0x7FFAFBBFu, 0xBFEBFBFFu),
            7 when sub == 0 => (0u, 0x029C6FBFu, 0u, 0u),
            0x80000000u => (0x80000008u, 0u, 0u, 0u),
            0x80000001u => (0u, 0u, 0x00000121u, 0x2C100800u),
            _ => (0u, 0u, 0u, 0u)
        };

        private IrExpr SimplifyFast(IrExpr e)
        {
            if (e.IsConst || e.Op == IrOp.SymReg) return e;
            return MbaSimplifier.Simplify(_arena, e);
        }
    }
}
