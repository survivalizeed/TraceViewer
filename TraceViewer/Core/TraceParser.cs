using System;
using System.Buffers.Binary;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Gee.External.Capstone;
using Gee.External.Capstone.X86;
using System.Text.Json;

namespace TraceViewer.Core
{
    /// <summary>
    /// Describes a single register with its name and byte size.
    /// Replaces the old Tuple&lt;string, int&gt; for clarity and reduced allocations.
    /// </summary>
    public readonly record struct RegisterDef(string Name, int Size)
    {
        public bool IsNamed => !string.IsNullOrEmpty(Name);
    }

    public static class REGDUMP
    {
        public static readonly RegisterDef[] X64_REGS_PARSING =
        [
            new("rax", 8),
            new("rcx", 8),
            new("rdx", 8),
            new("rbx", 8),
            new("rsp", 8),
            new("rbp", 8),
            new("rsi", 8),
            new("rdi", 8),
            new("r8", 8),
            new("r9", 8),
            new("r10", 8),
            new("r11", 8),
            new("r12", 8),
            new("r13", 8),
            new("r14", 8),
            new("r15", 8),
            new("rip", 8),
            new("rflags", 8),
            new("", 2), // segments
            new("", 2),
            new("", 2),
            new("", 2),
            new("", 2),
            new("", 2),
            new("dr0", 8),
            new("dr1", 8),
            new("dr2", 8),
            new("dr3", 8),
            new("dr6", 8),
            new("dr7", 8),
            new("", 80), // register area
            new("", 2),
            new("", 2),
            new("", 2),
            new("", 4),
            new("", 4),
            new("", 4),
            new("", 4),
            new("", 4),
            new("", 4), // mxcsr

            new("xmm0l", 8), new("xmm0h", 8),
            new("xmm1l", 8), new("xmm1h", 8),
            new("xmm2l", 8), new("xmm2h", 8),
            new("xmm3l", 8), new("xmm3h", 8),
            new("xmm4l", 8), new("xmm4h", 8),
            new("xmm5l", 8), new("xmm5h", 8),
            new("xmm6l", 8), new("xmm6h", 8),
            new("xmm7l", 8), new("xmm7h", 8),
            new("xmm8l", 8), new("xmm8h", 8),
            new("xmm9l", 8), new("xmm9h", 8),
            new("xmm10l", 8), new("xmm10h", 8),
            new("xmm11l", 8), new("xmm11h", 8),
            new("xmm12l", 8), new("xmm12h", 8),
            new("xmm13l", 8), new("xmm13h", 8),
            new("xmm14l", 8), new("xmm14h", 8),
            new("xmm15l", 8), new("xmm15h", 8),

            new("ymm0ll", 8), new("ymm0hl", 8), new("ymm0lh", 8), new("ymm0hh", 8),
            new("ymm1ll", 8), new("ymm1hl", 8), new("ymm1lh", 8), new("ymm1hh", 8),
            new("ymm2ll", 8), new("ymm2hl", 8), new("ymm2lh", 8), new("ymm2hh", 8),
            new("ymm3ll", 8), new("ymm3hl", 8), new("ymm3lh", 8), new("ymm3hh", 8),
            new("ymm4ll", 8), new("ymm4hl", 8), new("ymm4lh", 8), new("ymm4hh", 8),
            new("ymm5ll", 8), new("ymm5hl", 8), new("ymm5lh", 8), new("ymm5hh", 8),
            new("ymm6ll", 8), new("ymm6hl", 8), new("ymm6lh", 8), new("ymm6hh", 8),
            new("ymm7ll", 8), new("ymm7hl", 8), new("ymm7lh", 8), new("ymm7hh", 8),
            new("ymm8ll", 8), new("ymm8hl", 8), new("ymm8lh", 8), new("ymm8hh", 8),
            new("ymm9ll", 8), new("ymm9hl", 8), new("ymm9lh", 8), new("ymm9hh", 8),
            new("ymm10ll", 8), new("ymm10hl", 8), new("ymm10lh", 8), new("ymm10hh", 8),
            new("ymm11ll", 8), new("ymm11hl", 8), new("ymm11lh", 8), new("ymm11hh", 8),
            new("ymm12ll", 8), new("ymm12hl", 8), new("ymm12lh", 8), new("ymm12hh", 8),
            new("ymm13ll", 8), new("ymm13hl", 8), new("ymm13lh", 8), new("ymm13hh", 8),
            new("ymm14ll", 8), new("ymm14hl", 8), new("ymm14lh", 8), new("ymm14hh", 8),
            new("ymm15ll", 8), new("ymm15hl", 8), new("ymm15lh", 8), new("ymm15hh", 8),

            new("", 8),
            new("", 80),
            new("", 64),
            new("", 8),
            new("", 8),
            new("", 8),
            new("", 4),
            new("", 4),
        ];

        public static readonly RegisterDef[] X64_REGS =
        [
            new("rax", 8),
            new("rcx", 8),
            new("rdx", 8),
            new("rbx", 8),
            new("rsp", 8),
            new("rbp", 8),
            new("rsi", 8),
            new("rdi", 8),
            new("r8", 8),
            new("r9", 8),
            new("r10", 8),
            new("r11", 8),
            new("r12", 8),
            new("r13", 8),
            new("r14", 8),
            new("r15", 8),
            new("rip", 8),
            new("rflags", 8),

            new("dr0", 8),
            new("dr1", 8),
            new("dr2", 8),
            new("dr3", 8),
            new("dr6", 8),
            new("dr7", 8),

            new("xmm0", 16),
            new("xmm1", 16),
            new("xmm2", 16),
            new("xmm3", 16),
            new("xmm4", 16),
            new("xmm5", 16),
            new("xmm6", 16),
            new("xmm7", 16),
            new("xmm8", 16),
            new("xmm9", 16),
            new("xmm10", 16),
            new("xmm11", 16),
            new("xmm12", 16),
            new("xmm13", 16),
            new("xmm14", 16),
            new("xmm15", 16),

            new("ymm0", 32),
            new("ymm1", 32),
            new("ymm2", 32),
            new("ymm3", 32),
            new("ymm4", 32),
            new("ymm5", 32),
            new("ymm6", 32),
            new("ymm7", 32),
            new("ymm8", 32),
            new("ymm9", 32),
            new("ymm10", 32),
            new("ymm11", 32),
            new("ymm12", 32),
            new("ymm13", 32),
            new("ymm14", 32),
            new("ymm15", 32),
        ];

        /// <summary>Pre-computed name→index mapping for fast register lookup during parsing.</summary>
        public static readonly FrozenDictionary<string, int> RegNameToIndex;

        static REGDUMP()
        {
            var map = new Dictionary<string, int>();
            for (int i = 0; i < X64_REGS_PARSING.Length; i++)
            {
                if (X64_REGS_PARSING[i].IsNamed && !map.ContainsKey(X64_REGS_PARSING[i].Name))
                    map[X64_REGS_PARSING[i].Name] = i;
            }
            map.TryAdd("", -1);
            RegNameToIndex = map.ToFrozenDictionary();
        }
    }

    /// <summary>
    /// Compact checkpoint + copy-on-write delta store for trace row register states.
    /// Replaces 56 byte[] allocations and eager Regchanges/highlights lists per row.
    /// </summary>
    public sealed class TraceRegisterStore
    {
        public const int CheckpointShift = 6; // Checkpoint every 64 rows
        public const int CheckpointInterval = 1 << CheckpointShift;
        public static readonly int FinalRegCount = REGDUMP.X64_REGS.Length; // 56
        public static readonly int TotalStateBytes;
        public static readonly int[] RegSizes;
        public static readonly int[] RegOffsets;
        public static readonly byte[][] ZeroRegs;
        public static readonly (int FinalIdx, int SubOffset, int CopyLen)[] ParsingToFinalMap;
        public static readonly int IpFinalIndex = 16;

        private static readonly string[] UntracedSingleton = ["UNTRACED"];
        private const string HexPrefix = "0x";
        private const string ChangeSeparator = "; ";
        private const string ChangeArrow = " -> ";
        private const string RegisterValueSeparator = ": ";

        static TraceRegisterStore()
        {
            RegSizes = new int[FinalRegCount];
            RegOffsets = new int[FinalRegCount];
            ZeroRegs = new byte[FinalRegCount][];
            int offset = 0;
            for (int i = 0; i < FinalRegCount; i++)
            {
                int sz = REGDUMP.X64_REGS[i].Size;
                RegSizes[i] = sz;
                RegOffsets[i] = offset;
                ZeroRegs[i] = new byte[sz];
                offset += sz;
                if (REGDUMP.X64_REGS[i].Name == "rip")
                    IpFinalIndex = i;
            }
            TotalStateBytes = offset;

            var parsing = REGDUMP.X64_REGS_PARSING;
            ParsingToFinalMap = new (int, int, int)[parsing.Length];
            for (int i = 0; i < parsing.Length; i++)
                ParsingToFinalMap[i] = (-1, 0, 0);

            // Mirror the exact named-register extraction & XMM/YMM merge order
            var namedOriginalIndices = new List<int>(FinalRegCount + 64);
            for (int i = 0; i < parsing.Length; i++)
            {
                if (parsing[i].IsNamed)
                    namedOriginalIndices.Add(i);
            }

            int idx = 0;
            int finalIdx = 0;
            while (idx < namedOriginalIndices.Count)
            {
                int orig = namedOriginalIndices[idx];
                string regName = parsing[orig].Name;

                if (regName.StartsWith("xmm") && idx + 1 < namedOriginalIndices.Count)
                {
                    ParsingToFinalMap[namedOriginalIndices[idx]] = (finalIdx, 0, 8);
                    ParsingToFinalMap[namedOriginalIndices[idx + 1]] = (finalIdx, 8, 8);
                    idx += 2;
                    finalIdx++;
                }
                else if (regName.StartsWith("ymm") && idx + 3 < namedOriginalIndices.Count)
                {
                    ParsingToFinalMap[namedOriginalIndices[idx]] = (finalIdx, 0, 8);
                    ParsingToFinalMap[namedOriginalIndices[idx + 1]] = (finalIdx, 8, 8);
                    ParsingToFinalMap[namedOriginalIndices[idx + 2]] = (finalIdx, 16, 8);
                    ParsingToFinalMap[namedOriginalIndices[idx + 3]] = (finalIdx, 24, 8);
                    idx += 4;
                    finalIdx++;
                }
                else
                {
                    ParsingToFinalMap[orig] = (finalIdx, 0, Math.Min(8, parsing[orig].Size));
                    idx++;
                    finalIdx++;
                }
            }
        }

        private readonly List<byte[][]> _checkpoints;
        private readonly List<int> _rowDeltaOffsets;
        private readonly List<byte> _deltaRegIndices;
        private readonly List<byte[]> _deltaValues;
        private readonly string _ipRegName;
        private byte[][]? _liveLastCommitted;

        public int RowCount { get; private set; }

        public TraceRegisterStore(
            int rowCount,
            byte[][][] checkpoints,
            int[] rowDeltaOffsets,
            byte[] deltaRegIndices,
            byte[][] deltaValues,
            string ipRegName)
        {
            RowCount = rowCount;
            _checkpoints = new List<byte[][]>(checkpoints);
            _rowDeltaOffsets = new List<int>(rowDeltaOffsets);
            _deltaRegIndices = new List<byte>(deltaRegIndices);
            _deltaValues = new List<byte[]>(deltaValues);
            _ipRegName = ipRegName;
        }

        private TraceRegisterStore(string ipRegName)
        {
            RowCount = 0;
            _checkpoints = new List<byte[][]>(capacity: 64);
            _rowDeltaOffsets = new List<int>(capacity: 4096) { 0 };
            _deltaRegIndices = new List<byte>(capacity: 16384);
            _deltaValues = new List<byte[]>(capacity: 16384);
            _ipRegName = ipRegName;
            _liveLastCommitted = (byte[][])ZeroRegs.Clone();
        }

        public static TraceRegisterStore CreateLive(string ipRegName = "rip")
            => new TraceRegisterStore(ipRegName);

        public void AppendRow(IReadOnlyList<(byte RegIdx, byte[] Value)> changes)
        {
            if (_liveLastCommitted == null)
                throw new InvalidOperationException("Cannot append rows to an immutable loaded TraceRegisterStore.");

            int newRowId = RowCount;
            if (changes != null)
            {
                for (int i = 0; i < changes.Count; i++)
                {
                    var (regIdx, rawVal) = changes[i];
                    if (regIdx >= FinalRegCount || rawVal == null) continue;

                    int expectedLen = RegSizes[regIdx];
                    byte[] normalized;
                    if (rawVal.Length == expectedLen)
                    {
                        normalized = rawVal;
                    }
                    else
                    {
                        normalized = new byte[expectedLen];
                        Buffer.BlockCopy(rawVal, 0, normalized, 0, Math.Min(rawVal.Length, expectedLen));
                    }

                    if (!normalized.AsSpan().SequenceEqual(_liveLastCommitted[regIdx]))
                    {
                        _liveLastCommitted[regIdx] = normalized;
                        _deltaRegIndices.Add(regIdx);
                        _deltaValues.Add(normalized);
                    }
                }
            }

            if ((newRowId & (CheckpointInterval - 1)) == 0)
                _checkpoints.Add((byte[][])_liveLastCommitted.Clone());

            RowCount = newRowId + 1;
            _rowDeltaOffsets.Add(_deltaRegIndices.Count);
        }

        public void AppendRowDirect(ReadOnlySpan<byte> payload, ref int off, byte regCount)
        {
            if (_liveLastCommitted == null)
                throw new InvalidOperationException("Cannot append rows to an immutable loaded TraceRegisterStore.");

            int newRowId = RowCount;
            for (int c = 0; c < regCount; c++)
            {
                byte regIdx = payload[off++];
                byte byteLen = payload[off++];
                ReadOnlySpan<byte> valSpan = payload.Slice(off, byteLen);
                off += byteLen;

                if (regIdx >= FinalRegCount)
                    continue;

                int expectedLen = RegSizes[regIdx];
                byte[] prev = _liveLastCommitted[regIdx];
                if (byteLen == expectedLen)
                {
                    if (!valSpan.SequenceEqual(prev))
                    {
                        byte[] normalized = valSpan.ToArray();
                        _liveLastCommitted[regIdx] = normalized;
                        _deltaRegIndices.Add(regIdx);
                        _deltaValues.Add(normalized);
                    }
                }
                else
                {
                    int copyLen = Math.Min((int)byteLen, expectedLen);
                    if (!valSpan[..copyLen].SequenceEqual(prev.AsSpan(0, copyLen)) ||
                        (expectedLen > copyLen && prev.AsSpan(copyLen).IndexOfAnyExcept((byte)0) >= 0))
                    {
                        byte[] normalized = new byte[expectedLen];
                        valSpan[..copyLen].CopyTo(normalized);
                        _liveLastCommitted[regIdx] = normalized;
                        _deltaRegIndices.Add(regIdx);
                        _deltaValues.Add(normalized);
                    }
                }
            }

            if ((newRowId & (CheckpointInterval - 1)) == 0)
                _checkpoints.Add((byte[][])_liveLastCommitted.Clone());

            RowCount = newRowId + 1;
            _rowDeltaOffsets.Add(_deltaRegIndices.Count);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public byte[] GetRegister(int rowId, int regIndex)
        {
            if ((uint)rowId >= (uint)RowCount || (uint)regIndex >= (uint)FinalRegCount)
                return ZeroRegs[Math.Clamp(regIndex, 0, FinalRegCount - 1)];

            int cpIdx = rowId >> CheckpointShift;
            int cpRow = cpIdx << CheckpointShift;

            for (int r = rowId; r > cpRow; r--)
            {
                int start = _rowDeltaOffsets[r];
                int end = _rowDeltaOffsets[r + 1];
                for (int d = start; d < end; d++)
                {
                    if (_deltaRegIndices[d] == regIndex)
                        return _deltaValues[d];
                }
            }

            return _checkpoints[cpIdx][regIndex];
        }

        public IReadOnlyList<string> GetRegChanges(int rowId)
        {
            if (RowCount == 0 || (uint)rowId >= (uint)RowCount)
                return Array.Empty<string>();

            if (rowId == RowCount - 1)
                return UntracedSingleton;

            int nextRow = rowId + 1;
            int start = _rowDeltaOffsets[nextRow];
            int end = _rowDeltaOffsets[nextRow + 1];
            if (start == end)
                return Array.Empty<string>();

            List<string>? list = null;
            var namedRegs = REGDUMP.X64_REGS;

            for (int d = start; d < end; d++)
            {
                int regIdx = _deltaRegIndices[d];
                string regName = namedRegs[regIdx].Name;
                if (regName == _ipRegName) continue;

                byte[] prevVal = GetRegister(rowId, regIdx);
                byte[] nextVal = _deltaValues[d];

                if (!prevVal.AsSpan().SequenceEqual(nextVal))
                {
                    list ??= new List<string>((end - start) * 6);
                    list.Add(regName);
                    list.Add(RegisterValueSeparator);
                    list.Add(HexPrefix + HexUtils.ByteArrayToHexString(prevVal));
                    list.Add(ChangeArrow);
                    list.Add(HexPrefix + HexUtils.ByteArrayToHexString(nextVal));
                    list.Add(ChangeSeparator);
                }
            }

            return list ?? (IReadOnlyList<string>)Array.Empty<string>();
        }

        public IReadOnlyList<string> GetHighlights(int rowId)
        {
            if (RowCount == 0 || rowId < 0 || rowId >= RowCount - 1)
                return Array.Empty<string>();

            int nextRow = rowId + 1;
            int start = _rowDeltaOffsets[nextRow];
            int end = _rowDeltaOffsets[nextRow + 1];
            if (start == end)
                return Array.Empty<string>();

            List<string>? list = null;
            var namedRegs = REGDUMP.X64_REGS;

            for (int d = start; d < end; d++)
            {
                int regIdx = _deltaRegIndices[d];
                string regName = namedRegs[regIdx].Name;
                if (regName == _ipRegName) continue;

                byte[] prevVal = GetRegister(rowId, regIdx);
                byte[] nextVal = _deltaValues[d];
                if (!prevVal.AsSpan().SequenceEqual(nextVal))
                {
                    list ??= new List<string>(end - start);
                    list.Add(regName);
                }
            }

            return list ?? (IReadOnlyList<string>)Array.Empty<string>();
        }
    }

    /// <summary>
    /// Lightweight allocation-on-demand IReadOnlyList&lt;byte[]&gt; view over TraceRegisterStore for a single row.
    /// </summary>
    public sealed class TraceRowRegsView : IReadOnlyList<byte[]>
    {
        private readonly TraceRegisterStore _store;
        private readonly int _rowId;

        public TraceRowRegsView(TraceRegisterStore store, int rowId)
        {
            _store = store;
            _rowId = rowId;
        }

        public int Count => TraceRegisterStore.FinalRegCount;
        public byte[] this[int index] => _store.GetRegister(_rowId, index);

        public IEnumerator<byte[]> GetEnumerator()
        {
            int count = Count;
            for (int i = 0; i < count; i++)
                yield return _store.GetRegister(_rowId, i);
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    public class TraceData
    {
        public string Filename { get; set; } = "";
        public string TargetModulePath { get; set; } = "";
        public string MainModuleName { get; set; } = "";
        public ulong MainModuleBase { get; set; }
        public ulong MainModuleSize { get; set; }
        public bool ModuleBaseResolutionAttempted { get; set; }
        public string Arch { get; set; } = "";
        public string IpReg { get; set; } = "";
        public IReadOnlyDictionary<string, int> Regs { get; set; } = new Dictionary<string, int>();
        public int PointerSize { get; set; }
        public List<TraceRow> Trace { get; set; } = [];
        public TraceRegisterStore? RegisterStore { get; set; }
    }

    internal sealed class LazyDisasmProvider : IDisposable
    {
        private readonly ConcurrentDictionary<TraceLoader.DisasmCacheKey, (string Disasm, string Opcodes)> _cache =
            new(Environment.ProcessorCount, 8192);
        private readonly ThreadLocal<(CapstoneX86Disassembler Dis, StringBuilder Sb)> _tls =
            new(() => (TraceLoader.CreateX64Disassembler(), new StringBuilder(64)), trackAllValues: true);

        public (string Disasm, string Opcodes) Resolve(ulong ip, ulong opLo, ulong opHi, byte opLen)
        {
            byte len = opLen > 15 ? (byte)15 : opLen;
            var key = new TraceLoader.DisasmCacheKey(ip, opLo, opHi, len);
            if (_cache.TryGetValue(key, out var cached))
                return cached;

            Span<byte> pad = stackalloc byte[16];
            BinaryPrimitives.WriteUInt64LittleEndian(pad[..8], opLo);
            BinaryPrimitives.WriteUInt64LittleEndian(pad[8..16], opHi);
            byte[] arr = len > 0 ? pad[..len].ToArray() : [];

            var (dis, sb) = _tls.Value;
            string disasm = TraceLoader.DisassembleFormatted(dis, arr, ip, sb);
            string hex = HexUtils.BytesToHexNoDash(arr);
            var res = (disasm, hex);
            _cache.TryAdd(key, res);
            return res;
        }

        public void MaterializeAllParallel(IReadOnlyList<TraceRow> rows)
        {
            if (rows == null || rows.Count == 0)
                return;

            var missingKeys = new HashSet<TraceLoader.DisasmCacheKey>();
            for (int i = 0; i < rows.Count; i++)
            {
                if (rows[i].TryGetLazyKey(out var key) && !_cache.ContainsKey(key))
                    missingKeys.Add(key);
            }

            if (missingKeys.Count > 0)
            {
                Parallel.ForEach(missingKeys, key => Resolve(key.Ip, key.OpLo, key.OpHi, key.OpLen));
            }

            for (int i = 0; i < rows.Count; i++)
            {
                var row = rows[i];
                if (row.TryGetLazyKey(out var key) && _cache.TryGetValue(key, out var val))
                    row.ApplyMaterializedDisasm(val.Disasm, val.Opcodes);
            }
        }

        public void Dispose()
        {
            foreach (var v in _tls.Values)
                v.Dis.Dispose();
            _tls.Dispose();
        }
    }

    public class TraceRow
    {
        internal static readonly List<MemoryAccess> EmptyMem = [];

        private TraceRegisterStore? _registerStore;
        private IReadOnlyList<byte[]>? _regsFallback;
        private IReadOnlyList<string>? _regchangesFallback;
        private IReadOnlyList<string>? _highlightsFallback;
        private string? _disasm = "";
        private string? _opcodes = "";
        private LazyDisasmProvider? _lazyDisasm;
        private ulong _rawOpLo;
        private ulong _rawOpHi;
        private byte _rawOpLen;

        public int Id { get; set; }
        public ulong Ip { get; set; }

        public string Disasm
        {
            get
            {
                if (_disasm == null)
                    EnsureLazyDisasm();
                return _disasm ?? "";
            }
            set
            {
                _disasm = value;
                if (_opcodes != null)
                    _lazyDisasm = null;
            }
        }

        public IReadOnlyList<byte[]> Regs
        {
            get => _registerStore != null
                ? new TraceRowRegsView(_registerStore, Id)
                : (_regsFallback ?? Array.Empty<byte[]>());
            set
            {
                _registerStore = null;
                _regsFallback = value;
            }
        }

        public string Opcodes
        {
            get
            {
                if (_opcodes == null)
                    EnsureLazyDisasm();
                return _opcodes ?? "";
            }
            set
            {
                _opcodes = value;
                if (_disasm != null)
                    _lazyDisasm = null;
            }
        }

        public List<MemoryAccess> Mem { get; set; } = [];

        public IReadOnlyList<string> Regchanges
        {
            get => _registerStore != null
                ? _registerStore.GetRegChanges(Id)
                : (_regchangesFallback ?? Array.Empty<string>());
            set => _regchangesFallback = value;
        }

        public IReadOnlyList<string> highlights
        {
            get => _registerStore != null
                ? _registerStore.GetHighlights(Id)
                : (_highlightsFallback ?? Array.Empty<string>());
            set => _highlightsFallback = value;
        }

        public string comments = "";
        public bool alreadySwapped = false;
        public bool isBlockStart = false;
        public string block = "";
        public bool IsDead { get; set; }

        internal void SetLazyOpcodes(LazyDisasmProvider provider, ReadOnlySpan<byte> opcodes)
        {
            int len = Math.Min(opcodes.Length, 15);
            Span<byte> pad = stackalloc byte[16];
            pad.Clear();
            opcodes[..len].CopyTo(pad);
            _rawOpLo = BinaryPrimitives.ReadUInt64LittleEndian(pad[..8]);
            _rawOpHi = BinaryPrimitives.ReadUInt64LittleEndian(pad[8..16]);
            _rawOpLen = (byte)len;
            _lazyDisasm = provider;
            _disasm = null;
            _opcodes = null;
        }

        internal bool TryGetLazyKey(out TraceLoader.DisasmCacheKey key)
        {
            if (_lazyDisasm != null && (_disasm == null || _opcodes == null))
            {
                key = new TraceLoader.DisasmCacheKey(Ip, _rawOpLo, _rawOpHi, _rawOpLen);
                return true;
            }
            key = default;
            return false;
        }

        internal void ApplyMaterializedDisasm(string disasm, string opcodes)
        {
            _disasm = disasm;
            _opcodes = opcodes;
            _lazyDisasm = null;
        }

        private void EnsureLazyDisasm()
        {
            var provider = _lazyDisasm;
            if (provider == null) return;
            var (disasm, opcodes) = provider.Resolve(Ip, _rawOpLo, _rawOpHi, _rawOpLen);
            _disasm ??= disasm;
            _opcodes ??= opcodes;
            _lazyDisasm = null;
        }

        internal void AttachRegisterStore(TraceRegisterStore store)
        {
            _registerStore = store;
            _regsFallback = null;
            _regchangesFallback = null;
            _highlightsFallback = null;
        }
    }

    public class MemoryAccess
    {
        public ulong Address { get; set; }
        public ulong Value { get; set; }
        public int size { get; set; } // Set by the MemoryHandler
        public bool IsWrite { get; set; }
    }

    public static class TraceLoader
    {
        private static readonly byte[] TracMagic = "TRAC"u8.ToArray();

        internal readonly record struct DisasmCacheKey(ulong Ip, ulong OpLo, ulong OpHi, byte OpLen);

        internal static string DisassembleWithCache(
            CapstoneX86Disassembler dis,
            ReadOnlySpan<byte> opcodesSpan,
            ulong ip,
            Dictionary<DisasmCacheKey, (string Disasm, string Opcodes)> disasmCache,
            StringBuilder disasmSb,
            out string opcodesHex,
            int maxCacheEntries = 262144)
        {
            Span<byte> opPad = stackalloc byte[16];
            opPad.Clear();
            int copyLen = Math.Min(opcodesSpan.Length, 15);
            opcodesSpan[..copyLen].CopyTo(opPad);

            var cacheKey = new DisasmCacheKey(
                ip,
                BitConverter.ToUInt64(opPad[..8]),
                BitConverter.ToUInt64(opPad[8..16]),
                (byte)copyLen);

            if (disasmCache.TryGetValue(cacheKey, out var cached))
            {
                opcodesHex = cached.Opcodes;
                return cached.Disasm;
            }

            byte[] opArr = opcodesSpan[..copyLen].ToArray();
            string disasm = DisassembleFormatted(dis, opArr, ip, disasmSb);
            opcodesHex = HexUtils.BytesToHexNoDash(opArr);
            if (disasmCache.Count < maxCacheEntries)
                disasmCache[cacheKey] = (disasm, opcodesHex);
            return disasm;
        }

        /// <summary>
        /// High-throughput buffered reader over FileStream using a 256 KB buffer and zero per-field heap allocations.
        /// </summary>
        private sealed class BufferedTraceReader : IDisposable
        {
            private readonly FileStream _fs;
            private readonly byte[] _buf = new byte[262144]; // 256 KB
            private int _pos;
            private int _len;

            public long Position => _fs.Position - (_len - _pos);
            public long Length => _fs.Length;
            public long Remaining => Length - Position;

            public BufferedTraceReader(FileStream fs) => _fs = fs;

            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            private bool EnsureAvailable(int needed)
            {
                int avail = _len - _pos;
                if (avail >= needed) return true;

                if (avail > 0)
                    Buffer.BlockCopy(_buf, _pos, _buf, 0, avail);
                _pos = 0;
                _len = avail;

                while (_len < needed)
                {
                    int read = _fs.Read(_buf, _len, _buf.Length - _len);
                    if (read == 0) return false;
                    _len += read;
                }
                return true;
            }

            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            public byte ReadByte()
            {
                if (!EnsureAvailable(1)) throw new EndOfStreamException();
                return _buf[_pos++];
            }

            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            public int ReadInt32()
            {
                if (!EnsureAvailable(4)) throw new EndOfStreamException();
                int val = BitConverter.ToInt32(_buf, _pos);
                _pos += 4;
                return val;
            }

            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            public uint ReadUInt32()
            {
                if (!EnsureAvailable(4)) throw new EndOfStreamException();
                uint val = BitConverter.ToUInt32(_buf, _pos);
                _pos += 4;
                return val;
            }

            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            public ulong ReadUInt64()
            {
                if (!EnsureAvailable(8)) throw new EndOfStreamException();
                ulong val = BitConverter.ToUInt64(_buf, _pos);
                _pos += 8;
                return val;
            }

            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            public void ReadExactly(Span<byte> dest)
            {
                if (dest.Length == 0) return;
                if (_len - _pos >= dest.Length)
                {
                    _buf.AsSpan(_pos, dest.Length).CopyTo(dest);
                    _pos += dest.Length;
                    return;
                }

                int copied = 0;
                while (copied < dest.Length)
                {
                    if (_pos >= _len)
                    {
                        _pos = 0;
                        _len = _fs.Read(_buf, 0, _buf.Length);
                        if (_len == 0) throw new EndOfStreamException();
                    }
                    int take = Math.Min(_len - _pos, dest.Length - copied);
                    _buf.AsSpan(_pos, take).CopyTo(dest.Slice(copied, take));
                    _pos += take;
                    copied += take;
                }
            }

            public void Dispose() { }
        }

        public static TraceData OpenX64dbgTrace(string filename)
            => OpenX64dbgTrace(filename, null, CancellationToken.None);

        public static TraceData OpenX64dbgTrace(string filename, IProgress<int>? progress, CancellationToken cancellationToken = default)
        {
            var traceData = new TraceData { Filename = filename };

            using var fs = new FileStream(filename, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 262144, FileOptions.SequentialScan);
            using var br = new BufferedTraceReader(fs);

            Span<byte> magic = stackalloc byte[4];
            br.ReadExactly(magic);
            if (!magic.SequenceEqual(TracMagic))
                throw new InvalidDataException("Error, wrong file format.");

            int jsonLength = br.ReadInt32();
            if (jsonLength < 0 || jsonLength > br.Remaining)
                throw new InvalidDataException("Invalid JSON header length.");
            byte[] jsonBlob = new byte[jsonLength];
            br.ReadExactly(jsonBlob);

            string arch;
            try
            {
                using var jsonDoc = JsonDocument.Parse(jsonBlob);
                arch = jsonDoc.RootElement.GetProperty("arch").GetString() ?? "unknown";
                if (jsonDoc.RootElement.TryGetProperty("path", out var pathProp) && pathProp.ValueKind == JsonValueKind.String)
                    traceData.TargetModulePath = pathProp.GetString() ?? "";
            }
            catch (JsonException jsonEx)
            {
                throw new InvalidDataException($"Error parsing JSON header: {jsonEx.Message}", jsonEx);
            }

            var regs = REGDUMP.X64_REGS_PARSING;
            string ipReg;
            int pointerSize;
            if (arch == "x64")
            {
                ipReg = "rip";
                pointerSize = 8;
            }
            else
            {
                throw new NotSupportedException($"Architecture '{arch}' not fully supported.");
            }

            var regNameToIndexMap = REGDUMP.RegNameToIndex;

            traceData.Arch = arch;
            traceData.IpReg = ipReg;
            traceData.Regs = regNameToIndexMap;
            traceData.PointerSize = pointerSize;

            X86DisassembleMode mode = (arch == "x64") ? X86DisassembleMode.Bit64 : X86DisassembleMode.Bit32;
            using var dis = CapstoneDisassembler.CreateX86Disassembler(mode);
            dis.EnableInstructionDetails = false; // Hot-path optimization: details are unused
            dis.DisassembleSyntax = DisassembleSyntax.Intel;

            int ipFinalIdx = TraceRegisterStore.IpFinalIndex;
            int ipOffset = TraceRegisterStore.RegOffsets[ipFinalIdx];

            // Flat mutable register state for current row + copy-on-write reference array for delta tracking
            byte[] currentState = new byte[TraceRegisterStore.TotalStateBytes];
            var lastCommitted = (byte[][])TraceRegisterStore.ZeroRegs.Clone();

            var checkpoints = new List<byte[][]>(capacity: 1024);
            var rowDeltaOffsets = new List<int>(capacity: 4096);
            var deltaRegIndices = new List<byte>(capacity: 16384);
            var deltaValues = new List<byte[]>(capacity: 16384);
            var traceRows = new List<TraceRow>(capacity: 4096);

            // Disassembly + opcode string cache keyed by (Ip, OpcodeBytes)
            const int MaxDisasmCacheEntries = 262144;
            var disasmCache = new Dictionary<DisasmCacheKey, (string Disasm, string Opcodes)>(4096);
            var disasmSb = new StringBuilder(64);

            // Reusable stack/scratch buffers to avoid per-row allocations
            Span<byte> opcodesBuf = stackalloc byte[16];
            Span<byte> opPad = stackalloc byte[16];
            byte[] registerChangePositions = new byte[256];
            byte[] regDataBuffer = new byte[256 * 8];
            byte[] memoryAccessFlags = new byte[256];
            ulong[] memoryAccessAddresses = new ulong[256];
            ulong[] memoryAccessOldData = new ulong[256];
            ulong[] memoryAccessNewData = new ulong[256];

            int rowId = 0;
            long totalLen = br.Length;
            int lastReportedPct = -1;

            while (br.Position < totalLen)
            {
                if ((rowId & 0x3FF) == 0)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (progress != null && totalLen > 0)
                    {
                        int pct = (int)(br.Position * 100 / totalLen);
                        if (pct != lastReportedPct)
                        {
                            lastReportedPct = pct;
                            progress.Report(pct);
                        }
                    }
                }

                try
                {
                    byte blockType = br.ReadByte();
                    if (blockType != 0x00)
                        break;

                    byte registerChangesCount = br.ReadByte();
                    byte memoryAccesses = br.ReadByte();
                    byte flagsAndOpcodeSize = br.ReadByte();
                    int threadIdBit = (flagsAndOpcodeSize >> 7) & 1;
                    int opcodeSize = flagsAndOpcodeSize & 15;

                    if (threadIdBit > 0)
                    {
                        if (br.Remaining < 4)
                            throw new EndOfStreamException("Unexpected EOF reading ThreadId.");
                        br.ReadUInt32();
                    }

                    if (opcodeSize < 0 || opcodeSize > 15)
                        throw new InvalidDataException($"Invalid opcode size: {opcodeSize}");
                    if (br.Remaining < opcodeSize)
                        throw new EndOfStreamException("Unexpected EOF reading opcodes.");

                    Span<byte> opcodesSpan = opcodesBuf[..opcodeSize];
                    br.ReadExactly(opcodesSpan);

                    if (br.Remaining < registerChangesCount)
                        throw new EndOfStreamException("Unexpected EOF reading relative positions.");
                    if (registerChangesCount > 0)
                        br.ReadExactly(registerChangePositions.AsSpan(0, registerChangesCount));

                    int expectedDataBytes = pointerSize * registerChangesCount;
                    if (br.Remaining < expectedDataBytes)
                        throw new EndOfStreamException($"Unexpected EOF reading register data buffer. Need {expectedDataBytes}, have {br.Remaining}.");
                    if (expectedDataBytes > 0)
                        br.ReadExactly(regDataBuffer.AsSpan(0, expectedDataBytes));

                    // Apply register changes directly into flat currentState and track dirty final registers
                    ulong dirtyMask = 0;
                    int currentAbsoluteIndex = -1;
                    int bufferOffset = 0;
                    var parsingMap = TraceRegisterStore.ParsingToFinalMap;
                    var regOffsets = TraceRegisterStore.RegOffsets;

                    for (int i = 0; i < registerChangesCount; i++)
                    {
                        currentAbsoluteIndex = currentAbsoluteIndex + 1 + registerChangePositions[i];
                        if ((uint)currentAbsoluteIndex < (uint)parsingMap.Length)
                        {
                            var map = parsingMap[currentAbsoluteIndex];
                            if (map.FinalIdx >= 0)
                            {
                                int copyLen = Math.Min(pointerSize, map.CopyLen);
                                int destOff = regOffsets[map.FinalIdx] + map.SubOffset;
                                Buffer.BlockCopy(regDataBuffer, bufferOffset, currentState, destOff, copyLen);
                                dirtyMask |= 1UL << map.FinalIdx;
                            }
                        }
                        bufferOffset += pointerSize;
                    }

                    // Memory access parsing (zero heap array allocations)
                    if (memoryAccesses > 0)
                    {
                        if (br.Remaining < memoryAccesses)
                            throw new EndOfStreamException("Unexpected EOF reading memory flags.");
                        br.ReadExactly(memoryAccessFlags.AsSpan(0, memoryAccesses));

                        long memAddrBytes = (long)memoryAccesses * pointerSize;
                        if (br.Remaining < memAddrBytes)
                            throw new EndOfStreamException("Unexpected EOF reading memory addresses.");
                        for (int i = 0; i < memoryAccesses; i++)
                            memoryAccessAddresses[i] = pointerSize == 8 ? br.ReadUInt64() : br.ReadUInt32();

                        if (br.Remaining < memAddrBytes)
                            throw new EndOfStreamException("Unexpected EOF reading old memory data.");
                        for (int i = 0; i < memoryAccesses; i++)
                            memoryAccessOldData[i] = pointerSize == 8 ? br.ReadUInt64() : br.ReadUInt32();

                        int writeCount = 0;
                        for (int i = 0; i < memoryAccesses; i++)
                        {
                            if ((memoryAccessFlags[i] & 1) == 0)
                                writeCount++;
                        }

                        long memNewBytes = (long)writeCount * pointerSize;
                        if (br.Remaining < memNewBytes)
                            throw new EndOfStreamException($"Unexpected EOF reading new memory data. Need {memNewBytes}, have {br.Remaining}.");
                        for (int i = 0; i < writeCount; i++)
                            memoryAccessNewData[i] = pointerSize == 8 ? br.ReadUInt64() : br.ReadUInt32();
                    }

                    // Read IP directly from flat state
                    ulong ip = BitConverter.ToUInt64(currentState, ipOffset);

                    // Lookup (Ip, Opcodes) in disasm cache
                    opPad.Clear();
                    opcodesSpan.CopyTo(opPad);
                    var cacheKey = new DisasmCacheKey(
                        ip,
                        BitConverter.ToUInt64(opPad[..8]),
                        BitConverter.ToUInt64(opPad[8..16]),
                        (byte)opcodeSize);

                    string disasm;
                    string opcodesHex;
                    if (!disasmCache.TryGetValue(cacheKey, out var cached))
                    {
                        byte[] opArr = opcodesSpan.ToArray();
                        disasm = DisassembleFormatted(dis, opArr, ip, disasmSb);
                        opcodesHex = HexUtils.BytesToHexNoDash(opArr);
                        if (disasmCache.Count < MaxDisasmCacheEntries)
                            disasmCache[cacheKey] = (disasm, opcodesHex);
                    }
                    else
                    {
                        disasm = cached.Disasm;
                        opcodesHex = cached.Opcodes;
                    }

                    // Build memory accesses list (only allocate when memoryAccesses > 0)
                    List<MemoryAccess> mems;
                    if (memoryAccesses == 0)
                    {
                        mems = TraceRow.EmptyMem;
                    }
                    else
                    {
                        mems = new List<MemoryAccess>(memoryAccesses);
                        int newDataCounter = 0;
                        for (int i = 0; i < memoryAccesses; i++)
                        {
                            bool isWrite = (memoryAccessFlags[i] & 1) == 0;
                            ulong value = isWrite ? memoryAccessNewData[newDataCounter++] : memoryAccessOldData[i];
                            value = MaskValueBySize(value, disasm);
                            mems.Add(new MemoryAccess
                            {
                                Address = memoryAccessAddresses[i],
                                Value = value,
                                IsWrite = isWrite
                            });
                        }
                    }

                    // Record register deltas for this row
                    rowDeltaOffsets.Add(deltaRegIndices.Count);
                    var regSizes = TraceRegisterStore.RegSizes;
                    while (dirtyMask != 0)
                    {
                        int f = System.Numerics.BitOperations.TrailingZeroCount(dirtyMask);
                        dirtyMask &= dirtyMask - 1;

                        int off = regOffsets[f];
                        int sz = regSizes[f];
                        ReadOnlySpan<byte> curSlice = currentState.AsSpan(off, sz);
                        if (!curSlice.SequenceEqual(lastCommitted[f]))
                        {
                            byte[] newVal = curSlice.ToArray();
                            lastCommitted[f] = newVal;
                            deltaRegIndices.Add((byte)f);
                            deltaValues.Add(newVal);
                        }
                    }

                    if ((rowId & (TraceRegisterStore.CheckpointInterval - 1)) == 0)
                    {
                        checkpoints.Add((byte[][])lastCommitted.Clone());
                    }

                    traceRows.Add(new TraceRow
                    {
                        Id = rowId,
                        Ip = ip,
                        Disasm = disasm,
                        Opcodes = opcodesHex,
                        Mem = mems
                    });
                    rowId++;
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (EndOfStreamException)
                {
                    break;
                }
                catch (Exception)
                {
                    break;
                }
            }

            rowDeltaOffsets.Add(deltaRegIndices.Count);

            var registerStore = new TraceRegisterStore(
                traceRows.Count,
                checkpoints.ToArray(),
                rowDeltaOffsets.ToArray(),
                deltaRegIndices.ToArray(),
                deltaValues.ToArray(),
                ipReg);

            for (int i = 0; i < traceRows.Count; i++)
                traceRows[i].AttachRegisterStore(registerStore);

            traceData.RegisterStore = registerStore;
            traceData.Trace = traceRows;
            progress?.Report(100);
            return traceData;
        }

        internal static string DisassembleFormatted(CapstoneX86Disassembler dis, byte[] opcodes, ulong ip, StringBuilder sb)
        {
            sb.Clear();
            try
            {
                var instructions = dis.Disassemble(opcodes, (long)ip);
                foreach (var instr in instructions)
                {
                    sb.Clear();
                    sb.Append(instr.Mnemonic);
                    sb.Append(' ');

                    if (!string.IsNullOrEmpty(instr.Operand))
                    {
                        ReadOnlySpan<char> op = instr.Operand.AsSpan();
                        int start = 0;
                        for (int i = 0; i < op.Length; i++)
                        {
                            char c = op[i];
                            if (c is ' ' or ',' or ':' or '[' or ']' or '*')
                            {
                                if (i > start)
                                    AppendFormattedToken(sb, op[start..i]);

                                if (c == '*')
                                    sb.Append(" * ");
                                else
                                    sb.Append(c);

                                start = i + 1;
                            }
                        }
                        if (start < op.Length)
                            AppendFormattedToken(sb, op[start..]);
                    }
                }
                return sb.ToString().Trim();
            }
            catch
            {
                return "disassembly_error";
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void AppendFormattedToken(StringBuilder sb, ReadOnlySpan<char> token)
        {
            if (token.Length == 1 && IsHexDigit(token[0]))
            {
                sb.Append("0x");
                sb.Append(char.ToUpperInvariant(token[0]));
            }
            else if (token.Length >= 2 && token[0] == '0' && token[1] == 'x')
            {
                sb.Append("0x");
                for (int i = 2; i < token.Length; i++)
                    sb.Append(char.ToUpperInvariant(token[i]));
            }
            else
            {
                sb.Append(token);
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static bool IsHexDigit(char c) =>
            c is (>= '0' and <= '9') or (>= 'A' and <= 'F') or (>= 'a' and <= 'f');

        /// <summary>Create a configured Capstone x64 disassembler matching TraceLoader settings.</summary>
        public static CapstoneX86Disassembler CreateX64Disassembler()
        {
            var dis = CapstoneDisassembler.CreateX86Disassembler(X86DisassembleMode.Bit64);
            dis.EnableInstructionDetails = false;
            dis.DisassembleSyntax = DisassembleSyntax.Intel;
            return dis;
        }

        /// <summary>Mask memory value by the size indicated in the disassembly.</summary>
        private static ulong MaskValueBySize(ulong value, string disasm)
        {
            if (disasm.Contains("dword")) return value & 0xFFFFFFFF;
            if (disasm.Contains("word") && !disasm.Contains("mmword") && !disasm.Contains("qword") && !disasm.Contains("dword"))
                return value & 0xFFFF;
            if (disasm.Contains("byte")) return value & 0xFF;
            return value;
        }
    }

    /// <summary>
    /// Writes an in-memory x64 TraceData back into binary x64dbg .trace64 ('TRAC') format
    /// so live streamed traces can be exported standalone or saved inside .tvproj archives.
    /// </summary>
    public static class TraceWriter
    {
        public static void WriteX64dbgTrace(TraceData trace, string path)
        {
            using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, 65536);
            WriteX64dbgTraceToStream(trace, fs);
        }

        public static void WriteX64dbgTraceToStream(TraceData trace, Stream stream)
        {
            ArgumentNullException.ThrowIfNull(trace);
            ArgumentNullException.ThrowIfNull(stream);

            using var bw = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true);

            bw.Write("TRAC"u8);
            byte[] headerBytes = "{\"arch\":\"x64\"}"u8.ToArray();
            bw.Write(headerBytes.Length);
            bw.Write(headerBytes);

            var parsingMap = TraceRegisterStore.ParsingToFinalMap;
            var slots = new List<(int OrigIdx, int FinalIdx, int SubOffset, int CopyLen)>(64);
            for (int orig = 0; orig < parsingMap.Length; orig++)
            {
                var m = parsingMap[orig];
                if (m.FinalIdx >= 0)
                    slots.Add((orig, m.FinalIdx, m.SubOffset, m.CopyLen));
            }

            int finalCount = TraceRegisterStore.FinalRegCount;
            var prevRegs = new byte[finalCount][];
            for (int f = 0; f < finalCount; f++)
                prevRegs[f] = new byte[TraceRegisterStore.RegSizes[f]];

            var changedPositions = new byte[slots.Count];
            var changedValues = new ulong[slots.Count];
            byte[] opBuf = new byte[16];

            var rows = trace.Trace;
            for (int r = 0; r < rows.Count; r++)
            {
                var row = rows[r];
                var regs = row.Regs;
                int prevOrig = -1;
                int changeCount = 0;

                for (int s = 0; s < slots.Count; s++)
                {
                    var (origIdx, finalIdx, subOff, copyLen) = slots[s];
                    if (finalIdx >= regs.Count) continue;

                    ulong curVal = ReadSliceU64(regs[finalIdx], subOff, copyLen);
                    ulong prevVal = ReadSliceU64(prevRegs[finalIdx], subOff, copyLen);
                    if (curVal != prevVal)
                    {
                        changedPositions[changeCount] = (byte)(origIdx - prevOrig - 1);
                        changedValues[changeCount] = curVal;
                        prevOrig = origIdx;
                        changeCount++;
                    }
                }

                // Update prevRegs after checking all sub-slices of modified final registers
                for (int f = 0; f < finalCount && f < regs.Count; f++)
                {
                    byte[] src = regs[f];
                    byte[] dst = prevRegs[f];
                    int len = Math.Min(src.Length, dst.Length);
                    Buffer.BlockCopy(src, 0, dst, 0, len);
                }

                int opLen = DecodeHexOpcodes(row.Opcodes, opBuf);
                int memCount = Math.Min(row.Mem.Count, 255);

                bw.Write((byte)0x00);
                bw.Write((byte)changeCount);
                bw.Write((byte)memCount);
                bw.Write((byte)(opLen & 0x0F));

                if (opLen > 0)
                    bw.Write(opBuf, 0, opLen);

                if (changeCount > 0)
                {
                    bw.Write(changedPositions, 0, changeCount);
                    for (int c = 0; c < changeCount; c++)
                        bw.Write(changedValues[c]);
                }

                if (memCount > 0)
                {
                    for (int m = 0; m < memCount; m++)
                        bw.Write(row.Mem[m].IsWrite ? (byte)0 : (byte)1);
                    for (int m = 0; m < memCount; m++)
                        bw.Write(row.Mem[m].Address);
                    for (int m = 0; m < memCount; m++)
                        bw.Write(row.Mem[m].IsWrite ? 0UL : row.Mem[m].Value);
                    for (int m = 0; m < memCount; m++)
                    {
                        if (row.Mem[m].IsWrite)
                            bw.Write(row.Mem[m].Value);
                    }
                }
            }
            bw.Flush();
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static ulong ReadSliceU64(byte[] buf, int subOffset, int copyLen)
        {
            if (buf == null || subOffset >= buf.Length) return 0;
            int avail = Math.Min(Math.Min(copyLen, 8), buf.Length - subOffset);
            ulong v = 0;
            for (int i = 0; i < avail; i++)
                v |= (ulong)buf[subOffset + i] << (i * 8);
            return v;
        }

        private static int DecodeHexOpcodes(string? hex, byte[] dest)
        {
            if (string.IsNullOrWhiteSpace(hex)) return 0;
            int count = 0;
            int hi = -1;
            for (int i = 0; i < hex.Length && count < 15; i++)
            {
                int v = HexNibble(hex[i]);
                if (v < 0) continue;
                if (hi < 0)
                {
                    hi = v;
                }
                else
                {
                    dest[count++] = (byte)((hi << 4) | v);
                    hi = -1;
                }
            }
            return count;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static int HexNibble(char c) => c switch
        {
            >= '0' and <= '9' => c - '0',
            >= 'a' and <= 'f' => c - 'a' + 10,
            >= 'A' and <= 'F' => c - 'A' + 10,
            _ => -1
        };
    }
}
