using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text;
using Gee.External.Capstone.X86;
using TraceViewer.Core.Analysis;

namespace TraceViewer.Core.Bridge
{
    /// <summary>
    /// Incrementally builds a live TraceDocument (TraceRegisterStore, TraceMemoryState, TraceGraphState)
    /// from streamed x64dbg trace batches without per-row allocations, intermediate disk I/O, or synchronous Capstone overhead.
    /// Also supports Intel PT branch-only streams with static basic-block reconstruction from module snapshots.
    /// </summary>
    public sealed class LiveTraceSession : IDisposable
    {
        private readonly object _sync = new();
        private readonly LazyDisasmProvider _lazyDisasm = new();
        private readonly TraceRegisterStore _regStore;
        private readonly List<(byte RegIdx, byte[] Value)> _reusableChanges = new(24);
        private readonly Stopwatch _sw = Stopwatch.StartNew();
        private readonly List<SnapshotRegion> _snapshotRegions = [];
        private readonly Dictionary<(ulong StartIp, ulong EndIp), CachedBlockInstr[]> _blockCache = new();
        private readonly Dictionary<ulong, string> _branchTargetCommentCache = new();
        private readonly Dictionary<ulong, string> _unmappedCommentCache = new();
        private readonly StringBuilder _ptDisasmSb = new(64);
        private CapstoneX86Disassembler? _ptDisasm;
        private ulong _currentBlockStartIp;
        private volatile int _rowCount;
        private bool _disasmDisposed;

        private sealed class SnapshotRegion
        {
            public ulong BaseAddress { get; init; }
            public byte[] Data { get; init; } = [];
        }

        private readonly record struct CachedBlockInstr(
            ulong Ip,
            string Disasm,
            string OpcodesHex,
            bool IsUnmapped);

        private const int MaxBlockInstructions = 512;

        public uint SessionId { get; }
        public string BaseTargetName { get; }
        public bool IsBranchOnly { get; }
        public bool IsIntelPt { get; }
        public bool IsFridaStalker { get; }
        public ulong StartRip { get; }
        public TraceDocument Document { get; }
        public bool IsFinished { get; private set; }
        public uint SkippedApiCalls { get; private set; }
        public uint ElapsedMs { get; private set; }
        public string? EndReason { get; private set; }

        public double CurrentStepsPerSec
        {
            get
            {
                double secs = _sw.Elapsed.TotalSeconds;
                return secs > 0.05 ? _rowCount / secs : 0.0;
            }
        }

        private LiveTraceSession(
            uint sessionId,
            string targetName,
            bool isBranchOnly,
            bool isIntelPt,
            bool isFridaStalker,
            ulong startRip,
            TraceDocument doc,
            TraceRegisterStore regStore)
        {
            SessionId = sessionId;
            BaseTargetName = string.IsNullOrWhiteSpace(targetName) ? "x64dbg_live" : targetName;
            IsBranchOnly = isBranchOnly;
            IsIntelPt = isIntelPt;
            IsFridaStalker = isFridaStalker;
            StartRip = startRip;
            _currentBlockStartIp = startRip;
            Document = doc;
            _regStore = regStore;
        }

        public static LiveTraceSession Create(TraceStartInfo info)
        {
            string baseName = string.IsNullOrWhiteSpace(info.TargetName) ? "x64dbg_live" : info.TargetName;
            var regStore = TraceRegisterStore.CreateLive("rip");
            var traceData = new TraceData
            {
                Filename = "",
                TargetModulePath = baseName,
                MainModuleName = baseName,
                MainModuleBase = info.MainBase,
                MainModuleSize = info.MainSize,
                ModuleBaseResolutionAttempted = info.MainBase != 0 && info.MainSize != 0,
                Arch = "x64",
                IpReg = "rip",
                PointerSize = 8,
                Regs = REGDUMP.RegNameToIndex,
                RegisterStore = regStore,
                Trace = new List<TraceRow>(8192)
            };

            string prefix = info.IsFridaStalker ? "[LIVE FS]" : (info.IsIntelPt ? "[LIVE PT]" : (info.IsBranchOnly ? "[LIVE BRANCH]" : "[LIVE]"));
            var doc = new TraceDocument
            {
                DisplayName = $"{prefix} {baseName}",
                FilePath = "",
                TraceData = traceData,
                MemoryState = new TraceMemoryState(),
                GraphState = new TraceGraphState(),
                BlocksDirty = true
            };

            return new LiveTraceSession(
                info.SessionId,
                baseName,
                info.IsBranchOnly,
                info.IsIntelPt,
                info.IsFridaStalker,
                info.StartRip,
                doc,
                regStore);
        }

        public int IngestRawBatch(ReadOnlySpan<byte> payload)
        {
            if (payload.Length < 8)
                return 0;

            int off = 0;
            uint sessId = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(off, 4)); off += 4;
            if (sessId != SessionId)
                return 0;
            uint rowCount = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(off, 4)); off += 4;
            if (rowCount == 0)
                return 0;

            lock (_sync)
            {
                var trace = Document.TraceData;
                var memState = Document.MemoryState;
                int appended = 0;

                for (uint r = 0; r < rowCount && off < payload.Length; r++)
                {
                    off += 4; // skip sender rowId (sequential actualId assigned locally)
                    ulong ip = BinaryPrimitives.ReadUInt64LittleEndian(payload.Slice(off, 8)); off += 8;
                    byte opLen = payload[off++];
                    ReadOnlySpan<byte> opcodesSpan = payload.Slice(off, opLen); off += opLen;

                    byte regCount = payload[off++];
                    _regStore.AppendRowDirect(payload, ref off, regCount);

                    byte memCount = payload[off++];
                    List<MemoryAccess> mems;
                    if (memCount == 0)
                    {
                        mems = TraceRow.EmptyMem;
                    }
                    else
                    {
                        mems = new List<MemoryAccess>(memCount);
                        for (int m = 0; m < memCount; m++)
                        {
                            bool isWrite = payload[off++] != 0;
                            byte sz = payload[off++];
                            ulong addr = BinaryPrimitives.ReadUInt64LittleEndian(payload.Slice(off, 8)); off += 8;
                            ulong val = BinaryPrimitives.ReadUInt64LittleEndian(payload.Slice(off, 8)); off += 8;
                            mems.Add(new MemoryAccess
                            {
                                Address = addr,
                                Value = val,
                                size = sz,
                                IsWrite = isWrite
                            });
                        }
                    }

                    ushort cmtLen = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(off, 2)); off += 2;
                    string cmt = "";
                    if (cmtLen > 0)
                    {
                        cmt = Encoding.UTF8.GetString(payload.Slice(off, cmtLen));
                        off += cmtLen;
                        if (cmt.StartsWith("[API:", StringComparison.Ordinal))
                            SkippedApiCalls++;
                    }

                    int actualId = trace.Trace.Count;
                    var row = new TraceRow
                    {
                        Id = actualId,
                        Ip = ip,
                        Mem = mems,
                        comments = cmt
                    };
                    row.SetLazyOpcodes(_lazyDisasm, opcodesSpan);
                    row.AttachRegisterStore(_regStore);
                    trace.Trace.Add(row);

                    memState.AppendRow(trace, actualId);
                    appended++;
                }

                _rowCount = trace.Trace.Count;
                return appended;
            }
        }

        public int IngestBatch(IReadOnlyList<LiveTraceRowPacket> packets)
        {
            if (packets == null || packets.Count == 0)
                return 0;

            lock (_sync)
            {
                var trace = Document.TraceData;
                var memState = Document.MemoryState;
                int appended = 0;

                for (int i = 0; i < packets.Count; i++)
                {
                    var p = packets[i];
                    _reusableChanges.Clear();
                    var srcRegs = p.RegChanges;
                    for (int c = 0; c < srcRegs.Count; c++)
                        _reusableChanges.Add((srcRegs[c].RegIdx, srcRegs[c].Value));

                    _regStore.AppendRow(_reusableChanges);
                    int actualId = trace.Trace.Count;

                    List<MemoryAccess> mems;
                    if (p.MemAccesses.Count == 0)
                    {
                        mems = TraceRow.EmptyMem;
                    }
                    else
                    {
                        mems = new List<MemoryAccess>(p.MemAccesses.Count);
                        for (int m = 0; m < p.MemAccesses.Count; m++)
                        {
                            var srcMem = p.MemAccesses[m];
                            mems.Add(new MemoryAccess
                            {
                                Address = srcMem.Address,
                                Value = srcMem.Value,
                                size = srcMem.Size,
                                IsWrite = srcMem.IsWrite
                            });
                        }
                    }

                    string cmt = p.Comment ?? "";
                    if (cmt.StartsWith("[API:", StringComparison.Ordinal))
                        SkippedApiCalls++;

                    var row = new TraceRow
                    {
                        Id = actualId,
                        Ip = p.Ip,
                        Mem = mems,
                        comments = cmt
                    };
                    row.SetLazyOpcodes(_lazyDisasm, p.Opcodes);
                    row.AttachRegisterStore(_regStore);
                    trace.Trace.Add(row);

                    memState.AppendRow(trace, actualId);
                    appended++;
                }

                _rowCount = trace.Trace.Count;
                return appended;
            }
        }

        public void IngestModuleSnapshot(ModuleSnapshotChunk chunk)
        {
            if (chunk == null || chunk.SessionId != SessionId || chunk.ModuleSize == 0)
                return;
            if (chunk.ModuleSize > 256UL * 1024 * 1024)
                return;

            lock (_sync)
            {
                SnapshotRegion? region = null;
                for (int i = 0; i < _snapshotRegions.Count; i++)
                {
                    if (_snapshotRegions[i].BaseAddress == chunk.BaseAddress)
                    {
                        region = _snapshotRegions[i];
                        break;
                    }
                }

                if (region == null)
                {
                    region = new SnapshotRegion
                    {
                        BaseAddress = chunk.BaseAddress,
                        Data = new byte[chunk.ModuleSize]
                    };
                    _snapshotRegions.Add(region);
                    _snapshotRegions.Sort((a, b) => a.BaseAddress.CompareTo(b.BaseAddress));
                }
                else if ((ulong)region.Data.Length < chunk.ModuleSize)
                {
                    var expanded = new byte[chunk.ModuleSize];
                    Buffer.BlockCopy(region.Data, 0, expanded, 0, region.Data.Length);
                    region = new SnapshotRegion
                    {
                        BaseAddress = chunk.BaseAddress,
                        Data = expanded
                    };
                    for (int i = 0; i < _snapshotRegions.Count; i++)
                    {
                        if (_snapshotRegions[i].BaseAddress == chunk.BaseAddress)
                        {
                            _snapshotRegions[i] = region;
                            break;
                        }
                    }
                }

                if (chunk.Data.Length > 0 && chunk.ChunkOffset < (ulong)region.Data.Length)
                {
                    ulong avail = (ulong)region.Data.Length - chunk.ChunkOffset;
                    int copyLen = (int)Math.Min((ulong)chunk.Data.Length, avail);
                    Buffer.BlockCopy(chunk.Data, 0, region.Data, (int)chunk.ChunkOffset, copyLen);
                }

                _blockCache.Clear();
            }
        }

        public int IngestBranchBatch(ReadOnlySpan<byte> payload)
        {
            if (payload.Length < 8)
                return 0;

            int off = 0;
            uint sessId = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(off, 4)); off += 4;
            if (sessId != SessionId)
                return 0;
            uint edgeCount = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(off, 4)); off += 4;
            int maxEdges = Math.Max(0, (payload.Length - off) / 16);
            int count = (int)Math.Min(edgeCount, (uint)maxEdges);
            if (count == 0)
                return 0;

            lock (_sync)
            {
                var trace = Document.TraceData;
                _ptDisasm ??= TraceLoader.CreateX64Disassembler();
                string tag = IsFridaStalker ? "FS" : "PT";
                string unmappedTag = IsFridaStalker ? "[FS: unmapped]" : "[PT: unmapped]";
                trace.Trace.EnsureCapacity(trace.Trace.Count + Math.Min(count * 4, 262144));
                int appended = 0;

                for (int i = 0; i < count; i++)
                {
                    ulong srcRip = BinaryPrimitives.ReadUInt64LittleEndian(payload.Slice(off, 8)); off += 8;
                    ulong dstRip = BinaryPrimitives.ReadUInt64LittleEndian(payload.Slice(off, 8)); off += 8;

                    if (srcRip == 0)
                    {
                        _currentBlockStartIp = dstRip;
                        continue;
                    }

                    ulong blockStart = _currentBlockStartIp != 0 ? _currentBlockStartIp : srcRip;
                    var blockInstrs = GetOrDisassembleBlock(blockStart, srcRip);

                    for (int k = 0; k < blockInstrs.Length; k++)
                    {
                        var ins = blockInstrs[k];
                        bool isLast = (k == blockInstrs.Length - 1);

                        _regStore.AppendRow(Array.Empty<(byte, byte[])>());
                        int actualId = trace.Trace.Count;

                        string comment = "";
                        if (ins.IsUnmapped)
                        {
                            if (dstRip != 0)
                            {
                                if (!_unmappedCommentCache.TryGetValue(dstRip, out comment!))
                                {
                                    comment = $"[{tag}: unmapped -> 0x{dstRip:X}]";
                                    if (_unmappedCommentCache.Count < 65536)
                                        _unmappedCommentCache[dstRip] = comment;
                                }
                            }
                            else
                            {
                                comment = unmappedTag;
                            }
                        }
                        else if (isLast && dstRip != 0)
                        {
                            if (!_branchTargetCommentCache.TryGetValue(dstRip, out comment!))
                            {
                                comment = $"[{tag} -> 0x{dstRip:X}]";
                                if (_branchTargetCommentCache.Count < 65536)
                                    _branchTargetCommentCache[dstRip] = comment;
                            }
                        }

                        var row = new TraceRow
                        {
                            Id = actualId,
                            Ip = ins.Ip,
                            Disasm = ins.Disasm,
                            Opcodes = ins.OpcodesHex,
                            Mem = TraceRow.EmptyMem,
                            comments = comment
                        };
                        row.AttachRegisterStore(_regStore);
                        trace.Trace.Add(row);
                        appended++;
                    }

                    if (dstRip != 0)
                        _currentBlockStartIp = dstRip;
                }

                _rowCount = trace.Trace.Count;
                return appended;
            }
        }

        private int TryReadSnapshotBytes(ulong va, Span<byte> dest)
        {
            int lo = 0;
            int hi = _snapshotRegions.Count - 1;
            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                var r = _snapshotRegions[mid];
                if (va < r.BaseAddress)
                {
                    hi = mid - 1;
                }
                else
                {
                    ulong end = r.BaseAddress + (ulong)r.Data.Length;
                    if (va < end)
                    {
                        int off = (int)(va - r.BaseAddress);
                        int avail = r.Data.Length - off;
                        int copyLen = Math.Min(dest.Length, avail);
                        r.Data.AsSpan(off, copyLen).CopyTo(dest);
                        return copyLen;
                    }
                    lo = mid + 1;
                }
            }
            return 0;
        }

        private CachedBlockInstr[] GetOrDisassembleBlock(ulong startIp, ulong endIp)
        {
            var key = (startIp, endIp);
            if (_blockCache.TryGetValue(key, out var cached))
                return cached;

            var dis = _ptDisasm!;
            var list = new List<CachedBlockInstr>(16);
            ulong curIp = startIp;
            bool reachedEnd = false;
            byte[] readBuf = new byte[15];

            if (startIp <= endIp)
            {
                for (int step = 0; step < MaxBlockInstructions; step++)
                {
                    int n = TryReadSnapshotBytes(curIp, readBuf);
                    if (n <= 0)
                        break;

                    byte[] slice = n == readBuf.Length ? readBuf : readBuf[..n];
                    X86Instruction[] decoded;
                    try
                    {
                        decoded = dis.Disassemble(slice, (long)curIp);
                    }
                    catch
                    {
                        break;
                    }

                    if (decoded == null || decoded.Length == 0 || decoded[0].Bytes == null || decoded[0].Bytes.Length == 0)
                        break;

                    var ins = decoded[0];
                    byte[] opBytes = ins.Bytes;
                    string disasm = TraceLoader.DisassembleFormatted(dis, opBytes, curIp, _ptDisasmSb);
                    string hex = HexUtils.BytesToHexNoDash(opBytes);
                    list.Add(new CachedBlockInstr(curIp, disasm, hex, IsUnmapped: false));

                    if (curIp == endIp)
                    {
                        reachedEnd = true;
                        break;
                    }

                    // Never linearly walk past a control-flow terminator (jmp/call/ret/jcc)
                    if (IsBlockTerminator(ins.Mnemonic))
                        break;

                    curIp += (ulong)opBytes.Length;
                    if (curIp > endIp)
                        break;
                }
            }

            if (!reachedEnd)
            {
                list.Clear();
                int n = TryReadSnapshotBytes(endIp, readBuf);
                bool singleOk = false;
                if (n > 0)
                {
                    byte[] slice = n == readBuf.Length ? readBuf : readBuf[..n];
                    try
                    {
                        var decoded = dis.Disassemble(slice, (long)endIp);
                        if (decoded != null && decoded.Length > 0 && decoded[0].Bytes != null && decoded[0].Bytes.Length > 0)
                        {
                            byte[] opBytes = decoded[0].Bytes;
                            string disasm = TraceLoader.DisassembleFormatted(dis, opBytes, endIp, _ptDisasmSb);
                            string hex = HexUtils.BytesToHexNoDash(opBytes);
                            list.Add(new CachedBlockInstr(endIp, disasm, hex, IsUnmapped: false));
                            singleOk = true;
                        }
                    }
                    catch
                    {
                        singleOk = false;
                    }
                }

                if (!singleOk)
                {
                    list.Add(new CachedBlockInstr(endIp, "<unmapped>", "", IsUnmapped: true));
                }
            }

            var result = list.ToArray();
            _blockCache[key] = result;
            return result;
        }

        private static bool IsBlockTerminator(string? mnemonic)
        {
            if (string.IsNullOrEmpty(mnemonic))
                return false;
            char c = char.ToLowerInvariant(mnemonic[0]);
            if (c == 'j')
                return true; // jmp, ljmp, je, jne, jle, jg, ...
            if (c == 'c')
                return string.Equals(mnemonic, "call", StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(mnemonic, "lcall", StringComparison.OrdinalIgnoreCase);
            if (c == 'r')
                return string.Equals(mnemonic, "ret", StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(mnemonic, "retn", StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(mnemonic, "retf", StringComparison.OrdinalIgnoreCase);
            if (c == 'l')
                return string.Equals(mnemonic, "loop", StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(mnemonic, "loope", StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(mnemonic, "loopne", StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(mnemonic, "loopz", StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(mnemonic, "loopnz", StringComparison.OrdinalIgnoreCase);
            return string.Equals(mnemonic, "syscall", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(mnemonic, "sysret", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(mnemonic, "sysenter", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(mnemonic, "sysexit", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(mnemonic, "iret", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(mnemonic, "iretd", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(mnemonic, "iretq", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(mnemonic, "int", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(mnemonic, "int1", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(mnemonic, "int3", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(mnemonic, "into", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(mnemonic, "ud2", StringComparison.OrdinalIgnoreCase);
        }

        public void ApplyAnnotation(TraceAnnotationInfo ann)
        {
            if (string.IsNullOrWhiteSpace(ann.Text))
                return;

            lock (_sync)
            {
                var rows = Document.TraceData.Trace;
                int idx = (int)ann.RowId;
                if ((uint)idx >= (uint)rows.Count)
                    return;

                var row = rows[idx];
                if (!ann.AppendMode || string.IsNullOrWhiteSpace(row.comments))
                {
                    row.comments = ann.Text;
                }
                else if (!row.comments.Contains(ann.Text, StringComparison.Ordinal))
                {
                    row.comments = $"{row.comments} {ann.Text}";
                }
            }
        }

        public void WithSyncLock(Action action)
        {
            lock (_sync)
            {
                action();
            }
        }

        public bool TryWithSyncLock(Action action)
        {
            if (!System.Threading.Monitor.TryEnter(_sync))
                return false;
            try
            {
                action();
                return true;
            }
            finally
            {
                System.Threading.Monitor.Exit(_sync);
            }
        }

        public TraceGraphState FinalizeSession(TraceEndInfo end)
        {
            TraceGraphState graph;
            lock (_sync)
            {
                _sw.Stop();
                SkippedApiCalls = end.SkippedApiCalls;
                ElapsedMs = end.ElapsedMs;
                EndReason = end.Reason;
                IsFinished = true;
                if (!_disasmDisposed)
                {
                    _lazyDisasm.MaterializeAllParallel(Document.TraceData.Trace);
                    _lazyDisasm.Dispose();
                    _ptDisasm?.Dispose();
                    _ptDisasm = null;
                    _disasmDisposed = true;
                }
                graph = TraceGraphState.BuildFromTrace(Document.TraceData);
                Document.GraphState = graph;
                Document.BlocksDirty = true;
            }
            return graph;
        }

        public int RowCount => _rowCount;

        public void Dispose()
        {
            lock (_sync)
            {
                if (!_disasmDisposed)
                {
                    _lazyDisasm.Dispose();
                    _ptDisasm?.Dispose();
                    _ptDisasm = null;
                    _disasmDisposed = true;
                }
            }
        }
    }
}
