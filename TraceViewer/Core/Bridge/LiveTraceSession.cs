using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text;
using TraceViewer.Core.Analysis;

namespace TraceViewer.Core.Bridge
{
    /// <summary>
    /// Incrementally builds a live TraceDocument (TraceRegisterStore, TraceMemoryState, TraceGraphState)
    /// from streamed x64dbg trace batches without per-row allocations, intermediate disk I/O, or synchronous Capstone overhead.
    /// </summary>
    public sealed class LiveTraceSession : IDisposable
    {
        private readonly object _sync = new();
        private readonly LazyDisasmProvider _lazyDisasm = new();
        private readonly TraceRegisterStore _regStore;
        private readonly List<(byte RegIdx, byte[] Value)> _reusableChanges = new(24);
        private readonly Stopwatch _sw = Stopwatch.StartNew();
        private volatile int _rowCount;
        private bool _disasmDisposed;

        public uint SessionId { get; }
        public string BaseTargetName { get; }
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

        private LiveTraceSession(uint sessionId, string targetName, TraceDocument doc, TraceRegisterStore regStore)
        {
            SessionId = sessionId;
            BaseTargetName = string.IsNullOrWhiteSpace(targetName) ? "x64dbg_live" : targetName;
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
                Arch = "x64",
                IpReg = "rip",
                PointerSize = 8,
                Regs = REGDUMP.RegNameToIndex,
                RegisterStore = regStore,
                Trace = new List<TraceRow>(8192)
            };

            var doc = new TraceDocument
            {
                DisplayName = $"[LIVE] {baseName}",
                FilePath = "",
                TraceData = traceData,
                MemoryState = new TraceMemoryState(),
                GraphState = new TraceGraphState(),
                BlocksDirty = true
            };

            return new LiveTraceSession(info.SessionId, baseName, doc, regStore);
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
                    _disasmDisposed = true;
                }
            }
        }
    }
}
