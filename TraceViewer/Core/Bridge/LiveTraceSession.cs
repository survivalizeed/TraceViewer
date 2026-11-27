using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Gee.External.Capstone.X86;
using TraceViewer.Core.Analysis;

namespace TraceViewer.Core.Bridge
{
    /// <summary>
    /// Incrementally builds a live TraceDocument (TraceRegisterStore, TraceMemoryState, TraceGraphState)
    /// from streamed x64dbg trace batches without needing intermediate disk I/O.
    /// </summary>
    public sealed class LiveTraceSession : IDisposable
    {
        private readonly object _sync = new();
        private readonly CapstoneX86Disassembler _dis;
        private readonly Dictionary<TraceLoader.DisasmCacheKey, (string Disasm, string Opcodes)> _disasmCache = new(4096);
        private readonly StringBuilder _disasmSb = new(64);
        private readonly TraceRegisterStore _regStore;

        public uint SessionId { get; }
        public string BaseTargetName { get; }
        public TraceDocument Document { get; }
        public bool IsFinished { get; private set; }
        public uint SkippedApiCalls { get; private set; }
        public uint ElapsedMs { get; private set; }
        public string? EndReason { get; private set; }

        private LiveTraceSession(uint sessionId, string targetName, TraceDocument doc, TraceRegisterStore regStore)
        {
            SessionId = sessionId;
            BaseTargetName = string.IsNullOrWhiteSpace(targetName) ? "x64dbg_live" : targetName;
            Document = doc;
            _regStore = regStore;
            _dis = TraceLoader.CreateX64Disassembler();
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
                Trace = new List<TraceRow>(4096)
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
                    var changes = new List<(byte RegIdx, byte[] Value)>(p.RegChanges.Count);
                    for (int c = 0; c < p.RegChanges.Count; c++)
                        changes.Add((p.RegChanges[c].RegIdx, p.RegChanges[c].Value));

                    _regStore.AppendRow(changes);
                    int actualId = trace.Trace.Count;

                    string disasm = TraceLoader.DisassembleWithCache(
                        _dis,
                        p.Opcodes,
                        p.Ip,
                        _disasmCache,
                        _disasmSb,
                        out string opcodesHex);

                    List<MemoryAccess> mems = p.MemAccesses.Count == 0
                        ? TraceRow.EmptyMem
                        : p.MemAccesses.Select(m => new MemoryAccess
                        {
                            Address = m.Address,
                            Value = m.Value,
                            size = m.Size,
                            IsWrite = m.IsWrite
                        }).ToList();

                    var row = new TraceRow
                    {
                        Id = actualId,
                        Ip = p.Ip,
                        Disasm = disasm,
                        Opcodes = opcodesHex,
                        Mem = mems,
                        comments = p.Comment ?? ""
                    };
                    row.AttachRegisterStore(_regStore);
                    trace.Trace.Add(row);

                    memState.AppendRow(trace, actualId);
                    appended++;
                }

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

        public TraceGraphState FinalizeSession(TraceEndInfo end)
        {
            TraceGraphState graph;
            lock (_sync)
            {
                SkippedApiCalls = end.SkippedApiCalls;
                ElapsedMs = end.ElapsedMs;
                EndReason = end.Reason;
                IsFinished = true;
                graph = TraceGraphState.BuildFromTrace(Document.TraceData);
                Document.GraphState = graph;
                Document.BlocksDirty = true;
            }
            return graph;
        }

        public int RowCount
        {
            get
            {
                lock (_sync)
                {
                    return Document.TraceData.Trace.Count;
                }
            }
        }

        public void Dispose()
        {
            _dis.Dispose();
        }
    }
}
