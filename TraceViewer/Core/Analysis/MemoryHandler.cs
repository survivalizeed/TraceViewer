using System;
using System.Collections.Generic;
using System.Linq;

namespace TraceViewer.Core.Analysis
{
    public readonly record struct MemWrite(int StepIndex, ulong Address, ulong Value, byte Size);

    /// <summary>
    /// Compact per-trace memory state storing only rows with actual stack/heap writes,
    /// with lazy write-index snapshots for fast O(1)/O(log N) lookups.
    /// </summary>
    public class TraceMemoryState
    {
        private const int SnapshotWriteInterval = 4096;

        public List<MemWrite> StackWrites { get; } = [];
        public List<MemWrite> HeapWrites { get; } = [];
        public Dictionary<ulong, byte> InitialStack { get; } = [];
        public Dictionary<ulong, byte> InitialHeap { get; } = [];
        public int TotalSteps { get; private set; }

        private readonly Dictionary<int, Dictionary<ulong, byte>> _stackSnapshots = [];
        private readonly Dictionary<int, Dictionary<ulong, byte>> _heapSnapshots = [];
        private ulong _initRsp;
        private bool _hasInitRsp;

        public bool HasMemory(bool stack) => stack ? StackWrites.Count > 0 : HeapWrites.Count > 0;

        public void Clear()
        {
            StackWrites.Clear();
            HeapWrites.Clear();
            InitialStack.Clear();
            InitialHeap.Clear();
            _stackSnapshots.Clear();
            _heapSnapshots.Clear();
            _initRsp = 0;
            _hasInitRsp = false;
            TotalSteps = 0;
        }

        public void AppendRow(TraceData traceData, int stepIndex)
        {
            if (traceData == null || (uint)stepIndex >= (uint)traceData.Trace.Count)
                return;

            TotalSteps = Math.Max(TotalSteps, stepIndex + 1);
            if (!_hasInitRsp && traceData.Trace.Count > 0 && traceData.Trace[0].Regs.Count > 4)
            {
                _initRsp = BitConverter.ToUInt64(traceData.Trace[0].Regs[4], 0);
                _hasInitRsp = true;
            }

            var row = traceData.Trace[stepIndex];
            if (row.Mem.Count == 0 || row.Regs.Count <= 4)
                return;

            var nextRow = stepIndex + 1 < traceData.Trace.Count ? traceData.Trace[stepIndex + 1] : null;
            ulong currentRsp = BitConverter.ToUInt64(row.Regs[4], 0);
            ulong updatedRsp = nextRow is not null && nextRow.Regs.Count > 4
                ? BitConverter.ToUInt64(nextRow.Regs[4], 0)
                : currentRsp;

            for (int j = 0; j < row.Mem.Count; j++)
            {
                var access = row.Mem[j];
                bool isStackAccess = Math.Abs((long)(access.Address - _initRsp)) < (long)MemoryHandler.region_size
                                  || Math.Abs((long)(access.Address - updatedRsp)) < (long)MemoryHandler.region_size;

                int diff = access.size > 0
                    ? Math.Clamp(access.size, 1, 8)
                    : GetAccessSize(row, currentRsp, updatedRsp, isStackAccess);
                access.size = diff;
                if (diff == 0) continue;

                var target = isStackAccess ? StackWrites : HeapWrites;
                target.Add(new MemWrite(stepIndex, access.Address, access.Value, (byte)diff));
            }
        }

        public static TraceMemoryState Compose(TraceData traceData)
        {
            var state = new TraceMemoryState();
            if (traceData == null || traceData.Trace.Count == 0)
                return state;

            state.TotalSteps = traceData.Trace.Count;
            state._initRsp = BitConverter.ToUInt64(traceData.Trace[0].Regs[4], 0);
            state._hasInitRsp = true;
            ulong initRsp = state._initRsp;

            for (int i = 0; i < traceData.Trace.Count; i++)
            {
                var row = traceData.Trace[i];
                if (row.Mem.Count == 0) continue;

                var nextRow = i + 1 < traceData.Trace.Count ? traceData.Trace[i + 1] : null;
                ulong currentRsp = BitConverter.ToUInt64(row.Regs[4], 0);
                ulong updatedRsp = nextRow is not null ? BitConverter.ToUInt64(nextRow.Regs[4], 0) : currentRsp;

                for (int j = 0; j < row.Mem.Count; j++)
                {
                    var access = row.Mem[j];
                    bool isStackAccess = Math.Abs((long)(access.Address - initRsp)) < (long)MemoryHandler.region_size
                                      || Math.Abs((long)(access.Address - updatedRsp)) < (long)MemoryHandler.region_size;

                    int diff = GetAccessSize(row, currentRsp, updatedRsp, isStackAccess);
                    access.size = diff;
                    if (diff == 0) continue;

                    var target = isStackAccess ? state.StackWrites : state.HeapWrites;
                    target.Add(new MemWrite(i, access.Address, access.Value, (byte)diff));
                }
            }

            return state;
        }

        public bool ContainsAddress(ulong address, bool stack)
        {
            var writes = stack ? StackWrites : HeapWrites;
            for (int i = 0; i < writes.Count; i++)
            {
                var w = writes[i];
                if (address >= w.Address && address < w.Address + w.Size)
                    return true;
            }
            return false;
        }

        public Dictionary<ulong, byte>? GetStepDelta(int stepIndex, bool stack)
        {
            var writes = stack ? StackWrites : HeapWrites;
            if (writes.Count == 0) return null;

            int idx = LowerBoundStep(writes, stepIndex);
            if (idx >= writes.Count || writes[idx].StepIndex != stepIndex)
                return null;

            var delta = new Dictionary<ulong, byte>();
            while (idx < writes.Count && writes[idx].StepIndex == stepIndex)
            {
                ApplyWrite(delta, writes[idx]);
                idx++;
            }
            return delta;
        }

        public Dictionary<ulong, byte> GetMemoryStateAt(int stepIndex, bool stack)
        {
            if (stepIndex < 0) throw new ArgumentOutOfRangeException(nameof(stepIndex));

            var writes = stack ? StackWrites : HeapWrites;
            var snapshots = stack ? _stackSnapshots : _heapSnapshots;
            var initial = stack ? InitialStack : InitialHeap;

            if (writes.Count == 0)
                return initial.Count == 0 ? [] : initial.OrderByDescending(pair => pair.Key).ToDictionary();

            int endWriteIdx = UpperBoundStep(writes, stepIndex); // exclusive index of writes with StepIndex <= stepIndex
            int nearestBucket = (endWriteIdx / SnapshotWriteInterval) * SnapshotWriteInterval;

            Dictionary<ulong, byte> result;
            int startWriteIdx = 0;

            if (nearestBucket > 0)
            {
                // Find highest cached snapshot <= nearestBucket, or build lazily forward from last cached
                int cachedBucket = nearestBucket;
                Dictionary<ulong, byte>? snap = null;
                while (cachedBucket > 0)
                {
                    if (snapshots.TryGetValue(cachedBucket, out snap))
                        break;
                    cachedBucket -= SnapshotWriteInterval;
                }

                result = snap is not null
                    ? new Dictionary<ulong, byte>(snap)
                    : new Dictionary<ulong, byte>(initial);
                startWriteIdx = snap is not null ? cachedBucket : 0;

                // Materialize intermediate snapshot buckets so subsequent lookups are fast
                while (startWriteIdx + SnapshotWriteInterval <= endWriteIdx)
                {
                    int nextBucket = startWriteIdx + SnapshotWriteInterval;
                    for (int i = startWriteIdx; i < nextBucket; i++)
                        ApplyWrite(result, writes[i]);
                    snapshots[nextBucket] = new Dictionary<ulong, byte>(result);
                    startWriteIdx = nextBucket;
                }
            }
            else
            {
                result = new Dictionary<ulong, byte>(initial);
            }

            for (int i = startWriteIdx; i < endWriteIdx; i++)
                ApplyWrite(result, writes[i]);

            return result.OrderByDescending(pair => pair.Key).ToDictionary();
        }

        private static void ApplyWrite(Dictionary<ulong, byte> dict, in MemWrite w)
        {
            ulong val = w.Value;
            ulong addr = w.Address;
            for (int k = 0; k < w.Size; k++)
            {
                dict[addr + (ulong)k] = (byte)(val >> (k * 8));
            }
        }

        private static int LowerBoundStep(List<MemWrite> writes, int stepIndex)
        {
            int lo = 0, hi = writes.Count;
            while (lo < hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                if (writes[mid].StepIndex < stepIndex)
                    lo = mid + 1;
                else
                    hi = mid;
            }
            return lo;
        }

        private static int UpperBoundStep(List<MemWrite> writes, int stepIndex)
        {
            int lo = 0, hi = writes.Count;
            while (lo < hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                if (writes[mid].StepIndex <= stepIndex)
                    lo = mid + 1;
                else
                    hi = mid;
            }
            return lo;
        }

        private static int GetAccessSize(TraceRow row, ulong currentRsp, ulong updatedRsp, bool isStackAccess)
        {
            if (isStackAccess)
            {
                int rspDiff = (int)Math.Abs((long)(currentRsp - updatedRsp));
                if (rspDiff is 1 or 2 or 4 or 8)
                    return rspDiff;
            }

            string disasm = row.Disasm;
            if (disasm.Contains("ymmword") || disasm.Contains("xmmword") || disasm.Contains("qword"))
                return 8;
            if (disasm.Contains("dword"))
                return 4;
            if (disasm.Contains("word"))
                return 2;
            if (disasm.Contains("byte"))
                return 1;

            return 0;
        }
    }

    public class MemoryHandler
    {
        public static readonly ulong region_size = 0x1000;

        public static TraceMemoryState ActiveState { get; set; } = new();

        public static bool HasMemory(bool stack) => ActiveState.HasMemory(stack);

        public static bool ContainsAddress(ulong address, bool stack) => ActiveState.ContainsAddress(address, stack);

        public static Dictionary<ulong, byte>? GetStepDelta(int stepIndex, bool stack)
            => ActiveState.GetStepDelta(stepIndex, stack);

        public static void Clear()
        {
            ActiveState = new TraceMemoryState();
        }

        public static void ComposeMemory(TraceData traceData)
        {
            ActiveState = TraceMemoryState.Compose(traceData);
        }

        public static Dictionary<ulong, byte> GetMemoryStateAt(int stepIndex, bool stack)
            => ActiveState.GetMemoryStateAt(stepIndex, stack);
    }
}
