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

        /// <summary>
        /// Reads contiguous bytes starting at <paramref name="address"/> as of <paramref name="stepIndex"/>
        /// without sorting or copying the full memory map. Checks stack writes first, then heap writes.
        /// </summary>
        public int ReadContiguousBytesAt(int stepIndex, ulong address, Span<byte> destination, out bool isStack)
        {
            isStack = false;
            if (stepIndex < 0 || destination.IsEmpty)
                return 0;

            int stackLen = ReadRegionContiguousBytesAt(stepIndex, address, destination, stack: true);
            if (stackLen > 0)
            {
                isStack = true;
                return stackLen;
            }

            return ReadRegionContiguousBytesAt(stepIndex, address, destination, stack: false);
        }

        private int ReadRegionContiguousBytesAt(int stepIndex, ulong address, Span<byte> destination, bool stack)
        {
            var writes = stack ? StackWrites : HeapWrites;
            var initial = stack ? InitialStack : InitialHeap;
            if (writes.Count == 0 && initial.Count == 0)
                return 0;

            int len = destination.Length;
            ulong endAddress = unchecked(address + (ulong)len);
            if (endAddress < address)
                endAddress = ulong.MaxValue;

            Span<bool> filled = len <= 256 ? stackalloc bool[len] : new bool[len];
            filled.Clear();
            int filledCount = 0;

            if (writes.Count > 0)
            {
                int endIdx = UpperBoundStep(writes, stepIndex);
                int minIdx = Math.Max(0, endIdx - 16384);
                for (int i = endIdx - 1; i >= minIdx && filledCount < len; i--)
                {
                    var w = writes[i];
                    ulong wEnd = unchecked(w.Address + w.Size);
                    if (wEnd <= address || w.Address >= endAddress)
                        continue;

                    ulong val = w.Value;
                    for (int k = 0; k < w.Size; k++)
                    {
                        ulong byteAddr = w.Address + (ulong)k;
                        if (byteAddr >= address && byteAddr < endAddress)
                        {
                            int off = (int)(byteAddr - address);
                            if (!filled[off])
                            {
                                destination[off] = (byte)((val >> (k * 8)) & 0xFF);
                                filled[off] = true;
                                filledCount++;
                            }
                        }
                    }
                }
            }

            if (initial.Count > 0 && filledCount < len)
            {
                for (int off = 0; off < len; off++)
                {
                    if (!filled[off] && initial.TryGetValue(address + (ulong)off, out byte b))
                    {
                        destination[off] = b;
                        filled[off] = true;
                        filledCount++;
                    }
                }
            }

            int contiguous = 0;
            while (contiguous < len && filled[contiguous])
                contiguous++;

            return contiguous;
        }

        /// <summary>
        /// Checks whether <paramref name="address"/> exists in stack or heap memory as of <paramref name="stepIndex"/>.
        /// </summary>
        public bool ContainsAddressAt(int stepIndex, ulong address, bool stack)
        {
            if (stepIndex < 0 || address == 0)
                return false;

            var initial = stack ? InitialStack : InitialHeap;
            if (initial.ContainsKey(address))
                return true;

            var writes = stack ? StackWrites : HeapWrites;
            if (writes.Count == 0)
                return false;

            int endIdx = UpperBoundStep(writes, stepIndex);
            for (int i = endIdx - 1; i >= 0; i--)
            {
                var w = writes[i];
                if (address >= w.Address && address < unchecked(w.Address + w.Size))
                    return true;
            }
            return false;
        }

        /// <summary>
        /// Describes a dereferenced memory target (single or multi-level pointer chase) in Stack or Heap view.
        /// If <see cref="AtStepIndex"/> is set, the address first appears in trace memory at that step.
        /// </summary>
        public readonly record struct FollowMemoryTarget(
            ulong Address,
            bool IsStack,
            int DerefDepth,
            ulong? ViaAddress = null,
            int? AtStepIndex = null);

        /// <summary>
        /// Finds the earliest trace step where <paramref name="address"/> is recorded in Stack or Heap memory.
        /// </summary>
        public bool TryFindFirstStepContaining(ulong address, out int stepIndex, out bool isStack)
        {
            stepIndex = -1;
            isStack = false;
            if (address == 0)
                return false;

            int stackStep = -1;
            for (int i = 0; i < StackWrites.Count; i++)
            {
                var w = StackWrites[i];
                if (address >= w.Address && address < unchecked(w.Address + w.Size))
                {
                    stackStep = w.StepIndex;
                    break;
                }
            }

            int heapStep = -1;
            for (int i = 0; i < HeapWrites.Count; i++)
            {
                var w = HeapWrites[i];
                if (address >= w.Address && address < unchecked(w.Address + w.Size))
                {
                    heapStep = w.StepIndex;
                    break;
                }
            }

            if (stackStep < 0 && heapStep < 0)
                return false;

            if (stackStep >= 0 && (heapStep < 0 || stackStep <= heapStep))
            {
                stepIndex = stackStep;
                isStack = true;
                return true;
            }

            stepIndex = heapStep;
            isStack = false;
            return true;
        }

        /// <summary>
        /// Reads an 8-byte little-endian value at <paramref name="address"/> as of <paramref name="stepIndex"/>.
        /// </summary>
        public bool TryReadUInt64At(int stepIndex, ulong address, out ulong value, out bool isStack)
        {
            value = 0;
            isStack = false;
            Span<byte> buf = stackalloc byte[8];
            int count = ReadContiguousBytesAt(stepIndex, address, buf, out isStack);
            if (count < 8)
                return false;

            value = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(buf);
            return true;
        }

        /// <summary>
        /// Finds dereferenced pointer targets in Stack or Heap view for the given trace row,
        /// chasing pointer-to-pointer chains (double/multi deref) up to <paramref name="maxDepth"/>.
        /// Raw instruction memory slots (like [rsp+0x50] which are already auto-scrolled on hover)
        /// are intentionally excluded unless reached as a dereferenced target value.
        /// </summary>
        public List<FollowMemoryTarget> FindFollowTargets(
            TraceRow? row,
            ulong? preferredAddress,
            int maxDepth = 3)
        {
            var results = new List<FollowMemoryTarget>();
            if (row == null)
                return results;

            int stepIdx = row.Id > 0 ? row.Id - 1 : 0;
            var seenAddresses = new HashSet<ulong>();

            static bool IsPlausiblePtr(ulong addr) => addr >= 0x10000UL && addr <= 0x00007FFFFFFFFFFFUL;

            bool IsMapped(ulong addr, out bool foundStack, out int? atStep)
            {
                foundStack = false;
                atStep = null;
                if (!IsPlausiblePtr(addr))
                    return false;

                if (ContainsAddressAt(stepIdx, addr, stack: true))
                {
                    foundStack = true;
                    return true;
                }
                if (ContainsAddressAt(stepIdx, addr, stack: false))
                {
                    foundStack = false;
                    return true;
                }
                if (ContainsAddressAt(row.Id, addr, stack: true))
                {
                    foundStack = true;
                    atStep = row.Id;
                    return true;
                }
                if (ContainsAddressAt(row.Id, addr, stack: false))
                {
                    foundStack = false;
                    atStep = row.Id;
                    return true;
                }
                if (TryFindFirstStepContaining(addr, out int futureStep, out bool futureIsStack))
                {
                    foundStack = futureIsStack;
                    atStep = futureStep;
                    return true;
                }
                return false;
            }

            void Chase(ulong rootAddr, ulong? viaAddr)
            {
                if (!IsPlausiblePtr(rootAddr))
                    return;

                var chainVisited = new HashSet<ulong>();
                ulong current = rootAddr;
                ulong? prev = viaAddr;

                for (int depth = 0; depth < Math.Max(1, maxDepth); depth++)
                {
                    if (!IsPlausiblePtr(current) || !chainVisited.Add(current))
                        break;

                    int effectiveStep = stepIdx;
                    if (IsMapped(current, out bool isStack, out int? atStep) && seenAddresses.Add(current))
                    {
                        if (atStep.HasValue)
                            effectiveStep = atStep.Value;
                        results.Add(new FollowMemoryTarget(current, isStack, depth, prev, atStep));
                    }

                    // Follow next pointer level if current holds a valid 8-byte pointer in trace memory.
                    ulong nextPtr = 0;
                    bool hasNext = TryReadUInt64At(stepIdx, current, out nextPtr, out _) ||
                                   TryReadUInt64At(row.Id, current, out nextPtr, out _) ||
                                   (effectiveStep != stepIdx && TryReadUInt64At(effectiveStep, current, out nextPtr, out _));
                    if (!hasNext || !IsPlausiblePtr(nextPtr) || nextPtr == current)
                        break;

                    prev = current;
                    current = nextPtr;
                }
            }

            // 1. Clicked register token value (explicit user intent)
            if (preferredAddress.HasValue && IsPlausiblePtr(preferredAddress.Value))
                Chase(preferredAddress.Value, null);

            // 2. Memory access values & pointer contents stored at the accessed slot (double-deref from stack/heap)
            if (row.Mem != null)
            {
                for (int i = 0; i < row.Mem.Count; i++)
                {
                    var m = row.Mem[i];
                    if (m == null) continue;

                    if (m.size == 8 && IsPlausiblePtr(m.Value))
                        Chase(m.Value, m.Address != 0 ? m.Address : null);

                    if (IsPlausiblePtr(m.Address))
                    {
                        if ((TryReadUInt64At(stepIdx, m.Address, out ulong slotPtr, out _) ||
                             TryReadUInt64At(row.Id, m.Address, out slotPtr, out _)) &&
                            IsPlausiblePtr(slotPtr))
                        {
                            Chase(slotPtr, m.Address);
                        }
                    }
                }
            }

            // 3. Register change destination values (e.g. `cmova rcx, [rsp+0x50]` -> 0x01B3...)
            if (row.Regchanges != null && row.Regchanges.Count >= 6)
            {
                for (int i = 0; i + 5 < row.Regchanges.Count; i += 6)
                {
                    if (TryParseHex(row.Regchanges[i + 4], out ulong regVal) && IsPlausiblePtr(regVal))
                        Chase(regVal, null);
                }
            }

            // Prefer the deepest dereferenced target (actual data) first.
            results.Sort((a, b) => b.DerefDepth.CompareTo(a.DerefDepth));
            return results;
        }

        /// <summary>
        /// Resolves the best dereferenced address to jump to in Stack or Heap view for the given trace row.
        /// </summary>
        public bool TryFindFollowTarget(
            TraceRow? row,
            ulong? preferredAddress,
            out ulong targetAddress,
            out bool isStack)
        {
            var targets = FindFollowTargets(row, preferredAddress);
            if (targets.Count > 0)
            {
                targetAddress = targets[0].Address;
                isStack = targets[0].IsStack;
                return true;
            }
            targetAddress = 0;
            isStack = false;
            return false;
        }

        private static bool TryParseHex(string? text, out ulong value)
        {
            value = 0;
            if (string.IsNullOrWhiteSpace(text))
                return false;

            ReadOnlySpan<char> span = text.AsSpan().Trim();
            if (span.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                span = span[2..];
            if (span.IsEmpty || span.Length > 16)
                return false;

            return ulong.TryParse(span, System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out value);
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
