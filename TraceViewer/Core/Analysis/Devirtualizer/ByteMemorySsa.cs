using System;
using System.Collections.Generic;
using System.Linq;

namespace TraceViewer.Core.Analysis.Devirtualizer
{
    public sealed class SymbolicByte
    {
        public IrExpr ByteExpr { get; init; } = null!;
        public IrExpr BaseAddrExpr { get; init; } = null!;
        public ulong BaseConcreteAddr { get; init; }
        public int ByteOffsetInWrite { get; init; }
        public int WriteSizeBytes { get; init; }
        public int OriginRowId { get; init; }
        public bool IsStackOrVmFrame { get; init; }
    }

    public sealed class LiveMemoryStore
    {
        public ulong ConcreteAddress { get; init; }
        public IrExpr AddrExpr { get; init; } = null!;
        public IrExpr ValueExpr { get; init; } = null!;
        public int SizeBytes { get; init; }
        public int OriginRowId { get; init; }
        public bool IsShadowSpaceSpill { get; init; }
    }

    /// <summary>
    /// Byte-granular Symbolic Memory SSA keyed by concrete 64-bit address.
    /// Eliminates aliasing ambiguity across stack alignment (and rsp, ~0xF),
    /// partial-width VSP/VMContext writes, and little-endian sub-word reads/writes.
    /// </summary>
    public sealed class ByteMemorySsa
    {
        private readonly Dictionary<ulong, SymbolicByte> _mem = new();
        private readonly List<(int WriteRowId, ulong Addr, int Size)> _writeHistory = new();
        private readonly Dictionary<int, HashSet<int>> _writeProvenanceToReads = new();

        public void Clear()
        {
            _mem.Clear();
            _writeHistory.Clear();
            _writeProvenanceToReads.Clear();
        }

        /// <summary>
        /// Substitutes resolved symbolic branch/VIP/VKEY nodes across all live symbolic bytes in Memory SSA.
        /// </summary>
        public void SubstituteAll(IrArena arena, IReadOnlyDictionary<int, IrExpr> replacements, Dictionary<int, IrExpr> memo)
        {
            if (replacements.Count == 0 || _mem.Count == 0)
                return;

            List<(ulong Addr, SymbolicByte Updated)>? updates = null;
            foreach (var kv in _mem)
            {
                var sb = kv.Value;
                if (!sb.ByteExpr.HasSymbolicInput && !sb.BaseAddrExpr.HasSymbolicInput)
                    continue;

                var newByte = sb.ByteExpr.HasSymbolicInput ? arena.Substitute(sb.ByteExpr, replacements, memo) : sb.ByteExpr;
                var newAddr = sb.BaseAddrExpr.HasSymbolicInput ? arena.Substitute(sb.BaseAddrExpr, replacements, memo) : sb.BaseAddrExpr;

                if (newByte.Id != sb.ByteExpr.Id || newAddr.Id != sb.BaseAddrExpr.Id)
                {
                    updates ??= new List<(ulong, SymbolicByte)>();
                    updates.Add((kv.Key, new SymbolicByte
                    {
                        ByteExpr = newByte,
                        BaseAddrExpr = newAddr,
                        BaseConcreteAddr = sb.BaseConcreteAddr,
                        ByteOffsetInWrite = sb.ByteOffsetInWrite,
                        WriteSizeBytes = sb.WriteSizeBytes,
                        OriginRowId = sb.OriginRowId,
                        IsStackOrVmFrame = sb.IsStackOrVmFrame
                    }));
                }
            }

            if (updates != null)
            {
                foreach (var (addr, upd) in updates)
                    _mem[addr] = upd;
            }
        }

        public void Write(
            IrArena arena,
            ulong concreteAddr,
            IrExpr addrExpr,
            IrExpr valueExpr,
            int sizeBytes,
            int rowId,
            bool isStackOrVmFrame)
        {
            _writeHistory.Add((rowId, concreteAddr, sizeBytes));

            for (int b = 0; b < sizeBytes; b++)
            {
                IrExpr byteVal = sizeBytes == 1
                    ? arena.Extract(valueExpr, 0, 8, rowId)
                    : arena.Extract(valueExpr, b * 8, 8, rowId);

                _mem[concreteAddr + (ulong)b] = new SymbolicByte
                {
                    ByteExpr = byteVal,
                    BaseAddrExpr = addrExpr,
                    BaseConcreteAddr = concreteAddr,
                    ByteOffsetInWrite = b,
                    WriteSizeBytes = sizeBytes,
                    OriginRowId = rowId,
                    IsStackOrVmFrame = isStackOrVmFrame
                };
            }
        }

        public IrExpr Read(
            IrArena arena,
            ulong concreteAddr,
            IrExpr addrExpr,
            int sizeBytes,
            ulong observedVal,
            int rowId,
            bool isBytecode,
            string? segment,
            out bool oracleResync,
            out List<int> dependentWriteRows,
            bool verifyWithObserved = true)
        {
            oracleResync = false;
            dependentWriteRows = [];
            ulong maskedObserved = observedVal & IrBitMath.Mask(sizeBytes * 8);

            if (isBytecode)
            {
                return arena.Const(maskedObserved, sizeBytes * 8, rowId);
            }

            bool allWritten = true;
            for (int b = 0; b < sizeBytes; b++)
            {
                if (!_mem.ContainsKey(concreteAddr + (ulong)b))
                {
                    allWritten = false;
                    break;
                }
            }

            if (allWritten)
            {
                IrExpr? combined = null;
                for (int b = sizeBytes - 1; b >= 0; b--)
                {
                    var sb = _mem[concreteAddr + (ulong)b];
                    if (sb.OriginRowId >= 0)
                        dependentWriteRows.Add(sb.OriginRowId);
                    combined = combined == null ? sb.ByteExpr : arena.Concat(combined, sb.ByteExpr, rowId);
                }

                if (combined != null && (!verifyWithObserved || combined.ConcreteValue == maskedObserved))
                {
                    return combined;
                }

                // Untraced external code or OS modified memory since our last store
                oracleResync = true;
                for (int b = 0; b < sizeBytes; b++)
                    _mem.Remove(concreteAddr + (ulong)b);
                return arena.Load(addrExpr, concreteAddr, sizeBytes * 8, maskedObserved, rowId, segment);
            }

            // Mixed or completely unwritten read
            bool anyWritten = false;
            for (int b = 0; b < sizeBytes; b++)
            {
                if (_mem.ContainsKey(concreteAddr + (ulong)b))
                {
                    anyWritten = true;
                    break;
                }
            }

            if (!anyWritten)
            {
                return arena.Load(addrExpr, concreteAddr, sizeBytes * 8, maskedObserved, rowId, segment);
            }

            // Partial overlap: stitch written bytes and fresh Load bytes
            IrExpr? stitched = null;
            for (int b = sizeBytes - 1; b >= 0; b--)
            {
                ulong bAddr = concreteAddr + (ulong)b;
                IrExpr byteExpr;
                if (_mem.TryGetValue(bAddr, out var sb))
                {
                    byteExpr = sb.ByteExpr;
                    if (sb.OriginRowId >= 0)
                        dependentWriteRows.Add(sb.OriginRowId);
                }
                else
                {
                    ulong obsByte = (maskedObserved >> (b * 8)) & 0xFF;
                    IrExpr bAddrExpr = b == 0 ? addrExpr : arena.Add(addrExpr, arena.Const((ulong)b, 64, rowId), rowId);
                    byteExpr = arena.Load(bAddrExpr, bAddr, 8, obsByte, rowId, segment);
                }

                stitched = stitched == null ? byteExpr : arena.Concat(stitched, byteExpr, rowId);
            }

            if (stitched != null && stitched.ConcreteValue == maskedObserved)
                return stitched;

            oracleResync = true;
            return arena.Load(addrExpr, concreteAddr, sizeBytes * 8, maskedObserved, rowId, segment);
        }

        /// <summary>
        /// Returns all live memory stores surviving at the end of the trace (excluding deallocated stack below finalRsp).
        /// Adjacent bytes from matching stores are coalesced into 1/2/4/8-byte stores.
        /// </summary>
        public List<LiveMemoryStore> GetFinalLiveStores(IrArena arena, ulong initialRsp, ulong finalRsp)
        {
            // Determine deallocated stack frame window: [minStack..finalRsp)
            // Anything below finalRsp down to 2MB below min(initialRsp, finalRsp) is dead stack scratch/VM frame.
            ulong stackFloor = Math.Min(initialRsp, finalRsp);
            stackFloor = stackFloor > 0x200000 ? stackFloor - 0x200000 : 0;

            var liveAddrs = _mem.Keys
                .Where(addr => !(addr < finalRsp && addr >= stackFloor))
                .OrderBy(a => a)
                .ToList();

            return CoalesceStores(arena, liveAddrs, initialRsp, checkShadowSpill: true);
        }

        /// <summary>
        /// Returns all non-scratch memory stores written inside an isolated VM handler segment,
        /// preserving VSP writes even when VSP &lt; endRsp while filtering native trampoline return-address scratch.
        /// </summary>
        public List<LiveMemoryStore> GetAllHandlerStores(IrArena arena, ulong endRsp, ulong vspStart, ulong vspEnd)
        {
            var liveAddrs = _mem.Keys
                .Where(addr =>
                {
                    if (addr < endRsp && endRsp - addr <= 0x400)
                    {
                        bool nearVsp = Math.Abs(unchecked((long)(addr - vspStart))) <= 0x60 ||
                                       Math.Abs(unchecked((long)(addr - vspEnd))) <= 0x60;
                        if (!nearVsp)
                            return false;
                    }
                    return true;
                })
                .OrderBy(a => a)
                .ToList();

            return CoalesceStores(arena, liveAddrs, initialRsp: 0, checkShadowSpill: false);
        }

        private List<LiveMemoryStore> CoalesceStores(IrArena arena, List<ulong> liveAddrs, ulong initialRsp, bool checkShadowSpill)
        {
            var stores = new List<LiveMemoryStore>();
            int idx = 0;

            while (idx < liveAddrs.Count)
            {
                ulong startAddr = liveAddrs[idx];
                var first = _mem[startAddr];

                // Try to coalesce contiguous bytes belonging to the same write (or same contiguous block up to 8 bytes)
                int span = 1;
                while (span < 8 && idx + span < liveAddrs.Count)
                {
                    ulong nextAddr = liveAddrs[idx + span];
                    if (nextAddr != startAddr + (ulong)span)
                        break;

                    var nxt = _mem[nextAddr];
                    if (nxt.OriginRowId != first.OriginRowId || nxt.BaseConcreteAddr != first.BaseConcreteAddr)
                        break;

                    span++;
                }

                // Snap span to valid power-of-two width (8, 4, 2, 1)
                int emitSize = span switch
                {
                    >= 8 => 8,
                    >= 4 => 4,
                    >= 2 => 2,
                    _ => 1
                };

                IrExpr? valExpr = null;
                for (int b = emitSize - 1; b >= 0; b--)
                {
                    var sb = _mem[startAddr + (ulong)b];
                    valExpr = valExpr == null ? sb.ByteExpr : arena.Concat(valExpr, sb.ByteExpr, first.OriginRowId);
                }

                IrExpr addrExpr = first.BaseConcreteAddr == startAddr
                    ? first.BaseAddrExpr
                    : arena.Add(first.BaseAddrExpr, arena.Const(startAddr - first.BaseConcreteAddr, 64, first.OriginRowId), first.OriginRowId);

                // Check if this is an x64 ABI shadow-space spill ([initialRsp .. initialRsp + 0x20) storing an entry reg)
                bool isShadowSpill = checkShadowSpill && startAddr >= initialRsp && startAddr < initialRsp + 0x28 &&
                    (valExpr!.Op == IrOp.SymReg || (valExpr.Op == IrOp.Extract && valExpr.A?.Op == IrOp.SymReg));

                // Also skip trivial identity self-stores where someone loaded [addr] and wrote identical value back
                if (!(valExpr!.Op == IrOp.Load && valExpr.ConcreteAddress == startAddr))
                {
                    stores.Add(new LiveMemoryStore
                    {
                        ConcreteAddress = startAddr,
                        AddrExpr = addrExpr,
                        ValueExpr = valExpr,
                        SizeBytes = emitSize,
                        OriginRowId = first.OriginRowId,
                        IsShadowSpaceSpill = isShadowSpill
                    });
                }

                idx += emitSize;
            }

            return stores;
        }
    }
}
