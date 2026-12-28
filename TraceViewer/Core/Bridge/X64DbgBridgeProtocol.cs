using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Text;

namespace TraceViewer.Core.Bridge
{
    public enum BridgeMsgType : ushort
    {
        // One-way: x64dbg Plugin -> TraceViewer
        Hello = 1,
        DebugState = 2,
        TraceStart = 10,
        TraceBatch = 11,
        TraceAnnotation = 12,
        TraceEnd = 13,
        StatusLog = 14,
        BranchBatch = 15,
        ModuleSnapshot = 16,
        PtSetReady = 17,
        PtSetProgress = 18,

        // One-way / Req-Resp: TraceViewer -> x64dbg Plugin (on TraceViewerCmd pipe)
        GotoAddress = 100,
        ReadMemory = 101,
    }

    [Flags]
    public enum DebugStateFlags : byte
    {
        None = 0,
        IntelPtActive = 0x01,
        PtSetActive = 0x02,
        FridaStalkerActive = 0x04,
    }

    [Flags]
    public enum TraceStartFlags : ushort
    {
        None = 0,
        BranchOnly = 0x0001,
        IntelPt = 0x0002,
        FridaStalker = 0x0004,
    }

    public sealed record HelloInfo(
        uint ProtocolVersion,
        uint Pid,
        bool IsDebugging,
        bool IsRunning,
        bool IsTracing,
        ulong Rip,
        string ModuleName,
        byte Flags = 0);

    public sealed record DebugStateInfo(
        uint Pid,
        uint Tid,
        bool IsDebugging,
        bool IsRunning,
        bool IsTracing,
        ulong Rip,
        string ModuleName,
        byte Flags = 0)
    {
        public bool IsIntelPtActive => (Flags & (byte)DebugStateFlags.IntelPtActive) != 0;
        public bool IsPtSetActive => (Flags & (byte)DebugStateFlags.PtSetActive) != 0;
        public bool IsFridaStalkerActive => (Flags & (byte)DebugStateFlags.FridaStalkerActive) != 0;
    }

    public sealed record PtSetProgressInfo(
        bool Active,
        byte Group,
        uint Current,
        uint Total);

    public sealed record TraceStartInfo(
        uint SessionId,
        uint Pid,
        uint Tid,
        ulong StartRip,
        ulong MainBase,
        ulong MainSize,
        bool SkipSystemDlls,
        bool SkipNonMainModule,
        string TargetName,
        ushort Flags = 0)
    {
        public bool IsBranchOnly => (Flags & (ushort)TraceStartFlags.BranchOnly) != 0;
        public bool IsIntelPt => (Flags & (ushort)TraceStartFlags.IntelPt) != 0;
        public bool IsFridaStalker => (Flags & (ushort)TraceStartFlags.FridaStalker) != 0;
    }

    public readonly record struct BranchEdge(ulong SrcRip, ulong DstRip);

    public sealed record ModuleSnapshotChunk(
        uint SessionId,
        ulong BaseAddress,
        ulong ModuleSize,
        ulong ChunkOffset,
        byte[] Data);

    public readonly record struct LiveRegChange(byte RegIdx, byte[] Value);
    public readonly record struct LiveMemAccess(bool IsWrite, byte Size, ulong Address, ulong Value);

    public sealed class LiveTraceRowPacket
    {
        public uint RowId { get; init; }
        public ulong Ip { get; init; }
        public byte[] Opcodes { get; init; } = [];
        public List<LiveRegChange> RegChanges { get; init; } = [];
        public List<LiveMemAccess> MemAccesses { get; init; } = [];
        public string Comment { get; init; } = "";
    }

    public sealed record TraceAnnotationInfo(uint SessionId, uint RowId, bool AppendMode, string Text);

    public sealed record TraceEndInfo(
        uint SessionId,
        uint TotalRows,
        uint SkippedApiCalls,
        uint ElapsedMs,
        string Reason);

    public static class X64DbgBridgeProtocol
    {
        public const string PipeName = "TraceViewerBridge";
        public const uint Magic = 0x54564231u; // 'TVB1'
        public const int HeaderSize = 12;

        public static byte[] BuildFrame(BridgeMsgType type, ReadOnlySpan<byte> payload = default)
        {
            byte[] buf = new byte[HeaderSize + payload.Length];
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0, 4), Magic);
            BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(4, 2), (ushort)type);
            BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(6, 2), 0);
            BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(8, 4), (uint)payload.Length);
            if (!payload.IsEmpty)
                payload.CopyTo(buf.AsSpan(HeaderSize));
            return buf;
        }

        public static HelloInfo ParseHello(ReadOnlySpan<byte> payload)
        {
            int off = 0;
            uint proto = ReadU32(payload, ref off);
            uint pid = ReadU32(payload, ref off);
            bool dbg = ReadU8(payload, ref off) != 0;
            bool run = ReadU8(payload, ref off) != 0;
            bool trc = ReadU8(payload, ref off) != 0;
            byte flags = ReadU8(payload, ref off);
            ulong rip = ReadU64(payload, ref off);
            string mod = ReadStr16(payload, ref off);
            return new HelloInfo(proto, pid, dbg, run, trc, rip, mod, flags);
        }

        public static DebugStateInfo ParseDebugState(ReadOnlySpan<byte> payload)
        {
            int off = 0;
            uint pid = ReadU32(payload, ref off);
            uint tid = ReadU32(payload, ref off);
            bool dbg = ReadU8(payload, ref off) != 0;
            bool run = ReadU8(payload, ref off) != 0;
            bool trc = ReadU8(payload, ref off) != 0;
            byte flags = ReadU8(payload, ref off);
            ulong rip = ReadU64(payload, ref off);
            string mod = ReadStr16(payload, ref off);
            return new DebugStateInfo(pid, tid, dbg, run, trc, rip, mod, flags);
        }

        public static PtSetProgressInfo ParsePtSetProgress(ReadOnlySpan<byte> payload)
        {
            int off = 0;
            bool active = ReadU8(payload, ref off) != 0;
            byte group = ReadU8(payload, ref off);
            off += 2; // reserved
            uint current = ReadU32(payload, ref off);
            uint total = ReadU32(payload, ref off);
            return new PtSetProgressInfo(active, group, current, total);
        }

        public static TraceStartInfo ParseTraceStart(ReadOnlySpan<byte> payload)
        {
            int off = 0;
            uint sessId = ReadU32(payload, ref off);
            uint pid = ReadU32(payload, ref off);
            uint tid = ReadU32(payload, ref off);
            ulong startRip = ReadU64(payload, ref off);
            ulong mainBase = ReadU64(payload, ref off);
            ulong mainSize = ReadU64(payload, ref off);
            bool skipSys = ReadU8(payload, ref off) != 0;
            bool skipNonMain = ReadU8(payload, ref off) != 0;
            ushort flags = ReadU16(payload, ref off);
            string target = ReadStr16(payload, ref off);
            return new TraceStartInfo(sessId, pid, tid, startRip, mainBase, mainSize, skipSys, skipNonMain, target, flags);
        }

        public static (uint SessionId, List<BranchEdge> Edges) ParseBranchBatch(ReadOnlySpan<byte> payload)
        {
            int off = 0;
            uint sessionId = ReadU32(payload, ref off);
            uint edgeCount = ReadU32(payload, ref off);
            int maxEdges = Math.Max(0, (payload.Length - off) / 16);
            int count = (int)Math.Min(edgeCount, (uint)maxEdges);
            var edges = new List<BranchEdge>(count);
            for (int i = 0; i < count; i++)
            {
                ulong srcRip = ReadU64(payload, ref off);
                ulong dstRip = ReadU64(payload, ref off);
                edges.Add(new BranchEdge(srcRip, dstRip));
            }
            return (sessionId, edges);
        }

        public static ModuleSnapshotChunk ParseModuleSnapshot(ReadOnlySpan<byte> payload)
        {
            int off = 0;
            uint sessionId = ReadU32(payload, ref off);
            ulong baseAddress = ReadU64(payload, ref off);
            ulong moduleSize = ReadU64(payload, ref off);
            ulong chunkOffset = ReadU64(payload, ref off);
            uint rawLen = ReadU32(payload, ref off);
            if (rawLen > (uint)Math.Max(0, payload.Length - off))
                throw new ArgumentException($"ModuleSnapshot rawLen ({rawLen}) exceeds payload length.");
            byte[] data = rawLen > 0 ? payload.Slice(off, (int)rawLen).ToArray() : [];
            return new ModuleSnapshotChunk(sessionId, baseAddress, moduleSize, chunkOffset, data);
        }

        public static (uint SessionId, List<LiveTraceRowPacket> Rows) ParseTraceBatch(ReadOnlySpan<byte> payload)
        {
            int off = 0;
            uint sessionId = ReadU32(payload, ref off);
            uint rowCount = ReadU32(payload, ref off);
            var rows = new List<LiveTraceRowPacket>((int)Math.Min(rowCount, 4096));

            for (uint r = 0; r < rowCount && off < payload.Length; r++)
            {
                uint rowId = ReadU32(payload, ref off);
                ulong ip = ReadU64(payload, ref off);
                byte opLen = ReadU8(payload, ref off);
                byte[] opcodes = payload.Slice(off, opLen).ToArray();
                off += opLen;

                byte regCount = ReadU8(payload, ref off);
                var regChanges = new List<LiveRegChange>(regCount);
                for (int c = 0; c < regCount; c++)
                {
                    byte regIdx = ReadU8(payload, ref off);
                    byte byteLen = ReadU8(payload, ref off);
                    byte[] val = payload.Slice(off, byteLen).ToArray();
                    off += byteLen;
                    regChanges.Add(new LiveRegChange(regIdx, val));
                }

                byte memCount = ReadU8(payload, ref off);
                var mems = new List<LiveMemAccess>(memCount);
                for (int m = 0; m < memCount; m++)
                {
                    bool isWrite = ReadU8(payload, ref off) != 0;
                    byte sz = ReadU8(payload, ref off);
                    ulong addr = ReadU64(payload, ref off);
                    ulong val = ReadU64(payload, ref off);
                    mems.Add(new LiveMemAccess(isWrite, sz, addr, val));
                }

                string comment = ReadStr16(payload, ref off);
                rows.Add(new LiveTraceRowPacket
                {
                    RowId = rowId,
                    Ip = ip,
                    Opcodes = opcodes,
                    RegChanges = regChanges,
                    MemAccesses = mems,
                    Comment = comment
                });
            }

            return (sessionId, rows);
        }

        public static TraceAnnotationInfo ParseTraceAnnotation(ReadOnlySpan<byte> payload)
        {
            int off = 0;
            uint sessionId = ReadU32(payload, ref off);
            uint rowId = ReadU32(payload, ref off);
            bool append = ReadU8(payload, ref off) != 0;
            string text = ReadStr16(payload, ref off);
            return new TraceAnnotationInfo(sessionId, rowId, append, text);
        }

        public static TraceEndInfo ParseTraceEnd(ReadOnlySpan<byte> payload)
        {
            int off = 0;
            uint sessionId = ReadU32(payload, ref off);
            uint totalRows = ReadU32(payload, ref off);
            uint skipped = ReadU32(payload, ref off);
            uint elapsedMs = ReadU32(payload, ref off);
            string reason = ReadStr16(payload, ref off);
            return new TraceEndInfo(sessionId, totalRows, skipped, elapsedMs, reason);
        }

        public static string ParseStatusLog(ReadOnlySpan<byte> payload)
        {
            int off = 0;
            return ReadStr16(payload, ref off);
        }

        public static string ParsePtSetReady(ReadOnlySpan<byte> payload)
        {
            int off = 0;
            return ReadStr16(payload, ref off);
        }

        private static byte ReadU8(ReadOnlySpan<byte> s, ref int off) => s[off++];

        private static ushort ReadU16(ReadOnlySpan<byte> s, ref int off)
        {
            ushort v = BinaryPrimitives.ReadUInt16LittleEndian(s.Slice(off, 2));
            off += 2;
            return v;
        }

        private static uint ReadU32(ReadOnlySpan<byte> s, ref int off)
        {
            uint v = BinaryPrimitives.ReadUInt32LittleEndian(s.Slice(off, 4));
            off += 4;
            return v;
        }

        private static ulong ReadU64(ReadOnlySpan<byte> s, ref int off)
        {
            ulong v = BinaryPrimitives.ReadUInt64LittleEndian(s.Slice(off, 8));
            off += 8;
            return v;
        }

        private static string ReadStr16(ReadOnlySpan<byte> s, ref int off)
        {
            ushort len = ReadU16(s, ref off);
            if (len == 0) return "";
            string str = Encoding.UTF8.GetString(s.Slice(off, len));
            off += len;
            return str;
        }
    }
}
