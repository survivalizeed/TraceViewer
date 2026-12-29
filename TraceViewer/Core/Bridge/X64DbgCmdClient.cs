using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO.Pipes;
using System.Text;

namespace TraceViewer.Core.Bridge
{
    public readonly record struct FlipTargetEntry(
        string SrcModule,
        uint SrcRva,
        string DstModule,
        uint DstRva);

    public readonly record struct FlipRunResult(
        bool Accepted,
        uint ArmedCount,
        uint SkippedCount,
        uint FailedCount);

    /// <summary>
    /// Lightweight command client sending navigation, memory read, and flip-run commands
    /// from TraceViewer to the x64dbg plugin on \\.\pipe\TraceViewerCmd.
    /// </summary>
    public static class X64DbgCmdClient
    {
        public const string CmdPipeName = "TraceViewerCmd";
        public const ushort MsgGotoAddress = (ushort)BridgeMsgType.GotoAddress;
        public const ushort MsgReadMemory = (ushort)BridgeMsgType.ReadMemory;
        public const ushort MsgStartFlipRun = (ushort)BridgeMsgType.StartFlipRun;
        public const ushort MsgStopFlipRun = (ushort)BridgeMsgType.StopFlipRun;
        public const int MaxReadMemoryLength = 256;
        public const int MaxFlipEntries = 500;
        public const int StartFlipRunResponsePayloadSize = 16;
        public static string LastError { get; private set; } = "";

        public static byte[] BuildReadMemoryFrame(ulong address, uint length)
        {
            uint clamped = Math.Min(length, (uint)MaxReadMemoryLength);
            const int payloadLen = 12;
            byte[] frame = new byte[X64DbgBridgeProtocol.HeaderSize + payloadLen];
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(0, 4), X64DbgBridgeProtocol.Magic);
            BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(4, 2), MsgReadMemory);
            BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(6, 2), 0);
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(8, 4), payloadLen);
            BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(X64DbgBridgeProtocol.HeaderSize, 8), address);
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(X64DbgBridgeProtocol.HeaderSize + 8, 4), clamped);
            return frame;
        }

        public static bool TryParseReadMemoryRequest(ReadOnlySpan<byte> frame, out ulong address, out uint length)
        {
            address = 0;
            length = 0;
            if (frame.Length < X64DbgBridgeProtocol.HeaderSize + 12)
                return false;
            uint magic = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(0, 4));
            ushort type = BinaryPrimitives.ReadUInt16LittleEndian(frame.Slice(4, 2));
            uint payloadLen = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(8, 4));
            if (magic != X64DbgBridgeProtocol.Magic || type != MsgReadMemory || payloadLen < 12)
                return false;
            address = BinaryPrimitives.ReadUInt64LittleEndian(frame.Slice(X64DbgBridgeProtocol.HeaderSize, 8));
            length = Math.Min(
                BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(X64DbgBridgeProtocol.HeaderSize + 8, 4)),
                (uint)MaxReadMemoryLength);
            return true;
        }

        public static byte[] BuildReadMemoryResponse(ReadOnlySpan<byte> data)
        {
            int len = Math.Min(data.Length, MaxReadMemoryLength);
            byte[] frame = new byte[X64DbgBridgeProtocol.HeaderSize + len];
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(0, 4), X64DbgBridgeProtocol.Magic);
            BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(4, 2), MsgReadMemory);
            BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(6, 2), len > 0 ? (ushort)1 : (ushort)0);
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(8, 4), (uint)len);
            if (len > 0)
                data[..len].CopyTo(frame.AsSpan(X64DbgBridgeProtocol.HeaderSize, len));
            return frame;
        }

        public static bool TryReadMemory(ulong address, int length, out byte[] data, int timeoutMs = 100)
        {
            data = [];
            if (address == 0 || length <= 0)
                return false;

            uint reqLen = (uint)Math.Min(length, MaxReadMemoryLength);
            try
            {
                byte[] frame = BuildReadMemoryFrame(address, reqLen);
                using var pipe = new NamedPipeClientStream(".", CmdPipeName, PipeDirection.InOut, PipeOptions.None);
                pipe.Connect(timeoutMs);
                pipe.Write(frame, 0, frame.Length);
                pipe.Flush();

                byte[] header = new byte[X64DbgBridgeProtocol.HeaderSize];
                if (!ReadExact(pipe, header))
                {
                    LastError = "truncated ReadMemory response header";
                    return false;
                }

                uint magic = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(0, 4));
                ushort type = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(4, 2));
                uint payloadLen = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(8, 4));
                if (magic != X64DbgBridgeProtocol.Magic || type != MsgReadMemory || payloadLen > MaxReadMemoryLength)
                {
                    LastError = "invalid ReadMemory response header";
                    return false;
                }

                if (payloadLen == 0)
                {
                    LastError = "";
                    return false;
                }

                byte[] buf = new byte[payloadLen];
                if (!ReadExact(pipe, buf))
                {
                    LastError = "truncated ReadMemory response payload";
                    return false;
                }

                data = buf;
                LastError = "";
                return true;
            }
            catch (Exception ex)
            {
                LastError = ex.Message;
                return false;
            }
        }

        private static bool ReadExact(NamedPipeClientStream pipe, byte[] buffer)
        {
            int offset = 0;
            while (offset < buffer.Length)
            {
                int read = pipe.Read(buffer, offset, buffer.Length - offset);
                if (read <= 0)
                    return false;
                offset += read;
            }
            return true;
        }

        public static byte[] BuildStartFlipRunRequest(
            IReadOnlyList<FlipTargetEntry> entries,
            bool sweep,
            bool forceTargetA)
        {
            int count = Math.Min(entries?.Count ?? 0, MaxFlipEntries);
            var encodedSrc = new byte[count][];
            var encodedDst = new byte[count][];
            int payloadLen = 4;
            for (int i = 0; i < count; i++)
            {
                byte[] sb = string.IsNullOrEmpty(entries![i].SrcModule) ? [] : Encoding.UTF8.GetBytes(entries[i].SrcModule);
                byte[] db = string.IsNullOrEmpty(entries[i].DstModule) ? [] : Encoding.UTF8.GetBytes(entries[i].DstModule);
                if (sb.Length > ushort.MaxValue) sb = sb[..ushort.MaxValue];
                if (db.Length > ushort.MaxValue) db = db[..ushort.MaxValue];
                encodedSrc[i] = sb;
                encodedDst[i] = db;
                payloadLen += 2 + sb.Length + 4 + 2 + db.Length + 4;
            }

            FlipRunFlags flags = FlipRunFlags.None;
            if (sweep) flags |= FlipRunFlags.Sweep;
            if (forceTargetA) flags |= FlipRunFlags.TargetA;

            byte[] frame = new byte[X64DbgBridgeProtocol.HeaderSize + payloadLen];
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(0, 4), X64DbgBridgeProtocol.Magic);
            BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(4, 2), MsgStartFlipRun);
            BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(6, 2), (ushort)flags);
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(8, 4), (uint)payloadLen);

            int off = X64DbgBridgeProtocol.HeaderSize;
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(off, 4), (uint)count);
            off += 4;
            for (int i = 0; i < count; i++)
            {
                byte[] sb = encodedSrc[i];
                BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(off, 2), (ushort)sb.Length);
                off += 2;
                if (sb.Length > 0) { sb.CopyTo(frame.AsSpan(off)); off += sb.Length; }
                BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(off, 4), entries![i].SrcRva);
                off += 4;

                byte[] db = encodedDst[i];
                BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(off, 2), (ushort)db.Length);
                off += 2;
                if (db.Length > 0) { db.CopyTo(frame.AsSpan(off)); off += db.Length; }
                BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(off, 4), entries[i].DstRva);
                off += 4;
            }
            return frame;
        }

        public static bool TryParseStartFlipRunRequest(
            ReadOnlySpan<byte> frame,
            out bool sweep,
            out bool forceTargetA,
            out List<FlipTargetEntry> entries)
        {
            sweep = false;
            forceTargetA = false;
            entries = [];
            if (frame.Length < X64DbgBridgeProtocol.HeaderSize + 4)
                return false;

            uint magic = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(0, 4));
            ushort type = BinaryPrimitives.ReadUInt16LittleEndian(frame.Slice(4, 2));
            ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(frame.Slice(6, 2));
            uint payloadLen = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(8, 4));
            if (magic != X64DbgBridgeProtocol.Magic ||
                type != MsgStartFlipRun ||
                payloadLen < 4 ||
                frame.Length < X64DbgBridgeProtocol.HeaderSize + (int)payloadLen)
                return false;

            sweep = (flags & (ushort)FlipRunFlags.Sweep) != 0;
            forceTargetA = (flags & (ushort)FlipRunFlags.TargetA) != 0;

            int off = X64DbgBridgeProtocol.HeaderSize;
            int end = X64DbgBridgeProtocol.HeaderSize + (int)payloadLen;
            uint count = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(off, 4));
            off += 4;
            if (count > MaxFlipEntries)
                count = MaxFlipEntries;

            entries = new List<FlipTargetEntry>((int)count);
            for (uint i = 0; i < count; i++)
            {
                if (off + 2 > end) return false;
                ushort sLen = BinaryPrimitives.ReadUInt16LittleEndian(frame.Slice(off, 2));
                off += 2;
                if (off + sLen + 4 > end) return false;
                string sMod = sLen > 0 ? Encoding.UTF8.GetString(frame.Slice(off, sLen)) : "";
                off += sLen;
                uint sRva = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(off, 4));
                off += 4;

                if (off + 2 > end) return false;
                ushort dLen = BinaryPrimitives.ReadUInt16LittleEndian(frame.Slice(off, 2));
                off += 2;
                if (off + dLen + 4 > end) return false;
                string dMod = dLen > 0 ? Encoding.UTF8.GetString(frame.Slice(off, dLen)) : "";
                off += dLen;
                uint dRva = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(off, 4));
                off += 4;

                entries.Add(new FlipTargetEntry(sMod, sRva, dMod, dRva));
            }
            return true;
        }

        public static byte[] BuildStartFlipRunResponse(
            bool accepted,
            uint armedCount,
            uint skippedCount,
            uint failedCount)
        {
            byte[] frame = new byte[X64DbgBridgeProtocol.HeaderSize + StartFlipRunResponsePayloadSize];
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(0, 4), X64DbgBridgeProtocol.Magic);
            BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(4, 2), MsgStartFlipRun);
            BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(6, 2), accepted ? (ushort)1 : (ushort)0);
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(8, 4), StartFlipRunResponsePayloadSize);
            int off = X64DbgBridgeProtocol.HeaderSize;
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(off, 4), armedCount);
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(off + 4, 4), skippedCount);
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(off + 8, 4), failedCount);
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(off + 12, 4), 0u);
            return frame;
        }

        public static bool TryParseStartFlipRunResponse(ReadOnlySpan<byte> frame, out FlipRunResult result)
        {
            result = default;
            if (frame.Length < X64DbgBridgeProtocol.HeaderSize + StartFlipRunResponsePayloadSize)
                return false;

            uint magic = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(0, 4));
            ushort type = BinaryPrimitives.ReadUInt16LittleEndian(frame.Slice(4, 2));
            ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(frame.Slice(6, 2));
            uint payloadLen = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(8, 4));
            if (magic != X64DbgBridgeProtocol.Magic ||
                type != MsgStartFlipRun ||
                payloadLen < StartFlipRunResponsePayloadSize)
                return false;

            int off = X64DbgBridgeProtocol.HeaderSize;
            uint armed = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(off, 4));
            uint skipped = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(off + 4, 4));
            uint failed = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(off + 8, 4));
            result = new FlipRunResult((flags & 1) != 0, armed, skipped, failed);
            return true;
        }

        public static bool TryStartFlipRun(
            IReadOnlyList<FlipTargetEntry> entries,
            bool sweep,
            bool forceTargetA,
            out FlipRunResult result,
            int timeoutMs = 500,
            string? pipeName = null)
        {
            result = default;
            if (entries == null || entries.Count == 0)
            {
                LastError = "no flip entries selected";
                return false;
            }

            try
            {
                byte[] req = BuildStartFlipRunRequest(entries, sweep, forceTargetA);
                string targetPipe = string.IsNullOrEmpty(pipeName) ? CmdPipeName : pipeName;
                using var pipe = new NamedPipeClientStream(".", targetPipe, PipeDirection.InOut, PipeOptions.None);
                pipe.Connect(timeoutMs);
                pipe.Write(req, 0, req.Length);
                pipe.Flush();

                byte[] resp = new byte[X64DbgBridgeProtocol.HeaderSize + StartFlipRunResponsePayloadSize];
                if (!ReadExact(pipe, resp))
                {
                    LastError = "truncated StartFlipRun response";
                    return false;
                }

                if (!TryParseStartFlipRunResponse(resp, out result))
                {
                    LastError = "invalid StartFlipRun response";
                    return false;
                }

                LastError = result.Accepted ? "" : "no active debuggee or flip run rejected";
                return result.Accepted;
            }
            catch (Exception ex)
            {
                LastError = ex.Message;
                return false;
            }
        }

        public static byte[] BuildStopFlipRunRequest()
            => X64DbgBridgeProtocol.BuildFrame(BridgeMsgType.StopFlipRun);

        public static bool TryStopFlipRun(out bool stopped, int timeoutMs = 500, string? pipeName = null)
        {
            stopped = false;
            try
            {
                byte[] req = BuildStopFlipRunRequest();
                string targetPipe = string.IsNullOrEmpty(pipeName) ? CmdPipeName : pipeName;
                using var pipe = new NamedPipeClientStream(".", targetPipe, PipeDirection.InOut, PipeOptions.None);
                pipe.Connect(timeoutMs);
                pipe.Write(req, 0, req.Length);
                pipe.Flush();

                byte[] hdr = new byte[X64DbgBridgeProtocol.HeaderSize];
                if (!ReadExact(pipe, hdr))
                {
                    LastError = "truncated StopFlipRun response";
                    return false;
                }

                uint magic = BinaryPrimitives.ReadUInt32LittleEndian(hdr.AsSpan(0, 4));
                ushort type = BinaryPrimitives.ReadUInt16LittleEndian(hdr.AsSpan(4, 2));
                ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(hdr.AsSpan(6, 2));
                if (magic != X64DbgBridgeProtocol.Magic || type != MsgStopFlipRun)
                {
                    LastError = "invalid StopFlipRun response";
                    return false;
                }

                stopped = (flags & 1) != 0;
                LastError = "";
                return true;
            }
            catch (Exception ex)
            {
                LastError = ex.Message;
                return false;
            }
        }

        public static bool TryGoto(ulong absoluteAddr, string? moduleName = null, uint rva = 0)
        {
            try
            {
                byte[] modBytes = string.IsNullOrEmpty(moduleName)
                    ? []
                    : Encoding.UTF8.GetBytes(moduleName);
                if (modBytes.Length > 65535)
                    modBytes = modBytes[..65535];

                int payloadLen = 8 + 2 + modBytes.Length + 4;
                byte[] frame = new byte[X64DbgBridgeProtocol.HeaderSize + payloadLen];
                BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(0, 4), X64DbgBridgeProtocol.Magic);
                BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(4, 2), MsgGotoAddress);
                BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(6, 2), 0);
                BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(8, 4), (uint)payloadLen);

                int off = X64DbgBridgeProtocol.HeaderSize;
                BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(off, 8), absoluteAddr);
                off += 8;
                BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(off, 2), (ushort)modBytes.Length);
                off += 2;
                if (modBytes.Length > 0)
                {
                    modBytes.CopyTo(frame.AsSpan(off));
                    off += modBytes.Length;
                }
                BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(off, 4), rva);

                for (int attempt = 0; attempt < 2; attempt++)
                {
                    try
                    {
                        using var pipe = new NamedPipeClientStream(".", CmdPipeName, PipeDirection.Out, PipeOptions.None);
                        pipe.Connect(500);
                        pipe.Write(frame, 0, frame.Length);
                        pipe.Flush();
                        LastError = "";
                        return true;
                    }
                    catch (TimeoutException) when (attempt == 0)
                    {
                        System.Threading.Thread.Sleep(20);
                    }
                    catch (System.IO.IOException) when (attempt == 0)
                    {
                        System.Threading.Thread.Sleep(20);
                    }
                }
                LastError = "pipe connect timed out";
                return false;
            }
            catch (Exception ex)
            {
                LastError = ex.Message;
                return false;
            }
        }
    }
}
