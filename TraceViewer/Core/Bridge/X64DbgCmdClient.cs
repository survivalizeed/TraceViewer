using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO.Pipes;
using System.Text;

namespace TraceViewer.Core.Bridge
{
    public readonly record struct BreakpointTarget(ulong AbsoluteAddress, string ModuleName, uint Rva);

    public readonly record struct SetBreakpointsResult(
        bool Accepted,
        uint SetCount,
        uint SkippedExistingCount,
        uint FailedCount);

    /// <summary>
    /// Lightweight command client sending navigation, memory read, and breakpoint commands
    /// from TraceViewer to the x64dbg plugin on \\.\pipe\TraceViewerCmd.
    /// </summary>
    public static class X64DbgCmdClient
    {
        public const string CmdPipeName = "TraceViewerCmd";
        public const ushort MsgGotoAddress = (ushort)BridgeMsgType.GotoAddress;
        public const ushort MsgReadMemory = (ushort)BridgeMsgType.ReadMemory;
        public const ushort MsgSetBreakpoints = (ushort)BridgeMsgType.SetBreakpoints;
        public const int MaxReadMemoryLength = 256;
        public const int MaxSetBreakpointsCount = 500;
        public const int SetBreakpointsResponsePayloadSize = 16;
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

        public static byte[] BuildSetBreakpointsRequest(IReadOnlyList<BreakpointTarget> targets, bool singleShot)
        {
            int count = Math.Min(targets?.Count ?? 0, MaxSetBreakpointsCount);
            int payloadLen = 4;
            var encodedMods = new byte[count][];
            for (int i = 0; i < count; i++)
            {
                string mod = targets![i].ModuleName ?? "";
                byte[] mb = mod.Length == 0 ? [] : Encoding.UTF8.GetBytes(mod);
                if (mb.Length > ushort.MaxValue)
                    mb = mb[..ushort.MaxValue];
                encodedMods[i] = mb;
                payloadLen += 8 + 2 + mb.Length + 4;
            }

            byte[] frame = new byte[X64DbgBridgeProtocol.HeaderSize + payloadLen];
            ushort flags = singleShot ? (ushort)SetBreakpointFlags.SingleShot : (ushort)SetBreakpointFlags.None;
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(0, 4), X64DbgBridgeProtocol.Magic);
            BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(4, 2), MsgSetBreakpoints);
            BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(6, 2), flags);
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(8, 4), (uint)payloadLen);

            int off = X64DbgBridgeProtocol.HeaderSize;
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(off, 4), (uint)count);
            off += 4;
            for (int i = 0; i < count; i++)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(off, 8), targets![i].AbsoluteAddress);
                off += 8;
                byte[] mb = encodedMods[i];
                BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(off, 2), (ushort)mb.Length);
                off += 2;
                if (mb.Length > 0)
                {
                    mb.CopyTo(frame.AsSpan(off));
                    off += mb.Length;
                }
                BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(off, 4), targets[i].Rva);
                off += 4;
            }
            return frame;
        }

        public static bool TryParseSetBreakpointsRequest(
            ReadOnlySpan<byte> frame,
            out bool singleShot,
            out List<BreakpointTarget> targets)
        {
            singleShot = false;
            targets = [];
            if (frame.Length < X64DbgBridgeProtocol.HeaderSize + 4)
                return false;

            uint magic = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(0, 4));
            ushort type = BinaryPrimitives.ReadUInt16LittleEndian(frame.Slice(4, 2));
            ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(frame.Slice(6, 2));
            uint payloadLen = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(8, 4));
            if (magic != X64DbgBridgeProtocol.Magic ||
                type != MsgSetBreakpoints ||
                payloadLen < 4 ||
                frame.Length < X64DbgBridgeProtocol.HeaderSize + (int)payloadLen)
                return false;

            singleShot = (flags & (ushort)SetBreakpointFlags.SingleShot) != 0;
            int off = X64DbgBridgeProtocol.HeaderSize;
            int end = X64DbgBridgeProtocol.HeaderSize + (int)payloadLen;
            uint count = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(off, 4));
            off += 4;
            if (count > MaxSetBreakpointsCount)
                count = MaxSetBreakpointsCount;

            targets = new List<BreakpointTarget>((int)count);
            for (uint i = 0; i < count; i++)
            {
                if (off + 10 > end)
                    return false;
                ulong absAddr = BinaryPrimitives.ReadUInt64LittleEndian(frame.Slice(off, 8));
                ushort modLen = BinaryPrimitives.ReadUInt16LittleEndian(frame.Slice(off + 8, 2));
                off += 10;
                if (off + modLen + 4 > end)
                    return false;
                string mod = modLen > 0 ? Encoding.UTF8.GetString(frame.Slice(off, modLen)) : "";
                off += modLen;
                uint rva = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(off, 4));
                off += 4;
                targets.Add(new BreakpointTarget(absAddr, mod, rva));
            }
            return true;
        }

        public static byte[] BuildSetBreakpointsResponse(
            bool accepted,
            uint setCount,
            uint skippedExistingCount,
            uint failedCount)
        {
            byte[] frame = new byte[X64DbgBridgeProtocol.HeaderSize + SetBreakpointsResponsePayloadSize];
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(0, 4), X64DbgBridgeProtocol.Magic);
            BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(4, 2), MsgSetBreakpoints);
            BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(6, 2), accepted ? (ushort)1 : (ushort)0);
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(8, 4), SetBreakpointsResponsePayloadSize);
            int off = X64DbgBridgeProtocol.HeaderSize;
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(off, 4), setCount);
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(off + 4, 4), skippedExistingCount);
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(off + 8, 4), failedCount);
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(off + 12, 4), 0u);
            return frame;
        }

        public static bool TryParseSetBreakpointsResponse(ReadOnlySpan<byte> frame, out SetBreakpointsResult result)
        {
            result = default;
            if (frame.Length < X64DbgBridgeProtocol.HeaderSize + SetBreakpointsResponsePayloadSize)
                return false;

            uint magic = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(0, 4));
            ushort type = BinaryPrimitives.ReadUInt16LittleEndian(frame.Slice(4, 2));
            ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(frame.Slice(6, 2));
            uint payloadLen = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(8, 4));
            if (magic != X64DbgBridgeProtocol.Magic ||
                type != MsgSetBreakpoints ||
                payloadLen < SetBreakpointsResponsePayloadSize)
                return false;

            int off = X64DbgBridgeProtocol.HeaderSize;
            uint setCount = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(off, 4));
            uint skipped = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(off + 4, 4));
            uint failed = BinaryPrimitives.ReadUInt32LittleEndian(frame.Slice(off + 8, 4));
            result = new SetBreakpointsResult((flags & 1) != 0, setCount, skipped, failed);
            return true;
        }

        public static bool TrySetBreakpoints(
            IReadOnlyList<BreakpointTarget> targets,
            bool singleShot,
            out SetBreakpointsResult result,
            int timeoutMs = 500,
            string? pipeName = null)
        {
            result = default;
            if (targets == null || targets.Count == 0)
            {
                LastError = "no breakpoint targets";
                return false;
            }

            try
            {
                byte[] req = BuildSetBreakpointsRequest(targets, singleShot);
                string targetPipe = string.IsNullOrEmpty(pipeName) ? CmdPipeName : pipeName;
                using var pipe = new NamedPipeClientStream(".", targetPipe, PipeDirection.InOut, PipeOptions.None);
                pipe.Connect(timeoutMs);
                pipe.Write(req, 0, req.Length);
                pipe.Flush();

                byte[] resp = new byte[X64DbgBridgeProtocol.HeaderSize + SetBreakpointsResponsePayloadSize];
                if (!ReadExact(pipe, resp))
                {
                    LastError = "truncated SetBreakpoints response";
                    return false;
                }

                if (!TryParseSetBreakpointsResponse(resp, out result))
                {
                    LastError = "invalid SetBreakpoints response";
                    return false;
                }

                LastError = result.Accepted ? "" : "no active debuggee in x64dbg";
                return result.Accepted;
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
