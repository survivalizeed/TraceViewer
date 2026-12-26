using System;
using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text;

namespace TraceViewer.Core.Bridge
{
    /// <summary>
    /// Lightweight one-way command client sending navigation commands (e.g. GotoAddress)
    /// from TraceViewer to the x64dbg plugin on \\.\pipe\TraceViewerCmd.
    /// </summary>
    public static class X64DbgCmdClient
    {
        public const string CmdPipeName = "TraceViewerCmd";
        public const ushort MsgGotoAddress = (ushort)BridgeMsgType.GotoAddress;
        public const ushort MsgReadMemory = (ushort)BridgeMsgType.ReadMemory;
        public const int MaxReadMemoryLength = 256;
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
