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
        public const ushort MsgGotoAddress = 100;
        public static string LastError { get; private set; } = "";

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
