using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Threading;
using System.Threading.Tasks;

namespace TraceViewer.Core.Bridge
{
    /// <summary>
    /// Full-duplex Named Pipe server hosting live communication with x64dbg's TraceViewerPlugin.dp64.
    /// </summary>
    public sealed class X64DbgBridgeServer : IDisposable
    {
        private readonly string _pipeName;
        private readonly SemaphoreSlim _writeLock = new(1, 1);
        private CancellationTokenSource? _cts;
        private Task? _listenTask;
        private NamedPipeServerStream? _activePipe;
        private volatile bool _isConnected;

        public bool IsConnected => _isConnected;

        public event Action<bool>? ConnectionChanged;
        public event Action<HelloInfo>? HelloReceived;
        public event Action<DebugStateInfo>? DebugStateUpdated;
        public event Action<TraceStartInfo>? TraceStarted;
        public event Action<uint, List<LiveTraceRowPacket>>? TraceBatchReceived;
        public event Action<TraceAnnotationInfo>? TraceAnnotationReceived;
        public event Action<TraceEndInfo>? TraceEnded;
        public event Action<string>? StatusMessageReceived;

        public X64DbgBridgeServer(string pipeName = X64DbgBridgeProtocol.PipeName)
        {
            _pipeName = pipeName;
        }

        public void Start()
        {
            if (_listenTask != null) return;
            _cts = new CancellationTokenSource();
            _listenTask = Task.Run(() => AcceptLoopAsync(_cts.Token));
        }

        public void Stop()
        {
            var cts = _cts;
            if (cts == null) return;
            _cts = null;

            try { cts.Cancel(); } catch { }
            try { _activePipe?.Dispose(); } catch { }
            try { _listenTask?.Wait(1000); } catch { }
            try { cts.Dispose(); } catch { }
            _listenTask = null;
            SetConnected(false);
        }

        public void Dispose()
        {
            Stop();
            _writeLock.Dispose();
        }

        public Task<bool> StartTraceAsync(StartTraceRequest request)
            => SendFrameAsync(X64DbgBridgeProtocol.EncodeStartTrace(request));

        public Task<bool> StopTraceAsync()
            => SendFrameAsync(X64DbgBridgeProtocol.BuildFrame(BridgeMsgType.CmdStopTrace));

        public Task<bool> JumpDisasmAsync(ulong address)
            => SendFrameAsync(X64DbgBridgeProtocol.EncodeU64Command(BridgeMsgType.CmdJumpDisasm, address));

        public Task<bool> ToggleBreakpointAsync(ulong address)
            => SendFrameAsync(X64DbgBridgeProtocol.EncodeU64Command(BridgeMsgType.CmdToggleBp, address));

        public Task<bool> SetCommentAsync(ulong address, string comment)
            => SendFrameAsync(X64DbgBridgeProtocol.EncodeSetComment(address, comment));

        public Task<bool> RequestSyncAsync()
            => SendFrameAsync(X64DbgBridgeProtocol.BuildFrame(BridgeMsgType.CmdSyncRequest));

        public Task<bool> StepIntoAsync()
            => SendFrameAsync(X64DbgBridgeProtocol.BuildFrame(BridgeMsgType.CmdStepInto));

        public Task<bool> StepOverAsync()
            => SendFrameAsync(X64DbgBridgeProtocol.BuildFrame(BridgeMsgType.CmdStepOver));

        public Task<bool> RunAsync()
            => SendFrameAsync(X64DbgBridgeProtocol.BuildFrame(BridgeMsgType.CmdRun));

        public Task<bool> PauseAsync()
            => SendFrameAsync(X64DbgBridgeProtocol.BuildFrame(BridgeMsgType.CmdPause));

        private async Task<bool> SendFrameAsync(byte[] frame)
        {
            var pipe = _activePipe;
            if (pipe == null || !_isConnected || !pipe.IsConnected)
                return false;

            await _writeLock.WaitAsync().ConfigureAwait(false);
            try
            {
                pipe = _activePipe;
                if (pipe == null || !pipe.IsConnected)
                    return false;
                await pipe.WriteAsync(frame).ConfigureAwait(false);
                await pipe.FlushAsync().ConfigureAwait(false);
                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                _writeLock.Release();
            }
        }

        private async Task AcceptLoopAsync(CancellationToken ct)
        {
            byte[] headerBuf = new byte[X64DbgBridgeProtocol.HeaderSize];

            while (!ct.IsCancellationRequested)
            {
                NamedPipeServerStream? pipe = null;
                try
                {
                    pipe = new NamedPipeServerStream(
                        _pipeName,
                        PipeDirection.InOut,
                        1,
                        PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous,
                        65536,
                        262144);

                    await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
                    _activePipe = pipe;
                    SetConnected(true);

                    while (!ct.IsCancellationRequested && pipe.IsConnected)
                    {
                        if (!await ReadExactAsync(pipe, headerBuf, ct).ConfigureAwait(false))
                            break;

                        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(headerBuf.AsSpan(0, 4));
                        ushort typeRaw = BinaryPrimitives.ReadUInt16LittleEndian(headerBuf.AsSpan(4, 2));
                        uint payloadLen = BinaryPrimitives.ReadUInt32LittleEndian(headerBuf.AsSpan(8, 4));

                        if (magic != X64DbgBridgeProtocol.Magic || payloadLen > 32 * 1024 * 1024)
                            break;

                        byte[] payload = payloadLen > 0 ? new byte[payloadLen] : Array.Empty<byte>();
                        if (payloadLen > 0 && !await ReadExactAsync(pipe, payload, ct).ConfigureAwait(false))
                            break;

                        DispatchMessage((BridgeMsgType)typeRaw, payload);
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch
                {
                    // Re-listen cleanly if client disconnects unexpectedly
                }
                finally
                {
                    _activePipe = null;
                    SetConnected(false);
                    if (pipe != null)
                    {
                        try { pipe.Dispose(); } catch { }
                    }
                }

                if (!ct.IsCancellationRequested)
                {
                    try { await Task.Delay(150, ct).ConfigureAwait(false); } catch { break; }
                }
            }
        }

        private void DispatchMessage(BridgeMsgType type, byte[] payload)
        {
            try
            {
                switch (type)
                {
                    case BridgeMsgType.Hello:
                    {
                        var hello = X64DbgBridgeProtocol.ParseHello(payload);
                        HelloReceived?.Invoke(hello);
                        break;
                    }
                    case BridgeMsgType.DebugState:
                    {
                        var st = X64DbgBridgeProtocol.ParseDebugState(payload);
                        DebugStateUpdated?.Invoke(st);
                        break;
                    }
                    case BridgeMsgType.TraceStart:
                    {
                        var start = X64DbgBridgeProtocol.ParseTraceStart(payload);
                        TraceStarted?.Invoke(start);
                        break;
                    }
                    case BridgeMsgType.TraceBatch:
                    {
                        var (sessId, rows) = X64DbgBridgeProtocol.ParseTraceBatch(payload);
                        TraceBatchReceived?.Invoke(sessId, rows);
                        break;
                    }
                    case BridgeMsgType.TraceAnnotation:
                    {
                        var ann = X64DbgBridgeProtocol.ParseTraceAnnotation(payload);
                        TraceAnnotationReceived?.Invoke(ann);
                        break;
                    }
                    case BridgeMsgType.TraceEnd:
                    {
                        var end = X64DbgBridgeProtocol.ParseTraceEnd(payload);
                        TraceEnded?.Invoke(end);
                        break;
                    }
                    case BridgeMsgType.StatusLog:
                    {
                        string msg = X64DbgBridgeProtocol.ParseStatusLog(payload);
                        StatusMessageReceived?.Invoke(msg);
                        break;
                    }
                }
            }
            catch
            {
                // Ignore malformed frame payload cleanly
            }
        }

        private void SetConnected(bool connected)
        {
            if (_isConnected == connected) return;
            _isConnected = connected;
            ConnectionChanged?.Invoke(connected);
        }

        private static async Task<bool> ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
        {
            int offset = 0;
            while (offset < buffer.Length)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct).ConfigureAwait(false);
                if (read == 0)
                    return false;
                offset += read;
            }
            return true;
        }
    }
}
