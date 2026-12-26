using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;

namespace TraceViewer.Core.Bridge
{
    /// <summary>
    /// One-way Named Pipe receiver accepting live trace streams from x64dbg's TraceViewerPlugin.dp64.
    /// Uses an unbounded FIFO dispatch channel so pipe reads never stall on Capstone disassembly.
    /// </summary>
    public sealed class X64DbgBridgeServer : IDisposable
    {
        private readonly string _pipeName;
        private readonly Channel<Action> _dispatchChannel = Channel.CreateUnbounded<Action>(
            new UnboundedChannelOptions { SingleReader = true, SingleWriter = false });
        private CancellationTokenSource? _cts;
        private Task? _listenTask;
        private Task? _dispatchTask;
        private NamedPipeServerStream? _activePipe;
        private volatile bool _isConnected;

        public bool IsConnected => _isConnected;

        public event Action<bool>? ConnectionChanged;
        public event Action<HelloInfo>? HelloReceived;
        public event Action<DebugStateInfo>? DebugStateUpdated;
        public event Action<TraceStartInfo>? TraceStarted;
        public event Action<uint, List<LiveTraceRowPacket>>? TraceBatchReceived;
        public event Action<uint, byte[]>? TraceRawBatchReceived;
        public event Action<uint, byte[]>? BranchBatchReceived;
        public event Action<ModuleSnapshotChunk>? ModuleSnapshotReceived;
        public event Action<TraceAnnotationInfo>? TraceAnnotationReceived;
        public event Action<TraceEndInfo>? TraceEnded;
        public event Action<string>? StatusMessageReceived;
        public event Action<string>? PtSetReadyReceived;
        public event Action<PtSetProgressInfo>? PtSetProgressReceived;

        public X64DbgBridgeServer(string pipeName = X64DbgBridgeProtocol.PipeName)
        {
            _pipeName = pipeName;
        }

        public void Start()
        {
            if (_listenTask != null) return;
            _cts = new CancellationTokenSource();
            _dispatchTask = Task.Run(() => DispatchLoopAsync(_cts.Token));
            _listenTask = Task.Run(() => AcceptLoopAsync(_cts.Token));
        }

        public void Stop()
        {
            var cts = _cts;
            if (cts == null) return;
            _cts = null;

            try { cts.Cancel(); } catch { }
            try { _activePipe?.Dispose(); } catch { }
            try { _dispatchChannel.Writer.TryComplete(); } catch { }
            try { _listenTask?.Wait(1000); } catch { }
            try { _dispatchTask?.Wait(1000); } catch { }
            try { cts.Dispose(); } catch { }
            _listenTask = null;
            _dispatchTask = null;
            SetConnected(false);
        }

        public void Dispose()
        {
            Stop();
        }

        private async Task DispatchLoopAsync(CancellationToken ct)
        {
            try
            {
                await foreach (var work in _dispatchChannel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
                {
                    try
                    {
                        work();
                    }
                    catch (Exception ex)
                    {
                        try { StatusMessageReceived?.Invoke($"Bridge dispatch error: {ex.GetType().Name}: {ex.Message}"); } catch { }
                    }
                }
            }
            catch (OperationCanceledException) { }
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
                        PipeDirection.In,
                        1,
                        PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous,
                        1048576,
                        0);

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
                    // Re-listen cleanly if client disconnects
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
                        _dispatchChannel.Writer.TryWrite(() => TraceStarted?.Invoke(start));
                        break;
                    }
                    case BridgeMsgType.TraceBatch:
                    {
                        if (TraceRawBatchReceived != null)
                        {
                            if (payload.Length >= 8)
                            {
                                uint sessId = BinaryPrimitives.ReadUInt32LittleEndian(payload.AsSpan(0, 4));
                                _dispatchChannel.Writer.TryWrite(() => TraceRawBatchReceived?.Invoke(sessId, payload));
                            }
                        }
                        else
                        {
                            var (sessId, rows) = X64DbgBridgeProtocol.ParseTraceBatch(payload);
                            _dispatchChannel.Writer.TryWrite(() => TraceBatchReceived?.Invoke(sessId, rows));
                        }
                        break;
                    }
                    case BridgeMsgType.BranchBatch:
                    {
                        if (payload.Length >= 8)
                        {
                            uint sessId = BinaryPrimitives.ReadUInt32LittleEndian(payload.AsSpan(0, 4));
                            _dispatchChannel.Writer.TryWrite(() => BranchBatchReceived?.Invoke(sessId, payload));
                        }
                        break;
                    }
                    case BridgeMsgType.ModuleSnapshot:
                    {
                        var chunk = X64DbgBridgeProtocol.ParseModuleSnapshot(payload);
                        _dispatchChannel.Writer.TryWrite(() => ModuleSnapshotReceived?.Invoke(chunk));
                        break;
                    }
                    case BridgeMsgType.TraceAnnotation:
                    {
                        var ann = X64DbgBridgeProtocol.ParseTraceAnnotation(payload);
                        _dispatchChannel.Writer.TryWrite(() => TraceAnnotationReceived?.Invoke(ann));
                        break;
                    }
                    case BridgeMsgType.TraceEnd:
                    {
                        var end = X64DbgBridgeProtocol.ParseTraceEnd(payload);
                        _dispatchChannel.Writer.TryWrite(() => TraceEnded?.Invoke(end));
                        break;
                    }
                    case BridgeMsgType.StatusLog:
                    {
                        string msg = X64DbgBridgeProtocol.ParseStatusLog(payload);
                        StatusMessageReceived?.Invoke(msg);
                        break;
                    }
                    case BridgeMsgType.PtSetReady:
                    {
                        string path = X64DbgBridgeProtocol.ParsePtSetReady(payload);
                        if (!string.IsNullOrWhiteSpace(path))
                            _dispatchChannel.Writer.TryWrite(() => PtSetReadyReceived?.Invoke(path));
                        break;
                    }
                    case BridgeMsgType.PtSetProgress:
                    {
                        var prog = X64DbgBridgeProtocol.ParsePtSetProgress(payload);
                        PtSetProgressReceived?.Invoke(prog);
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
