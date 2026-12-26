using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;
using TraceViewer.Core;
using TraceViewer.Core.Analysis;
using TraceViewer.Core.Bridge;
using TraceViewer.UserWindows;

namespace TraceViewer
{
    public partial class MainWindow : Window
    {
        private X64DbgBridgeServer? _bridgeServer;
        private LiveTraceSession? _activeLiveSession;
        private DispatcherTimer? _liveUiTimer;
        private volatile bool _liveBatchDirty;
        private DebugStateInfo? _lastX64DbgState;

        private void InitializeLiveBridge()
        {
            if (_bridgeServer != null) return;

            _liveUiTimer = new DispatcherTimer(DispatcherPriority.Background)
            {
                Interval = TimeSpan.FromMilliseconds(66)
            };
            _liveUiTimer.Tick += LiveUiTimer_Tick;

            _bridgeServer = new X64DbgBridgeServer();
            _bridgeServer.ConnectionChanged += Bridge_ConnectionChanged;
            _bridgeServer.HelloReceived += Bridge_HelloReceived;
            _bridgeServer.DebugStateUpdated += Bridge_DebugStateUpdated;
            _bridgeServer.TraceStarted += Bridge_TraceStarted;
            _bridgeServer.TraceRawBatchReceived += Bridge_TraceRawBatchReceived;
            _bridgeServer.BranchBatchReceived += Bridge_BranchBatchReceived;
            _bridgeServer.ModuleSnapshotReceived += Bridge_ModuleSnapshotReceived;
            _bridgeServer.TraceAnnotationReceived += Bridge_TraceAnnotationReceived;
            _bridgeServer.TraceEnded += Bridge_TraceEnded;
            _bridgeServer.StatusMessageReceived += Bridge_StatusMessageReceived;
            _bridgeServer.PtSetReadyReceived += Bridge_PtSetReadyReceived;
            _bridgeServer.Start();

            UpdateX64DbgStatusUi();
        }

        private void ShutdownLiveBridge()
        {
            if (_liveUiTimer != null)
            {
                _liveUiTimer.Stop();
                _liveUiTimer.Tick -= LiveUiTimer_Tick;
                _liveUiTimer = null;
            }

            if (_bridgeServer != null)
            {
                _bridgeServer.ConnectionChanged -= Bridge_ConnectionChanged;
                _bridgeServer.HelloReceived -= Bridge_HelloReceived;
                _bridgeServer.DebugStateUpdated -= Bridge_DebugStateUpdated;
                _bridgeServer.TraceStarted -= Bridge_TraceStarted;
                _bridgeServer.TraceRawBatchReceived -= Bridge_TraceRawBatchReceived;
                _bridgeServer.BranchBatchReceived -= Bridge_BranchBatchReceived;
                _bridgeServer.ModuleSnapshotReceived -= Bridge_ModuleSnapshotReceived;
                _bridgeServer.TraceAnnotationReceived -= Bridge_TraceAnnotationReceived;
                _bridgeServer.TraceEnded -= Bridge_TraceEnded;
                _bridgeServer.StatusMessageReceived -= Bridge_StatusMessageReceived;
                _bridgeServer.PtSetReadyReceived -= Bridge_PtSetReadyReceived;
                _bridgeServer.Dispose();
                _bridgeServer = null;
            }

            _activeLiveSession?.Dispose();
            _activeLiveSession = null;
        }

        private void Bridge_ConnectionChanged(bool connected)
        {
            if (!connected)
                _lastX64DbgState = null;

            Dispatcher.BeginInvoke(UpdateX64DbgStatusUi);
        }

        private void Bridge_HelloReceived(HelloInfo hello)
        {
            _lastX64DbgState = new DebugStateInfo(
                hello.Pid,
                0,
                hello.IsDebugging,
                hello.IsRunning,
                hello.IsTracing,
                hello.Rip,
                hello.ModuleName);

            Dispatcher.BeginInvoke(UpdateX64DbgStatusUi);
        }

        private void Bridge_DebugStateUpdated(DebugStateInfo state)
        {
            _lastX64DbgState = state;
            Dispatcher.BeginInvoke(UpdateX64DbgStatusUi);
        }

        private void Bridge_TraceStarted(TraceStartInfo info)
        {
            var session = LiveTraceSession.Create(info);
            var previous = _activeLiveSession;
            _activeLiveSession = session;
            _liveBatchDirty = false;

            Dispatcher.BeginInvoke(() =>
            {
                previous?.Dispose();
                OpenTraces.Add(session.Document);
                session.WithSyncLock(() =>
                {
                    SwitchToTrace(session.Document);
                    DisasmViewButton_MouseDown(null, null);
                });

                Stats.Content = $"LIVE TRACE STARTED: {session.BaseTargetName} @ 0x{info.StartRip:X}...";
                _liveUiTimer?.Start();
                UpdateX64DbgStatusUi();
            });
        }

        private void Bridge_TraceRawBatchReceived(uint sessionId, byte[] payload)
        {
            var session = _activeLiveSession;
            if (session == null || session.SessionId != sessionId)
                return;

            session.IngestRawBatch(payload);
            _liveBatchDirty = true;
        }

        private void Bridge_BranchBatchReceived(uint sessionId, byte[] payload)
        {
            var session = _activeLiveSession;
            if (session == null || session.SessionId != sessionId)
                return;

            session.IngestBranchBatch(payload);
            _liveBatchDirty = true;
        }

        private void Bridge_ModuleSnapshotReceived(ModuleSnapshotChunk chunk)
        {
            var session = _activeLiveSession;
            if (session == null || session.SessionId != chunk.SessionId)
                return;

            session.IngestModuleSnapshot(chunk);
        }

        private void Bridge_TraceAnnotationReceived(TraceAnnotationInfo ann)
        {
            var session = _activeLiveSession;
            if (session == null || session.SessionId != ann.SessionId)
                return;

            session.ApplyAnnotation(ann);
            _liveBatchDirty = true;
        }

        private void Bridge_TraceEnded(TraceEndInfo end)
        {
            var session = _activeLiveSession;
            if (session == null || session.SessionId != end.SessionId)
                return;

            Task.Run(() =>
            {
                var graph = session.FinalizeSession(end);
                Dispatcher.BeginInvoke(() =>
                {
                    _liveUiTimer?.Stop();
                    _liveBatchDirty = false;

                    long displayRows = Math.Max((long)end.TotalRows, session.RowCount);
                    session.Document.DisplayName = $"{session.BaseTargetName} ({displayRows:N0})";
                    if (ActiveTrace == session.Document)
                    {
                        GraphHandler.ActiveState = graph;
                        MemoryHandler.ActiveState = session.Document.MemoryState;
                        SyncLiveTraceView(forceScrollTail: true);
                        double rateK = end.ElapsedMs > 0 ? (double)displayRows / end.ElapsedMs : 0.0;
                        Stats.Content = session.IsIntelPt
                            ? $"IDs: {displayRows:N0}  -  Unique Addresses: {graph.UniqueIPAccesses?.Count ?? 0}  (Intel PT: {end.ElapsedMs} ms, {end.TotalRows:N0} edges, Sync errors: {end.SkippedApiCalls}, {end.Reason})"
                            : $"IDs: {displayRows:N0}  -  Unique Addresses: {graph.UniqueIPAccesses?.Count ?? 0}  (Live: {end.ElapsedMs} ms, {rateK:0.0}k steps/s, Skipped APIs: {end.SkippedApiCalls}, {end.Reason})";
                        if (BlocksView.Visibility == Visibility.Visible)
                            BlocksHandler.FillBlocks();
                    }

                    DiffViewControl?.SyncLoadedTraces(OpenTraces, ActiveTrace);
                    UpdateWindowTitle();
                    UpdateX64DbgStatusUi();
                });
            });
        }

        private void Bridge_StatusMessageReceived(string message)
        {
            Dispatcher.BeginInvoke(() =>
            {
                Stats.Content = $"x64dbg: {message}";
            });
        }

        private void Bridge_PtSetReadyReceived(string filePath)
        {
            Dispatcher.BeginInvoke(() =>
            {
                try
                {
                    DiffViewControl?.LoadPtSetFile(filePath);
                    DiffViewButton_MouseDown(null, null);
                    Stats.Content = $"PT SET LOADED: {Path.GetFileName(filePath)}";
                }
                catch (Exception ex)
                {
                    Stats.Content = $"Failed to open PT Set: {ex.Message}";
                }
            });
        }

        private void LiveUiTimer_Tick(object? sender, EventArgs e)
        {
            if (!_liveBatchDirty) return;
            _liveBatchDirty = false;

            var session = _activeLiveSession;
            if (session == null || ActiveTrace != session.Document)
                return;

            if (!session.IsFinished)
                session.WithSyncLock(() => SyncLiveTraceView(forceScrollTail: true));
            else
                SyncLiveTraceView(forceScrollTail: true);
            double rateK = session.CurrentStepsPerSec / 1000.0;
            Stats.Content = $"LIVE STREAM: {session.RowCount:N0} rows ({rateK:0.0}k/s, Skipped APIs: {session.SkippedApiCalls:N0})";
            UpdateX64DbgStatusUi();
        }

        private void SyncLiveTraceView(bool forceScrollTail)
        {
            if (TraceHandler.Trace == null) return;

            int total = TraceHandler.Trace.Trace.Count;
            if (total == 0) return;

            int targetVisible = Math.Min(40, total);
            TraceHandler.load_count = targetVisible;

            if (InstructionViewItems.Count < targetVisible)
                InitTraceView();

            int visibleCount = InstructionViewItems.Count;
            if (visibleCount == 0) return;

            int maxTop = Math.Max(0, total - visibleCount);
            if (TraceScrollBar != null)
            {
                TraceScrollBar.Maximum = maxTop;
                TraceScrollBar.ViewportSize = visibleCount;
                TraceScrollBar.LargeChange = Math.Max(1, visibleCount / 2);
            }

            ScrollTo(forceScrollTail ? maxTop : CurrentTopIndex);
        }

        private void UpdateX64DbgStatusUi()
        {
            if (X64DbgStatusDot == null || X64DbgStatusText == null)
                return;

            if (_bridgeServer?.IsConnected != true)
            {
                X64DbgStatusDot.Fill = new SolidColorBrush(Color.FromRgb(120, 120, 120));
                X64DbgStatusText.Text = "x64dbg: waiting";
                return;
            }

            bool tracing = (_activeLiveSession != null && !_activeLiveSession.IsFinished) ||
                           (_lastX64DbgState?.IsTracing == true);
            if (tracing)
            {
                X64DbgStatusDot.Fill = Brushes.OrangeRed;
                int rows = _activeLiveSession?.RowCount ?? 0;
                double rateK = (_activeLiveSession?.CurrentStepsPerSec ?? 0) / 1000.0;
                X64DbgStatusText.Text = rateK > 0.1
                    ? $"LIVE: {rows:N0} rows ({rateK:0.0}k/s)"
                    : $"LIVE: {rows:N0} rows";
                return;
            }

            if (_lastX64DbgState is { IsDebugging: true } st)
            {
                X64DbgStatusDot.Fill = st.IsRunning ? Brushes.Gold : Brushes.LimeGreen;
                string mod = string.IsNullOrWhiteSpace(st.ModuleName) ? "pid:" + st.Pid : st.ModuleName;
                X64DbgStatusText.Text = $"x64dbg: {mod}";
            }
            else
            {
                X64DbgStatusDot.Fill = Brushes.LimeGreen;
                X64DbgStatusText.Text = "x64dbg: connected";
            }
        }

        private void X64DbgExportTrace_Click(object sender, RoutedEventArgs e)
        {
            if (ActiveTrace == null || ActiveTrace.TraceData.Trace.Count == 0)
            {
                new MessageDialog("No active trace loaded to export.").ShowDialog();
                return;
            }

            var sfd = new SaveFileDialog
            {
                Filter = "x64dbg Trace Files (*.trace64)|*.trace64|All files (*.*)|*.*",
                FileName = $"{ActiveTrace.DisplayName}.trace64"
            };
            if (sfd.ShowDialog() != true) return;

            try
            {
                TraceWriter.WriteX64dbgTrace(ActiveTrace.TraceData, sfd.FileName);
                ActiveTrace.FilePath = sfd.FileName;
                ActiveTrace.TraceData.Filename = sfd.FileName;
                Stats.Content = $"Exported trace to {Path.GetFileName(sfd.FileName)}";
            }
            catch (Exception ex)
            {
                new MessageDialog($"Failed to export trace:\n{ex.Message}").ShowDialog();
            }
        }
    }
}
