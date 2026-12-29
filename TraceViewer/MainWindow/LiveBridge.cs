using Microsoft.Win32;
using System;
using System.IO;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;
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
        private DispatcherTimer? _badgeClockTimer;
        private volatile bool _liveBatchDirty;
        private DebugStateInfo? _lastX64DbgState;
        private PtSetProgressInfo? _lastPtSetProgress;
        private string? _pendingPtSetPath;
        private string? _lastStatusLog;
        private DateTimeOffset? _lastStatusLogTime;
        private DateTimeOffset? _lastStateUpdateUtc;
        private string? _toastText;
        private bool _toastIsError;
        private DateTimeOffset? _toastExpiresUtc;

        private void InitializeLiveBridge()
        {
            if (_bridgeServer != null) return;

            _liveUiTimer = new DispatcherTimer(DispatcherPriority.Background)
            {
                Interval = TimeSpan.FromMilliseconds(66)
            };
            _liveUiTimer.Tick += LiveUiTimer_Tick;

            _badgeClockTimer = new DispatcherTimer(DispatcherPriority.Background)
            {
                Interval = TimeSpan.FromSeconds(1)
            };
            _badgeClockTimer.Tick += BadgeClockTimer_Tick;
            _badgeClockTimer.Start();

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
            _bridgeServer.PtSetProgressReceived += Bridge_PtSetProgressReceived;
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

            if (_badgeClockTimer != null)
            {
                _badgeClockTimer.Stop();
                _badgeClockTimer.Tick -= BadgeClockTimer_Tick;
                _badgeClockTimer = null;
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
                _bridgeServer.PtSetProgressReceived -= Bridge_PtSetProgressReceived;
                _bridgeServer.Dispose();
                _bridgeServer = null;
            }

            _activeLiveSession?.Dispose();
            _activeLiveSession = null;
        }

        private void BadgeClockTimer_Tick(object? sender, EventArgs e)
        {
            bool toastExpired = _toastExpiresUtc.HasValue && DateTimeOffset.UtcNow >= _toastExpiresUtc.Value;
            if (toastExpired)
            {
                _toastText = null;
                _toastIsError = false;
                _toastExpiresUtc = null;
            }

            if (toastExpired || _bridgeServer?.IsConnected == true || X64DbgStatusPopup?.IsOpen == true)
            {
                UpdateX64DbgStatusUi();
            }
        }

        public void ShowStatusToast(string text, bool isError = false, int durationMs = 2600)
        {
            if (string.IsNullOrWhiteSpace(text))
                return;

            void Apply()
            {
                _toastText = text;
                _toastIsError = isError;
                _toastExpiresUtc = DateTimeOffset.UtcNow.AddMilliseconds(Math.Clamp(durationMs, 800, 10000));
                UpdateX64DbgStatusUi();
            }

            if (Dispatcher.CheckAccess())
                Apply();
            else
                Dispatcher.BeginInvoke(Apply);
        }

        private void Bridge_ConnectionChanged(bool connected)
        {
            if (!connected)
            {
                _lastX64DbgState = null;
                _lastPtSetProgress = null;
            }
            _lastStateUpdateUtc = DateTimeOffset.UtcNow;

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
                hello.ModuleName,
                hello.Flags);
            _lastStateUpdateUtc = DateTimeOffset.UtcNow;

            Dispatcher.BeginInvoke(UpdateX64DbgStatusUi);
        }

        private void Bridge_DebugStateUpdated(DebugStateInfo state)
        {
            _lastX64DbgState = state;
            _lastStateUpdateUtc = DateTimeOffset.UtcNow;
            Dispatcher.BeginInvoke(UpdateX64DbgStatusUi);
        }

        private void Bridge_TraceStarted(TraceStartInfo info)
        {
            var session = LiveTraceSession.Create(info);
            var previous = _activeLiveSession;
            _activeLiveSession = session;
            _liveBatchDirty = false;
            _lastStateUpdateUtc = DateTimeOffset.UtcNow;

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
            _lastStateUpdateUtc = DateTimeOffset.UtcNow;
        }

        private void Bridge_BranchBatchReceived(uint sessionId, byte[] payload)
        {
            var session = _activeLiveSession;
            if (session == null || session.SessionId != sessionId)
                return;

            session.IngestBranchBatch(payload);
            _liveBatchDirty = true;
            _lastStateUpdateUtc = DateTimeOffset.UtcNow;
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
                    if (_lastX64DbgState != null)
                        _lastX64DbgState = _lastX64DbgState with { IsTracing = false, Flags = 0 };
                    _lastStateUpdateUtc = DateTimeOffset.UtcNow;

                    long displayRows = Math.Max((long)end.TotalRows, session.RowCount);
                    session.Document.DisplayName = $"{session.BaseTargetName} ({displayRows:N0})";
                    if (ActiveTrace == session.Document)
                    {
                        GraphHandler.ActiveState = graph;
                        MemoryHandler.ActiveState = session.Document.MemoryState;
                        SyncLiveTraceView(forceScrollTail: true);
                        double rateK = end.ElapsedMs > 0 ? (double)displayRows / end.ElapsedMs : 0.0;
                        Stats.Content = session.IsFridaStalker
                            ? $"IDs: {displayRows:N0}  -  Unique Addresses: {graph.UniqueIPAccesses?.Count ?? 0}  (Frida Stalker: {end.ElapsedMs} ms, {end.TotalRows:N0} edges, {end.Reason})"
                            : session.IsIntelPt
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
            _lastStatusLog = message;
            _lastStatusLogTime = DateTimeOffset.UtcNow;
            _lastStateUpdateUtc = _lastStatusLogTime;

            Dispatcher.BeginInvoke(() =>
            {
                Stats.Content = $"x64dbg: {message}";
                if (X64DbgStatusFormatter.IsWarningStatusLog(message))
                {
                    ShowStatusToast(SmartCopyFormatter.FormatShortToastPreview("warn: ", message, 48), isError: true, durationMs: 3200);
                }
                else
                {
                    UpdateX64DbgStatusUi();
                }
            });
        }

        private void Bridge_PtSetProgressReceived(PtSetProgressInfo progress)
        {
            _lastPtSetProgress = progress.Active ? progress : null;
            _lastStateUpdateUtc = DateTimeOffset.UtcNow;
            Dispatcher.BeginInvoke(UpdateX64DbgStatusUi);
        }

        private void Bridge_PtSetReadyReceived(string filePath)
        {
            _lastPtSetProgress = null;
            _lastStateUpdateUtc = DateTimeOffset.UtcNow;

            Dispatcher.BeginInvoke(() =>
            {
                if (DiffView.Visibility == Visibility.Visible)
                {
                    OpenPendingPtSet(filePath);
                }
                else
                {
                    _pendingPtSetPath = filePath;
                    Stats.Content = $"PT SET READY: {Path.GetFileName(filePath)} (click status badge to open)";
                    UpdateX64DbgStatusUi();
                }
            });
        }

        private void OpenPendingPtSet(string? explicitPath = null)
        {
            string? path = explicitPath ?? _pendingPtSetPath;
            if (string.IsNullOrWhiteSpace(path))
                return;

            _pendingPtSetPath = null;
            try
            {
                DiffViewControl?.LoadPtSetFile(path);
                DiffViewButton_MouseDown(null, null);
                Stats.Content = $"PT SET LOADED: {Path.GetFileName(path)}";
                ShowStatusToast($"loaded: {Path.GetFileName(path)}");
            }
            catch (Exception ex)
            {
                Stats.Content = $"Failed to open PT Set: {ex.Message}";
                ShowStatusToast("pt-set load failed", isError: true);
            }
            UpdateX64DbgStatusUi();
        }

        private void X64DbgStatusBadge_MouseLeftButtonUp(object sender, MouseButtonEventArgs e)
        {
            if (!string.IsNullOrWhiteSpace(_pendingPtSetPath))
            {
                OpenPendingPtSet();
                return;
            }

            if (X64DbgStatusPopup != null)
            {
                UpdateX64DbgStatusUi();
                X64DbgStatusPopup.IsOpen = !X64DbgStatusPopup.IsOpen;
            }
        }

        private void X64DbgPopupOpenPtSetButton_Click(object sender, RoutedEventArgs e)
        {
            if (X64DbgStatusPopup != null)
                X64DbgStatusPopup.IsOpen = false;
            OpenPendingPtSet();
        }

        private void LiveUiTimer_Tick(object? sender, EventArgs e)
        {
            if (!_liveBatchDirty) return;

            var session = _activeLiveSession;
            if (session == null || ActiveTrace != session.Document)
            {
                _liveBatchDirty = false;
                return;
            }

            if (!session.IsFinished)
            {
                // Avoid stalling the WPF UI thread if the pipe reader is actively ingesting a large batch.
                if (!session.TryWithSyncLock(() => SyncLiveTraceView(forceScrollTail: true)))
                    return;
            }
            else
            {
                SyncLiveTraceView(forceScrollTail: true);
            }

            _liveBatchDirty = false;
            double rateK = session.CurrentStepsPerSec / 1000.0;
            string label = session.IsFridaStalker ? "FS LIVE" : (session.IsIntelPt ? "PT LIVE" : "LIVE STREAM");
            Stats.Content = $"{label}: {session.RowCount:N0} rows ({rateK:0.0}k/s, Skipped APIs: {session.SkippedApiCalls:N0})";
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
            TraceMiniTimeline?.SetSource(TraceHandler.Trace, ActiveTrace?.BookmarkSet, CurrentTopIndex, visibleCount);
        }

        private void UpdateX64DbgStatusUi()
        {
            if (X64DbgStatusDot == null || X64DbgStatusText == null)
                return;

            var snapshot = new X64DbgBadgeSnapshot(
                IsConnected: _bridgeServer?.IsConnected == true,
                State: _lastX64DbgState,
                IsSessionTracing: _activeLiveSession != null && !_activeLiveSession.IsFinished,
                IsIntelPt: _activeLiveSession?.IsIntelPt == true,
                LiveRows: _activeLiveSession?.RowCount ?? 0,
                LiveStepsPerSec: _activeLiveSession?.CurrentStepsPerSec ?? 0,
                PtSetProgress: _lastPtSetProgress,
                PendingPtSetPath: _pendingPtSetPath,
                LastStatusLog: _lastStatusLog,
                LastStatusLogTime: _lastStatusLogTime,
                LastCmdError: X64DbgCmdClient.LastError,
                LastStateUpdateUtc: _lastStateUpdateUtc,
                ToastText: _toastText,
                ToastIsError: _toastIsError,
                ToastExpiresUtc: _toastExpiresUtc,
                IsFridaStalker: _activeLiveSession?.IsFridaStalker == true);

            var view = X64DbgStatusFormatter.FormatBadge(snapshot, DateTimeOffset.UtcNow);
            X64DbgStatusText.Text = view.Text;
            X64DbgStatusDot.Fill = GetBadgeDotBrush(view.Kind);

            if (X64DbgStatusBadge != null)
            {
                X64DbgStatusBadge.ToolTip = view.Tooltip;
                X64DbgStatusBadge.BorderBrush = view.Kind switch
                {
                    X64DbgBadgeKind.PtSetReady => new SolidColorBrush(Color.FromRgb(0xC8, 0xC8, 0xC8)),
                    X64DbgBadgeKind.ToastError => new SolidColorBrush(Color.FromRgb(0xC4, 0x62, 0x56)),
                    X64DbgBadgeKind.Toast => new SolidColorBrush(Color.FromRgb(0x88, 0x88, 0x88)),
                    _ => new SolidColorBrush(Color.FromRgb(0x38, 0x38, 0x38))
                };
            }

            if (X64DbgPopupDetails != null)
                X64DbgPopupDetails.Text = view.DetailsText;
            if (X64DbgPopupOpenPtSetButton != null)
                X64DbgPopupOpenPtSetButton.Visibility = view.HasPendingPtSet ? Visibility.Visible : Visibility.Collapsed;
        }

        private static Brush GetBadgeDotBrush(X64DbgBadgeKind kind) => kind switch
        {
            X64DbgBadgeKind.Waiting => new SolidColorBrush(Color.FromRgb(120, 120, 120)),
            X64DbgBadgeKind.ConnectedNoTarget => new SolidColorBrush(Color.FromRgb(150, 150, 150)),
            X64DbgBadgeKind.Paused => Brushes.LimeGreen,
            X64DbgBadgeKind.Running => Brushes.Gold,
            X64DbgBadgeKind.Tracing => Brushes.OrangeRed,
            X64DbgBadgeKind.PtSetCapturing => Brushes.OrangeRed,
            X64DbgBadgeKind.PtSetReady => Brushes.White,
            X64DbgBadgeKind.Toast => Brushes.Silver,
            X64DbgBadgeKind.ToastError => Brushes.IndianRed,
            _ => new SolidColorBrush(Color.FromRgb(120, 120, 120))
        };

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
                string fileName = Path.GetFileName(sfd.FileName);
                Stats.Content = $"Exported trace to {fileName}";
                ShowStatusToast(SmartCopyFormatter.FormatShortToastPreview("exported: ", fileName, 44));
            }
            catch (Exception ex)
            {
                ShowStatusToast("export failed", isError: true);
                new MessageDialog($"Failed to export trace:\n{ex.Message}").ShowDialog();
            }
        }
    }
}
