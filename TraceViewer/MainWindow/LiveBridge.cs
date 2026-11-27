using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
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
        private volatile bool _liveBatchDirty;
        private bool _followLiveTail = true;
        private bool _followX64DbgRip = false;
        private DebugStateInfo? _lastX64DbgState;

        public bool IsX64DbgConnected => _bridgeServer?.IsConnected == true;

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
            _bridgeServer.TraceBatchReceived += Bridge_TraceBatchReceived;
            _bridgeServer.TraceAnnotationReceived += Bridge_TraceAnnotationReceived;
            _bridgeServer.TraceEnded += Bridge_TraceEnded;
            _bridgeServer.StatusMessageReceived += Bridge_StatusMessageReceived;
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
                _bridgeServer.TraceBatchReceived -= Bridge_TraceBatchReceived;
                _bridgeServer.TraceAnnotationReceived -= Bridge_TraceAnnotationReceived;
                _bridgeServer.TraceEnded -= Bridge_TraceEnded;
                _bridgeServer.StatusMessageReceived -= Bridge_StatusMessageReceived;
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

            Dispatcher.BeginInvoke(() =>
            {
                UpdateX64DbgStatusUi();
            });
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
            Dispatcher.BeginInvoke(() =>
            {
                UpdateX64DbgStatusUi();
                if (_followX64DbgRip && !state.IsTracing && !state.IsRunning && state.Rip != 0 && ActiveTrace != null)
                {
                    JumpToIpInActiveTrace(state.Rip);
                }
            });
        }

        private void Bridge_TraceStarted(TraceStartInfo info)
        {
            Dispatcher.BeginInvoke(() =>
            {
                _activeLiveSession?.Dispose();
                var session = LiveTraceSession.Create(info);
                _activeLiveSession = session;
                _liveBatchDirty = false;

                OpenTraces.Add(session.Document);
                SwitchToTrace(session.Document);
                DisasmViewButton_MouseDown(null, null);

                Stats.Content = $"LIVE TRACE STARTED: {session.BaseTargetName} @ 0x{info.StartRip:X}...";
                _liveUiTimer?.Start();
                UpdateX64DbgStatusUi();
            });
        }

        private void Bridge_TraceBatchReceived(uint sessionId, List<LiveTraceRowPacket> rows)
        {
            var session = _activeLiveSession;
            if (session == null || session.SessionId != sessionId)
                return;

            session.IngestBatch(rows);
            _liveBatchDirty = true;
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

                    session.Document.DisplayName = $"{session.BaseTargetName} ({end.TotalRows:N0})";
                    if (ActiveTrace == session.Document)
                    {
                        GraphHandler.ActiveState = graph;
                        MemoryHandler.ActiveState = session.Document.MemoryState;
                        SyncLiveTraceView(forceScrollTail: _followLiveTail);
                        Stats.Content = $"IDs: {end.TotalRows}  -  Unique Addresses: {graph.UniqueIPAccesses?.Count ?? 0}  (Live: {end.ElapsedMs} ms, Skipped APIs: {end.SkippedApiCalls}, {end.Reason})";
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

        private void LiveUiTimer_Tick(object? sender, EventArgs e)
        {
            if (!_liveBatchDirty) return;
            _liveBatchDirty = false;

            var session = _activeLiveSession;
            if (session == null || ActiveTrace != session.Document)
                return;

            SyncLiveTraceView(forceScrollTail: _followLiveTail);
            Stats.Content = $"LIVE STREAM: {session.RowCount:N0} rows (Skipped APIs: {session.SkippedApiCalls:N0})";
        }

        private void SyncLiveTraceView(bool forceScrollTail)
        {
            if (TraceHandler.Trace == null) return;

            int total = TraceHandler.Trace.Trace.Count;
            if (total == 0) return;

            int targetVisible = Math.Min(40, total);
            TraceHandler.load_count = targetVisible;

            if (InstructionViewItems.Count < targetVisible)
            {
                InitTraceView();
            }

            int visibleCount = InstructionViewItems.Count;
            if (visibleCount == 0) return;

            int maxTop = Math.Max(0, total - visibleCount);
            if (TraceScrollBar != null)
            {
                TraceScrollBar.Maximum = maxTop;
                TraceScrollBar.ViewportSize = visibleCount;
                TraceScrollBar.LargeChange = Math.Max(1, visibleCount / 2);
            }

            if (forceScrollTail)
                ScrollTo(maxTop);
            else
                ScrollTo(CurrentTopIndex);
        }

        private void JumpToIpInActiveTrace(ulong rip)
        {
            if (ActiveTrace == null) return;
            var rows = ActiveTrace.TraceData.Trace;
            int foundIdx = -1;
            if (ActiveTrace.GraphState.UniqueIpMap != null &&
                ActiveTrace.GraphState.UniqueIpMap.TryGetValue(rip, out var ids) &&
                ids.Count > 0)
            {
                foundIdx = ids[0];
            }
            else
            {
                for (int i = rows.Count - 1; i >= 0; i--)
                {
                    if (rows[i].Ip == rip)
                    {
                        foundIdx = i;
                        break;
                    }
                }
            }

            if (foundIdx >= 0)
                ScrollTo(foundIdx);
        }

        private void UpdateX64DbgStatusUi()
        {
            if (X64DbgStatusDot == null || X64DbgStatusText == null || X64DbgQuickButton == null)
                return;

            if (!IsX64DbgConnected)
            {
                X64DbgStatusDot.Fill = new SolidColorBrush(Color.FromRgb(120, 120, 120));
                X64DbgStatusText.Text = "x64dbg: disconnected";
                X64DbgQuickButton.Content = "TRACE";
                X64DbgQuickButton.IsEnabled = false;
                X64DbgQuickButton.Opacity = 0.45;
                return;
            }

            X64DbgQuickButton.IsEnabled = true;
            X64DbgQuickButton.Opacity = 1.0;

            bool tracing = (_activeLiveSession != null && !_activeLiveSession.IsFinished) ||
                           (_lastX64DbgState?.IsTracing == true);
            if (tracing)
            {
                X64DbgStatusDot.Fill = Brushes.OrangeRed;
                int rows = _activeLiveSession?.RowCount ?? 0;
                X64DbgStatusText.Text = $"LIVE: {rows:N0} rows";
                X64DbgQuickButton.Content = "STOP";
                return;
            }

            if (_lastX64DbgState is { IsDebugging: true } st)
            {
                X64DbgStatusDot.Fill = st.IsRunning ? Brushes.Gold : Brushes.LimeGreen;
                string mod = string.IsNullOrWhiteSpace(st.ModuleName) ? "pid:" + st.Pid : st.ModuleName;
                X64DbgStatusText.Text = st.IsRunning
                    ? $"x64dbg: {mod} (running)"
                    : $"x64dbg: {mod} @ 0x{st.Rip:X}";
                X64DbgQuickButton.Content = "TRACE";
            }
            else
            {
                X64DbgStatusDot.Fill = Brushes.LimeGreen;
                X64DbgStatusText.Text = "x64dbg: connected (idle)";
                X64DbgQuickButton.Content = "TRACE";
            }
        }

        private async void X64DbgStartTrace_Click(object sender, RoutedEventArgs e)
        {
            if (!IsX64DbgConnected || _bridgeServer == null)
            {
                new MessageDialog("x64dbg plugin is not connected yet.\nStart x64dbg with TraceViewerPlugin.dp64 loaded and pause your target.").ShowDialog();
                return;
            }

            var dlg = new LiveTraceDialog { Owner = this };
            if (dlg.ShowDialog() == true && dlg.ResultRequest != null)
            {
                await _bridgeServer.StartTraceAsync(dlg.ResultRequest);
            }
        }

        private async void X64DbgStopTrace_Click(object sender, RoutedEventArgs e)
        {
            if (_bridgeServer != null && IsX64DbgConnected)
                await _bridgeServer.StopTraceAsync();
        }

        private void X64DbgQuickButton_Click(object sender, RoutedEventArgs e)
        {
            bool tracing = (_activeLiveSession != null && !_activeLiveSession.IsFinished) ||
                           (_lastX64DbgState?.IsTracing == true);
            if (tracing)
                X64DbgStopTrace_Click(sender, e);
            else
                X64DbgStartTrace_Click(sender, e);
        }

        private async void X64DbgStepInto_Click(object sender, RoutedEventArgs e)
        {
            if (_bridgeServer != null && IsX64DbgConnected)
                await _bridgeServer.StepIntoAsync();
        }

        private async void X64DbgStepOver_Click(object sender, RoutedEventArgs e)
        {
            if (_bridgeServer != null && IsX64DbgConnected)
                await _bridgeServer.StepOverAsync();
        }

        private async void X64DbgRun_Click(object sender, RoutedEventArgs e)
        {
            if (_bridgeServer != null && IsX64DbgConnected)
                await _bridgeServer.RunAsync();
        }

        private async void X64DbgPause_Click(object sender, RoutedEventArgs e)
        {
            if (_bridgeServer != null && IsX64DbgConnected)
                await _bridgeServer.PauseAsync();
        }

        private void X64DbgFollowTail_Click(object sender, RoutedEventArgs e)
        {
            _followLiveTail = !_followLiveTail;
            if (sender is MenuItem mi)
                mi.Header = _followLiveTail ? "[x] Follow Live Trace Tail" : "[ ] Follow Live Trace Tail";
        }

        private void X64DbgFollowRip_Click(object sender, RoutedEventArgs e)
        {
            _followX64DbgRip = !_followX64DbgRip;
            if (sender is MenuItem mi)
                mi.Header = _followX64DbgRip ? "[x] Follow x64dbg RIP" : "[ ] Follow x64dbg RIP";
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

        public async void JumpToAddressInX64Dbg(ulong address)
        {
            if (_bridgeServer != null && IsX64DbgConnected)
                await _bridgeServer.JumpDisasmAsync(address);
        }

        public async void ToggleBreakpointInX64Dbg(ulong address)
        {
            if (_bridgeServer != null && IsX64DbgConnected)
                await _bridgeServer.ToggleBreakpointAsync(address);
        }

        public async void SyncCommentToX64Dbg(ulong address, string comment)
        {
            if (_bridgeServer != null && IsX64DbgConnected)
                await _bridgeServer.SetCommentAsync(address, comment);
        }
    }
}
