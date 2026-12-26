using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using TraceViewer.Core;
using TraceViewer.Core.Analysis;
using TraceViewer.UserControls;
using TraceViewer.UserWindows;

namespace TraceViewer
{
    public partial class MainWindow : Window
    {
        public void UpdateWindowTitle()
        {
            string baseTitle = original_title;
            if (!string.IsNullOrEmpty(_current_project_path))
                baseTitle += "  -  " + _current_project_path;
            else if (OpenTraces.Count > 0)
                baseTitle += "  -  UNSAVED WORK";

            if (ActiveTrace != null)
                baseTitle += $"  [{ActiveTrace.DisplayName}]";

            SetTitle(baseTitle, false);
        }

        public void SaveActiveTraceUiState()
        {
            if (ActiveTrace == null) return;

            ActiveTrace.ScrollTopIndex = CurrentTopIndex;
            ActiveTrace.Notes = NotesContent.Text ?? "";
            ActiveTrace.HiddenRows = new HashSet<int>(WPF_TraceRow.hiddenRows);
            ActiveTrace.DeObHiddenRows = new HashSet<int>(DeObfus.deObHiddenRows);
            ActiveTrace.FoldedHiddenRows = new HashSet<int>(ConstantFolder.FoldedHiddenRows);
            ActiveTrace.FoldedAddedComments = new Dictionary<int, string>(ConstantFolder.AddedComments);
            ActiveTrace.AnalyzerBlockIds = new List<int>(Analyzer.BlockIDs);
            ActiveTrace.AnalysisState = AdvancedAnalysisState.ActiveState;

            ActiveTrace.StackAlignmentBase = WPF_TraceRow.stack_alignment_base;
            ActiveTrace.StackAlignment = WPF_TraceRow.stack_alignment;
            ActiveTrace.HeapAlignmentBase = WPF_TraceRow.heap_alignment_base;
            ActiveTrace.HeapAlignment = WPF_TraceRow.heap_alignment;

            var bmList = new List<int>(BookmarkViewItems.Count);
            foreach (var bm in BookmarkViewItems)
                bmList.Add(bm.RowId);
            ActiveTrace.Bookmarks = bmList;
            ActiveTrace.BookmarkSet = new HashSet<int>(bmList);

            if (DumpulatorViewControl != null)
            {
                ActiveTrace.DumpulatorScript = DumpulatorViewControl.GetScriptCode();
                string? dumpPath = DumpulatorViewControl.CurrentDumpFilePath;
                if (string.IsNullOrWhiteSpace(dumpPath))
                {
                    string txtPath = DumpulatorViewControl.GetDumpPath();
                    if (!string.IsNullOrWhiteSpace(txtPath) && File.Exists(txtPath))
                        dumpPath = txtPath;
                }
                ActiveTrace.DumpFilePath = dumpPath;
                ActiveTrace.DumpFileName = DumpulatorViewControl.DumpOriginalFileName;
            }

            ActiveTrace.IsActive = false;
        }

        public void SwitchToTrace(TraceDocument? target)
        {
            if (ActiveTrace == target && target != null)
                return;

            SaveActiveTraceUiState();

            if (target == null)
            {
                ActiveTrace = null;
                InstructionViewItems.Clear();
                RegisterViewItems.Clear();
                BookmarkViewItems.Clear();
                BlocksHandler.Clear(this);
                NotesContent.Text = "";
                StackView.Document.Blocks.Clear();
                HeapView.Document.Blocks.Clear();
                Stats.Content = "";
                WPF_TraceRow.hiddenRows.Clear();
                WPF_TraceRow.stack_alignment = 8;
                WPF_TraceRow.stack_alignment_base = 0;
                WPF_TraceRow.heap_alignment = 8;
                WPF_TraceRow.heap_alignment_base = 0;
                DeObfus.deObHiddenRows.Clear();
                ConstantFolder.FoldedHiddenRows.Clear();
                ConstantFolder.AddedComments.Clear();
                Analyzer.BlockIDs.Clear();
                AdvancedAnalysisState.ActiveState = new AdvancedAnalysisState();
                BackwardSlicer.ClearSlice();
                ForwardTaintAnalyzer.ClearTaint();
                MemoryHandler.Clear();
                GraphHandler.Clear();
                GraphViewClear();
                TraceHandler.Clear();
                DumpulatorViewControl?.ResetState();
                DevirtualizerViewControl?.ResetState();
                DiffViewControl?.ResetState();

                if (TraceScrollBar != null)
                {
                    TraceScrollBar.Maximum = 0;
                    TraceScrollBar.Value = 0;
                }
                TraceMiniTimeline?.SetSource(null, null, 0, 1);
                CurrentTopIndex = 0;
                CurrentHoveredRow = null;
                CurrentHoveredTraceRowId = -1;

                UpdateWindowTitle();
                return;
            }

            ActiveTrace = target;
            target.IsActive = true;

            TraceHandler.EnsureMnemonicsLoaded();
            TraceHandler.window = this;
            TraceHandler.Trace = target.TraceData;
            TraceHandler.load_count = target.TraceData.Trace.Count < 40 ? target.TraceData.Trace.Count : 40;

            MemoryHandler.ActiveState = target.MemoryState;
            GraphHandler.ActiveState = target.GraphState;
            GraphHandler.ActiveState.IsRenderedInUi = false;

            WPF_TraceRow.hiddenRows = new HashSet<int>(target.HiddenRows);
            DeObfus.deObHiddenRows = new HashSet<int>(target.DeObHiddenRows);
            ConstantFolder.FoldedHiddenRows = new HashSet<int>(target.FoldedHiddenRows);
            ConstantFolder.AddedComments = new Dictionary<int, string>(target.FoldedAddedComments);
            Analyzer.BlockIDs = new List<int>(target.AnalyzerBlockIds);
            AdvancedAnalysisState.ActiveState = target.AnalysisState;
            BackwardSlicer.ClearSlice();
            ForwardTaintAnalyzer.ClearTaint();

            WPF_TraceRow.stack_alignment_base = target.StackAlignmentBase;
            WPF_TraceRow.stack_alignment = target.StackAlignment > 0 ? target.StackAlignment : 8;
            WPF_TraceRow.heap_alignment_base = target.HeapAlignmentBase;
            WPF_TraceRow.heap_alignment = target.HeapAlignment > 0 ? target.HeapAlignment : 8;

            NotesContent.Text = target.Notes ?? "";

            BookmarkViewItems.Clear();
            target.BookmarkSet.Clear();
            var traceRows = target.TraceData.Trace;
            foreach (int bmId in target.Bookmarks)
            {
                if (bmId >= 0 && bmId < traceRows.Count && target.BookmarkSet.Add(bmId))
                {
                    var r = traceRows[bmId];
                    BookmarkViewItems.Add(new BookmarkItem(bmId, r.Ip, r.Disasm ?? "", r.comments ?? ""));
                }
            }

            TraceHandler.InitializeRegisterRows(this);

            CurrentHoveredRow = null;
            CurrentHoveredTraceRowId = -1;
            StackView.Document.Blocks.Clear();
            HeapView.Document.Blocks.Clear();

            Stats.Content = $"IDs: {traceRows.Count}  -  Unique Addresses: {target.GraphState.UniqueIPAccesses?.Count ?? 0}";
            InitTraceView();
            if (target.ScrollTopIndex > 0)
                ScrollTo(target.ScrollTopIndex);
            TraceMiniTimeline?.SetSource(target.TraceData, target.BookmarkSet, CurrentTopIndex, Math.Max(1, InstructionViewItems.Count));

            if (InstructionViewItems.Count > 0)
                InstructionViewItems[0].OnHover(null, null);

            if (DumpulatorViewControl != null)
            {
                DumpulatorViewControl.ResetState();
                DumpulatorViewControl.LoadProjectState(target.DumpulatorScript, target.DumpFilePath, target.DumpFileName);
                DumpulatorViewControl.UpdateTraceContextDisplay();
            }

            DevirtualizerViewControl?.SyncWithLoadedTrace();
            DiffViewControl?.SyncLoadedTraces(OpenTraces, target);

            if (BlocksView.Visibility == Visibility.Visible)
                BlocksHandler.FillBlocks();
            else
                target.BlocksDirty = true;

            if (GraphView.Visibility == Visibility.Visible)
                GraphHandler.RenderActiveGraphIfNeeded(this);
            else
                GraphViewClear();

            UpdateWindowTitle();
        }

        public async Task OpenTraceInNewTabAsync(string filePath)
        {
            if (_isLoadingTraceOrProject) return;
            _isLoadingTraceOrProject = true;
            string name = Path.GetFileName(filePath);
            Stats.Content = $"Loading {name}...";

            try
            {
                var doc = await Task.Run(() =>
                {
                    TraceHandler.EnsureMnemonicsLoaded();
                    var trace = TraceLoader.OpenX64dbgTrace(filePath);
                    if (trace.Trace.Count == 0)
                        return null;

                    var memState = TraceMemoryState.Compose(trace);
                    var graphState = TraceGraphState.BuildFromTrace(trace);

                    return new TraceDocument
                    {
                        DisplayName = TraceDocument.DeriveDisplayName(filePath),
                        FilePath = filePath,
                        TraceData = trace,
                        MemoryState = memState,
                        GraphState = graphState,
                        BlocksDirty = true
                    };
                });

                if (doc == null)
                {
                    Stats.Content = "";
                    var msg = new MessageDialog($"Trace '{name}' was empty.");
                    msg.ShowDialog();
                    return;
                }

                OpenTraces.Add(doc);
                SwitchToTrace(doc);
            }
            catch (Exception ex)
            {
                Stats.Content = "";
                var msg = new MessageDialog($"Failed to open trace '{name}':\r\n{ex.Message}");
                msg.ShowDialog();
            }
            finally
            {
                _isLoadingTraceOrProject = false;
            }
        }

        public void CloseTraceTab(TraceDocument doc)
        {
            int idx = OpenTraces.IndexOf(doc);
            if (idx < 0) return;

            bool wasActive = ActiveTrace == doc;
            if (wasActive)
                SaveActiveTraceUiState();

            OpenTraces.RemoveAt(idx);

            if (wasActive)
            {
                if (OpenTraces.Count > 0)
                {
                    int nextIdx = Math.Clamp(idx, 0, OpenTraces.Count - 1);
                    ActiveTrace = null; // Avoid saving removed doc again inside SwitchToTrace
                    SwitchToTrace(OpenTraces[nextIdx]);
                }
                else
                {
                    ActiveTrace = null;
                    SwitchToTrace(null);
                }
            }
            else
            {
                DiffViewControl?.SyncLoadedTraces(OpenTraces, ActiveTrace);
                UpdateWindowTitle();
            }

            // Release references held by closed trace document
            doc.TraceData.Trace.Clear();
            doc.TraceData.RegisterStore = null;
            doc.MemoryState.Clear();
            doc.GraphState.Clear();

            GC.Collect(1, GCCollectionMode.Optimized);
        }

        public void CycleTraceTab(int direction)
        {
            if (OpenTraces.Count <= 1 || ActiveTrace == null) return;
            int idx = OpenTraces.IndexOf(ActiveTrace);
            if (idx < 0) return;
            int nextIdx = (idx + direction + OpenTraces.Count) % OpenTraces.Count;
            SwitchToTrace(OpenTraces[nextIdx]);
        }

        private void TraceTab_MouseDown(object sender, MouseButtonEventArgs e)
        {
            if (sender is FrameworkElement fe && fe.DataContext is TraceDocument doc)
            {
                if (e.ChangedButton == MouseButton.Middle)
                {
                    CloseTraceTab(doc);
                    e.Handled = true;
                }
                else if (e.ChangedButton == MouseButton.Left)
                {
                    SwitchToTrace(doc);
                    e.Handled = true;
                }
            }
        }

        private void TraceTabCloseButton_Click(object sender, RoutedEventArgs e)
        {
            if (sender is FrameworkElement fe && fe.DataContext is TraceDocument doc)
            {
                CloseTraceTab(doc);
                e.Handled = true;
            }
        }

        private async void AddTraceTabButton_Click(object sender, RoutedEventArgs e)
        {
            var openFileDialog = new OpenFileDialog
            {
                Filter = "Trace Files (*.trace64)|*.trace64",
                FilterIndex = 1,
                Multiselect = true
            };

            if (openFileDialog.ShowDialog() == true)
            {
                foreach (string file in openFileDialog.FileNames)
                {
                    await OpenTraceInNewTabAsync(file);
                }
            }
        }

        private void TraceTabRename_Click(object sender, RoutedEventArgs e)
        {
            if (sender is MenuItem mi && mi.DataContext is TraceDocument doc)
            {
                var input = new InputDialog("Enter tab name:", doc.DisplayName);
                input.ShowDialog();
                if (input.IsSuccess)
                {
                    string chosen = input.GetResult();
                    if (!string.IsNullOrWhiteSpace(chosen))
                    {
                        doc.DisplayName = chosen;
                        DiffViewControl?.SyncLoadedTraces(OpenTraces, ActiveTrace);
                        if (doc == ActiveTrace)
                            UpdateWindowTitle();
                    }
                }
            }
        }

        private void TraceTabCloseMenu_Click(object sender, RoutedEventArgs e)
        {
            if (sender is MenuItem mi && mi.DataContext is TraceDocument doc)
                CloseTraceTab(doc);
        }

        private void TraceTabCloseOthers_Click(object sender, RoutedEventArgs e)
        {
            if (sender is MenuItem mi && mi.DataContext is TraceDocument keep)
            {
                var toClose = OpenTraces.Where(t => t != keep).ToList();
                SwitchToTrace(keep);
                foreach (var doc in toClose)
                    CloseTraceTab(doc);
            }
        }
    }
}
