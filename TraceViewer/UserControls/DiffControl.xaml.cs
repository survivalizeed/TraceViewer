using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;
using TraceViewer.Core;
using TraceViewer.Core.Bridge;
using TraceViewer.Core.Diff;

namespace TraceViewer.UserControls
{
    public partial class DiffControl : UserControl
    {
        public sealed class DiffTraceChoice
        {
            public string DisplayName { get; }
            public TraceData Trace { get; }
            public TraceDocument? Document { get; }
            public bool IsExternal { get; }

            public DiffTraceChoice(string displayName, TraceData trace, TraceDocument? document = null, bool isExternal = false)
            {
                DisplayName = displayName;
                Trace = trace;
                Document = document;
                IsExternal = isExternal;
            }
        }

        private static readonly SolidColorBrush BrushBranchHighlight = new(Color.FromRgb(0x2A, 0x2A, 0x2A));
        private static readonly SolidColorBrush BrushDimText = new(Color.FromRgb(0x88, 0x88, 0x88));

        private TraceData? _traceA;
        private TraceData? _traceB;
        private DiffTraceChoice? _externalTraceB;
        private BranchDiffReport? _report;
        private BranchDivergence? _selectedBranch;
        private PtSetDocument? _ptSetDoc;
        private PtSetDiffReport? _ptSetReport;
        private bool _isPtSetMode;
        private bool _isUpdatingCombos;
        private bool _includeValueDiffs;

        static DiffControl()
        {
            BrushBranchHighlight.Freeze();
            BrushDimText.Freeze();
        }

        public DiffControl()
        {
            InitializeComponent();
        }

        public void SyncLoadedTraces(IReadOnlyList<TraceDocument> openTraces, TraceDocument? activeTrace)
        {
            _isUpdatingCombos = true;
            try
            {
                var choicesA = new List<DiffTraceChoice>(openTraces.Count);
                foreach (var doc in openTraces)
                {
                    choicesA.Add(new DiffTraceChoice(doc.DisplayName, doc.TraceData, doc));
                }

                var choicesB = new List<DiffTraceChoice>(choicesA);
                if (_externalTraceB != null && choicesB.All(c => !ReferenceEquals(c.Trace, _externalTraceB.Trace)))
                {
                    choicesB.Add(_externalTraceB);
                }

                Cmb_TraceA.ItemsSource = choicesA;
                Cmb_TraceB.ItemsSource = choicesB;

                DiffTraceChoice? selectedA = choicesA.FirstOrDefault(c => ReferenceEquals(c.Trace, _traceA))
                    ?? (activeTrace != null ? choicesA.FirstOrDefault(c => ReferenceEquals(c.Document, activeTrace)) : null)
                    ?? choicesA.FirstOrDefault();

                Cmb_TraceA.SelectedItem = selectedA;
                _traceA = selectedA?.Trace;
                Txt_TraceA_Stats.Text = _traceA != null ? $"({_traceA.Trace.Count:N0} rows)" : "";

                DiffTraceChoice? selectedB = choicesB.FirstOrDefault(c => ReferenceEquals(c.Trace, _traceB));
                if (selectedB == null && choicesB.Count > 1)
                {
                    selectedB = choicesB.FirstOrDefault(c => !ReferenceEquals(c.Trace, _traceA));
                }

                Cmb_TraceB.SelectedItem = selectedB;
                _traceB = selectedB?.Trace;
                Txt_TraceB_Stats.Text = _traceB != null ? $"({_traceB.Trace.Count:N0} rows)" : "";
            }
            finally
            {
                _isUpdatingCombos = false;
            }

            if (_traceA != null && _traceB != null && !ReferenceEquals(_traceA, _traceB))
            {
                if (_report == null || !ReferenceEquals(_report.TraceA, _traceA) || !ReferenceEquals(_report.TraceB, _traceB))
                {
                    LoadAndDiff(_traceA, _traceB);
                }
            }
        }

        public void EnsurePrimaryTrace(TraceData trace)
        {
            if (Application.Current?.MainWindow is MainWindow mw)
            {
                SyncLoadedTraces(mw.OpenTraces, mw.ActiveTrace);
                return;
            }

            if (_traceA != trace)
            {
                _traceA = trace;
                Txt_TraceA_Stats.Text = $"({trace.Trace.Count:N0} rows)";
            }
        }

        public void LoadAndDiff(TraceData traceA, TraceData traceB)
        {
            _traceA = traceA;
            _traceB = traceB;

            if (Application.Current?.MainWindow is MainWindow mw)
            {
                bool bInTabs = mw.OpenTraces.Any(t => ReferenceEquals(t.TraceData, traceB));
                if (!bInTabs)
                {
                    string bName = string.IsNullOrEmpty(traceB.Filename)
                        ? "External Trace"
                        : $"{System.IO.Path.GetFileName(traceB.Filename)} (File)";
                    _externalTraceB = new DiffTraceChoice(bName, traceB, null, isExternal: true);
                }
                else
                {
                    _externalTraceB = null;
                }

                SyncCombosSelectionOnly(mw.OpenTraces, traceA, traceB);
            }

            Txt_TraceA_Stats.Text = $"({traceA.Trace.Count:N0} rows)";
            Txt_TraceB_Stats.Text = $"({traceB.Trace.Count:N0} rows)";

            if (ReferenceEquals(traceA, traceB))
            {
                _report = null;
                _selectedBranch = null;
                List_Branches.ItemsSource = null;
                Placeholder_Empty.Visibility = Visibility.Visible;
                Placeholder_Identical.Visibility = Visibility.Collapsed;
                Txt_Summary.Text = "Select two different traces to compare";
                ClearContextView();
                return;
            }

            Placeholder_Empty.Visibility = Visibility.Collapsed;
            Placeholder_Identical.Visibility = Visibility.Collapsed;

            _report = BranchDivergenceAnalyzer.Analyze(traceA, traceB, _includeValueDiffs);

            if (_includeValueDiffs)
            {
                int branchCount = _report.DivergentBranches.Count - _report.ValueDiffCount;
                string capSuffix = _report.ValueDiffCapped ? "+" : "";
                Txt_Summary.Text = $"{branchCount} branches, {_report.ValueDiffCount}{capSuffix} value diffs  |  {_report.PathSimilarityScore:0.#}% match";
            }
            else
            {
                Txt_Summary.Text = $"{_report.DivergentBranches.Count} divergences  |  {_report.PathSimilarityScore:0.#}% match";
            }

            List_Branches.ItemsSource = _report.DivergentBranches;

            if (_report.DivergentBranches.Count == 0)
            {
                Txt_IdenticalTitle.Text = _includeValueDiffs
                    ? "No branch divergences or value differences found."
                    : "No divergent branches found.";
                Txt_IdenticalSub.Text = _includeValueDiffs
                    ? "Both traces followed the same path with identical register and memory values."
                    : "Both traces followed the same path at all conditional branches.";
                Placeholder_Identical.Visibility = Visibility.Visible;
                ClearContextView();
            }
            else
            {
                List_Branches.SelectedIndex = 0;
            }
        }

        private void Btn_ToggleValueDiff_MouseDown(object sender, MouseButtonEventArgs e)
        {
            _includeValueDiffs = !_includeValueDiffs;
            Txt_ValueDiffToggle.Text = _includeValueDiffs ? "VALUE DIFF: ON" : "VALUE DIFF: OFF";
            if (_includeValueDiffs)
            {
                Btn_ToggleValueDiff.Background = new SolidColorBrush(Color.FromRgb(0x30, 0x30, 0x30));
                Btn_ToggleValueDiff.BorderBrush = Brushes.White;
                Txt_ValueDiffToggle.Foreground = Brushes.White;
            }
            else
            {
                Btn_ToggleValueDiff.ClearValue(Border.BackgroundProperty);
                Btn_ToggleValueDiff.ClearValue(Border.BorderBrushProperty);
                Txt_ValueDiffToggle.Foreground = new SolidColorBrush(Color.FromRgb(0xCC, 0xCC, 0xCC));
            }

            if (_traceA != null && _traceB != null)
            {
                LoadAndDiff(_traceA, _traceB);
            }
        }

        private void SyncCombosSelectionOnly(IReadOnlyList<TraceDocument> openTraces, TraceData traceA, TraceData traceB)
        {
            _isUpdatingCombos = true;
            try
            {
                var choicesA = openTraces.Select(doc => new DiffTraceChoice(doc.DisplayName, doc.TraceData, doc)).ToList();
                var choicesB = new List<DiffTraceChoice>(choicesA);
                if (_externalTraceB != null && choicesB.All(c => !ReferenceEquals(c.Trace, _externalTraceB.Trace)))
                    choicesB.Add(_externalTraceB);

                Cmb_TraceA.ItemsSource = choicesA;
                Cmb_TraceB.ItemsSource = choicesB;
                Cmb_TraceA.SelectedItem = choicesA.FirstOrDefault(c => ReferenceEquals(c.Trace, traceA));
                Cmb_TraceB.SelectedItem = choicesB.FirstOrDefault(c => ReferenceEquals(c.Trace, traceB));
            }
            finally
            {
                _isUpdatingCombos = false;
            }
        }

        private void Cmb_TraceA_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (_isUpdatingCombos) return;
            if (Cmb_TraceA.SelectedItem is DiffTraceChoice choiceA)
            {
                _traceA = choiceA.Trace;
                Txt_TraceA_Stats.Text = $"({_traceA.Trace.Count:N0} rows)";
                if (_traceB != null)
                {
                    LoadAndDiff(_traceA, _traceB);
                }
            }
        }

        private void Cmb_TraceB_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (_isUpdatingCombos) return;
            if (Cmb_TraceB.SelectedItem is DiffTraceChoice choiceB)
            {
                _traceB = choiceB.Trace;
                Txt_TraceB_Stats.Text = $"({_traceB.Trace.Count:N0} rows)";
                if (_traceA != null)
                {
                    LoadAndDiff(_traceA, _traceB);
                }
            }
        }

        private void List_Branches_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (List_Branches.SelectedItem is BranchDivergence branch)
            {
                _selectedBranch = branch;
                UpdateContextView(branch);
            }
        }

        private void UpdateContextView(BranchDivergence branch)
        {
            Txt_DetailBranchTitle.Text = $"#{branch.Index}  {branch.Disasm}  @ 0x{branch.AddressA:X}  (A #{branch.RowIdA} | B #{branch.RowIdB})";

            Items_ContextA.ItemsSource = BuildContextItems(branch.ContextA, BrushBranchHighlight);
            Items_ContextB.ItemsSource = BuildContextItems(branch.ContextB, BrushBranchHighlight);

            var sb = new StringBuilder();

            if (!string.IsNullOrEmpty(branch.ComparisonDisasm))
                sb.AppendLine($"Compare: {branch.ComparisonDisasm}");

            if (!string.IsNullOrEmpty(branch.FlagCause))
                sb.AppendLine($"Flags: {branch.FlagCause}");

            if (!string.IsNullOrEmpty(branch.ReconvergenceSummary))
                sb.AppendLine($"Reconvergence: {branch.ReconvergenceSummary}");

            sb.AppendLine();
            sb.AppendLine(branch.IsValueDiff ? "VALUE DIFFERENCES:" : "REGISTERS:");
            if (branch.DifferingRegsList.Count > 0)
            {
                foreach (var reg in branch.DifferingRegsList)
                    sb.AppendLine($"  {reg}");
            }
            else
            {
                sb.AppendLine(branch.IsValueDiff
                    ? "  No additional register details"
                    : "  No GPR differences (flags-only divergence)");
            }

            Txt_DifferingRegsDetail.Text = sb.ToString().TrimEnd();
        }

        private static List<ContextItemView> BuildContextItems(List<(int RowId, ulong Ip, string Disasm, bool IsBranch)> items, Brush highlightBrush)
        {
            var result = new List<ContextItemView>(items.Count);
            foreach (var item in items)
            {
                result.Add(new ContextItemView
                {
                    RowId = item.RowId,
                    Ip = item.Ip,
                    Disasm = item.Disasm,
                    BackgroundBrush = item.IsBranch ? highlightBrush : Brushes.Transparent,
                    ForegroundBrush = item.IsBranch ? Brushes.White : BrushDimText,
                    FontWeight = item.IsBranch ? FontWeights.Bold : FontWeights.Normal
                });
            }
            return result;
        }

        private void ClearContextView()
        {
            Txt_DetailBranchTitle.Text = "No divergent branches found.";
            Items_ContextA.ItemsSource = null;
            Items_ContextB.ItemsSource = null;
            Txt_DifferingRegsDetail.Text = "All conditional branches took the same path.";
        }

        public void ResetState()
        {
            _traceA = null;
            _traceB = null;
            _externalTraceB = null;
            _report = null;
            _selectedBranch = null;

            _isUpdatingCombos = true;
            try
            {
                Cmb_TraceA.ItemsSource = null;
                Cmb_TraceB.ItemsSource = null;
            }
            finally
            {
                _isUpdatingCombos = false;
            }

            Txt_TraceA_Stats.Text = "";
            Txt_TraceB_Stats.Text = "";
            Txt_Summary.Text = "";

            List_Branches.ItemsSource = null;
            Placeholder_Empty.Visibility = Visibility.Visible;
            Placeholder_Identical.Visibility = Visibility.Collapsed;

            Txt_DetailBranchTitle.Text = "Select a divergent branch from the list.";
            Items_ContextA.ItemsSource = null;
            Items_ContextB.ItemsSource = null;
            Txt_DifferingRegsDetail.Text = "Select a branch to inspect register and flag differences.";
        }

        private void List_Branches_MouseDoubleClick(object sender, MouseButtonEventArgs e)
        {
            JumpToSelectedInDisasm();
        }

        private void Btn_JumpDisasm_MouseDown(object sender, MouseButtonEventArgs e)
        {
            JumpToSelectedInDisasm();
        }

        public void JumpToSelectedInDisasm()
        {
            if (_selectedBranch == null) return;

            if (Application.Current.MainWindow is MainWindow window)
            {
                if (_traceA != null && !ReferenceEquals(window.ActiveTrace?.TraceData, _traceA))
                {
                    var matchingTab = window.OpenTraces.FirstOrDefault(t => ReferenceEquals(t.TraceData, _traceA));
                    if (matchingTab != null)
                        window.SwitchToTrace(matchingTab);
                }
                window.DisasmViewButton_MouseDown(null, null);
                window.ScrollTo(_selectedBranch.RowIdA);
            }
        }

        public void JumpToFirstDivergence()
        {
            if (_report != null && _report.DivergentBranches.Count > 0)
            {
                List_Branches.SelectedIndex = 0;
                List_Branches.ScrollIntoView(List_Branches.SelectedItem);
            }
        }

        public void JumpToNextDifference()
        {
            if (_report != null && _report.DivergentBranches.Count > 0)
            {
                int nextIndex = List_Branches.SelectedIndex + 1;
                if (nextIndex < _report.DivergentBranches.Count)
                {
                    List_Branches.SelectedIndex = nextIndex;
                    List_Branches.ScrollIntoView(List_Branches.SelectedItem);
                }
            }
        }

        public void JumpToPrevDifference()
        {
            if (_report != null && _report.DivergentBranches.Count > 0)
            {
                int prevIndex = List_Branches.SelectedIndex - 1;
                if (prevIndex >= 0)
                {
                    List_Branches.SelectedIndex = prevIndex;
                    List_Branches.ScrollIntoView(List_Branches.SelectedItem);
                }
            }
        }

        public void RunDifferentialSliceOnSelected()
        {
            ExecuteDifferentialSlice();
        }

        private void Btn_DiffSlice_MouseDown(object sender, MouseButtonEventArgs e)
        {
            ExecuteDifferentialSlice();
        }

        public void ExecuteDifferentialSlice()
        {
            if (_traceA == null || _traceB == null || _selectedBranch == null)
            {
                MessageBox.Show("Select a divergent branch first.", "Differential Slice", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            Txt_DifferingRegsDetail.Text = "Computing differential backward slice...";

            string? targetReg = string.IsNullOrEmpty(_selectedBranch.PrimaryDiffReg) ? null : _selectedBranch.PrimaryDiffReg;
            var sliceRes = DifferentialSlicer.Run(_traceA, _selectedBranch.RowIdA, _traceB, _selectedBranch.RowIdB, targetReg);

            if (sliceRes.Success)
            {
                var sb = new StringBuilder();
                sb.AppendLine("DIFFERENTIAL SLICE:");
                sb.AppendLine(sliceRes.RootCauseDescription);
                sb.AppendLine();

                if (sliceRes.UniqueSliceRowsA.Count > 0)
                {
                    sb.AppendLine("Trace A causal chain:");
                    foreach (var r in sliceRes.UniqueSliceRowsA.Take(8))
                        sb.AppendLine($"  #{r.Id} 0x{r.Ip:X}: {r.Disasm}");
                }

                if (sliceRes.UniqueSliceRowsB.Count > 0)
                {
                    sb.AppendLine("Trace B causal chain:");
                    foreach (var r in sliceRes.UniqueSliceRowsB.Take(8))
                        sb.AppendLine($"  #{r.Id} 0x{r.Ip:X}: {r.Disasm}");
                }

                Txt_DifferingRegsDetail.Text = sb.ToString().TrimEnd();
            }
            else
            {
                Txt_DifferingRegsDetail.Text = "No direct dependencies could be isolated.";
            }
        }

        public void LoadPtSetFile(string filePath)
        {
            var doc = PtSetDocument.Load(filePath);
            _ptSetDoc = doc;
            _isPtSetMode = true;
            Panel_PtSetControls.Visibility = Visibility.Visible;
            Header_Branches.Visibility = Visibility.Collapsed;
            List_Branches.Visibility = Visibility.Collapsed;
            Placeholder_Empty.Visibility = Visibility.Collapsed;
            Header_PtSet.Visibility = Visibility.Visible;
            List_PtSet.Visibility = Visibility.Visible;
            Btn_JumpDisasm.Visibility = Visibility.Collapsed;
            Btn_DiffSlice.Visibility = Visibility.Collapsed;
            RunPtSetDiff();
        }

        private void ExitPtSetMode()
        {
            _isPtSetMode = false;
            Panel_PtSetControls.Visibility = Visibility.Collapsed;
            Header_PtSet.Visibility = Visibility.Collapsed;
            List_PtSet.Visibility = Visibility.Collapsed;
            Header_Branches.Visibility = Visibility.Visible;
            List_Branches.Visibility = Visibility.Visible;
            Btn_JumpDisasm.Visibility = Visibility.Visible;
            Btn_DiffSlice.Visibility = Visibility.Visible;
            Placeholder_Identical.Visibility = Visibility.Collapsed;
            if (_report == null)
                Placeholder_Empty.Visibility = Visibility.Visible;
            else
                Placeholder_Identical.Visibility = _report.DivergentBranches.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }

        private void RunPtSetDiff()
        {
            if (!_isPtSetMode || _ptSetDoc == null)
                return;

            double minC = Cmb_PtMinConsistency.SelectedIndex switch
            {
                1 => 0.90,
                2 => 0.80,
                3 => 0.70,
                _ => 1.00
            };

            _ptSetReport = PtSetDiffAnalyzer.Analyze(_ptSetDoc, minC);
            var filtered = Cmb_PtFilterMode.SelectedIndex switch
            {
                1 => _ptSetReport.Items.Where(i => i.Kind == PtSetDiffKind.Flip).ToList(),
                2 => _ptSetReport.Items.Where(i => i.Kind == PtSetDiffKind.OnlyA).ToList(),
                3 => _ptSetReport.Items.Where(i => i.Kind == PtSetDiffKind.OnlyB).ToList(),
                4 => _ptSetReport.Items.Where(i => i.Kind == PtSetDiffKind.CountDiff).ToList(),
                _ => _ptSetReport.Items
            };

            List_PtSet.ItemsSource = filtered;
            Placeholder_Identical.Visibility = filtered.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            if (filtered.Count == 0)
            {
                Txt_IdenticalTitle.Text = "No reproducible differences found.";
                Txt_IdenticalSub.Text = "Try lowering MIN consistency (e.g. 90% or 80%) or changing SHOW filter.";
            }

            Txt_Summary.Text = $"A:{_ptSetReport.TotalSamplesA}  B:{_ptSetReport.TotalSamplesB}  |  " +
                               $"{_ptSetReport.FlipCount} flips  {_ptSetReport.OnlyACount} onlyA  {_ptSetReport.OnlyBCount} onlyB  {_ptSetReport.CountDiffCount} count  |  " +
                               $"{_ptSetReport.NoiseFilteredCount:N0} noise filtered";
            Txt_DetailBranchTitle.Text = System.IO.Path.GetFileName(_ptSetDoc.FilePath);
            Items_ContextA.ItemsSource = null;
            Items_ContextB.ItemsSource = null;
            Txt_DifferingRegsDetail.Text = filtered.Count > 0
                ? "Select a row to inspect sample consistency."
                : "No rows matched the current filter.";
        }

        private void Btn_LoadPtSet_MouseDown(object sender, MouseButtonEventArgs e)
        {
            var ofd = new OpenFileDialog
            {
                Filter = "Branch Set Files (*.ptset)|*.ptset|All files (*.*)|*.*",
                Title = "Open Multi-Sample Branch Set (.ptset)"
            };
            if (ofd.ShowDialog() == true)
            {
                try
                {
                    LoadPtSetFile(ofd.FileName);
                }
                catch (Exception ex)
                {
                    MessageBox.Show($"Failed to load .ptset: {ex.Message}", "PT Set Diff Error", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            }
        }

        private void Btn_ExitPtSet_MouseDown(object sender, MouseButtonEventArgs e)
        {
            Btn_StopFlip.Visibility = Visibility.Collapsed;
            ExitPtSetMode();
        }

        private void Btn_FlipTest_MouseDown(object sender, MouseButtonEventArgs e)
        {
            if (!_isPtSetMode || _ptSetReport == null)
                return;

            var mw = Application.Current?.MainWindow as MainWindow;
            var preview = PtSetDiffAnalyzer.SelectFlipRunEntries(_ptSetReport, forceTargetA: false, X64DbgCmdClient.MaxFlipEntries);
            if (preview.Entries.Count == 0)
            {
                string msg = preview.TotalFlips == 0
                    ? "No FLIPS found at the current MIN consistency threshold."
                    : $"No checked conditional-jump FLIPS ({preview.SkippedUnchecked} unchecked, {preview.SkippedNonConditional} non-conditional, {preview.SkippedInvalidModule} unresolved).";
                if (mw != null)
                {
                    mw.Stats.Content = msg;
                    mw.ShowStatusToast(SmartCopyFormatter.FormatShortToastPreview("flip test: ", msg, 54));
                }
                return;
            }

            var notes = new List<string>();
            if (preview.SkippedUnchecked > 0)
                notes.Add($"Unchecked excluded: {preview.SkippedUnchecked}");
            if (preview.SkippedNonConditional > 0)
                notes.Add($"Non-conditional skipped: {preview.SkippedNonConditional}");
            if (preview.SkippedInvalidModule > 0)
                notes.Add($"Unresolved modules skipped: {preview.SkippedInvalidModule}");
            if (preview.TruncatedCount > 0)
                notes.Add($"Capped at {X64DbgCmdClient.MaxFlipEntries} ({preview.TruncatedCount} omitted)");
            notes.Add("Redirects RIP once per jump and resumes automatically (log only).");

            var dlg = new FlipTestDialog(
                $"Ready to test {preview.Entries.Count} checked conditional-jump FLIP(s) in x64dbg.",
                string.Join("  |  ", notes));
            dlg.ShowDialog();
            if (!dlg.Confirmed)
                return;

            var sel = PtSetDiffAnalyzer.SelectFlipRunEntries(_ptSetReport, dlg.ForceTargetA, X64DbgCmdClient.MaxFlipEntries);
            if (sel.Entries.Count == 0)
            {
                if (mw != null)
                    mw.ShowStatusToast("flip test: no valid target entries", isError: true);
                return;
            }

            var targets = sel.Entries
                .Select(x => new FlipTargetEntry(x.SrcModule, x.SrcRva, x.DstModule, x.DstRva))
                .ToList();

            bool ok = X64DbgCmdClient.TryStartFlipRun(targets, dlg.SweepMode, dlg.ForceTargetA, out var res);
            if (mw == null)
                return;

            if (!ok)
            {
                string err = string.IsNullOrWhiteSpace(X64DbgCmdClient.LastError) ? "pipe not connected" : X64DbgCmdClient.LastError;
                mw.Stats.Content = $"Flip Test failed: {err}";
                mw.ShowStatusToast(SmartCopyFormatter.FormatShortToastPreview("flip test failed: ", err, 48), isError: true);
                return;
            }

            Btn_StopFlip.Visibility = Visibility.Visible;
            string modeLabel = dlg.SweepMode ? "sweep" : "next-run";
            string dirLabel = dlg.ForceTargetA ? "->A" : "->B";
            string summary = dlg.SweepMode
                ? $"Flip {modeLabel} ({dirLabel}) started: {res.ArmedCount} run(s)."
                : $"Flip {modeLabel} ({dirLabel}) armed: {res.ArmedCount}/{targets.Count} (skipped={res.SkippedCount}, failed={res.FailedCount}).";
            mw.Stats.Content = summary;
            mw.ShowStatusToast(SmartCopyFormatter.FormatShortToastPreview("flip: ", summary, 52));
        }

        private void Btn_StopFlip_MouseDown(object sender, MouseButtonEventArgs e)
        {
            var mw = Application.Current?.MainWindow as MainWindow;
            bool ok = X64DbgCmdClient.TryStopFlipRun(out bool stopped);
            Btn_StopFlip.Visibility = Visibility.Collapsed;
            if (mw == null)
                return;

            if (!ok)
            {
                string err = string.IsNullOrWhiteSpace(X64DbgCmdClient.LastError) ? "pipe not connected" : X64DbgCmdClient.LastError;
                mw.ShowStatusToast(SmartCopyFormatter.FormatShortToastPreview("stop flip failed: ", err, 48), isError: true);
                return;
            }

            string msg = stopped ? "Flip Test stopped in x64dbg." : "No active Flip Test in x64dbg.";
            mw.Stats.Content = msg;
            mw.ShowStatusToast(msg);
        }

        private void Cmb_PtFilter_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (IsLoaded && _isPtSetMode)
                RunPtSetDiff();
        }

        private void List_PtSet_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (List_PtSet.SelectedItem is PtSetDiffItem item)
            {
                Txt_DetailBranchTitle.Text = $"{item.KindLabel}  {item.Location}  {item.Disasm}";
                Txt_DifferingRegsDetail.Text = item.Details;
            }
        }

        private void Btn_GotoX64Dbg_MouseDown(object sender, MouseButtonEventArgs e)
        {
            if (_isPtSetMode)
            {
                GotoSelectedPtSetInX64Dbg();
                return;
            }
            GotoSelectedBranchInX64Dbg();
        }

        private void GotoSelectedBranchInX64Dbg()
        {
            if (_selectedBranch == null) return;
            bool hasMod = SmartCopyFormatter.TryResolveModuleAndRva(_traceA, _selectedBranch.AddressA, out string mod, out uint rva, _selectedBranch.RowIdA);
            string display = SmartCopyFormatter.FormatModulePlusRva(_selectedBranch.AddressA, mod, rva, hasMod);
            bool ok = X64DbgCmdClient.TryGoto(_selectedBranch.AddressA, hasMod ? mod : null, hasMod ? rva : 0);
            if (Application.Current?.MainWindow is MainWindow mw)
            {
                if (ok)
                {
                    mw.Stats.Content = $"Sent goto {display} to x64dbg.";
                    mw.ShowStatusToast(SmartCopyFormatter.FormatShortToastPreview("jumped \u2192 ", display));
                }
                else
                {
                    string shortErr = string.IsNullOrWhiteSpace(X64DbgCmdClient.LastError) ? "pipe not connected" : X64DbgCmdClient.LastError;
                    mw.Stats.Content = $"x64dbg goto failed: {shortErr}";
                    mw.ShowStatusToast(SmartCopyFormatter.FormatShortToastPreview("goto failed: ", shortErr, 48), isError: true);
                }
            }
        }

        private void GotoSelectedPtSetInX64Dbg()
        {
            if (List_PtSet.SelectedItem is not PtSetDiffItem item || _ptSetDoc == null)
                return;
            string? modName = item.SrcModIdx < _ptSetDoc.Modules.Count
                ? _ptSetDoc.Modules[item.SrcModIdx]
                : null;
            bool ok = X64DbgCmdClient.TryGoto(0, modName, item.SrcRva);
            if (Application.Current?.MainWindow is MainWindow mw)
            {
                if (ok)
                {
                    mw.Stats.Content = $"Sent goto {item.Location} to x64dbg.";
                    mw.ShowStatusToast(SmartCopyFormatter.FormatShortToastPreview("jumped \u2192 ", item.Location));
                }
                else
                {
                    string shortErr = string.IsNullOrWhiteSpace(X64DbgCmdClient.LastError) ? "pipe not connected" : X64DbgCmdClient.LastError;
                    mw.Stats.Content = $"x64dbg goto failed: {shortErr}";
                    mw.ShowStatusToast(SmartCopyFormatter.FormatShortToastPreview("goto failed: ", shortErr, 48), isError: true);
                }
            }
        }

        private static void CopyAndToast(string text, string prefix = "copied: ")
        {
            if (string.IsNullOrEmpty(text)) return;
            try
            {
                Clipboard.SetText(text);
                if (Application.Current?.MainWindow is MainWindow mw)
                    mw.ShowStatusToast(SmartCopyFormatter.FormatShortToastPreview(prefix, text));
            }
            catch { }
        }

        private void BranchCtx_GotoX64Dbg_Click(object sender, RoutedEventArgs e) => GotoSelectedBranchInX64Dbg();

        private void BranchCtx_CopyAddress_Click(object sender, RoutedEventArgs e)
        {
            if (List_Branches.SelectedItem is BranchDivergence branch)
                CopyAndToast(SmartCopyFormatter.FormatAddress(branch.AddressA));
        }

        private void BranchCtx_CopyModuleRva_Click(object sender, RoutedEventArgs e)
        {
            if (List_Branches.SelectedItem is BranchDivergence branch)
            {
                bool hasMod = SmartCopyFormatter.TryResolveModuleAndRva(_traceA, branch.AddressA, out string mod, out uint rva, branch.RowIdA);
                CopyAndToast(SmartCopyFormatter.FormatModulePlusRva(branch.AddressA, mod, rva, hasMod));
            }
        }

        private void BranchCtx_DiffSlice_Click(object sender, RoutedEventArgs e) => ExecuteDifferentialSlice();

        private void PtSetCtx_GotoX64Dbg_Click(object sender, RoutedEventArgs e) => GotoSelectedPtSetInX64Dbg();

        private void PtSetCtx_CopyModuleRva_Click(object sender, RoutedEventArgs e)
        {
            if (List_PtSet.SelectedItem is PtSetDiffItem item && _ptSetDoc != null)
            {
                string? modName = item.SrcModIdx < _ptSetDoc.Modules.Count ? _ptSetDoc.Modules[item.SrcModIdx] : null;
                bool hasMod = !string.IsNullOrWhiteSpace(modName);
                string text = hasMod ? SmartCopyFormatter.FormatModulePlusRva(0, modName, item.SrcRva, true) : item.Location;
                CopyAndToast(text);
            }
        }

        private void Btn_LoadTraceB_MouseDown(object sender, MouseButtonEventArgs e)
        {
            var openFileDialog = new OpenFileDialog
            {
                Filter = "Trace Files (*.trace64)|*.trace64",
                Title = "Select Secondary Trace (.trace64) to Compare"
            };

            if (openFileDialog.ShowDialog() == true)
            {
                try
                {
                    var loadedB = TraceLoader.OpenX64dbgTrace(openFileDialog.FileName);
                    if (_traceA == null)
                    {
                        if (TraceHandler.Trace != null)
                        {
                            _traceA = TraceHandler.Trace;
                        }
                        else
                        {
                            MessageBox.Show("Load a primary trace in the main view first.", "Trace Diff", MessageBoxButton.OK, MessageBoxImage.Information);
                            return;
                        }
                    }

                    LoadAndDiff(_traceA, loadedB);
                }
                catch (Exception ex)
                {
                    MessageBox.Show($"Failed to load Trace B: {ex.Message}", "Trace Diff Error", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            }
        }

        public class ContextItemView
        {
            public int RowId { get; set; }
            public ulong Ip { get; set; }
            public string Disasm { get; set; } = "";
            public Brush BackgroundBrush { get; set; } = Brushes.Transparent;
            public Brush ForegroundBrush { get; set; } = Brushes.White;
            public FontWeight FontWeight { get; set; } = FontWeights.Normal;
        }
    }
}
