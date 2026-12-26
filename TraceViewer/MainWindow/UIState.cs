using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media.Effects;
using System.Windows.Media;
using System.Windows;
using TraceViewer.Core;
using TraceViewer.Core.Analysis;

namespace TraceViewer
{
    public enum UIState
    {
        DisassemblerView,
        NotesView,
        BlocksView,
        BookmarksView,
        GraphView,
        DumpulatorView,
        DiffView,
        DevirtualizerView
    }
    public partial class MainWindow : Window
    {
        private void DeactivateAllViewButtons()
        {
            SetViewButtonInactive(DisasmViewButtonBorder);
            SetViewButtonInactive(NotesViewButtonBorder);
            SetViewButtonInactive(BlocksViewButtonBorder);
            SetViewButtonInactive(BookmarksViewButtonBorder);
            SetViewButtonInactive(GraphViewButtonBorder);
            SetViewButtonInactive(DumpulatorViewButtonBorder);
            SetViewButtonInactive(DiffViewButtonBorder);
            SetViewButtonInactive(DevirtualizerViewButtonBorder);
        }

        public void DisasmViewButton_MouseDown(object? sender = null, System.Windows.Input.MouseButtonEventArgs? e = null)
        {
            if (e != null && e.LeftButton != MouseButtonState.Pressed) return;
            DeactivateAllViewButtons();
            SetViewButtonActive(DisasmViewButtonBorder);
            SetCurrentUIState(UIState.DisassemblerView);
            TraceMiniTimeline?.InvalidateMarkers();
        }

        private void NotesViewButton_MouseDown(object sender, System.Windows.Input.MouseButtonEventArgs e)
        {
            if (e.LeftButton != MouseButtonState.Pressed) return;
            DeactivateAllViewButtons();
            SetViewButtonActive(NotesViewButtonBorder);
            SetCurrentUIState(UIState.NotesView);
        }

        private void BlocksViewButton_MouseDown(object sender, System.Windows.Input.MouseButtonEventArgs e)
        {
            if (e.LeftButton != MouseButtonState.Pressed) return;
            DeactivateAllViewButtons();
            SetViewButtonActive(BlocksViewButtonBorder);
            SetCurrentUIState(UIState.BlocksView);
            if (ActiveTrace == null || ActiveTrace.BlocksDirty)
                BlocksHandler.FillBlocks();
        }

        private void BookmarksViewButton_MouseDown(object sender, System.Windows.Input.MouseButtonEventArgs e)
        {
            if (e.LeftButton != MouseButtonState.Pressed) return;
            DeactivateAllViewButtons();
            SetViewButtonActive(BookmarksViewButtonBorder);
            SetCurrentUIState(UIState.BookmarksView);
        }

        private void GraphViewButton_MouseDown(object sender, System.Windows.Input.MouseButtonEventArgs e)
        {
            if (e.LeftButton != MouseButtonState.Pressed) return;
            DeactivateAllViewButtons();
            SetViewButtonActive(GraphViewButtonBorder);
            SetCurrentUIState(UIState.GraphView);
            GraphHandler.RenderActiveGraphIfNeeded(this);
            Dispatcher.BeginInvoke(new Action(() =>
            {
                FitToView();
            }), System.Windows.Threading.DispatcherPriority.Background);
        }

        private void DumpulatorViewButton_MouseDown(object sender, System.Windows.Input.MouseButtonEventArgs e)
        {
            if (e.LeftButton != MouseButtonState.Pressed) return;
            DeactivateAllViewButtons();
            SetViewButtonActive(DumpulatorViewButtonBorder);
            DumpulatorViewControl.SetMainWindow(this);
            DumpulatorViewControl.UpdateTraceContextDisplay();
            DumpulatorViewControl.TryAutoDetectDumpFile();
            SetCurrentUIState(UIState.DumpulatorView);
        }

        public void DiffViewButton_MouseDown(object? sender = null, System.Windows.Input.MouseButtonEventArgs? e = null)
        {
            if (e != null && e.LeftButton != MouseButtonState.Pressed) return;
            DeactivateAllViewButtons();
            SetViewButtonActive(DiffViewButtonBorder);
            SetCurrentUIState(UIState.DiffView);

            if (DiffViewControl != null)
            {
                DiffViewControl.SyncLoadedTraces(OpenTraces, ActiveTrace);
            }

            if (!string.IsNullOrWhiteSpace(_pendingPtSetPath))
            {
                string path = _pendingPtSetPath;
                _pendingPtSetPath = null;
                try
                {
                    DiffViewControl?.LoadPtSetFile(path);
                    Stats.Content = $"PT SET LOADED: {System.IO.Path.GetFileName(path)}";
                    ShowStatusToast($"loaded: {System.IO.Path.GetFileName(path)}");
                }
                catch (Exception ex)
                {
                    Stats.Content = $"Failed to open PT Set: {ex.Message}";
                    ShowStatusToast("pt-set load failed", isError: true);
                }
                UpdateX64DbgStatusUi();
            }
        }

        public void DevirtualizerViewButton_MouseDown(object? sender = null, System.Windows.Input.MouseButtonEventArgs? e = null)
        {
            if (e != null && e.LeftButton != MouseButtonState.Pressed) return;
            DeactivateAllViewButtons();
            SetViewButtonActive(DevirtualizerViewButtonBorder);
            DevirtualizerViewControl?.SyncWithLoadedTrace();
            SetCurrentUIState(UIState.DevirtualizerView);
        }

        public void DevirtualizeFromTraceRow(int rowId)
        {
            DevirtualizerViewButton_MouseDown(null, null);
            DevirtualizerViewControl?.DevirtualizeTraceRow(rowId);
        }

        private void SetViewButtonActive(Border buttonBorder)
        {
            buttonBorder.Background = new SolidColorBrush(Color.FromArgb(255, 40, 40, 40));
            buttonBorder.Effect = glowEffect;
        }

        private void SetViewButtonInactive(Border buttonBorder)
        {
            buttonBorder.Background = Brushes.Transparent;
            buttonBorder.Effect = null;
        }

        private void SetCurrentUIState(UIState uiState)
        {
            DisassemblerView.Visibility = uiState == UIState.DisassemblerView ? Visibility.Visible : Visibility.Collapsed;
            NotesView.Visibility = uiState == UIState.NotesView ? Visibility.Visible : Visibility.Collapsed;
            BlocksView.Visibility = uiState == UIState.BlocksView ? Visibility.Visible : Visibility.Collapsed;
            BookmarksView.Visibility = uiState == UIState.BookmarksView ? Visibility.Visible : Visibility.Collapsed;
            GraphView.Visibility = uiState == UIState.GraphView ? Visibility.Visible : Visibility.Collapsed;
            DumpulatorView.Visibility = uiState == UIState.DumpulatorView ? Visibility.Visible : Visibility.Collapsed;
            DiffView.Visibility = uiState == UIState.DiffView ? Visibility.Visible : Visibility.Collapsed;
            DevirtualizerView.Visibility = uiState == UIState.DevirtualizerView ? Visibility.Visible : Visibility.Collapsed;
        }
    }
}
