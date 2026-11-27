using System;
using System.Windows;
using System.Windows.Input;
using TraceViewer.Core;
using TraceViewer.Core.Analysis;
using TraceViewer.UserControls;
using TraceViewer.UserWindows;

namespace TraceViewer
{
    public partial class MainWindow : Window
    {
        private void MainWindow_PreviewKeyDown(object sender, KeyEventArgs e)
        {
            bool ctrl = Keyboard.IsKeyDown(Key.LeftCtrl) || Keyboard.IsKeyDown(Key.RightCtrl);
            bool shift = Keyboard.IsKeyDown(Key.LeftShift) || Keyboard.IsKeyDown(Key.RightShift);

            // ImHex-style tab cycling (Ctrl+Tab / Ctrl+Shift+Tab) and close tab (Ctrl+W)
            if (ctrl && e.Key == Key.Tab && OpenTraces.Count > 1)
            {
                CycleTraceTab(shift ? -1 : 1);
                e.Handled = true;
                return;
            }
            if (ctrl && e.Key == Key.W && ActiveTrace != null)
            {
                CloseTraceTab(ActiveTrace);
                e.Handled = true;
                return;
            }

            // Handle Ctrl+G shortcut for "Go To Row" functionality
            if ((Keyboard.IsKeyDown(Key.LeftCtrl) || Keyboard.IsKeyDown(Key.RightCtrl)) && e.Key == Key.G && TraceHandler.Trace != null)
            {
                e.Handled = true;
                InputDialog input = new InputDialog("Put in a row to go to:");
                input.ShowDialog();
                var res = input.GetResult();
                if (!string.IsNullOrEmpty(res))
                {
                    try
                    {
                        int goto_row = Convert.ToInt32(res);
                        ScrollTo(goto_row);
                    }
                    catch (FormatException)
                    {
                        MessageDialog messageDialog = new MessageDialog("Invalid input. Use a numerical value!");
                        messageDialog.ShowDialog();
                    }
                }
            }

            // Handle Ctrl+F shortcut for "Find"
            if ((Keyboard.IsKeyDown(Key.LeftCtrl) || Keyboard.IsKeyDown(Key.RightCtrl)) && e.Key == Key.F && TraceHandler.Trace != null)
            {
                OpenSearchDialog();
                e.Handled = true;
            }

            // Handle F2 shortcut for "Rename Block" on current row
            if (e.Key == Key.F2 && CurrentHoveredRow != null)
            {
                CurrentHoveredRow.PromptRenameBlock();
                e.Handled = true;
            }

            // Handle Ctrl+S shortcut for "Backward Slice" on hovered row
            if (ctrl && e.Key == Key.S && DisassemblerView.Visibility == Visibility.Visible &&
                TraceHandler.Trace != null && CurrentHoveredRow?.CurrentTraceRow != null)
            {
                ForwardTaintAnalyzer.ClearTaint();
                var res = BackwardSlicer.RunSlice(TraceHandler.Trace, CurrentHoveredRow.CurrentTraceRow.Id);
                if (res.Success) RefreshView();
                e.Handled = true;
                return;
            }

            // Handle Ctrl+T shortcut for "Forward Taint" on hovered row
            if (ctrl && e.Key == Key.T && DisassemblerView.Visibility == Visibility.Visible &&
                TraceHandler.Trace != null && CurrentHoveredRow?.CurrentTraceRow != null)
            {
                BackwardSlicer.ClearSlice();
                var res = ForwardTaintAnalyzer.RunTaint(TraceHandler.Trace, CurrentHoveredRow.CurrentTraceRow.Id);
                if (res.Success) RefreshView();
                e.Handled = true;
                return;
            }

            // Handle Escape shortcut to clear active backward slice / forward taint filter
            if (e.Key == Key.Escape && (BackwardSlicer.IsActive || ForwardTaintAnalyzer.IsActive))
            {
                BackwardSlicer.ClearSlice();
                ForwardTaintAnalyzer.ClearTaint();
                RefreshView();
                e.Handled = true;
            }

            // Diff View navigation and slicing shortcuts
            if (DiffView.Visibility == Visibility.Visible)
            {
                if (e.Key == Key.F7)
                {
                    DiffViewControl.JumpToFirstDivergence();
                    e.Handled = true;
                }
                else if (e.Key == Key.F8)
                {
                    if (Keyboard.IsKeyDown(Key.LeftShift) || Keyboard.IsKeyDown(Key.RightShift))
                        DiffViewControl.JumpToPrevDifference();
                    else
                        DiffViewControl.JumpToNextDifference();
                    e.Handled = true;
                }
                else if (e.Key == Key.F9)
                {
                    DiffViewControl.RunDifferentialSliceOnSelected();
                    e.Handled = true;
                }
            }
        }
    }
}