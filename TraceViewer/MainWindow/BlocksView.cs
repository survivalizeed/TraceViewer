using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using TraceViewer.Core.Analysis;
using TraceViewer.UserControls;
using TraceViewer.UserWindows;

namespace TraceViewer
{
    public partial class MainWindow : Window
    {
        private void BlocksView_IsVisibleChanged(object sender, DependencyPropertyChangedEventArgs e)
        {
            if (e.NewValue is bool isVisible && isVisible)
            {
                if (ActiveTrace == null || ActiveTrace.BlocksDirty)
                    BlocksHandler.FillBlocks();
            }
        }

        private void BlockItem_MouseDown(object sender, MouseButtonEventArgs e)
        {
            if (e.LeftButton != MouseButtonState.Pressed) return;
            if (sender is FrameworkElement fe && fe.DataContext is BlockRowItem item)
            {
                DisasmViewButton_MouseDown(null, null);
                ScrollTo(item.RowId);
            }
        }

        private void BlockNameTextBox_PreviewKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter)
            {
                Keyboard.ClearFocus();
                e.Handled = true;
            }
        }

        private void BlockNameTextBox_MouseDoubleClick(object sender, MouseButtonEventArgs e)
        {
            if (sender is TextBox tb && tb.DataContext is BlockRowItem item)
            {
                var input = new InputDialog("Enter block name:", item.BlockName);
                input.ShowDialog();
                if (input.IsSuccess)
                {
                    item.BlockName = input.GetResult();
                }
                e.Handled = true;
            }
        }
    }
}
