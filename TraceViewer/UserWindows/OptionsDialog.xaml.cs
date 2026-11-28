using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace TraceViewer.UserWindows
{
    public partial class OptionsDialog : Window
    {
        private readonly List<(string, Option)> options;
        private readonly List<CheckBox> checkBoxes = [];

        public OptionsDialog(string Title, List<(string, Option)> options, double? width = null, double? height = null)
        {
            InitializeComponent();
            this.OptionsText.Text = Title;
            this.Owner = Application.Current.MainWindow;
            this.WindowStartupLocation = WindowStartupLocation.CenterOwner;

            this.options = options;

            if (width != null)
                this.Width = (double)width;
            if (height != null)
                this.Height = (double)height;

            OptionsGrid.Columns = options.Count <= 2 ? 1 : 2;
            OptionsGrid.Children.Clear();

            for (int i = 0; i < options.Count; i++)
            {
                var cb = new CheckBox
                {
                    Content = options[i].Item1,
                    IsChecked = options[i].Item2,
                    HorizontalAlignment = HorizontalAlignment.Left,
                    Margin = new Thickness(12, 7, 12, 7)
                };
                checkBoxes.Add(cb);
                OptionsGrid.Children.Add(cb);
            }
        }

        private void CommitAndClose()
        {
            for (int i = 0; i < options.Count; i++)
            {
                options[i].Item2.option = checkBoxes[i].IsChecked == true;
            }
            this.Close();
        }

        private void Ok_MouseDown(object sender, MouseButtonEventArgs e)
        {
            if (e.LeftButton == MouseButtonState.Pressed)
            {
                CommitAndClose();
            }
        }

        private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter)
            {
                e.Handled = true;
                CommitAndClose();
            }
            else if (e.Key == Key.Escape)
            {
                e.Handled = true;
                this.Close();
            }
        }
    }
}
