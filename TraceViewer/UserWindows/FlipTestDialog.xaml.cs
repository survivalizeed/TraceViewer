using System.Windows;
using System.Windows.Input;

namespace TraceViewer.UserControls
{
    public partial class FlipTestDialog : Window
    {
        public bool Confirmed { get; private set; }
        public bool SweepMode => Rb_Sweep.IsChecked == true;
        public bool ForceTargetA => Rb_TargetA.IsChecked == true;

        public FlipTestDialog(string summary, string notes = "")
        {
            InitializeComponent();
            Txt_Summary.Text = summary;
            Txt_Notes.Text = notes;
            Owner = Application.Current?.MainWindow;
            WindowStartupLocation = WindowStartupLocation.CenterOwner;
        }

        private void Start_MouseDown(object sender, MouseButtonEventArgs e)
        {
            if (e.LeftButton == MouseButtonState.Pressed)
            {
                Confirmed = true;
                Close();
            }
        }

        private void Cancel_MouseDown(object sender, MouseButtonEventArgs e)
        {
            if (e.LeftButton == MouseButtonState.Pressed)
                Close();
        }
    }
}
