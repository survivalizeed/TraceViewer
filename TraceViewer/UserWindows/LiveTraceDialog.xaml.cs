using System;
using System.Globalization;
using System.Windows;
using System.Windows.Input;
using TraceViewer.Core.Bridge;

namespace TraceViewer.UserWindows
{
    public partial class LiveTraceDialog : Window
    {
        public StartTraceRequest? ResultRequest { get; private set; }

        public LiveTraceDialog()
        {
            InitializeComponent();
            MaxStepsBox.Focus();
            MaxStepsBox.SelectAll();
        }

        private void Start_MouseDown(object sender, MouseButtonEventArgs e)
        {
            Submit();
        }

        private void Cancel_MouseDown(object sender, MouseButtonEventArgs e)
        {
            ResultRequest = null;
            DialogResult = false;
            Close();
        }

        private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter)
            {
                e.Handled = true;
                Submit();
            }
            else if (e.Key == Key.Escape)
            {
                e.Handled = true;
                ResultRequest = null;
                DialogResult = false;
                Close();
            }
        }

        private void Submit()
        {
            string maxText = MaxStepsBox.Text.Trim();
            uint maxSteps = 0;
            if (!string.IsNullOrEmpty(maxText) &&
                !uint.TryParse(maxText, NumberStyles.Integer, CultureInfo.InvariantCulture, out maxSteps))
            {
                new MessageDialog("Invalid Max Steps. Enter 0 (Unlimited) or a positive integer.").ShowDialog();
                return;
            }

            ulong stopAddr = 0;
            string addrText = StopAddressBox.Text.Trim();
            if (!string.IsNullOrEmpty(addrText))
            {
                if (addrText.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                    addrText = addrText[2..];
                if (!ulong.TryParse(addrText, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out stopAddr))
                {
                    new MessageDialog("Invalid Stop Address. Enter a hex address (e.g. 0x140001234) or leave blank.").ShowDialog();
                    return;
                }
            }

            ResultRequest = new StartTraceRequest
            {
                MaxSteps = maxSteps,
                StopAddress = stopAddr,
                SkipSystemDlls = SkipSystemCheck.IsChecked == true,
                SkipNonMainModule = SkipNonMainCheck.IsChecked == true,
                CaptureApiStrings = CaptureStringsCheck.IsChecked == true,
                CaptureXmm = CaptureXmmCheck.IsChecked == true
            };
            DialogResult = true;
            Close();
        }
    }
}
