using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;
using TraceViewer.Core;
using TraceViewer.Core.Analysis.Devirtualizer;
using TraceViewer.Core.Analysis.Devirtualizer.Static;

namespace TraceViewer.UserControls
{
    public partial class DevirtualizerControl : UserControl
    {
        private enum OutputTab
        {
            Asm,
            PseudoC,
            Cfg
        }

        private static readonly Brush ActiveTabBg = new SolidColorBrush(Color.FromRgb(0x28, 0x28, 0x28));
        private static readonly Brush ActiveTabFg = Brushes.White;
        private static readonly Brush InactiveTabFg = new SolidColorBrush(Color.FromRgb(0x88, 0x88, 0x88));

        private MainWindow? _mainWindow;
        private PeImage? _peImage;
        private string? _pePath;
        private DateTime _peLastWriteUtc;
        private bool _userPickedCustomPe;
        private ulong? _traceRuntimeBase;
        private bool _peMatchesTrace;
        private StaticDevirtualizationResult? _staticResult;
        private OutputTab _activeTab = OutputTab.Asm;
        private bool _isRunning;

        public DevirtualizerControl()
        {
            InitializeComponent();
            SetActiveTab(OutputTab.Asm);
        }

        public void SetMainWindow(MainWindow mainWindow)
        {
            _mainWindow = mainWindow;
            SyncWithLoadedTrace();
        }

        public void SyncWithLoadedTrace()
        {
            var trace = TraceHandler.Trace;
            EnsurePeLoaded(promptIfMissing: false);

            if (trace?.Trace != null && trace.Trace.Count > 0 && _peImage != null && !_traceRuntimeBase.HasValue)
            {
                if (TraceAddressResolver.TryDetectRuntimeImageBase(_peImage, trace, 0, out ulong rtBase, out bool exact))
                {
                    _traceRuntimeBase = rtBase;
                    _peMatchesTrace = exact;
                }
            }

            UpdateModuleLabel();
        }

        public async void DevirtualizeTraceRow(int rowId)
        {
            if (_isRunning) return;

            var trace = TraceHandler.Trace;
            if (trace?.Trace == null || trace.Trace.Count == 0)
            {
                SetStatus("No trace loaded.");
                return;
            }

            if (rowId < 0 || rowId >= trace.Trace.Count)
            {
                SetStatus($"Trace row #{rowId} is out of range.");
                return;
            }

            if (!EnsurePeLoaded(promptIfMissing: true))
            {
                SetStatus("Select the target PE64 binary to devirtualize this function.");
                return;
            }

            if (!TraceAddressResolver.TryResolveTraceRowToFunction(_peImage!, trace, rowId, out var target))
            {
                SetStatus($"Could not map 0x{trace.Trace[rowId].Ip:X} into {_peImage!.ModuleName}.");
                return;
            }

            _traceRuntimeBase = target.RuntimeBase;
            _peMatchesTrace = target.ExactByteMatch;
            Txt_TargetAddress.Text = $"0x{target.PeRva:X}";

            await RunDevirtualizeAsync(target.PeRva, target);
        }

        public void ResetState()
        {
            _userPickedCustomPe = false;
            _peImage = null;
            _pePath = null;
            _peLastWriteUtc = default;
            _traceRuntimeBase = null;
            _peMatchesTrace = false;
            _staticResult = null;

            Txt_TargetAddress.Text = "";
            List_Asm.ItemsSource = null;
            Txt_PseudoC.Text = "";
            Txt_CfgReport.Text = "";
            Txt_EmptyHint.Visibility = Visibility.Visible;
            UpdateModuleLabel();
            SetStatus("Ready.");
        }

        private bool EnsurePeLoaded(bool promptIfMissing)
        {
            var trace = TraceHandler.Trace;
            string? desiredPath = _userPickedCustomPe
                ? _pePath
                : (!string.IsNullOrWhiteSpace(trace?.TargetModulePath) && File.Exists(trace.TargetModulePath)
                    ? trace.TargetModulePath
                    : _pePath);

            if (!string.IsNullOrWhiteSpace(desiredPath) && File.Exists(desiredPath))
            {
                DateTime stamp = File.GetLastWriteTimeUtc(desiredPath);
                if (_peImage != null &&
                    string.Equals(_pePath, desiredPath, StringComparison.OrdinalIgnoreCase) &&
                    _peLastWriteUtc == stamp)
                {
                    return true;
                }

                try
                {
                    _peImage = PeImage.Load(desiredPath);
                    _pePath = desiredPath;
                    _peLastWriteUtc = stamp;
                    _traceRuntimeBase = null;
                    _peMatchesTrace = false;
                    UpdateModuleLabel();
                    return true;
                }
                catch (Exception ex)
                {
                    _peImage = null;
                    _pePath = null;
                    UpdateModuleLabel();
                    SetStatus($"Failed to load PE64: {ex.Message}");
                    return false;
                }
            }

            if (!promptIfMissing)
                return false;

            var dlg = new OpenFileDialog
            {
                Filter = "PE64 Executable / DLL (*.exe;*.dll)|*.exe;*.dll|All Files (*.*)|*.*",
                Title = "Select Target PE64 Binary"
            };
            if (dlg.ShowDialog() != true)
                return false;

            return LoadCustomPe(dlg.FileName);
        }

        private bool LoadCustomPe(string filePath)
        {
            try
            {
                var pe = PeImage.Load(filePath);
                _peImage = pe;
                _pePath = filePath;
                _peLastWriteUtc = File.GetLastWriteTimeUtc(filePath);
                _userPickedCustomPe = true;
                _traceRuntimeBase = null;
                _peMatchesTrace = false;

                var trace = TraceHandler.Trace;
                if (trace?.Trace != null && trace.Trace.Count > 0 &&
                    TraceAddressResolver.TryDetectRuntimeImageBase(pe, trace, 0, out ulong rtBase, out bool exact))
                {
                    _traceRuntimeBase = rtBase;
                    _peMatchesTrace = exact;
                }

                UpdateModuleLabel();
                SetStatus($"Loaded {pe.ModuleName}.");
                return true;
            }
            catch (Exception ex)
            {
                SetStatus($"Failed to load PE64: {ex.Message}");
                return false;
            }
        }

        private async void Btn_Devirtualize_MouseDown(object sender, MouseButtonEventArgs e)
        {
            if (e.LeftButton == MouseButtonState.Pressed)
                await TriggerFromTargetInputAsync();
        }

        private async void Txt_TargetAddress_PreviewKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter)
            {
                e.Handled = true;
                await TriggerFromTargetInputAsync();
            }
        }

        private async Task TriggerFromTargetInputAsync()
        {
            if (_isRunning) return;

            if (!EnsurePeLoaded(promptIfMissing: true))
            {
                SetStatus("Select a PE64 binary first.");
                return;
            }

            string input = Txt_TargetAddress.Text.Trim();
            if (string.IsNullOrEmpty(input))
            {
                SetStatus("Enter an exact function address or RVA (or right-click a function in DISASM).");
                return;
            }

            if (!_traceRuntimeBase.HasValue && TraceHandler.Trace?.Trace != null && TraceHandler.Trace.Trace.Count > 0)
            {
                if (TraceAddressResolver.TryDetectRuntimeImageBase(_peImage!, TraceHandler.Trace, 0, out ulong rtBase, out bool exact))
                {
                    _traceRuntimeBase = rtBase;
                    _peMatchesTrace = exact;
                }
            }

            if (!TraceAddressResolver.TryParseAndNormalizeAddress(input, _peImage!, _traceRuntimeBase, out ulong peRva, out string error))
            {
                SetStatus(error);
                return;
            }

            await RunDevirtualizeAsync(peRva, null);
        }

        private async Task RunDevirtualizeAsync(ulong peRva, TraceFunctionTarget? traceTarget)
        {
            var pe = _peImage;
            if (pe == null) return;

            var opts = new StaticDevirtualizationOptions
            {
                HideShadowSpaceSpills = true,
                VerifyWithConcreteEmulator = true
            };

            _isRunning = true;
            Btn_Devirtualize.IsEnabled = false;
            Btn_Devirtualize.Opacity = 0.5;
            SetStatus($"Devirtualizing {pe.ModuleName} @ 0x{peRva:X}...");

            try
            {
                var res = await Task.Run(() => StaticPeDevirtualizer.DevirtualizeFunction(pe, peRva, opts));
                _staticResult = res;

                List_Asm.ItemsSource = res.NativeInstructions;
                Txt_PseudoC.Text = res.PseudoCode;
                Txt_CfgReport.Text = res.SsaCfgReport;
                Txt_EmptyHint.Visibility = res.NativeInstructions.Count > 0 ? Visibility.Collapsed : Visibility.Visible;

                if (!res.Success && res.NativeInstructions.Count == 0)
                {
                    SetStatus(res.Summary);
                    return;
                }

                string verifText = res.Verification.TotalTests > 0
                    ? $"verified {res.Verification.PassedTests}/{res.Verification.TotalTests}"
                    : "no emu verify";

                string originNote = "";
                if (traceTarget != null && traceTarget.ResolvedFromVmBody)
                    originNote = "  |  from VM body -> stub entry";
                else if (TraceHandler.Trace?.Trace.Count > 0 && !_peMatchesTrace)
                    originNote = "  |  warning: binary bytes differ from trace";

                SetStatus($"0x{res.FunctionRva:X}  |  {res.OptimizedBlockCount} blocks, {res.LoopCount} loop(s), {res.NativeInstructions.Count} insns  |  {verifText}  |  {res.ElapsedMs:0.#} ms{originNote}");
            }
            catch (Exception ex)
            {
                SetStatus($"Devirtualization failed: {ex.Message}");
            }
            finally
            {
                _isRunning = false;
                Btn_Devirtualize.IsEnabled = true;
                Btn_Devirtualize.Opacity = 1.0;
            }
        }

        private void Btn_SelectPe_MouseDown(object sender, MouseButtonEventArgs e)
        {
            if (e.LeftButton != MouseButtonState.Pressed) return;

            var dlg = new OpenFileDialog
            {
                Filter = "PE64 Executable / DLL (*.exe;*.dll)|*.exe;*.dll|All Files (*.*)|*.*",
                Title = "Select Target PE64 Binary"
            };
            if (!string.IsNullOrWhiteSpace(_pePath))
            {
                try
                {
                    string? dir = Path.GetDirectoryName(_pePath);
                    if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir))
                        dlg.InitialDirectory = dir;
                }
                catch { }
            }

            if (dlg.ShowDialog() == true)
                LoadCustomPe(dlg.FileName);
        }

        private void Btn_TabAsm_MouseDown(object sender, MouseButtonEventArgs e)
        {
            if (e.LeftButton == MouseButtonState.Pressed)
                SetActiveTab(OutputTab.Asm);
        }

        private void Btn_TabPseudoC_MouseDown(object sender, MouseButtonEventArgs e)
        {
            if (e.LeftButton == MouseButtonState.Pressed)
                SetActiveTab(OutputTab.PseudoC);
        }

        private void Btn_TabCfg_MouseDown(object sender, MouseButtonEventArgs e)
        {
            if (e.LeftButton == MouseButtonState.Pressed)
                SetActiveTab(OutputTab.Cfg);
        }

        private void SetActiveTab(OutputTab tab)
        {
            _activeTab = tab;

            Panel_Asm.Visibility = tab == OutputTab.Asm ? Visibility.Visible : Visibility.Collapsed;
            Txt_PseudoC.Visibility = tab == OutputTab.PseudoC ? Visibility.Visible : Visibility.Collapsed;
            Txt_CfgReport.Visibility = tab == OutputTab.Cfg ? Visibility.Visible : Visibility.Collapsed;

            ApplyTabStyle(Btn_TabAsm, Txt_TabAsm, tab == OutputTab.Asm);
            ApplyTabStyle(Btn_TabPseudoC, Txt_TabPseudoC, tab == OutputTab.PseudoC);
            ApplyTabStyle(Btn_TabCfg, Txt_TabCfg, tab == OutputTab.Cfg);
        }

        private void ApplyTabStyle(Border border, TextBlock label, bool isActive)
        {
            border.Background = isActive ? ActiveTabBg : Brushes.Transparent;
            border.BorderBrush = isActive ? Brushes.White : (Brush)FindResource("ViewBorderBrighterBrush");
            label.Foreground = isActive ? ActiveTabFg : InactiveTabFg;
        }

        private void Btn_Copy_MouseDown(object sender, MouseButtonEventArgs e)
        {
            if (e.LeftButton != MouseButtonState.Pressed) return;
            CopyActiveOutput();
        }

        private void CopyActiveOutput()
        {
            string? text = _activeTab switch
            {
                OutputTab.Asm => _staticResult?.NativeAssemblyText,
                OutputTab.PseudoC => Txt_PseudoC.Text,
                OutputTab.Cfg => Txt_CfgReport.Text,
                _ => null
            };

            if (string.IsNullOrEmpty(text))
            {
                SetStatus("Nothing to copy.");
                return;
            }

            Clipboard.SetText(text);
            SetStatus("Copied to clipboard.");
        }

        private void List_Asm_MouseDoubleClick(object sender, MouseButtonEventArgs e)
        {
            JumpToSelectedInDisasm();
        }

        private void List_Asm_PreviewKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.C && (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control)
            {
                e.Handled = true;
                if (List_Asm.SelectedItem is DevirtualizedInstruction insn)
                {
                    Clipboard.SetText(string.IsNullOrEmpty(insn.Comment) ? insn.Assembly : $"{insn.Assembly,-42} ; {insn.Comment}");
                    SetStatus("Copied line to clipboard.");
                }
                else
                {
                    CopyActiveOutput();
                }
            }
        }

        private void AsmCopyLine_Click(object sender, RoutedEventArgs e)
        {
            if (List_Asm.SelectedItem is not DevirtualizedInstruction insn) return;
            Clipboard.SetText(string.IsNullOrEmpty(insn.Comment) ? insn.Assembly : $"{insn.Assembly,-42} ; {insn.Comment}");
            SetStatus("Copied line to clipboard.");
        }

        private void AsmCopyAll_Click(object sender, RoutedEventArgs e)
        {
            CopyActiveOutput();
        }

        private void AsmJumpToDisasm_Click(object sender, RoutedEventArgs e)
        {
            JumpToSelectedInDisasm();
        }

        private void JumpToSelectedInDisasm()
        {
            if (List_Asm.SelectedItem is not DevirtualizedInstruction insn)
                return;

            var trace = TraceHandler.Trace;
            var pe = _peImage;
            if (trace == null || pe == null || insn.OriginVa == 0)
            {
                SetStatus("No trace correspondence for this instruction.");
                return;
            }

            if (!_traceRuntimeBase.HasValue &&
                TraceAddressResolver.TryDetectRuntimeImageBase(pe, trace, 0, out ulong rtBase, out bool exact))
            {
                _traceRuntimeBase = rtBase;
                _peMatchesTrace = exact;
            }

            int rowId = TraceAddressResolver.FindTraceRowForPeVa(pe, trace, insn.OriginVa, _traceRuntimeBase);
            if (rowId >= 0)
            {
                var window = _mainWindow ?? (Application.Current.MainWindow as MainWindow);
                window?.DisasmViewButton_MouseDown(null, null);
                window?.ScrollTo(rowId);
            }
            else
            {
                SetStatus($"0x{insn.OriginVa:X} was not executed in the current trace.");
            }
        }

        private void UpdateModuleLabel()
        {
            if (_peImage != null)
            {
                Txt_ModuleName.Text = _peImage.ModuleName;
                Txt_ModuleName.ToolTip = _pePath;
                return;
            }

            string? traceMod = TraceHandler.Trace?.TargetModulePath;
            if (!string.IsNullOrWhiteSpace(traceMod))
            {
                Txt_ModuleName.Text = $"{Path.GetFileName(traceMod)} (missing)";
                Txt_ModuleName.ToolTip = traceMod;
            }
            else
            {
                Txt_ModuleName.Text = "(no binary)";
                Txt_ModuleName.ToolTip = null;
            }
        }

        private void SetStatus(string message)
        {
            Txt_Status.Text = message;
        }
    }
}
