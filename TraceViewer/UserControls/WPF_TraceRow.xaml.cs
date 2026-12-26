using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using TraceViewer.Core;
using TraceViewer.Core.Analysis;
using TraceViewer.Core.Analysis.Devirtualizer.Static;
using TraceViewer.UserControls;
using TraceViewer.UserWindows;

namespace TraceViewer
{
    public partial class WPF_TraceRow : UserControl
    {
        public static HashSet<int> hiddenRows = new();
        public static string highlightedRegisterFamily = "";

        public static ulong stack_alignment_base = 0;
        public static int stack_alignment = 8;

        public static ulong heap_alignment_base = 0;
        public static int heap_alignment = 8;

        private bool hidden = false;
        private float hiddenOpacity = 0.2f;
        private bool isFocused = false;

        private const string HexPrefix = "0x";
        private const string ZeroHexValue = "00";

        private IReadOnlyList<byte[]>? registers_x64;
        private List<MemoryAccess>? memoryAccesses;
        private TraceRow? traceRow;
        public TraceRow? CurrentTraceRow => traceRow;
        private string mnemonic = "";
        private string _contextRegName = "";
        private string _contextRegValue = "";
        private ulong _contextFollowAddr;
        private bool _contextFollowIsStack;
        private int? _contextFollowStep;
        private ulong _contextFollowAltAddr;
        private bool _contextFollowAltIsStack;
        private int? _contextFollowAltStep;
        private MainWindow window;

        public WPF_TraceRow()
        {
            InitializeComponent();
            window = Application.Current.MainWindow as MainWindow
                ?? throw new InvalidOperationException("Main window not found");

            comments.GotFocus += Comments_GotFocus;
            comments.LostFocus += Comments_LostFocus;
        }

        public WPF_TraceRow(TraceRow traceRow, string mnemonicBriefText, string mnemonicText) : this()
        {
            Bind(traceRow, mnemonicBriefText, mnemonicText);
        }

        /// <summary>
        /// Re-binds this existing control to a trace row in-place.
        /// Avoids destroying and re-creating WPF visual trees during scrolling.
        /// </summary>
        public void Bind(TraceRow traceRow, string mnemonicBriefText, string mnemonicText)
        {
            this.traceRow = traceRow;
            this.mnemonic = mnemonicText;
            this.memoryAccesses = traceRow.Mem;
            this.registers_x64 = traceRow.Regs;

            mnemonicBrief.Text = mnemonicBriefText;

            id.Text = traceRow.Id.ToString();
            id.Foreground = Brushes.White;

            address.Text = $"{HexPrefix}{traceRow.Ip:X}";
            address.Foreground = Brushes.White;

            comments.Text = traceRow.comments;

            display_mnemonic_brief(!window._toggleMnemonic);
            UpdateAutoStringComment();

            SetDisassemblyText(traceRow.Disasm);

            UpdateChanges(traceRow.Regchanges);

            if (traceRow.isBlockStart)
            {
                block_panel.Visibility = Visibility.Visible;
                if (string.IsNullOrWhiteSpace(traceRow.block))
                    traceRow.block = $"Block_{traceRow.Id}";
                block.Text = traceRow.block;
            }
            else
            {
                block_panel.Visibility = Visibility.Collapsed;
                block.Text = "";
            }

            if (BackwardSlicer.IsActive)
            {
                if (BackwardSlicer.IncludedRows.Contains(traceRow.Id))
                {
                    parent_panel.Opacity = 1.0;
                    hidden = false;
                    if (traceRow.Id == BackwardSlicer.TargetRowId)
                    {
                        disasm_border.BorderBrush = Brushes.Cyan;
                        disasm_border.BorderThickness = new Thickness(1.5);
                    }
                    else
                    {
                        disasm_border.ClearValue(Border.BorderBrushProperty);
                        disasm_border.ClearValue(Border.BorderThicknessProperty);
                    }
                }
                else
                {
                    parent_panel.Opacity = hiddenOpacity;
                    hidden = true;
                    disasm_border.ClearValue(Border.BorderBrushProperty);
                    disasm_border.ClearValue(Border.BorderThicknessProperty);
                }
            }
            else if (ForwardTaintAnalyzer.IsActive)
            {
                if (ForwardTaintAnalyzer.IncludedRows.Contains(traceRow.Id))
                {
                    parent_panel.Opacity = 1.0;
                    hidden = false;
                    if (traceRow.Id == ForwardTaintAnalyzer.SourceRowId)
                    {
                        disasm_border.BorderBrush = Brushes.Orange;
                        disasm_border.BorderThickness = new Thickness(1.5);
                    }
                    else
                    {
                        disasm_border.ClearValue(Border.BorderBrushProperty);
                        disasm_border.ClearValue(Border.BorderThicknessProperty);
                    }
                }
                else
                {
                    parent_panel.Opacity = hiddenOpacity;
                    hidden = true;
                    disasm_border.ClearValue(Border.BorderBrushProperty);
                    disasm_border.ClearValue(Border.BorderThicknessProperty);
                }
            }
            else
            {
                disasm_border.ClearValue(Border.BorderBrushProperty);
                disasm_border.ClearValue(Border.BorderThicknessProperty);
                if (traceRow.IsDead || hiddenRows.Contains(traceRow.Id) || DeObfus.deObHiddenRows.Contains(traceRow.Id) || ConstantFolder.FoldedHiddenRows.Contains(traceRow.Id))
                {
                    parent_panel.Opacity = hiddenOpacity;
                    hidden = true;
                }
                else
                {
                    parent_panel.Opacity = 1.0;
                    hidden = false;
                }
            }
        }

        private void SetDisassemblyText(string disassemblyText)
        {
            disasm.Inlines.Clear();
            if (string.IsNullOrEmpty(disassemblyText)) return;

            int start = 0;
            int len = disassemblyText.Length;
            for (int i = 0; i < len; i++)
            {
                char c = disassemblyText[i];
                if (c is ' ' or ',' or ':' or '[' or ']' or '*')
                {
                    if (i > start)
                    {
                        AddDisasmToken(disassemblyText.Substring(start, i - start));
                    }
                    AddDisasmToken(disassemblyText.Substring(i, 1));
                    start = i + 1;
                }
            }
            if (start < len)
            {
                AddDisasmToken(disassemblyText.Substring(start, len - start));
            }
        }

        private void AddDisasmToken(string token)
        {
            if (!string.IsNullOrEmpty(highlightedRegisterFamily) &&
                DeObfus.registerFamiliesSSE.TryGetValue(highlightedRegisterFamily, out var family) &&
                family.Contains(token))
            {
                disasm.Inlines.Add(new Run(token)
                {
                    Foreground = SyntaxHighlighter.Check_Type(token),
                    Background = Brushes.DarkRed
                });
            }
            else
            {
                disasm.Inlines.Add(new Run(token)
                {
                    Foreground = SyntaxHighlighter.Check_Type(token)
                });
            }
        }

        private void UpdateChanges(IReadOnlyList<string>? regChanges)
        {
            changes.Inlines.Clear();
            if (regChanges == null || regChanges.Count == 0) return;

            if (regChanges.Count == 1)
            {
                changes.Inlines.Add(new Run(regChanges[0]) { Foreground = Brushes.White });
            }
            else
            {
                for (int i = 0; i + 5 < regChanges.Count; i += 6)
                {
                    changes.Inlines.Add(new Run(regChanges[i]) { Foreground = SyntaxHighlighter.Check_Type(regChanges[i]) });
                    changes.Inlines.Add(new Run(regChanges[i + 1]) { Foreground = Brushes.White });
                    changes.Inlines.Add(new Run(regChanges[i + 2]) { Foreground = SyntaxHighlighter.Check_Type(regChanges[i + 2]) });
                    changes.Inlines.Add(new Run(regChanges[i + 3]) { Foreground = Brushes.White });
                    changes.Inlines.Add(new Run(regChanges[i + 4]) { Foreground = SyntaxHighlighter.Check_Type(regChanges[i + 4]) });
                    changes.Inlines.Add(new Run(regChanges[i + 5]) { Foreground = Brushes.White });
                }
            }
        }

        private void OnRowMouseEnter(object sender, MouseEventArgs e)
        {
            OnHover(sender, e);
        }

        private void OnRowMouseMove(object sender, MouseEventArgs e)
        {
            OnHover(sender, e);
        }

        public void OnHover(object? sender, MouseEventArgs? e)
        {
            if (traceRow == null) return;

            // Deduplication: do not recalculate if mouse is still hovering on the same trace row
            if (window.CurrentHoveredRow == this && window.CurrentHoveredTraceRowId == traceRow.Id) return;
            window.CurrentHoveredRow = this;
            window.CurrentHoveredTraceRowId = traceRow.Id;
            window.DumpulatorViewControl?.UpdateTraceContextDisplay();

            HashSet<string>? highlightSet = traceRow.highlights.Count > 0
                ? new HashSet<string>(traceRow.highlights, StringComparer.OrdinalIgnoreCase)
                : null;

            int registerIndex = 0;
            foreach (WPF_RegisterRow registerRow in window.RegistersView.Items.OfType<WPF_RegisterRow>())
            {
                if (registerRow != null)
                {
                    bool isHighlighted = highlightSet != null && highlightSet.Contains(registerRow.register.Text);
                    UpdateRegisterDisplay(registerRow, registerIndex, isHighlighted);
                }
                registerIndex++;
            }

            if (window._toggleStack)
                UpdateStack();
            else
                UpdateHeap();
        }

        private static int MapDisplayIndexToRegIndex(int displayIndex) => displayIndex switch
        {
            1 => 3, // RBX
            2 => 1, // RCX
            3 => 2, // RDX
            _ => displayIndex
        };

        private void UpdateRegisterDisplay(WPF_RegisterRow registerRow, int registerIndex, bool isHighlighted)
        {
            if (isHighlighted)
            {
                registerRow.register.Foreground = Brushes.Red;
                registerRow.value.Foreground = Brushes.Red;
            }
            else
            {
                registerRow.register.Foreground = Brushes.Coral;
                registerRow.value.Foreground = Brushes.White;
            }

            if (registers_x64 != null)
            {
                int mappedIdx = MapDisplayIndexToRegIndex(registerIndex);
                if (mappedIdx >= 0 && mappedIdx < registers_x64.Count)
                {
                    registerRow.value.Text = $"{HexPrefix}{HexUtils.ByteArrayToHexString(registers_x64[mappedIdx], false)}";
                }
            }
        }

        public void FollowMemoryAddress(ulong address, bool isStack, int? atStepIndex = null)
        {
            if (isStack)
                UpdateStack(address, atStepIndex);
            else
                UpdateHeap(address, atStepIndex);
        }

        void UpdateStack(ulong? focusAddress = null, int? overrideStepIndex = null)
        {
            ulong updated_rsp = 0;
            if (TraceHandler.Trace != null && traceRow != null && traceRow.Id >= 0 && traceRow.Id < TraceHandler.Trace.Trace.Count)
            {
                var regs = TraceHandler.Trace.Trace[traceRow.Id].Regs;
                if (regs != null && regs.Count > 4)
                    updated_rsp = BitConverter.ToUInt64(regs[4], 0);
            }

            if (traceRow == null || !MemoryHandler.HasMemory(true) || traceRow.Id - 1 < 0)
            {
                var emptyDoc = new FlowDocument();
                if (updated_rsp != 0)
                {
                    var p = new Paragraph { Margin = new Thickness(0) };
                    p.Inlines.Add(new Run($" <--- RSP (0x{updated_rsp:X})") { Foreground = Brushes.Coral });
                    emptyDoc.Blocks.Add(p);
                }
                window.StackView.Document = emptyDoc;
                return;
            }

            int snapshotStep = overrideStepIndex ?? (traceRow.Id - 1);
            if (snapshotStep < 0)
            {
                FlowDocument emptyDoc = new FlowDocument();
                window.StackView.Document = emptyDoc;
                return;
            }

            var stack = MemoryHandler.GetMemoryStateAt(snapshotStep, true);
            if (stack == null || stack.Count == 0)
            {
                var emptyDoc = new FlowDocument();
                if (updated_rsp != 0)
                {
                    var p = new Paragraph { Margin = new Thickness(0) };
                    p.Inlines.Add(new Run($" <--- RSP (0x{updated_rsp:X})") { Foreground = Brushes.Coral });
                    emptyDoc.Blocks.Add(p);
                }
                window.StackView.Document = emptyDoc;
                return;
            }

            var flowDoc = new FlowDocument();
            var paragraph = new Paragraph { Margin = new Thickness(0) };
            flowDoc.Blocks.Add(paragraph);

            var memAccesses = traceRow.Mem;
            int alignment_counter = 0;
            var composedBuilder = new StringBuilder(16);
            var lineBytes = new List<byte>(16);
            ulong? blockStartAddress = null;
            int rsp_index = 0;
            bool rspRendered = false;
            Run? firstChangedRun = null;

            Action<ulong, string> WriteLine = (address, data) =>
            {
                ulong startAddr = address - (ulong)Math.Max(0, alignment_counter - 1);
                bool isAccessLine = false;
                if (memAccesses != null)
                {
                    for (int m = 0; m < memAccesses.Count; m++)
                    {
                        if (memAccesses[m].Address >= startAddr && memAccesses[m].Address < address + 1)
                        {
                            isAccessLine = true;
                            break;
                        }
                    }
                }

                bool isFocusLine = focusAddress.HasValue && focusAddress.Value >= startAddr && focusAddress.Value <= address;
                var addrBrush = isAccessLine ? Brushes.Red : (isFocusLine ? Brushes.Cyan : Brushes.DarkGoldenrod);
                var dataBrush = isAccessLine ? Brushes.Red : (isFocusLine ? Brushes.Cyan : Brushes.White);

                var addrRun = new Run($"{HexPrefix}{address:X} : ") { Foreground = addrBrush };
                if (isFocusLine)
                {
                    firstChangedRun = addrRun;
                }
                else if (isAccessLine && firstChangedRun == null && !focusAddress.HasValue)
                {
                    firstChangedRun = addrRun;
                }

                paragraph.Inlines.Add(addrRun);
                paragraph.Inlines.Add(new Run($"{HexPrefix}{data}") { Foreground = dataBrush });

                if (lineBytes.Count > 0)
                {
                    string ascii = StringLiteralResolver.FormatMemoryLineAscii(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(lineBytes));
                    paragraph.Inlines.Add(new Run($"  | {ascii}") { Foreground = Brushes.Gray });
                }

                if (address == stack_alignment_base)
                {
                    paragraph.Inlines.Add(new Run(" (BASE)") { Foreground = Brushes.Red });
                }

                if (rsp_index != 0)
                {
                    paragraph.Inlines.Add(new Run($"  <--- RSP (past {rsp_index}th byte)") { Foreground = Brushes.Coral });
                    rspRendered = true;
                }

                paragraph.Inlines.Add(new LineBreak());
                composedBuilder.Clear();
                lineBytes.Clear();
                alignment_counter = 0;
                rsp_index = 0;
            };

            // If updated_rsp is above the highest address in stack, mark it at the top
            ulong highestKey = stack.First().Key;
            if (updated_rsp > highestKey)
            {
                paragraph.Inlines.Add(new Run($" <--- RSP (0x{updated_rsp:X})") { Foreground = Brushes.Coral });
                paragraph.Inlines.Add(new LineBreak());
                long diff = (long)updated_rsp - (long)highestKey;
                if (diff > 1)
                {
                    paragraph.Inlines.Add(new Run($"PADDING : 0x{diff - 1:X}") { Foreground = Brushes.Gray });
                    paragraph.Inlines.Add(new LineBreak());
                }
                rspRendered = true;
            }

            KeyValuePair<ulong, byte> prev = default;
            bool hasPrev = false;

            foreach (var entry in stack)
            {
                if (!blockStartAddress.HasValue)
                {
                    blockStartAddress = entry.Key;
                }

                if (hasPrev && prev.Key - entry.Key > 1)
                {
                    if (composedBuilder.Length > 0)
                    {
                        WriteLine(blockStartAddress.HasValue ? blockStartAddress.Value : prev.Key, composedBuilder.ToString());
                    }

                    long difference = (long)prev.Key - (long)entry.Key;
                    paragraph.Inlines.Add(new Run($"PADDING : 0x{difference - 1:X}") { Foreground = Brushes.Gray });
                    if (updated_rsp > entry.Key && updated_rsp < prev.Key)
                    {
                        paragraph.Inlines.Add(new Run($" <--- RSP (past byte 0x{prev.Key - updated_rsp:X})") { Foreground = Brushes.Coral });
                        rspRendered = true;
                    }
                    paragraph.Inlines.Add(new LineBreak());
                    blockStartAddress = entry.Key;
                    composedBuilder.Clear();
                    lineBytes.Clear();
                    alignment_counter = 0;
                    rsp_index = 0;
                }

                composedBuilder.Append(entry.Value.ToString("X2"));
                lineBytes.Add(entry.Value);
                alignment_counter++;

                if (entry.Key == updated_rsp)
                {
                    rsp_index = alignment_counter;
                }

                if (stack_alignment_base + (ulong)stack_alignment == entry.Key)
                {
                    if (alignment_counter > 0)
                    {
                        WriteLine(blockStartAddress.HasValue ? blockStartAddress.Value : entry.Key, composedBuilder.ToString());
                    }
                    blockStartAddress = null;
                }
                else if (alignment_counter >= stack_alignment)
                {
                    if (blockStartAddress.HasValue)
                    {
                        WriteLine(blockStartAddress.Value, composedBuilder.ToString());
                    }
                    blockStartAddress = null;
                }

                prev = entry;
                hasPrev = true;
            }

            if (composedBuilder.Length > 0 && hasPrev)
            {
                WriteLine(blockStartAddress.HasValue ? blockStartAddress.Value : prev.Key, composedBuilder.ToString());
            }

            // If updated_rsp was below the lowest address in stack, mark it at the bottom
            if (!rspRendered && updated_rsp != 0 && hasPrev && updated_rsp < prev.Key)
            {
                long difference = (long)prev.Key - (long)updated_rsp;
                if (difference > 1)
                {
                    paragraph.Inlines.Add(new Run($"PADDING : 0x{difference - 1:X}") { Foreground = Brushes.Gray });
                    paragraph.Inlines.Add(new LineBreak());
                }
                paragraph.Inlines.Add(new Run($" <--- RSP (0x{updated_rsp:X})") { Foreground = Brushes.Coral });
                paragraph.Inlines.Add(new LineBreak());
                rspRendered = true;
            }

            UpdateRichTextBoxDocument(window.StackView, flowDoc, firstChangedRun);
        }

        void UpdateHeap(ulong? focusAddress = null, int? overrideStepIndex = null)
        {
            if (traceRow == null || !MemoryHandler.HasMemory(false) || (!overrideStepIndex.HasValue && traceRow.Id - 1 < 0))
            {
                window.HeapView.Document = new FlowDocument();
                return;
            }

            var heap = MemoryHandler.GetMemoryStateAt(overrideStepIndex ?? (traceRow.Id - 1), false);
            if (heap == null || heap.Count == 0)
            {
                window.HeapView.Document = new FlowDocument();
                return;
            }

            var flowDoc = new FlowDocument();
            var paragraph = new Paragraph { Margin = new Thickness(0) };
            flowDoc.Blocks.Add(paragraph);

            var memAccesses = traceRow.Mem;
            int alignment_counter = 0;
            var composedBuilder = new StringBuilder(16);
            var lineBytes = new List<byte>(16);
            ulong? blockStartAddress = null;
            Run? firstChangedRun = null;

            Action<ulong, string> WriteLine = (address, data) =>
            {
                ulong startAddr = address - (ulong)Math.Max(0, alignment_counter - 1);
                bool isAccessLine = false;
                if (memAccesses != null)
                {
                    for (int m = 0; m < memAccesses.Count; m++)
                    {
                        if (memAccesses[m].Address >= startAddr && memAccesses[m].Address < address + 1)
                        {
                            isAccessLine = true;
                            break;
                        }
                    }
                }

                bool isFocusLine = focusAddress.HasValue && focusAddress.Value >= startAddr && focusAddress.Value <= address;
                var addrBrush = isAccessLine ? Brushes.Red : (isFocusLine ? Brushes.Cyan : Brushes.DarkGoldenrod);
                var dataBrush = isAccessLine ? Brushes.Red : (isFocusLine ? Brushes.Cyan : Brushes.White);

                var addrRun = new Run($"{HexPrefix}{address:X} : ") { Foreground = addrBrush };
                if (isFocusLine)
                {
                    firstChangedRun = addrRun;
                }
                else if (isAccessLine && firstChangedRun == null && !focusAddress.HasValue)
                {
                    firstChangedRun = addrRun;
                }

                paragraph.Inlines.Add(addrRun);
                paragraph.Inlines.Add(new Run($"{HexPrefix}{data}") { Foreground = dataBrush });

                if (lineBytes.Count > 0)
                {
                    string ascii = StringLiteralResolver.FormatMemoryLineAscii(System.Runtime.InteropServices.CollectionsMarshal.AsSpan(lineBytes));
                    paragraph.Inlines.Add(new Run($"  | {ascii}") { Foreground = Brushes.Gray });
                }

                if (address == heap_alignment_base)
                {
                    paragraph.Inlines.Add(new Run(" (BASE)") { Foreground = Brushes.Red });
                }

                paragraph.Inlines.Add(new LineBreak());
                composedBuilder.Clear();
                lineBytes.Clear();
                alignment_counter = 0;
            };

            KeyValuePair<ulong, byte> prev = default;
            bool hasPrev = false;

            foreach (var entry in heap)
            {
                if (!blockStartAddress.HasValue)
                {
                    blockStartAddress = entry.Key;
                }

                if (hasPrev && prev.Key - entry.Key > 1)
                {
                    if (composedBuilder.Length > 0)
                    {
                        WriteLine(blockStartAddress.HasValue ? blockStartAddress.Value : prev.Key, composedBuilder.ToString());
                    }

                    long difference = (long)prev.Key - (long)entry.Key;
                    paragraph.Inlines.Add(new Run($"PADDING : 0x{difference - 1:X}") { Foreground = Brushes.Gray });
                    paragraph.Inlines.Add(new LineBreak());
                    blockStartAddress = entry.Key;
                    composedBuilder.Clear();
                    lineBytes.Clear();
                    alignment_counter = 0;
                }

                composedBuilder.Append(entry.Value.ToString("X2"));
                lineBytes.Add(entry.Value);
                alignment_counter++;

                if (heap_alignment_base + (ulong)heap_alignment == entry.Key)
                {
                    if (alignment_counter > 0)
                    {
                        WriteLine(blockStartAddress.HasValue ? blockStartAddress.Value : entry.Key, composedBuilder.ToString());
                    }
                    blockStartAddress = null;
                }
                else if (alignment_counter >= heap_alignment)
                {
                    if (blockStartAddress.HasValue)
                    {
                        WriteLine(blockStartAddress.Value, composedBuilder.ToString());
                    }
                    blockStartAddress = null;
                }

                prev = entry;
                hasPrev = true;
            }

            if (composedBuilder.Length > 0 && hasPrev)
            {
                WriteLine(blockStartAddress.HasValue ? blockStartAddress.Value : prev.Key, composedBuilder.ToString());
            }

            UpdateRichTextBoxDocument(window.HeapView, flowDoc, firstChangedRun);
        }

        private static void UpdateRichTextBoxDocument(RichTextBox rtb, FlowDocument flowDoc, Run? firstChangedRun)
        {
            double prevOffset = rtb.VerticalOffset;
            rtb.Document = flowDoc;

            if (!rtb.IsVisible) return;

            rtb.UpdateLayout();

            if (firstChangedRun != null)
            {
                rtb.ScrollToVerticalOffset(prevOffset);
                rtb.UpdateLayout();

                var rect = firstChangedRun.ContentStart.GetCharacterRect(LogicalDirection.Forward);
                double viewportHeight = rtb.ViewportHeight;
                if (viewportHeight > 0 && double.IsFinite(rect.Top) && double.IsFinite(rect.Bottom))
                {
                    bool isVisible = rect.Top >= 0 && rect.Bottom <= viewportHeight;
                    if (!isVisible)
                    {
                        double targetOffset = rtb.VerticalOffset + rect.Top - (viewportHeight / 2);
                        rtb.ScrollToVerticalOffset(Math.Max(0, targetOffset));
                        rtb.UpdateLayout();
                    }
                }
            }
            else
            {
                rtb.ScrollToVerticalOffset(prevOffset);
                rtb.UpdateLayout();
            }
        }

        private void ToggleHide()
        {
            if (traceRow == null) return;

            if (!hidden)
            {
                var ids = GraphHandler.GetRowIdsForIp(traceRow.Ip);
                if (ids != null)
                {
                    foreach (var id in ids)
                    {
                        hiddenRows.Add(id);
                        foreach (var instruction in window.InstructionViewItems)
                        {
                            if (instruction.CurrentTraceRow?.Id == id)
                            {
                                instruction.parent_panel.Opacity = hiddenOpacity;
                            }
                        }
                    }
                }
            }
            else
            {
                var ids = GraphHandler.GetRowIdsForIp(traceRow.Ip);
                if (ids != null)
                {
                    foreach (var id in ids)
                    {
                        hiddenRows.Remove(id);
                        DeObfus.deObHiddenRows.Remove(id);
                        foreach (var instruction in window.InstructionViewItems)
                        {
                            if (instruction.CurrentTraceRow?.Id == id)
                            {
                                instruction.parent_panel.Opacity = 1.0;
                            }
                        }
                    }
                }
            }
            hidden = !hidden;
        }

        private void FocusNextCommentBox(int direction)
        {
            for (int i = 0; i < window.InstructionViewItems.Count; i++)
            {
                if (this == window.InstructionViewItems[i])
                {
                    int nextIndex = i + direction;
                    if (nextIndex < 0 || nextIndex >= window.InstructionViewItems.Count)
                    {
                        if (window.ScrollControl(-direction))
                            FocusNextCommentBox(direction);
                        return;
                    }
                    if (window.InstructionViewItems[nextIndex] is WPF_TraceRow nextControl)
                    {
                        nextControl.comments.Focus();
                        nextControl.OnHover(null, null);
                    }
                    break;
                }
            }
        }

        private void PreviewOnKeyPressComments(object sender, KeyEventArgs e)
        {
            if (Keyboard.IsKeyDown(Key.LeftCtrl) || Keyboard.IsKeyDown(Key.RightCtrl))
            {
                if (e.Key is Key.G or Key.S or Key.F)
                {
                    e.Handled = true;
                    return;
                }
            }

            if (e.Key == Key.H && (Keyboard.IsKeyDown(Key.LeftCtrl) || Keyboard.IsKeyDown(Key.RightCtrl)))
            {
                ToggleHide();
            }

            if (e.Key == Key.Enter)
                FocusNextCommentBox(1);

            if (e.Key == Key.Down)
            {
                if (Keyboard.IsKeyDown(Key.LeftCtrl) || Keyboard.IsKeyDown(Key.RightCtrl))
                    FocusNextCommentBox(5);
                else
                    FocusNextCommentBox(1);
            }
            else if (e.Key == Key.Up)
            {
                if (Keyboard.IsKeyDown(Key.LeftCtrl) || Keyboard.IsKeyDown(Key.RightCtrl))
                    FocusNextCommentBox(-5);
                else
                    FocusNextCommentBox(-1);
            }
        }

        public void display_mnemonic_brief(bool displayMnemonicBrief)
        {
            mnemonicBrief.Visibility = displayMnemonicBrief ? Visibility.Visible : Visibility.Collapsed;
            comments.Visibility = displayMnemonicBrief ? Visibility.Collapsed : Visibility.Visible;
            UpdateAutoStringComment();
        }

        public void UpdateAutoStringComment()
        {
            if (traceRow == null ||
                window == null ||
                !window.showAutoStringComments ||
                mnemonicBrief.Visibility == Visibility.Visible ||
                isFocused ||
                !string.IsNullOrEmpty(comments.Text))
            {
                autoStringComment.Text = "";
                autoStringComment.Visibility = Visibility.Collapsed;
                comments.ToolTip = null;
                return;
            }

            var resolved = window.ResolveAutoStringForRow(traceRow);
            if (resolved == null)
            {
                autoStringComment.Text = "";
                autoStringComment.Visibility = Visibility.Collapsed;
                comments.ToolTip = null;
                return;
            }

            autoStringComment.Text = resolved.DisplayText;
            autoStringComment.Visibility = Visibility.Visible;
            comments.ToolTip = resolved.TooltipText;
        }

        private void OnDoubleClickMnemonic(object sender, MouseButtonEventArgs e)
        {
            ActivateBigMnemonicView();
        }

        private void OnKeyPressMnemonic(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter)
            {
                ActivateBigMnemonicView();
            }
        }

        private void ActivateBigMnemonicView()
        {
            window.MainView.Visibility = Visibility.Collapsed;
            window.MnemonicReaderScrollView.Visibility = Visibility.Visible;
            window.MnemonicReader.Content = mnemonic;
        }

        private void TextChangedComments(object sender, TextChangedEventArgs e)
        {
            if (traceRow == null) return;
            bool changed = traceRow.comments != comments.Text;
            traceRow.comments = comments.Text;
            if (changed && isFocused)
                window.TraceMiniTimeline?.InvalidateMarkers();
            if (isFocused)
                window.SyncBookmarkComment(traceRow.Id, comments.Text);

            if (window.addressBasedCommenting && isFocused)
            {
                var ids = GraphHandler.GetRowIdsForIp(traceRow.Ip);
                if (ids != null && TraceHandler.Trace != null)
                {
                    foreach (var id in ids)
                    {
                        if (id >= 0 && id < TraceHandler.Trace.Trace.Count)
                            TraceHandler.Trace.Trace[id].comments = comments.Text;

                        window.SyncBookmarkComment(id, comments.Text);

                        foreach (var instruction in window.InstructionViewItems)
                        {
                            if (instruction.CurrentTraceRow?.Id == id)
                            {
                                instruction.comments.Text = comments.Text;
                            }
                        }
                    }
                }
            }

            UpdateAutoStringComment();
        }

        private void Comments_LostFocus(object sender, RoutedEventArgs e)
        {
            isFocused = false;
            UpdateAutoStringComment();
        }

        private void Comments_GotFocus(object sender, RoutedEventArgs e)
        {
            isFocused = true;
            UpdateAutoStringComment();
            if (traceRow != null)
            {
                window.CurrentHoveredRow = this;
                window.CurrentHoveredTraceRowId = traceRow.Id;
            }
        }

        private void disasm_MouseDown(object sender, MouseButtonEventArgs e)
        {
            if (e.LeftButton != MouseButtonState.Pressed) return;
            Point mousePosition = Mouse.GetPosition(disasm);
            TextPointer textPointer = disasm.GetPositionFromPoint(mousePosition, true);

            if (textPointer == null || string.IsNullOrWhiteSpace(textPointer.GetTextInRun(LogicalDirection.Forward)))
                return;

            TextPointer wordStart = textPointer;
            TextPointer wordEnd = textPointer;

            while (wordStart != null && wordStart.GetPointerContext(LogicalDirection.Backward) == TextPointerContext.Text)
            {
                string textRun = wordStart.GetTextInRun(LogicalDirection.Backward);
                if (string.IsNullOrEmpty(textRun) || char.IsWhiteSpace(textRun.Last()))
                    break;
                wordStart = wordStart.GetPositionAtOffset(-1, LogicalDirection.Backward);
            }

            while (wordEnd != null && wordEnd.GetPointerContext(LogicalDirection.Forward) == TextPointerContext.Text)
            {
                string textRun = wordEnd.GetTextInRun(LogicalDirection.Forward);
                if (string.IsNullOrEmpty(textRun) || char.IsWhiteSpace(textRun.First()))
                    break;
                wordEnd = wordEnd.GetPositionAtOffset(1, LogicalDirection.Forward);
            }

            if (wordStart != null && wordEnd != null)
            {
                var wordRange = new TextRange(wordStart, wordEnd);
                string wordUnderMouse = wordRange.Text.Trim();

                foreach (var registerFamily in DeObfus.registerFamiliesSSE)
                {
                    foreach (var register in registerFamily.Value)
                    {
                        if (wordUnderMouse.Equals(register, StringComparison.OrdinalIgnoreCase))
                        {
                            highlightedRegisterFamily = highlightedRegisterFamily == registerFamily.Key
                                ? ""
                                : registerFamily.Key;

                            window.RefreshView();
                            return;
                        }
                    }
                }
            }
        }

        public void SetColumnWidths(double w0, double w1, double w2, double w3, double w4)
        {
            if (w0 > 0) col0.Width = new GridLength(w0);
            if (w1 > 0) col1.Width = new GridLength(w1);
            if (w2 > 0) col2.Width = new GridLength(w2);
            if (w3 > 0) col3.Width = new GridLength(w3);
            if (w4 > 0) col4.Width = new GridLength(w4);
        }

        private void Copy_Click(object sender, RoutedEventArgs e)
        {
            if (sender is MenuItem menuItem && menuItem.Parent is ContextMenu contextMenu)
            {
                string textToCopy = "";
                if (contextMenu.PlacementTarget is TextBlock sourceTextBlock)
                {
                    textToCopy = sourceTextBlock.Text;
                    if (textToCopy == "" && traceRow != null)
                    {
                        if (sourceTextBlock == disasm)
                            textToCopy = traceRow.Disasm;
                        else if (sourceTextBlock == changes && traceRow.Regchanges != null)
                            textToCopy = string.Concat(traceRow.Regchanges);
                    }
                }
                else if (contextMenu.PlacementTarget is TextBox tb)
                {
                    textToCopy = tb.SelectedText.Length > 0 ? tb.SelectedText : tb.Text;
                }
                else if (traceRow != null)
                {
                    textToCopy = traceRow.Disasm;
                }

                if (!string.IsNullOrEmpty(textToCopy))
                    Clipboard.SetText(textToCopy);
            }
        }

        private static bool TrySetClipboardText(string text)
        {
            if (string.IsNullOrEmpty(text)) return false;
            try
            {
                Clipboard.SetText(text);
                return true;
            }
            catch
            {
                return false;
            }
        }

        private string GetTokenUnderPointer(TextBlock tb)
        {
            try
            {
                Point pt = Mouse.GetPosition(tb);
                TextPointer tp = tb.GetPositionFromPoint(pt, true);
                if (tp == null) return "";

                TextPointer start = tp;
                TextPointer end = tp;
                while (start != null && start.GetPointerContext(LogicalDirection.Backward) == TextPointerContext.Text)
                {
                    string run = start.GetTextInRun(LogicalDirection.Backward);
                    if (string.IsNullOrEmpty(run) || char.IsWhiteSpace(run.Last()) || run.Last() is ',' or '[' or ']' or ':' or '*' or '+' or '-')
                        break;
                    start = start.GetPositionAtOffset(-1, LogicalDirection.Backward);
                }
                while (end != null && end.GetPointerContext(LogicalDirection.Forward) == TextPointerContext.Text)
                {
                    string run = end.GetTextInRun(LogicalDirection.Forward);
                    if (string.IsNullOrEmpty(run) || char.IsWhiteSpace(run.First()) || run.First() is ',' or '[' or ']' or ':' or '*' or '+' or '-')
                        break;
                    end = end.GetPositionAtOffset(1, LogicalDirection.Forward);
                }
                if (start == null || end == null) return "";
                return new TextRange(start, end).Text.Trim();
            }
            catch
            {
                return "";
            }
        }

        private void CopyAddress_Click(object sender, RoutedEventArgs e)
        {
            if (traceRow == null) return;
            string text = SmartCopyFormatter.FormatAddress(traceRow.Ip);
            if (TrySetClipboardText(text))
                window.ShowStatusToast(SmartCopyFormatter.FormatShortToastPreview("copied: ", text));
        }

        private void CopyModuleRva_Click(object sender, RoutedEventArgs e)
        {
            if (traceRow == null) return;
            bool hasMod = SmartCopyFormatter.TryResolveModuleAndRva(TraceHandler.Trace, traceRow.Ip, out string mod, out uint rva, traceRow.Id);
            string text = SmartCopyFormatter.FormatModulePlusRva(traceRow.Ip, mod, rva, hasMod);
            if (TrySetClipboardText(text))
                window.ShowStatusToast(SmartCopyFormatter.FormatShortToastPreview("copied: ", text));
        }

        private void CopyRegValue_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrEmpty(_contextRegValue)) return;
            if (TrySetClipboardText(_contextRegValue))
                window.ShowStatusToast(SmartCopyFormatter.FormatShortToastPreview($"copied {_contextRegName.ToUpperInvariant()}: ", _contextRegValue));
        }

        private void CopyRow_Click(object sender, RoutedEventArgs e)
        {
            if (traceRow == null) return;
            string changesText = traceRow.Regchanges != null ? string.Concat(traceRow.Regchanges) : "";
            string rowText = $"#: {id.Text} | {address.Text} | {traceRow.Disasm} | {changesText} | {comments.Text}";
            if (TrySetClipboardText(rowText))
                window.ShowStatusToast($"copied row #{traceRow.Id}");
        }

        private void MarkUnmarkAsBlockStart_Click(object sender, RoutedEventArgs e)
        {
            if (traceRow == null) return;
            if (traceRow.isBlockStart)
            {
                traceRow.isBlockStart = false;
                traceRow.block = "";
                block_panel.Visibility = Visibility.Collapsed;
                block.Text = "";
                if (window.ActiveTrace != null) window.ActiveTrace.BlocksDirty = true;
            }
            else
            {
                string defaultName = string.IsNullOrWhiteSpace(traceRow.block) ? $"Block {traceRow.Id}" : traceRow.block;
                var input = new InputDialog("Enter block name:", defaultName);
                input.ShowDialog();
                if (input.IsSuccess)
                {
                    string chosen = input.GetResult();
                    if (string.IsNullOrWhiteSpace(chosen))
                        chosen = defaultName;

                    traceRow.isBlockStart = true;
                    traceRow.block = chosen;
                    block.Text = chosen;
                    block_panel.Visibility = Visibility.Visible;
                    if (window.ActiveTrace != null) window.ActiveTrace.BlocksDirty = true;

                    Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Input, () =>
                    {
                        block.Focus();
                        block.SelectAll();
                    });
                }
            }
        }

        private void RenameBlock_Click(object sender, RoutedEventArgs e)
        {
            PromptRenameBlock();
        }

        public void PromptRenameBlock()
        {
            if (traceRow == null) return;
            if (traceRow.isBlockStart)
            {
                var input = new InputDialog("Enter block name:", traceRow.block);
                input.ShowDialog();
                if (input.IsSuccess)
                {
                    string chosen = input.GetResult();
                    traceRow.block = chosen;
                    block.Text = chosen;
                    if (window.ActiveTrace != null) window.ActiveTrace.BlocksDirty = true;
                }
            }
            else
            {
                MarkUnmarkAsBlockStart_Click(this, new RoutedEventArgs());
            }
        }

        private void AddOrRemoveBookmark_Click(object sender, RoutedEventArgs e)
        {
            if (traceRow == null) return;
            window.AddOrRemoveBookmark(traceRow);
        }

        private void ShowOrRemove_Click(object sender, RoutedEventArgs e)
        {
            ToggleHide();
        }

        private void ContextMenu_Opened(object sender, RoutedEventArgs e)
        {
            window.DimmingOverlay.Visibility = Visibility.Visible;
            if (sender is ContextMenu cm && traceRow != null)
            {
                var markItem = cm.Items.OfType<MenuItem>().FirstOrDefault(x => x.Name == "MarkUnmarkAsBlockStart");
                var renameItem = cm.Items.OfType<MenuItem>().FirstOrDefault(x => x.Name == "RenameBlockMenuItem");
                var bookmarkItem = cm.Items.OfType<MenuItem>().FirstOrDefault(x => x.Name == "AddOrRemoveBookmark");
                var sliceItem = cm.Items.OfType<MenuItem>().FirstOrDefault(x => x.Name == "BackwardSlice");
                var taintItem = cm.Items.OfType<MenuItem>().FirstOrDefault(x => x.Name == "ForwardTaint");
                var clearSliceItem = cm.Items.OfType<MenuItem>().FirstOrDefault(x => x.Name == "ClearSliceFilter");
                var devirtItem = cm.Items.OfType<MenuItem>().FirstOrDefault(x => x.Name == "DevirtualizeFunction");
                var copyModRvaItem = cm.Items.OfType<MenuItem>().FirstOrDefault(x => x.Name == "CopyModuleRva");
                var copyRegItem = cm.Items.OfType<MenuItem>().FirstOrDefault(x => x.Name == "CopyRegValue");
                var followMemItem = cm.Items.OfType<MenuItem>().FirstOrDefault(x => x.Name == "FollowInMemory");
                var followMemAltItem = cm.Items.OfType<MenuItem>().FirstOrDefault(x => x.Name == "FollowInMemoryAlt");

                if (copyModRvaItem != null)
                {
                    bool hasMod = SmartCopyFormatter.TryResolveModuleAndRva(TraceHandler.Trace, traceRow.Ip, out string mod, out uint rva, traceRow.Id);
                    copyModRvaItem.Header = hasMod
                        ? $"Copy module+RVA ({mod}+0x{rva:X})"
                        : $"Copy module+RVA (0x{traceRow.Ip:X})";
                }

                if (copyRegItem != null)
                {
                    _contextRegName = "";
                    _contextRegValue = "";
                    TextBlock? targetTb = cm.PlacementTarget as TextBlock;
                    if (targetTb == disasm || targetTb == changes)
                    {
                        string token = GetTokenUnderPointer(targetTb);
                        if (SmartCopyFormatter.TryExtractRegisterName(token, out string canonical) &&
                            SmartCopyFormatter.TryFormatRegisterValue(traceRow, canonical, out string regVal))
                        {
                            _contextRegName = canonical;
                            _contextRegValue = regVal;
                        }
                    }

                    if (!string.IsNullOrEmpty(_contextRegValue))
                    {
                        copyRegItem.Header = $"Copy {_contextRegName.ToUpperInvariant()} value ({_contextRegValue})";
                        copyRegItem.Visibility = Visibility.Visible;
                    }
                    else
                    {
                        copyRegItem.Visibility = Visibility.Collapsed;
                    }
                }

                if (followMemItem != null)
                {
                    _contextFollowAddr = 0;
                    _contextFollowIsStack = false;
                    _contextFollowStep = null;
                    _contextFollowAltAddr = 0;
                    _contextFollowAltIsStack = false;
                    _contextFollowAltStep = null;

                    ulong? preferredAddr = null;
                    if (!string.IsNullOrEmpty(_contextRegValue) &&
                        ulong.TryParse(_contextRegValue.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? _contextRegValue[2..] : _contextRegValue,
                            System.Globalization.NumberStyles.HexNumber,
                            System.Globalization.CultureInfo.InvariantCulture,
                            out ulong parsedReg))
                    {
                        preferredAddr = parsedReg;
                    }

                    var targets = MemoryHandler.ActiveState.FindFollowTargets(traceRow, preferredAddr);
                    if (targets.Count > 0)
                    {
                        var primary = targets[0];
                        _contextFollowAddr = primary.Address;
                        _contextFollowIsStack = primary.IsStack;
                        _contextFollowStep = primary.AtStepIndex;
                        string region = primary.IsStack ? "Stack" : "Heap";
                        string stepSuffix = primary.AtStepIndex.HasValue ? $" · #{primary.AtStepIndex.Value}" : "";
                        followMemItem.Header = primary.ViaAddress.HasValue
                            ? $"Follow in {region} (0x{primary.Address:X} ← *0x{primary.ViaAddress.Value:X}{stepSuffix})"
                            : $"Follow in {region} (0x{primary.Address:X}{stepSuffix})";
                        followMemItem.IsEnabled = true;
                        followMemItem.Visibility = Visibility.Visible;
                    }
                    else
                    {
                        ulong? unmappedPtr = preferredAddr;
                        if (!unmappedPtr.HasValue || !StringLiteralResolver.IsPlausiblePointer(unmappedPtr.Value))
                        {
                            unmappedPtr = null;
                            if (traceRow.Mem != null)
                            {
                                for (int i = 0; i < traceRow.Mem.Count; i++)
                                {
                                    var m = traceRow.Mem[i];
                                    if (m != null && m.size == 8 && StringLiteralResolver.IsPlausiblePointer(m.Value))
                                    {
                                        unmappedPtr = m.Value;
                                        break;
                                    }
                                }
                            }
                            if (!unmappedPtr.HasValue && traceRow.Regchanges != null && traceRow.Regchanges.Count >= 6)
                            {
                                for (int i = 0; i + 5 < traceRow.Regchanges.Count; i += 6)
                                {
                                    string raw = traceRow.Regchanges[i + 4].Trim();
                                    if (ulong.TryParse(raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? raw[2..] : raw,
                                            System.Globalization.NumberStyles.HexNumber,
                                            System.Globalization.CultureInfo.InvariantCulture,
                                            out ulong rv) && StringLiteralResolver.IsPlausiblePointer(rv))
                                    {
                                        unmappedPtr = rv;
                                        break;
                                    }
                                }
                            }
                        }

                        if (unmappedPtr.HasValue)
                        {
                            followMemItem.Header = $"Follow 0x{unmappedPtr.Value:X} (not in trace memory)";
                            followMemItem.IsEnabled = false;
                            followMemItem.Visibility = Visibility.Visible;
                        }
                        else
                        {
                            followMemItem.Visibility = Visibility.Collapsed;
                        }
                    }

                    if (followMemAltItem != null)
                    {
                        if (targets.Count > 1)
                        {
                            var secondary = targets[1];
                            _contextFollowAltAddr = secondary.Address;
                            _contextFollowAltIsStack = secondary.IsStack;
                            _contextFollowAltStep = secondary.AtStepIndex;
                            string altRegion = secondary.IsStack ? "Stack" : "Heap";
                            string altStepSuffix = secondary.AtStepIndex.HasValue ? $" · #{secondary.AtStepIndex.Value}" : "";
                            followMemAltItem.Header = $"Follow ptr in {altRegion} (0x{secondary.Address:X}{altStepSuffix})";
                            followMemAltItem.Visibility = Visibility.Visible;
                        }
                        else
                        {
                            followMemAltItem.Visibility = Visibility.Collapsed;
                        }
                    }
                }

                if (markItem != null)
                {
                    markItem.Header = traceRow.isBlockStart ? "Remove Block Start" : "Mark As Block Start...";
                }
                if (renameItem != null)
                {
                    renameItem.Visibility = traceRow.isBlockStart ? Visibility.Visible : Visibility.Collapsed;
                }
                if (bookmarkItem != null)
                {
                    bool isBookmarked = window.IsBookmarked(traceRow.Id);
                    bookmarkItem.Header = isBookmarked ? "Remove Bookmark" : "Add Bookmark";
                }
                if (sliceItem != null)
                {
                    sliceItem.Header = $"Backward Slice from #{traceRow.Id}";
                    sliceItem.InputGestureText = "Ctrl+S";
                }
                if (taintItem != null)
                {
                    taintItem.Header = $"Forward Taint from #{traceRow.Id}";
                    taintItem.InputGestureText = "Ctrl+T";
                }
                if (clearSliceItem != null)
                {
                    bool filterActive = BackwardSlicer.IsActive || ForwardTaintAnalyzer.IsActive;
                    clearSliceItem.Visibility = filterActive ? Visibility.Visible : Visibility.Collapsed;
                    if (BackwardSlicer.IsActive)
                    {
                        clearSliceItem.Header = $"Clear Slice Filter ({BackwardSlicer.IncludedRows.Count} rows active)";
                    }
                    else if (ForwardTaintAnalyzer.IsActive)
                    {
                        clearSliceItem.Header = $"Clear Taint Filter ({ForwardTaintAnalyzer.IncludedRows.Count} rows active)";
                    }
                }
                if (devirtItem != null)
                {
                    if (TraceHandler.Trace != null && TraceAddressResolver.TryExtractCallTarget(TraceHandler.Trace, traceRow.Id, out ulong callTarget))
                        devirtItem.Header = $"Devirtualize Call Target (0x{callTarget:X})";
                    else
                        devirtItem.Header = $"Devirtualize Function at 0x{traceRow.Ip:X}";
                }
            }
        }

        private void DevirtualizeFunction_Click(object sender, RoutedEventArgs e)
        {
            if (traceRow == null || TraceHandler.Trace == null) return;
            window.DevirtualizeFromTraceRow(traceRow.Id);
        }

        private void BackwardSlice_Click(object sender, RoutedEventArgs e)
        {
            if (traceRow == null || TraceHandler.Trace == null) return;

            ForwardTaintAnalyzer.ClearTaint();
            var result = BackwardSlicer.RunSlice(TraceHandler.Trace, traceRow.Id);
            if (result.Success)
            {
                window.RefreshView();
            }
        }

        private void ForwardTaint_Click(object sender, RoutedEventArgs e)
        {
            if (traceRow == null || TraceHandler.Trace == null) return;

            BackwardSlicer.ClearSlice();
            var result = ForwardTaintAnalyzer.RunTaint(TraceHandler.Trace, traceRow.Id);
            if (result.Success)
            {
                window.RefreshView();
            }
        }

        private void ClearSliceFilter_Click(object sender, RoutedEventArgs e)
        {
            BackwardSlicer.ClearSlice();
            ForwardTaintAnalyzer.ClearTaint();
            window.RefreshView();
        }

        private void ContextMenu_Closed(object sender, RoutedEventArgs e)
        {
            window.DimmingOverlay.Visibility = Visibility.Collapsed;
        }

        private void block_MouseDoubleClick(object sender, MouseButtonEventArgs e)
        {
            if (traceRow == null || !traceRow.isBlockStart) return;
            PromptRenameBlock();
            e.Handled = true;
        }

        private void block_GotFocus(object sender, RoutedEventArgs e)
        {
            block.SelectAll();
        }

        private void block_PreviewKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter)
            {
                if (traceRow != null && traceRow.isBlockStart)
                    traceRow.block = block.Text;
                Keyboard.ClearFocus();
                e.Handled = true;
            }
            else if (e.Key == Key.Escape)
            {
                if (traceRow != null)
                    block.Text = traceRow.block;
                Keyboard.ClearFocus();
                e.Handled = true;
            }
        }

        private void block_LostFocus(object sender, RoutedEventArgs e)
        {
            if (traceRow != null && traceRow.isBlockStart)
            {
                if (string.IsNullOrWhiteSpace(block.Text))
                {
                    block.Text = $"Block_{traceRow.Id}";
                    traceRow.block = block.Text;
                }
            }
        }

        private void FollowInMemory_Click(object sender, RoutedEventArgs e)
        {
            if (traceRow == null || _contextFollowAddr == 0) return;
            window.FollowInMemoryView(this, _contextFollowAddr, _contextFollowIsStack, _contextFollowStep);
        }

        private void FollowInMemoryAlt_Click(object sender, RoutedEventArgs e)
        {
            if (traceRow == null || _contextFollowAltAddr == 0) return;
            window.FollowInMemoryView(this, _contextFollowAltAddr, _contextFollowAltIsStack, _contextFollowAltStep);
        }

        private void GotoInX64Dbg_Click(object sender, RoutedEventArgs e)
        {
            if (traceRow == null || traceRow.Ip == 0)
                return;
            bool hasMod = SmartCopyFormatter.TryResolveModuleAndRva(TraceHandler.Trace, traceRow.Ip, out string mod, out uint rva, traceRow.Id);
            string display = SmartCopyFormatter.FormatModulePlusRva(traceRow.Ip, mod, rva, hasMod);
            bool ok = TraceViewer.Core.Bridge.X64DbgCmdClient.TryGoto(traceRow.Ip, hasMod ? mod : null, hasMod ? rva : 0);
            if (window != null)
            {
                if (ok)
                {
                    window.Stats.Content = $"Sent goto {display} to x64dbg.";
                    window.ShowStatusToast(SmartCopyFormatter.FormatShortToastPreview("jumped \u2192 ", display));
                }
                else
                {
                    string err = TraceViewer.Core.Bridge.X64DbgCmdClient.LastError;
                    string shortErr = string.IsNullOrWhiteSpace(err) ? "pipe not connected" : err;
                    window.Stats.Content = $"x64dbg goto failed: {shortErr}";
                    window.ShowStatusToast(SmartCopyFormatter.FormatShortToastPreview("goto failed: ", shortErr, 48), isError: true);
                }
            }
        }

        private void block_TextChanged(object sender, TextChangedEventArgs e)
        {
            if (traceRow != null && traceRow.isBlockStart && traceRow.block != block.Text)
            {
                traceRow.block = block.Text;
                if (window.ActiveTrace != null) window.ActiveTrace.BlocksDirty = true;
            }
        }
    }
}