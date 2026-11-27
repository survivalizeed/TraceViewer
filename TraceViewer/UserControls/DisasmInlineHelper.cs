using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using TraceViewer.Core;

namespace TraceViewer.UserControls
{
    /// <summary>
    /// Attached property that renders syntax-highlighted disassembly Inlines onto a TextBlock
    /// without Regex allocations, only for visible virtualized rows.
    /// </summary>
    public static class DisasmInlineHelper
    {
        public static readonly DependencyProperty DisasmTextProperty =
            DependencyProperty.RegisterAttached(
                "DisasmText",
                typeof(string),
                typeof(DisasmInlineHelper),
                new PropertyMetadata(null, OnDisasmTextChanged));

        public static string? GetDisasmText(DependencyObject obj) => (string?)obj.GetValue(DisasmTextProperty);
        public static void SetDisasmText(DependencyObject obj, string? value) => obj.SetValue(DisasmTextProperty, value);

        private static void OnDisasmTextChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
        {
            if (d is not TextBlock tb) return;

            tb.Inlines.Clear();
            string? text = e.NewValue as string;
            if (string.IsNullOrEmpty(text)) return;

            int start = 0;
            int len = text.Length;
            for (int i = 0; i < len; i++)
            {
                char c = text[i];
                if (c is ' ' or ',' or ':' or '[' or ']' or '*')
                {
                    if (i > start)
                    {
                        string tok = text.Substring(start, i - start);
                        tb.Inlines.Add(new Run(tok) { Foreground = SyntaxHighlighter.Check_Type(tok) });
                    }
                    string delim = text.Substring(i, 1);
                    tb.Inlines.Add(new Run(delim) { Foreground = SyntaxHighlighter.Check_Type(delim) });
                    start = i + 1;
                }
            }
            if (start < len)
            {
                string tail = text.Substring(start, len - start);
                tb.Inlines.Add(new Run(tail) { Foreground = SyntaxHighlighter.Check_Type(tail) });
            }
        }
    }
}
