using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace TraceViewer.Core
{
    /// <summary>
    /// Lightweight data-bound item for virtualized BookmarksView rows.
    /// </summary>
    public class BookmarkItem : INotifyPropertyChanged
    {
        private string _comment;

        public int RowId { get; }
        public string IdText { get; }
        public ulong Address { get; }
        public string AddressHex { get; }
        public string Disasm { get; }

        public string Comment
        {
            get => _comment;
            set
            {
                string next = value ?? "";
                if (_comment == next) return;
                _comment = next;
                OnPropertyChanged();

                if (TraceHandler.Trace?.Trace != null && RowId >= 0 && RowId < TraceHandler.Trace.Trace.Count)
                {
                    TraceHandler.Trace.Trace[RowId].comments = next;
                }

                if (System.Windows.Application.Current?.MainWindow is MainWindow window)
                {
                    foreach (var item in window.InstructionViewItems)
                    {
                        if (item.CurrentTraceRow?.Id == RowId)
                        {
                            item.comments.Text = next;
                        }
                    }
                }
            }
        }

        public BookmarkItem(int rowId, ulong address, string disasm, string comment)
        {
            RowId = rowId;
            IdText = rowId.ToString();
            Address = address;
            AddressHex = $"0x{address:X}";
            Disasm = disasm ?? "";
            _comment = comment ?? "";
        }

        public void SyncCommentFromTrace(string newComment)
        {
            string next = newComment ?? "";
            if (_comment == next) return;
            _comment = next;
            OnPropertyChanged(nameof(Comment));
        }

        public event PropertyChangedEventHandler? PropertyChanged;

        protected void OnPropertyChanged([CallerMemberName] string? name = null)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}
