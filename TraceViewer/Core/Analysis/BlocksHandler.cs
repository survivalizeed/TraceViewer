using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace TraceViewer.Core.Analysis
{
    /// <summary>
    /// Lightweight data-bound item for virtualized BlocksView rows.
    /// </summary>
    public class BlockRowItem : INotifyPropertyChanged
    {
        private string _blockName;

        public int RowId { get; }
        public string IdText { get; }
        public ulong Address { get; }
        public string AddressHex { get; }

        public string BlockName
        {
            get => _blockName;
            set
            {
                string next = value ?? "";
                if (_blockName == next) return;
                _blockName = next;
                OnPropertyChanged();

                if (TraceHandler.Trace != null && RowId >= 0 && RowId < TraceHandler.Trace.Trace.Count)
                {
                    TraceHandler.Trace.Trace[RowId].block = next;
                }

                if (System.Windows.Application.Current?.MainWindow is MainWindow window)
                {
                    foreach (var item in window.InstructionViewItems)
                    {
                        if (item.CurrentTraceRow?.Id == RowId)
                        {
                            item.block.Text = next;
                        }
                    }
                }
            }
        }

        public BlockRowItem(int rowId, ulong address, string blockName)
        {
            RowId = rowId;
            IdText = rowId.ToString();
            Address = address;
            AddressHex = $"0x{address:X}";
            _blockName = string.IsNullOrWhiteSpace(blockName) ? $"Block_{rowId}" : blockName;
        }

        public event PropertyChangedEventHandler? PropertyChanged;

        protected void OnPropertyChanged([CallerMemberName] string? name = null)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }

    internal class BlocksHandler
    {
        public static List<BlockRowItem> BlocksItems { get; private set; } = [];

        public static void FillBlocks()
        {
            if (TraceHandler.Trace is null) return;

            var window = System.Windows.Application.Current?.MainWindow as MainWindow;
            if (window == null) return;

            var trace = TraceHandler.Trace.Trace;
            var items = new List<BlockRowItem>();
            for (int i = 0; i < trace.Count; i++)
            {
                var row = trace[i];
                if (row.isBlockStart)
                {
                    items.Add(new BlockRowItem(row.Id, row.Ip, row.block));
                }
            }

            BlocksItems = items;
            window.BlocksViewItemControl.ItemsSource = items;
            if (window.ActiveTrace != null)
                window.ActiveTrace.BlocksDirty = false;
        }

        public static void Clear(MainWindow? window = null)
        {
            BlocksItems = [];
            if (window != null)
                window.BlocksViewItemControl.ItemsSource = null;
        }
    }
}
