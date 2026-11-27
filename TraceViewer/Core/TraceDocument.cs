using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using TraceViewer.Core.Analysis;

namespace TraceViewer.Core
{
    /// <summary>
    /// Holds all in-memory data and per-tab UI/analysis state for a single loaded trace tab.
    /// </summary>
    public class TraceDocument : INotifyPropertyChanged
    {
        private string _displayName = "Untitled";
        private string _filePath = "";
        private bool _isActive;

        public string Id { get; set; } = Guid.NewGuid().ToString("N");

        public string DisplayName
        {
            get => _displayName;
            set
            {
                if (_displayName == value) return;
                _displayName = value;
                OnPropertyChanged();
            }
        }

        public string FilePath
        {
            get => _filePath;
            set
            {
                if (_filePath == value) return;
                _filePath = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(TooltipText));
            }
        }

        public bool IsActive
        {
            get => _isActive;
            set
            {
                if (_isActive == value) return;
                _isActive = value;
                OnPropertyChanged();
            }
        }

        public string TooltipText
        {
            get
            {
                string path = string.IsNullOrWhiteSpace(FilePath) ? DisplayName : FilePath;
                int rows = TraceData?.Trace.Count ?? 0;
                return $"{path}\n{rows:N0} rows";
            }
        }

        public TraceData TraceData { get; set; } = new();
        public TraceMemoryState MemoryState { get; set; } = new();
        public TraceGraphState GraphState { get; set; } = new();

        public HashSet<int> HiddenRows { get; set; } = [];
        public HashSet<int> DeObHiddenRows { get; set; } = [];
        public HashSet<int> FoldedHiddenRows { get; set; } = [];
        public Dictionary<int, string> FoldedAddedComments { get; set; } = [];
        public List<int> AnalyzerBlockIds { get; set; } = [];
        public AdvancedAnalysisState AnalysisState { get; set; } = new();

        public List<int> Bookmarks { get; set; } = [];
        public HashSet<int> BookmarkSet { get; set; } = [];
        public string Notes { get; set; } = "";

        public int ScrollTopIndex { get; set; }
        public ulong StackAlignmentBase { get; set; }
        public int StackAlignment { get; set; } = 8;
        public ulong HeapAlignmentBase { get; set; }
        public int HeapAlignment { get; set; } = 8;

        public string? DumpulatorScript { get; set; }
        public string? DumpFilePath { get; set; }
        public string? DumpFileName { get; set; }

        public bool BlocksDirty { get; set; } = true;

        public static string DeriveDisplayName(string? filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath))
                return "Trace";
            return Path.GetFileName(filePath);
        }

        public event PropertyChangedEventHandler? PropertyChanged;

        protected void OnPropertyChanged([CallerMemberName] string? name = null)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}
