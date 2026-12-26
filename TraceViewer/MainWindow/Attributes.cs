using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Effects;
using System.Windows.Shapes;
using TraceViewer.Core;

namespace TraceViewer
{
    public class Option
    {
        public bool option;

        public Option(bool option)
        {
            this.option = option;
        }

        public static implicit operator bool(Option o)
        {
            return o.option;
        }

        public static implicit operator Option(bool b)
        {
            return new Option(b);
        }
    }

    public partial class MainWindow : Window
    {
        // MainWindow
        public bool _toggleFpu = true;

        public bool _toggleMnemonic = true;
        public bool _toggleStack = true;

        private string _current_project_path = "";
        private string original_title = "survivalizeed's Trace Viewer";
        public ScrollViewer InstructionsScrollViewer { get; set; }
        public WPF_TraceRow? CurrentHoveredRow;
        public int CurrentHoveredTraceRowId = -1;
        public int CurrentTopIndex = 0;
        public ObservableCollection<WPF_TraceRow> InstructionViewItems = new();
        public ObservableCollection<WPF_RegisterRow> RegisterViewItems = new();

        // BookmarksView
        public ObservableCollection<BookmarkItem> BookmarkViewItems = new();

        // Multi-trace tabs (ImHex-style)
        public ObservableCollection<TraceDocument> OpenTraces { get; } = new();
        public TraceDocument? ActiveTrace { get; private set; }
        private readonly object _saveLock = new();
        private bool _isLoadingTraceOrProject;

        // InstructionsView
        public int index = TraceHandler.load_count; // Maintained for backwards compatibility

        // Appearance
        private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;


        // Graph
        private List<Node> nodes = new List<Node>();
        private Node? currentlyDraggingNode = null;
        private Point dragStartPoint;
        private Point initialNodePosition;
        private Node? selectedNode = null;
        private Brush defaultLineBrush = Brushes.White;
        private Brush defaultArrowFillBrush = Brushes.Coral;
        private Brush defaultArrowStrokeBrush = Brushes.Coral;
        private Brush highlightBrush = Brushes.Coral;

        private const double ConnectionOffset = 3.0;
        private const double Epsilon = 0.1;
        private const double ArrowSpacing = 120.0f;

        private List<(int, int)> connections;
        public IReadOnlyList<Node> Nodes => nodes.AsReadOnly();


        private readonly DropShadowEffect glowEffect = new DropShadowEffect
        {
            Color = Colors.White,
            BlurRadius = 10,
            ShadowDepth = 0,
            Opacity = 0.8
        };

        // Analysis
        public Option uselessAssignmentsAnalysis = true;
        public Option commentKnownObfuscations = true;
        public Option blockSlicing = true;
        public Option constantFolding = true;
        public Option runtimeNoOpDetection = true;
        public Option deadMemoryStoreDetection = true;
        public Option indirectControlFlowResolution = true;
        public Option mbaSimplification = true;
        public Option moveChainAndSpillFolding = true;
        public Option loopCollapsing = false;
        public Option stringAndCryptoDetection = true;
        public Option antiDebugAndExternalCalls = true;

        // EditorSettings
        public Option addressBasedCommenting = false;
        public Option showAutoStringComments = true;


    }
}
