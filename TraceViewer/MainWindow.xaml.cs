using System.Windows;
using TraceViewer.Core;

namespace TraceViewer
{
    public partial class MainWindow : Window
    {
        public MainWindow()
        {
            ProjectSessionManager.PurgeTempOnStartup();
            InitializeComponent();
            InstructionsView.Loaded += InstructionsView_Loaded;
            InstructionsView.ItemsSource = InstructionViewItems;
            RegistersView.ItemsSource = RegisterViewItems;
            BookmarksViewItemControl.ItemsSource = BookmarkViewItems;
            TraceTabsControl.ItemsSource = OpenTraces;
            PreviewKeyDown += MainWindow_PreviewKeyDown;
            SourceInitialized += MainWindow_SourceInitialized;

            InstructionsView.AllowDrop = true;
            InstructionsView.DragEnter += DragEnter;
            InstructionsView.DragLeave += DragLeave;
            InstructionsView.Drop += Drop;

            MainView.DragEnter += DragEnter;
            MainView.DragLeave += DragLeave;
            MainView.Drop += Drop;

            this.Loaded += MainWindow_Loaded;
            this.Closing += MainWindow_Closing;

            DumpulatorViewControl.SetMainWindow(this);
            DevirtualizerViewControl.SetMainWindow(this);

            DisasmViewButton_MouseDown(null, null);
        }

        private void SetTitle(string text, bool append)
        {
            Dispatcher.Invoke(() => { this.Title = append ? Title + text : text; });
        }

        public void RefreshView()
        {
            if (TraceHandler.Trace == null) return;
            ScrollTo(CurrentTopIndex);
            TraceMiniTimeline?.InvalidateMarkers();
        }
    }
}
