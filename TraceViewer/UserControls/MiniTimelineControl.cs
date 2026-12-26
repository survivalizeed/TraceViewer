using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using TraceViewer.Core;
using TraceViewer.Core.Analysis;

namespace TraceViewer.UserControls
{
    /// <summary>
    /// Narrow vertical overview strip beside TraceScrollBar showing bookmarks,
    /// active slice/taint hits, and non-empty comments. Uses OnRender for O(bins) speed.
    /// </summary>
    public sealed class MiniTimelineControl : FrameworkElement
    {
        private static readonly Brush BackgroundBrush;
        private static readonly Pen BorderPen;
        private static readonly Brush ViewportBrush;
        private static readonly Brush CommentTickBrush;
        private static readonly Brush SliceTickBrush;
        private static readonly Brush TaintTickBrush;
        private static readonly Brush BookmarkTickBrush;

        private TraceData? _trace;
        private IReadOnlyCollection<int>? _bookmarks;
        private int _topIndex;
        private int _visibleCount = 1;
        private bool _markersDirty = true;
        private bool _renderScheduled;
        private bool _isDragging;
        private bool _lastFilterWasTaint;
        private List<TimelineMarker> _cachedMarkers = [];

        public event Action<int>? JumpRequested;

        static MiniTimelineControl()
        {
            BackgroundBrush = new SolidColorBrush(Color.FromRgb(0x12, 0x12, 0x12));
            BackgroundBrush.Freeze();

            var borderBrush = new SolidColorBrush(Color.FromRgb(0x2B, 0x2B, 0x2B));
            borderBrush.Freeze();
            BorderPen = new Pen(borderBrush, 1.0);
            BorderPen.Freeze();

            ViewportBrush = new SolidColorBrush(Color.FromArgb(0x28, 0xFF, 0xFF, 0xFF));
            ViewportBrush.Freeze();

            CommentTickBrush = new SolidColorBrush(Color.FromArgb(0xB0, 0x7A, 0x7A, 0x7A));
            CommentTickBrush.Freeze();

            SliceTickBrush = new SolidColorBrush(Color.FromArgb(0xD8, 0x7B, 0xA4, 0xB8));
            SliceTickBrush.Freeze();

            TaintTickBrush = new SolidColorBrush(Color.FromArgb(0xD8, 0xC2, 0x90, 0x64));
            TaintTickBrush.Freeze();

            BookmarkTickBrush = new SolidColorBrush(Color.FromArgb(0xF5, 0xEA, 0xEA, 0xEA));
            BookmarkTickBrush.Freeze();
        }

        public MiniTimelineControl()
        {
            Width = 10;
            MinWidth = 10;
            MaxWidth = 10;
            ClipToBounds = true;
            Cursor = Cursors.Hand;
            SnapsToDevicePixels = true;
            ToolTip = "Overview timeline (bookmarks, slice/taint hits, comments) — click or drag to jump";
        }

        public void SetSource(TraceData? trace, IReadOnlyCollection<int>? bookmarks, int topIndex, int visibleCount)
        {
            _trace = trace;
            _bookmarks = bookmarks;
            _topIndex = Math.Max(0, topIndex);
            _visibleCount = Math.Max(1, visibleCount);
            _markersDirty = true;
            ScheduleRender();
        }

        public void UpdateViewport(int topIndex, int visibleCount)
        {
            int nextTop = Math.Max(0, topIndex);
            int nextVis = Math.Max(1, visibleCount);
            if (_topIndex == nextTop && _visibleCount == nextVis)
                return;
            _topIndex = nextTop;
            _visibleCount = nextVis;
            InvalidateVisual();
        }

        public void InvalidateMarkers()
        {
            _markersDirty = true;
            ScheduleRender();
        }

        private void ScheduleRender()
        {
            if (_renderScheduled)
                return;
            _renderScheduled = true;
            Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Background, () =>
            {
                _renderScheduled = false;
                if (_markersDirty)
                {
                    RebuildMarkers();
                    _markersDirty = false;
                }
                InvalidateVisual();
            });
        }

        private void RebuildMarkers()
        {
            if (_trace == null || _trace.Trace.Count == 0)
            {
                _cachedMarkers = [];
                _lastFilterWasTaint = false;
                return;
            }

            IReadOnlyCollection<int>? sliceHits = null;
            if (BackwardSlicer.IsActive)
            {
                sliceHits = BackwardSlicer.IncludedRows;
                _lastFilterWasTaint = false;
            }
            else if (ForwardTaintAnalyzer.IsActive)
            {
                sliceHits = ForwardTaintAnalyzer.IncludedRows;
                _lastFilterWasTaint = true;
            }
            else
            {
                _lastFilterWasTaint = false;
            }

            int maxBins = Math.Clamp((int)Math.Max(64, ActualHeight), 64, 1024);
            _cachedMarkers = MiniTimelineCalculator.BuildMarkers(_trace, _bookmarks, sliceHits, maxBins);
        }

        protected override void OnRenderSizeChanged(SizeChangedInfo sizeInfo)
        {
            base.OnRenderSizeChanged(sizeInfo);
            if (Math.Abs(sizeInfo.PreviousSize.Height - sizeInfo.NewSize.Height) > 8.0)
            {
                _markersDirty = true;
                ScheduleRender();
            }
        }

        protected override void OnRender(DrawingContext dc)
        {
            double w = ActualWidth;
            double h = ActualHeight;
            if (w <= 0 || h <= 0)
                return;

            dc.DrawRectangle(BackgroundBrush, null, new Rect(0, 0, w, h));
            dc.DrawRectangle(null, BorderPen, new Rect(0.5, 0.5, Math.Max(0, w - 1), Math.Max(0, h - 1)));

            int total = _trace?.Trace.Count ?? 0;
            if (total <= 0)
                return;

            if (_markersDirty)
            {
                RebuildMarkers();
                _markersDirty = false;
            }

            // Viewport indicator band
            var (topFrac, heightFrac) = MiniTimelineCalculator.ComputeViewportRange(_topIndex, _visibleCount, total);
            double bandY = Math.Floor(topFrac * h);
            double bandH = Math.Max(2.0, Math.Ceiling(heightFrac * h));
            if (bandY + bandH > h) bandH = Math.Max(1.0, h - bandY);
            dc.DrawRectangle(ViewportBrush, null, new Rect(1, bandY, Math.Max(1, w - 2), bandH));

            double usableH = Math.Max(1.0, h - 2.0);
            Brush filterBrush = _lastFilterWasTaint ? TaintTickBrush : SliceTickBrush;

            // Draw markers in Z-order (comments -> slice/taint -> bookmarks)
            for (int i = 0; i < _cachedMarkers.Count; i++)
            {
                var m = _cachedMarkers[i];
                double y = 1.0 + Math.Round(m.NormalizedY * usableH);
                switch (m.Kind)
                {
                    case TimelineMarkerKind.Comment:
                        dc.DrawRectangle(CommentTickBrush, null, new Rect(w * 0.45, y, Math.Max(2.0, w * 0.45), 1.0));
                        break;
                    case TimelineMarkerKind.SliceHit:
                        dc.DrawRectangle(filterBrush, null, new Rect(1.0, y, Math.Max(2.0, w - 2.0), 1.0));
                        break;
                    case TimelineMarkerKind.Bookmark:
                        dc.DrawRectangle(BookmarkTickBrush, null, new Rect(1.0, Math.Max(1.0, y - 0.5), Math.Max(2.0, w - 2.0), 2.0));
                        break;
                }
            }
        }

        protected override void OnMouseLeftButtonDown(MouseButtonEventArgs e)
        {
            base.OnMouseLeftButtonDown(e);
            if (_trace == null || _trace.Trace.Count == 0)
                return;
            _isDragging = true;
            CaptureMouse();
            JumpFromPoint(e.GetPosition(this));
            e.Handled = true;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            if (!_isDragging)
                return;
            if (e.LeftButton != MouseButtonState.Pressed)
            {
                _isDragging = false;
                ReleaseMouseCapture();
                return;
            }
            JumpFromPoint(e.GetPosition(this));
        }

        protected override void OnMouseLeftButtonUp(MouseButtonEventArgs e)
        {
            base.OnMouseLeftButtonUp(e);
            if (_isDragging)
            {
                _isDragging = false;
                ReleaseMouseCapture();
                e.Handled = true;
            }
        }

        protected override void OnLostMouseCapture(MouseEventArgs e)
        {
            base.OnLostMouseCapture(e);
            _isDragging = false;
        }

        private void JumpFromPoint(Point pt)
        {
            if (_trace == null || _trace.Trace.Count == 0 || ActualHeight <= 0)
                return;
            int top = MiniTimelineCalculator.MapYToTopRowIndex(pt.Y, ActualHeight, _trace.Trace.Count, _visibleCount);
            JumpRequested?.Invoke(top);
        }
    }
}
