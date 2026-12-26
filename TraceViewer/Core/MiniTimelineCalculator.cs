using System;
using System.Collections.Generic;

namespace TraceViewer.Core
{
    public enum TimelineMarkerKind : byte
    {
        Comment = 0,
        SliceHit = 1,
        Bookmark = 2
    }

    public readonly record struct TimelineMarker(int RowIndex, TimelineMarkerKind Kind, double NormalizedY);

    /// <summary>
    /// Computes normalized vertical tick positions for the DISASM Mini-Timeline strip
    /// and maps click/drag Y coordinates back to trace scroll offsets.
    /// Downsamples dense marker sets into bins so rendering stays O(bins) on large traces.
    /// </summary>
    public static class MiniTimelineCalculator
    {
        public static double NormalizeRowIndex(int rowIndex, int totalRows)
        {
            if (totalRows <= 1)
                return 0.0;
            int clamped = Math.Clamp(rowIndex, 0, totalRows - 1);
            return (double)clamped / (totalRows - 1);
        }

        public static int MapYToRowIndex(double y, double height, int totalRows)
        {
            if (totalRows <= 1 || height <= 0.0)
                return 0;
            double ratio = Math.Clamp(y / height, 0.0, 1.0);
            return Math.Clamp((int)Math.Round(ratio * (totalRows - 1)), 0, totalRows - 1);
        }

        public static int MapYToTopRowIndex(double y, double height, int totalRows, int visibleRows)
        {
            if (totalRows <= 0)
                return 0;
            int maxTop = Math.Max(0, totalRows - Math.Max(1, visibleRows));
            if (maxTop == 0)
                return 0;
            int targetRow = MapYToRowIndex(y, height, totalRows);
            int halfVisible = Math.Max(0, visibleRows / 2);
            return Math.Clamp(targetRow - halfVisible, 0, maxTop);
        }

        public static (double TopFraction, double HeightFraction) ComputeViewportRange(
            int topIndex,
            int visibleRows,
            int totalRows)
        {
            if (totalRows <= 0)
                return (0.0, 0.0);
            double clampedTop = Math.Clamp(topIndex, 0, Math.Max(0, totalRows - 1));
            double topFrac = clampedTop / totalRows;
            double heightFrac = Math.Clamp((double)Math.Max(1, visibleRows) / totalRows, 0.0, 1.0 - topFrac);
            return (topFrac, heightFrac);
        }

        public static List<TimelineMarker> BuildMarkers(
            TraceData? trace,
            IReadOnlyCollection<int>? bookmarks,
            IReadOnlyCollection<int>? sliceHits,
            int maxBins = 512)
        {
            var markers = new List<TimelineMarker>();
            if (trace?.Trace == null || trace.Trace.Count == 0)
                return markers;

            var rows = trace.Trace;
            int total = rows.Count;
            int bins = Math.Clamp(maxBins, 16, 2048);

            // 1. Comments (lowest Z-order, bucketed so huge traces stay fast)
            AddBucketedComments(rows, total, bins, markers);

            // 2. Active Backward Slice / Forward Taint hits
            if (sliceHits != null && sliceHits.Count > 0)
            {
                AddBucketedIndices(sliceHits, total, bins, TimelineMarkerKind.SliceHit, markers);
            }

            // 3. Bookmarks (highest Z-order)
            if (bookmarks != null && bookmarks.Count > 0)
            {
                AddBucketedIndices(bookmarks, total, bins, TimelineMarkerKind.Bookmark, markers);
            }

            return markers;
        }

        private static void AddBucketedComments(
            List<TraceRow> rows,
            int total,
            int bins,
            List<TimelineMarker> output)
        {
            if (total <= bins)
            {
                for (int i = 0; i < total; i++)
                {
                    if (!string.IsNullOrWhiteSpace(rows[i].comments))
                    {
                        output.Add(new TimelineMarker(i, TimelineMarkerKind.Comment, NormalizeRowIndex(i, total)));
                    }
                }
                return;
            }

            var seenBins = new bool[bins];
            int filled = 0;
            for (int i = 0; i < total; i++)
            {
                if (string.IsNullOrWhiteSpace(rows[i].comments))
                    continue;
                int bin = (int)(((long)i * bins) / total);
                if (bin >= bins) bin = bins - 1;
                if (seenBins[bin])
                    continue;
                seenBins[bin] = true;
                output.Add(new TimelineMarker(i, TimelineMarkerKind.Comment, NormalizeRowIndex(i, total)));
                filled++;
                if (filled >= bins)
                    break;
            }
        }

        private static void AddBucketedIndices(
            IReadOnlyCollection<int> indices,
            int total,
            int bins,
            TimelineMarkerKind kind,
            List<TimelineMarker> output)
        {
            if (total <= bins)
            {
                var seen = new HashSet<int>();
                foreach (int idx in indices)
                {
                    if ((uint)idx >= (uint)total || !seen.Add(idx))
                        continue;
                    output.Add(new TimelineMarker(idx, kind, NormalizeRowIndex(idx, total)));
                }
                return;
            }

            var seenBins = new bool[bins];
            foreach (int idx in indices)
            {
                if ((uint)idx >= (uint)total)
                    continue;
                int bin = (int)(((long)idx * bins) / total);
                if (bin >= bins) bin = bins - 1;
                if (seenBins[bin])
                    continue;
                seenBins[bin] = true;
                output.Add(new TimelineMarker(idx, kind, NormalizeRowIndex(idx, total)));
            }
        }
    }
}
