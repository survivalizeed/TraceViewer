using System;
using System.Collections.Generic;

namespace TraceViewer.Core.Analysis.Devirtualizer
{
    public readonly record struct StoreForwardEdge(
        int WriteRowIndex,
        int ReadRowIndex,
        ulong Address,
        int Size,
        string SourceReg,
        string DestReg);

    public class VmCleaningResult
    {
        public int TotalInstructions { get; set; }
        public int DeadInstructions { get; set; }
        public int DeadStores { get; set; }
        public int ForwardedLoads { get; set; }
        public double ReductionPercent => TotalInstructions == 0
            ? 0.0
            : Math.Round((double)DeadInstructions / TotalInstructions * 100.0, 1);

        public List<StoreForwardEdge> ForwardedEdges { get; } = [];
        public HashSet<int> DeadRowIndices { get; } = [];
    }

    /// <summary>
    /// Semantic Dead-Code &amp; VM-Junk Elimination backed by exact Concolic Symbolic Liveness
    /// (replacing fragile text-based backward heuristics).
    /// </summary>
    public static class VmTraceCleaner
    {
        public static VmCleaningResult Clean(TraceData traceData, bool syncWithDeObfusHiddenRows = true)
        {
            var result = new VmCleaningResult();
            if (traceData?.Trace == null || traceData.Trace.Count == 0)
                return result;

            var rows = traceData.Trace;
            result.TotalInstructions = rows.Count;

            for (int i = 0; i < rows.Count; i++)
                rows[i].IsDead = false;

            if (rows.Count >= 2)
            {
                var devirt = VmDevirtualizer.Devirtualize(traceData, new DevirtualizationOptions
                {
                    ClassifyHandlers = false
                });
                ApplyDeadIndices(traceData, devirt.DeadRowIndices, syncWithDeObfusHiddenRows, result);
            }

            return result;
        }

        public static VmCleaningResult ApplyDevirtualizedDeadRows(
            TraceData traceData,
            HashSet<int> deadRowIndices,
            bool syncWithDeObfusHiddenRows = true)
        {
            var result = new VmCleaningResult();
            if (traceData?.Trace == null || traceData.Trace.Count == 0)
                return result;

            var rows = traceData.Trace;
            result.TotalInstructions = rows.Count;

            for (int i = 0; i < rows.Count; i++)
                rows[i].IsDead = false;

            ApplyDeadIndices(traceData, deadRowIndices, syncWithDeObfusHiddenRows, result);
            return result;
        }

        private static void ApplyDeadIndices(
            TraceData traceData,
            HashSet<int> deadRowIndices,
            bool syncWithDeObfusHiddenRows,
            VmCleaningResult result)
        {
            var rows = traceData.Trace;
            foreach (int idx in deadRowIndices)
            {
                if (idx < 0 || idx >= rows.Count) continue;
                result.DeadRowIndices.Add(idx);
                rows[idx].IsDead = true;
                if (syncWithDeObfusHiddenRows)
                    DeObfus.deObHiddenRows.Add(rows[idx].Id);
            }
            result.DeadInstructions = result.DeadRowIndices.Count;
        }
    }
}
