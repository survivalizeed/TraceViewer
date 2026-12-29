using System;
using System.Collections.Generic;
using System.Linq;

namespace TraceViewer.Core.Diff
{
    public enum PtSetDiffKind
    {
        Flip,      // Same branch site, consistently different target in A vs B
        OnlyA,     // Edge consistently executed in A, absent (or rare) in B
        OnlyB,     // Edge consistently executed in B, absent (or rare) in A
        CountDiff, // Edge present in both A and B, but hit count ranges are cleanly separated (e.g. early loop exit)
    }

    public enum PtSetFilterMode
    {
        All,
        Flips,
        OnlyA,
        OnlyB,
        CountDiffs
    }

    public sealed class PtSetDiffItem
    {
        public int Index { get; set; }
        public PtSetDiffKind Kind { get; init; }
        public ushort SrcModIdx { get; init; }
        public uint SrcRva { get; init; }
        public ushort TargetAModIdx { get; init; } = PtSetDocument.InvalidModIdx;
        public uint TargetARva { get; init; }
        public ushort TargetBModIdx { get; init; } = PtSetDocument.InvalidModIdx;
        public uint TargetBRva { get; init; }
        public bool IsFlipRow => Kind == PtSetDiffKind.Flip;
        public bool IsSelectedForFlip { get; set; } = true;
        public string Location { get; init; } = "";
        public string Disasm { get; init; } = "";
        public string SummaryA { get; init; } = "";
        public string SummaryB { get; init; } = "";
        public string KindLabel => Kind switch
        {
            PtSetDiffKind.Flip => $"FLIP ({ConsistencyPercent}%)",
            PtSetDiffKind.OnlyA => $"ONLY A ({ConsistencyPercent}%)",
            PtSetDiffKind.OnlyB => $"ONLY B ({ConsistencyPercent}%)",
            PtSetDiffKind.CountDiff => $"COUNT ({ConsistencyPercent}%)",
            _ => ""
        };
        public int ConsistencyPercent { get; init; }
        public double Score { get; init; }
        public string Details { get; init; } = "";
    }

    public sealed class PtSetDiffReport
    {
        public PtSetDocument Document { get; init; } = new();
        public int TotalSamplesA { get; init; }
        public int TotalSamplesB { get; init; }
        public int TotalUniqueEdges { get; init; }
        public int NoiseFilteredCount { get; init; }
        public int FlipCount { get; init; }
        public int OnlyACount { get; init; }
        public int OnlyBCount { get; init; }
        public int CountDiffCount { get; init; }
        public List<PtSetDiffItem> Items { get; init; } = [];
    }

    public readonly record struct FlipRunSelectionItem(
        string SrcModule,
        uint SrcRva,
        string DstModule,
        uint DstRva,
        string SrcLocation,
        string DstLocation,
        string Disasm);

    public sealed record FlipRunSelection(
        List<FlipRunSelectionItem> Entries,
        int TotalFlips,
        int SkippedUnchecked,
        int SkippedNonConditional,
        int SkippedInvalidModule,
        int TruncatedCount);

    /// <summary>
    /// Differential analyzer across two groups of Frida Stalker restart samples (A1..An vs B1..Bm).
    /// Automatically filters out noise (branches/edges that fluctuate inside A or inside B)
    /// and surfaces only reproducible differences between state A and state B.
    /// </summary>
    public static class PtSetDiffAnalyzer
    {
        public static FlipRunSelection SelectFlipRunEntries(PtSetDiffReport? report, bool forceTargetA, int maxCount = 500)
        {
            if (report?.Document == null || report.Items == null || report.Items.Count == 0 || maxCount <= 0)
                return new FlipRunSelection([], 0, 0, 0, 0, 0);

            int totalFlips = 0;
            int skippedUnchecked = 0;
            int skippedNonCond = 0;
            int skippedInvalidMod = 0;
            int truncated = 0;
            var seen = new HashSet<(ushort ModIdx, uint Rva)>();
            var entries = new List<FlipRunSelectionItem>();
            var mods = report.Document.Modules;

            foreach (var item in report.Items)
            {
                if (item.Kind != PtSetDiffKind.Flip)
                    continue;

                totalFlips++;
                if (!item.IsSelectedForFlip)
                {
                    skippedUnchecked++;
                    continue;
                }

                ushort dstModIdx = forceTargetA ? item.TargetAModIdx : item.TargetBModIdx;
                uint dstRva = forceTargetA ? item.TargetARva : item.TargetBRva;

                if (item.SrcModIdx == PtSetDocument.InvalidModIdx || item.SrcModIdx >= mods.Count ||
                    dstModIdx == PtSetDocument.InvalidModIdx || dstModIdx >= mods.Count)
                {
                    skippedInvalidMod++;
                    continue;
                }

                string srcMod = mods[item.SrcModIdx];
                string dstMod = mods[dstModIdx];
                if (string.IsNullOrWhiteSpace(srcMod) || string.IsNullOrWhiteSpace(dstMod))
                {
                    skippedInvalidMod++;
                    continue;
                }

                string mnemonic = TraceNormalizer.ExtractMnemonic(item.Disasm);
                if (!string.IsNullOrEmpty(mnemonic) && !TraceNormalizer.IsConditionalBranch(mnemonic))
                {
                    skippedNonCond++;
                    continue;
                }

                if (!seen.Add((item.SrcModIdx, item.SrcRva)))
                    continue;

                if (entries.Count >= maxCount)
                {
                    truncated++;
                    continue;
                }

                entries.Add(new FlipRunSelectionItem(
                    srcMod,
                    item.SrcRva,
                    dstMod,
                    dstRva,
                    item.Location,
                    report.Document.FormatLocation(dstModIdx, dstRva),
                    item.Disasm));
            }

            return new FlipRunSelection(entries, totalFlips, skippedUnchecked, skippedNonCond, skippedInvalidMod, truncated);
        }
        public static PtSetDiffReport Analyze(PtSetDocument doc, double minConsistency = 1.0)
        {
            double minC = Math.Clamp(minConsistency, 0.5, 1.0);
            var samplesA = doc.Samples.Where(s => s.Group == 0).OrderBy(s => s.SampleIndex).ToList();
            var samplesB = doc.Samples.Where(s => s.Group == 1).OrderBy(s => s.SampleIndex).ToList();
            int nA = samplesA.Count;
            int nB = samplesB.Count;

            if (nA == 0 || nB == 0)
            {
                return new PtSetDiffReport
                {
                    Document = doc,
                    TotalSamplesA = nA,
                    TotalSamplesB = nB
                };
            }

            // Collect per-edge presence and per-sample hit counts across A and B
            var edgePresenceA = new Dictionary<(ushort Sm, uint Sr, ushort Dm, uint Dr), HashSet<int>>();
            var edgePresenceB = new Dictionary<(ushort Sm, uint Sr, ushort Dm, uint Dr), HashSet<int>>();
            var edgeCountsA = new Dictionary<(ushort Sm, uint Sr, ushort Dm, uint Dr), List<uint>>();
            var edgeCountsB = new Dictionary<(ushort Sm, uint Sr, ushort Dm, uint Dr), List<uint>>();
            var allEdges = new HashSet<(ushort Sm, uint Sr, ushort Dm, uint Dr)>();

            // Track sites -> targets per sample (for branch flip detection)
            var siteTargetsA = new Dictionary<(ushort Sm, uint Sr), Dictionary<(ushort Dm, uint Dr), int>>();
            var siteTargetsB = new Dictionary<(ushort Sm, uint Sr), Dictionary<(ushort Dm, uint Dr), int>>();

            for (int si = 0; si < nA; si++)
            {
                foreach (var e in samplesA[si].Edges)
                {
                    if (e.SrcModIdx == PtSetDocument.InvalidModIdx || e.DstModIdx == PtSetDocument.InvalidModIdx)
                        continue;

                    var ek = (e.SrcModIdx, e.SrcRva, e.DstModIdx, e.DstRva);
                    allEdges.Add(ek);
                    if (!edgePresenceA.TryGetValue(ek, out var set))
                        edgePresenceA[ek] = set = [];
                    set.Add(si);

                    if (!edgeCountsA.TryGetValue(ek, out var clist))
                        edgeCountsA[ek] = clist = new List<uint>(nA);
                    clist.Add(e.HitCount);

                    var sk = (e.SrcModIdx, e.SrcRva);
                    if (!siteTargetsA.TryGetValue(sk, out var tmap))
                        siteTargetsA[sk] = tmap = [];
                    tmap[(e.DstModIdx, e.DstRva)] = tmap.GetValueOrDefault((e.DstModIdx, e.DstRva)) + 1;
                }
            }

            for (int si = 0; si < nB; si++)
            {
                foreach (var e in samplesB[si].Edges)
                {
                    if (e.SrcModIdx == PtSetDocument.InvalidModIdx || e.DstModIdx == PtSetDocument.InvalidModIdx)
                        continue;

                    var ek = (e.SrcModIdx, e.SrcRva, e.DstModIdx, e.DstRva);
                    allEdges.Add(ek);
                    if (!edgePresenceB.TryGetValue(ek, out var set))
                        edgePresenceB[ek] = set = [];
                    set.Add(si);

                    if (!edgeCountsB.TryGetValue(ek, out var clist))
                        edgeCountsB[ek] = clist = new List<uint>(nB);
                    clist.Add(e.HitCount);

                    var sk = (e.SrcModIdx, e.SrcRva);
                    if (!siteTargetsB.TryGetValue(sk, out var tmap))
                        siteTargetsB[sk] = tmap = [];
                    tmap[(e.DstModIdx, e.DstRva)] = tmap.GetValueOrDefault((e.DstModIdx, e.DstRva)) + 1;
                }
            }

            int reqA = (int)Math.Ceiling(nA * minC);
            int reqB = (int)Math.Ceiling(nB * minC);
            int maxNoiseA = nA - reqA;
            int maxNoiseB = nB - reqB;

            var items = new List<PtSetDiffItem>();
            var flipSites = new HashSet<(ushort Sm, uint Sr)>();
            int noiseCount = 0;

            // 1. Detect reproducible Branch Flips (same site, distinct consistent target in A vs B)
            foreach (var (sk, tmapA) in siteTargetsA)
            {
                if (!siteTargetsB.TryGetValue(sk, out var tmapB))
                    continue;

                var bestA = tmapA.OrderByDescending(kv => kv.Value).First();
                var bestB = tmapB.OrderByDescending(kv => kv.Value).First();

                if (bestA.Key == bestB.Key)
                    continue;

                double rateA = (double)bestA.Value / nA;
                double rateB = (double)bestB.Value / nB;

                // Ensure A doesn't frequently take B's target and vice versa
                int crossAinB = tmapB.GetValueOrDefault(bestA.Key);
                int crossBinA = tmapA.GetValueOrDefault(bestB.Key);
                if (bestA.Value >= reqA && bestB.Value >= reqB && crossAinB <= maxNoiseB && crossBinA <= maxNoiseA)
                {
                    flipSites.Add(sk);
                    double score = (rateA + rateB) * 0.5;
                    int pct = (int)Math.Round(score * 100.0);
                    string dis = doc.DisasmMap.GetValueOrDefault(sk, "");
                    string dstAStr = doc.FormatLocation(bestA.Key.Dm, bestA.Key.Dr);
                    string dstBStr = doc.FormatLocation(bestB.Key.Dm, bestB.Key.Dr);

                    items.Add(new PtSetDiffItem
                    {
                        Kind = PtSetDiffKind.Flip,
                        SrcModIdx = sk.Sm,
                        SrcRva = sk.Sr,
                        TargetAModIdx = bestA.Key.Dm,
                        TargetARva = bestA.Key.Dr,
                        TargetBModIdx = bestB.Key.Dm,
                        TargetBRva = bestB.Key.Dr,
                        Location = doc.FormatLocation(sk.Sm, sk.Sr),
                        Disasm = dis,
                        SummaryA = $"{bestA.Value}/{nA} → {dstAStr}",
                        SummaryB = $"{bestB.Value}/{nB} → {dstBStr}",
                        ConsistencyPercent = pct,
                        Score = score + 1.0, // prioritize flips above one-sided edges
                        Details = $"Branch Flip at {doc.FormatLocation(sk.Sm, sk.Sr)}\n" +
                                  $"  {doc.GroupNameA}: {bestA.Value}/{nA} runs → {dstAStr} (cross-hits to B target: {crossBinA})\n" +
                                  $"  {doc.GroupNameB}: {bestB.Value}/{nB} runs → {dstBStr} (cross-hits to A target: {crossAinB})\n" +
                                  (string.IsNullOrEmpty(dis) ? "" : $"  Disasm: {dis}")
                    });
                }
            }

            // 2. Detect reproducible one-sided edges (ONLY A / ONLY B) & count noise edges
            foreach (var ek in allEdges)
            {
                var sk = (ek.Sm, ek.Sr);
                if (flipSites.Contains(sk))
                    continue;

                int cntA = edgePresenceA.TryGetValue(ek, out var setA) ? setA.Count : 0;
                int cntB = edgePresenceB.TryGetValue(ek, out var setB) ? setB.Count : 0;

                if (cntA >= reqA && cntB <= maxNoiseB)
                {
                    double score = (double)cntA / nA * (1.0 - (double)cntB / nB);
                    int pct = (int)Math.Round(score * 100.0);
                    string dstStr = doc.FormatLocation(ek.Dm, ek.Dr);
                    string dis = doc.DisasmMap.GetValueOrDefault(sk, "");
                    items.Add(new PtSetDiffItem
                    {
                        Kind = PtSetDiffKind.OnlyA,
                        SrcModIdx = ek.Sm,
                        SrcRva = ek.Sr,
                        Location = doc.FormatLocation(ek.Sm, ek.Sr),
                        Disasm = dis,
                        SummaryA = $"{cntA}/{nA} → {dstStr}",
                        SummaryB = $"{cntB}/{nB}",
                        ConsistencyPercent = pct,
                        Score = score,
                        Details = $"Consistent in {doc.GroupNameA} only at {doc.FormatLocation(ek.Sm, ek.Sr)} → {dstStr}\n" +
                                  $"  {doc.GroupNameA}: {cntA}/{nA} runs | {doc.GroupNameB}: {cntB}/{nB} runs\n" +
                                  (string.IsNullOrEmpty(dis) ? "" : $"  Disasm: {dis}")
                    });
                }
                else if (cntB >= reqB && cntA <= maxNoiseA)
                {
                    double score = (double)cntB / nB * (1.0 - (double)cntA / nA);
                    int pct = (int)Math.Round(score * 100.0);
                    string dstStr = doc.FormatLocation(ek.Dm, ek.Dr);
                    string dis = doc.DisasmMap.GetValueOrDefault(sk, "");
                    items.Add(new PtSetDiffItem
                    {
                        Kind = PtSetDiffKind.OnlyB,
                        SrcModIdx = ek.Sm,
                        SrcRva = ek.Sr,
                        Location = doc.FormatLocation(ek.Sm, ek.Sr),
                        Disasm = dis,
                        SummaryA = $"{cntA}/{nA}",
                        SummaryB = $"{cntB}/{nB} → {dstStr}",
                        ConsistencyPercent = pct,
                        Score = score,
                        Details = $"Consistent in {doc.GroupNameB} only at {doc.FormatLocation(ek.Sm, ek.Sr)} → {dstStr}\n" +
                                  $"  {doc.GroupNameA}: {cntA}/{nA} runs | {doc.GroupNameB}: {cntB}/{nB} runs\n" +
                                  (string.IsNullOrEmpty(dis) ? "" : $"  Disasm: {dis}")
                    });
                }
                else if (cntA >= reqA && cntB >= reqB &&
                         edgeCountsA.TryGetValue(ek, out var cA) &&
                         edgeCountsB.TryGetValue(ek, out var cB) &&
                         TryComputeCountSeparation(cA, cB, reqA, reqB, out uint loA, out uint hiA, out uint loB, out uint hiB, out double sepRatio))
                {
                    string dstStr = doc.FormatLocation(ek.Dm, ek.Dr);
                    string dis = doc.DisasmMap.GetValueOrDefault(sk, "");
                    string rangeA = loA == hiA ? $"{loA}\u00D7" : $"{loA}\u2013{hiA}\u00D7";
                    string rangeB = loB == hiB ? $"{loB}\u00D7" : $"{loB}\u2013{hiB}\u00D7";
                    double consistency = ((double)cntA / nA + (double)cntB / nB) * 0.5;
                    int pct = (int)Math.Round(consistency * 100.0);
                    // Rank below FLIP (1.0+) and cleanly above pure noise, weighted slightly by magnitude ratio
                    double score = 0.2 + Math.Min(sepRatio / 100.0, 0.7) * consistency;

                    items.Add(new PtSetDiffItem
                    {
                        Kind = PtSetDiffKind.CountDiff,
                        SrcModIdx = ek.Sm,
                        SrcRva = ek.Sr,
                        Location = doc.FormatLocation(ek.Sm, ek.Sr),
                        Disasm = dis,
                        SummaryA = $"{rangeA} \u2192 {dstStr}",
                        SummaryB = $"{rangeB} \u2192 {dstStr}",
                        ConsistencyPercent = pct,
                        Score = score,
                        Details = $"Hit count differs cleanly at {doc.FormatLocation(ek.Sm, ek.Sr)} \u2192 {dstStr}\n" +
                                  $"  {doc.GroupNameA}: {rangeA} ({cntA}/{nA} runs)\n" +
                                  $"  {doc.GroupNameB}: {rangeB} ({cntB}/{nB} runs)\n" +
                                  (string.IsNullOrEmpty(dis) ? "" : $"  Disasm: {dis}")
                    });
                }
                else if (cntA != nA || cntB != nB)
                {
                    // Fluctuates within A and/or B -> noise!
                    noiseCount++;
                }
            }

            items.Sort((x, y) =>
            {
                int sc = y.Score.CompareTo(x.Score);
                if (sc != 0) return sc;
                int mc = x.SrcModIdx.CompareTo(y.SrcModIdx);
                if (mc != 0) return mc;
                return x.SrcRva.CompareTo(y.SrcRva);
            });

            int flips = 0, onlyA = 0, onlyB = 0, countDiffs = 0;
            for (int i = 0; i < items.Count; i++)
            {
                items[i].Index = i + 1;
                switch (items[i].Kind)
                {
                    case PtSetDiffKind.Flip: flips++; break;
                    case PtSetDiffKind.OnlyA: onlyA++; break;
                    case PtSetDiffKind.OnlyB: onlyB++; break;
                    case PtSetDiffKind.CountDiff: countDiffs++; break;
                }
            }

            return new PtSetDiffReport
            {
                Document = doc,
                TotalSamplesA = nA,
                TotalSamplesB = nB,
                TotalUniqueEdges = allEdges.Count,
                NoiseFilteredCount = noiseCount,
                FlipCount = flips,
                OnlyACount = onlyA,
                OnlyBCount = onlyB,
                CountDiffCount = countDiffs,
                Items = items
            };
        }

        private static bool TryComputeCountSeparation(
            List<uint> countsA,
            List<uint> countsB,
            int reqA,
            int reqB,
            out uint loA,
            out uint hiA,
            out uint loB,
            out uint hiB,
            out double ratio)
        {
            loA = hiA = loB = hiB = 0;
            ratio = 1.0;

            if (countsA.Count < reqA || countsB.Count < reqB)
                return false;

            var sA = countsA.OrderBy(v => v).ToList();
            var sB = countsB.OrderBy(v => v).ToList();

            // Check strict separation using any contiguous core window of size reqA and reqB
            // (for minConsistency=1.0, reqA==countsA.Count and reqB==countsB.Count).
            int trimA = sA.Count - reqA;
            int trimB = sB.Count - reqB;

            for (int startA = 0; startA <= trimA; startA++)
            {
                uint curLoA = sA[startA];
                uint curHiA = sA[startA + reqA - 1];
                for (int startB = 0; startB <= trimB; startB++)
                {
                    uint curLoB = sB[startB];
                    uint curHiB = sB[startB + reqB - 1];
                    if (curHiA < curLoB)
                    {
                        loA = curLoA; hiA = curHiA; loB = curLoB; hiB = curHiB;
                        ratio = curHiA > 0 ? (double)curLoB / curHiA : curLoB + 1.0;
                        return true;
                    }
                    if (curHiB < curLoA)
                    {
                        loA = curLoA; hiA = curHiA; loB = curLoB; hiB = curHiB;
                        ratio = curHiB > 0 ? (double)curLoA / curHiB : curLoA + 1.0;
                        return true;
                    }
                }
            }

            return false;
        }
    }
}
