using System;
using System.Collections.Generic;
using System.Linq;
using TraceViewer.Core.Diff;

namespace TraceViewer.Core.Analysis
{
    public sealed class TraceRenewInput
    {
        public TraceData OldTrace { get; init; } = new();
        public TraceData NewTrace { get; init; } = new();
        public HashSet<int> OldHiddenRows { get; init; } = [];
        public List<int> OldBookmarks { get; init; } = [];
    }

    public sealed class TraceRenewResult
    {
        public long? PrimaryAslrDelta { get; set; }
        public List<long> DetectedDeltas { get; set; } = [];
        public int CommentsTotal { get; set; }
        public int CommentsRestored { get; set; }
        public int BlocksTotal { get; set; }
        public int BlocksRestored { get; set; }
        public int BookmarksTotal { get; set; }
        public int BookmarksRestored { get; set; }
        public int HiddenRowsTotal { get; set; }
        public int HiddenRowsRestored { get; set; }
        public int AddressMatches { get; set; }
        public int ContextMatches { get; set; }
        public int UnmatchedCount { get; set; }
        public List<int> NewBookmarks { get; set; } = [];
        public HashSet<int> NewHiddenRows { get; set; } = [];

        public string FormatSummary()
        {
            string deltaStr = PrimaryAslrDelta.HasValue
                ? (PrimaryAslrDelta.Value == 0
                    ? "0x0 (No ASLR shift)"
                    : (PrimaryAslrDelta.Value > 0 ? $"+0x{PrimaryAslrDelta.Value:X}" : $"-0x{-PrimaryAslrDelta.Value:X}"))
                : "Unknown";

            return
                $"Trace Renew Complete!\r\n\r\n" +
                $"Detected ASLR / Base Shift: {deltaStr}\r\n" +
                $"Comments Restored: {CommentsRestored} / {CommentsTotal}\r\n" +
                $"Blocks Restored: {BlocksRestored} / {BlocksTotal}\r\n" +
                $"Bookmarks Restored: {BookmarksRestored} / {BookmarksTotal}\r\n" +
                $"Hidden Rows Restored: {HiddenRowsRestored} / {HiddenRowsTotal}\r\n\r\n" +
                $"Match Breakdown: {AddressMatches} relocated-IP, {ContextMatches} context-matched, {UnmatchedCount} unmatched.";
        }
    }

    /// <summary>
    /// Smart ASLR- and control-flow-aware trace annotation transfer engine.
    /// Aligns old annotations (comments, blocks, bookmarks, hidden rows) onto a renewed trace
    /// using multi-module ASLR delta voting, address-wide propagation, execution-rank disambiguation,
    /// and instruction context-window similarity.
    /// </summary>
    public static class TraceRenewEngine
    {
        private readonly record struct RelShingleKey(string Op0, string Op1, string Op2, long Step1, long Step2);
        private readonly record struct OpShingleKey(string Op0, string Op1, string Op2);

        public static TraceRenewResult Renew(TraceRenewInput input)
        {
            var result = new TraceRenewResult();
            var oldRows = input.OldTrace?.Trace;
            var newRows = input.NewTrace?.Trace;

            if (oldRows == null || oldRows.Count == 0 || newRows == null || newRows.Count == 0)
                return result;

            // 1. Detect ASLR / module address deltas via invariant 3-instruction relative-IP shingles
            var deltas = DetectAddressDeltas(input.OldTrace!, input.NewTrace!);
            result.DetectedDeltas = deltas;
            result.PrimaryAslrDelta = deltas.Count > 0 ? deltas[0] : 0L;

            // 2. Build fast lookup indices on old & new traces
            var oldRowsByIp = BuildIpIndex(oldRows);
            var newRowsByIp = BuildIpIndex(newRows);
            var oldOccRank = BuildOccurrenceRanks(oldRowsByIp);
            var newOccRank = BuildOccurrenceRanks(newRowsByIp);
            var newShingles3 = BuildOpShingleIndex(newRows);
            var newRowsByOpcodes = BuildOpcodeIndex(newRows);

            ulong oldBase = TraceNormalizer.EstimateModuleBase(input.OldTrace!);
            ulong newBase = TraceNormalizer.EstimateModuleBase(input.NewTrace!);

            // 3. Address-wide uniform comment & hidden-row propagation (for repeated IP addresses)
            var commentHandledOldIds = new HashSet<int>();
            var hiddenHandledOldIds = new HashSet<int>();

            foreach (var kvp in oldRowsByIp)
            {
                var ids = kvp.Value;
                if (ids.Count < 2) continue;

                // Uniform comment check
                string firstComment = oldRows[ids[0]].comments;
                if (!string.IsNullOrEmpty(firstComment))
                {
                    bool allSameComment = true;
                    for (int i = 1; i < ids.Count; i++)
                    {
                        if (oldRows[ids[i]].comments != firstComment)
                        {
                            allSameComment = false;
                            break;
                        }
                    }

                    if (allSameComment && TryFindRelocatedIp(kvp.Key, oldRows[ids[0]], deltas, newRowsByIp, newRows, out ulong targetIp))
                    {
                        foreach (int newId in newRowsByIp[targetIp])
                        {
                            if (string.IsNullOrEmpty(newRows[newId].comments))
                                newRows[newId].comments = firstComment;
                        }
                        foreach (int oldId in ids)
                        {
                            commentHandledOldIds.Add(oldId);
                            result.CommentsTotal++;
                            result.CommentsRestored++;
                            result.AddressMatches++;
                        }
                    }
                }

                // Uniform hidden-row check
                if (input.OldHiddenRows.Count > 0)
                {
                    bool allHidden = true;
                    for (int i = 0; i < ids.Count; i++)
                    {
                        if (!input.OldHiddenRows.Contains(ids[i]))
                        {
                            allHidden = false;
                            break;
                        }
                    }

                    if (allHidden && TryFindRelocatedIp(kvp.Key, oldRows[ids[0]], deltas, newRowsByIp, newRows, out ulong targetIp))
                    {
                        foreach (int newId in newRowsByIp[targetIp])
                            result.NewHiddenRows.Add(newId);

                        foreach (int oldId in ids)
                        {
                            hiddenHandledOldIds.Add(oldId);
                            result.HiddenRowsTotal++;
                            result.HiddenRowsRestored++;
                        }
                    }
                }
            }

            // 4. Collect all remaining annotated row IDs from OldTrace
            var oldBookmarkSet = new HashSet<int>(input.OldBookmarks);
            var annotatedIds = new SortedSet<int>();

            for (int i = 0; i < oldRows.Count; i++)
            {
                var row = oldRows[i];
                bool hasComment = !string.IsNullOrEmpty(row.comments) && !commentHandledOldIds.Contains(i);
                bool hasBlock = row.isBlockStart;
                bool hasBookmark = oldBookmarkSet.Contains(i);
                bool hasHidden = input.OldHiddenRows.Contains(i) && !hiddenHandledOldIds.Contains(i);

                if (hasComment) result.CommentsTotal++;
                if (hasBlock) result.BlocksTotal++;
                if (hasHidden) result.HiddenRowsTotal++;

                if (hasComment || hasBlock || hasBookmark || hasHidden)
                    annotatedIds.Add(i);
            }
            result.BookmarksTotal = oldBookmarkSet.Count;

            // 5. Match each annotated oldId -> best newId using 3-tier matching
            var oldToNewMap = new Dictionary<int, int>(annotatedIds.Count);
            var usedNewIds = new HashSet<int>(annotatedIds.Count);

            foreach (int oldId in annotatedIds)
            {
                int matchedNewId = MatchRow(
                    oldId,
                    oldRows,
                    newRows,
                    deltas,
                    newRowsByIp,
                    oldOccRank,
                    newOccRank,
                    newShingles3,
                    newRowsByOpcodes,
                    usedNewIds,
                    oldBase,
                    newBase,
                    out bool matchedByAddress);

                if (matchedNewId >= 0)
                {
                    oldToNewMap[oldId] = matchedNewId;
                    usedNewIds.Add(matchedNewId);
                    if (matchedByAddress) result.AddressMatches++;
                    else result.ContextMatches++;
                }
                else
                {
                    result.UnmatchedCount++;
                }
            }

            // 6. Overlay matched Comments, Blocks, HiddenRows, and Bookmarks onto NewTrace
            foreach (var kvp in oldToNewMap)
            {
                int oldId = kvp.Key;
                int newId = kvp.Value;
                var oldRow = oldRows[oldId];
                var newRow = newRows[newId];

                if (!string.IsNullOrEmpty(oldRow.comments) && !commentHandledOldIds.Contains(oldId))
                {
                    if (string.IsNullOrEmpty(newRow.comments))
                        newRow.comments = oldRow.comments;
                    result.CommentsRestored++;
                }

                if (oldRow.isBlockStart)
                {
                    newRow.isBlockStart = true;
                    newRow.block = string.IsNullOrWhiteSpace(oldRow.block) ? $"Block_{newRow.Id}" : oldRow.block;
                    result.BlocksRestored++;
                }

                if (input.OldHiddenRows.Contains(oldId) && !hiddenHandledOldIds.Contains(oldId))
                {
                    result.NewHiddenRows.Add(newId);
                    result.HiddenRowsRestored++;
                }
            }

            var addedBookmarks = new HashSet<int>();
            foreach (int oldBmId in input.OldBookmarks)
            {
                if (oldToNewMap.TryGetValue(oldBmId, out int newBmId) && addedBookmarks.Add(newBmId))
                {
                    result.NewBookmarks.Add(newBmId);
                }
            }
            result.BookmarksRestored = result.NewBookmarks.Count;

            return result;
        }

        private static List<long> DetectAddressDeltas(TraceData oldTrace, TraceData newTrace)
        {
            var oldRows = oldTrace.Trace;
            var newRows = newTrace.Trace;

            var newShingles = new Dictionary<RelShingleKey, List<ulong>>(Math.Min(newRows.Count, 50000));
            int newStep = Math.Max(1, newRows.Count / 50000);
            for (int i = 1; i < newRows.Count - 1; i += newStep)
            {
                var key = MakeRelShingle(newRows, i);
                if (!newShingles.TryGetValue(key, out var ips))
                {
                    ips = new List<ulong>(2);
                    newShingles[key] = ips;
                }
                if (ips.Count < 6 && !ips.Contains(newRows[i].Ip))
                    ips.Add(newRows[i].Ip);
            }

            var deltaVotes = new Dictionary<long, double>();
            int oldStep = Math.Max(1, oldRows.Count / 50000);
            for (int i = 1; i < oldRows.Count - 1; i += oldStep)
            {
                var key = MakeRelShingle(oldRows, i);
                if (!newShingles.TryGetValue(key, out var matchingIps))
                    continue;

                ulong oldIp = oldRows[i].Ip;
                double weight = 1.0 / matchingIps.Count;
                for (int k = 0; k < matchingIps.Count; k++)
                {
                    long delta = unchecked((long)(matchingIps[k] - oldIp));
                    double pageBonus = (delta & 0xFFF) == 0 ? 1.5 : 1.0;
                    deltaVotes[delta] = deltaVotes.GetValueOrDefault(delta) + weight * pageBonus;
                }
            }

            // Seed fallback candidates (exact 0 shift, estimated base diff, entry IP diff)
            long baseDiff = unchecked((long)(TraceNormalizer.EstimateModuleBase(newTrace) - TraceNormalizer.EstimateModuleBase(oldTrace)));
            long entryDiff = unchecked((long)(newRows[0].Ip - oldRows[0].Ip));

            deltaVotes.TryAdd(0L, 0.1);
            if (!deltaVotes.ContainsKey(baseDiff))
                deltaVotes[baseDiff] = 0.05;
            if (!deltaVotes.ContainsKey(entryDiff))
                deltaVotes[entryDiff] = 0.02;

            return deltaVotes
                .OrderByDescending(kvp => kvp.Value)
                .Take(8)
                .Select(kvp => kvp.Key)
                .ToList();
        }

        private static RelShingleKey MakeRelShingle(List<TraceRow> rows, int i)
        {
            return new RelShingleKey(
                GetOpToken(rows[i - 1]),
                GetOpToken(rows[i]),
                GetOpToken(rows[i + 1]),
                unchecked((long)(rows[i].Ip - rows[i - 1].Ip)),
                unchecked((long)(rows[i + 1].Ip - rows[i].Ip)));
        }

        private static string GetOpToken(TraceRow row)
        {
            if (!string.IsNullOrEmpty(row.Opcodes))
                return row.Opcodes;
            return TraceNormalizer.ExtractMnemonic(row.Disasm);
        }

        private static bool InstructionsMatch(TraceRow a, TraceRow b, ulong baseA, ulong baseB)
        {
            if (!string.IsNullOrEmpty(a.Opcodes) && !string.IsNullOrEmpty(b.Opcodes))
            {
                if (a.Opcodes == b.Opcodes)
                    return true;
            }

            string mnemA = TraceNormalizer.ExtractMnemonic(a.Disasm);
            string mnemB = TraceNormalizer.ExtractMnemonic(b.Disasm);
            if (mnemA != mnemB) return false;

            string normA = TraceNormalizer.NormalizeDisassembly(a.Disasm, baseA);
            string normB = TraceNormalizer.NormalizeDisassembly(b.Disasm, baseB);
            return normA == normB;
        }

        private static bool InstructionsLooselyMatch(TraceRow a, TraceRow b)
        {
            if (!string.IsNullOrEmpty(a.Opcodes) && !string.IsNullOrEmpty(b.Opcodes) && a.Opcodes == b.Opcodes)
                return true;
            return TraceNormalizer.ExtractMnemonic(a.Disasm) == TraceNormalizer.ExtractMnemonic(b.Disasm);
        }

        private static bool TryFindRelocatedIp(
            ulong oldIp,
            TraceRow sampleOldRow,
            List<long> deltas,
            Dictionary<ulong, List<int>> newRowsByIp,
            List<TraceRow> newRows,
            out ulong targetIp)
        {
            for (int d = 0; d < deltas.Count; d++)
            {
                ulong candidateIp = unchecked((ulong)((long)oldIp + deltas[d]));
                if (newRowsByIp.TryGetValue(candidateIp, out var candIds) && candIds.Count > 0)
                {
                    if (InstructionsLooselyMatch(sampleOldRow, newRows[candIds[0]]))
                    {
                        targetIp = candidateIp;
                        return true;
                    }
                }
            }
            targetIp = 0;
            return false;
        }

        private static int MatchRow(
            int oldId,
            List<TraceRow> oldRows,
            List<TraceRow> newRows,
            List<long> deltas,
            Dictionary<ulong, List<int>> newRowsByIp,
            Dictionary<int, (int Rank, int Total)> oldOccRank,
            Dictionary<int, (int Rank, int Total)> newOccRank,
            Dictionary<OpShingleKey, List<int>> newShingles3,
            Dictionary<string, List<int>> newRowsByOpcodes,
            HashSet<int> usedNewIds,
            ulong oldBase,
            ulong newBase,
            out bool matchedByAddress)
        {
            var oldRow = oldRows[oldId];
            int oldCount = oldRows.Count;
            int newCount = newRows.Count;

            double oldRankRatio = oldOccRank.TryGetValue(oldId, out var oRank) && oRank.Total > 1
                ? (double)oRank.Rank / (oRank.Total - 1)
                : 0.0;
            double oldPosRatio = oldCount > 1 ? (double)oldId / (oldCount - 1) : 0.0;

            // Tier 1: ASLR-relocated / exact IP match
            int bestTier1Id = -1;
            double bestTier1Score = double.NegativeInfinity;

            for (int d = 0; d < deltas.Count; d++)
            {
                long delta = deltas[d];
                ulong targetIp = unchecked((ulong)((long)oldRow.Ip + delta));
                if (!newRowsByIp.TryGetValue(targetIp, out var candIds))
                    continue;

                double deltaPriorityBonus = Math.Max(0.0, 0.08 - d * 0.015);
                for (int c = 0; c < candIds.Count; c++)
                {
                    int candId = candIds[c];
                    if (!InstructionsLooselyMatch(oldRow, newRows[candId]))
                        continue;

                    double ctxSim = ComputeContextSimilarity(oldRows, oldId, newRows, candId, oldBase, newBase);
                    double newRankRatio = newOccRank.TryGetValue(candId, out var nRank) && nRank.Total > 1
                        ? (double)nRank.Rank / (nRank.Total - 1)
                        : 0.0;
                    double rankSim = 1.0 - Math.Abs(newRankRatio - oldRankRatio);
                    double newPosRatio = newCount > 1 ? (double)candId / (newCount - 1) : 0.0;
                    double posSim = 1.0 - Math.Abs(newPosRatio - oldPosRatio);
                    double unusedBonus = usedNewIds.Contains(candId) ? 0.0 : 0.05;

                    double score = (0.55 * ctxSim) + (0.25 * rankSim) + (0.15 * posSim) + unusedBonus + deltaPriorityBonus;
                    if (score > bestTier1Score)
                    {
                        bestTier1Score = score;
                        bestTier1Id = candId;
                    }
                }
            }

            if (bestTier1Id >= 0)
            {
                matchedByAddress = true;
                return bestTier1Id;
            }

            // Tier 2: Same row ID fallback (when base/IP changed unexpectedly in-place)
            if (oldId >= 0 && oldId < newCount && InstructionsMatch(oldRow, newRows[oldId], oldBase, newBase))
            {
                double ctxSim = ComputeContextSimilarity(oldRows, oldId, newRows, oldId, oldBase, newBase);
                if (ctxSim >= 0.35)
                {
                    matchedByAddress = false;
                    return oldId;
                }
            }

            // Tier 3: Context-shingle / opcode neighborhood fallback (JIT / rebased blocks)
            IEnumerable<int>? contextCandidates = null;
            if (oldId > 0 && oldId < oldCount - 1)
            {
                var key = new OpShingleKey(GetOpToken(oldRows[oldId - 1]), GetOpToken(oldRow), GetOpToken(oldRows[oldId + 1]));
                if (newShingles3.TryGetValue(key, out var shingleHits) && shingleHits.Count > 0)
                    contextCandidates = shingleHits;
            }

            if (contextCandidates == null && !string.IsNullOrEmpty(oldRow.Opcodes) &&
                newRowsByOpcodes.TryGetValue(oldRow.Opcodes, out var opHits) && opHits.Count <= 500)
            {
                contextCandidates = opHits;
            }

            if (contextCandidates != null)
            {
                int bestTier3Id = -1;
                double bestTier3Score = 0.0;

                foreach (int candId in contextCandidates)
                {
                    if (!InstructionsLooselyMatch(oldRow, newRows[candId]))
                        continue;

                    double ctxSim = ComputeContextSimilarity(oldRows, oldId, newRows, candId, oldBase, newBase);
                    if (ctxSim < 0.60) continue;

                    double newPosRatio = newCount > 1 ? (double)candId / (newCount - 1) : 0.0;
                    double posSim = 1.0 - Math.Abs(newPosRatio - oldPosRatio);
                    double unusedBonus = usedNewIds.Contains(candId) ? 0.0 : 0.10;

                    double score = (0.70 * ctxSim) + (0.20 * posSim) + unusedBonus;
                    if (score > bestTier3Score)
                    {
                        bestTier3Score = score;
                        bestTier3Id = candId;
                    }
                }

                if (bestTier3Id >= 0)
                {
                    matchedByAddress = false;
                    return bestTier3Id;
                }
            }

            matchedByAddress = false;
            return -1;
        }

        private static double ComputeContextSimilarity(
            List<TraceRow> oldRows, int oldId,
            List<TraceRow> newRows, int newId,
            ulong oldBase, ulong newBase)
        {
            const int radius = 6;
            double totalWeight = 0.0;
            double matchedWeight = 0.0;

            for (int offset = -radius; offset <= radius; offset++)
            {
                int oIdx = oldId + offset;
                int nIdx = newId + offset;
                double w = 1.0 / (1.0 + Math.Abs(offset));
                totalWeight += w;

                if ((uint)oIdx >= (uint)oldRows.Count || (uint)nIdx >= (uint)newRows.Count)
                    continue;

                var oRow = oldRows[oIdx];
                var nRow = newRows[nIdx];

                if (!string.IsNullOrEmpty(oRow.Opcodes) && oRow.Opcodes == nRow.Opcodes)
                {
                    matchedWeight += w;
                }
                else if (InstructionsMatch(oRow, nRow, oldBase, newBase))
                {
                    matchedWeight += w * 0.9;
                }
                else if (TraceNormalizer.ExtractMnemonic(oRow.Disasm) == TraceNormalizer.ExtractMnemonic(nRow.Disasm))
                {
                    matchedWeight += w * 0.4;
                }
            }

            return totalWeight > 0 ? matchedWeight / totalWeight : 0.0;
        }

        private static Dictionary<ulong, List<int>> BuildIpIndex(List<TraceRow> rows)
        {
            var dict = new Dictionary<ulong, List<int>>(Math.Max(16, rows.Count / 4));
            for (int i = 0; i < rows.Count; i++)
            {
                ulong ip = rows[i].Ip;
                if (!dict.TryGetValue(ip, out var list))
                {
                    list = new List<int>(2);
                    dict[ip] = list;
                }
                list.Add(i);
            }
            return dict;
        }

        private static Dictionary<int, (int Rank, int Total)> BuildOccurrenceRanks(Dictionary<ulong, List<int>> byIp)
        {
            var ranks = new Dictionary<int, (int, int)>();
            foreach (var kvp in byIp)
            {
                var ids = kvp.Value;
                int total = ids.Count;
                for (int r = 0; r < total; r++)
                    ranks[ids[r]] = (r, total);
            }
            return ranks;
        }

        private static Dictionary<OpShingleKey, List<int>> BuildOpShingleIndex(List<TraceRow> rows)
        {
            var dict = new Dictionary<OpShingleKey, List<int>>(Math.Min(rows.Count, 32768));
            for (int i = 1; i < rows.Count - 1; i++)
            {
                var key = new OpShingleKey(GetOpToken(rows[i - 1]), GetOpToken(rows[i]), GetOpToken(rows[i + 1]));
                if (!dict.TryGetValue(key, out var list))
                {
                    list = new List<int>(2);
                    dict[key] = list;
                }
                if (list.Count < 256)
                    list.Add(i);
            }
            return dict;
        }

        private static Dictionary<string, List<int>> BuildOpcodeIndex(List<TraceRow> rows)
        {
            var dict = new Dictionary<string, List<int>>(Math.Min(rows.Count, 16384));
            for (int i = 0; i < rows.Count; i++)
            {
                string op = rows[i].Opcodes;
                if (string.IsNullOrEmpty(op)) continue;
                if (!dict.TryGetValue(op, out var list))
                {
                    list = new List<int>(2);
                    dict[op] = list;
                }
                if (list.Count < 501)
                    list.Add(i);
            }
            return dict;
        }
    }
}
