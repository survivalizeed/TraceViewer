using System;
using System.Collections.Generic;
using System.Linq;

namespace TraceViewer.Core.Analysis
{
    /// <summary>
    /// Forward data-flow taint tracker starting from a source trace row.
    /// Tracks taint propagation through registers, stack/heap memory ranges, and CPU flags.
    /// </summary>
    public static class ForwardTaintAnalyzer
    {
        public static bool IsActive { get; private set; }
        public static HashSet<int> IncludedRows { get; } = [];
        public static int SourceRowId { get; private set; } = -1;
        public static string SourceDescription { get; private set; } = "";

        public static (bool Success, int TaintedCount, string SourceDesc) RunTaint(
            TraceData trace,
            int sourceRowId,
            string? specificReg = null)
        {
            if (trace == null || trace.Trace == null || trace.Trace.Count == 0)
                return (false, 0, "No trace loaded.");

            int sourceIndex = trace.Trace.FindIndex(r => r.Id == sourceRowId);
            if (sourceIndex < 0)
                return (false, 0, $"Source row #{sourceRowId} not found.");

            int pointerSize = trace.PointerSize > 0 ? trace.PointerSize : 8;
            var sourceRow = trace.Trace[sourceIndex];
            var sourceDesc = DeObfus.SliceASM(sourceRow);
            string[] sourceParts = DeObfus.ParseDisassembly(sourceRow.Disasm);
            string sourceMnem = sourceParts.Length > 0 ? sourceParts[0].ToLowerInvariant() : "";
            string sourceOp1 = sourceParts.Length > 1 ? sourceParts[1].ToLowerInvariant() : "";
            string sourceOp2 = sourceParts.Length > 2 ? sourceParts[2].ToLowerInvariant() : "";

            var taintedRegFamilies = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var taintedMemRanges = new List<MemoryRange>();
            bool taintedFlags = false;
            string desc;

            var sourceMemAccesses = BackwardSlicer.GetMemoryAccesses(sourceRow, sourceDesc, sourceMnem, sourceOp1, sourceOp2, pointerSize);

            if (!string.IsNullOrWhiteSpace(specificReg) &&
                DeObfus._regToFamily.TryGetValue(specificReg.ToLowerInvariant(), out var specFam))
            {
                taintedRegFamilies.Add(specFam);
                desc = $"Forward taint of {specificReg.ToUpperInvariant()} from #{sourceRowId}";
            }
            else
            {
                // Seed from writes of sourceRow
                var writtenRegs = BackwardSlicer.GetWrittenRegisters(sourceRow, sourceDesc, sourceMnem, sourceOp1);
                foreach (var w in writtenRegs)
                {
                    if (DeObfus._regToFamily.TryGetValue(w.ToLowerInvariant(), out var fam) &&
                        !BackwardSlicer.IsStackPointerFamily(fam) &&
                        fam != "ripx")
                    {
                        taintedRegFamilies.Add(fam);
                    }
                }

                foreach (var writeAcc in sourceMemAccesses.Where(a => a.IsWrite))
                {
                    AddTaintedRange(taintedMemRanges, writeAcc.Range);
                }

                if (BackwardSlicer._pureFlagSetters.Contains(sourceMnem) ||
                    (taintedRegFamilies.Count == 0 && taintedMemRanges.Count == 0 &&
                     (BackwardSlicer._flagModifyingMnemonics.Contains(sourceMnem) || sourceRow.highlights.Contains("rflags"))))
                {
                    taintedFlags = true;
                }

                // Fallback: if instruction neither writes a register/mem nor sets flags (e.g. cmp/branch), seed read operands
                if (taintedRegFamilies.Count == 0 && taintedMemRanges.Count == 0 && !taintedFlags)
                {
                    BackwardSlicer.AddReaderRegisters(sourceDesc.read_from, taintedRegFamilies, sourceOp1, sourceOp2);
                }

                desc = $"Forward taint from {sourceRow.Disasm} (#{sourceRowId})";
            }

            IncludedRows.Clear();
            IncludedRows.Add(sourceRow.Id);

            // Walk forward through trace rows
            for (int i = sourceIndex + 1; i < trace.Trace.Count; i++)
            {
                if (taintedRegFamilies.Count == 0 && taintedMemRanges.Count == 0 && !taintedFlags)
                    break;

                var row = trace.Trace[i];
                var descriptor = DeObfus.SliceASM(row);
                string[] parts = DeObfus.ParseDisassembly(row.Disasm);
                string mnem = parts.Length > 0 ? parts[0].ToLowerInvariant() : "";
                string op1 = parts.Length > 1 ? parts[1].ToLowerInvariant() : "";
                string op2 = parts.Length > 2 ? parts[2].ToLowerInvariant() : "";

                var memAccesses = BackwardSlicer.GetMemoryAccesses(row, descriptor, mnem, op1, op2, pointerSize);
                bool readsTaint = false;

                // 1. Does instruction read a tainted register?
                foreach (var rf in descriptor.read_from)
                {
                    if (rf == "memory") continue;
                    if (DeObfus._regToFamily.TryGetValue(rf.ToLowerInvariant(), out var rFam))
                    {
                        if (BackwardSlicer.IsStackPointerFamily(rFam)) continue;
                        if (taintedRegFamilies.Contains(rFam))
                        {
                            readsTaint = true;
                            break;
                        }
                    }
                }

                // For manipulators/pushes/calls where op1 is both read & written
                if (!readsTaint && descriptor.type == DisasmType.Manipulator && !string.IsNullOrEmpty(op1) && !op1.Contains('['))
                {
                    if (DeObfus._regToFamily.TryGetValue(op1, out var op1Fam) && taintedRegFamilies.Contains(op1Fam))
                        readsTaint = true;
                }

                // 2. Does instruction read a tainted memory range?
                if (!readsTaint && taintedMemRanges.Count > 0)
                {
                    for (int m = 0; m < memAccesses.Count; m++)
                    {
                        if (memAccesses[m].IsRead && taintedMemRanges.Any(tr => tr.Overlaps(memAccesses[m].Range)))
                        {
                            readsTaint = true;
                            break;
                        }
                    }
                }

                // 3. Does instruction consume tainted flags?
                if (!readsTaint && taintedFlags)
                {
                    if (BackwardSlicer.IsConditional(mnem) || mnem is "adc" or "sbb" or "rcl" or "rcr" or "pushf" or "pushfq")
                        readsTaint = true;
                }

                var writtenRegs = BackwardSlicer.GetWrittenRegisters(row, descriptor, mnem, op1);

                if (readsTaint)
                {
                    IncludedRows.Add(row.Id);

                    // Propagate taint to written registers
                    foreach (var w in writtenRegs)
                    {
                        if (DeObfus._regToFamily.TryGetValue(w.ToLowerInvariant(), out var wFam) &&
                            !BackwardSlicer.IsStackPointerFamily(wFam) &&
                            wFam != "ripx")
                        {
                            taintedRegFamilies.Add(wFam);
                        }
                    }

                    // Propagate taint to written memory ranges
                    for (int m = 0; m < memAccesses.Count; m++)
                    {
                        if (memAccesses[m].IsWrite)
                            AddTaintedRange(taintedMemRanges, memAccesses[m].Range);
                    }

                    // Propagate taint to flags if instruction modifies flags
                    if (BackwardSlicer._flagModifyingMnemonics.Contains(mnem) || row.highlights.Contains("rflags"))
                        taintedFlags = true;
                }
                else
                {
                    // Kill taint on full overwrites that did NOT depend on tainted inputs
                    bool isPureOverwrite = descriptor.type == DisasmType.Setter ||
                                           mnem == "pop" ||
                                           BackwardSlicer.IsZeroingIdiom(mnem, op1, op2);

                    if (isPureOverwrite)
                    {
                        foreach (var w in writtenRegs)
                        {
                            if (BackwardSlicer.IsFullOverwrite(w) &&
                                DeObfus._regToFamily.TryGetValue(w.ToLowerInvariant(), out var wFam))
                            {
                                taintedRegFamilies.Remove(wFam);
                            }
                        }
                    }

                    if (descriptor.type == DisasmType.Setter || mnem is "push" or "pushfq" or "pushf" or "call" ||
                        BackwardSlicer.IsZeroingIdiom(mnem, op1, op2))
                    {
                        for (int m = 0; m < memAccesses.Count; m++)
                        {
                            if (memAccesses[m].IsWrite)
                                SubtractRange(taintedMemRanges, memAccesses[m].Range);
                        }
                    }

                    if (BackwardSlicer._flagModifyingMnemonics.Contains(mnem))
                        taintedFlags = false;
                }
            }

            IsActive = true;
            SourceRowId = sourceRow.Id;
            SourceDescription = desc;

            return (true, IncludedRows.Count, desc);
        }

        public static void ClearTaint()
        {
            IsActive = false;
            IncludedRows.Clear();
            SourceRowId = -1;
            SourceDescription = "";
        }

        private static void AddTaintedRange(List<MemoryRange> ranges, MemoryRange range)
        {
            if (range.Size <= 0) return;
            for (int i = 0; i < ranges.Count; i++)
            {
                if (ranges[i].Contains(range))
                    return;
            }
            ranges.Add(range);
        }

        private static void SubtractRange(List<MemoryRange> ranges, MemoryRange written)
        {
            if (ranges.Count == 0) return;
            for (int i = ranges.Count - 1; i >= 0; i--)
            {
                if (ranges[i].Overlaps(written))
                {
                    var rem = ranges[i].Subtract(written);
                    ranges.RemoveAt(i);
                    ranges.AddRange(rem);
                }
            }
        }
    }
}
