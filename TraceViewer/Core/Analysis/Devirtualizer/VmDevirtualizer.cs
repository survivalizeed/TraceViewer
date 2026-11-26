using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;

namespace TraceViewer.Core.Analysis.Devirtualizer
{
    /// <summary>
    /// Orchestrates automatic VMProtect / Themida / generic trace devirtualization:
    ///   1. Dispatcher &amp; Handler Segmentation (VmSegmenter)
    ///   2. VIP / VSP / VMContext / Bytecode Detection (VmPointerDetector)
    ///   3. Bit-accurate Symbolic Trace Lifting + Concrete Oracle (SymbolicTraceLifter)
    ///   4. Algebraic / SiMBA Simplification &amp; Native x86-64 / Pseudo-C Synthesis (DevirtualizationSynthesizer)
    /// </summary>
    public static class VmDevirtualizer
    {
        public static VmDevirtualizationResult Analyze(TraceData traceData)
        {
            return Devirtualize(traceData, null);
        }

        public static VmDevirtualizationResult Devirtualize(TraceData traceData, DevirtualizationOptions? options = null)
        {
            options ??= new DevirtualizationOptions();
            var sw = Stopwatch.StartNew();
            var result = new VmDevirtualizationResult();

            if (traceData?.Trace == null || traceData.Trace.Count == 0)
            {
                result.Summary = "No trace loaded.";
                return result;
            }

            result.TotalTraceInstructions = traceData.Trace.Count;

            using var decoder = new X86InstructionCache();

            // Stage 1: Segment trace into VM handler executions
            var (exitAddresses, executions, groups) = VmSegmenter.Segment(traceData);
            result.DispatcherExitAddresses.AddRange(exitAddresses);
            result.Executions.AddRange(executions);
            result.HandlerGroups.AddRange(groups);

            foreach (var g in groups)
                result.GroupsByAddress[g.HandlerAddress] = g;

            // Stage 2: Detect VIP, VSP, VMContext, and Bytecode ranges
            var vmLayout = VmPointerDetector.DetectVmLayout(traceData, executions, decoder);
            result.PrimaryVipRegister = vmLayout.PrimaryVipRegister;
            result.PrimaryVspRegister = vmLayout.PrimaryVspRegister;
            result.PrimaryVmContextRegister = vmLayout.PrimaryVmContextRegister;
            result.BytecodeRanges.AddRange(vmLayout.BytecodeRanges);

            foreach (var group in groups)
            {
                group.DominantVipRegister = group.Instances
                    .Where(i => i.VipRegister != null)
                    .GroupBy(i => i.VipRegister!)
                    .OrderByDescending(g => g.Count())
                    .Select(g => g.Key.ToUpperInvariant())
                    .FirstOrDefault() ?? "—";

                group.DominantVspRegister = group.Instances
                    .Where(i => i.VspRegister != null)
                    .GroupBy(i => i.VspRegister!)
                    .OrderByDescending(g => g.Count())
                    .Select(g => g.Key.ToUpperInvariant())
                    .FirstOrDefault() ?? "—";
            }

            int rolls = 0;
            string? lastVip = null;
            string? lastVsp = null;
            foreach (var exec in executions)
            {
                if (exec.VipRegister != null)
                {
                    if (lastVip != null && !string.Equals(lastVip, exec.VipRegister, StringComparison.OrdinalIgnoreCase))
                        rolls++;
                    lastVip = exec.VipRegister;
                }
                if (exec.VspRegister != null)
                {
                    if (lastVsp != null && !string.Equals(lastVsp, exec.VspRegister, StringComparison.OrdinalIgnoreCase))
                        rolls++;
                    lastVsp = exec.VspRegister;
                }
            }
            result.RegisterRollCount = rolls;

            // Stage 2b: Classify unique VM handler groups semantically + build durable VMDL & VM Disassembly
            if (options.ClassifyHandlers && groups.Count > 0)
            {
                result.VmDescription = VmHandlerAnalyzer.AnalyzeAndBuildDescription(traceData, vmLayout, executions, groups, decoder);
                result.VmDisassembly = VmDebuggerOverlay.DisassembleTraceWithVmdl(traceData, result.VmDescription, executions);
            }

            // Stage 3: Full-trace concolic symbolic lifting with per-instruction concrete oracle
            var lifted = SymbolicTraceLifter.LiftTrace(traceData, vmLayout, decoder, options);
            result.LiftedInstructionCount = lifted.Verification.TotalInstructionsLifted;
            result.Verification.TotalInstructionsLifted = lifted.Verification.TotalInstructionsLifted;
            result.Verification.OracleMismatches = lifted.Verification.OracleMismatches;
            result.Verification.MemoryOracleResyncs = lifted.Verification.MemoryOracleResyncs;
            result.Verification.AllFinalRegistersVerified = lifted.Verification.AllFinalRegistersVerified;
            result.Verification.Mismatches.AddRange(lifted.Verification.Mismatches);
            result.Verification.RegisterChecks.AddRange(lifted.Verification.RegisterChecks);

            // Stage 4 & 5: MBA simplification, native x86-64 synthesis, Pseudo-C, and dead-row calculation
            DevirtualizationSynthesizer.Synthesize(traceData, lifted, options, result);

            sw.Stop();
            result.ElapsedMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1);
            result.Success = result.Verification.AllFinalRegistersVerified;

            string oracleTag = result.Verification.OracleMismatches == 0
                ? "Oracle: 100% PASS"
                : $"Oracle: {result.Verification.OracleMismatches} mismatch(es)";

            result.Summary = $"Devirtualized {result.TotalTraceInstructions:N0} -> {result.NativeInstructions.Count} ops ({result.ReductionPercent:0.#}% reduction) | {executions.Count:N0} handlers | {oracleTag} | {result.ElapsedMs:0.#} ms";
            return result;
        }
    }
}
