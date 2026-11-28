using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text;

namespace TraceViewer.Core.Analysis.Devirtualizer.Static
{
    /// <summary>
    /// Top-level orchestrator for SPESQ (Static Partial Evaluation &amp; State-Space Quotienting):
    /// Extracts the complete original multi-block x86-64 CFG and Pseudo-C directly from a PE64 binary
    /// (or trace-backed image) with differential equivalence verification.
    /// </summary>
    public static class StaticPeDevirtualizer
    {
        public static StaticDevirtualizationResult DevirtualizeFunction(
            PeImage image,
            ulong exactFunctionRva,
            StaticDevirtualizationOptions? options = null)
        {
            options ??= new StaticDevirtualizationOptions();
            var sw = Stopwatch.StartNew();

            try
            {
                return DevirtualizeImage(image, exactFunctionRva, options, sw);
            }
            catch (Exception ex)
            {
                sw.Stop();
                return new StaticDevirtualizationResult
                {
                    Success = false,
                    ModuleName = image.ModuleName,
                    FunctionRva = exactFunctionRva,
                    FunctionVa = image.ImageBase + exactFunctionRva,
                    ElapsedMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                    ErrorMessage = ex.ToString(),
                    Summary = $"SPESQ CFG 0x{exactFunctionRva:X} failed: {ex.Message}"
                };
            }
        }

        public static StaticDevirtualizationResult DevirtualizePe(
            string pePath,
            ulong? functionRva = null,
            StaticDevirtualizationOptions? options = null)
        {
            options ??= new StaticDevirtualizationOptions();
            var sw = Stopwatch.StartNew();

            try
            {
                var image = PeImage.Load(pePath);
                ulong targetRva = functionRva ?? PickDefaultFunctionRva(image);
                return DevirtualizeImage(image, targetRva, options, sw);
            }
            catch (Exception ex)
            {
                sw.Stop();
                return new StaticDevirtualizationResult
                {
                    Success = false,
                    ElapsedMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                    ErrorMessage = ex.ToString(),
                    Summary = $"Static PE devirtualization failed: {ex.Message}"
                };
            }
        }

        public static StaticDevirtualizationResult DevirtualizeFromTrace(
            TraceData traceData,
            StaticDevirtualizationOptions? options = null)
        {
            options ??= new StaticDevirtualizationOptions();
            var sw = Stopwatch.StartNew();

            if (traceData?.Trace == null || traceData.Trace.Count == 0)
            {
                return new StaticDevirtualizationResult
                {
                    Success = false,
                    Summary = "No trace loaded."
                };
            }

            // Prefer full PE64 image on disk when TargetModulePath exists
            if (!string.IsNullOrWhiteSpace(traceData.TargetModulePath) &&
                System.IO.File.Exists(traceData.TargetModulePath))
            {
                try
                {
                    var pe = PeImage.Load(traceData.TargetModulePath);
                    var (spanStart, _) = SymbolicTraceLifter.FindLongestContiguousSpan(traceData.Trace);
                    ulong traceEntryIp = traceData.Trace[spanStart].Ip;
                    ulong traceBase = traceEntryIp & ~0xFFFFUL;

                    // Try matching traceEntryIp offset relative to guessed image base or PE entry candidates
                    ulong candidateRva = traceEntryIp >= traceBase && traceEntryIp - traceBase < pe.SizeOfImage
                        ? traceEntryIp - traceBase
                        : PickDefaultFunctionRva(pe);

                    var sec = pe.FindSectionForVa(pe.ImageBase + candidateRva);
                    if (sec == null || !sec.IsExecutable)
                        candidateRva = PickDefaultFunctionRva(pe);

                    return DevirtualizeImage(pe, candidateRva, options, sw);
                }
                catch
                {
                    // Fall back to trace-backed sparse image
                }
            }

            var traceImg = new TraceBackedMemoryImage(traceData);
            return DevirtualizeImage(traceImg, traceImg.EntryPointRva, options, sw);
        }

        private static ulong PickDefaultFunctionRva(PeImage image)
        {
            var cands = image.FindCandidateVirtualizedFunctions();
            if (cands.Count > 0)
                return cands[0].Rva;
            return image.EntryPointRva != 0 ? image.EntryPointRva : 0x1000UL;
        }

        private static StaticDevirtualizationResult DevirtualizeImage(
            IStaticMemoryImage image,
            ulong functionRva,
            StaticDevirtualizationOptions options,
            Stopwatch sw)
        {
            ulong entryVa = image.ImageBase + functionRva;
            using var decoder = new X86InstructionCache();

            // Stage 1: Check for Custom Dispatcher-Loop VM call-site specialization first;
            // otherwise use standard SPESQ All-Paths Partial Evaluation (untouched for VMProtect).
            bool usedDispatcherSpecializer = false;
            string? specializerNote = null;
            IrArena arena;
            List<StaticBasicBlock> rawBlocks;
            int totalHostInsns;
            int totalHandlers;

            if (DispatcherVmSpecializer.IsDispatcherVmCallSite(image, decoder, entryVa, out var vmCallInfo) && vmCallInfo != null)
            {
                var specializer = new DispatcherVmSpecializer(image, decoder, options);
                var specRes = specializer.TrySpecialize(vmCallInfo);
                if (specRes.Success && specRes.Blocks.Count > 0 &&
                    !specRes.Blocks.Any(b => b.Terminator.Kind == TerminatorKind.Unresolved))
                {
                    arena = specRes.Arena;
                    rawBlocks = specRes.Blocks;
                    totalHostInsns = specRes.TotalHostInsns;
                    totalHandlers = specRes.TotalHandlers;
                    usedDispatcherSpecializer = true;
                    specializerNote = $"Specialized dispatcher-loop VM call-site 0x{vmCallInfo.CallSiteVa:X} (caller 0x{vmCallInfo.CallerBeginVa:X} -> interpreter 0x{vmCallInfo.CalleeVa:X}).";
                }
                else
                {
                    specializerNote = $"[DispatcherVmSpecializer fallback: {specRes.FailReason} (blocks={specRes.Blocks.Count}, hostInsns={specRes.TotalHostInsns}, handlers={specRes.TotalHandlers})]";
                    var evaluator = new StaticPartialEvaluator(image, decoder, options);
                    (arena, rawBlocks, totalHostInsns, totalHandlers) = evaluator.Run(entryVa);
                }
            }
            else
            {
                var evaluator = new StaticPartialEvaluator(image, decoder, options);
                (arena, rawBlocks, totalHostInsns, totalHandlers) = evaluator.Run(entryVa);
            }

            // Stage 2: VTIL-Style Inter-Block SSA CFG Optimization
            var optBlocks = CfgSsaOptimizer.Optimize(arena, rawBlocks, options);

            // Stage 3: Native x86-64 CFG Assembly & Structured Pseudo-C
            var (nativeInsns, asmText) = CfgNativeCodeGen.Emit(optBlocks, options);
            var (pseudoC, loopCount) = CfgPseudoCEmitter.Emit(optBlocks, functionRva, image.ModuleName);

            // Stage 4: Differential Semantic Equivalence Verification
            bool hasExternalCalls = optBlocks.Any(b => b.Statements.Any(s => s.Kind == StaticStatementKind.Call));
            bool hasUnresolved = optBlocks.Any(b => b.Terminator.Kind == TerminatorKind.Unresolved);
            EquivalenceVerificationReport verif;
            if (usedDispatcherSpecializer)
            {
                verif = new EquivalenceVerificationReport { Summary = specializerNote! };
            }
            else if (hasExternalCalls)
            {
                verif = new EquivalenceVerificationReport { Summary = "Skipped concrete emulation (contains external IAT/OS calls)." };
            }
            else if (options.VerifyWithConcreteEmulator)
            {
                verif = StaticEquivalenceVerifier.Verify(image, decoder, entryVa, optBlocks, options.VerificationTestCount);
            }
            else
            {
                verif = new EquivalenceVerificationReport { Summary = "Verification disabled." };
            }

            sw.Stop();
            var result = new StaticDevirtualizationResult
            {
                Success = optBlocks.Count > 0 && !hasUnresolved && (usedDispatcherSpecializer || hasExternalCalls || !options.VerifyWithConcreteEmulator || verif.AllPassed),
                ModuleName = image.ModuleName,
                FunctionRva = functionRva,
                FunctionVa = entryVa,
                ElapsedMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
                RawBlockCount = rawBlocks.Count,
                OptimizedBlockCount = optBlocks.Count,
                TotalHostInstructionsExplored = totalHostInsns,
                TotalHandlersExplored = totalHandlers,
                LoopCount = loopCount,
                Arena = arena,
                NativeAssemblyText = asmText,
                PseudoCode = pseudoC
            };
            result.Blocks.AddRange(optBlocks);
            result.NativeInstructions.AddRange(nativeInsns);
            result.Verification.TotalTests = verif.TotalTests;
            result.Verification.PassedTests = verif.PassedTests;
            result.Verification.Summary = verif.Summary;
            result.Verification.Cases.AddRange(verif.Cases);
            result.SsaCfgReport = (!usedDispatcherSpecializer && specializerNote != null ? specializerNote + "\n" : "") + BuildCfgReport(result);

            string verifTag = usedDispatcherSpecializer
                ? "Specialized VM"
                : options.VerifyWithConcreteEmulator
                    ? $"Equivalence: {verif.PassedTests}/{verif.TotalTests} PASS"
                    : "No Verif";
            result.Summary = $"SPESQ CFG 0x{functionRva:X}: {rawBlocks.Count} -> {optBlocks.Count} blocks, {loopCount} loop(s), {nativeInsns.Count} native ops | {totalHandlers:N0} handlers ({totalHostInsns:N0} x86) | {verifTag} | {result.ElapsedMs:0.#} ms";
            return result;
        }

        private static string BuildCfgReport(StaticDevirtualizationResult res)
        {
            var sb = new StringBuilder();
            sb.AppendLine("========================================================================");
            sb.AppendLine("  SPESQ STATIC PE DEVIRTUALIZATION & DIFFERENTIAL EQUIVALENCE REPORT");
            sb.AppendLine("========================================================================");
            sb.AppendLine($"Module         : {res.ModuleName}");
            sb.AppendLine($"Function       : RVA 0x{res.FunctionRva:X} (VA 0x{res.FunctionVa:X})");
            sb.AppendLine($"CFG Blocks     : {res.RawBlockCount} raw -> {res.OptimizedBlockCount} optimized ({res.LoopCount} natural loop(s))");
            sb.AppendLine($"Exploration    : {res.TotalHandlersExplored:N0} VM handlers, {res.TotalHostInstructionsExplored:N0} host insns in {res.ElapsedMs:0.#} ms");
            sb.AppendLine($"Verification   : {res.Verification.Summary}");
            sb.AppendLine();
            sb.AppendLine("--- DIFFERENTIAL EQUIVALENCE CASES (Concrete PE Emulator vs CFG IR) ---");
            foreach (var c in res.Verification.Cases)
            {
                string tag = c.Passed ? "PASS" : "FAIL";
                sb.AppendLine($"  [{tag}] #{c.Index,-2} {c.InputSummary,-28} emuRAX=0x{c.EmulatorRax:X} ({c.EmulatorSteps:N0} steps) cfgRAX=0x{c.CfgRax:X} ({c.CfgBlocksExecuted} blks) | {c.Details}");
            }
            sb.AppendLine();
            sb.AppendLine("--- OPTIMIZED SSA BASIC BLOCKS ---");
            foreach (var b in res.Blocks)
            {
                string preds = b.Predecessors.Count > 0 ? string.Join(",", b.Predecessors) : "none";
                string succs = b.Successors.Count > 0 ? string.Join(",", b.Successors) : "none";
                sb.AppendLine($"Block #{b.Id} ({b.Label}) @ 0x{b.EntryVa:X}  preds=[{preds}] succs=[{succs}]");
                foreach (var (off, arms) in b.ResolvedVmPhis)
                {
                    string phiStr = string.Join(", ", arms.Select(a => $"b{a.PredBlockId}:{a.Value}"));
                    sb.AppendLine($"    phi_vm_{(-off):X} = PHI({phiStr})");
                }
                foreach (var st in b.Statements)
                {
                    if (st.Kind == StaticStatementKind.Store)
                        sb.AppendLine($"    store{st.SizeBytes * 8} [{st.Addr}] = {st.Value}");
                    else
                        sb.AppendLine($"    call {st.TargetName ?? $"0x{st.TargetVa:X}"}");
                }
                sb.AppendLine($"    term: {b.Terminator.Kind}" +
                    (b.Terminator.Kind == TerminatorKind.CondBranch ? $" ({b.Terminator.Condition}) ? b{b.Terminator.TrueBlockId} : b{b.Terminator.FalseBlockId}" :
                     b.Terminator.Kind == TerminatorKind.Jump ? $" -> b{b.Terminator.TargetBlockId}" :
                     b.Terminator.Kind == TerminatorKind.Exit && b.Terminator.FinalGprs != null ? $" RAX={b.Terminator.FinalGprs[0]}" : ""));
            }
            return sb.ToString();
        }
    }
}
