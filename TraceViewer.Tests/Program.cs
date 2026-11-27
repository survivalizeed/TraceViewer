using System;
using System.IO;
using TraceViewer.Core;
using TraceViewer.Core.Analysis.Devirtualizer;
using TraceViewer.Core.Analysis.Devirtualizer.Static;

namespace TraceViewer.Tests
{
    internal static class Program
    {
        private static int Main(string[] args)
        {
            int failures = 0;
            bool only5 = args.Any(a => a.Equals("--only5", StringComparison.OrdinalIgnoreCase));
            bool only6 = args.Any(a => a.Equals("--only6", StringComparison.OrdinalIgnoreCase));

            Console.WriteLine("=================================================================");
            Console.WriteLine("  SPESQ BREAKTHROUGH DEVIRT & DIFFERENTIAL EQUIVALENCE TEST SUITE");
            Console.WriteLine("=================================================================\n");

            if (!only5 && !only6)
            {
            // Test 1: Testing.vmp.exe @ 0x1000 (trace-free complete CFG + loop + if/else)
            string vmp1 = @"F:\Programming\Projects\C++\Testing\x64\Release\Testing.vmp.exe";
            if (File.Exists(vmp1))
            {
                Console.WriteLine($"[TEST 1] StaticPeDevirtualizer on {vmp1} (RVA 0x1000)...");
                var res1 = StaticPeDevirtualizer.DevirtualizePe(vmp1, 0x1000);
                PrintStaticResult(res1);
                if (!res1.Success || res1.LoopCount < 1 ||
                    res1.Blocks.Any(b => b.Terminator.Kind == TerminatorKind.Unresolved) ||
                    (res1.Verification.TotalTests > 0 && !res1.Verification.AllPassed))
                {
                    Console.WriteLine("  [FAIL] Test 1 failed requirements!");
                    failures++;
                }
            }
            else
            {
                Console.WriteLine($"[SKIP] Missing {vmp1}");
            }

            // Test 2: Testing2.vmp.exe (auto-discovery + generalization)
            string vmp2 = @"F:\Programming\Projects\C++\Testing2\x64\Release\Testing2.vmp.exe";
            if (File.Exists(vmp2))
            {
                Console.WriteLine($"\n[TEST 2] Auto-discover + StaticPeDevirtualizer on {vmp2}...");
                var pe2 = PeImage.Load(vmp2);
                var cands = pe2.FindCandidateVirtualizedFunctions();
                Console.WriteLine($"  Discovered {cands.Count} candidate(s): {string.Join(", ", cands)}");
                if (cands.Count == 0)
                {
                    Console.WriteLine("  [FAIL] No virtualized candidate found in Testing2.vmp.exe!");
                    failures++;
                }
                else
                {
                    foreach (var c in cands)
                    {
                        var res2 = StaticPeDevirtualizer.DevirtualizePe(vmp2, c.Rva);
                        PrintStaticResult(res2);
                        if (!res2.Success || (res2.Verification.TotalTests > 0 && !res2.Verification.AllPassed))
                        {
                            Console.WriteLine($"  [FAIL] Test 2 candidate 0x{c.Rva:X} failed!");
                            failures++;
                        }
                    }
                }
            }
            else
            {
                Console.WriteLine($"[SKIP] Missing {vmp2}");
            }

            // Test 3: Trace regression check (vmp_trace.trace64 & vmp_if_test_2.trace64)
            string[] traces =
            [
                @"F:\Tools\Reversing\x64dbg\release\x64\db\vmp_trace.trace64",
                @"F:\Tools\Reversing\x64dbg\release\x64\db\vmp_if_test_2.trace64"
            ];
            foreach (var trPath in traces)
            {
                if (!File.Exists(trPath))
                {
                    Console.WriteLine($"[SKIP] Missing {trPath}");
                    continue;
                }
                Console.WriteLine($"\n[TEST 3] Trace Oracle Regression on {Path.GetFileName(trPath)}...");
                var td = TraceLoader.OpenX64dbgTrace(trPath);
                var trRes = VmDevirtualizer.Devirtualize(td);
                Console.WriteLine("  " + trRes.Summary);
                if (!trRes.Success || trRes.Verification.OracleMismatches != 0)
                {
                    Console.WriteLine("  [FAIL] Trace regression mismatch!");
                    failures++;
                }
            }

            // Test 4: ASLR Trace-Row -> Exact Function RVA Resolution & Single-Function Devirt
            string loopTracePath = @"F:\Tools\Reversing\x64dbg\release\x64\db\vmp_loop_global_test.trace64";
            if (File.Exists(loopTracePath))
            {
                Console.WriteLine($"\n[TEST 4] TraceAddressResolver on {Path.GetFileName(loopTracePath)}...");
                var loopTrace = TraceLoader.OpenX64dbgTrace(loopTracePath);
                if (string.IsNullOrWhiteSpace(loopTrace.TargetModulePath) || !File.Exists(loopTrace.TargetModulePath))
                {
                    Console.WriteLine($"  [FAIL] Missing TargetModulePath: {loopTrace.TargetModulePath}");
                    failures++;
                }
                else
                {
                    var pe = PeImage.Load(loopTrace.TargetModulePath);
                    bool ok0 = TraceAddressResolver.TryResolveTraceRowToFunction(pe, loopTrace, 0, out var t0);
                    bool ok1 = TraceAddressResolver.TryResolveTraceRowToFunction(pe, loopTrace, 1, out var t1);
                    int bodyIdx = Math.Min(500, loopTrace.Trace.Count - 1);
                    bool okBody = TraceAddressResolver.TryResolveTraceRowToFunction(pe, loopTrace, bodyIdx, out var tBody);

                    Console.WriteLine($"  Row #0 (call): ok={ok0} rva=0x{t0?.PeRva:X} callTarget={t0?.IsCallTarget} exact={t0?.ExactByteMatch}");
                    Console.WriteLine($"  Row #1 (entry): ok={ok1} rva=0x{t1?.PeRva:X} callTarget={t1?.IsCallTarget} exact={t1?.ExactByteMatch}");
                    Console.WriteLine($"  Row #{bodyIdx} (VM body): ok={okBody} rva=0x{tBody?.PeRva:X} fromVmBody={tBody?.ResolvedFromVmBody}");

                    if (!ok0 || t0!.PeRva != 0x1000 || !t0.IsCallTarget)
                    {
                        Console.WriteLine("  [FAIL] Row #0 call target resolution mismatch!");
                        failures++;
                    }
                    if (!ok1 || t1!.PeRva != 0x1000 || t1.IsCallTarget)
                    {
                        Console.WriteLine("  [FAIL] Row #1 entry resolution mismatch!");
                        failures++;
                    }
                    if (!okBody || tBody!.PeRva != 0x1000 || !tBody.ResolvedFromVmBody)
                    {
                        Console.WriteLine($"  [FAIL] Row #{bodyIdx} VM body back-resolution mismatch!");
                        failures++;
                    }

                    bool p1 = TraceAddressResolver.TryParseAndNormalizeAddress("0x1000", pe, t0!.RuntimeBase, out ulong n1, out _);
                    bool p2 = TraceAddressResolver.TryParseAndNormalizeAddress("1000", pe, t0.RuntimeBase, out ulong n2, out _);
                    bool p3 = TraceAddressResolver.TryParseAndNormalizeAddress("0x140001000", pe, t0.RuntimeBase, out ulong n3, out _);
                    bool p4 = TraceAddressResolver.TryParseAndNormalizeAddress($"0x{t0.RuntimeVa:X}", pe, t0.RuntimeBase, out ulong n4, out _);
                    bool pBad = TraceAddressResolver.TryParseAndNormalizeAddress("0xDEADBEEF", pe, t0.RuntimeBase, out _, out string badErr);
                    if (!p1 || n1 != 0x1000 || !p2 || n2 != 0x1000 || !p3 || n3 != 0x1000 || !p4 || n4 != 0x1000 || pBad || string.IsNullOrEmpty(badErr))
                    {
                        Console.WriteLine("  [FAIL] TryParseAndNormalizeAddress checks failed!");
                        failures++;
                    }

                    var fnRes = StaticPeDevirtualizer.DevirtualizeFunction(pe, t0.PeRva);
                    Console.WriteLine("  " + fnRes.Summary);
                    if (!fnRes.Success || fnRes.LoopCount < 1 ||
                        fnRes.Blocks.Any(b => b.Terminator.Kind == TerminatorKind.Unresolved) ||
                        (fnRes.Verification.TotalTests > 0 && !fnRes.Verification.AllPassed))
                    {
                        Console.WriteLine("  [FAIL] DevirtualizeFunction failed!");
                        failures++;
                    }

                    int mappedRow = TraceAddressResolver.FindTraceRowForPeVa(pe, loopTrace, pe.ImageBase + 0x1000, t0.RuntimeBase);
                    if (mappedRow != 1)
                    {
                        Console.WriteLine($"  [FAIL] FindTraceRowForPeVa expected row 1, got {mappedRow}!");
                        failures++;
                    }
                }
            }
            else
            {
                Console.WriteLine($"[SKIP] Missing {loopTracePath}");
            }
            }

            if (!only6)
            {
            // Test 5: Real-world C++ binary with SSE/XMM, CRT call-site unwrapping, internal .text calls & IAT thunks
            string hgineVmp = @"F:\Programming\Projects\C++\hgine_minigame\x64\Release\hgine_minigame.vmp.exe";
            if (File.Exists(hgineVmp))
            {
                Console.WriteLine($"\n[TEST 5] StaticPeDevirtualizer on {hgineVmp} (0x12810 & call-site 0x14E2B)...");
                foreach (ulong rva in new ulong[] { 0x12810, 0x14E2B })
                {
                    var resH = StaticPeDevirtualizer.DevirtualizePe(hgineVmp, rva);
                    Console.WriteLine($"  RVA 0x{rva:X} => {resH.Summary}");
                    if (!string.IsNullOrEmpty(resH.ErrorMessage))
                        Console.WriteLine($"  Error: {resH.ErrorMessage}");
                    int unresolvedCount = resH.Blocks.Count(b => b.Terminator.Kind == TerminatorKind.Unresolved);
                    if (unresolvedCount > 0)
                    {
                        foreach (var b in resH.Blocks)
                        {
                            string preds = string.Join(",", b.Predecessors);
                            string succs = string.Join(",", b.Successors);
                            string calls = string.Join(", ", b.Statements.Where(s => s.Kind == StaticStatementKind.Call).Select(s => s.TargetName ?? $"0x{s.TargetVa:X}"));
                            Console.WriteLine($"    b{b.Id} @ 0x{b.EntryVa:X} preds=[{preds}] succs=[{succs}] insns={b.HostInstructionsExecuted} calls=[{calls}] term={b.Terminator.Kind} {b.Terminator.UnresolvedReason}");
                        }
                    }
                    if (!resH.Success || resH.OptimizedBlockCount == 0 || unresolvedCount > 0)
                    {
                        Console.WriteLine($"  [FAIL] hgine_minigame @ 0x{rva:X} had failures/unresolved blocks!");
                        failures++;
                    }
                }
            }
            else
            {
                Console.WriteLine($"[SKIP] Missing {hgineVmp}");
            }
            }

            if (!only5)
            {
            // Test 6: Specialized Custom-VM Bytecode Devirtualization (UltimateVM.exe @ 0xB993)
            string ultimateVm = @"F:\Programming\Projects\C++\UltimateVM\x64\Release\UltimateVM.exe";
            if (File.Exists(ultimateVm))
            {
                Console.WriteLine($"\n[TEST 6] StaticPeDevirtualizer on {ultimateVm} (RVA 0xB993)...");
                var resU = StaticPeDevirtualizer.DevirtualizePe(ultimateVm, 0xB993);
                Console.WriteLine($"  RVA 0xB993 => {resU.Summary}");
                Console.WriteLine($"  Verification => {resU.Verification.Summary}");
                if (!resU.Verification.Summary.Contains("Specialized dispatcher-loop VM"))
                    Console.WriteLine("  Note => " + resU.SsaCfgReport.Split('\n')[0]);
                if (!string.IsNullOrEmpty(resU.ErrorMessage))
                    Console.WriteLine($"  Error: {resU.ErrorMessage}");
                Console.WriteLine("  --- NATIVE ASSEMBLY ---");
                Console.WriteLine(resU.NativeAssemblyText);
                Console.WriteLine("  --- PSEUDO-C ---");
                Console.WriteLine(resU.PseudoCode);
                int unresolvedCount = resU.Blocks.Count(b => b.Terminator.Kind == TerminatorKind.Unresolved);
                if (unresolvedCount > 0)
                {
                    foreach (var b in resU.Blocks.Where(b => b.Terminator.Kind == TerminatorKind.Unresolved).Take(30))
                    {
                        string preds = string.Join(",", b.Predecessors);
                        string succs = string.Join(",", b.Successors);
                        Console.WriteLine($"    b{b.Id} @ 0x{b.EntryVa:X} preds=[{preds}] succs=[{succs}] insns={b.HostInstructionsExecuted} term={b.Terminator.Kind} {b.Terminator.UnresolvedReason}");
                    }
                }
                if (!resU.Success || resU.OptimizedBlockCount == 0 || resU.OptimizedBlockCount >= 60 ||
                    unresolvedCount > 0 || !resU.Verification.Summary.Contains("Specialized dispatcher-loop VM"))
                {
                    Console.WriteLine("  [FAIL] UltimateVM @ 0xB993 did not produce clean specialized bytecode devirtualization!");
                    failures++;
                }
            }
            else
            {
                Console.WriteLine($"[SKIP] Missing {ultimateVm}");
            }
            }

            Console.WriteLine($"\nTOTAL FAILURES: {failures}");
            return failures == 0 ? 0 : 1;
        }

        private static void PrintStaticResult(StaticDevirtualizationResult res)
        {
            Console.WriteLine("  Summary: " + res.Summary);
            if (!string.IsNullOrEmpty(res.ErrorMessage))
                Console.WriteLine("  Error:   " + res.ErrorMessage);
            Console.WriteLine("\n  --- NATIVE x86-64 ASSEMBLY ---");
            Console.WriteLine(res.NativeAssemblyText);
            Console.WriteLine("  --- PSEUDO-C ---");
            Console.WriteLine(res.PseudoCode);
            Console.WriteLine("  --- VERIFICATION ---");
            foreach (var c in res.Verification.Cases)
                Console.WriteLine($"    [{(c.Passed ? "PASS" : "FAIL")}] {c.InputSummary,-26} emu=0x{c.EmulatorRax:X} ({c.EmulatorSteps} insns) cfg=0x{c.CfgRax:X} ({c.CfgBlocksExecuted} blks) | {c.Details}");
        }
    }
}
