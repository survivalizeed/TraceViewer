using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.IO.Pipes;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using TraceViewer.Core;
using TraceViewer.Core.Analysis;
using TraceViewer.Core.Analysis.Devirtualizer;
using TraceViewer.Core.Analysis.Devirtualizer.Static;
using TraceViewer.Core.Bridge;
using TraceViewer.Core.Diff;

namespace TraceViewer.Tests
{
    internal static class Program
    {
        private static int Main(string[] args)
        {
            if (args.Any(a => a.Equals("--rework-verify", StringComparison.OrdinalIgnoreCase)))
                return RunReworkVerification();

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

        private static int RunReworkVerification()
        {
            int failures = 0;
            string tmpDir = Path.Combine(Path.GetTempPath(), "TraceViewerReworkVerify_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmpDir);

            try
            {
                Console.WriteLine("[VERIFY 1] Synthetic .trace64 -> TraceRegisterStore checkpoints & deltas...");
                string trace1Path = Path.Combine(tmpDir, "sample.trace64");
                string trace2Path = Path.Combine(tmpDir, "sub", "sample.trace64"); // intentional same filename
                Directory.CreateDirectory(Path.GetDirectoryName(trace2Path)!);
                WriteSyntheticTrace64(trace1Path, rowCount: 150, seedOffset: 0);
                WriteSyntheticTrace64(trace2Path, rowCount: 80, seedOffset: 1000);

                var td1 = TraceLoader.OpenX64dbgTrace(trace1Path);
                if (td1.Trace.Count != 150 || td1.RegisterStore == null)
                {
                    Console.WriteLine($"  [FAIL] Expected 150 rows + RegisterStore, got {td1.Trace.Count}");
                    failures++;
                }
                else
                {
                    // Check checkpoint boundaries: 0, 63, 64, 65, 128, 129, 149
                    int[] checkRows = [0, 63, 64, 65, 128, 129, 149];
                    foreach (int r in checkRows)
                    {
                        ulong rax = BitConverter.ToUInt64(td1.Trace[r].Regs[0], 0);
                        ulong rip = BitConverter.ToUInt64(td1.Trace[r].Regs[16], 0);
                        ulong expectedRax = 0x1000UL + (ulong)r;
                        ulong expectedRip = 0x140001000UL + (ulong)(r * 3);
                        if (rax != expectedRax || rip != expectedRip)
                        {
                            Console.WriteLine($"  [FAIL] Row {r}: rax=0x{rax:X} (exp 0x{expectedRax:X}), rip=0x{rip:X} (exp 0x{expectedRip:X})");
                            failures++;
                        }
                    }

                    // Check Regchanges between row 63 -> 64 and last row UNTRACED
                    var ch63 = td1.Trace[63].Regchanges;
                    string ch63Str = string.Concat(ch63);
                    if (!ch63Str.Contains("rax: 0x103F -> 0x1040", StringComparison.OrdinalIgnoreCase))
                    {
                        Console.WriteLine($"  [FAIL] Row 63 Regchanges unexpected: '{ch63Str}'");
                        failures++;
                    }
                    if (!td1.Trace[63].highlights.Contains("rax"))
                    {
                        Console.WriteLine("  [FAIL] Row 63 highlights missing 'rax'");
                        failures++;
                    }
                    if (td1.Trace[^1].Regchanges.Count != 1 || td1.Trace[^1].Regchanges[0] != "UNTRACED")
                    {
                        Console.WriteLine("  [FAIL] Last row Regchanges expected UNTRACED");
                        failures++;
                    }
                    Console.WriteLine("  [PASS] TraceRegisterStore checkpoints & lazy Regchanges/highlights verified.");
                }

                Console.WriteLine("[VERIFY 2] TraceMemoryState compose, step delta, and snapshot replay...");
                var memState = TraceMemoryState.Compose(td1);
                if (!memState.HasMemory(true) || !memState.ContainsAddress(0x7FF00000UL, true))
                {
                    Console.WriteLine("  [FAIL] Stack write not recorded in TraceMemoryState");
                    failures++;
                }
                else
                {
                    var snapAt100 = memState.GetMemoryStateAt(100, true);
                    var delta10 = memState.GetStepDelta(10, true);
                    if (snapAt100.Count == 0 || delta10 == null || delta10.Count == 0)
                    {
                        Console.WriteLine("  [FAIL] Memory snapshot/delta returned empty");
                        failures++;
                    }
                    else
                    {
                        Console.WriteLine($"  [PASS] TraceMemoryState verified (stack bytes at step 100: {snapAt100.Count}).");
                    }
                }

                Console.WriteLine("[VERIFY 3] Multi-trace v3 .tvproj save/load round-trip...");
                var td2 = TraceLoader.OpenX64dbgTrace(trace2Path);
                td1.Trace[5].comments = "Tab1Comment";
                td1.Trace[10].isBlockStart = true;
                td1.Trace[10].block = "Tab1Block";
                td2.Trace[3].comments = "Tab2Comment";
                td2.Trace[7].isBlockStart = true;
                td2.Trace[7].block = "Tab2Block";

                var proj = new Project
                {
                    Version = 3,
                    ActiveTraceIndex = 1,
                    Traces =
                    [
                        new ProjectTraceEntry
                        {
                            DisplayName = "First.trace64",
                            TraceData = td1,
                            Comments = [(5, "Tab1Comment")],
                            Blocks = [(10, "Tab1Block")],
                            Bookmarks = [5, 20],
                            HiddenRows = [1, 2],
                            Notes = "Notes for tab 1",
                            ScrollTopIndex = 42,
                            StackAlignment = 16,
                            StackAlignmentBase = 0x7FF00000UL
                        },
                        new ProjectTraceEntry
                        {
                            DisplayName = "Second.trace64",
                            TraceData = td2,
                            Comments = [(3, "Tab2Comment")],
                            Blocks = [(7, "Tab2Block")],
                            Bookmarks = [3],
                            DeObHiddenRows = [4],
                            Notes = "Notes for tab 2",
                            ScrollTopIndex = 17
                        }
                    ]
                };

                string tvprojPath = Path.Combine(tmpDir, "multi_test.tvproj");
                ProjectWriter.SaveProject(proj, tvprojPath);
                var loadedProj = ProjectLoader.OpenProject(tvprojPath);

                if (loadedProj.Version != 3 || loadedProj.Traces.Count != 2 || loadedProj.ActiveTraceIndex != 1)
                {
                    Console.WriteLine($"  [FAIL] Project metadata mismatch: v={loadedProj.Version} count={loadedProj.Traces.Count} active={loadedProj.ActiveTraceIndex}");
                    failures++;
                }
                else
                {
                    var t1 = loadedProj.Traces[0];
                    var t2 = loadedProj.Traces[1];
                    if (t1.DisplayName != "First.trace64" || t1.TraceData.Trace.Count != 150 ||
                        t1.Notes != "Notes for tab 1" || t1.ScrollTopIndex != 42 ||
                        t1.StackAlignment != 16 || t1.Comments.Count != 1 || t1.Blocks.Count != 1 ||
                        t2.DisplayName != "Second.trace64" || t2.TraceData.Trace.Count != 80 ||
                        t2.Notes != "Notes for tab 2" || t2.ScrollTopIndex != 17 ||
                        t2.DeObHiddenRows.Count != 1 || t2.Bookmarks.Count != 1)
                    {
                        Console.WriteLine("  [FAIL] Multi-trace project fields mismatch after reload!");
                        failures++;
                    }
                    else
                    {
                        Console.WriteLine("  [PASS] Multi-trace v3 .tvproj round-trip verified.");
                    }
                }

                Console.WriteLine("[VERIFY 4] Real trace load benchmark (if vmp_if_test_2.trace64 exists)...");
                string realTrace = @"F:\Tools\Reversing\x64dbg\release\x64\db\vmp_if_test_2.trace64";
                if (File.Exists(realTrace))
                {
                    var sw = Stopwatch.StartNew();
                    var realTd = TraceLoader.OpenX64dbgTrace(realTrace);
                    var realMem = TraceMemoryState.Compose(realTd);
                    var realGraph = TraceGraphState.BuildFromTrace(realTd);
                    sw.Stop();
                    Console.WriteLine($"  [PASS] Loaded {realTd.Trace.Count:N0} rows + mem + graph in {sw.ElapsedMilliseconds} ms (UniqueIPs={realGraph.UniqueIPAccesses?.Count ?? 0}).");
                }

                Console.WriteLine("[VERIFY 5] TraceRenewEngine ASLR shift + shifted IDs + loop disambiguation...");
                if (!VerifyTraceRenewEngine())
                    failures++;

                Console.WriteLine("[VERIFY 6] AdvancedAnalysisPasses (all 8 passes + Restore)...");
                if (!VerifyAdvancedAnalysisPasses())
                    failures++;

                Console.WriteLine("[VERIFY 7] ForwardTaintAnalyzer (reg -> mem -> reg -> branch + kill)...");
                if (!VerifyForwardTaintAnalyzer())
                    failures++;

                Console.WriteLine("[VERIFY 8] vmp_trace.trace64 default-analysis audit (CF + Dead Store soundness)...");
                if (!AuditVmpTraceDefaults())
                    failures++;

                Console.WriteLine("[VERIFY 9] X64DbgBridge E2E Named Pipe + LiveTraceSession + TraceWriter + v3 .tvproj...");
                if (!VerifyX64DbgBridgeE2EAndExport(tmpDir))
                    failures++;

                Console.WriteLine("[VERIFY 10] LiveTraceSession.IngestRawBatch VMP throughput + parity benchmark...");
                if (!VerifyLiveTraceIngestionThroughput())
                    failures++;

                Console.WriteLine("[VERIFY 11] BranchDivergenceAnalyzer concrete Value Diff toggle (reg + mem + ASLR filter)...");
                if (!VerifyBranchValueDiffToggle())
                    failures++;

                Console.WriteLine("[VERIFY 12] Frida Stalker BranchBatch + ModuleSnapshot + basic-block reconstruction E2E...");
                if (!VerifyBranchBatchAndReconstruction())
                    failures++;

                Console.WriteLine("[VERIFY 13] PtSetFormat round-trip + PtSetDiffAnalyzer noise cancellation...");
                if (!VerifyPtSetFormatAndNoiseDiff(tmpDir))
                    failures++;

                Console.WriteLine("[VERIFY 14] Status badge formatting, toasts, PtSetProgress, Mini-Timeline & Smart Copy...");
                if (!VerifyStatusBadgeAndPtSetProgress())
                    failures++;
                if (!VerifyMiniTimelineCalculations())
                    failures++;
                if (!VerifySmartCopyHelpers())
                    failures++;

                Console.WriteLine("[VERIFY 15] StringLiteralResolver & ReadMemory protocol roundtrip...");
                if (!VerifyStringLiteralResolver())
                    failures++;

                Console.WriteLine("[VERIFY 16] FlipRun TVB1 protocol roundtrip, pipe E2E & FLIPS checkbox/target selection...");
                if (!VerifyFlipRunProtocolAndSelection())
                    failures++;
            }
            finally
            {
                try { Directory.Delete(tmpDir, true); } catch { }
            }

            Console.WriteLine($"\nREWORK VERIFY FAILURES: {failures}");
            return failures == 0 ? 0 : 1;
        }

        private static void WriteSyntheticTrace64(string path, int rowCount, ulong seedOffset)
        {
            using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
            using var bw = new BinaryWriter(fs);

            bw.Write("TRAC"u8.ToArray());
            byte[] headerJson = Encoding.UTF8.GetBytes("{\"arch\":\"x64\"}");
            bw.Write(headerJson.Length);
            bw.Write(headerJson);

            // Reg indices in X64_REGS_PARSING: 0=rax, 4=rsp, 16=rip
            byte[] nop3 = [0x0F, 0x1F, 0x00]; // 3-byte nop
            for (int i = 0; i < rowCount; i++)
            {
                bw.Write((byte)0x00); // blockType
                bw.Write((byte)3);    // regChanges: rax(0), rsp(4), rip(16)
                bw.Write((byte)(i % 5 == 0 ? 1 : 0)); // mem accesses every 5th row
                bw.Write((byte)nop3.Length); // flagsAndOpcodeSize (threadIdBit=0, len=3)
                bw.Write(nop3);

                // relative indices: 0 -> rax(0), +3 -> rsp(4), +11 -> rip(16)
                bw.Write((byte)0);
                bw.Write((byte)3);
                bw.Write((byte)11);

                bw.Write(0x1000UL + seedOffset + (ulong)i); // rax
                bw.Write(0x7FF00000UL);                      // rsp
                bw.Write(0x140001000UL + (ulong)(i * 3));    // rip

                if (i % 5 == 0)
                {
                    bw.Write((byte)0x00); // write flag (bit 0 == 0)
                    bw.Write(0x7FF00000UL);
                    bw.Write(0xCAFEBABEUL + (ulong)i);
                    bw.Write(0x11223344UL + (ulong)i);
                }
            }
        }

        private static bool VerifyTraceRenewEngine()
        {
            const ulong oldBase = 0x00007FF600001000UL;
            const long aslrDelta = 0x0000000112340000L; // +0x112340000 ASLR base shift (page-aligned)

            (ulong Off, string Op, string Dis)[] code =
            [
                (0x00, "55", "push rbp"),
                (0x01, "4889E5", "mov rbp, rsp"),
                (0x04, "4883EC20", "sub rsp, 0x20"),
                (0x08, "31C0", "xor eax, eax"),
                (0x0A, "83C001", "add eax, 0x1"),
                (0x0D, "83F803", "cmp eax, 0x3"),
                (0x10, "7CF8", "jl 0x10"),
                (0x12, "4883C420", "add rsp, 0x20"),
                (0x16, "5D", "pop rbp"),
                (0x17, "C3", "ret")
            ];

            var oldTrace = new TraceData { Arch = "x64", IpReg = "rip", PointerSize = 8 };
            var newTrace = new TraceData { Arch = "x64", IpReg = "rip", PointerSize = 8 };

            // Old execution: prologue -> 2 loop iterations -> epilogue
            int[] oldOrder = [0, 1, 2, 3, 4, 5, 6, 4, 5, 6, 7, 8, 9];
            for (int i = 0; i < oldOrder.Length; i++)
            {
                var c = code[oldOrder[i]];
                oldTrace.Trace.Add(new TraceRow
                {
                    Id = i,
                    Ip = oldBase + c.Off,
                    Opcodes = c.Op,
                    Disasm = c.Dis
                });
            }

            // Annotate OldTrace:
            // - Block on prologue (id 0)
            // - Unique comment on id 3 ("init counter")
            // - Second-iteration-only comment on id 8 (cmp eax, 0x3 -> "second cmp")
            // - Address-wide uniform comment on add eax, 0x1 (ids 4 & 7 -> "loop step")
            // - Address-wide hidden instruction on id 1 (mov rbp, rsp)
            // - Bookmark on id 3 & id 12 (ret)
            oldTrace.Trace[0].isBlockStart = true;
            oldTrace.Trace[0].block = "MyFunc";
            oldTrace.Trace[3].comments = "init counter";
            oldTrace.Trace[4].comments = "loop step";
            oldTrace.Trace[7].comments = "loop step";
            oldTrace.Trace[8].comments = "second cmp";
            var oldHidden = new HashSet<int> { 1 };
            var oldBookmarks = new List<int> { 3, 9, 12 };

            // New execution: 3 extra prefix instructions + ASLR shift + 3 loop iterations instead of 2!
            int newId = 0;
            ulong newBase = (ulong)((long)oldBase + aslrDelta);
            for (int p = 0; p < 3; p++)
            {
                newTrace.Trace.Add(new TraceRow { Id = newId++, Ip = newBase - 0x20 + (ulong)p, Opcodes = "90", Disasm = "nop" });
            }
            int[] newOrder = [0, 1, 2, 3, 4, 5, 6, 4, 5, 6, 4, 5, 6, 7, 8, 9];
            foreach (int idx in newOrder)
            {
                var c = code[idx];
                newTrace.Trace.Add(new TraceRow
                {
                    Id = newId++,
                    Ip = newBase + c.Off,
                    Opcodes = c.Op,
                    Disasm = c.Dis
                });
            }

            var res = TraceRenewEngine.Renew(new TraceRenewInput
            {
                OldTrace = oldTrace,
                NewTrace = newTrace,
                OldHiddenRows = oldHidden,
                OldBookmarks = oldBookmarks
            });

            if (res.PrimaryAslrDelta != aslrDelta)
            {
                Console.WriteLine($"  [FAIL] Expected ASLR delta 0x{aslrDelta:X}, got 0x{res.PrimaryAslrDelta:X}");
                return false;
            }
            if (!newTrace.Trace[3].isBlockStart || newTrace.Trace[3].block != "MyFunc")
            {
                Console.WriteLine("  [FAIL] Block 'MyFunc' not restored at shifted row #3");
                return false;
            }
            if (newTrace.Trace[6].comments != "init counter")
            {
                Console.WriteLine($"  [FAIL] Comment 'init counter' not restored at row #6 (got '{newTrace.Trace[6].comments}')");
                return false;
            }
            // Address-wide uniform comment "loop step" should be on ALL 3 add-eax rows (7, 10, 13)
            if (newTrace.Trace[7].comments != "loop step" || newTrace.Trace[10].comments != "loop step" || newTrace.Trace[13].comments != "loop step")
            {
                Console.WriteLine("  [FAIL] Address-wide uniform comment 'loop step' not propagated to all loop iterations");
                return false;
            }
            // Last cmp iteration in new trace is row 14 (2nd/final iteration in old trace was row 8)
            if (newTrace.Trace[14].comments != "second cmp")
            {
                Console.WriteLine($"  [FAIL] 'second cmp' expected at row #14, got '{newTrace.Trace[14].comments}'");
                return false;
            }
            if (!res.NewHiddenRows.Contains(4) || res.NewBookmarks.Count != 3 ||
                res.NewBookmarks[0] != 6 || res.NewBookmarks[1] != 15 || res.NewBookmarks[2] != 18)
            {
                Console.WriteLine($"  [FAIL] HiddenRows/Bookmarks mismatch: hidden=[{string.Join(",", res.NewHiddenRows)}] bm=[{string.Join(",", res.NewBookmarks)}]");
                return false;
            }

            Console.WriteLine($"  [PASS] {res.FormatSummary().Replace("\r\n", " | ")}");
            return true;
        }

        private static byte[][] MakeGprRegs(ulong rax = 0, ulong rcx = 0, ulong rdx = 0, ulong rbx = 0, ulong rsp = 0x7FF00000, ulong rsi = 0, ulong r11 = 0, ulong rflags = 0x202)
        {
            var regs = new byte[REGDUMP.X64_REGS.Length][];
            for (int i = 0; i < regs.Length; i++)
                regs[i] = new byte[REGDUMP.X64_REGS[i].Size];

            BitConverter.GetBytes(rax).CopyTo(regs[0], 0);
            BitConverter.GetBytes(rcx).CopyTo(regs[1], 0);
            BitConverter.GetBytes(rdx).CopyTo(regs[2], 0);
            BitConverter.GetBytes(rbx).CopyTo(regs[3], 0);
            BitConverter.GetBytes(rsp).CopyTo(regs[4], 0);
            BitConverter.GetBytes(rsi).CopyTo(regs[6], 0);
            BitConverter.GetBytes(r11).CopyTo(regs[11], 0);
            BitConverter.GetBytes(rflags).CopyTo(regs[17], 0);
            return regs;
        }

        private static bool VerifyAdvancedAnalysisPasses()
        {
            AdvancedAnalysisState.ClearGlobalDeObHidden();
            var td = new TraceData { Arch = "x64", IpReg = "rip", PointerSize = 8, Regs = REGDUMP.RegNameToIndex };

            // Rows 0..1: Single-row runtime no-op (add rax, 0x0 with no highlights) + real instruction
            td.Trace.Add(new TraceRow { Id = 0, Ip = 0x1000, Disasm = "add rax, 0x0", Regs = MakeGprRegs(rax: 5), highlights = Array.Empty<string>() });

            // Rows 1..3: Multi-step state-preserving cycle: push rcx; add rcx, 0x7; pop rcx (rsp=0x7FF00000 -> 0x7FEFFFF8 -> 0x7FF00000)
            td.Trace.Add(new TraceRow { Id = 1, Ip = 0x1004, Disasm = "push rcx", Regs = MakeGprRegs(rax: 5, rcx: 10, rsp: 0x7FF00000), highlights = ["rsp"], Mem = [new MemoryAccess { Address = 0x7FEFFFF8, Value = 10, size = 8, IsWrite = true }] });
            td.Trace.Add(new TraceRow { Id = 2, Ip = 0x1005, Disasm = "add rcx, 0x7", Regs = MakeGprRegs(rax: 5, rcx: 10, rsp: 0x7FEFFFF8), highlights = ["rcx", "rflags"] });
            td.Trace.Add(new TraceRow { Id = 3, Ip = 0x1009, Disasm = "pop rcx", Regs = MakeGprRegs(rax: 5, rcx: 17, rsp: 0x7FEFFFF8), highlights = ["rcx", "rsp"], Mem = [new MemoryAccess { Address = 0x7FEFFFF8, Value = 10, size = 8, IsWrite = false }] });
            // Row 4: restored state matches row 1! Also starts Dead Memory Store test:
            td.Trace.Add(new TraceRow { Id = 4, Ip = 0x100A, Disasm = "mov qword ptr [rsp + 0x10], rax", Regs = MakeGprRegs(rax: 5, rcx: 10, rsp: 0x7FF00000), highlights = Array.Empty<string>(), Mem = [new MemoryAccess { Address = 0x7FF00010, Value = 5, size = 8, IsWrite = true }] });
            td.Trace.Add(new TraceRow { Id = 5, Ip = 0x100F, Disasm = "mov qword ptr [rsp + 0x10], rbx", Regs = MakeGprRegs(rax: 5, rcx: 10, rbx: 9, rsp: 0x7FF00000), highlights = Array.Empty<string>(), Mem = [new MemoryAccess { Address = 0x7FF00010, Value = 9, size = 8, IsWrite = true }] });
            td.Trace.Add(new TraceRow { Id = 6, Ip = 0x1014, Disasm = "mov rdx, qword ptr [rsp + 0x10]", Regs = MakeGprRegs(rax: 5, rcx: 10, rbx: 9, rsp: 0x7FF00000), highlights = ["rdx"], Mem = [new MemoryAccess { Address = 0x7FF00010, Value = 9, size = 8, IsWrite = false }] });

            // Rows 7..9: Indirect CF (call $+5; pop rbx; jmp rbx)
            td.Trace.Add(new TraceRow { Id = 7, Ip = 0x1020, Opcodes = "E800000000", Disasm = "call 0x1025", Regs = MakeGprRegs(rsp: 0x7FF00000), highlights = ["rsp"] });
            td.Trace.Add(new TraceRow { Id = 8, Ip = 0x1025, Opcodes = "5B", Disasm = "pop rbx", Regs = MakeGprRegs(rsp: 0x7FEFFFF8), highlights = ["rbx", "rsp"] });
            td.Trace.Add(new TraceRow { Id = 9, Ip = 0x1026, Opcodes = "FFE3", Disasm = "jmp rbx", Regs = MakeGprRegs(rbx: 0x1025, rsp: 0x7FF00000), highlights = Array.Empty<string>() });

            // Rows 10..15: MBA (rcx = (rax ^ rbx) + 2*(rax & rbx) == rax + rbx, with rax=11, rbx=22 -> 33)
            td.Trace.Add(new TraceRow { Id = 10, Ip = 0x2000, Disasm = "mov r10, rax", Regs = MakeGprRegs(rax: 11, rbx: 22), highlights = ["r10"] });
            td.Trace.Add(new TraceRow { Id = 11, Ip = 0x2003, Disasm = "xor r10, rbx", Regs = MakeGprRegs(rax: 11, rbx: 22), highlights = ["r10", "rflags"] });
            td.Trace.Add(new TraceRow { Id = 12, Ip = 0x2006, Disasm = "mov r11, rax", Regs = MakeGprRegs(rax: 11, rbx: 22), highlights = ["r11"] });
            td.Trace.Add(new TraceRow { Id = 13, Ip = 0x2009, Disasm = "and r11, rbx", Regs = MakeGprRegs(rax: 11, rbx: 22), highlights = ["r11", "rflags"] });
            td.Trace.Add(new TraceRow { Id = 14, Ip = 0x200C, Disasm = "shl r11, 0x1", Regs = MakeGprRegs(rax: 11, rbx: 22), highlights = ["r11", "rflags"] });
            td.Trace.Add(new TraceRow { Id = 15, Ip = 0x200F, Disasm = "add r10, r11", Regs = MakeGprRegs(rax: 11, rbx: 22), highlights = ["r10", "rflags"] });
            td.Trace.Add(new TraceRow { Id = 16, Ip = 0x2012, Disasm = "mov rcx, r10", Regs = MakeGprRegs(rax: 11, rbx: 22), highlights = ["rcx"] });
            // Next row holds concrete r10 = 33 after row 15, rcx = 33 after row 16:
            // Also start Move-Chain test: mov r8, rdx; mov r9, r8 (r8 dead)
            td.Trace.Add(new TraceRow { Id = 17, Ip = 0x2015, Disasm = "mov r8, rdx", Regs = MakeGprRegs(rax: 11, rbx: 22, rcx: 33, rdx: 77), highlights = ["r8"] });
            td.Trace.Add(new TraceRow { Id = 18, Ip = 0x2018, Disasm = "mov r9, r8", Regs = MakeGprRegs(rax: 11, rbx: 22, rcx: 33, rdx: 77), highlights = ["r9"] });
            td.Trace.Add(new TraceRow { Id = 19, Ip = 0x201B, Disasm = "xor r8, r8", Regs = MakeGprRegs(rax: 11, rbx: 22, rcx: 33, rdx: 77), highlights = ["r8", "rflags"] });

            // Note: in row 16, GetRegisterValue(rows[16], "r10") was called on row 15's nextRow (row 16)! Let's set r10=33 in row 16!
            BitConverter.GetBytes(33UL).CopyTo(td.Trace[16].Regs[10], 0);

            // Rows 20..34: Loop Collapsing (5 iterations of 3-insn loop ending in conditional branch jnz)
            for (int iter = 0; iter < 5; iter++)
            {
                int idA = td.Trace.Count;
                td.Trace.Add(new TraceRow { Id = idA, Ip = 0x3000, Disasm = "inc rcx", Regs = MakeGprRegs(rcx: (ulong)iter), highlights = ["rcx", "rflags"] });
                int idB = td.Trace.Count;
                td.Trace.Add(new TraceRow { Id = idB, Ip = 0x3003, Disasm = "dec rbx", Regs = MakeGprRegs(rcx: (ulong)iter + 1), highlights = ["rbx", "rflags"] });
                int idC = td.Trace.Count;
                td.Trace.Add(new TraceRow { Id = idC, Ip = 0x3006, Disasm = "jnz 0x3000", Regs = MakeGprRegs(rcx: (ulong)iter + 1), highlights = Array.Empty<string>() });
            }

            // Rows 30..37: String ("TESTDATA") + Crypto (0x6A09E667) + Anti-Debug (rdtsc, gs:[0x60], syscall, external call)
            // Preserve post-loop rcx = 5 so rows 20..29 are not a state-preserving no-op cycle
            int s0 = td.Trace.Count;
            td.Trace.Add(new TraceRow
            {
                Id = s0, Ip = 0x4000, Disasm = "mov dword ptr [rsp + 0x20], 0x54534554",
                Regs = MakeGprRegs(rcx: 5), highlights = Array.Empty<string>(),
                Mem = [new MemoryAccess { Address = 0x7FF00020, Value = 0x54534554UL, size = 4, IsWrite = true }] // "TEST"
            });
            td.Trace.Add(new TraceRow
            {
                Id = s0 + 1, Ip = 0x4007, Disasm = "mov dword ptr [rsp + 0x24], 0x41544144",
                Regs = MakeGprRegs(rcx: 5), highlights = Array.Empty<string>(),
                Mem = [new MemoryAccess { Address = 0x7FF00024, Value = 0x41544144UL, size = 4, IsWrite = true }] // "DATA"
            });
            td.Trace.Add(new TraceRow { Id = s0 + 2, Ip = 0x400E, Disasm = "mov eax, 0x6A09E667", Regs = MakeGprRegs(rcx: 5), highlights = ["rax"] });
            td.Trace.Add(new TraceRow { Id = s0 + 3, Ip = 0x4013, Disasm = "rdtsc", Regs = MakeGprRegs(rcx: 5), highlights = ["rax", "rdx"] });
            td.Trace.Add(new TraceRow { Id = s0 + 4, Ip = 0x4015, Disasm = "mov rax, qword ptr gs:[0x60]", Regs = MakeGprRegs(rcx: 5), highlights = ["rax"] });
            td.Trace.Add(new TraceRow { Id = s0 + 5, Ip = 0x401E, Disasm = "syscall", Regs = MakeGprRegs(rax: 0x18, rcx: 5), highlights = ["rcx"] });
            td.Trace.Add(new TraceRow { Id = s0 + 6, Ip = 0x4020, Disasm = "call rax", Regs = MakeGprRegs(rcx: 5), highlights = ["rsp"] });
            td.Trace.Add(new TraceRow { Id = s0 + 7, Ip = 0x7FFA12340000, Disasm = "ret", Regs = MakeGprRegs(rcx: 5), highlights = Array.Empty<string>() });

            var state = new AdvancedAnalysisState();
            var cfg = new AdvancedAnalysisConfig
            {
                RuntimeNoOpAndStateCycles = true,
                DeadMemoryStores = true,
                IndirectControlFlow = true,
                MbaSimplification = true,
                MoveChainAndSpillFolding = true,
                LoopCollapsing = true,
                StringAndCryptoDetection = true,
                AntiDebugAndExternalCalls = true
            };

            var summary = AdvancedAnalysisPasses.RunAll(td, cfg, state);

            bool ok = true;
            if (!state.HiddenRows.Contains(0)) { Console.WriteLine("  [FAIL] Runtime No-Op row 0 not hidden"); ok = false; }
            if (!state.HiddenRows.Contains(1) || !state.HiddenRows.Contains(2) || !state.HiddenRows.Contains(3))
            {
                Console.WriteLine("  [FAIL] Multi-step state cycle (rows 1..3) not hidden"); ok = false;
            }
            if (!state.HiddenRows.Contains(4)) { Console.WriteLine("  [FAIL] Dead memory store (row 4) not hidden"); ok = false; }
            if (!td.Trace[8].comments.Contains("PIC Call-Pop") || !td.Trace[9].comments.Contains("Trampoline"))
            {
                Console.WriteLine($"  [FAIL] Indirect CF comments missing: r8='{td.Trace[8].comments}', r9='{td.Trace[9].comments}'"); ok = false;
            }
            if (!td.Trace[15].comments.Contains("[MBA:"))
            {
                Console.WriteLine($"  [FAIL] MBA simplification comment missing on row 15: '{td.Trace[15].comments}'"); ok = false;
            }
            if (!state.HiddenRows.Contains(17) || !td.Trace[18].comments.Contains("Move Chain"))
            {
                Console.WriteLine($"  [FAIL] Move-chain folding failed: hidden17={state.HiddenRows.Contains(17)}, r18='{td.Trace[18].comments}'"); ok = false;
            }
            // Loop rows 20..34 (15 rows, 5 iters of 3): middle 3 iters = rows 23..31 hidden
            if (!state.HiddenRows.Contains(23) || !state.HiddenRows.Contains(31) ||
                state.HiddenRows.Contains(20) || state.HiddenRows.Contains(32) ||
                !td.Trace[20].comments.Contains("Loop Start: 5x"))
            {
                Console.WriteLine($"  [FAIL] Loop collapsing failed: r20='{td.Trace[20].comments}'"); ok = false;
            }
            if (!td.Trace[s0].comments.Contains("TESTDATA") || !td.Trace[s0 + 2].comments.Contains("SHA-256 H0"))
            {
                Console.WriteLine($"  [FAIL] String/Crypto failed: s0='{td.Trace[s0].comments}', s0+2='{td.Trace[s0 + 2].comments}'"); ok = false;
            }
            if (!td.Trace[s0 + 3].comments.Contains("Timing Check") ||
                !td.Trace[s0 + 4].comments.Contains("PEB Access") ||
                !td.Trace[s0 + 5].comments.Contains("Syscall: EAX=0x18") ||
                !td.Trace[s0 + 6].comments.Contains("External Call"))
            {
                Console.WriteLine("  [FAIL] Anti-Debug / Syscall / External Call comments missing"); ok = false;
            }

            // Verify Restore cleans everything up
            state.Restore(td);
            if (AdvancedAnalysisState.GlobalDeObHiddenCount != 0 || td.Trace.Any(r => !string.IsNullOrEmpty(r.comments)))
            {
                Console.WriteLine("  [FAIL] Restore() left residual hidden rows or comments");
                ok = false;
            }

            if (ok)
            {
                Console.WriteLine($"  [PASS] All 8 passes + Restore verified (NoOps={summary.RuntimeNoOpsHidden}, Cycles={summary.StateCyclesHidden}, DeadStores={summary.DeadStoresHidden}, CF={summary.IndirectCfResolved}, MBA={summary.MbaExpressionsSimplified}, Move/Spill={summary.MoveSpillsFolded}, Loops={summary.LoopsCollapsed}, Str/Crypto={summary.StringsAndCryptoAnnotated}, AntiDbg/Ext={summary.AntiDebugAndCallsAnnotated}).");
            }

            if (!VerifyFalsePositiveRegressions())
                ok = false;

            return ok;
        }

        private static bool VerifyFalsePositiveRegressions()
        {
            AdvancedAnalysisState.ClearGlobalDeObHidden();
            var td = new TraceData { Arch = "x64", IpReg = "rip", PointerSize = 8, Regs = REGDUMP.RegNameToIndex };

            // 1. Indirect jmp r11 at head of GPR-restoring window MUST NEVER be hidden
            td.Trace.Add(new TraceRow { Id = 0, Ip = 0x5000, Disasm = "jmp r11", Regs = MakeGprRegs(rax: 10, r11: 0x5100, rsp: 0x7FF00000), highlights = ["rip"] });
            td.Trace.Add(new TraceRow { Id = 1, Ip = 0x5100, Disasm = "nop", Regs = MakeGprRegs(rax: 10, r11: 0x5100, rsp: 0x7FF00000), highlights = Array.Empty<string>() });
            td.Trace.Add(new TraceRow { Id = 2, Ip = 0x5101, Disasm = "add rbx, 0x1", Regs = MakeGprRegs(rax: 10, rbx: 0, r11: 0x5100, rsp: 0x7FF00000), highlights = ["rbx", "rflags"] });

            // 2. Global memory write below rspStart inside GPR-restoring window MUST NEVER be hidden
            td.Trace.Add(new TraceRow { Id = 3, Ip = 0x5200, Disasm = "add rax, 0x1", Regs = MakeGprRegs(rax: 10, rbx: 1, rsp: 0x7FF00000), highlights = ["rax", "rflags"] });
            td.Trace.Add(new TraceRow { Id = 4, Ip = 0x5204, Disasm = "mov qword ptr [0x140005000], rax", Regs = MakeGprRegs(rax: 11, rbx: 1, rsp: 0x7FF00000), highlights = Array.Empty<string>(), Mem = [new MemoryAccess { Address = 0x140005000, Value = 11, size = 8, IsWrite = true }] });
            td.Trace.Add(new TraceRow { Id = 5, Ip = 0x520B, Disasm = "sub rax, 0x1", Regs = MakeGprRegs(rax: 11, rbx: 1, rsp: 0x7FF00000), highlights = ["rax", "rflags"] });
            td.Trace.Add(new TraceRow { Id = 6, Ip = 0x520F, Disasm = "mov rcx, rcx", Regs = MakeGprRegs(rax: 10, rbx: 1, rsp: 0x7FF00000), highlights = Array.Empty<string>() });

            // 3. Stack write followed by add rsp, 0x20 (NO subsequent overwrite) MUST NOT be marked [Dead Store]
            td.Trace.Add(new TraceRow { Id = 7, Ip = 0x5300, Disasm = "mov qword ptr [rsp + 0x8], rdx", Regs = MakeGprRegs(rax: 10, rbx: 1, rdx: 99, rsp: 0x7FEFFFE0), highlights = Array.Empty<string>(), Mem = [new MemoryAccess { Address = 0x7FEFFFE8, Value = 99, size = 8, IsWrite = true }] });
            td.Trace.Add(new TraceRow { Id = 8, Ip = 0x5305, Disasm = "add rsp, 0x20", Regs = MakeGprRegs(rax: 10, rbx: 1, rdx: 99, rsp: 0x7FEFFFE0), highlights = ["rsp", "rflags"] });

            // 4. push rcx; mov rax, qword ptr [rsp]; pop rcx MUST NOT be folded because [rsp] is read in between
            td.Trace.Add(new TraceRow { Id = 9, Ip = 0x5400, Disasm = "push rcx", Regs = MakeGprRegs(rcx: 42, rsp: 0x7FF00000), highlights = ["rsp"], Mem = [new MemoryAccess { Address = 0x7FEFFFF8, Value = 42, size = 8, IsWrite = true }] });
            td.Trace.Add(new TraceRow { Id = 10, Ip = 0x5401, Disasm = "mov rax, qword ptr [rsp]", Regs = MakeGprRegs(rcx: 42, rsp: 0x7FEFFFF8), highlights = ["rax"], Mem = [new MemoryAccess { Address = 0x7FEFFFF8, Value = 42, size = 8, IsWrite = false }] });
            td.Trace.Add(new TraceRow { Id = 11, Ip = 0x5405, Disasm = "pop rcx", Regs = MakeGprRegs(rax: 42, rcx: 42, rsp: 0x7FEFFFF8), highlights = ["rcx", "rsp"], Mem = [new MemoryAccess { Address = 0x7FEFFFF8, Value = 42, size = 8, IsWrite = false }] });
            td.Trace.Add(new TraceRow { Id = 12, Ip = 0x5406, Disasm = "nop", Regs = MakeGprRegs(rax: 42, rcx: 42, rsp: 0x7FF00000), highlights = Array.Empty<string>() });

            // 5. 5x repeating VM dispatcher ending in indirect jmp r11 MUST NOT collapse even with LoopCollapsing=true
            for (int iter = 0; iter < 5; iter++)
            {
                int id0 = td.Trace.Count;
                td.Trace.Add(new TraceRow { Id = id0, Ip = 0x6000, Disasm = "mov rax, qword ptr [rsi]", Regs = MakeGprRegs(rax: (ulong)iter, r11: 0x6100, rsp: 0x7FF00000), highlights = ["rax"], Mem = [new MemoryAccess { Address = 0x100000 + (ulong)iter * 8, Value = 1, size = 8, IsWrite = false }] });
                int id1 = td.Trace.Count;
                td.Trace.Add(new TraceRow { Id = id1, Ip = 0x6003, Disasm = "add rsi, 0x8", Regs = MakeGprRegs(rax: (ulong)iter + 1, rsi: (ulong)iter * 8, r11: 0x6100, rsp: 0x7FF00000), highlights = ["rsi", "rflags"] });
                int id2 = td.Trace.Count;
                td.Trace.Add(new TraceRow { Id = id2, Ip = 0x6007, Disasm = "jmp r11", Regs = MakeGprRegs(rax: (ulong)iter + 1, rsi: (ulong)(iter + 1) * 8, r11: 0x6100, rsp: 0x7FF00000), highlights = Array.Empty<string>() });
            }

            var state = new AdvancedAnalysisState();
            var cfg = new AdvancedAnalysisConfig
            {
                RuntimeNoOpAndStateCycles = true,
                DeadMemoryStores = true,
                IndirectControlFlow = true,
                MbaSimplification = true,
                MoveChainAndSpillFolding = true,
                LoopCollapsing = true,
                StringAndCryptoDetection = true,
                AntiDebugAndExternalCalls = true
            };

            var summary = AdvancedAnalysisPasses.RunAll(td, cfg, state);
            bool ok = true;

            if (state.HiddenRows.Contains(0)) { Console.WriteLine("  [FAIL] Regression 1: jmp r11 was falsely hidden!"); ok = false; }
            if (state.HiddenRows.Contains(4) || state.HiddenRows.Contains(3) || state.HiddenRows.Contains(5)) { Console.WriteLine("  [FAIL] Regression 2: global memory write window was falsely hidden!"); ok = false; }
            if (state.HiddenRows.Contains(7)) { Console.WriteLine("  [FAIL] Regression 3: stack store before add rsp was falsely marked dead!"); ok = false; }
            if (state.HiddenRows.Contains(9) || state.HiddenRows.Contains(11)) { Console.WriteLine("  [FAIL] Regression 4: push/pop with intermediate [rsp] read was falsely folded!"); ok = false; }
            if (summary.LoopsCollapsed != 0 || state.HiddenRows.Contains(16) || state.HiddenRows.Contains(18)) { Console.WriteLine($"  [FAIL] Regression 5: VM handler ending in jmp r11 was collapsed (LoopsCollapsed={summary.LoopsCollapsed})!"); ok = false; }

            state.Restore(td);
            if (ok)
                Console.WriteLine("  [PASS] All 5 false-positive regression checks passed.");
            return ok;
        }

        private static bool AuditVmpTraceDefaults()
        {
            const string vmpPath = @"F:\Tools\Reversing\x64dbg\release\x64\db\vmp_trace.trace64";
            if (!File.Exists(vmpPath))
            {
                Console.WriteLine($"  [SKIP] vmp_trace.trace64 not found at '{vmpPath}'.");
                return true;
            }

            AdvancedAnalysisState.ClearGlobalDeObHidden();
            var sw = Stopwatch.StartNew();
            var td = TraceLoader.OpenX64dbgTrace(vmpPath);
            var rows = td.Trace;

            var state = new AdvancedAnalysisState();
            var cfg = new AdvancedAnalysisConfig
            {
                RuntimeNoOpAndStateCycles = true,
                DeadMemoryStores = true,
                IndirectControlFlow = true,
                MbaSimplification = true,
                MoveChainAndSpillFolding = true,
                LoopCollapsing = false, // Matches updated default Attributes.loopCollapsing = false
                StringAndCryptoDetection = true,
                AntiDebugAndExternalCalls = true
            };

            var summary = AdvancedAnalysisPasses.RunAll(td, cfg, state);
            sw.Stop();

            int hiddenCf = 0;
            int hiddenJmpReg = 0;
            int hiddenMemRows = 0;
            int unverifiedDeadStores = 0;

            for (int i = 0; i < rows.Count; i++)
            {
                if (!state.HiddenRows.Contains(rows[i].Id))
                    continue;

                string dis = rows[i].Disasm ?? "";
                int sp = dis.IndexOf(' ');
                string mnem = (sp < 0 ? dis : dis[..sp]).ToLowerInvariant();
                if (mnem == "jmp" || mnem.StartsWith("j") || mnem == "call" || mnem is "ret" or "retn" or "retf" or "syscall" or "sysenter" or "int" or "int3" || mnem.StartsWith("loop"))
                {
                    hiddenCf++;
                    if (mnem == "jmp") hiddenJmpReg++;
                    if (hiddenCf <= 5)
                        Console.WriteLine($"  [FAIL] Hidden CF row {rows[i].Id} @ 0x{rows[i].Ip:X}: {dis}");
                }

                if (rows[i].Mem.Count > 0)
                    hiddenMemRows++;

                if ((rows[i].comments ?? "").Contains("[Dead Store]"))
                {
                    var writeMem = rows[i].Mem.FirstOrDefault(m => m.IsWrite);
                    bool foundSameAddrOverwrite = false;
                    if (writeMem != null)
                    {
                        for (int k = i + 1; k < rows.Count; k++)
                        {
                            var rk = rows[k];
                            string dk = rk.Disasm ?? "";
                            int sk = dk.IndexOf(' ');
                            string mk = (sk < 0 ? dk : dk[..sk]).ToLowerInvariant();
                            if (mk is "call" or "ret" or "retn" or "retf" or "syscall" or "sysenter" or "int" or "int3" or "leave")
                                break;
                            if (rk.Mem.Any(m => !m.IsWrite && m.Address == writeMem.Address))
                                break;
                            if (rk.Mem.Any(m => m.IsWrite && m.Address == writeMem.Address))
                            {
                                foundSameAddrOverwrite = true;
                                break;
                            }
                        }
                    }
                    if (!foundSameAddrOverwrite)
                    {
                        unverifiedDeadStores++;
                        if (unverifiedDeadStores <= 5)
                            Console.WriteLine($"  [FAIL] Unverified [Dead Store] row {rows[i].Id}: {dis}");
                    }
                }
            }

            state.Restore(td);

            Console.WriteLine($"  vmp_trace audit ({rows.Count:N0} rows, {sw.ElapsedMilliseconds} ms): HiddenTotal={summary.RuntimeNoOpsHidden + summary.StateCyclesHidden + summary.DeadStoresHidden + summary.MoveSpillsFolded + summary.LoopRowsHidden} (NoOp={summary.RuntimeNoOpsHidden}, Cycles={summary.StateCyclesHidden}, DeadStores={summary.DeadStoresHidden}, Move/Spill={summary.MoveSpillsFolded}, LoopRows={summary.LoopRowsHidden}), HiddenCF={hiddenCf} (jmp={hiddenJmpReg}), HiddenMemRows={hiddenMemRows}, UnverifiedDeadStores={unverifiedDeadStores}");
            return hiddenCf == 0 && unverifiedDeadStores == 0;
        }

        private static bool VerifyForwardTaintAnalyzer()
        {
            var td = new TraceData { Arch = "x64", IpReg = "rip", PointerSize = 8, Regs = REGDUMP.RegNameToIndex };
            td.Trace.Add(new TraceRow { Id = 0, Ip = 0x1000, Disasm = "mov rax, 0x42", Regs = MakeGprRegs(), highlights = ["rax"] });
            td.Trace.Add(new TraceRow { Id = 1, Ip = 0x1005, Disasm = "mov rcx, 0x99", Regs = MakeGprRegs(rax: 0x42), highlights = ["rcx"] }); // unrelated
            td.Trace.Add(new TraceRow { Id = 2, Ip = 0x100A, Disasm = "add rbx, rax", Regs = MakeGprRegs(rax: 0x42, rcx: 0x99, rbx: 1), highlights = ["rbx", "rflags"] }); // tainted via rax -> taints rbx & flags
            td.Trace.Add(new TraceRow { Id = 3, Ip = 0x100D, Disasm = "mov qword ptr [rsp + 0x10], rbx", Regs = MakeGprRegs(rax: 0x42, rbx: 0x43), Mem = [new MemoryAccess { Address = 0x7FF00010, Value = 0x43, size = 8, IsWrite = true }] }); // tainted via rbx -> taints mem
            td.Trace.Add(new TraceRow { Id = 4, Ip = 0x1012, Disasm = "mov rax, 0x0", Regs = MakeGprRegs(), highlights = ["rax"] }); // kills rax taint
            td.Trace.Add(new TraceRow { Id = 5, Ip = 0x1017, Disasm = "mov rdx, qword ptr [rsp + 0x10]", Regs = MakeGprRegs(), highlights = ["rdx"], Mem = [new MemoryAccess { Address = 0x7FF00010, Value = 0x43, size = 8, IsWrite = false }] }); // tainted via mem -> taints rdx
            td.Trace.Add(new TraceRow { Id = 6, Ip = 0x101C, Disasm = "cmp rdx, 0x43", Regs = MakeGprRegs(rdx: 0x43), highlights = ["rflags"] }); // tainted via rdx -> taints flags
            td.Trace.Add(new TraceRow { Id = 7, Ip = 0x1020, Disasm = "je 0x1030", Regs = MakeGprRegs(rdx: 0x43) }); // tainted via flags
            td.Trace.Add(new TraceRow { Id = 8, Ip = 0x1030, Disasm = "mov rcx, 0x1", Regs = MakeGprRegs(), highlights = ["rcx"] }); // unrelated

            var res = ForwardTaintAnalyzer.RunTaint(td, 0);
            var expected = new[] { 0, 2, 3, 5, 6, 7 };
            bool ok = res.Success &&
                      expected.All(id => ForwardTaintAnalyzer.IncludedRows.Contains(id)) &&
                      !ForwardTaintAnalyzer.IncludedRows.Contains(1) &&
                      !ForwardTaintAnalyzer.IncludedRows.Contains(4) &&
                      !ForwardTaintAnalyzer.IncludedRows.Contains(8);

            ForwardTaintAnalyzer.ClearTaint();

            if (!ok)
            {
                Console.WriteLine($"  [FAIL] ForwardTaintAnalyzer mismatch: got [{string.Join(",", ForwardTaintAnalyzer.IncludedRows.OrderBy(x => x))}]");
                return false;
            }

            Console.WriteLine($"  [PASS] ForwardTaintAnalyzer verified (tainted {res.TaintedCount} rows: 0,2,3,5,6,7).");
            return true;
        }

        private static bool VerifyX64DbgBridgeE2EAndExport(string tmpDir)
        {
            string testPipe = $"TraceViewerBridge_Test_{Guid.NewGuid():N}";
            using var server = new X64DbgBridgeServer(testPipe);

            LiveTraceSession? session = null;
            var connectedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var endedTcs = new TaskCompletionSource<TraceEndInfo>(TaskCreationOptions.RunContinuationsAsynchronously);
            HelloInfo? gotHello = null;

            server.ConnectionChanged += c => { if (c) connectedTcs.TrySetResult(true); };
            server.HelloReceived += h => gotHello = h;
            server.TraceStarted += st => session = LiveTraceSession.Create(st);
            server.TraceBatchReceived += (sid, batch) =>
            {
                if (session != null && session.SessionId == sid)
                    session.IngestBatch(batch);
            };
            server.TraceAnnotationReceived += ann =>
            {
                if (session != null && session.SessionId == ann.SessionId)
                    session.ApplyAnnotation(ann);
            };
            server.TraceEnded += end =>
            {
                if (session != null && session.SessionId == end.SessionId)
                {
                    session.FinalizeSession(end);
                    endedTcs.TrySetResult(end);
                }
            };

            server.Start();

            using var client = new NamedPipeClientStream(".", testPipe, PipeDirection.Out, PipeOptions.Asynchronous);
            client.Connect(5000);
            if (!connectedTcs.Task.Wait(3000))
            {
                Console.WriteLine("  [FAIL] Server did not report pipe connection");
                return false;
            }

            // 1. Send Hello
            byte[] BuildHelloPayload()
            {
                using var ms = new MemoryStream();
                using var bw = new BinaryWriter(ms, Encoding.UTF8, true);
                bw.Write(1u); // protoVer
                bw.Write(4242u); // pid
                bw.Write((byte)1); // debugging
                bw.Write((byte)0); // running
                bw.Write((byte)0); // tracing
                bw.Write((byte)0);
                bw.Write(0x140001000UL); // rip
                byte[] mod = "target.exe"u8.ToArray();
                bw.Write((ushort)mod.Length);
                bw.Write(mod);
                return ms.ToArray();
            }

            byte[] BuildTraceStartPayload()
            {
                using var ms = new MemoryStream();
                using var bw = new BinaryWriter(ms, Encoding.UTF8, true);
                bw.Write(7u); // sessionId
                bw.Write(4242u); // pid
                bw.Write(100u); // tid
                bw.Write(0x140001000UL);
                bw.Write(0x140000000UL);
                bw.Write(0x20000UL);
                bw.Write((byte)1); // skipSystemDlls
                bw.Write((byte)0);
                bw.Write((ushort)0);
                byte[] tgt = "target.exe"u8.ToArray();
                bw.Write((ushort)tgt.Length);
                bw.Write(tgt);
                return ms.ToArray();
            }

            byte[] BuildBatchPayload(int totalRows)
            {
                using var ms = new MemoryStream();
                using var bw = new BinaryWriter(ms, Encoding.UTF8, true);
                bw.Write(7u);
                bw.Write((uint)totalRows);
                byte[] opMovRax = [0x48, 0x83, 0xC0, 0x01]; // add rax, 1
                byte[] opCall = [0xE8, 0x00, 0x00, 0x00, 0x00]; // call rel32

                for (int i = 0; i < totalRows; i++)
                {
                    bw.Write((uint)i);
                    bw.Write(0x140001000UL + (ulong)i * 4);
                    bool isApiRow = i == 5;
                    byte[] op = isApiRow ? opCall : opMovRax;
                    bw.Write((byte)op.Length);
                    bw.Write(op);

                    if (i == 0)
                    {
                        bw.Write((byte)4); // rax, rcx, rsp, rip
                        bw.Write((byte)0); bw.Write((byte)8); bw.Write(0x10UL);
                        bw.Write((byte)1); bw.Write((byte)8); bw.Write(0x99UL);
                        bw.Write((byte)4); bw.Write((byte)8); bw.Write(0x7FF00000UL);
                        bw.Write((byte)16); bw.Write((byte)8); bw.Write(0x140001000UL);
                    }
                    else
                    {
                        bw.Write((byte)2); // rax, rip
                        bw.Write((byte)0); bw.Write((byte)8); bw.Write(0x10UL + (ulong)i);
                        bw.Write((byte)16); bw.Write((byte)8); bw.Write(0x140001000UL + (ulong)i * 4);
                    }

                    if (isApiRow)
                    {
                        bw.Write((byte)1);
                        bw.Write((byte)1); // write
                        bw.Write((byte)8); // size
                        bw.Write(0x7FEFFFF8UL);
                        bw.Write(0x140001019UL);
                        byte[] cmt = "[API: kernel32!VirtualAlloc(rcx=0x0, rdx=0x1000)]"u8.ToArray();
                        bw.Write((ushort)cmt.Length);
                        bw.Write(cmt);
                    }
                    else
                    {
                        bw.Write((byte)0);
                        bw.Write((ushort)0);
                    }
                }
                return ms.ToArray();
            }

            byte[] BuildAnnotationPayload()
            {
                using var ms = new MemoryStream();
                using var bw = new BinaryWriter(ms, Encoding.UTF8, true);
                bw.Write(7u);
                bw.Write(5u);
                bw.Write((byte)1);
                byte[] txt = "-> RAX=0x1A2B0000"u8.ToArray();
                bw.Write((ushort)txt.Length);
                bw.Write(txt);
                return ms.ToArray();
            }

            byte[] BuildEndPayload()
            {
                using var ms = new MemoryStream();
                using var bw = new BinaryWriter(ms, Encoding.UTF8, true);
                bw.Write(7u);
                bw.Write(70u);
                bw.Write(1u);
                bw.Write(12u);
                byte[] reason = "Completed"u8.ToArray();
                bw.Write((ushort)reason.Length);
                bw.Write(reason);
                return ms.ToArray();
            }

            client.Write(X64DbgBridgeProtocol.BuildFrame(BridgeMsgType.Hello, BuildHelloPayload()));
            client.Write(X64DbgBridgeProtocol.BuildFrame(BridgeMsgType.TraceStart, BuildTraceStartPayload()));
            client.Write(X64DbgBridgeProtocol.BuildFrame(BridgeMsgType.TraceBatch, BuildBatchPayload(70)));
            client.Write(X64DbgBridgeProtocol.BuildFrame(BridgeMsgType.TraceAnnotation, BuildAnnotationPayload()));
            client.Write(X64DbgBridgeProtocol.BuildFrame(BridgeMsgType.TraceEnd, BuildEndPayload()));
            client.Flush();

            if (!endedTcs.Task.Wait(5000) || session == null)
            {
                Console.WriteLine("  [FAIL] LiveTraceSession did not complete in time");
                return false;
            }

            if (gotHello == null || gotHello.Pid != 4242 || gotHello.ModuleName != "target.exe")
            {
                Console.WriteLine("  [FAIL] Hello payload mismatch");
                return false;
            }

            var liveRows = session.Document.TraceData.Trace;
            if (liveRows.Count != 70)
            {
                Console.WriteLine($"  [FAIL] Expected 70 streamed rows, got {liveRows.Count}");
                return false;
            }

            ulong rax69 = BitConverter.ToUInt64(liveRows[69].Regs[0], 0);
            ulong rsp69 = BitConverter.ToUInt64(liveRows[69].Regs[4], 0);
            if (rax69 != 0x10UL + 69 || rsp69 != 0x7FF00000UL || !liveRows[5].comments.Contains("VirtualAlloc") || !liveRows[5].comments.Contains("RAX=0x1A2B0000"))
            {
                Console.WriteLine($"  [FAIL] Streamed row state mismatch: rax69=0x{rax69:X}, rsp69=0x{rsp69:X}, cmt='{liveRows[5].comments}'");
                return false;
            }

            if (!session.Document.MemoryState.ContainsAddress(0x7FEFFFF8UL, stack: true) ||
                (session.Document.GraphState.UniqueIPAccesses?.Count ?? 0) == 0)
            {
                Console.WriteLine("  [FAIL] LiveTraceSession MemoryState or GraphState empty");
                return false;
            }

            // 2. Test TraceWriter -> TraceLoader round-trip
            string exportedPath = Path.Combine(tmpDir, "exported_live.trace64");
            TraceWriter.WriteX64dbgTrace(session.Document.TraceData, exportedPath);
            var reloaded = TraceLoader.OpenX64dbgTrace(exportedPath);
            if (reloaded.Trace.Count != 70 ||
                reloaded.Trace[69].Ip != liveRows[69].Ip ||
                BitConverter.ToUInt64(reloaded.Trace[69].Regs[0], 0) != rax69 ||
                reloaded.Trace[5].Mem.Count != 1 ||
                reloaded.Trace[5].Mem[0].Address != 0x7FEFFFF8UL)
            {
                Console.WriteLine("  [FAIL] TraceWriter -> TraceLoader round-trip mismatch");
                return false;
            }

            // 4. Test saving a live trace (no Filename on disk) in v3 .tvproj
            string projPath = Path.Combine(tmpDir, "live_proj.tvproj");
            var proj = new Project
            {
                Version = 3,
                ActiveTraceIndex = 0,
                Traces =
                [
                    new ProjectTraceEntry
                    {
                        DisplayName = "live_test",
                        TraceData = session.Document.TraceData, // Filename is ""
                        Comments = [(5, liveRows[5].comments)]
                    }
                ]
            };
            ProjectWriter.SaveProject(proj, projPath);
            var loadedProj = ProjectLoader.OpenProject(projPath);
            if (loadedProj.Traces.Count != 1 ||
                loadedProj.Traces[0].TraceData.Trace.Count != 70 ||
                loadedProj.Traces[0].Comments.Count != 1)
            {
                Console.WriteLine("  [FAIL] Live trace v3 .tvproj save/reload failed");
                return false;
            }

            session.Dispose();
            Console.WriteLine("  [PASS] Named Pipe E2E + LiveTraceSession + TraceWriter + v3 .tvproj persistence verified.");
            return true;
        }

        private static bool VerifyLiveTraceIngestionThroughput()
        {
            const string vmp2Path = @"F:\Tools\Reversing\x64dbg\release\x64\db\vmp_if_test_2.trace64";
            if (!File.Exists(vmp2Path))
            {
                Console.WriteLine($"  [SKIP] vmp_if_test_2.trace64 not found at '{vmp2Path}'.");
                return true;
            }

            var refTd = TraceLoader.OpenX64dbgTrace(vmp2Path);
            var refRows = refTd.Trace;
            int baseCount = refRows.Count;
            if (baseCount == 0)
            {
                Console.WriteLine("  [FAIL] vmp_if_test_2.trace64 had 0 rows.");
                return false;
            }

            // Pre-build 4096-row TraceBatch payloads replicating 4x (183,760 rows)
            const uint sessionId = 42;
            const int repeatCount = 4;
            const int batchMaxRows = 4096;
            int totalRows = baseCount * repeatCount;

            var opBytes = new byte[baseCount][];
            for (int i = 0; i < baseCount; i++)
                opBytes[i] = string.IsNullOrEmpty(refRows[i].Opcodes) ? [] : Convert.FromHexString(refRows[i].Opcodes);

            var frames = new List<byte[]>((totalRows + batchMaxRows - 1) / batchMaxRows);
            var prevGprs = new ulong[18];
            bool hasPrev = false;

            using var ms = new MemoryStream(256 * 1024);
            using var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);

            void FlushFrame(int rowsInFrame)
            {
                byte[] buf = ms.ToArray();
                BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4, 4), (uint)rowsInFrame);
                frames.Add(buf);
                ms.SetLength(0);
            }

            int inBatch = 0;
            int globalId = 0;
            Span<byte> changedIdx = stackalloc byte[18];
            Span<ulong> changedVal = stackalloc ulong[18];

            for (int pass = 0; pass < repeatCount; pass++)
            {
                for (int i = 0; i < baseCount; i++)
                {
                    if (inBatch == 0)
                    {
                        bw.Write(sessionId);
                        bw.Write(0u); // placeholder rowCount
                    }

                    var src = refRows[i];
                    var regs = src.Regs;
                    byte[] op = opBytes[i];

                    bw.Write((uint)globalId);
                    bw.Write(src.Ip);
                    bw.Write((byte)op.Length);
                    if (op.Length > 0)
                        bw.Write(op);

                    int chg = 0;
                    for (int r = 0; r < 18 && r < regs.Count; r++)
                    {
                        ulong v = regs[r].Length >= 8 ? BinaryPrimitives.ReadUInt64LittleEndian(regs[r]) : 0UL;
                        if (!hasPrev || v != prevGprs[r])
                        {
                            prevGprs[r] = v;
                            changedIdx[chg] = (byte)r;
                            changedVal[chg] = v;
                            chg++;
                        }
                    }
                    hasPrev = true;

                    bw.Write((byte)chg);
                    for (int c = 0; c < chg; c++)
                    {
                        bw.Write(changedIdx[c]);
                        bw.Write((byte)8);
                        bw.Write(changedVal[c]);
                    }

                    int memCnt = Math.Min(src.Mem.Count, 255);
                    bw.Write((byte)memCnt);
                    for (int m = 0; m < memCnt; m++)
                    {
                        var mm = src.Mem[m];
                        bw.Write(mm.IsWrite ? (byte)1 : (byte)0);
                        bw.Write((byte)Math.Clamp(mm.size, 1, 8));
                        bw.Write(mm.Address);
                        bw.Write(mm.Value);
                    }
                    bw.Write((ushort)0); // commentLen

                    inBatch++;
                    globalId++;
                    if (inBatch >= batchMaxRows)
                    {
                        bw.Flush();
                        FlushFrame(inBatch);
                        inBatch = 0;
                    }
                }
            }
            if (inBatch > 0)
            {
                bw.Flush();
                FlushFrame(inBatch);
            }

            var startInfo = new TraceStartInfo(sessionId, 1000, 1, refRows[0].Ip, refRows[0].Ip & ~0xFFFFUL, 0x100000, true, false, "vmp_if_test_2");
            using var liveSession = LiveTraceSession.Create(startInfo);

            // Warmup JIT
            liveSession.IngestRawBatch(frames[0]);

            using var benchSession = LiveTraceSession.Create(startInfo);
            var ingestSw = Stopwatch.StartNew();
            for (int f = 0; f < frames.Count; f++)
                benchSession.IngestRawBatch(frames[f]);
            ingestSw.Stop();

            double ingestSec = Math.Max(0.0001, ingestSw.Elapsed.TotalSeconds);
            double rowsPerSec = totalRows / ingestSec;

            var finSw = Stopwatch.StartNew();
            var graph = benchSession.FinalizeSession(new TraceEndInfo(sessionId, (uint)totalRows, 0, (uint)ingestSw.ElapsedMilliseconds, "Completed"));
            finSw.Stop();

            Console.WriteLine($"  Streamed {totalRows:N0} rows in {ingestSw.ElapsedMilliseconds} ms ({rowsPerSec:N0} rows/s), Parallel Finalize+Graph in {finSw.ElapsedMilliseconds} ms");

            if (benchSession.RowCount != totalRows)
            {
                Console.WriteLine($"  [FAIL] RowCount mismatch: expected {totalRows}, got {benchSession.RowCount}");
                return false;
            }

            if (rowsPerSec < 300_000.0)
            {
                Console.WriteLine($"  [FAIL] Ingestion throughput {rowsPerSec:N0} rows/s is below required 300,000 rows/s!");
                return false;
            }

            // Parity spot-checks against reference trace
            var liveRows = benchSession.Document.TraceData.Trace;
            int[] spotIndices = [0, 1, 123, 1000, 12345, baseCount - 1, baseCount + 123];
            foreach (int idx in spotIndices)
            {
                if (idx >= liveRows.Count) continue;
                var exp = refRows[idx % baseCount];
                var got = liveRows[idx];
                if (got.Ip != exp.Ip || got.Disasm != exp.Disasm || got.Opcodes != exp.Opcodes)
                {
                    Console.WriteLine($"  [FAIL] Row {idx} disasm/opcode parity mismatch: expected '{exp.Disasm}' ({exp.Opcodes}), got '{got.Disasm}' ({got.Opcodes})");
                    return false;
                }
                if (BitConverter.ToUInt64(got.Regs[0], 0) != BitConverter.ToUInt64(exp.Regs[0], 0) ||
                    BitConverter.ToUInt64(got.Regs[4], 0) != BitConverter.ToUInt64(exp.Regs[4], 0) ||
                    BitConverter.ToUInt64(got.Regs[16], 0) != BitConverter.ToUInt64(exp.Regs[16], 0))
                {
                    Console.WriteLine($"  [FAIL] Row {idx} register parity mismatch");
                    return false;
                }
                if (got.Mem.Count != exp.Mem.Count)
                {
                    Console.WriteLine($"  [FAIL] Row {idx} mem count mismatch: expected {exp.Mem.Count}, got {got.Mem.Count}");
                    return false;
                }
                for (int m = 0; m < exp.Mem.Count; m++)
                {
                    if (got.Mem[m].Address != exp.Mem[m].Address || got.Mem[m].IsWrite != exp.Mem[m].IsWrite)
                    {
                        Console.WriteLine($"  [FAIL] Row {idx} mem[{m}] mismatch");
                        return false;
                    }
                }
            }

            if ((graph.UniqueIPAccesses?.Count ?? 0) == 0)
            {
                Console.WriteLine("  [FAIL] GraphState UniqueIPAccesses empty");
                return false;
            }

            Console.WriteLine($"  [PASS] LiveTraceSession throughput ({rowsPerSec:N0} rows/s >= 300k/s) and parity verified.");
            return true;
        }

        private static bool VerifyBranchValueDiffToggle()
        {
            var tdA = new TraceData { Arch = "x64", IpReg = "rip", PointerSize = 8, Regs = REGDUMP.RegNameToIndex };
            var tdB = new TraceData { Arch = "x64", IpReg = "rip", PointerSize = 8, Regs = REGDUMP.RegNameToIndex };

            // Same control-flow path across 5 rows, ASLR base shifted by +0x10000000 in Trace B
            const ulong baseA = 0x140000000UL;
            const ulong baseB = 0x150000000UL;

            // Row 0: nop (identical state, ASLR-shifted RBX pointer)
            tdA.Trace.Add(new TraceRow { Id = 0, Ip = baseA + 0x1000, Disasm = "nop", Opcodes = "90", Regs = MakeGprRegs(rax: 10, rbx: baseA + 0x5000, rsp: 0x7FF00000) });
            tdB.Trace.Add(new TraceRow { Id = 0, Ip = baseB + 0x1000, Disasm = "nop", Opcodes = "90", Regs = MakeGprRegs(rax: 10, rbx: baseB + 0x5000, rsp: 0x7FF00000) });

            // Row 1: instruction mutates RAX differently (10 -> 0x42 vs 10 -> 0x99); RBX stays purely ASLR-shifted
            tdA.Trace.Add(new TraceRow { Id = 1, Ip = baseA + 0x1001, Disasm = "mov eax, rcx", Opcodes = "89C8", Regs = MakeGprRegs(rax: 10, rbx: baseA + 0x5000, rsp: 0x7FF00000) });
            tdB.Trace.Add(new TraceRow { Id = 1, Ip = baseB + 0x1001, Disasm = "mov eax, rcx", Opcodes = "89C8", Regs = MakeGprRegs(rax: 10, rbx: baseB + 0x5000, rsp: 0x7FF00000) });

            // Row 2: post-state shows differing RAX (0x42 vs 0x99), row 2 does NOT touch RAX -> should NOT emit duplicate RAX diff!
            tdA.Trace.Add(new TraceRow { Id = 2, Ip = baseA + 0x1003, Disasm = "nop", Opcodes = "90", Regs = MakeGprRegs(rax: 0x42, rbx: baseA + 0x5000, rsp: 0x7FF00000) });
            tdB.Trace.Add(new TraceRow { Id = 2, Ip = baseB + 0x1003, Disasm = "nop", Opcodes = "90", Regs = MakeGprRegs(rax: 0x99, rbx: baseB + 0x5000, rsp: 0x7FF00000) });

            // Row 3: writes differing value to memory while RAX remains unchanged (0x42 vs 0x99)
            tdA.Trace.Add(new TraceRow
            {
                Id = 3,
                Ip = baseA + 0x1004,
                Disasm = "mov dword ptr [rsp + 0x8], eax",
                Opcodes = "89442408",
                Regs = MakeGprRegs(rax: 0x42, rbx: baseA + 0x5000, rsp: 0x7FF00000),
                Mem = [new MemoryAccess { Address = 0x7FF00008, Value = 0x42, size = 4, IsWrite = true }]
            });
            tdB.Trace.Add(new TraceRow
            {
                Id = 3,
                Ip = baseB + 0x1004,
                Disasm = "mov dword ptr [rsp + 0x8], eax",
                Opcodes = "89442408",
                Regs = MakeGprRegs(rax: 0x99, rbx: baseB + 0x5000, rsp: 0x7FF00000),
                Mem = [new MemoryAccess { Address = 0x7FF00008, Value = 0x99, size = 4, IsWrite = true }]
            });

            // Row 4: ret
            tdA.Trace.Add(new TraceRow { Id = 4, Ip = baseA + 0x1008, Disasm = "ret", Opcodes = "C3", Regs = MakeGprRegs(rax: 0x42, rbx: baseA + 0x5000, rsp: 0x7FF00000) });
            tdB.Trace.Add(new TraceRow { Id = 4, Ip = baseB + 0x1008, Disasm = "ret", Opcodes = "C3", Regs = MakeGprRegs(rax: 0x99, rbx: baseB + 0x5000, rsp: 0x7FF00000) });

            var branchesOnly = BranchDivergenceAnalyzer.Analyze(tdA, tdB, includeValueDiffs: false);
            if (branchesOnly.DivergentBranches.Count != 0)
            {
                Console.WriteLine($"  [FAIL] Expected 0 branch divergences with Value Diff OFF, got {branchesOnly.DivergentBranches.Count}");
                return false;
            }

            var withValues = BranchDivergenceAnalyzer.Analyze(tdA, tdB, includeValueDiffs: true);
            if (withValues.ValueDiffCount != 2 || withValues.DivergentBranches.Count != 2)
            {
                Console.WriteLine($"  [FAIL] Expected 2 value diffs (row 1 RAX + row 3 MEM), got {withValues.ValueDiffCount} (total={withValues.DivergentBranches.Count})");
                return false;
            }

            var d0 = withValues.DivergentBranches[0];
            var d1 = withValues.DivergentBranches[1];
            if (!d0.IsValueDiff || d0.RowIdA != 1 || d0.PrimaryDiffReg != "rax" || d0.DecisionA != "RAX = 0x42" || d0.DecisionB != "RAX = 0x99")
            {
                Console.WriteLine($"  [FAIL] First value diff mismatch: row={d0.RowIdA}, reg={d0.PrimaryDiffReg}, A='{d0.DecisionA}', B='{d0.DecisionB}'");
                return false;
            }
            if (!d1.IsValueDiff || d1.RowIdA != 3 || !d1.SummaryCause.Contains("[MEM WRITE]", StringComparison.Ordinal))
            {
                Console.WriteLine($"  [FAIL] Second value diff mismatch: row={d1.RowIdA}, cause='{d1.SummaryCause}'");
                return false;
            }

            Console.WriteLine("  [PASS] Value Diff toggle verified (branches-only=0, value-diff=2: row 1 RAX + row 3 MEM, ASLR filtered).");
            return true;
        }

        private static bool VerifyBranchBatchAndReconstruction()
        {
            // 1. Verify TraceStart flags parsing (legacy Flags=0 and BranchOnly|FridaStalker)
            static byte[] BuildStartPayload(uint sessId, ulong startRip, ulong baseAddr, ulong modSize, ushort flags)
            {
                using var ms = new MemoryStream();
                using var bw = new BinaryWriter(ms, Encoding.UTF8, true);
                bw.Write(sessId);
                bw.Write(1234u); // pid
                bw.Write(5678u); // tid
                bw.Write(startRip);
                bw.Write(baseAddr);
                bw.Write(modSize);
                bw.Write((byte)0); // skipSys
                bw.Write((byte)1); // skipNonMain
                bw.Write(flags);
                byte[] name = "fs_target.exe"u8.ToArray();
                bw.Write((ushort)name.Length);
                bw.Write(name);
                return ms.ToArray();
            }

            var legacyStart = X64DbgBridgeProtocol.ParseTraceStart(BuildStartPayload(1, 0x140001000UL, 0x140000000UL, 0x2000UL, 0));
            if (legacyStart.Flags != 0 || legacyStart.IsBranchOnly || legacyStart.IsFridaStalker)
            {
                Console.WriteLine($"  [FAIL] Legacy TraceStart flags mismatch: {legacyStart.Flags}");
                return false;
            }

            ushort fsFlags = (ushort)(TraceStartFlags.BranchOnly | TraceStartFlags.FridaStalker);
            var fsStart = X64DbgBridgeProtocol.ParseTraceStart(BuildStartPayload(99, 0x140001000UL, 0x140001000UL, 0x100UL, fsFlags));
            if (!fsStart.IsBranchOnly || !fsStart.IsFridaStalker)
            {
                Console.WriteLine($"  [FAIL] FS TraceStart flags mismatch: {fsStart.Flags}");
                return false;
            }

            // 2. Assemble a small x64 code snippet at 0x140001000:
            //    +0x00: 31 C0        xor eax, eax
            //    +0x02: B9 03 00 00 00  mov ecx, 3
            //    +0x07: FF C0        inc eax          <-- loop header
            //    +0x09: FF C9        dec ecx
            //    +0x0B: 75 FA        jnz -6 (-> +0x07)
            //    +0x0D: C3           ret
            const ulong codeBase = 0x140001000UL;
            byte[] code =
            [
                0x31, 0xC0,                         // +0x00: xor eax, eax
                0xB9, 0x03, 0x00, 0x00, 0x00,       // +0x02: mov ecx, 3
                0xFF, 0xC0,                         // +0x07: inc eax
                0xFF, 0xC9,                         // +0x09: dec ecx
                0x75, 0xFA,                         // +0x0B: jnz 0x140001007
                0xC3                                // +0x0D: ret
            ];

            string pipeName = $"TraceViewerBridge_PT_{Guid.NewGuid():N}";
            using var server = new X64DbgBridgeServer(pipeName);
            LiveTraceSession? session = null;
            var endedTcs = new TaskCompletionSource<TraceEndInfo>(TaskCreationOptions.RunContinuationsAsynchronously);

            server.TraceStarted += st => session = LiveTraceSession.Create(st);
            server.ModuleSnapshotReceived += chunk => session?.IngestModuleSnapshot(chunk);
            server.BranchBatchReceived += (sid, payload) =>
            {
                if (session != null && session.SessionId == sid)
                    session.IngestBranchBatch(payload);
            };
            server.TraceEnded += end =>
            {
                if (session != null && session.SessionId == end.SessionId)
                {
                    session.FinalizeSession(end);
                    endedTcs.TrySetResult(end);
                }
            };
            server.Start();

            using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.Out, PipeOptions.Asynchronous);
            client.Connect(5000);

            // Send TraceStart
            byte[] startFrame = X64DbgBridgeProtocol.BuildFrame(
                BridgeMsgType.TraceStart,
                BuildStartPayload(99, codeBase, codeBase, (ulong)code.Length, fsFlags));
            client.Write(startFrame);

            // Send ModuleSnapshot
            byte[] snapPayload;
            using (var ms = new MemoryStream())
            using (var bw = new BinaryWriter(ms, Encoding.UTF8, true))
            {
                bw.Write(99u);
                bw.Write(codeBase);
                bw.Write((ulong)code.Length);
                bw.Write(0UL); // chunkOffset
                bw.Write((uint)code.Length);
                bw.Write(code);
                snapPayload = ms.ToArray();
            }
            client.Write(X64DbgBridgeProtocol.BuildFrame(BridgeMsgType.ModuleSnapshot, snapPayload));

            // Edges:
            //   (0x14000100B, 0x140001007)  -> block [0x00, 0x02, 0x07, 0x09, 0x0B]
            //   (0x14000100B, 0x140001007)  -> block [0x07, 0x09, 0x0B]
            //   (0x14000100B, 0x14000100D)  -> block [0x07, 0x09, 0x0B]
            //   (0x14000100D, 0x7FF000000000) -> block [0x0D]
            //   (0x7FF000000000, 0)         -> unmapped placeholder
            //   (0, 0x14000100D)            -> sync anchor
            //   (0x14000100D, 0)            -> terminal block [0x0D]
            var edges = new (ulong Src, ulong Dst)[]
            {
                (codeBase + 0x0B, codeBase + 0x07),
                (codeBase + 0x0B, codeBase + 0x07),
                (codeBase + 0x0B, codeBase + 0x0D),
                (codeBase + 0x0D, 0x7FF000000000UL),
                (0x7FF000000000UL, 0),
                (0, codeBase + 0x0D),
                (codeBase + 0x0D, 0),
            };
            byte[] batchPayload;
            using (var ms = new MemoryStream())
            using (var bw = new BinaryWriter(ms, Encoding.UTF8, true))
            {
                bw.Write(99u);
                bw.Write((uint)edges.Length);
                foreach (var (s, d) in edges)
                {
                    bw.Write(s);
                    bw.Write(d);
                }
                batchPayload = ms.ToArray();
            }
            var (parsedSid, parsedEdges) = X64DbgBridgeProtocol.ParseBranchBatch(batchPayload);
            if (parsedSid != 99 || parsedEdges.Count != edges.Length)
            {
                Console.WriteLine("  [FAIL] ParseBranchBatch returned unexpected session/edge count");
                return false;
            }
            client.Write(X64DbgBridgeProtocol.BuildFrame(BridgeMsgType.BranchBatch, batchPayload));

            // Send TraceEnd
            byte[] endPayload;
            using (var ms = new MemoryStream())
            using (var bw = new BinaryWriter(ms, Encoding.UTF8, true))
            {
                bw.Write(99u);
                bw.Write((uint)edges.Length);
                bw.Write(0u);
                bw.Write(5u);
                byte[] reason = "Done"u8.ToArray();
                bw.Write((ushort)reason.Length);
                bw.Write(reason);
                endPayload = ms.ToArray();
            }
            client.Write(X64DbgBridgeProtocol.BuildFrame(BridgeMsgType.TraceEnd, endPayload));
            client.Flush();

            if (!endedTcs.Task.Wait(5000) || session == null)
            {
                Console.WriteLine("  [FAIL] Branch-only E2E session did not finish in time");
                return false;
            }

            var rows = session.Document.TraceData.Trace;
            // Expected: 5 + 3 + 3 + 1 + 1 (unmapped) + 1 (after sync anchor) = 14 rows
            if (rows.Count != 14)
            {
                Console.WriteLine($"  [FAIL] Expected 14 reconstructed branch rows, got {rows.Count}");
                return false;
            }

            if (rows[0].Ip != codeBase || rows[4].Ip != codeBase + 0x0B || rows[11].Ip != codeBase + 0x0D ||
                rows[12].Disasm != "<unmapped>" || rows[13].Ip != codeBase + 0x0D)
            {
                Console.WriteLine($"  [FAIL] Reconstructed sequence mismatch: r0=0x{rows[0].Ip:X}, r4=0x{rows[4].Ip:X}, r11=0x{rows[11].Ip:X}, r12='{rows[12].Disasm}', r13=0x{rows[13].Ip:X}");
                return false;
            }

            if (rows.Take(rows.Count - 1).Any(r => r.Regchanges.Count != 0) ||
                rows[^1].Regchanges.Count != 1 || rows[^1].Regchanges[0] != "UNTRACED" ||
                rows.Any(r => r.highlights.Count != 0))
            {
                Console.WriteLine("  [FAIL] Branch-only rows must not fabricate register changes");
                return false;
            }

            var graph = session.Document.GraphState;
            if (graph.GraphBlocks == null || graph.GraphBlocks.Count == 0 ||
                graph.UniqueIPAccesses == null || graph.UniqueIPAccesses.Count == 0)
            {
                Console.WriteLine("  [FAIL] GraphState empty after branch-only reconstruction");
                return false;
            }

            Console.WriteLine($"  [PASS] Branch-only E2E verified ({rows.Count} reconstructed rows, {graph.GraphBlocks.Count} CFG blocks, unmapped placeholder OK, 0 fake reg diffs).");
            return true;
        }

        private static bool VerifyPtSetFormatAndNoiseDiff(string tmpDir)
        {
            var doc = new PtSetDocument
            {
                GroupNameA = "A",
                GroupNameB = "B",
                Modules = ["c4d_base.dll", "app.exe"],
                Opcodes =
                [
                    new PtSetOpcodeEntry { ModIdx = 0, Rva = 0x100, Bytes = [0x74, 0x0E] }, // je +0x10
                    new PtSetOpcodeEntry { ModIdx = 0, Rva = 0x400, Bytes = [0xEB, 0x10] }, // jmp +0x12
                ]
            };

            for (uint s = 1; s <= 10; s++)
            {
                var edgesA = new List<PtSetEdge>
                {
                    new(0, 0x050, 0, 0x060, 1),             // common identical
                    new(0, 0x100, 0, 0x200, 1),             // license check: 10/10 -> +0x200 in A
                    new(0, 0x500, 0, 0x4E0, 3),             // early loop exit: consistently 3x in A
                    new(0, 0x600, 0, 0x5F0, (s & 1) == 0 ? 5u : 7u), // overlapping count noise (5..7 vs 6..8)
                };
                if ((s & 1) == 0)
                    edgesA.Add(new(1, 0x900, 1, 0x910, 1)); // noise: 5/10 in A
                doc.Samples.Add(new PtSetSample { Group = 0, SampleIndex = s, Edges = edgesA });

                var edgesB = new List<PtSetEdge>
                {
                    new(0, 0x050, 0, 0x060, 1),             // common identical
                    new(0, 0x100, 0, 0x300, 1),             // license check: 10/10 -> +0x300 in B (FLIP!)
                    new(0, 0x400, 0, 0x412, 1),             // ONLY B: 10/10 in B, 0/10 in A
                    new(0, 0x500, 0, 0x4E0, 10),            // full loop: consistently 10x in B (COUNT DIFF!)
                    new(0, 0x600, 0, 0x5F0, (s & 1) == 0 ? 6u : 8u), // overlapping count noise (5..7 vs 6..8)
                };
                if ((s & 1) == 1)
                    edgesB.Add(new(1, 0x900, 1, 0x910, 1)); // noise: 5/10 in B
                doc.Samples.Add(new PtSetSample { Group = 1, SampleIndex = s, Edges = edgesB });
            }

            string path = Path.Combine(tmpDir, "test_ab.ptset");
            PtSetDocument.Save(doc, path);
            var loaded = PtSetDocument.Load(path);

            if (loaded.Modules.Count != 2 || loaded.CountA != 10 || loaded.CountB != 10 || !loaded.DisasmMap.ContainsKey((0, 0x100)))
            {
                Console.WriteLine("  [FAIL] PtSet round-trip metadata/disasm mismatch");
                return false;
            }

            var report = PtSetDiffAnalyzer.Analyze(loaded, minConsistency: 1.0);
            if (report.FlipCount != 1 || report.OnlyACount != 0 || report.OnlyBCount != 1 || report.CountDiffCount != 1 || report.NoiseFilteredCount != 1)
            {
                Console.WriteLine($"  [FAIL] PtSetDiff mismatch: flips={report.FlipCount}, onlyA={report.OnlyACount}, onlyB={report.OnlyBCount}, count={report.CountDiffCount}, noise={report.NoiseFilteredCount}");
                return false;
            }

            if (report.Items[0].Kind != PtSetDiffKind.Flip || report.Items[0].SrcRva != 0x100 ||
                report.Items[1].Kind != PtSetDiffKind.OnlyB || report.Items[1].SrcRva != 0x400 ||
                report.Items[2].Kind != PtSetDiffKind.CountDiff || report.Items[2].SrcRva != 0x500 ||
                !report.Items[2].SummaryA.StartsWith("3\u00D7", StringComparison.Ordinal) ||
                !report.Items[2].SummaryB.StartsWith("10\u00D7", StringComparison.Ordinal))
            {
                Console.WriteLine("  [FAIL] PtSetDiff item ranking or COUNT summary mismatch");
                return false;
            }

            Console.WriteLine($"  [PASS] PtSet round-trip + noise-filtered diff verified (flips={report.FlipCount}, onlyB={report.OnlyBCount}, count={report.CountDiffCount}, noiseFiltered={report.NoiseFilteredCount}).");
            return true;
        }

        private static bool VerifyStatusBadgeAndPtSetProgress()
        {
            // 1. Protocol compatibility: DebugState legacy (Flags=0) and extended (Flags=FridaStalkerActive|PtSetActive)
            static byte[] BuildDebugStatePayload(uint pid, uint tid, bool dbg, bool run, bool trc, byte flags, ulong rip, string mod)
            {
                using var ms = new MemoryStream();
                using var bw = new BinaryWriter(ms, Encoding.UTF8, true);
                bw.Write(pid);
                bw.Write(tid);
                bw.Write((byte)(dbg ? 1 : 0));
                bw.Write((byte)(run ? 1 : 0));
                bw.Write((byte)(trc ? 1 : 0));
                bw.Write(flags);
                bw.Write(rip);
                byte[] mb = Encoding.UTF8.GetBytes(mod);
                bw.Write((ushort)mb.Length);
                bw.Write(mb);
                return ms.ToArray();
            }

            var dsLegacy = X64DbgBridgeProtocol.ParseDebugState(BuildDebugStatePayload(100, 200, true, false, false, 0, 0x140001000UL, "app.exe"));
            if (dsLegacy.IsFridaStalkerActive || dsLegacy.IsPtSetActive || dsLegacy.Pid != 100 || dsLegacy.Tid != 200 || dsLegacy.ModuleName != "app.exe")
            {
                Console.WriteLine("  [FAIL] Legacy DebugState parse mismatch");
                return false;
            }

            byte extFlags = (byte)(DebugStateFlags.FridaStalkerActive | DebugStateFlags.PtSetActive);
            var dsExt = X64DbgBridgeProtocol.ParseDebugState(BuildDebugStatePayload(100, 200, true, false, true, extFlags, 0x140001234UL, "app.exe"));
            if (!dsExt.IsFridaStalkerActive || !dsExt.IsPtSetActive)
            {
                Console.WriteLine("  [FAIL] Extended DebugState flags parse mismatch");
                return false;
            }

            byte fsFlags = (byte)DebugStateFlags.FridaStalkerActive;
            var dsFs = X64DbgBridgeProtocol.ParseDebugState(BuildDebugStatePayload(100, 200, true, false, true, fsFlags, 0x140005678UL, "app.exe"));
            if (!dsFs.IsFridaStalkerActive || dsFs.IsPtSetActive)
            {
                Console.WriteLine("  [FAIL] FridaStalker DebugState flag parse mismatch");
                return false;
            }

            // TraceStart compatibility: BranchOnly vs Frida Stalker flag
            static byte[] BuildTraceStartPayload(ushort flags, string target)
            {
                using var ms = new MemoryStream();
                using var bw = new BinaryWriter(ms, Encoding.UTF8, true);
                bw.Write(42u);                 // sessionId
                bw.Write(100u);                // pid
                bw.Write(200u);                // tid
                bw.Write(0x140001000UL);       // startRip
                bw.Write(0x140000000UL);       // mainBase
                bw.Write(0x10000UL);           // mainSize
                bw.Write((byte)1);             // skipSys
                bw.Write((byte)0);             // skipNonMain
                bw.Write(flags);
                byte[] tb = Encoding.UTF8.GetBytes(target);
                bw.Write((ushort)tb.Length);
                bw.Write(tb);
                return ms.ToArray();
            }

            var tsBr = X64DbgBridgeProtocol.ParseTraceStart(BuildTraceStartPayload((ushort)TraceStartFlags.BranchOnly, "app.exe"));
            if (!tsBr.IsBranchOnly || tsBr.IsFridaStalker)
            {
                Console.WriteLine("  [FAIL] TraceStart BranchOnly flag parse mismatch");
                return false;
            }

            var tsFs = X64DbgBridgeProtocol.ParseTraceStart(BuildTraceStartPayload((ushort)(TraceStartFlags.BranchOnly | TraceStartFlags.FridaStalker), "app.exe"));
            if (!tsFs.IsBranchOnly || !tsFs.IsFridaStalker)
            {
                Console.WriteLine("  [FAIL] TraceStart FridaStalker flag parse mismatch");
                return false;
            }
            using (var fsSession = LiveTraceSession.Create(tsFs))
            {
                if (!fsSession.IsFridaStalker || !fsSession.IsBranchOnly ||
                    !fsSession.Document.DisplayName.StartsWith("[LIVE FS]", StringComparison.Ordinal))
                {
                    Console.WriteLine($"  [FAIL] LiveTraceSession FridaStalker metadata mismatch: {fsSession.Document.DisplayName}");
                    return false;
                }
            }

            // 2. Named pipe roundtrip for PtSetProgress
            byte[] progPayload = new byte[12];
            progPayload[0] = 1; // active
            progPayload[1] = 0; // group A
            BinaryPrimitives.WriteUInt32LittleEndian(progPayload.AsSpan(4, 4), 3);
            BinaryPrimitives.WriteUInt32LittleEndian(progPayload.AsSpan(8, 4), 5);
            var parsedProg = X64DbgBridgeProtocol.ParsePtSetProgress(progPayload);
            if (!parsedProg.Active || parsedProg.Group != 0 || parsedProg.Current != 3 || parsedProg.Total != 5)
            {
                Console.WriteLine("  [FAIL] ParsePtSetProgress mismatch");
                return false;
            }

            string pipeName = $"TraceViewerBridge_Prog_{Guid.NewGuid():N}";
            using var server = new X64DbgBridgeServer(pipeName);
            var progTcs = new TaskCompletionSource<PtSetProgressInfo>(TaskCreationOptions.RunContinuationsAsynchronously);
            server.PtSetProgressReceived += p => progTcs.TrySetResult(p);
            server.Start();
            using (var client = new NamedPipeClientStream(".", pipeName, PipeDirection.Out, PipeOptions.Asynchronous))
            {
                client.Connect(5000);
                client.Write(X64DbgBridgeProtocol.BuildFrame(BridgeMsgType.PtSetProgress, progPayload));
                client.Flush();
            }
            if (!progTcs.Task.Wait(5000) || progTcs.Task.Result.Current != 3 || progTcs.Task.Result.Total != 5)
            {
                Console.WriteLine("  [FAIL] Pipe roundtrip for PtSetProgress failed");
                return false;
            }

            // 3. Badge state formatting
            var now = new DateTimeOffset(2026, 12, 26, 12, 0, 20, TimeSpan.Zero);
            var waiting = X64DbgStatusFormatter.FormatBadge(new X64DbgBadgeSnapshot(
                false, null, false, 0, 0, null, null, null, null, "", null, null, false, null), now);
            if (waiting.Text != "x64dbg: waiting" || waiting.Kind != X64DbgBadgeKind.Waiting)
            {
                Console.WriteLine($"  [FAIL] Waiting badge mismatch: {waiting.Text}");
                return false;
            }

            var noTarget = X64DbgStatusFormatter.FormatBadge(new X64DbgBadgeSnapshot(
                true, null, false, 0, 0, null, null, null, null, "", now, null, false, null), now);
            if (noTarget.Text != "x64dbg: connected (no target)" || noTarget.Kind != X64DbgBadgeKind.ConnectedNoTarget)
            {
                Console.WriteLine($"  [FAIL] Connected no-target badge mismatch: {noTarget.Text}");
                return false;
            }

            var paused = X64DbgStatusFormatter.FormatBadge(new X64DbgBadgeSnapshot(
                true, dsLegacy, false, 0, 0, null, null, "[WARN] Trace warning sample", now.AddSeconds(-2), "pipe busy", now.AddSeconds(-18), null, false, null), now);
            if (paused.Text != "x64dbg: paused \u00B7 app.exe" ||
                !paused.Tooltip.Contains("PID: 100") ||
                !paused.Tooltip.Contains("TID: 200") ||
                !paused.Tooltip.Contains("0x140001000") ||
                !paused.Tooltip.Contains("Warning") ||
                !paused.Tooltip.Contains("pipe busy") ||
                !paused.Tooltip.Contains("stale"))
            {
                Console.WriteLine($"  [FAIL] Paused badge/tooltip mismatch: '{paused.Text}' / '{paused.Tooltip}'");
                return false;
            }

            var runningState = new DebugStateInfo(42, 77, true, true, false, 0, "target.exe");
            var running = X64DbgStatusFormatter.FormatBadge(new X64DbgBadgeSnapshot(
                true, runningState, false, 0, 0, null, null, null, null, "", now, null, false, null), now);
            if (running.Text != "x64dbg: running \u00B7 target.exe (pid 42)" || running.Kind != X64DbgBadgeKind.Running)
            {
                Console.WriteLine($"  [FAIL] Running badge mismatch: {running.Text}");
                return false;
            }

            var liveFast = X64DbgStatusFormatter.FormatBadge(new X64DbgBadgeSnapshot(
                true, dsLegacy, true, 120000, 15200, null, null, null, null, "", now, null, false, null), now);
            if (!liveFast.Text.StartsWith("LIVE:", StringComparison.Ordinal) || !liveFast.Text.Contains("15.2k/s"))
            {
                Console.WriteLine($"  [FAIL] Live fast badge mismatch: {liveFast.Text}");
                return false;
            }

            var liveFs = X64DbgStatusFormatter.FormatBadge(new X64DbgBadgeSnapshot(
                true, dsFs, true, 88000, 42100, null, null, null, null, "", now, null, false, null, IsFridaStalker: true), now);
            if (!liveFs.Text.StartsWith("FS LIVE:", StringComparison.Ordinal) || !liveFs.Text.Contains("edges") || !liveFs.Text.Contains("42.1k/s"))
            {
                Console.WriteLine($"  [FAIL] Live Frida Stalker badge mismatch: {liveFs.Text}");
                return false;
            }

            var ptSetCap = X64DbgStatusFormatter.FormatBadge(new X64DbgBadgeSnapshot(
                true, dsExt, true, 0, 0, parsedProg, null, null, null, "", now, null, false, null), now);
            if (ptSetCap.Text != "PT-SET: A 3/5" || ptSetCap.Kind != X64DbgBadgeKind.PtSetCapturing)
            {
                Console.WriteLine($"  [FAIL] PT-SET progress badge mismatch: {ptSetCap.Text}");
                return false;
            }

            var ptSetReady = X64DbgStatusFormatter.FormatBadge(new X64DbgBadgeSnapshot(
                true, dsLegacy, false, 0, 0, null, @"C:\tmp\test.ptset", null, null, "", now, null, false, null), now);
            if (ptSetReady.Text != "PT-SET ready \u2014 click to open" || !ptSetReady.HasPendingPtSet)
            {
                Console.WriteLine($"  [FAIL] PT-SET ready badge mismatch: {ptSetReady.Text}");
                return false;
            }

            // 4. Toast override & revert after expiry
            var toastSnap = new X64DbgBadgeSnapshot(
                true, dsLegacy, false, 0, 0, null, null, null, null, "", now, "copied: app.exe+0x14A20", false, now.AddSeconds(2));
            var duringToast = X64DbgStatusFormatter.FormatBadge(toastSnap, now.AddSeconds(1));
            var afterToast = X64DbgStatusFormatter.FormatBadge(toastSnap, now.AddSeconds(3));
            if (duringToast.Text != "copied: app.exe+0x14A20" || duringToast.Kind != X64DbgBadgeKind.Toast ||
                afterToast.Text != "x64dbg: paused \u00B7 app.exe" || afterToast.Kind != X64DbgBadgeKind.Paused)
            {
                Console.WriteLine($"  [FAIL] Toast override/revert mismatch: during='{duringToast.Text}', after='{afterToast.Text}'");
                return false;
            }

            Console.WriteLine("  [PASS] Status badge formatting, tooltip, toast revert, and PtSetProgress protocol verified.");
            return true;
        }

        private static bool VerifyMiniTimelineCalculations()
        {
            var td = new TraceData { Arch = "x64", IpReg = "rip", PointerSize = 8, Regs = REGDUMP.RegNameToIndex };
            for (int i = 0; i < 1000; i++)
            {
                td.Trace.Add(new TraceRow
                {
                    Id = i,
                    Ip = 0x140001000UL + (ulong)i,
                    comments = (i == 100 || i == 900) ? $"note {i}" : ""
                });
            }

            var markers = MiniTimelineCalculator.BuildMarkers(td, [0, 500, 999, -5, 5000], [250, 750], maxBins: 200);
            int bmCount = markers.Count(m => m.Kind == TimelineMarkerKind.Bookmark);
            int slCount = markers.Count(m => m.Kind == TimelineMarkerKind.SliceHit);
            int cmCount = markers.Count(m => m.Kind == TimelineMarkerKind.Comment);
            if (bmCount != 3 || slCount != 2 || cmCount != 2)
            {
                Console.WriteLine($"  [FAIL] MiniTimeline marker counts mismatch: bm={bmCount}, slice={slCount}, cmt={cmCount}");
                return false;
            }

            var bmFirst = markers.First(m => m.Kind == TimelineMarkerKind.Bookmark && m.RowIndex == 0);
            var bmMid = markers.First(m => m.Kind == TimelineMarkerKind.Bookmark && m.RowIndex == 500);
            var bmLast = markers.First(m => m.Kind == TimelineMarkerKind.Bookmark && m.RowIndex == 999);
            if (Math.Abs(bmFirst.NormalizedY - 0.0) > 1e-6 ||
                Math.Abs(bmMid.NormalizedY - (500.0 / 999.0)) > 1e-6 ||
                Math.Abs(bmLast.NormalizedY - 1.0) > 1e-6)
            {
                Console.WriteLine("  [FAIL] MiniTimeline normalized positions mismatch");
                return false;
            }

            int topAtMid = MiniTimelineCalculator.MapYToTopRowIndex(100, 200, 1000, 40);
            if (topAtMid < 479 || topAtMid > 481)
            {
                Console.WriteLine($"  [FAIL] MapYToTopRowIndex midpoint mismatch: got {topAtMid}");
                return false;
            }

            int topAtStart = MiniTimelineCalculator.MapYToTopRowIndex(0, 200, 1000, 40);
            int topAtEnd = MiniTimelineCalculator.MapYToTopRowIndex(200, 200, 1000, 40);
            if (topAtStart != 0 || topAtEnd != 960)
            {
                Console.WriteLine($"  [FAIL] MapYToTopRowIndex bounds mismatch: start={topAtStart}, end={topAtEnd}");
                return false;
            }

            // Downsampling cap check on dense comment trace
            var dense = new TraceData { Arch = "x64", IpReg = "rip", PointerSize = 8, Regs = REGDUMP.RegNameToIndex };
            for (int i = 0; i < 5000; i++)
                dense.Trace.Add(new TraceRow { Id = i, Ip = 0x140001000UL + (ulong)i, comments = "x" });
            var denseMarkers = MiniTimelineCalculator.BuildMarkers(dense, null, null, maxBins: 128);
            if (denseMarkers.Count > 128 || denseMarkers.Count == 0)
            {
                Console.WriteLine($"  [FAIL] MiniTimeline dense downsampling cap violated: {denseMarkers.Count}");
                return false;
            }

            Console.WriteLine("  [PASS] MiniTimeline marker mapping, bounds, and downsampling cap verified.");
            return true;
        }

        private static bool VerifySmartCopyHelpers()
        {
            var td = new TraceData
            {
                Arch = "x64",
                IpReg = "rip",
                PointerSize = 8,
                Regs = REGDUMP.RegNameToIndex,
                MainModuleName = "app.exe",
                MainModuleBase = 0x7FF610000000UL,
                MainModuleSize = 0x100000UL,
                ModuleBaseResolutionAttempted = true
            };

            bool okIn = SmartCopyFormatter.TryResolveModuleAndRva(td, 0x7FF610014A20UL, out string mod, out uint rva);
            if (!okIn || mod != "app.exe" || rva != 0x14A20u)
            {
                Console.WriteLine($"  [FAIL] SmartCopy module+RVA resolve failed: ok={okIn}, mod={mod}, rva=0x{rva:X}");
                return false;
            }

            string modRva = SmartCopyFormatter.FormatModulePlusRva(0x7FF610014A20UL, mod, rva, okIn);
            if (modRva != "app.exe+0x14A20")
            {
                Console.WriteLine($"  [FAIL] SmartCopy formatting mismatch: modRva='{modRva}'");
                return false;
            }

            bool okOut = SmartCopyFormatter.TryResolveModuleAndRva(td, 0x7FF999999999UL, out string outMod, out uint outRva);
            string fallbackModRva = SmartCopyFormatter.FormatModulePlusRva(0x7FF999999999UL, outMod, outRva, okOut);
            if (okOut || fallbackModRva != "0x7FF999999999")
            {
                Console.WriteLine($"  [FAIL] SmartCopy fallback mismatch: modRva='{fallbackModRva}'");
                return false;
            }

            if (!SmartCopyFormatter.TryExtractRegisterName("[eax,", out string canon) || canon != "rax")
            {
                Console.WriteLine($"  [FAIL] SmartCopy register extraction mismatch: {canon}");
                return false;
            }

            var row = new TraceRow { Id = 0, Ip = 0x7FF610014A20UL, Regs = MakeGprRegs(rax: 0x123456789ABCDEF0UL) };
            if (!SmartCopyFormatter.TryFormatRegisterValue(row, "eax", out string regVal) || regVal != "0x123456789ABCDEF0")
            {
                Console.WriteLine($"  [FAIL] SmartCopy register value format mismatch: {regVal}");
                return false;
            }

            Console.WriteLine("  [PASS] Smart Copy formatting, module+RVA resolution, fallbacks, and register extraction verified.");
            return true;
        }

        private sealed class MockStringMemoryReader : IStringMemoryReader
        {
            private readonly Dictionary<ulong, byte[]> _pages = new();

            public void Map(ulong address, byte[] bytes) => _pages[address] = bytes;

            public bool TryReadBytes(ulong address, int maxLength, out byte[] data, out string sourceLabel)
            {
                if (_pages.TryGetValue(address, out var bytes))
                {
                    int take = Math.Min(maxLength, bytes.Length);
                    data = bytes[..take];
                    sourceLabel = "PE .rdata";
                    return true;
                }
                data = [];
                sourceLabel = "";
                return false;
            }
        }

        private static bool VerifyStringLiteralResolver()
        {
            var resolver = new StringLiteralResolver();

            // 1. Inline ASCII immediate: "Hello" -> 0x0000006F6C6C6548
            var rowImm = new TraceRow
            {
                Id = 1,
                Ip = 0x140001000UL,
                Disasm = "mov rax, 0x6F6C6C6548"
            };
            var immHit = resolver.ResolveRow(rowImm);
            if (immHit == null || immHit.Text != "Hello" || immHit.Encoding != "ASCII" || immHit.Source != "imm")
            {
                Console.WriteLine($"  [FAIL] Inline ASCII immediate mismatch: {immHit}");
                return false;
            }

            // 2. Inline UTF-16LE memory access: "Test" (4 UTF-16LE chars in 8 bytes)
            var rowUtf16Mem = new TraceRow
            {
                Id = 2,
                Ip = 0x140001010UL,
                Disasm = "mov rax, qword ptr [rcx]",
                Mem = [new MemoryAccess { Address = 0x20000UL, Value = BitConverter.ToUInt64(System.Text.Encoding.Unicode.GetBytes("Test"), 0), size = 8 }]
            };
            var utf16Hit = resolver.ResolveRow(rowUtf16Mem);
            if (utf16Hit == null || utf16Hit.Text != "Test" || utf16Hit.Encoding != "UTF-16LE" || utf16Hit.Source != "mem")
            {
                Console.WriteLine($"  [FAIL] Inline UTF-16LE memory mismatch: {utf16Hit}");
                return false;
            }

            // 3. Pointer dereference via mock memory reader (ASCII & UTF-16LE)
            var mockReader = new MockStringMemoryReader();
            mockReader.Map(0x140050000UL, System.Text.Encoding.ASCII.GetBytes("Hello World!\0"));
            mockReader.Map(0x140050100UL, System.Text.Encoding.Unicode.GetBytes("WideString\0"));

            var rowPtrAscii = new TraceRow
            {
                Id = 3,
                Ip = 0x140001020UL,
                Disasm = "lea rcx, [rip + 0x1234]",
                Regchanges = ["rcx", " : ", "0x0", " -> ", "0x140050000", "  "]
            };
            var ptrAsciiHit = resolver.ResolveRow(rowPtrAscii, mockReader);
            if (ptrAsciiHit == null || ptrAsciiHit.Text != "Hello World!" || ptrAsciiHit.Encoding != "ASCII" || ptrAsciiHit.Source != "PE .rdata")
            {
                Console.WriteLine($"  [FAIL] Pointer ASCII deref mismatch: {ptrAsciiHit}");
                return false;
            }

            var rowPtrWide = new TraceRow
            {
                Id = 4,
                Ip = 0x140001030UL,
                Disasm = "mov rdx, 0x140050100"
            };
            var ptrWideHit = resolver.ResolveRow(rowPtrWide, mockReader);
            if (ptrWideHit == null || ptrWideHit.Text != "WideString" || ptrWideHit.Encoding != "UTF-16LE")
            {
                Console.WriteLine($"  [FAIL] Pointer UTF-16LE deref mismatch: {ptrWideHit}");
                return false;
            }

            // 4. Noise rejection (< 4 chars, pure whitespace, control bytes)
            var rowShort = new TraceRow { Id = 5, Ip = 0x140001040UL, Disasm = "mov eax, 0x434241" }; // "ABC"
            var rowSpaces = new TraceRow { Id = 6, Ip = 0x140001050UL, Disasm = "mov eax, 0x20202020" };
            var rowCtrl = new TraceRow { Id = 7, Ip = 0x140001060UL, Disasm = "mov eax, 0x07060504" };
            if (resolver.ResolveRow(rowShort) != null || resolver.ResolveRow(rowSpaces) != null || resolver.ResolveRow(rowCtrl) != null)
            {
                Console.WriteLine("  [FAIL] Noise rejection failed for short/space/control immediates.");
                return false;
            }

            // 5. ReadMemory command pipe protocol roundtrip (legacy GotoAddress ID preserved)
            if (X64DbgCmdClient.MsgGotoAddress != 100 || X64DbgCmdClient.MsgReadMemory != 101)
            {
                Console.WriteLine("  [FAIL] TraceViewerCmd message IDs changed unexpectedly.");
                return false;
            }

            byte[] reqFrame = X64DbgCmdClient.BuildReadMemoryFrame(0x140050000UL, 9999);
            if (!X64DbgCmdClient.TryParseReadMemoryRequest(reqFrame, out ulong parsedAddr, out uint parsedLen) ||
                parsedAddr != 0x140050000UL || parsedLen != X64DbgCmdClient.MaxReadMemoryLength)
            {
                Console.WriteLine($"  [FAIL] ReadMemory request roundtrip failed: addr=0x{parsedAddr:X}, len={parsedLen}");
                return false;
            }

            byte[] respPayload = System.Text.Encoding.ASCII.GetBytes("ok-mem");
            byte[] respFrame = X64DbgCmdClient.BuildReadMemoryResponse(respPayload);
            if (respFrame.Length != X64DbgBridgeProtocol.HeaderSize + respPayload.Length)
            {
                Console.WriteLine($"  [FAIL] ReadMemory response frame length mismatch: {respFrame.Length}");
                return false;
            }

            // 6. Step-aware offline Stack & Heap string resolution via TraceMemoryState
            var memState = new TraceMemoryState();
            const ulong stackStrAddr = 0x000000F010002000UL;
            const ulong heapStrAddr = 0x0000020000050000UL;
            byte[] part1 = System.Text.Encoding.ASCII.GetBytes("Hello Wo");
            byte[] part2 = System.Text.Encoding.ASCII.GetBytes("rld!");
            memState.StackWrites.Add(new MemWrite(10, stackStrAddr, BitConverter.ToUInt64(part1, 0), 8));
            memState.StackWrites.Add(new MemWrite(11, stackStrAddr + 8, BitConverter.ToUInt32(part2, 0), 4));
            memState.StackWrites.Add(new MemWrite(12, stackStrAddr + 12, 0, 1));
            // Overwrite the same stack slot later with a different string
            byte[] updated = System.Text.Encoding.ASCII.GetBytes("Later!");
            memState.StackWrites.Add(new MemWrite(20, stackStrAddr, BitConverter.ToUInt32(updated, 0), 4));
            memState.StackWrites.Add(new MemWrite(21, stackStrAddr + 4, BitConverter.ToUInt16(updated, 4), 2));
            memState.StackWrites.Add(new MemWrite(22, stackStrAddr + 6, 0, 1));

            byte[] heapBytes = System.Text.Encoding.ASCII.GetBytes("HeapText");
            memState.HeapWrites.Add(new MemWrite(5, heapStrAddr, BitConverter.ToUInt64(heapBytes, 0), 8));
            memState.HeapWrites.Add(new MemWrite(6, heapStrAddr + 8, 0, 1));

            var stepReader = new TraceMemoryStringReader(memState);
            var stepResolver = new StringLiteralResolver();

            var rowStackRefEarly = new TraceRow
            {
                Id = 13,
                Ip = 0x140001070UL,
                Disasm = "lea rcx, [rsp + 0x20]",
                Regchanges = ["rcx", " : ", "0x0", " -> ", $"0x{stackStrAddr:X}", "  "]
            };
            var stackEarlyHit = stepResolver.ResolveRow(rowStackRefEarly, null, stepReader);
            if (stackEarlyHit == null || stackEarlyHit.Text != "Hello World!" || stackEarlyHit.Source != "stack")
            {
                Console.WriteLine($"  [FAIL] Stack string (early step) mismatch: {stackEarlyHit}");
                return false;
            }

            var rowStackRefLate = new TraceRow
            {
                Id = 25,
                Ip = 0x140001080UL,
                Disasm = "lea rcx, [rsp + 0x20]",
                Regchanges = ["rcx", " : ", "0x0", " -> ", $"0x{stackStrAddr:X}", "  "]
            };
            var stackLateHit = stepResolver.ResolveRow(rowStackRefLate, null, stepReader);
            if (stackLateHit == null || stackLateHit.Text != "Later!" || stackLateHit.Source != "stack")
            {
                Console.WriteLine($"  [FAIL] Stack string (overwritten later step) mismatch: {stackLateHit}");
                return false;
            }

            var rowHeapRef = new TraceRow
            {
                Id = 14,
                Ip = 0x140001090UL,
                Disasm = "mov rdx, [rax]",
                Mem = [new MemoryAccess { Address = heapStrAddr, Value = 0, size = 8 }]
            };
            var heapHit = stepResolver.ResolveRow(rowHeapRef, null, stepReader);
            if (heapHit == null || heapHit.Text != "HeapText" || heapHit.Source != "heap")
            {
                Console.WriteLine($"  [FAIL] Heap string resolution mismatch: {heapHit}");
                return false;
            }

            // 7. Stack/Heap ASCII dump column formatting (descending bytes -> ascending ASCII)
            byte[] descBytes = [0x00, 0x0A, (byte)'!', (byte)'o', (byte)'l', (byte)'l', (byte)'e', (byte)'H'];
            string asciiCol = StringLiteralResolver.FormatMemoryLineAscii(descBytes);
            if (asciiCol != "Hello!..")
            {
                Console.WriteLine($"  [FAIL] FormatMemoryLineAscii mismatch: expected 'Hello!..', got '{asciiCol}'");
                return false;
            }

            // 8. Follow in Stack / Heap dereference chains (single, double deref, and cycle safety)
            const ulong stackSlotAddr = 0x000000F010002500UL;
            const ulong heapPtr1 = 0x0000020000060000UL;
            const ulong heapData2 = 0x0000020000070000UL;
            memState.StackWrites.Add(new MemWrite(8, stackSlotAddr, heapPtr1, 8));
            memState.HeapWrites.Add(new MemWrite(9, heapPtr1, heapData2, 8));
            memState.HeapWrites.Add(new MemWrite(10, heapData2, BitConverter.ToUInt64(System.Text.Encoding.ASCII.GetBytes("Target!!"), 0), 8));

            var rowDoubleDeref = new TraceRow
            {
                Id = 15,
                Ip = 0x1400010A0UL,
                Disasm = "cmova rcx, qword ptr [rsp + 0x50]",
                Mem = [new MemoryAccess { Address = stackSlotAddr, Value = heapPtr1, size = 8 }],
                Regchanges = ["rcx", " : ", "0x0", " -> ", $"0x{heapPtr1:X}", "  "]
            };

            var chain = memState.FindFollowTargets(rowDoubleDeref, null);
            if (chain.Count < 2 || chain[0].Address != heapData2 || chain[0].IsStack || chain[0].ViaAddress != heapPtr1 ||
                chain[1].Address != heapPtr1 || chain[1].IsStack)
            {
                Console.WriteLine($"  [FAIL] Double deref follow chain mismatch: count={chain.Count}");
                return false;
            }

            // Raw memory slot containing non-pointer data should NOT produce a self-follow target
            var rowRawSlot = new TraceRow
            {
                Id = 15,
                Ip = 0x1400010B0UL,
                Disasm = "mov rax, qword ptr [rsp + 0x20]",
                Mem = [new MemoryAccess { Address = stackStrAddr, Value = 0x1234, size = 8 }]
            };
            if (memState.FindFollowTargets(rowRawSlot, null).Count != 0)
            {
                Console.WriteLine("  [FAIL] Raw non-pointer stack slot should not be returned as a follow target.");
                return false;
            }

            // Cycle safety: ptrA -> ptrB -> ptrA terminates cleanly
            const ulong cycA = 0x0000020000080000UL;
            const ulong cycB = 0x0000020000080010UL;
            memState.HeapWrites.Add(new MemWrite(11, cycA, cycB, 8));
            memState.HeapWrites.Add(new MemWrite(12, cycB, cycA, 8));
            var rowCycle = new TraceRow { Id = 16, Ip = 0x1400010C0UL, Disasm = "mov rax, [rcx]", Mem = [new MemoryAccess { Address = 0x30000UL, Value = cycA, size = 8 }] };
            var cycTargets = memState.FindFollowTargets(rowCycle, null);
            if (cycTargets.Count != 2)
            {
                Console.WriteLine($"  [FAIL] Cycle deref test unexpected count: {cycTargets.Count}");
                return false;
            }

            // Future-step lookup: pointer loaded at step 15 whose target bytes first appear at step 30
            const ulong futureHeapAddr = 0x00000251FB45F740UL;
            memState.HeapWrites.Add(new MemWrite(30, futureHeapAddr, BitConverter.ToUInt64(System.Text.Encoding.ASCII.GetBytes("LaterStr"), 0), 8));
            var rowFuture = new TraceRow
            {
                Id = 15,
                Ip = 0x7FF7DEFD8DC0UL,
                Disasm = "cmova rcx, qword ptr [rsp + 0x50]",
                Mem = [new MemoryAccess { Address = stackSlotAddr, Value = futureHeapAddr, size = 8 }],
                Regchanges = ["rcx", " : ", "0x6B302FF540", " -> ", $"0x{futureHeapAddr:X}", "  "]
            };
            var futureTargets = memState.FindFollowTargets(rowFuture, null);
            if (futureTargets.Count == 0 || futureTargets[0].Address != futureHeapAddr || futureTargets[0].IsStack || futureTargets[0].AtStepIndex != 30)
            {
                Console.WriteLine($"  [FAIL] Future-step follow target mismatch: count={futureTargets.Count}");
                return false;
            }

            Console.WriteLine("  [PASS] StringLiteralResolver (ASCII/UTF-16LE, mem/imm/reg/stack/heap/PE, ASCII column, double-deref + future-step Follow, noise filter) and ReadMemory protocol roundtrip verified.");
            return true;
        }

        private static bool VerifyFlipRunProtocolAndSelection()
        {
            // 1. Backward-compatible command IDs
            if (X64DbgCmdClient.MsgGotoAddress != 100 ||
                X64DbgCmdClient.MsgReadMemory != 101 ||
                X64DbgCmdClient.MsgStartFlipRun != 103 ||
                X64DbgCmdClient.MsgStopFlipRun != 104)
            {
                Console.WriteLine("  [FAIL] BridgeMsgType command IDs mismatch");
                return false;
            }

            // 2. StartFlipRun request/response roundtrip (sweep=true, forceTargetA=true)
            var entries = new List<FlipTargetEntry>
            {
                new("app.exe", 0x1000, "app.exe", 0x1020),
                new("mod_ü.dll", 0x2000, "helper.dll", 0x3000)
            };
            byte[] req = X64DbgCmdClient.BuildStartFlipRunRequest(entries, sweep: true, forceTargetA: true);
            if (!X64DbgCmdClient.TryParseStartFlipRunRequest(req, out bool sweep, out bool targetA, out var parsedEntries) ||
                !sweep || !targetA || parsedEntries.Count != 2 ||
                parsedEntries[0] != entries[0] || parsedEntries[1] != entries[1])
            {
                Console.WriteLine("  [FAIL] StartFlipRun request roundtrip mismatch (sweep=true, targetA=true)");
                return false;
            }

            // 3. Clamping above MaxFlipEntries + flags=0
            var oversized = new List<FlipTargetEntry>(X64DbgCmdClient.MaxFlipEntries + 15);
            for (int i = 0; i < X64DbgCmdClient.MaxFlipEntries + 15; i++)
                oversized.Add(new FlipTargetEntry("app.exe", (uint)(0x1000 + i * 4), "app.exe", (uint)(0x2000 + i * 4)));
            byte[] clampedReq = X64DbgCmdClient.BuildStartFlipRunRequest(oversized, sweep: false, forceTargetA: false);
            if (!X64DbgCmdClient.TryParseStartFlipRunRequest(clampedReq, out bool cSweep, out bool cTargetA, out var cEntries) ||
                cSweep || cTargetA || cEntries.Count != X64DbgCmdClient.MaxFlipEntries)
            {
                Console.WriteLine($"  [FAIL] StartFlipRun clamping mismatch: sweep={cSweep}, targetA={cTargetA}, count={cEntries.Count}");
                return false;
            }

            // 4. Truncated frames rejected
            if (X64DbgCmdClient.TryParseStartFlipRunRequest(req.AsSpan(0, req.Length - 2), out _, out _, out _) ||
                X64DbgCmdClient.TryParseStartFlipRunResponse(new byte[8], out _))
            {
                Console.WriteLine("  [FAIL] Truncated StartFlipRun frames should be rejected");
                return false;
            }

            // 5. Response roundtrip
            byte[] resp = X64DbgCmdClient.BuildStartFlipRunResponse(accepted: true, armedCount: 4, skippedCount: 1, failedCount: 0);
            if (!X64DbgCmdClient.TryParseStartFlipRunResponse(resp, out var parsedResp) ||
                !parsedResp.Accepted || parsedResp.ArmedCount != 4 || parsedResp.SkippedCount != 1 || parsedResp.FailedCount != 0)
            {
                Console.WriteLine("  [FAIL] StartFlipRun response roundtrip mismatch");
                return false;
            }

            // 6. Named Pipe E2E roundtrip for StartFlipRun (accept/reject) and StopFlipRun
            foreach (bool accept in new[] { true, false })
            {
                string pipeName = $"TraceViewerCmd_Flip_{Guid.NewGuid():N}";
                bool serverOk = false;
                var srvTask = Task.Run(() =>
                {
                    using var srv = new System.IO.Pipes.NamedPipeServerStream(
                        pipeName, System.IO.Pipes.PipeDirection.InOut, 1,
                        System.IO.Pipes.PipeTransmissionMode.Byte, System.IO.Pipes.PipeOptions.None);
                    srv.WaitForConnection();
                    byte[] hdr = new byte[X64DbgBridgeProtocol.HeaderSize];
                    if (srv.ReadAtLeast(hdr, hdr.Length, throwOnEndOfStream: false) != hdr.Length) return;
                    uint payloadLen = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(hdr.AsSpan(8, 4));
                    byte[] frame = new byte[hdr.Length + payloadLen];
                    hdr.CopyTo(frame, 0);
                    if (payloadLen > 0 && srv.ReadAtLeast(frame.AsSpan(hdr.Length), (int)payloadLen, throwOnEndOfStream: false) != (int)payloadLen) return;
                    if (X64DbgCmdClient.TryParseStartFlipRunRequest(frame, out bool sw, out bool ta, out var es) &&
                        sw && !ta && es.Count == 2)
                    {
                        serverOk = true;
                        byte[] outFrame = X64DbgCmdClient.BuildStartFlipRunResponse(accept, accept ? 2u : 0u, 0, 0);
                        srv.Write(outFrame, 0, outFrame.Length);
                        srv.Flush();
                    }
                });

                bool ok = X64DbgCmdClient.TryStartFlipRun(entries, sweep: true, forceTargetA: false, out var pipeRes, timeoutMs: 2000, pipeName: pipeName);
                if (!srvTask.Wait(3000) || !serverOk || ok != accept || (accept && pipeRes.ArmedCount != 2))
                {
                    Console.WriteLine($"  [FAIL] StartFlipRun pipe E2E failed (accept={accept}, ok={ok}, serverOk={serverOk})");
                    return false;
                }
            }

            {
                string stopPipe = $"TraceViewerCmd_FlipStop_{Guid.NewGuid():N}";
                bool stopSrvOk = false;
                var stopTask = Task.Run(() =>
                {
                    using var srv = new System.IO.Pipes.NamedPipeServerStream(
                        stopPipe, System.IO.Pipes.PipeDirection.InOut, 1,
                        System.IO.Pipes.PipeTransmissionMode.Byte, System.IO.Pipes.PipeOptions.None);
                    srv.WaitForConnection();
                    byte[] hdr = new byte[X64DbgBridgeProtocol.HeaderSize];
                    if (srv.ReadAtLeast(hdr, hdr.Length, throwOnEndOfStream: false) != hdr.Length) return;
                    ushort type = System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(hdr.AsSpan(4, 2));
                    if (type == X64DbgCmdClient.MsgStopFlipRun)
                    {
                        stopSrvOk = true;
                        byte[] outHdr = new byte[X64DbgBridgeProtocol.HeaderSize];
                        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(outHdr.AsSpan(0, 4), X64DbgBridgeProtocol.Magic);
                        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(outHdr.AsSpan(4, 2), X64DbgCmdClient.MsgStopFlipRun);
                        System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(outHdr.AsSpan(6, 2), 1);
                        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(outHdr.AsSpan(8, 4), 0);
                        srv.Write(outHdr, 0, outHdr.Length);
                        srv.Flush();
                    }
                });

                bool okStop = X64DbgCmdClient.TryStopFlipRun(out bool stopped, timeoutMs: 2000, pipeName: stopPipe);
                if (!stopTask.Wait(3000) || !stopSrvOk || !okStop || !stopped)
                {
                    Console.WriteLine($"  [FAIL] StopFlipRun pipe E2E failed (srv={stopSrvOk}, ok={okStop}, stopped={stopped})");
                    return false;
                }
            }

            // 7. PtSetDiffAnalyzer populates TargetA/TargetB and SelectFlipRunEntries respects checkboxes, target direction, non-jcc filter, and cap
            var doc = new PtSetDocument
            {
                Modules = ["app.exe", ""],
                GroupNameA = "A",
                GroupNameB = "B",
                Opcodes = [new PtSetOpcodeEntry { ModIdx = 0, Rva = 0x100, Bytes = [0x74, 0x0E] }],
                Samples =
                [
                    new PtSetSample { Group = 0, SampleIndex = 1, Edges = [new PtSetEdge(0, 0x100, 0, 0x110, 1)] },
                    new PtSetSample { Group = 1, SampleIndex = 1, Edges = [new PtSetEdge(0, 0x100, 0, 0x102, 1)] },
                ]
            };
            var analyzed = PtSetDiffAnalyzer.Analyze(doc, 1.0);
            var flipItem = analyzed.Items.FirstOrDefault(i => i.Kind == PtSetDiffKind.Flip);
            if (flipItem == null || flipItem.TargetARva != 0x110 || flipItem.TargetBRva != 0x102 || !flipItem.IsFlipRow || !flipItem.IsSelectedForFlip)
            {
                Console.WriteLine("  [FAIL] PtSetDiffAnalyzer did not populate Flip TargetA/TargetB metadata");
                return false;
            }

            var customReport = new PtSetDiffReport
            {
                Document = doc,
                FlipCount = 5,
                Items =
                [
                    new PtSetDiffItem { Kind = PtSetDiffKind.Flip, SrcModIdx = 0, SrcRva = 0x100, TargetAModIdx = 0, TargetARva = 0x110, TargetBModIdx = 0, TargetBRva = 0x102, Disasm = "je 0x110", IsSelectedForFlip = true },
                    new PtSetDiffItem { Kind = PtSetDiffKind.Flip, SrcModIdx = 0, SrcRva = 0x200, TargetAModIdx = 0, TargetARva = 0x210, TargetBModIdx = 0, TargetBRva = 0x202, Disasm = "jne 0x210", IsSelectedForFlip = false }, // unchecked
                    new PtSetDiffItem { Kind = PtSetDiffKind.Flip, SrcModIdx = 0, SrcRva = 0x300, TargetAModIdx = 0, TargetARva = 0x310, TargetBModIdx = 0, TargetBRva = 0x302, Disasm = "jmp rax", IsSelectedForFlip = true }, // non-conditional
                    new PtSetDiffItem { Kind = PtSetDiffKind.Flip, SrcModIdx = 0, SrcRva = 0x400, TargetAModIdx = 0, TargetARva = 0x410, TargetBModIdx = 1, TargetBRva = 0x402, Disasm = "ja 0x410", IsSelectedForFlip = true }, // invalid dst mod for B
                    new PtSetDiffItem { Kind = PtSetDiffKind.Flip, SrcModIdx = 0, SrcRva = 0x500, TargetAModIdx = 0, TargetARva = 0x510, TargetBModIdx = 0, TargetBRva = 0x502, Disasm = "", IsSelectedForFlip = true }, // empty disasm -> kept
                    new PtSetDiffItem { Kind = PtSetDiffKind.OnlyA, SrcModIdx = 0, SrcRva = 0x600, Disasm = "je 0x610", IsSelectedForFlip = true },
                ]
            };

            var selB = PtSetDiffAnalyzer.SelectFlipRunEntries(customReport, forceTargetA: false, maxCount: 1);
            if (selB.TotalFlips != 5 ||
                selB.Entries.Count != 1 || selB.Entries[0].DstRva != 0x102 ||
                selB.SkippedUnchecked != 1 || selB.SkippedNonConditional != 1 ||
                selB.SkippedInvalidModule != 1 || selB.TruncatedCount != 1)
            {
                Console.WriteLine($"  [FAIL] SelectFlipRunEntries(B) mismatch: total={selB.TotalFlips}, count={selB.Entries.Count}, unchk={selB.SkippedUnchecked}, nonCond={selB.SkippedNonConditional}, invalid={selB.SkippedInvalidModule}, trunc={selB.TruncatedCount}");
                return false;
            }

            var selA = PtSetDiffAnalyzer.SelectFlipRunEntries(customReport, forceTargetA: true, maxCount: 10);
            if (selA.Entries.Count != 3 || selA.Entries[0].DstRva != 0x110 || selA.Entries[1].DstRva != 0x410 || selA.Entries[2].DstRva != 0x510)
            {
                Console.WriteLine($"  [FAIL] SelectFlipRunEntries(A) mismatch: count={selA.Entries.Count}");
                return false;
            }

            Console.WriteLine("  [PASS] FlipRun TVB1 protocol roundtrip, pipe E2E (start/stop), TargetA/B metadata, and checkbox selection verified.");
            return true;
        }
    }
}
