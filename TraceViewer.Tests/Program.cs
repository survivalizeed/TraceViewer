using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Text.Json;
using TraceViewer.Core;
using TraceViewer.Core.Analysis;
using TraceViewer.Core.Analysis.Devirtualizer;
using TraceViewer.Core.Analysis.Devirtualizer.Static;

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
    }
}
