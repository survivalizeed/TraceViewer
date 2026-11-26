using System;
using System.Collections.Generic;
using System.Linq;

namespace TraceViewer.Core.Analysis.Devirtualizer
{
    /// <summary>
    /// Module 2.1: VM-Entry, Dispatcher &amp; Handler Segmentation.
    /// Identifies both shared VM dispatcher exits AND inlined VMProtect 3.x / Themida handler exits
    /// (indirect jmp reg/mem and push-reg; ret trampolines distinguished from real call/ret pairs).
    /// </summary>
    public static class VmSegmenter
    {
        /// <summary>
        /// Checks whether an instruction is a candidate VM dispatcher exit:
        /// indirect jump (jmp reg, jmp [mem]) or return (ret / retn).
        /// </summary>
        public static bool IsDispatcherExitCandidate(string disasm)
        {
            if (string.IsNullOrWhiteSpace(disasm))
                return false;

            string trimmed = disasm.Trim();
            int spaceIdx = trimmed.IndexOf(' ');
            string mnem = (spaceIdx < 0 ? trimmed : trimmed[..spaceIdx]).ToLowerInvariant();

            if (mnem is "ret" or "retn")
                return true;

            if (mnem != "jmp" || spaceIdx < 0)
                return false;

            string operand = trimmed[(spaceIdx + 1)..].Trim();
            if (string.IsNullOrEmpty(operand))
                return false;

            if (operand.Contains('['))
                return true;

            if (operand.StartsWith("0x", StringComparison.OrdinalIgnoreCase) || char.IsAsciiDigit(operand[0]))
                return false;

            return true;
        }

        /// <summary>
        /// Finds instruction addresses (RIP) that act as VM dispatcher exits (both high-frequency shared
        /// dispatchers and inlined per-handler indirect jmp / trampoline ret exits).
        /// </summary>
        public static List<ulong> FindDispatcherExits(IReadOnlyList<TraceRow> trace)
        {
            if (trace == null || trace.Count == 0)
                return [];

            var (spanStart, spanEnd) = SymbolicTraceLifter.FindLongestContiguousSpan(trace);
            var callStack = new Stack<ulong>();
            var exitAddresses = new HashSet<ulong>();
            var counts = new Dictionary<ulong, int>();

            for (int i = spanStart; i < spanEnd; i++)
            {
                var row = trace[i];
                string trimmed = row.Disasm?.Trim() ?? "";
                if (trimmed.Length == 0) continue;

                int spaceIdx = trimmed.IndexOf(' ');
                string mnem = (spaceIdx < 0 ? trimmed : trimmed[..spaceIdx]).ToLowerInvariant();

                if (mnem == "call")
                {
                    int byteLen = string.IsNullOrEmpty(row.Opcodes) ? 5 : row.Opcodes.Length / 2;
                    ulong retAddr = row.Ip + (ulong)byteLen;
                    // Only push if call actually transferred control (not stepped-over)
                    if (trace[i + 1].Ip != retAddr)
                        callStack.Push(retAddr);
                    continue;
                }

                if (mnem is "ret" or "retn")
                {
                    ulong nextIp = trace[i + 1].Ip;
                    if (callStack.Count > 0 && callStack.Peek() == nextIp)
                    {
                        callStack.Pop();
                        continue; // Real function return matching a tracked call
                    }

                    // Trampoline ret (push target; ret) -> VM handler exit!
                    exitAddresses.Add(row.Ip);
                    counts[row.Ip] = counts.GetValueOrDefault(row.Ip) + 1;
                    continue;
                }

                if (mnem == "jmp" && IsDispatcherExitCandidate(trimmed))
                {
                    exitAddresses.Add(row.Ip);
                    counts[row.Ip] = counts.GetValueOrDefault(row.Ip) + 1;
                }
            }

            return exitAddresses
                .OrderByDescending(ip => counts.GetValueOrDefault(ip))
                .ToList();
        }

        /// <summary>
        /// Segments the linear trace at VM dispatcher exits into VMHandlerExecution
        /// instances and groups them by their handler start address.
        /// </summary>
        public static (List<ulong> ExitAddresses, List<VMHandlerExecution> Executions, List<VMHandlerGroup> Groups) Segment(TraceData traceData)
        {
            if (traceData?.Trace == null || traceData.Trace.Count == 0)
                return ([], [], []);

            var trace = traceData.Trace;
            var (spanStart, spanEnd) = SymbolicTraceLifter.FindLongestContiguousSpan(trace);
            var exitAddresses = FindDispatcherExits(trace);
            if (exitAddresses.Count == 0)
                return (exitAddresses, [], []);

            var exitSet = new HashSet<ulong>(exitAddresses);
            var executions = new List<VMHandlerExecution>();

            // Re-run call-stack matching so a real matched ret at a shared address isn't mis-split
            var callStack = new Stack<ulong>();
            int segmentStart = spanStart;

            for (int i = spanStart; i < spanEnd; i++)
            {
                var row = trace[i];
                string trimmed = row.Disasm?.Trim() ?? "";
                int spaceIdx = trimmed.IndexOf(' ');
                string mnem = (spaceIdx < 0 ? trimmed : trimmed[..spaceIdx]).ToLowerInvariant();

                if (mnem == "call")
                {
                    int byteLen = string.IsNullOrEmpty(row.Opcodes) ? 5 : row.Opcodes.Length / 2;
                    ulong retAddr = row.Ip + (ulong)byteLen;
                    if (trace[i + 1].Ip != retAddr)
                        callStack.Push(retAddr);
                    continue;
                }

                bool isMatchedRet = false;
                if (mnem is "ret" or "retn" && callStack.Count > 0 && callStack.Peek() == trace[i + 1].Ip)
                {
                    callStack.Pop();
                    isMatchedRet = true;
                }

                if (isMatchedRet || !exitSet.Contains(row.Ip))
                    continue;

                // Cut segment [segmentStart .. i]
                executions.Add(new VMHandlerExecution
                {
                    Index = executions.Count,
                    StartRowIndex = segmentStart,
                    EndRowIndex = i,
                    StartRowId = trace[segmentStart].Id,
                    EndRowId = row.Id,
                    HandlerAddress = trace[segmentStart].Ip,
                    DispatcherExitAddress = row.Ip,
                    DispatcherExitDisasm = row.Disasm ?? ""
                });

                segmentStart = i + 1;
            }

            // Include trailing VMEXIT epilogue segment if any rows remain before final return
            if (segmentStart < spanEnd)
            {
                int endIdx = spanEnd - 1; // last executed instruction
                if (endIdx >= segmentStart)
                {
                    executions.Add(new VMHandlerExecution
                    {
                        Index = executions.Count,
                        StartRowIndex = segmentStart,
                        EndRowIndex = endIdx,
                        StartRowId = trace[segmentStart].Id,
                        EndRowId = trace[endIdx].Id,
                        HandlerAddress = trace[segmentStart].Ip,
                        DispatcherExitAddress = trace[endIdx].Ip,
                        DispatcherExitDisasm = trace[endIdx].Disasm ?? ""
                    });
                }
            }

            var groups = executions
                .GroupBy(e => e.HandlerAddress)
                .Select(g =>
                {
                    var group = new VMHandlerGroup
                    {
                        HandlerAddress = g.Key
                    };
                    group.Instances.AddRange(g);
                    group.AvgInstructionCount = (int)Math.Round(group.Instances.Average(x => x.InstructionCount));
                    return group;
                })
                .OrderByDescending(g => g.ExecutionCount)
                .ToList();

            return (exitAddresses, executions, groups);
        }
    }
}
