using System;
using System.Collections.Generic;
using System.Linq;

namespace TraceViewer.Core.Analysis.Devirtualizer.Static
{
    public sealed class ControlCheckpointKey : IEquatable<ControlCheckpointKey>
    {
        public ulong HandlerRip { get; }
        public ulong ConcreteRsp { get; }
        public ulong ConcreteVsp { get; }
        public ulong ControlMask { get; }
        public ulong[] MaskedRegValues { get; }
        private readonly int _hashCode;

        public ControlCheckpointKey(
            ulong handlerRip,
            ulong concreteRsp,
            ulong concreteVsp,
            ulong controlMask,
            ulong[] maskedRegValues)
        {
            HandlerRip = handlerRip;
            ConcreteRsp = concreteRsp;
            ConcreteVsp = concreteVsp;
            ControlMask = controlMask;
            MaskedRegValues = maskedRegValues;

            var hc = new HashCode();
            hc.Add(HandlerRip);
            hc.Add(ConcreteRsp);
            hc.Add(ConcreteVsp);
            hc.Add(ControlMask);
            for (int i = 0; i < maskedRegValues.Length; i++)
                hc.Add(maskedRegValues[i]);
            _hashCode = hc.ToHashCode();
        }

        public bool Equals(ControlCheckpointKey? other)
        {
            if (other is null) return false;
            if (ReferenceEquals(this, other)) return true;
            if (HandlerRip != other.HandlerRip ||
                ConcreteRsp != other.ConcreteRsp ||
                ConcreteVsp != other.ConcreteVsp ||
                ControlMask != other.ControlMask ||
                MaskedRegValues.Length != other.MaskedRegValues.Length)
                return false;

            for (int i = 0; i < MaskedRegValues.Length; i++)
            {
                if (MaskedRegValues[i] != other.MaskedRegValues[i])
                    return false;
            }
            return true;
        }

        public override bool Equals(object? obj) => obj is ControlCheckpointKey k && Equals(k);
        public override int GetHashCode() => _hashCode;

        public override string ToString()
        {
            string regs = string.Join(",", MaskedRegValues.Select(v => $"0x{v:X}"));
            return $"RIP=0x{HandlerRip:X} RSP=0x{ConcreteRsp:X} VSP=0x{ConcreteVsp:X} M=0x{ControlMask:X} [{regs}]";
        }
    }

    public enum StaticStatementKind
    {
        Store,
        Call
    }

    public sealed class StaticBlockStatement
    {
        public StaticStatementKind Kind { get; init; }
        public ulong OriginVa { get; init; }

        // Store fields
        public IrExpr? Addr { get; set; }
        public IrExpr? Value { get; set; }
        public int SizeBytes { get; init; }
        public bool IsShadowSpaceSpill { get; init; }

        // Call fields
        public ulong TargetVa { get; init; }
        public string? TargetName { get; init; }
        public bool IsSyscall { get; init; }
        public List<(string RegName, IrExpr Value)> CallArgs { get; } = [];
    }

    public enum TerminatorKind
    {
        Jump,
        CondBranch,
        MultiBranch,
        Exit,
        Unresolved
    }

    public sealed class StaticBlockTerminator
    {
        public TerminatorKind Kind { get; set; }
        public int TargetBlockId { get; set; } = -1;
        public ulong TargetVa { get; set; }

        public IrExpr? Condition { get; set; }
        public int TrueBlockId { get; set; } = -1;
        public int FalseBlockId { get; set; } = -1;
        public ulong TrueVa { get; set; }
        public ulong FalseVa { get; set; }

        public List<(IrExpr Guard, int TargetBlockId, ulong TargetVa)> MultiArms { get; } = [];

        public IrExpr[]? FinalGprs { get; set; }
        public IrExpr? FinalRflags { get; set; }

        public ulong AtVa { get; set; }
        public string UnresolvedReason { get; set; } = "";
    }

    public sealed class StaticBasicBlock
    {
        public int Id { get; init; }
        public string Label { get; set; } = "";
        public ulong EntryVa { get; init; }
        public ControlCheckpointKey? EntryCheckpoint { get; init; }

        public List<StaticBlockStatement> Statements { get; } = [];
        public StaticBlockTerminator Terminator { get; set; } = new() { Kind = TerminatorKind.Unresolved };

        // Block-entry symbolic inputs (for SSA Phi resolution across CFG edges)
        // Keys are byte offsets relative to SyntheticRsp0 (e.g. -0x180 .. -8) for VM slots, and 0..15 for GPRs, 17 for RFLAGS.
        public Dictionary<long, IrExpr> InputVmSlots { get; } = new();
        public Dictionary<long, IrExpr> OutputVmSlots { get; } = new();
        public Dictionary<long, ulong> InitialConcreteVmSlots { get; } = new();
        public HashSet<long> WidenedVmSlots { get; } = [];

        public Dictionary<int, IrExpr> InputGprs { get; } = new();
        public Dictionary<int, IrExpr> OutputGprs { get; } = new();
        public Dictionary<int, ulong> InitialConcreteGprs { get; } = new();
        public HashSet<int> WidenedGprs { get; } = [];

        public IrExpr? InputRflags { get; set; }
        public IrExpr? OutputRflags { get; set; }
        public ulong? InitialConcreteRflags { get; set; }
        public bool WidenedRflags { get; set; }

        public List<int> Predecessors { get; } = [];
        public List<int> Successors { get; } = [];

        public Dictionary<long, List<(int PredBlockId, IrExpr Value)>> ResolvedVmPhis { get; } = new();
        public Dictionary<int, List<(int PredBlockId, IrExpr Value)>> ResolvedGprPhis { get; } = new();

        public int HostInstructionsExecuted { get; set; }
        public int HandlersExecuted { get; set; }
    }

    public sealed class StaticDevirtualizationOptions
    {
        public int MaxBlocks { get; set; } = 768;
        public int MaxInstructionsPerBlock { get; set; } = 750_000;
        public int MaxTotalHostInstructions { get; set; } = 20_000_000;
        public bool HideShadowSpaceSpills { get; set; } = true;
        public bool VerifyWithConcreteEmulator { get; set; } = true;
        public int VerificationTestCount { get; set; } = 16;
    }

    public sealed class EquivalenceTestCaseResult
    {
        public int Index { get; init; }
        public string InputSummary { get; init; } = "";
        public bool Passed { get; init; }
        public ulong EmulatorRax { get; init; }
        public ulong CfgRax { get; init; }
        public int EmulatorSteps { get; init; }
        public int CfgBlocksExecuted { get; init; }
        public string Details { get; init; } = "";
    }

    public sealed class EquivalenceVerificationReport
    {
        public int TotalTests { get; set; }
        public int PassedTests { get; set; }
        public bool AllPassed => TotalTests > 0 && PassedTests == TotalTests;
        public List<EquivalenceTestCaseResult> Cases { get; } = [];
        public string Summary { get; set; } = "";
    }

    public sealed class StaticDevirtualizationResult
    {
        public bool Success { get; set; }
        public string ModuleName { get; set; } = "";
        public ulong FunctionRva { get; set; }
        public ulong FunctionVa { get; set; }
        public double ElapsedMs { get; set; }

        public int RawBlockCount { get; set; }
        public int OptimizedBlockCount { get; set; }
        public int TotalHostInstructionsExplored { get; set; }
        public int TotalHandlersExplored { get; set; }
        public int LoopCount { get; set; }

        public IrArena Arena { get; init; } = new();
        public List<StaticBasicBlock> Blocks { get; } = [];
        public List<DevirtualizedInstruction> NativeInstructions { get; } = [];
        public string NativeAssemblyText { get; set; } = "";
        public string PseudoCode { get; set; } = "";
        public string SsaCfgReport { get; set; } = "";
        public EquivalenceVerificationReport Verification { get; } = new();
        public string Summary { get; set; } = "";
        public string? ErrorMessage { get; set; }
    }
}
