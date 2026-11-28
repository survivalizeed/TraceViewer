using System.Collections.Generic;

namespace TraceViewer.Core.Analysis.Devirtualizer
{
    public readonly record struct AddressRange(ulong Start, ulong End)
    {
        public ulong Length => End >= Start ? End - Start : 0;
        public override string ToString() => $"0x{Start:X}..0x{End:X}";
    }

    public sealed class DevirtualizationOptions
    {
        public bool StopAtMatchingRet { get; set; } = true;
        public bool HideShadowSpaceSpills { get; set; } = false;
        public bool FoldAllConstantMemoryReads { get; set; } = false;
        public bool ClassifyHandlers { get; set; } = true;
    }

    public sealed class DevirtualizedInstruction
    {
        public int Index { get; set; }
        public string Assembly { get; set; } = "";
        public string Comment { get; set; } = "";
        public int OriginRowId { get; set; } = -1;
        public ulong OriginVa { get; set; }
        public string Category { get; set; } = "ALU"; // ALU, MEM, BRANCH, CALL, RET
    }

    public sealed class OracleMismatch
    {
        public int RowId { get; set; }
        public ulong Ip { get; set; }
        public string Disasm { get; set; } = "";
        public string TargetName { get; set; } = "";
        public ulong ExpectedConcrete { get; set; }
        public ulong ActualSymbolicConcrete { get; set; }
    }

    public sealed class OracleVerificationReport
    {
        public int TotalInstructionsLifted { get; set; }
        public int OracleMismatches { get; set; }
        public int MemoryOracleResyncs { get; set; }
        public bool AllFinalRegistersVerified { get; set; }
        public List<OracleMismatch> Mismatches { get; } = [];
        public List<string> RegisterChecks { get; } = [];
    }

    /// <summary>
    /// Represents a single executed VM handler segment (one virtual opcode execution)
    /// cut between consecutive VM dispatcher exits.
    /// </summary>
    public class VMHandlerExecution
    {
        public int Index { get; set; }
        public int StartRowIndex { get; set; }
        public int EndRowIndex { get; set; }
        public int StartRowId { get; set; }
        public int EndRowId { get; set; }

        public ulong HandlerAddress { get; set; }
        public ulong DispatcherExitAddress { get; set; }
        public string DispatcherExitDisasm { get; set; } = "";

        public int InstructionCount => EndRowIndex - StartRowIndex + 1;

        public string? VipRegister { get; set; }
        public ulong? VipStartValue { get; set; }
        public ulong? VipEndValue { get; set; }
        public long VipDelta => (VipStartValue.HasValue && VipEndValue.HasValue)
            ? unchecked((long)VipEndValue.Value - (long)VipStartValue.Value)
            : 0;

        public string? VspRegister { get; set; }
        public ulong? VspStartValue { get; set; }
        public ulong? VspEndValue { get; set; }
        public long VspDelta => (VspStartValue.HasValue && VspEndValue.HasValue)
            ? unchecked((long)VspEndValue.Value - (long)VspStartValue.Value)
            : 0;

        public string VipSummary => VipRegister == null
            ? "—"
            : VipDelta == 0
                ? VipRegister.ToUpperInvariant()
                : $"{VipRegister.ToUpperInvariant()} ({(VipDelta > 0 ? "+" : "")}{VipDelta})";

        public string VspSummary => VspRegister == null
            ? "—"
            : VspDelta == 0
                ? VspRegister.ToUpperInvariant()
                : $"{VspRegister.ToUpperInvariant()} ({(VspDelta > 0 ? "+" : "")}{VspDelta})";
    }

    /// <summary>
    /// Groups all VMHandlerExecution instances that share the same handler entry address.
    /// </summary>
    public class VMHandlerGroup
    {
        public ulong HandlerAddress { get; set; }
        public List<VMHandlerExecution> Instances { get; } = [];
        public int ExecutionCount => Instances.Count;
        public int AvgInstructionCount { get; set; }
        public string DominantVipRegister { get; set; } = "—";
        public string DominantVspRegister { get; set; } = "—";
        public string SemanticOpcode { get; set; } = "—";
        public string SemanticCategory { get; set; } = "—";
        public string SemanticFormula { get; set; } = "";
        public string PatternId { get; set; } = "";
        public double Confidence { get; set; }
    }

    /// <summary>
    /// Complete output of VM dispatcher segmentation, VIP/VSP detection, symbolic lifting,
    /// MBA simplification, and native/Pseudo-C re-synthesis.
    /// </summary>
    public class VmDevirtualizationResult
    {
        public bool Success { get; set; }
        public string Summary { get; set; } = "";
        public List<ulong> DispatcherExitAddresses { get; } = [];
        public List<VMHandlerExecution> Executions { get; } = [];
        public List<VMHandlerGroup> HandlerGroups { get; } = [];
        public Dictionary<ulong, VMHandlerGroup> GroupsByAddress { get; } = [];

        public string? PrimaryVipRegister { get; set; }
        public string? PrimaryVspRegister { get; set; }
        public string? PrimaryVmContextRegister { get; set; }
        public List<AddressRange> BytecodeRanges { get; } = [];
        public int RegisterRollCount { get; set; }

        public int TotalTraceInstructions { get; set; }
        public int LiftedInstructionCount { get; set; }
        public double ElapsedMs { get; set; }

        public List<DevirtualizedInstruction> NativeInstructions { get; } = [];
        public string PseudoCode { get; set; } = "";
        public string SsaIrReport { get; set; } = "";
        public OracleVerificationReport Verification { get; } = new();
        public VmDescription? VmDescription { get; set; }
        public VmDisassemblyResult? VmDisassembly { get; set; }

        public HashSet<int> DeadRowIndices { get; } = [];
        public HashSet<int> CoreSemanticRowIds { get; } = [];

        public double ReductionPercent => TotalTraceInstructions == 0
            ? 0.0
            : System.Math.Round((double)DeadRowIndices.Count / TotalTraceInstructions * 100.0, 1);
    }
}
