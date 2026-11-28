using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Globalization;
using Gee.External.Capstone;
using Gee.External.Capstone.X86;

namespace TraceViewer.Core.Analysis.Devirtualizer
{
    public readonly record struct RegSlice(int BaseIdx, int BitOffset, int BitWidth, string Name)
    {
        public bool IsGpr => BaseIdx >= 0 && BaseIdx < 16;
        public bool IsRip => BaseIdx == 16;
        public bool IsRflags => BaseIdx == 17;
        public bool IsSegment => BaseIdx < 0;
        public bool ZeroExtends64 => IsGpr && BitOffset == 0 && BitWidth == 32;
    }

    public readonly record struct DecodedMemOperand(
        string? Segment,
        RegSlice? Base,
        RegSlice? Index,
        int Scale,
        long Displacement);

    public sealed class DecodedOperand
    {
        public X86OperandType Type { get; init; }
        public int ByteSize { get; init; }
        public RegSlice? Reg { get; init; }
        public long Immediate { get; init; }
        public DecodedMemOperand Mem { get; init; }
    }

    public sealed class DecodedInsn
    {
        public string Mnemonic { get; init; } = "";
        public string OperandText { get; init; } = "";
        public int ByteLength { get; init; }
        public DecodedOperand[] Operands { get; init; } = [];
        public string[] ImplicitReadRegs { get; init; } = [];
        public string[] ImplicitWriteRegs { get; init; } = [];
        public bool HasRepPrefix { get; init; }
        public bool HasRepNePrefix { get; init; }
    }

    /// <summary>
    /// Thread-safe Capstone x86-64 decoder cache keyed by (RIP, hex opcodes) and by VA.
    /// Provides exact operand types, byte sizes, SIB expressions, and register slices
    /// without fragile disassembly string splitting.
    /// </summary>
    public sealed class X86InstructionCache : IDisposable
    {
        private readonly CapstoneX86Disassembler _dis;
        private readonly Dictionary<(ulong Ip, string Opcodes), DecodedInsn> _cache = new();
        private readonly Dictionary<ulong, DecodedInsn> _vaCache = new();

        public static readonly string[] Gpr64Names =
        [
            "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
            "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"
        ];

        public static readonly FrozenDictionary<string, RegSlice> RegSlices;

        static X86InstructionCache()
        {
            var map = new Dictionary<string, RegSlice>(StringComparer.OrdinalIgnoreCase)
            {
                ["rax"] = new(0, 0, 64, "rax"),  ["eax"] = new(0, 0, 32, "eax"),  ["ax"] = new(0, 0, 16, "ax"),  ["al"] = new(0, 0, 8, "al"),   ["ah"] = new(0, 8, 8, "ah"),
                ["rcx"] = new(1, 0, 64, "rcx"),  ["ecx"] = new(1, 0, 32, "ecx"),  ["cx"] = new(1, 0, 16, "cx"),  ["cl"] = new(1, 0, 8, "cl"),   ["ch"] = new(1, 8, 8, "ch"),
                ["rdx"] = new(2, 0, 64, "rdx"),  ["edx"] = new(2, 0, 32, "edx"),  ["dx"] = new(2, 0, 16, "dx"),  ["dl"] = new(2, 0, 8, "dl"),   ["dh"] = new(2, 8, 8, "dh"),
                ["rbx"] = new(3, 0, 64, "rbx"),  ["ebx"] = new(3, 0, 32, "ebx"),  ["bx"] = new(3, 0, 16, "bx"),  ["bl"] = new(3, 0, 8, "bl"),   ["bh"] = new(3, 8, 8, "bh"),
                ["rsp"] = new(4, 0, 64, "rsp"),  ["esp"] = new(4, 0, 32, "esp"),  ["sp"] = new(4, 0, 16, "sp"),  ["spl"] = new(4, 0, 8, "spl"),
                ["rbp"] = new(5, 0, 64, "rbp"),  ["ebp"] = new(5, 0, 32, "ebp"),  ["bp"] = new(5, 0, 16, "bp"),  ["bpl"] = new(5, 0, 8, "bpl"),
                ["rsi"] = new(6, 0, 64, "rsi"),  ["esi"] = new(6, 0, 32, "esi"),  ["si"] = new(6, 0, 16, "si"),  ["sil"] = new(6, 0, 8, "sil"),
                ["rdi"] = new(7, 0, 64, "rdi"),  ["edi"] = new(7, 0, 32, "edi"),  ["di"] = new(7, 0, 16, "di"),  ["dil"] = new(7, 0, 8, "dil"),
                ["r8"]  = new(8, 0, 64, "r8"),   ["r8d"] = new(8, 0, 32, "r8d"),  ["r8w"] = new(8, 0, 16, "r8w"), ["r8b"] = new(8, 0, 8, "r8b"),
                ["r9"]  = new(9, 0, 64, "r9"),   ["r9d"] = new(9, 0, 32, "r9d"),  ["r9w"] = new(9, 0, 16, "r9w"), ["r9b"] = new(9, 0, 8, "r9b"),
                ["r10"] = new(10, 0, 64, "r10"), ["r10d"] = new(10, 0, 32, "r10d"), ["r10w"] = new(10, 0, 16, "r10w"), ["r10b"] = new(10, 0, 8, "r10b"),
                ["r11"] = new(11, 0, 64, "r11"), ["r11d"] = new(11, 0, 32, "r11d"), ["r11w"] = new(11, 0, 16, "r11w"), ["r11b"] = new(11, 0, 8, "r11b"),
                ["r12"] = new(12, 0, 64, "r12"), ["r12d"] = new(12, 0, 32, "r12d"), ["r12w"] = new(12, 0, 16, "r12w"), ["r12b"] = new(12, 0, 8, "r12b"),
                ["r13"] = new(13, 0, 64, "r13"), ["r13d"] = new(13, 0, 32, "r13d"), ["r13w"] = new(13, 0, 16, "r13w"), ["r13b"] = new(13, 0, 8, "r13b"),
                ["r14"] = new(14, 0, 64, "r14"), ["r14d"] = new(14, 0, 32, "r14d"), ["r14w"] = new(14, 0, 16, "r14w"), ["r14b"] = new(14, 0, 8, "r14b"),
                ["r15"] = new(15, 0, 64, "r15"), ["r15d"] = new(15, 0, 32, "r15d"), ["r15w"] = new(15, 0, 16, "r15w"), ["r15b"] = new(15, 0, 8, "r15b"),
                ["rip"] = new(16, 0, 64, "rip"), ["eip"] = new(16, 0, 32, "eip"),
                ["rflags"] = new(17, 0, 64, "rflags"), ["eflags"] = new(17, 0, 32, "eflags"),
                ["cs"] = new(-1, 0, 16, "cs"), ["ds"] = new(-2, 0, 16, "ds"),
                ["es"] = new(-3, 0, 16, "es"), ["ss"] = new(-4, 0, 16, "ss"),
                ["fs"] = new(-5, 0, 16, "fs"), ["gs"] = new(-6, 0, 16, "gs"),
            };

            for (int x = 0; x < 16; x++)
            {
                map[$"xmm{x}"] = new(24 + x, 0, 128, $"xmm{x}");
                map[$"ymm{x}"] = new(40 + x, 0, 256, $"ymm{x}");
            }

            RegSlices = map.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
        }

        public X86InstructionCache()
        {
            _dis = CapstoneDisassembler.CreateX86Disassembler(X86DisassembleMode.Bit64);
            _dis.EnableInstructionDetails = true;
            _dis.DisassembleSyntax = DisassembleSyntax.Intel;
        }

        public DecodedInsn Decode(TraceRow row)
        {
            var key = (row.Ip, row.Opcodes ?? "");
            if (_cache.TryGetValue(key, out var hit))
                return hit;

            byte[] bytes = ParseHexBytes(row.Opcodes);
            DecodedInsn decoded;

            if (bytes.Length > 0)
            {
                var insns = _dis.Disassemble(bytes, (long)row.Ip, 1);
                if (insns.Length > 0)
                {
                    decoded = BuildFromCapstone(insns[0]);
                }
                else
                {
                    decoded = FallbackFromText(row, bytes.Length);
                }
            }
            else
            {
                decoded = FallbackFromText(row, 0);
            }

            _cache[key] = decoded;
            return decoded;
        }

        public DecodedInsn DecodeBytes(ulong va, ReadOnlySpan<byte> bytes)
        {
            if (_vaCache.TryGetValue(va, out var hit))
                return hit;

            var decoded = DecodeBytesNoCache(va, bytes);
            if (decoded.ByteLength > 0)
                _vaCache[va] = decoded;
            return decoded;
        }

        public DecodedInsn DecodeBytesNoCache(ulong va, ReadOnlySpan<byte> bytes)
        {
            if (bytes.IsEmpty)
                return new DecodedInsn { Mnemonic = "invalid", ByteLength = 0 };

            byte[] arr = bytes.Length > 15 ? bytes[..15].ToArray() : bytes.ToArray();
            var insns = _dis.Disassemble(arr, (long)va, 1);
            if (insns.Length > 0)
                return BuildFromCapstone(insns[0]);

            return new DecodedInsn { Mnemonic = "invalid", ByteLength = 0 };
        }

        private static DecodedInsn BuildFromCapstone(X86Instruction insn)
        {
            var details = insn.Details;
            var capOps = details?.Operands ?? [];
            var ops = new DecodedOperand[capOps.Length];

            for (int i = 0; i < capOps.Length; i++)
            {
                var co = capOps[i];
                switch (co.Type)
                {
                    case X86OperandType.Register:
                        RegSlices.TryGetValue(co.Register?.Name ?? "", out var rSlice);
                        ops[i] = new DecodedOperand
                        {
                            Type = X86OperandType.Register,
                            ByteSize = co.Size > 0 ? co.Size : Math.Max(1, rSlice.BitWidth / 8),
                            Reg = rSlice.BitWidth > 0 ? rSlice : null
                        };
                        break;

                    case X86OperandType.Immediate:
                        ops[i] = new DecodedOperand
                        {
                            Type = X86OperandType.Immediate,
                            ByteSize = co.Size,
                            Immediate = co.Immediate
                        };
                        break;

                    case X86OperandType.Memory:
                        var mem = co.Memory;
                        string? segName = mem.Segment != null && mem.Segment.Id != X86RegisterId.Invalid
                            ? mem.Segment.Name
                            : null;
                        RegSlice? baseSlice = null;
                        if (mem.Base != null && mem.Base.Id != X86RegisterId.Invalid &&
                            RegSlices.TryGetValue(mem.Base.Name ?? "", out var bSl))
                            baseSlice = bSl;
                        RegSlice? idxSlice = null;
                        if (mem.Index != null && mem.Index.Id != X86RegisterId.Invalid &&
                            RegSlices.TryGetValue(mem.Index.Name ?? "", out var iSl))
                            idxSlice = iSl;

                        ops[i] = new DecodedOperand
                        {
                            Type = X86OperandType.Memory,
                            ByteSize = co.Size,
                            Mem = new DecodedMemOperand(segName, baseSlice, idxSlice, mem.Scale, mem.Displacement)
                        };
                        break;

                    default:
                        ops[i] = new DecodedOperand { Type = co.Type, ByteSize = co.Size };
                        break;
                }
            }

            var implRead = details?.ImplicitlyReadRegisters;
            var implWrite = details?.ImplicitlyWrittenRegisters;
            string[] rNames = implRead != null ? Array.ConvertAll(implRead, r => r.Name ?? "") : [];
            string[] wNames = implWrite != null ? Array.ConvertAll(implWrite, r => r.Name ?? "") : [];

            string rawMnem = (insn.Mnemonic ?? "").Trim().ToLowerInvariant();
            bool hasRep = false;
            bool hasRepNe = false;
            if (details?.Prefix is { Length: > 0 } pfx)
            {
                if ((byte)pfx[0] == 0xF3) hasRep = true;
                else if ((byte)pfx[0] == 0xF2) hasRepNe = true;
            }
            if (rawMnem.StartsWith("rep ", StringComparison.Ordinal))
            {
                hasRep = true;
                rawMnem = rawMnem[4..].Trim();
            }
            else if (rawMnem.StartsWith("repe ", StringComparison.Ordinal))
            {
                hasRep = true;
                rawMnem = rawMnem[5..].Trim();
            }
            else if (rawMnem.StartsWith("repz ", StringComparison.Ordinal))
            {
                hasRep = true;
                rawMnem = rawMnem[5..].Trim();
            }
            else if (rawMnem.StartsWith("repne ", StringComparison.Ordinal))
            {
                hasRepNe = true;
                rawMnem = rawMnem[6..].Trim();
            }
            else if (rawMnem.StartsWith("repnz ", StringComparison.Ordinal))
            {
                hasRepNe = true;
                rawMnem = rawMnem[6..].Trim();
            }

            return new DecodedInsn
            {
                Mnemonic = rawMnem,
                OperandText = insn.Operand ?? "",
                ByteLength = insn.Bytes?.Length ?? 0,
                Operands = ops,
                ImplicitReadRegs = rNames,
                ImplicitWriteRegs = wNames,
                HasRepPrefix = hasRep,
                HasRepNePrefix = hasRepNe
            };
        }

        private static DecodedInsn FallbackFromText(TraceRow row, int byteLen)
        {
            string dis = row.Disasm?.Trim() ?? "";
            int sp = dis.IndexOf(' ');
            string mnem = (sp < 0 ? dis : dis[..sp]).ToLowerInvariant();
            string opText = sp < 0 ? "" : dis[(sp + 1)..].Trim();
            return new DecodedInsn
            {
                Mnemonic = mnem,
                OperandText = opText,
                ByteLength = byteLen
            };
        }

        private static byte[] ParseHexBytes(string? hex)
        {
            if (string.IsNullOrWhiteSpace(hex))
                return [];
            try
            {
                return Convert.FromHexString(hex.Trim());
            }
            catch
            {
                int len = hex.Length / 2;
                var buf = new byte[len];
                for (int i = 0; i < len; i++)
                    byte.TryParse(hex.AsSpan(i * 2, 2), NumberStyles.HexNumber, null, out buf[i]);
                return buf;
            }
        }

        /// <summary>
        /// Reads concrete 64-bit register value directly from TraceRow.Regs (REGDUMP.X64_REGS order: 0..15=GPRs, 16=RIP, 17=RFLAGS).
        /// </summary>
        public static ulong GetReg64(TraceRow row, int regIndex)
        {
            if (regIndex < 0 || regIndex >= row.Regs.Count)
                return 0;
            var bytes = row.Regs[regIndex];
            if (bytes == null || bytes.Length < 8)
                return 0;
            return BitConverter.ToUInt64(bytes, 0);
        }

        public static bool TryGetSliceName(int baseIdx, int offset, int width, out string name)
        {
            if (baseIdx >= 0 && baseIdx < 16)
            {
                if (offset == 0 && width == 64) { name = Gpr64Names[baseIdx]; return true; }
                foreach (var kv in RegSlices)
                {
                    if (kv.Value.BaseIdx == baseIdx && kv.Value.BitOffset == offset && kv.Value.BitWidth == width)
                    {
                        name = kv.Value.Name;
                        return true;
                    }
                }
            }
            name = "";
            return false;
        }

        public void Dispose()
        {
            _dis.Dispose();
        }
    }
}
