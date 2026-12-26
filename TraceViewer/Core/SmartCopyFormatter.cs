using System;
using System.Collections.Generic;
using System.IO;
using TraceViewer.Core.Analysis.Devirtualizer.Static;

namespace TraceViewer.Core
{
    /// <summary>
    /// Formatting and module+RVA resolution helpers for Smart Copy actions in DISASM and DIFF views.
    /// </summary>
    public static class SmartCopyFormatter
    {
        private static readonly Dictionary<string, string> SubRegToCanonical = new(StringComparer.OrdinalIgnoreCase)
        {
            ["rax"] = "rax", ["eax"] = "rax", ["ax"] = "rax", ["al"] = "rax", ["ah"] = "rax",
            ["rcx"] = "rcx", ["ecx"] = "rcx", ["cx"] = "rcx", ["cl"] = "rcx", ["ch"] = "rcx",
            ["rdx"] = "rdx", ["edx"] = "rdx", ["dx"] = "rdx", ["dl"] = "rdx", ["dh"] = "rdx",
            ["rbx"] = "rbx", ["ebx"] = "rbx", ["bx"] = "rbx", ["bl"] = "rbx", ["bh"] = "rbx",
            ["rsp"] = "rsp", ["esp"] = "rsp", ["sp"] = "rsp", ["spl"] = "rsp",
            ["rbp"] = "rbp", ["ebp"] = "rbp", ["bp"] = "rbp", ["bpl"] = "rbp",
            ["rsi"] = "rsi", ["esi"] = "rsi", ["si"] = "rsi", ["sil"] = "rsi",
            ["rdi"] = "rdi", ["edi"] = "rdi", ["di"] = "rdi", ["dil"] = "rdi",
            ["r8"] = "r8", ["r8d"] = "r8", ["r8w"] = "r8", ["r8b"] = "r8",
            ["r9"] = "r9", ["r9d"] = "r9", ["r9w"] = "r9", ["r9b"] = "r9",
            ["r10"] = "r10", ["r10d"] = "r10", ["r10w"] = "r10", ["r10b"] = "r10",
            ["r11"] = "r11", ["r11d"] = "r11", ["r11w"] = "r11", ["r11b"] = "r11",
            ["r12"] = "r12", ["r12d"] = "r12", ["r12w"] = "r12", ["r12b"] = "r12",
            ["r13"] = "r13", ["r13d"] = "r13", ["r13w"] = "r13", ["r13b"] = "r13",
            ["r14"] = "r14", ["r14d"] = "r14", ["r14w"] = "r14", ["r14b"] = "r14",
            ["r15"] = "r15", ["r15d"] = "r15", ["r15w"] = "r15", ["r15b"] = "r15",
            ["rip"] = "rip", ["eip"] = "rip",
            ["rflags"] = "rflags", ["eflags"] = "rflags"
        };

        public static string FormatAddress(ulong address) => $"0x{address:X}";

        public static string FormatModulePlusRva(ulong address, string? moduleName, uint rva, bool hasModule)
        {
            if (hasModule && !string.IsNullOrWhiteSpace(moduleName))
                return $"{moduleName}+0x{rva:X}";
            return FormatAddress(address);
        }

        public static string FormatX64DbgBpCommand(ulong address, string? moduleName, uint rva, bool hasModule)
        {
            if (hasModule && !string.IsNullOrWhiteSpace(moduleName))
                return $"bp {moduleName}+0x{rva:X}";
            return $"bp {FormatAddress(address)}";
        }

        public static bool TryResolveModuleAndRva(
            TraceData? trace,
            ulong address,
            out string moduleName,
            out uint rva,
            int hintRowIndex = 0)
        {
            moduleName = "";
            rva = 0;
            if (trace == null || address == 0)
                return false;

            EnsureModuleMetadata(trace, hintRowIndex);

            if (trace.MainModuleBase != 0 && trace.MainModuleSize != 0)
            {
                ulong end = trace.MainModuleBase + trace.MainModuleSize;
                if (address >= trace.MainModuleBase && address < end)
                {
                    string mod = !string.IsNullOrWhiteSpace(trace.MainModuleName)
                        ? trace.MainModuleName
                        : Path.GetFileName(trace.TargetModulePath);
                    if (!string.IsNullOrWhiteSpace(mod))
                    {
                        ulong offset = address - trace.MainModuleBase;
                        if (offset <= uint.MaxValue)
                        {
                            moduleName = mod;
                            rva = (uint)offset;
                            return true;
                        }
                    }
                }
            }

            return false;
        }

        public static void EnsureModuleMetadata(TraceData trace, int hintRowIndex = 0)
        {
            if (trace.MainModuleBase != 0 && trace.MainModuleSize != 0)
                return;
            if (trace.ModuleBaseResolutionAttempted)
                return;
            trace.ModuleBaseResolutionAttempted = true;

            if (string.IsNullOrWhiteSpace(trace.TargetModulePath))
                return;

            try
            {
                if (!File.Exists(trace.TargetModulePath))
                    return;

                var pe = PeImage.Load(trace.TargetModulePath);
                if (TraceAddressResolver.TryDetectRuntimeImageBase(pe, trace, hintRowIndex, out ulong runtimeBase, out _))
                {
                    trace.MainModuleBase = runtimeBase;
                    trace.MainModuleSize = pe.ImageEnd > pe.ImageBase ? pe.ImageEnd - pe.ImageBase : 0;
                    trace.MainModuleName = Path.GetFileName(trace.TargetModulePath);
                }
            }
            catch
            {
                // Ignore PE load errors and gracefully fall back to raw virtual address
            }
        }

        public static bool TryExtractRegisterName(string? token, out string canonicalName)
        {
            canonicalName = "";
            if (string.IsNullOrWhiteSpace(token))
                return false;

            string cleaned = token.Trim().Trim(',', ':', ';', '[', ']', '(', ')', '+', '-', '*');
            if (SubRegToCanonical.TryGetValue(cleaned, out var found))
            {
                canonicalName = found;
                return true;
            }
            return false;
        }

        public static bool TryFormatRegisterValue(TraceRow? row, string? regName, out string formattedValue)
        {
            formattedValue = "";
            if (row?.Regs == null || string.IsNullOrWhiteSpace(regName))
                return false;

            if (!TryExtractRegisterName(regName, out string canonical))
                canonical = regName.Trim().ToLowerInvariant();

            if (!REGDUMP.RegNameToIndex.TryGetValue(canonical, out int idx))
                return false;
            if (idx < 0 || idx >= row.Regs.Count)
                return false;

            byte[] bytes = row.Regs[idx];
            if (bytes == null || bytes.Length == 0)
                return false;

            formattedValue = $"0x{HexUtils.ByteArrayToHexString(bytes, false)}";
            return true;
        }

        public static string FormatShortToastPreview(string prefix, string value, int maxLen = 40)
        {
            string combined = $"{prefix}{value}";
            if (combined.Length <= maxLen)
                return combined;
            return combined[..(maxLen - 1)] + "\u2026";
        }
    }
}
