using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using Gee.External.Capstone.X86;

namespace TraceViewer.Core.Analysis.Devirtualizer.Static
{
    public sealed class PeSectionInfo
    {
        public string Name { get; init; } = "";
        public uint VirtualAddress { get; init; }
        public uint VirtualSize { get; init; }
        public uint PointerToRawData { get; init; }
        public uint SizeOfRawData { get; init; }
        public uint Characteristics { get; init; }

        public bool IsExecutable => (Characteristics & 0x20000000u) != 0;
        public bool IsReadable => (Characteristics & 0x40000000u) != 0;
        public bool IsWritable => (Characteristics & 0x80000000u) != 0;

        public ulong SpanSize => Math.Max(VirtualSize, SizeOfRawData);
    }

    public sealed class CandidateFunction
    {
        public ulong Rva { get; init; }
        public ulong Va { get; init; }
        public ulong? EndRva { get; init; }
        public string TargetSection { get; init; } = "";
        public ulong StubTargetVa { get; init; }

        public override string ToString() =>
            string.IsNullOrEmpty(TargetSection)
                ? $"0x{Rva:X} (VA 0x{Va:X})"
                : $"0x{Rva:X} -> {TargetSection} (0x{StubTargetVa:X})";
    }

    public interface IStaticMemoryImage
    {
        string ModuleName { get; }
        string FilePath { get; }
        ulong ImageBase { get; }
        ulong ImageEnd { get; }
        ulong EntryPointRva { get; }

        bool TryReadBytes(ulong va, Span<byte> buffer);
        bool TryReadUInt8(ulong va, out byte value);
        bool TryReadUInt16(ulong va, out ushort value);
        bool TryReadUInt32(ulong va, out uint value);
        bool TryReadUInt64(ulong va, out ulong value);

        bool IsImmutableReadOnlyAddress(ulong va);
        bool IsWritableGlobalAddress(ulong va);
        bool IsExecutableAddress(ulong va);
        bool IsPrimaryCodeAddress(ulong va);
        bool IsSecondaryExecutableAddress(ulong va);
        bool TryGetFunctionBounds(ulong va, out ulong beginVa, out ulong endVa);
        bool IsNoReturnFunction(ulong va);
        bool TryResolveImportAddress(ulong va, out string? importName);
        string? TryResolveImportThunk(ulong va);
        string? DescribeAddress(ulong va);
        IReadOnlyList<CandidateFunction> FindCandidateVirtualizedFunctions();
    }

    /// <summary>
    /// Static PE64 binary loader supporting raw VA/RVA reads, section permission queries
    /// (treating non-writable PE sections as immutable VM bytecode/code memory), IAT import resolution,
    /// and automatic discovery of VMProtect/Themida virtualized function stubs.
    /// </summary>
    public sealed class PeImage : IStaticMemoryImage
    {
        public const ulong SyntheticImportBase = 0x00007FFE_0000_0000UL;
        private const ulong SyntheticImportStep = 0x10UL;

        private readonly byte[] _rawBytes;
        private readonly List<PeSectionInfo> _sections = [];
        private readonly Dictionary<ulong, string> _iatNames = new();
        private readonly Dictionary<ulong, string> _syntheticImportNames = new();
        private readonly Dictionary<ulong, byte> _iatOverlayBytes = new();
        private readonly List<(uint BeginRva, uint EndRva)> _pdataEntries = [];
        private readonly HashSet<ulong> _knownWrittenAddresses = [];
        private ulong _minIatSlotVa = ulong.MaxValue;
        private ulong _maxIatSlotEnd;

        public string ModuleName { get; }
        public string FilePath { get; }
        public ulong ImageBase { get; }
        public ulong ImageEnd { get; }
        public ulong EntryPointRva { get; }
        public uint SizeOfImage { get; }
        public IReadOnlyList<PeSectionInfo> Sections => _sections;
        public IReadOnlyDictionary<ulong, string> ImportAddressNames => _iatNames;
        public PeSectionInfo? PrimaryCodeSection =>
            _sections.FirstOrDefault(s => string.Equals(s.Name, ".text", StringComparison.OrdinalIgnoreCase))
            ?? _sections.FirstOrDefault(s => s.IsExecutable);

        private PeImage(
            string filePath,
            byte[] rawBytes,
            ulong imageBase,
            uint sizeOfImage,
            ulong entryPointRva,
            List<PeSectionInfo> sections)
        {
            FilePath = filePath;
            ModuleName = Path.GetFileName(filePath);
            _rawBytes = rawBytes;
            ImageBase = imageBase;
            SizeOfImage = sizeOfImage;
            ImageEnd = imageBase + sizeOfImage;
            EntryPointRva = entryPointRva;
            _sections = sections;

            ParseExceptionDirectory();
            ParseImportDirectory();
        }

        public static PeImage Load(string filePath)
        {
            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
                throw new FileNotFoundException($"PE64 file not found: {filePath}", filePath);

            byte[] data = File.ReadAllBytes(filePath);
            if (data.Length < 0x100 || data[0] != (byte)'M' || data[1] != (byte)'Z')
                throw new InvalidDataException($"Not a valid PE file (missing MZ header): {filePath}");

            int eLfanew = BitConverter.ToInt32(data, 0x3C);
            if (eLfanew < 0 || eLfanew + 0x18 > data.Length ||
                data[eLfanew] != (byte)'P' || data[eLfanew + 1] != (byte)'E' ||
                data[eLfanew + 2] != 0 || data[eLfanew + 3] != 0)
            {
                throw new InvalidDataException($"Invalid PE signature in {filePath}");
            }

            ushort machine = BitConverter.ToUInt16(data, eLfanew + 4);
            ushort numSections = BitConverter.ToUInt16(data, eLfanew + 6);
            ushort optHeaderSize = BitConverter.ToUInt16(data, eLfanew + 20);
            int optOffset = eLfanew + 24;

            if (optOffset + optHeaderSize > data.Length)
                throw new InvalidDataException($"Corrupt optional header in {filePath}");

            ushort optMagic = BitConverter.ToUInt16(data, optOffset);
            if (optMagic != 0x20B || machine != 0x8664)
                throw new NotSupportedException($"Only PE64 (x86-64) binaries are supported (machine=0x{machine:X}, magic=0x{optMagic:X}).");

            uint entryPointRva = BitConverter.ToUInt32(data, optOffset + 16);
            ulong imageBase = BitConverter.ToUInt64(data, optOffset + 24);
            uint sizeOfImage = BitConverter.ToUInt32(data, optOffset + 56);

            var sections = new List<PeSectionInfo>(numSections);
            int secOffset = optOffset + optHeaderSize;
            for (int i = 0; i < numSections; i++)
            {
                int off = secOffset + i * 40;
                if (off + 40 > data.Length) break;

                string name = Encoding.Latin1.GetString(data, off, 8).TrimEnd('\0');
                uint virtSize = BitConverter.ToUInt32(data, off + 8);
                uint virtAddr = BitConverter.ToUInt32(data, off + 12);
                uint rawSize = BitConverter.ToUInt32(data, off + 16);
                uint rawPtr = BitConverter.ToUInt32(data, off + 20);
                uint chars = BitConverter.ToUInt32(data, off + 36);

                sections.Add(new PeSectionInfo
                {
                    Name = name,
                    VirtualAddress = virtAddr,
                    VirtualSize = virtSize,
                    PointerToRawData = rawPtr,
                    SizeOfRawData = rawSize,
                    Characteristics = chars
                });
            }

            return new PeImage(filePath, data, imageBase, sizeOfImage, entryPointRva, sections);
        }

        public PeSectionInfo? FindSectionForVa(ulong va)
        {
            if (va < ImageBase || va >= ImageEnd)
                return null;
            ulong rva = va - ImageBase;
            foreach (var s in _sections)
            {
                if (rva >= s.VirtualAddress && rva < s.VirtualAddress + s.SpanSize)
                    return s;
            }
            return null;
        }

        public bool TryFindPdataFunction(ulong rva, out uint beginRva, out uint endRva)
        {
            foreach (var (begin, end) in _pdataEntries)
            {
                if (rva >= begin && rva < end)
                {
                    beginRva = begin;
                    endRva = end;
                    return true;
                }
            }
            beginRva = 0;
            endRva = 0;
            return false;
        }

        private bool TryRvaToRawOffset(ulong rva, out int rawOffset, out uint remainingInRawSection)
        {
            foreach (var s in _sections)
            {
                if (rva >= s.VirtualAddress && rva < s.VirtualAddress + s.SpanSize)
                {
                    ulong delta = rva - s.VirtualAddress;
                    if (delta < s.SizeOfRawData && s.PointerToRawData + delta < (ulong)_rawBytes.Length)
                    {
                        rawOffset = (int)(s.PointerToRawData + delta);
                        remainingInRawSection = (uint)Math.Min(
                            s.SizeOfRawData - delta,
                            (ulong)_rawBytes.Length - (ulong)rawOffset);
                        return true;
                    }
                    // Virtual zero-filled tail (e.g. .bss)
                    rawOffset = -1;
                    remainingInRawSection = (uint)(s.SpanSize - delta);
                    return true;
                }
            }

            rawOffset = -1;
            remainingInRawSection = 0;
            return false;
        }

        public bool TryReadBytes(ulong va, Span<byte> buffer)
        {
            if (va < ImageBase || va >= ImageEnd)
                return false;
            ulong rva = va - ImageBase;
            if (!TryRvaToRawOffset(rva, out int rawOffset, out uint rem))
                return false;

            if (rawOffset < 0)
            {
                int fill = (int)Math.Min((uint)buffer.Length, rem);
                buffer[..fill].Clear();
                return fill == buffer.Length;
            }

            int avail = (int)Math.Min((uint)buffer.Length, rem);
            _rawBytes.AsSpan(rawOffset, avail).CopyTo(buffer);
            if (avail < buffer.Length)
                buffer[avail..].Clear();

            if (_iatOverlayBytes.Count > 0 && va < _maxIatSlotEnd && va + (ulong)buffer.Length > _minIatSlotVa)
            {
                for (int i = 0; i < buffer.Length; i++)
                {
                    if (_iatOverlayBytes.TryGetValue(va + (ulong)i, out byte patched))
                        buffer[i] = patched;
                }
            }

            return avail > 0;
        }

        public bool TryReadUInt8(ulong va, out byte value)
        {
            Span<byte> buf = stackalloc byte[1];
            if (!TryReadBytes(va, buf)) { value = 0; return false; }
            value = buf[0];
            return true;
        }

        public bool TryReadUInt16(ulong va, out ushort value)
        {
            Span<byte> buf = stackalloc byte[2];
            if (!TryReadBytes(va, buf)) { value = 0; return false; }
            value = BitConverter.ToUInt16(buf);
            return true;
        }

        public bool TryReadUInt32(ulong va, out uint value)
        {
            Span<byte> buf = stackalloc byte[4];
            if (!TryReadBytes(va, buf)) { value = 0; return false; }
            value = BitConverter.ToUInt32(buf);
            return true;
        }

        public bool TryReadUInt64(ulong va, out ulong value)
        {
            Span<byte> buf = stackalloc byte[8];
            if (!TryReadBytes(va, buf)) { value = 0; return false; }
            value = BitConverter.ToUInt64(buf);
            return true;
        }

        public bool IsImmutableReadOnlyAddress(ulong va)
        {
            if (_knownWrittenAddresses.Contains(va))
                return false;
            var sec = FindSectionForVa(va);
            if (sec == null)
                return false;
            // All non-writable PE sections (.text, .rdata, .pdata, .crp, .vmp0, .|ZF, etc.) are immutable.
            // Note: VMProtect stores encrypted bytecode across .crp/.vmp AND .pdata/.rdata!
            if (!sec.IsWritable)
                return true;
            return false;
        }

        public bool IsWritableGlobalAddress(ulong va)
        {
            var sec = FindSectionForVa(va);
            if (sec == null)
                return false;
            return sec.IsWritable && !sec.IsExecutable;
        }

        public bool IsExecutableAddress(ulong va)
        {
            var sec = FindSectionForVa(va);
            return sec != null && sec.IsExecutable;
        }

        public bool IsPrimaryCodeAddress(ulong va)
        {
            var sec = FindSectionForVa(va);
            return sec != null && sec == PrimaryCodeSection;
        }

        public bool IsSecondaryExecutableAddress(ulong va)
        {
            var sec = FindSectionForVa(va);
            var primary = PrimaryCodeSection;
            return sec != null && sec.IsExecutable && primary != null && sec != primary;
        }

        public bool TryGetFunctionBounds(ulong va, out ulong beginVa, out ulong endVa)
        {
            beginVa = 0;
            endVa = 0;
            if (va < ImageBase || va >= ImageEnd)
                return false;

            if (TryFindPdataFunction(va - ImageBase, out uint b, out uint e))
            {
                beginVa = ImageBase + b;
                endVa = ImageBase + e;
                return true;
            }
            return false;
        }

        public bool IsNoReturnFunction(ulong va)
        {
            if (!TryGetFunctionBounds(va, out ulong wBeg, out ulong wEnd) ||
                va != wBeg || wEnd - wBeg > 0x200)
            {
                return false;
            }

            using var dec = new X86InstructionCache();
            Span<byte> buf = stackalloc byte[16];
            ulong cur = wBeg;
            string lastMnem = "";
            for (int step = 0; step < 96 && cur < wEnd; step++)
            {
                if (!TryReadBytes(cur, buf))
                    return false;
                var insn = dec.DecodeBytesNoCache(cur, buf);
                if (insn.ByteLength <= 0)
                    return false;

                lastMnem = insn.Mnemonic;
                if (lastMnem is "ret" or "retn" or "retf")
                    return false;
                if ((lastMnem.StartsWith('j') || lastMnem == "call") &&
                    insn.Operands.Length > 0 && insn.Operands[0].Type == X86OperandType.Immediate &&
                    IsSecondaryExecutableAddress(unchecked((ulong)insn.Operands[0].Immediate)))
                {
                    return false;
                }
                if (lastMnem is "int3" or "ud2")
                    return true;

                cur += (ulong)insn.ByteLength;
            }

            // Also check immediate post-end byte for MSVC `call throw; int3` right at wEnd
            if (lastMnem == "call" && TryReadUInt8(wEnd, out byte postByte) && postByte == 0xCC)
                return true;

            return false;
        }

        public bool TryResolveImportAddress(ulong va, out string? importName)
        {
            return _syntheticImportNames.TryGetValue(va, out importName);
        }

        public string? TryResolveImportThunk(ulong va)
        {
            if (_syntheticImportNames.TryGetValue(va, out string? synth))
                return synth;

            Span<byte> buf = stackalloc byte[7];
            if (!TryReadBytes(va, buf[..6]))
                return null;

            if (buf[0] == 0xFF && buf[1] == 0x25)
            {
                ulong slotVa = unchecked(va + 6 + (ulong)(long)BitConverter.ToInt32(buf[2..6]));
                if (_iatNames.TryGetValue(slotVa, out string? name))
                    return name;
            }
            else if (TryReadBytes(va, buf) && buf[0] == 0x48 && buf[1] == 0xFF && buf[2] == 0x25)
            {
                ulong slotVa = unchecked(va + 7 + (ulong)(long)BitConverter.ToInt32(buf[3..7]));
                if (_iatNames.TryGetValue(slotVa, out string? name))
                    return name;
            }

            return null;
        }

        public string? DescribeAddress(ulong va)
        {
            if (_syntheticImportNames.TryGetValue(va, out string? synth))
                return synth;
            if (_iatNames.TryGetValue(va, out string? iat))
                return iat;
            var sec = FindSectionForVa(va);
            if (sec == null)
                return null;
            return $"{sec.Name}+0x{(va - ImageBase - sec.VirtualAddress):X}";
        }

        public IReadOnlyList<CandidateFunction> FindCandidateVirtualizedFunctions()
        {
            var results = new List<CandidateFunction>();
            var textSec = _sections.FirstOrDefault(s => string.Equals(s.Name, ".text", StringComparison.OrdinalIgnoreCase))
                ?? _sections.FirstOrDefault(s => s.IsExecutable);
            if (textSec == null)
                return results;

            var probes = new List<(uint BeginRva, uint? EndRva)>();
            var seenRvas = new HashSet<uint>();
            if (seenRvas.Add(textSec.VirtualAddress))
                probes.Add((textSec.VirtualAddress, null));

            foreach (var (begin, end) in _pdataEntries)
            {
                if (begin >= textSec.VirtualAddress && begin < textSec.VirtualAddress + textSec.SpanSize && seenRvas.Add(begin))
                    probes.Add((begin, end));
            }

            using var decoder = new X86InstructionCache();
            Span<byte> buf = stackalloc byte[16];

            foreach (var (beginRva, endRva) in probes)
            {
                ulong curVa = ImageBase + beginRva;
                ulong maxVa = endRva.HasValue
                    ? ImageBase + Math.Min(endRva.Value, beginRva + 0x120u)
                    : curVa + 0x100u;

                for (int step = 0; step < 48 && curVa < maxVa; step++)
                {
                    if (!TryReadBytes(curVa, buf))
                        break;
                    var insn = decoder.DecodeBytesNoCache(curVa, buf);
                    if (insn.ByteLength <= 0)
                        break;

                    if ((insn.Mnemonic.StartsWith('j') || insn.Mnemonic == "call") && insn.Operands.Length > 0 &&
                        insn.Operands[0].Type == X86OperandType.Immediate)
                    {
                        ulong target = unchecked((ulong)insn.Operands[0].Immediate);
                        var targetSec = FindSectionForVa(target);
                        if (targetSec != null && targetSec != textSec && targetSec.IsExecutable)
                        {
                            results.Add(new CandidateFunction
                            {
                                Rva = beginRva,
                                Va = ImageBase + beginRva,
                                EndRva = endRva,
                                TargetSection = targetSec.Name,
                                StubTargetVa = target
                            });
                            break;
                        }
                    }

                    if (insn.Mnemonic is "ret" or "retn" or "int3")
                        break;

                    curVa += (ulong)insn.ByteLength;
                }
            }

            return results.OrderBy(c => c.Rva).ToList();
        }

        private void ParseExceptionDirectory()
        {
            int eLfanew = BitConverter.ToInt32(_rawBytes, 0x3C);
            int optOffset = eLfanew + 24;
            int numDir = BitConverter.ToInt32(_rawBytes, optOffset + 108);
            if (numDir <= 3) return;
            uint pdataRva = BitConverter.ToUInt32(_rawBytes, optOffset + 112 + 3 * 8);
            uint pdataSize = BitConverter.ToUInt32(_rawBytes, optOffset + 112 + 3 * 8 + 4);
            if (pdataRva == 0 || pdataSize < 12) return;

            ulong va = ImageBase + pdataRva;
            int count = (int)Math.Min(pdataSize / 12, 100_000u);
            for (int i = 0; i < count; i++)
            {
                if (!TryReadUInt32(va + (ulong)(i * 12), out uint begin) ||
                    !TryReadUInt32(va + (ulong)(i * 12 + 4), out uint end))
                    break;
                if (begin == 0) break;
                _pdataEntries.Add((begin, end));
            }
        }

        private void ParseImportDirectory()
        {
            int eLfanew = BitConverter.ToInt32(_rawBytes, 0x3C);
            int optOffset = eLfanew + 24;
            int numDir = BitConverter.ToInt32(_rawBytes, optOffset + 108);
            if (numDir <= 1) return;
            uint impRva = BitConverter.ToUInt32(_rawBytes, optOffset + 112 + 1 * 8);
            uint impSize = BitConverter.ToUInt32(_rawBytes, optOffset + 112 + 1 * 8 + 4);
            if (impRva == 0 || impSize < 20) return;

            ulong descVa = ImageBase + impRva;
            for (int i = 0; i < 4096; i++)
            {
                ulong cur = descVa + (ulong)(i * 20);
                if (!TryReadUInt32(cur, out uint oftRva) ||
                    !TryReadUInt32(cur + 12, out uint nameRva) ||
                    !TryReadUInt32(cur + 16, out uint ftRva))
                    break;
                if (nameRva == 0 && ftRva == 0)
                    break;

                string dll = ReadCString(ImageBase + nameRva);
                uint lookupRva = oftRva != 0 ? oftRva : ftRva;
                if (lookupRva == 0 || ftRva == 0) continue;

                for (int j = 0; j < 8192; j++)
                {
                    if (!TryReadUInt64(ImageBase + lookupRva + (ulong)(j * 8), out ulong thunk) || thunk == 0)
                        break;

                    ulong iatSlotVa = ImageBase + ftRva + (ulong)(j * 8);
                    if ((thunk & 0x80000000_00000000UL) != 0)
                    {
                        RegisterImportSlot(iatSlotVa, $"{dll}!#{thunk & 0xFFFF}");
                    }
                    else
                    {
                        string fn = ReadCString(ImageBase + (thunk & 0x7FFFFFFFUL) + 2);
                        if (!string.IsNullOrEmpty(fn))
                            RegisterImportSlot(iatSlotVa, $"{dll}!{fn}");
                    }
                }
            }
        }

        private void RegisterImportSlot(ulong iatSlotVa, string fullName)
        {
            _iatNames[iatSlotVa] = fullName;
            ulong synthVa = SyntheticImportBase + (ulong)_syntheticImportNames.Count * SyntheticImportStep;
            _syntheticImportNames[synthVa] = fullName;

            for (int b = 0; b < 8; b++)
                _iatOverlayBytes[iatSlotVa + (ulong)b] = (byte)((synthVa >> (b * 8)) & 0xFF);

            if (iatSlotVa < _minIatSlotVa)
                _minIatSlotVa = iatSlotVa;
            if (iatSlotVa + 8 > _maxIatSlotEnd)
                _maxIatSlotEnd = iatSlotVa + 8;
        }

        private string ReadCString(ulong va, int maxLen = 128)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < maxLen; i++)
            {
                if (!TryReadUInt8(va + (ulong)i, out byte b) || b == 0)
                    break;
                sb.Append((char)b);
            }
            return sb.ToString();
        }
    }

    /// <summary>
    /// Sparse memory image reconstructed from an x64dbg trace when no PE file is available on disk.
    /// </summary>
    public sealed class TraceBackedMemoryImage : IStaticMemoryImage
    {
        private readonly Dictionary<ulong, byte> _codeAndReadOnlyBytes = new();
        private readonly HashSet<ulong> _writtenAddrs = [];

        public string ModuleName { get; }
        public string FilePath { get; }
        public ulong ImageBase { get; }
        public ulong ImageEnd { get; }
        public ulong EntryPointRva { get; }

        public TraceBackedMemoryImage(TraceData traceData)
        {
            FilePath = traceData.TargetModulePath;
            ModuleName = !string.IsNullOrWhiteSpace(traceData.TargetModulePath)
                ? Path.GetFileName(traceData.TargetModulePath)
                : Path.GetFileName(traceData.Filename);

            var rows = traceData.Trace;
            if (rows == null || rows.Count == 0)
                return;

            var (spanStart, spanEnd) = SymbolicTraceLifter.FindLongestContiguousSpan(rows);
            ulong minIp = ulong.MaxValue, maxIp = 0;
            ulong initRsp = X86InstructionCache.GetReg64(rows[spanStart], 4);

            for (int i = spanStart; i <= spanEnd && i < rows.Count; i++)
            {
                var row = rows[i];
                if (row.Ip < minIp) minIp = row.Ip;
                if (row.Ip > maxIp) maxIp = row.Ip;

                if (!string.IsNullOrEmpty(row.Opcodes))
                {
                    byte[] op = Convert.FromHexString(row.Opcodes.Trim());
                    for (int k = 0; k < op.Length; k++)
                        _codeAndReadOnlyBytes[row.Ip + (ulong)k] = op[k];
                }

                ulong curRsp = X86InstructionCache.GetReg64(row, 4);
                foreach (var m in row.Mem)
                {
                    bool nearStack = Math.Abs(unchecked((long)(m.Address - initRsp))) < 0x100000 ||
                                     Math.Abs(unchecked((long)(m.Address - curRsp))) < 0x100000;
                    if (nearStack) continue;

                    if (m.IsWrite)
                    {
                        for (int b = 0; b < 8; b++)
                            _writtenAddrs.Add(m.Address + (ulong)b);
                    }
                    else
                    {
                        int sz = m.size > 0 ? Math.Min(8, m.size) : 8;
                        for (int b = 0; b < sz; b++)
                        {
                            ulong addr = m.Address + (ulong)b;
                            if (!_writtenAddrs.Contains(addr))
                                _codeAndReadOnlyBytes.TryAdd(addr, (byte)((m.Value >> (b * 8)) & 0xFF));
                        }
                    }
                }
            }

            ImageBase = minIp == ulong.MaxValue ? 0 : (minIp & ~0xFFFFUL);
            ImageEnd = maxIp + 0x10000;
            EntryPointRva = rows[spanStart].Ip - ImageBase;
        }

        public bool TryReadBytes(ulong va, Span<byte> buffer)
        {
            for (int i = 0; i < buffer.Length; i++)
            {
                if (!_codeAndReadOnlyBytes.TryGetValue(va + (ulong)i, out byte b))
                    return i > 0;
                buffer[i] = b;
            }
            return true;
        }

        public bool TryReadUInt8(ulong va, out byte value)
        {
            return _codeAndReadOnlyBytes.TryGetValue(va, out value);
        }

        public bool TryReadUInt16(ulong va, out ushort value)
        {
            Span<byte> buf = stackalloc byte[2];
            for (int i = 0; i < 2; i++)
                if (!_codeAndReadOnlyBytes.TryGetValue(va + (ulong)i, out buf[i])) { value = 0; return false; }
            value = BitConverter.ToUInt16(buf);
            return true;
        }

        public bool TryReadUInt32(ulong va, out uint value)
        {
            Span<byte> buf = stackalloc byte[4];
            for (int i = 0; i < 4; i++)
                if (!_codeAndReadOnlyBytes.TryGetValue(va + (ulong)i, out buf[i])) { value = 0; return false; }
            value = BitConverter.ToUInt32(buf);
            return true;
        }

        public bool TryReadUInt64(ulong va, out ulong value)
        {
            Span<byte> buf = stackalloc byte[8];
            for (int i = 0; i < 8; i++)
                if (!_codeAndReadOnlyBytes.TryGetValue(va + (ulong)i, out buf[i])) { value = 0; return false; }
            value = BitConverter.ToUInt64(buf);
            return true;
        }

        public bool IsImmutableReadOnlyAddress(ulong va) =>
            !_writtenAddrs.Contains(va) && _codeAndReadOnlyBytes.ContainsKey(va);

        public bool IsWritableGlobalAddress(ulong va) => _writtenAddrs.Contains(va);

        public bool IsExecutableAddress(ulong va) => _codeAndReadOnlyBytes.ContainsKey(va);

        public bool IsPrimaryCodeAddress(ulong va) => _codeAndReadOnlyBytes.ContainsKey(va);

        public bool IsSecondaryExecutableAddress(ulong va) => false;

        public bool TryGetFunctionBounds(ulong va, out ulong beginVa, out ulong endVa)
        {
            beginVa = 0;
            endVa = 0;
            return false;
        }

        public bool IsNoReturnFunction(ulong va) => false;

        public bool TryResolveImportAddress(ulong va, out string? importName)
        {
            importName = null;
            return false;
        }

        public string? TryResolveImportThunk(ulong va) => null;

        public string? DescribeAddress(ulong va) => $"0x{va:X}";

        public IReadOnlyList<CandidateFunction> FindCandidateVirtualizedFunctions() => [];
    }
}
