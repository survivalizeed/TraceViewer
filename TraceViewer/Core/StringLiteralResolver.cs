using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using TraceViewer.Core.Analysis;
using TraceViewer.Core.Analysis.Devirtualizer.Static;

namespace TraceViewer.Core
{
    /// <summary>
    /// Represents a resolved ASCII or UTF-16LE string literal associated with a trace row.
    /// </summary>
    public sealed record ResolvedString(
        string Text,
        string Encoding,
        string Source,
        ulong? Address = null)
    {
        public string DisplayText => $"\"{StringLiteralResolver.EscapeForDisplay(Text)}\"";

        public string TooltipText
        {
            get
            {
                string header = Address.HasValue
                    ? $"{Encoding} · {Source} · 0x{Address.Value:X}"
                    : $"{Encoding} · {Source}";
                return $"{header}\n{Text}";
            }
        }
    }

    /// <summary>
    /// Optional memory reader backing pointer-based string resolution (PE image, dump file, or live x64dbg).
    /// </summary>
    public interface IStringMemoryReader
    {
        bool TryReadBytes(ulong address, int maxLength, out byte[] data, out string sourceLabel);
    }

    /// <summary>
    /// Step-aware memory reader backed by execution trace history (stack and heap at a specific row step).
    /// </summary>
    public interface IStepStringMemoryReader
    {
        bool TryReadBytesAt(int stepIndex, ulong address, int maxLength, out byte[] data, out string sourceLabel);
    }

    /// <summary>
    /// Adapts a <see cref="TraceMemoryState"/> to <see cref="IStepStringMemoryReader"/> so stack-built
    /// and heap strings resolve offline accurately at each instruction step.
    /// </summary>
    public sealed class TraceMemoryStringReader : IStepStringMemoryReader
    {
        private readonly TraceMemoryState _memoryState;

        public TraceMemoryStringReader(TraceMemoryState memoryState)
        {
            _memoryState = memoryState ?? throw new ArgumentNullException(nameof(memoryState));
        }

        public bool TryReadBytesAt(int stepIndex, ulong address, int maxLength, out byte[] data, out string sourceLabel)
        {
            data = [];
            sourceLabel = "";
            if (stepIndex < 0 || maxLength <= 0)
                return false;

            if (!_memoryState.HasMemory(stack: true) && !_memoryState.HasMemory(stack: false) &&
                _memoryState.InitialStack.Count == 0 && _memoryState.InitialHeap.Count == 0)
            {
                return false;
            }

            Span<byte> buf = maxLength <= 256 ? stackalloc byte[maxLength] : new byte[maxLength];
            int count = _memoryState.ReadContiguousBytesAt(stepIndex, address, buf, out bool isStack);
            if (count <= 0)
                return false;

            data = buf[..count].ToArray();
            sourceLabel = isStack ? "stack" : "heap";
            return true;
        }
    }

    /// <summary>
    /// Adapts a loaded <see cref="PeImage"/> to <see cref="IStringMemoryReader"/>.
    /// </summary>
    public sealed class PeStringMemoryReader : IStringMemoryReader
    {
        private readonly PeImage _image;

        public PeStringMemoryReader(PeImage image)
        {
            _image = image ?? throw new ArgumentNullException(nameof(image));
        }

        public bool TryReadBytes(ulong address, int maxLength, out byte[] data, out string sourceLabel)
        {
            data = [];
            sourceLabel = "PE";
            if (maxLength <= 0 || address < _image.ImageBase || address >= _image.ImageEnd)
                return false;

            int avail = (int)Math.Min((ulong)maxLength, _image.ImageEnd - address);
            if (avail <= 0)
                return false;

            byte[] buf = new byte[avail];
            if (!_image.TryReadBytes(address, buf))
                return false;

            data = buf;
            foreach (var sec in _image.Sections)
            {
                ulong start = _image.ImageBase + sec.VirtualAddress;
                ulong end = start + sec.SpanSize;
                if (address >= start && address < end)
                {
                    sourceLabel = string.IsNullOrEmpty(sec.Name) ? "PE" : $"PE {sec.Name}";
                    break;
                }
            }
            return true;
        }
    }

    /// <summary>
    /// Chains multiple <see cref="IStringMemoryReader"/> sources in priority order.
    /// </summary>
    public sealed class CompositeStringMemoryReader : IStringMemoryReader
    {
        private readonly IReadOnlyList<IStringMemoryReader> _readers;

        public CompositeStringMemoryReader(IReadOnlyList<IStringMemoryReader> readers)
        {
            _readers = readers ?? [];
        }

        public bool TryReadBytes(ulong address, int maxLength, out byte[] data, out string sourceLabel)
        {
            for (int i = 0; i < _readers.Count; i++)
            {
                if (_readers[i].TryReadBytes(address, maxLength, out data, out sourceLabel) && data.Length > 0)
                    return true;
            }
            data = [];
            sourceLabel = "";
            return false;
        }
    }

    /// <summary>
    /// Resolves likely ASCII and UTF-16LE string literals from trace rows (memory accesses,
    /// disassembly immediates, register changes) and optional PE/dump/live memory readers.
    /// </summary>
    public sealed class StringLiteralResolver
    {
        public const int DefaultMinLength = 4;
        public const int DefaultMaxPreviewLength = 80;
        public const int DefaultMaxScanLength = 192;

        private const ulong MinUserAddress = 0x10000UL;
        private const ulong MaxUserAddress = 0x00007FFFFFFFFFFFUL;

        public int MinLength { get; set; } = DefaultMinLength;
        public int MaxPreviewLength { get; set; } = DefaultMaxPreviewLength;
        public int MaxScanLength { get; set; } = DefaultMaxScanLength;

        private readonly ConcurrentDictionary<int, ResolvedString?> _rowCache = new();
        private readonly ConcurrentDictionary<ulong, ResolvedString?> _addressCache = new();
        private readonly ConcurrentDictionary<ulong, byte> _liveNegativeCache = new();

        public void Clear()
        {
            _rowCache.Clear();
            _addressCache.Clear();
            _liveNegativeCache.Clear();
        }

        public void InvalidateRow(int rowId)
        {
            _rowCache.TryRemove(rowId, out _);
        }

        public bool TryGetCachedAddress(ulong address, out ResolvedString? resolved)
        {
            return _addressCache.TryGetValue(address, out resolved);
        }

        public void CacheAddressResult(ulong address, ResolvedString? resolved)
        {
            _addressCache[address] = resolved;
            if (resolved == null)
                _liveNegativeCache[address] = 1;
            else
                _liveNegativeCache.TryRemove(address, out _);
        }

        public bool IsKnownNegative(ulong address) => _liveNegativeCache.ContainsKey(address);

        public ResolvedString? ResolveRow(TraceRow? row, IStringMemoryReader? memoryReader = null, IStepStringMemoryReader? stepMemoryReader = null)
        {
            if (row == null)
                return null;

            if (_rowCache.TryGetValue(row.Id, out var cached))
                return cached;

            var resolved = ResolveRowUncached(row, memoryReader, stepMemoryReader);
            _rowCache[row.Id] = resolved;
            return resolved;
        }

        public ResolvedString? ResolveRowUncached(TraceRow row, IStringMemoryReader? memoryReader = null, IStepStringMemoryReader? stepMemoryReader = null)
        {
            if (row == null)
                return null;

            int minLen = Math.Max(2, MinLength);

            // 1. Trace memory accesses: prefer full contiguous stack/heap string at mem.Address,
            //    then inline bytes, then pointer dereference via step/PE/dump reader.
            var memList = row.Mem;
            if (memList != null && memList.Count > 0)
            {
                for (int i = 0; i < memList.Count; i++)
                {
                    var mem = memList[i];
                    if (mem == null) continue;

                    if (mem.size == 8 && IsPlausiblePointer(mem.Value) &&
                        TryResolvePointer(row.Id, mem.Value, memoryReader, stepMemoryReader, out var ptrHit) && ptrHit != null)
                    {
                        return ptrHit;
                    }

                    if (IsPlausiblePointer(mem.Address) &&
                        TryResolveStepAddress(row.Id, mem.Address, stepMemoryReader, out var memStackHit) && memStackHit != null)
                    {
                        return memStackHit;
                    }

                    int byteSize = mem.size > 0 ? Math.Min(mem.size, 8) : 8;
                    if (byteSize >= minLen && TryDecodeInlineValue(mem.Value, byteSize, minLen, out string inlineMem, out string inlineEnc))
                    {
                        return new ResolvedString(Truncate(inlineMem), inlineEnc, "mem");
                    }

                    if (memoryReader != null && IsPlausiblePointer(mem.Address) &&
                        TryResolveAddress(mem.Address, memoryReader, out var addrHit) && addrHit != null)
                    {
                        return addrHit;
                    }
                }
            }

            // 2. Disassembly hex immediates: inline bytes first, then pointer dereference.
            string disasm = row.Disasm;
            if (!string.IsNullOrEmpty(disasm))
            {
                if (TryExtractImmediateValues(disasm, out var immediates))
                {
                    for (int i = 0; i < immediates.Count; i++)
                    {
                        ulong imm = immediates[i];
                        if (TryDecodeInlineValue(imm, 8, minLen, out string immStr, out string immEnc))
                        {
                            return new ResolvedString(Truncate(immStr), immEnc, "imm");
                        }

                        if (IsPlausiblePointer(imm) &&
                            TryResolvePointer(row.Id, imm, memoryReader, stepMemoryReader, out var immPtrHit) && immPtrHit != null)
                        {
                            return immPtrHit;
                        }
                    }
                }
            }

            // 3. Register changes (contains post-instruction effective addresses like `lea rcx, [rsp+0x20]` / `lea rcx, [rip+disp]`).
            var regChanges = row.Regchanges;
            if (regChanges != null && regChanges.Count >= 6)
            {
                for (int i = 0; i + 5 < regChanges.Count; i += 6)
                {
                    string newValStr = regChanges[i + 4];
                    if (!TryParseHexUInt64(newValStr, out ulong newVal))
                        continue;

                    if (IsPlausiblePointer(newVal) &&
                        TryResolvePointer(row.Id, newVal, memoryReader, stepMemoryReader, out var regPtrHit) && regPtrHit != null)
                    {
                        return regPtrHit;
                    }

                    if (TryDecodeInlineValue(newVal, 8, minLen, out string regStr, out string regEnc))
                    {
                        return new ResolvedString(Truncate(regStr), regEnc, "reg");
                    }
                }
            }

            return null;
        }

        private bool TryResolvePointer(
            int stepIndex,
            ulong address,
            IStringMemoryReader? memoryReader,
            IStepStringMemoryReader? stepMemoryReader,
            out ResolvedString? resolved)
        {
            if (TryResolveStepAddress(stepIndex, address, stepMemoryReader, out resolved) && resolved != null)
                return true;

            return TryResolveAddress(address, memoryReader, out resolved);
        }

        private bool TryResolveStepAddress(
            int stepIndex,
            ulong address,
            IStepStringMemoryReader? stepMemoryReader,
            out ResolvedString? resolved)
        {
            resolved = null;
            if (stepMemoryReader == null || !IsPlausiblePointer(address))
                return false;

            if (!stepMemoryReader.TryReadBytesAt(stepIndex, address, MaxScanLength, out byte[] data, out string sourceLabel) || data.Length < 2)
                return false;

            resolved = DecodeBuffer(data, MinLength, sourceLabel, address);
            return resolved != null;
        }

        public bool TryResolveAddress(ulong address, IStringMemoryReader? memoryReader, out ResolvedString? resolved)
        {
            resolved = null;
            if (memoryReader == null || !IsPlausiblePointer(address))
                return false;

            if (_addressCache.TryGetValue(address, out var cached))
            {
                resolved = cached;
                return cached != null;
            }

            if (!memoryReader.TryReadBytes(address, MaxScanLength, out byte[] data, out string sourceLabel) || data.Length < 2)
                return false;

            resolved = DecodeBuffer(data, MinLength, sourceLabel, address);
            _addressCache[address] = resolved;
            return resolved != null;
        }

        public ResolvedString? DecodeBuffer(ReadOnlySpan<byte> data, int minLength, string sourceLabel, ulong? address = null)
        {
            int minLen = Math.Max(2, minLength);

            // Check UTF-16LE first when the second byte is 0x00 (common on Windows APIs) to avoid
            // misclassifying a 1-char prefix as ASCII.
            if (data.Length >= minLen * 2 && data[1] == 0 && IsPrintableAsciiByte(data[0]))
            {
                if (TryDecodeUtf16Le(data, minLen, out string utf16))
                    return new ResolvedString(Truncate(utf16), "UTF-16LE", sourceLabel, address);
            }

            if (TryDecodeAscii(data, minLen, out string ascii))
                return new ResolvedString(Truncate(ascii), "ASCII", sourceLabel, address);

            if (TryDecodeUtf16Le(data, minLen, out string utf16Fallback))
                return new ResolvedString(Truncate(utf16Fallback), "UTF-16LE", sourceLabel, address);

            return null;
        }

        /// <summary>
        /// Extracts plausible pointer addresses from a row for asynchronous live x64dbg resolution.
        /// </summary>
        public List<ulong> ExtractCandidatePointers(TraceRow row)
        {
            var result = new List<ulong>(4);
            if (row == null)
                return result;

            var memList = row.Mem;
            if (memList != null)
            {
                for (int i = 0; i < memList.Count; i++)
                {
                    var m = memList[i];
                    if (m == null) continue;
                    if (m.size == 8 && IsPlausiblePointer(m.Value))
                        AddUnique(result, m.Value);
                    if (IsPlausiblePointer(m.Address))
                        AddUnique(result, m.Address);
                }
            }

            if (!string.IsNullOrEmpty(row.Disasm) && TryExtractImmediateValues(row.Disasm, out var immediates))
            {
                for (int i = 0; i < immediates.Count; i++)
                {
                    if (IsPlausiblePointer(immediates[i]))
                        AddUnique(result, immediates[i]);
                }
            }

            var regChanges = row.Regchanges;
            if (regChanges != null && regChanges.Count >= 6)
            {
                for (int i = 0; i + 5 < regChanges.Count; i += 6)
                {
                    if (TryParseHexUInt64(regChanges[i + 4], out ulong val) && IsPlausiblePointer(val))
                        AddUnique(result, val);
                }
            }

            return result;
        }

        public static bool IsPlausiblePointer(ulong value)
        {
            return value >= MinUserAddress && value <= MaxUserAddress;
        }

        public static bool TryDecodeInlineValue(ulong value, int byteSize, int minLength, out string text, out string encoding)
        {
            text = "";
            encoding = "";
            if (value == 0 || byteSize < 4)
                return false;

            Span<byte> buf = stackalloc byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(buf, value);
            var slice = buf[..Math.Min(byteSize, 8)];

            // Reject values with non-zero trailing garbage after a null terminator inside inline constants
            // only if the printable prefix is too short.
            if (slice.Length >= 4 && slice[1] == 0 && IsPrintableAsciiByte(slice[0]))
            {
                if (TryDecodeUtf16LeStrictInline(slice, Math.Max(2, Math.Min(minLength, 4)), out text))
                {
                    encoding = "UTF-16LE";
                    return true;
                }
            }

            int actualLen = 0;
            bool hasAlnum = false;
            bool sawNull = false;
            for (int i = 0; i < slice.Length; i++)
            {
                byte b = slice[i];
                if (b == 0)
                {
                    sawNull = true;
                    continue;
                }
                if (sawNull)
                {
                    // Non-zero byte after a null inside an 8-byte integer -> unlikely a pure inline string.
                    return false;
                }
                if (!IsStrictInlineAsciiByte(b))
                    return false;

                if (IsAlphanumeric(b))
                    hasAlnum = true;
                actualLen++;
            }

            if (actualLen >= minLength && hasAlnum)
            {
                text = Encoding.ASCII.GetString(slice[..actualLen]);
                encoding = "ASCII";
                return true;
            }

            return false;
        }

        private static bool TryDecodeUtf16LeStrictInline(ReadOnlySpan<byte> bytes, int minChars, out string text)
        {
            text = "";
            int chars = 0;
            bool hasAlnum = false;
            bool sawNull = false;
            StringBuilder sb = new(bytes.Length / 2);

            for (int i = 0; i + 1 < bytes.Length; i += 2)
            {
                byte lo = bytes[i];
                byte hi = bytes[i + 1];
                if (hi != 0)
                    return false;

                if (lo == 0)
                {
                    sawNull = true;
                    continue;
                }
                if (sawNull)
                    return false;
                if (!IsStrictInlineAsciiByte(lo))
                    return false;

                if (IsAlphanumeric(lo))
                    hasAlnum = true;
                sb.Append((char)lo);
                chars++;
            }

            if (chars >= minChars && hasAlnum)
            {
                text = sb.ToString();
                return true;
            }
            return false;
        }

        public static bool TryDecodeAscii(ReadOnlySpan<byte> bytes, int minLength, out string text)
        {
            text = "";
            if (bytes.Length < minLength)
                return false;

            int len = 0;
            bool hasNonSpace = false;
            for (int i = 0; i < bytes.Length; i++)
            {
                byte b = bytes[i];
                if (b == 0)
                    break;
                if (!IsPrintableAsciiByte(b))
                    return false;
                if (b != (byte)' ' && b != (byte)'\t' && b != (byte)'\r' && b != (byte)'\n')
                    hasNonSpace = true;
                len++;
            }

            if (len < minLength || !hasNonSpace)
                return false;

            text = Encoding.ASCII.GetString(bytes[..len]);
            return true;
        }

        public static bool TryDecodeUtf16Le(ReadOnlySpan<byte> bytes, int minLength, out string text)
        {
            text = "";
            if (bytes.Length < minLength * 2)
                return false;

            int chars = 0;
            bool hasNonSpace = false;
            var sb = new StringBuilder(Math.Min(bytes.Length / 2, DefaultMaxScanLength));

            for (int i = 0; i + 1 < bytes.Length; i += 2)
            {
                byte lo = bytes[i];
                byte hi = bytes[i + 1];
                if (lo == 0 && hi == 0)
                    break;
                if (hi != 0 || !IsPrintableAsciiByte(lo))
                    return false;

                if (lo != (byte)' ' && lo != (byte)'\t' && lo != (byte)'\r' && lo != (byte)'\n')
                    hasNonSpace = true;
                sb.Append((char)lo);
                chars++;
            }

            if (chars < minLength || !hasNonSpace)
                return false;

            text = sb.ToString();
            return true;
        }

        public static string EscapeForDisplay(string input)
        {
            if (string.IsNullOrEmpty(input))
                return "";

            var sb = new StringBuilder(input.Length + 4);
            for (int i = 0; i < input.Length; i++)
            {
                char c = input[i];
                switch (c)
                {
                    case '\r': sb.Append("\\r"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\t': sb.Append("\\t"); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '"': sb.Append("\\\""); break;
                    default: sb.Append(c); break;
                }
            }
            return sb.ToString();
        }

        /// <summary>
        /// Formats a memory line's bytes (collected in descending address order) as a compact
        /// ASCII dump column in ascending memory order (e.g. "Hello...").
        /// </summary>
        public static string FormatMemoryLineAscii(ReadOnlySpan<byte> descendingBytes)
        {
            if (descendingBytes.IsEmpty)
                return "";

            char[] chars = new char[descendingBytes.Length];
            for (int i = 0; i < descendingBytes.Length; i++)
            {
                byte b = descendingBytes[descendingBytes.Length - 1 - i];
                chars[i] = (b >= 0x20 && b <= 0x7E) ? (char)b : '.';
            }
            return new string(chars);
        }

        private string Truncate(string s)
        {
            int max = Math.Max(8, MaxPreviewLength);
            return s.Length <= max ? s : s[..max] + "…";
        }

        private static bool IsPrintableAsciiByte(byte b)
        {
            return (b >= 0x20 && b <= 0x7E) || b is (byte)'\t' or (byte)'\r' or (byte)'\n';
        }

        private static bool IsStrictInlineAsciiByte(byte b)
        {
            return b >= 0x20 && b <= 0x7E;
        }

        private static bool IsAlphanumeric(byte b)
        {
            return (b >= (byte)'0' && b <= (byte)'9') ||
                   (b >= (byte)'A' && b <= (byte)'Z') ||
                   (b >= (byte)'a' && b <= (byte)'z');
        }

        private static bool TryExtractImmediateValues(string disasm, out List<ulong> values)
        {
            values = [];
            int idx = 0;
            while (idx < disasm.Length)
            {
                int pos = disasm.IndexOf("0x", idx, StringComparison.OrdinalIgnoreCase);
                if (pos < 0)
                    break;

                int start = pos + 2;
                int end = start;
                while (end < disasm.Length && IsHexChar(disasm[end]))
                    end++;

                if (end > start && end - start <= 16)
                {
                    ReadOnlySpan<char> hex = disasm.AsSpan(start, end - start);
                    if (ulong.TryParse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ulong val) && val != 0)
                    {
                        AddUnique(values, val);
                    }
                }
                idx = end;
            }
            return values.Count > 0;
        }

        private static bool TryParseHexUInt64(string text, out ulong value)
        {
            value = 0;
            if (string.IsNullOrWhiteSpace(text))
                return false;

            ReadOnlySpan<char> span = text.AsSpan().Trim();
            if (span.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                span = span[2..];
            if (span.IsEmpty || span.Length > 16)
                return false;

            return ulong.TryParse(span, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);
        }

        private static bool IsHexChar(char c)
        {
            return (c >= '0' && c <= '9') ||
                   (c >= 'a' && c <= 'f') ||
                   (c >= 'A' && c <= 'F');
        }

        private static void AddUnique(List<ulong> list, ulong value)
        {
            if (!list.Contains(value))
                list.Add(value);
        }
    }
}
