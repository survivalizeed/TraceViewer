using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace TraceViewer.Core.Analysis.Devirtualizer
{
    public sealed class HexUInt64JsonConverter : JsonConverter<ulong>
    {
        public override ulong Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            if (reader.TokenType == JsonTokenType.Number && reader.TryGetUInt64(out ulong num))
                return num;
            if (reader.TokenType == JsonTokenType.String)
                return ParseHexOrDecimal(reader.GetString());
            throw new JsonException($"Invalid ulong token {reader.TokenType}.");
        }

        public override void Write(Utf8JsonWriter writer, ulong value, JsonSerializerOptions options)
        {
            writer.WriteStringValue($"0x{value:X}");
        }

        internal static ulong ParseHexOrDecimal(string? s)
        {
            if (string.IsNullOrWhiteSpace(s))
                return 0;
            s = s.Trim();
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                return ulong.TryParse(s[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ulong hex) ? hex : 0;
            return ulong.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong dec) ? dec : 0;
        }
    }

    public sealed class HexUInt64ListJsonConverter : JsonConverter<List<ulong>>
    {
        public override List<ulong> Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            if (reader.TokenType != JsonTokenType.StartArray)
                throw new JsonException("Expected StartArray for hex ulong list.");
            var list = new List<ulong>();
            while (reader.Read())
            {
                if (reader.TokenType == JsonTokenType.EndArray)
                    return list;
                if (reader.TokenType == JsonTokenType.Number && reader.TryGetUInt64(out ulong num))
                    list.Add(num);
                else if (reader.TokenType == JsonTokenType.String)
                    list.Add(HexUInt64JsonConverter.ParseHexOrDecimal(reader.GetString()));
            }
            return list;
        }

        public override void Write(Utf8JsonWriter writer, List<ulong> value, JsonSerializerOptions options)
        {
            writer.WriteStartArray();
            if (value != null)
            {
                foreach (ulong item in value)
                    writer.WriteStringValue($"0x{item:X}");
            }
            writer.WriteEndArray();
        }
    }

    public sealed class VmDescription
    {
        public string Schema { get; set; } = "traceviewer.vmdl/1.0";
        public string VmFamily { get; set; } = "Generic-VM-x64";
        public VmTargetModule TargetModule { get; set; } = new();
        public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
        public DateTime UpdatedUtc { get; set; } = DateTime.UtcNow;
        public List<VmSourceTraceInfo> SourceTraces { get; set; } = [];
        public List<VmContextProfile> VmContexts { get; set; } = [];
        public List<VmHandlerPattern> Patterns { get; set; } = [];
        public List<VmHandlerDescriptor> Handlers { get; set; } = [];
    }

    public sealed class VmTargetModule
    {
        public string Name { get; set; } = "";
        public string Arch { get; set; } = "x64";

        [JsonConverter(typeof(HexUInt64JsonConverter))]
        public ulong ImageBase { get; set; }
    }

    public sealed class VmSourceTraceInfo
    {
        public string FileName { get; set; } = "";

        [JsonConverter(typeof(HexUInt64JsonConverter))]
        public ulong ImageBase { get; set; }

        public int TotalRows { get; set; }
        public int HandlerExecutions { get; set; }
        public int UniqueHandlers { get; set; }
        public DateTime MergedUtc { get; set; } = DateTime.UtcNow;
    }

    public sealed class VmBytecodeRange
    {
        [JsonConverter(typeof(HexUInt64JsonConverter))]
        public ulong StartRva { get; set; }

        [JsonConverter(typeof(HexUInt64JsonConverter))]
        public ulong EndRva { get; set; }

        [JsonConverter(typeof(HexUInt64JsonConverter))]
        public ulong LastStartVa { get; set; }

        [JsonConverter(typeof(HexUInt64JsonConverter))]
        public ulong LastEndVa { get; set; }
    }

    public sealed class VmContextProfile
    {
        public string Id { get; set; } = "ctx_0";
        public string VipRegister { get; set; } = "";
        public string VspRegister { get; set; } = "";
        public string VmContextRegister { get; set; } = "RSP";
        public string? VkeyRegister { get; set; }
        public string VipDirection { get; set; } = "unknown";
        public List<VmBytecodeRange> BytecodeRanges { get; set; } = [];
        public int ExecutionCount { get; set; }
    }

    public sealed class VmOperandFetchSpec
    {
        public string Role { get; set; } = "imm"; // vreg_offset, imm, next_handler
        public int SizeBytes { get; set; }
        public long VipRelativeOffset { get; set; }
        public string? DecryptExpr { get; set; }
    }

    public sealed class VmSemanticEffect
    {
        public string Target { get; set; } = "";
        public string Expr { get; set; } = "";
    }

    public sealed class VmHandlerPattern
    {
        public string PatternId { get; set; } = "";
        public string Opcode { get; set; } = "";
        public string Category { get; set; } = "";
        public int BitWidth { get; set; }
        public long VspDelta { get; set; }
        public bool PushesFlags { get; set; }
        public bool ReadsFlags { get; set; }
        public string UpdatesVip { get; set; } = "delta"; // delta, from_vsp, fixed
        public string UpdatesVsp { get; set; } = "delta"; // delta, from_vsp, frame
        public List<VmOperandFetchSpec> OperandFetches { get; set; } = [];
        public List<VmSemanticEffect> Effects { get; set; } = [];
        public string CanonicalSignature { get; set; } = "";

        [JsonConverter(typeof(HexUInt64ListJsonConverter))]
        public List<ulong> HandlerRvas { get; set; } = [];

        public int TotalExecutions { get; set; }

        public static string ComputePatternId(string opcode, string canonicalSignature)
        {
            byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes($"{opcode}|{canonicalSignature}"));
            string hex8 = Convert.ToHexString(hash, 0, 4).ToLowerInvariant();
            return $"pat_{opcode}_{hex8}";
        }
    }

    public sealed class VmHandlerDescriptor
    {
        [JsonConverter(typeof(HexUInt64JsonConverter))]
        public ulong Rva { get; set; }

        [JsonConverter(typeof(HexUInt64JsonConverter))]
        public ulong LastVa { get; set; }

        [JsonConverter(typeof(HexUInt64JsonConverter))]
        public ulong ExitRva { get; set; }

        public string ExitKind { get; set; } = "";
        public string ContextId { get; set; } = "ctx_0";
        public string PatternId { get; set; } = "";
        public string Opcode { get; set; } = "";
        public string Category { get; set; } = "";
        public int BitWidth { get; set; }
        public double Confidence { get; set; }
        public long VspDelta { get; set; }
        public long VipDelta { get; set; }
        public int AvgInstructions { get; set; }
        public int ObservationCount { get; set; }
        public List<VmOperandFetchSpec> OperandFetches { get; set; } = [];
        public string Formula { get; set; } = "";
        public List<string> ObservedInTraces { get; set; } = [];
    }

    public static class VmDescriptionSerializer
    {
        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            WriteIndented = true,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
        };

        public static string ToJson(VmDescription desc)
        {
            ArgumentNullException.ThrowIfNull(desc);
            return JsonSerializer.Serialize(desc, JsonOptions);
        }

        public static VmDescription FromJson(string json)
        {
            if (string.IsNullOrWhiteSpace(json))
                throw new InvalidDataException("VM Description JSON is empty.");

            var desc = JsonSerializer.Deserialize<VmDescription>(json, JsonOptions)
                ?? throw new InvalidDataException("Failed to deserialize VM Description.");

            if (string.IsNullOrWhiteSpace(desc.Schema) || !desc.Schema.StartsWith("traceviewer.vmdl/", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException($"Unsupported VMDL schema '{desc.Schema}'. Expected 'traceviewer.vmdl/1.0'.");

            return desc;
        }

        public static void SaveToFile(string path, VmDescription desc)
        {
            string? dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(dir))
                Directory.CreateDirectory(dir);
            File.WriteAllText(path, ToJson(desc), Encoding.UTF8);
        }

        public static VmDescription LoadFromFile(string path)
        {
            return FromJson(File.ReadAllText(path, Encoding.UTF8));
        }
    }

    public static class VmDescriptionMerger
    {
        public static VmDescription Merge(VmDescription? existing, VmDescription incoming)
        {
            ArgumentNullException.ThrowIfNull(incoming);
            if (existing == null)
                return VmDescriptionSerializer.FromJson(VmDescriptionSerializer.ToJson(incoming));

            var merged = VmDescriptionSerializer.FromJson(VmDescriptionSerializer.ToJson(existing));
            merged.UpdatedUtc = DateTime.UtcNow;

            if (string.IsNullOrWhiteSpace(merged.TargetModule.Name) && !string.IsNullOrWhiteSpace(incoming.TargetModule.Name))
                merged.TargetModule.Name = incoming.TargetModule.Name;
            if (merged.TargetModule.ImageBase == 0 && incoming.TargetModule.ImageBase != 0)
                merged.TargetModule.ImageBase = incoming.TargetModule.ImageBase;
            if (string.Equals(merged.VmFamily, "Generic-VM-x64", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(incoming.VmFamily, "Generic-VM-x64", StringComparison.OrdinalIgnoreCase))
            {
                merged.VmFamily = incoming.VmFamily;
            }

            // 1. Merge SourceTraces deduplicated by (FileName, TotalRows)
            foreach (var st in incoming.SourceTraces)
            {
                if (!merged.SourceTraces.Any(x =>
                    string.Equals(x.FileName, st.FileName, StringComparison.OrdinalIgnoreCase) &&
                    x.TotalRows == st.TotalRows))
                {
                    merged.SourceTraces.Add(new VmSourceTraceInfo
                    {
                        FileName = st.FileName,
                        ImageBase = st.ImageBase,
                        TotalRows = st.TotalRows,
                        HandlerExecutions = st.HandlerExecutions,
                        UniqueHandlers = st.UniqueHandlers,
                        MergedUtc = st.MergedUtc
                    });
                }
            }

            // 2. Merge VmContexts by (VipRegister, VspRegister, VipDirection)
            var ctxIdRemap = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var incCtx in incoming.VmContexts)
            {
                var match = merged.VmContexts.FirstOrDefault(c =>
                    string.Equals(c.VipRegister, incCtx.VipRegister, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(c.VspRegister, incCtx.VspRegister, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(c.VipDirection, incCtx.VipDirection, StringComparison.OrdinalIgnoreCase));

                if (match == null)
                {
                    string newId = $"ctx_{merged.VmContexts.Count}";
                    ctxIdRemap[incCtx.Id] = newId;
                    merged.VmContexts.Add(new VmContextProfile
                    {
                        Id = newId,
                        VipRegister = incCtx.VipRegister,
                        VspRegister = incCtx.VspRegister,
                        VmContextRegister = incCtx.VmContextRegister,
                        VkeyRegister = incCtx.VkeyRegister,
                        VipDirection = incCtx.VipDirection,
                        BytecodeRanges = MergeBytecodeRanges([], incCtx.BytecodeRanges),
                        ExecutionCount = incCtx.ExecutionCount
                    });
                }
                else
                {
                    ctxIdRemap[incCtx.Id] = match.Id;
                    match.ExecutionCount += incCtx.ExecutionCount;
                    if (string.IsNullOrWhiteSpace(match.VkeyRegister) && !string.IsNullOrWhiteSpace(incCtx.VkeyRegister))
                        match.VkeyRegister = incCtx.VkeyRegister;
                    match.BytecodeRanges = MergeBytecodeRanges(match.BytecodeRanges, incCtx.BytecodeRanges);
                }
            }

            // 3. Merge Patterns dictionary
            var patternsById = merged.Patterns.ToDictionary(p => p.PatternId, p => p, StringComparer.Ordinal);
            foreach (var pat in incoming.Patterns)
            {
                if (!patternsById.ContainsKey(pat.PatternId))
                {
                    patternsById[pat.PatternId] = new VmHandlerPattern
                    {
                        PatternId = pat.PatternId,
                        Opcode = pat.Opcode,
                        Category = pat.Category,
                        BitWidth = pat.BitWidth,
                        VspDelta = pat.VspDelta,
                        PushesFlags = pat.PushesFlags,
                        ReadsFlags = pat.ReadsFlags,
                        UpdatesVip = pat.UpdatesVip,
                        UpdatesVsp = pat.UpdatesVsp,
                        OperandFetches = pat.OperandFetches.Select(CloneFetch).ToList(),
                        Effects = pat.Effects.Select(e => new VmSemanticEffect { Target = e.Target, Expr = e.Expr }).ToList(),
                        CanonicalSignature = pat.CanonicalSignature
                    };
                }
            }

            // 4. Merge Handlers by RVA (or LastVa when ImageBase == 0 on either side)
            bool useRvaKey = merged.TargetModule.ImageBase != 0 && incoming.TargetModule.ImageBase != 0;
            foreach (var incH in incoming.Handlers)
            {
                string mappedCtx = ctxIdRemap.GetValueOrDefault(incH.ContextId, incH.ContextId);
                var match = merged.Handlers.FirstOrDefault(h => useRvaKey ? h.Rva == incH.Rva : h.LastVa == incH.LastVa);
                if (match == null)
                {
                    merged.Handlers.Add(new VmHandlerDescriptor
                    {
                        Rva = incH.Rva,
                        LastVa = incH.LastVa,
                        ExitRva = incH.ExitRva,
                        ExitKind = incH.ExitKind,
                        ContextId = mappedCtx,
                        PatternId = incH.PatternId,
                        Opcode = incH.Opcode,
                        Category = incH.Category,
                        BitWidth = incH.BitWidth,
                        Confidence = incH.Confidence,
                        VspDelta = incH.VspDelta,
                        VipDelta = incH.VipDelta,
                        AvgInstructions = incH.AvgInstructions,
                        ObservationCount = incH.ObservationCount,
                        OperandFetches = incH.OperandFetches.Select(CloneFetch).ToList(),
                        Formula = incH.Formula,
                        ObservedInTraces = [.. incH.ObservedInTraces]
                    });
                }
                else
                {
                    int oldCount = Math.Max(1, match.ObservationCount);
                    int addCount = Math.Max(1, incH.ObservationCount);
                    int totalCount = match.ObservationCount + incH.ObservationCount;
                    match.AvgInstructions = (int)Math.Round(
                        (match.AvgInstructions * (double)oldCount + incH.AvgInstructions * (double)addCount) / (oldCount + addCount));
                    match.ObservationCount = totalCount;
                    match.LastVa = incH.LastVa;
                    if (incH.Rva != 0 && match.Rva == 0) match.Rva = incH.Rva;

                    foreach (string tn in incH.ObservedInTraces)
                    {
                        if (!match.ObservedInTraces.Contains(tn, StringComparer.OrdinalIgnoreCase))
                            match.ObservedInTraces.Add(tn);
                    }

                    bool matchIsGeneric = match.Opcode is "vDispatch" or "vUnknown" or "—";
                    bool incIsGeneric = incH.Opcode is "vDispatch" or "vUnknown" or "—";
                    bool preferIncoming = (matchIsGeneric && !incIsGeneric) ||
                                          (!incIsGeneric && incH.Confidence > match.Confidence + 0.01);
                    if (preferIncoming)
                    {
                        match.PatternId = incH.PatternId;
                        match.Opcode = incH.Opcode;
                        match.Category = incH.Category;
                        match.BitWidth = incH.BitWidth;
                        match.Confidence = incH.Confidence;
                        match.VspDelta = incH.VspDelta;
                        match.VipDelta = incH.VipDelta;
                        match.OperandFetches = incH.OperandFetches.Select(CloneFetch).ToList();
                        match.Formula = incH.Formula;
                        match.ContextId = mappedCtx;
                    }
                }
            }

            // 5. Recompute Pattern HandlerRvas & TotalExecutions from merged handlers
            foreach (var p in patternsById.Values)
            {
                p.HandlerRvas.Clear();
                p.TotalExecutions = 0;
            }
            foreach (var h in merged.Handlers)
            {
                if (patternsById.TryGetValue(h.PatternId, out var pat))
                {
                    ulong key = h.Rva != 0 ? h.Rva : h.LastVa;
                    if (!pat.HandlerRvas.Contains(key))
                        pat.HandlerRvas.Add(key);
                    pat.TotalExecutions += h.ObservationCount;
                }
            }
            foreach (var p in patternsById.Values)
                p.HandlerRvas.Sort();

            merged.Handlers = merged.Handlers
                .OrderByDescending(h => h.ObservationCount)
                .ThenBy(h => h.Rva)
                .ToList();

            merged.Patterns = patternsById.Values
                .Where(p => p.TotalExecutions > 0 || p.HandlerRvas.Count > 0)
                .OrderByDescending(p => p.TotalExecutions)
                .ThenBy(p => p.Opcode, StringComparer.Ordinal)
                .ToList();

            return merged;
        }

        private static VmOperandFetchSpec CloneFetch(VmOperandFetchSpec f) => new()
        {
            Role = f.Role,
            SizeBytes = f.SizeBytes,
            VipRelativeOffset = f.VipRelativeOffset,
            DecryptExpr = f.DecryptExpr
        };

        private static List<VmBytecodeRange> MergeBytecodeRanges(List<VmBytecodeRange> a, List<VmBytecodeRange> b)
        {
            var all = new List<VmBytecodeRange>(a.Count + b.Count);
            all.AddRange(a.Select(r => new VmBytecodeRange
            {
                StartRva = r.StartRva,
                EndRva = r.EndRva,
                LastStartVa = r.LastStartVa,
                LastEndVa = r.LastEndVa
            }));
            all.AddRange(b.Select(r => new VmBytecodeRange
            {
                StartRva = r.StartRva,
                EndRva = r.EndRva,
                LastStartVa = r.LastStartVa,
                LastEndVa = r.LastEndVa
            }));
            if (all.Count == 0) return all;

            all.Sort((x, y) => x.StartRva.CompareTo(y.StartRva));
            var res = new List<VmBytecodeRange> { all[0] };
            for (int i = 1; i < all.Count; i++)
            {
                var cur = all[i];
                var prev = res[^1];
                if (cur.StartRva <= prev.EndRva + 0x200)
                {
                    if (cur.EndRva > prev.EndRva)
                    {
                        prev.EndRva = cur.EndRva;
                        prev.LastEndVa = cur.LastEndVa;
                    }
                }
                else
                {
                    res.Add(cur);
                }
            }
            return res;
        }
    }
}
