using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Windows;
using TraceViewer.Core.Analysis;

namespace TraceViewer.Core
{
    public class MnemObject
    {
        public string Mnem { get; set; } = "";
        public string Description { get; set; } = "";
    }

    class TraceHandler
    {
        public static TraceData? Trace { get; set; }
        public static MainWindow window { get; set; } = null!;

        private static FrozenDictionary<string, string>? _briefLookup;
        private static FrozenDictionary<string, string>? _fullLookup;
        private static volatile bool _mnemonicsLoaded;
        private static readonly object _mnemonicLock = new();

        public static FrozenDictionary<string, string>? BriefLookup => _briefLookup;
        public static FrozenDictionary<string, string>? FullLookup => _fullLookup;

        public static int load_count = 40;

        public static void EnsureMnemonicsLoaded()
        {
            if (_mnemonicsLoaded) return;

            lock (_mnemonicLock)
            {
                if (_mnemonicsLoaded) return;

                var uri = new Uri("pack://application:,,,/mnemdb.json");
                var stream = Application.GetResourceStream(uri)?.Stream
                    ?? throw new InvalidOperationException("mnemdb.json resource stream not found");

                using var reader = new StreamReader(stream);
                string json = reader.ReadToEnd();

                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;

                var briefDict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                if (root.TryGetProperty("x86-64-brief", out var briefArray))
                {
                    foreach (var item in briefArray.EnumerateArray())
                    {
                        string mnem = GetJsonString(item, "mnem", "Mnem");
                        string desc = GetJsonString(item, "description", "Description");
                        if (!string.IsNullOrEmpty(mnem))
                            briefDict.TryAdd(mnem, desc);
                    }
                }
                _briefLookup = briefDict.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

                var rawDict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                if (root.TryGetProperty("x86-64", out var fullArray))
                {
                    foreach (var item in fullArray.EnumerateArray())
                    {
                        string mnem = GetJsonString(item, "mnem", "Mnem");
                        string desc = GetJsonString(item, "description", "Description");
                        if (!string.IsNullOrEmpty(mnem))
                            rawDict.TryAdd(mnem, desc);
                    }
                }

                var resolvedDict = new Dictionary<string, string>(rawDict.Count, StringComparer.OrdinalIgnoreCase);
                foreach (var kvp in rawDict)
                {
                    resolvedDict[kvp.Key] = ResolveRedirect(rawDict, kvp.Key, kvp.Value, maxDepth: 10);
                }
                _fullLookup = resolvedDict.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

                _mnemonicsLoaded = true;
            }
        }

        private static string GetJsonString(JsonElement elem, string propLower, string propUpper)
        {
            if (elem.TryGetProperty(propLower, out var p) || elem.TryGetProperty(propUpper, out p))
                return p.GetString() ?? "";
            return "";
        }

        private static string ResolveRedirect(Dictionary<string, string> raw, string key, string value, int maxDepth)
        {
            int depth = 0;
            string current = value;
            while (current.StartsWith("-R:") && depth < maxDepth)
            {
                string target = current[3..];
                if (!raw.TryGetValue(target, out string? resolved))
                    return "";
                current = resolved;
                depth++;
            }
            return current;
        }

        public static void OpenAndLoad(string path)
        {
            window = Application.Current.MainWindow as MainWindow
                ?? throw new InvalidOperationException("Main window not found");

            EnsureMnemonicsLoaded();

            var loadedTrace = TraceLoader.OpenX64dbgTrace(path);
            if (loadedTrace.Trace.Count == 0)
                throw new InvalidOperationException("Trace was empty");

            InitializeLoadedTrace(loadedTrace, window);
        }

        public static void InitializeRegisterRows(MainWindow window)
        {
            TraceHandler.window = window;
            if (window.RegisterViewItems.Count > 0)
                return;

            var x64Regs = REGDUMP.X64_REGS;
            for (int i = 0; i < x64Regs.Length; i++)
            {
                var regName = x64Regs[i].Name;
                if (string.IsNullOrEmpty(regName))
                    continue;

                string displayName = i switch
                {
                    1 => x64Regs[3].Name.ToUpper(),
                    2 => x64Regs[1].Name.ToUpper(),
                    3 => x64Regs[2].Name.ToUpper(),
                    _ => regName.ToUpper()
                };

                var wpfRow = new WPF_RegisterRow(displayName, "0", GetRegisterType(i));
                if (!window._toggleFpu && wpfRow.registerType == RegisterType.FPU)
                    wpfRow.Visibility = Visibility.Collapsed;
                window.RegisterViewItems.Add(wpfRow);
            }
        }

        public static void InitializeLoadedTrace(TraceData trace, MainWindow window)
        {
            EnsureMnemonicsLoaded();
            TraceHandler.window = window;
            Trace = trace;
            load_count = trace.Trace.Count < 40 ? trace.Trace.Count : 40;

            window.RegisterViewItems.Clear();
            InitializeRegisterRows(window);

            MemoryHandler.ComposeMemory(trace);
            GraphHandler.GenerateGraph();

            window.Stats.Content = $"IDs: {trace.Trace.Count}  -  Unique Addresses: {GraphHandler.uniqueIPAccesses?.Count ?? 0}";
            window.InitTraceView();
        }

        public static void LoadRange(int low, int high, bool prepend)
        {
            if (Trace is null)
                throw new InvalidOperationException("Trace was null");

            window?.ScrollTo(low);
            window?.DumpulatorViewControl?.UpdateTraceContextDisplay();
            window?.DumpulatorViewControl?.TryAutoDetectDumpFile();
        }

        private static RegisterType GetRegisterType(int i) => i switch
        {
            1 or 2 or 3 => RegisterType.GeneralPurpose,
            17 => RegisterType.Flags,
            >= 18 and <= 23 => RegisterType.Debug,
            >= 24 => RegisterType.FPU,
            _ => RegisterType.GeneralPurpose,
        };

        public static void Clear()
        {
            Trace = null;
        }
    }

    internal static class SpanStringExtensions
    {
        public static string SliceToFirstSpace(this ReadOnlySpan<char> span)
        {
            int idx = span.IndexOf(' ');
            return idx < 0 ? span.ToString() : span[..idx].ToString();
        }
    }
}
