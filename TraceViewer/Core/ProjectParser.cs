using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace TraceViewer.Core
{
    public class ProjectTraceEntry
    {
        public string Id { get; set; } = Guid.NewGuid().ToString("N");
        public string DisplayName { get; set; } = "Trace";
        public TraceData TraceData { get; set; } = new();
        public List<(int Id, string Text)> Comments { get; set; } = [];
        public HashSet<int> HiddenRows { get; set; } = [];
        public HashSet<int> DeObHiddenRows { get; set; } = [];
        public List<(int Id, string Name)> Blocks { get; set; } = [];
        public List<int> Bookmarks { get; set; } = [];
        public string Notes { get; set; } = "";
        public int ScrollTopIndex { get; set; }
        public ulong StackAlignmentBase { get; set; }
        public int StackAlignment { get; set; } = 8;
        public ulong HeapAlignmentBase { get; set; }
        public int HeapAlignment { get; set; } = 8;

        public string? DumpulatorScript { get; set; }
        public string? DumpFilePath { get; set; }
        public string? DumpFileName { get; set; }
        public bool HasDump => !string.IsNullOrWhiteSpace(DumpFilePath) && File.Exists(DumpFilePath);
    }

    public class Project
    {
        public int Version { get; set; } = 3;
        public int ActiveTraceIndex { get; set; }
        public List<ProjectTraceEntry> Traces { get; set; } = [];

        // Single-trace compatibility fields (v1 / v2)
        public TraceData TraceData { get; set; } = new();
        public List<(int Id, string Text)> Comments { get; set; } = [];
        public HashSet<int> HiddenRows { get; set; } = [];
        public HashSet<int> DeObHiddenRows { get; set; } = [];
        public List<(int Id, string Name)> Blocks { get; set; } = [];
        public List<int> Bookmarks { get; set; } = [];
        public string Notes { get; set; } = "";

        public string? DumpulatorScript { get; set; }
        public string? DumpFilePath { get; set; }
        public string? DumpFileName { get; set; }
        public bool HasDump => !string.IsNullOrWhiteSpace(DumpFilePath) && File.Exists(DumpFilePath);

        public Dictionary<string, object> ExtraMetadata { get; set; } = new();
    }

    #region Manifest Data Transfer Objects

    public class ProjectManifest
    {
        public int Version { get; set; } = 3;
        public string AppVersion { get; set; } = "3.0";
        public string CreatedAt { get; set; } = "";
        public string LastModifiedAt { get; set; } = "";
        public int ActiveTraceIndex { get; set; }
        public List<TraceTabManifest>? Traces { get; set; }

        // Legacy v2 single-trace fields
        public string Notes { get; set; } = "";
        public TraceManifest Trace { get; set; } = new();
        public DumpulatorManifest Dumpulator { get; set; } = new();
        public List<CommentEntry> Comments { get; set; } = [];
        public List<int> HiddenRows { get; set; } = [];
        public List<int> DeObHiddenRows { get; set; } = [];
        public List<BlockEntry> Blocks { get; set; } = [];
        public List<int> Bookmarks { get; set; } = [];

        [JsonExtensionData]
        public Dictionary<string, JsonElement>? Extensions { get; set; }
    }

    public class TraceTabManifest
    {
        public string Id { get; set; } = "";
        public string DisplayName { get; set; } = "";
        public string Notes { get; set; } = "";
        public TraceManifest Trace { get; set; } = new();
        public DumpulatorManifest Dumpulator { get; set; } = new();
        public List<CommentEntry> Comments { get; set; } = [];
        public List<int> HiddenRows { get; set; } = [];
        public List<int> DeObHiddenRows { get; set; } = [];
        public List<BlockEntry> Blocks { get; set; } = [];
        public List<int> Bookmarks { get; set; } = [];
        public int ScrollTopIndex { get; set; }
        public ulong StackAlignmentBase { get; set; }
        public int StackAlignment { get; set; } = 8;
        public ulong HeapAlignmentBase { get; set; }
        public int HeapAlignment { get; set; } = 8;
    }

    public class TraceManifest
    {
        public string OriginalFileName { get; set; } = "";
        public string EntryPath { get; set; } = "trace.trace64";
        public int TotalRows { get; set; }
        public string Arch { get; set; } = "x64";
    }

    public class DumpulatorManifest
    {
        public bool HasDump { get; set; }
        public string DumpOriginalFileName { get; set; } = "";
        public string DumpEntryPath { get; set; } = "dump.dmp";
        public long DumpSizeBytes { get; set; }
        public string ScriptEntryPath { get; set; } = "dumpulator/script.py";
    }

    public class CommentEntry
    {
        public int Id { get; set; }
        public string Text { get; set; } = "";
    }

    public class BlockEntry
    {
        public int Id { get; set; }
        public string Name { get; set; } = "";
    }

    #endregion

    public static class ProjectSessionManager
    {
        private static readonly string TempRoot = Path.Combine(Path.GetTempPath(), "TraceViewer");
        private static readonly string SessionsRoot = Path.Combine(TempRoot, "Sessions");

        public static string CreateSessionDirectory()
        {
            string sessionDir = Path.Combine(SessionsRoot, Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(sessionDir);
            return sessionDir;
        }

        public static void PurgeTempOnStartup()
        {
            try
            {
                if (!Directory.Exists(TempRoot)) return;
                var di = new DirectoryInfo(TempRoot);
                foreach (var dir in di.GetDirectories())
                {
                    try { dir.Delete(true); } catch { }
                }
                foreach (var file in di.GetFiles())
                {
                    try { file.Delete(); } catch { }
                }
            }
            catch { }
        }
    }

    public static class ProjectLoader
    {
        public static Project OpenProject(string filename)
        {
            using var fs = new FileStream(filename, FileMode.Open, FileAccess.Read, FileShare.Read);
            byte[] magic = new byte[4];
            int read = fs.Read(magic, 0, 4);
            fs.Position = 0;

            if (read == 4 && magic[0] == 'T' && magic[1] == 'R' && magic[2] == 'V' && magic[3] == 'I')
                return LegacyProjectLoader.OpenProject(fs);

            return PackageProjectLoader.OpenProject(fs);
        }
    }

    public static class ProjectWriter
    {
        public static void SaveProject(Project project, string filename)
        {
            PackageProjectWriter.SaveProject(project, filename);
        }
    }

    #region Package Project Loader & Writer (v2/v3 ZIP-based)

    internal static class PackageProjectWriter
    {
        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            WriteIndented = true,
            PropertyNameCaseInsensitive = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
        };

        public static void SaveProject(Project project, string filename)
        {
            string targetDir = Path.GetDirectoryName(filename) ?? "";
            if (!string.IsNullOrEmpty(targetDir) && !Directory.Exists(targetDir))
                Directory.CreateDirectory(targetDir);

            string tempFile = filename + ".tmp." + Guid.NewGuid().ToString("N");

            try
            {
                using (var fileStream = new FileStream(tempFile, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
                using (var archive = new ZipArchive(fileStream, ZipArchiveMode.Create, leaveOpen: false))
                {
                    if (project.Traces != null && project.Traces.Count > 0)
                    {
                        SaveV3MultiTrace(project, archive);
                    }
                    else
                    {
                        SaveV2SingleTrace(project, archive);
                    }
                }

                if (File.Exists(filename))
                    File.Move(tempFile, filename, overwrite: true);
                else
                    File.Move(tempFile, filename);
            }
            catch
            {
                try { if (File.Exists(tempFile)) File.Delete(tempFile); } catch { }
                throw;
            }
        }

        private static void SaveV3MultiTrace(Project project, ZipArchive archive)
        {
            int activeIdx = Math.Clamp(project.ActiveTraceIndex, 0, project.Traces.Count - 1);
            var tabManifests = new List<TraceTabManifest>(project.Traces.Count);

            for (int i = 0; i < project.Traces.Count; i++)
            {
                var entry = project.Traces[i];
                string origTraceName = !string.IsNullOrEmpty(entry.TraceData?.Filename)
                    ? Path.GetFileName(entry.TraceData.Filename)
                    : $"trace_{i}.trace64";
                string traceEntryPath = $"traces/{i}_{SanitizeEntrySegment(origTraceName)}";

                string dumpOrigName = "";
                long dumpSize = 0;
                string dumpEntryPath = $"traces/{i}_dump.dmp";
                if (entry.HasDump && !string.IsNullOrEmpty(entry.DumpFilePath))
                {
                    dumpOrigName = !string.IsNullOrEmpty(entry.DumpFileName)
                        ? entry.DumpFileName
                        : Path.GetFileName(entry.DumpFilePath);
                    dumpSize = new FileInfo(entry.DumpFilePath).Length;
                }

                string scriptEntryPath = $"traces/{i}_script.py";

                tabManifests.Add(new TraceTabManifest
                {
                    Id = entry.Id,
                    DisplayName = string.IsNullOrWhiteSpace(entry.DisplayName) ? origTraceName : entry.DisplayName,
                    Notes = entry.Notes ?? "",
                    HiddenRows = entry.HiddenRows.ToList(),
                    DeObHiddenRows = entry.DeObHiddenRows.ToList(),
                    Bookmarks = entry.Bookmarks.ToList(),
                    Comments = entry.Comments.Select(c => new CommentEntry { Id = c.Id, Text = c.Text }).ToList(),
                    Blocks = entry.Blocks.Select(b => new BlockEntry { Id = b.Id, Name = b.Name }).ToList(),
                    ScrollTopIndex = entry.ScrollTopIndex,
                    StackAlignmentBase = entry.StackAlignmentBase,
                    StackAlignment = entry.StackAlignment,
                    HeapAlignmentBase = entry.HeapAlignmentBase,
                    HeapAlignment = entry.HeapAlignment,
                    Trace = new TraceManifest
                    {
                        OriginalFileName = origTraceName,
                        EntryPath = traceEntryPath,
                        TotalRows = entry.TraceData?.Trace.Count ?? 0,
                        Arch = entry.TraceData?.Arch ?? "x64"
                    },
                    Dumpulator = new DumpulatorManifest
                    {
                        HasDump = entry.HasDump,
                        DumpOriginalFileName = dumpOrigName,
                        DumpEntryPath = dumpEntryPath,
                        DumpSizeBytes = dumpSize,
                        ScriptEntryPath = scriptEntryPath
                    }
                });
            }

            var activeTab = tabManifests[activeIdx];
            var manifest = new ProjectManifest
            {
                Version = 3,
                AppVersion = "3.0",
                CreatedAt = DateTime.UtcNow.ToString("o"),
                LastModifiedAt = DateTime.UtcNow.ToString("o"),
                ActiveTraceIndex = activeIdx,
                Traces = tabManifests,
                Notes = activeTab.Notes,
                Trace = activeTab.Trace,
                Dumpulator = activeTab.Dumpulator
            };

            var manifestEntry = archive.CreateEntry("project.json", CompressionLevel.Optimal);
            using (var entryStream = manifestEntry.Open())
            {
                JsonSerializer.Serialize(entryStream, manifest, JsonOptions);
            }

            for (int i = 0; i < project.Traces.Count; i++)
            {
                var entry = project.Traces[i];
                var tabManifest = tabManifests[i];

                if (!string.IsNullOrEmpty(entry.TraceData?.Filename) && File.Exists(entry.TraceData.Filename))
                {
                    var traceEntry = archive.CreateEntry(tabManifest.Trace.EntryPath, CompressionLevel.Fastest);
                    using var src = new FileStream(entry.TraceData.Filename, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536);
                    using var dest = traceEntry.Open();
                    src.CopyTo(dest);
                }
                else if (entry.TraceData?.Trace.Count > 0)
                {
                    var traceEntry = archive.CreateEntry(tabManifest.Trace.EntryPath, CompressionLevel.Fastest);
                    using var dest = traceEntry.Open();
                    TraceWriter.WriteX64dbgTraceToStream(entry.TraceData, dest);
                }

                if (entry.HasDump && !string.IsNullOrEmpty(entry.DumpFilePath) && File.Exists(entry.DumpFilePath))
                {
                    var dumpEntry = archive.CreateEntry(tabManifest.Dumpulator.DumpEntryPath, CompressionLevel.Fastest);
                    using var src = new FileStream(entry.DumpFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536);
                    using var dest = dumpEntry.Open();
                    src.CopyTo(dest);
                }

                if (!string.IsNullOrWhiteSpace(entry.DumpulatorScript))
                {
                    var scriptEntry = archive.CreateEntry(tabManifest.Dumpulator.ScriptEntryPath, CompressionLevel.Optimal);
                    using var dest = scriptEntry.Open();
                    using var writer = new StreamWriter(dest, Encoding.UTF8);
                    writer.Write(entry.DumpulatorScript);
                }
            }
        }

        private static void SaveV2SingleTrace(Project project, ZipArchive archive)
        {
            string dumpOriginalName = "";
            long dumpSize = 0;
            if (project.HasDump && !string.IsNullOrEmpty(project.DumpFilePath) && File.Exists(project.DumpFilePath))
            {
                dumpOriginalName = !string.IsNullOrEmpty(project.DumpFileName)
                    ? project.DumpFileName
                    : Path.GetFileName(project.DumpFilePath);
                dumpSize = new FileInfo(project.DumpFilePath).Length;
            }

            var manifest = new ProjectManifest
            {
                Version = 2,
                AppVersion = "2.0",
                CreatedAt = DateTime.UtcNow.ToString("o"),
                LastModifiedAt = DateTime.UtcNow.ToString("o"),
                Notes = project.Notes,
                HiddenRows = project.HiddenRows.ToList(),
                DeObHiddenRows = project.DeObHiddenRows.ToList(),
                Bookmarks = project.Bookmarks.ToList(),
                Comments = project.Comments.Select(c => new CommentEntry { Id = c.Id, Text = c.Text }).ToList(),
                Blocks = project.Blocks.Select(b => new BlockEntry { Id = b.Id, Name = b.Name }).ToList(),
                Trace = new TraceManifest
                {
                    OriginalFileName = !string.IsNullOrEmpty(project.TraceData?.Filename) ? Path.GetFileName(project.TraceData.Filename) : "trace.trace64",
                    EntryPath = "trace.trace64",
                    TotalRows = project.TraceData?.Trace.Count ?? 0,
                    Arch = project.TraceData?.Arch ?? "x64"
                },
                Dumpulator = new DumpulatorManifest
                {
                    HasDump = project.HasDump,
                    DumpOriginalFileName = dumpOriginalName,
                    DumpEntryPath = "dump.dmp",
                    DumpSizeBytes = dumpSize,
                    ScriptEntryPath = "dumpulator/script.py"
                }
            };

            var manifestEntry = archive.CreateEntry("project.json", CompressionLevel.Optimal);
            using (var entryStream = manifestEntry.Open())
            {
                JsonSerializer.Serialize(entryStream, manifest, JsonOptions);
            }

            if (!string.IsNullOrEmpty(project.TraceData?.Filename) && File.Exists(project.TraceData.Filename))
            {
                var traceEntry = archive.CreateEntry("trace.trace64", CompressionLevel.Fastest);
                using var src = new FileStream(project.TraceData.Filename, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536);
                using var dest = traceEntry.Open();
                src.CopyTo(dest);
            }
            else if (project.TraceData?.Trace.Count > 0)
            {
                var traceEntry = archive.CreateEntry("trace.trace64", CompressionLevel.Fastest);
                using var dest = traceEntry.Open();
                TraceWriter.WriteX64dbgTraceToStream(project.TraceData, dest);
            }

            if (project.HasDump && !string.IsNullOrEmpty(project.DumpFilePath) && File.Exists(project.DumpFilePath))
            {
                var dumpEntry = archive.CreateEntry("dump.dmp", CompressionLevel.Fastest);
                using var src = new FileStream(project.DumpFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536);
                using var dest = dumpEntry.Open();
                src.CopyTo(dest);
            }

            if (!string.IsNullOrWhiteSpace(project.DumpulatorScript))
            {
                var scriptEntry = archive.CreateEntry("dumpulator/script.py", CompressionLevel.Optimal);
                using var dest = scriptEntry.Open();
                using var writer = new StreamWriter(dest, Encoding.UTF8);
                writer.Write(project.DumpulatorScript);
            }
        }

        private static string SanitizeEntrySegment(string name)
        {
            foreach (char c in Path.GetInvalidFileNameChars())
                name = name.Replace(c, '_');
            return string.IsNullOrWhiteSpace(name) ? "trace.trace64" : name;
        }
    }

    internal static class PackageProjectLoader
    {
        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNameCaseInsensitive = true
        };

        public static Project OpenProject(Stream stream)
        {
            var project = new Project();
            string sessionDir = ProjectSessionManager.CreateSessionDirectory();

            using var archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);

            var manifestEntry = archive.GetEntry("project.json");
            if (manifestEntry == null)
                throw new InvalidDataException("Invalid .tvproj package: 'project.json' manifest is missing.");

            ProjectManifest? manifest;
            using (var manifestStream = manifestEntry.Open())
            {
                manifest = JsonSerializer.Deserialize<ProjectManifest>(manifestStream, JsonOptions);
            }

            if (manifest == null)
                throw new InvalidDataException("Failed to deserialize 'project.json' manifest.");

            project.Version = manifest.Version;

            if (manifest.Traces != null && manifest.Traces.Count > 0)
            {
                for (int i = 0; i < manifest.Traces.Count; i++)
                {
                    var tab = manifest.Traces[i];
                    string tabSessionDir = Path.Combine(sessionDir, i.ToString());
                    Directory.CreateDirectory(tabSessionDir);

                    var traceEntry = archive.GetEntry(tab.Trace?.EntryPath ?? "");
                    if (traceEntry == null)
                        continue;

                    string traceTargetName = !string.IsNullOrWhiteSpace(tab.Trace?.OriginalFileName)
                        ? Path.GetFileName(tab.Trace.OriginalFileName)
                        : $"trace_{i}.trace64";

                    string extractedTracePath = Path.Combine(tabSessionDir, traceTargetName);
                    using (var src = traceEntry.Open())
                    using (var dst = new FileStream(extractedTracePath, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
                    {
                        src.CopyTo(dst);
                    }

                    var traceData = TraceLoader.OpenX64dbgTrace(extractedTracePath);

                    string? extractedDumpPath = null;
                    string? dumpOrigName = null;
                    if (tab.Dumpulator != null && tab.Dumpulator.HasDump)
                    {
                        var dumpEntry = archive.GetEntry(tab.Dumpulator.DumpEntryPath ?? "");
                        if (dumpEntry != null)
                        {
                            dumpOrigName = !string.IsNullOrWhiteSpace(tab.Dumpulator.DumpOriginalFileName)
                                ? Path.GetFileName(tab.Dumpulator.DumpOriginalFileName)
                                : "dump.dmp";
                            extractedDumpPath = Path.Combine(tabSessionDir, dumpOrigName);
                            using var src = dumpEntry.Open();
                            using var dst = new FileStream(extractedDumpPath, FileMode.Create, FileAccess.Write, FileShare.None, 65536);
                            src.CopyTo(dst);
                        }
                    }

                    string? script = null;
                    if (!string.IsNullOrWhiteSpace(tab.Dumpulator?.ScriptEntryPath))
                    {
                        var scriptEntry = archive.GetEntry(tab.Dumpulator.ScriptEntryPath);
                        if (scriptEntry != null)
                        {
                            using var src = scriptEntry.Open();
                            using var reader = new StreamReader(src, Encoding.UTF8);
                            script = reader.ReadToEnd();
                        }
                    }

                    project.Traces.Add(new ProjectTraceEntry
                    {
                        Id = string.IsNullOrWhiteSpace(tab.Id) ? Guid.NewGuid().ToString("N") : tab.Id,
                        DisplayName = string.IsNullOrWhiteSpace(tab.DisplayName) ? traceTargetName : tab.DisplayName,
                        TraceData = traceData,
                        Notes = tab.Notes ?? "",
                        HiddenRows = tab.HiddenRows != null ? new HashSet<int>(tab.HiddenRows) : [],
                        DeObHiddenRows = tab.DeObHiddenRows != null ? new HashSet<int>(tab.DeObHiddenRows) : [],
                        Bookmarks = tab.Bookmarks ?? [],
                        Comments = tab.Comments?.Select(c => (c.Id, c.Text)).ToList() ?? [],
                        Blocks = tab.Blocks?.Select(b => (b.Id, b.Name)).ToList() ?? [],
                        ScrollTopIndex = tab.ScrollTopIndex,
                        StackAlignmentBase = tab.StackAlignmentBase,
                        StackAlignment = tab.StackAlignment > 0 ? tab.StackAlignment : 8,
                        HeapAlignmentBase = tab.HeapAlignmentBase,
                        HeapAlignment = tab.HeapAlignment > 0 ? tab.HeapAlignment : 8,
                        DumpFilePath = extractedDumpPath,
                        DumpFileName = dumpOrigName,
                        DumpulatorScript = script
                    });
                }

                if (project.Traces.Count == 0)
                    throw new InvalidDataException("Invalid .tvproj package: no trace payloads could be loaded.");

                project.ActiveTraceIndex = Math.Clamp(manifest.ActiveTraceIndex, 0, project.Traces.Count - 1);
                var active = project.Traces[project.ActiveTraceIndex];
                project.TraceData = active.TraceData;
                project.Comments = active.Comments;
                project.HiddenRows = active.HiddenRows;
                project.DeObHiddenRows = active.DeObHiddenRows;
                project.Blocks = active.Blocks;
                project.Bookmarks = active.Bookmarks;
                project.Notes = active.Notes;
                project.DumpFilePath = active.DumpFilePath;
                project.DumpFileName = active.DumpFileName;
                project.DumpulatorScript = active.DumpulatorScript;

                return project;
            }

            // v2 single-trace fallback
            project.Notes = manifest.Notes ?? "";
            project.HiddenRows = manifest.HiddenRows != null ? new HashSet<int>(manifest.HiddenRows) : [];
            project.DeObHiddenRows = manifest.DeObHiddenRows != null ? new HashSet<int>(manifest.DeObHiddenRows) : [];
            project.Bookmarks = manifest.Bookmarks ?? [];
            if (manifest.Comments != null)
                project.Comments = manifest.Comments.Select(c => (c.Id, c.Text)).ToList();
            if (manifest.Blocks != null)
                project.Blocks = manifest.Blocks.Select(b => (b.Id, b.Name)).ToList();

            string traceEntryName = manifest.Trace?.EntryPath ?? "trace.trace64";
            var singleTraceEntry = archive.GetEntry(traceEntryName)
                                   ?? archive.Entries.FirstOrDefault(e => e.FullName.EndsWith(".trace64", StringComparison.OrdinalIgnoreCase));

            if (singleTraceEntry == null)
                throw new InvalidDataException("Invalid .tvproj package: trace payload not found.");

            string singleTraceTargetName = !string.IsNullOrWhiteSpace(manifest.Trace?.OriginalFileName)
                ? Path.GetFileName(manifest.Trace.OriginalFileName)
                : "trace.trace64";

            string singleExtractedTracePath = Path.Combine(sessionDir, singleTraceTargetName);
            using (var src = singleTraceEntry.Open())
            using (var dst = new FileStream(singleExtractedTracePath, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
            {
                src.CopyTo(dst);
            }

            project.TraceData = TraceLoader.OpenX64dbgTrace(singleExtractedTracePath);

            if (manifest.Dumpulator != null && manifest.Dumpulator.HasDump)
            {
                string dumpEntryName = !string.IsNullOrWhiteSpace(manifest.Dumpulator.DumpEntryPath)
                    ? manifest.Dumpulator.DumpEntryPath
                    : "dump.dmp";

                var dumpEntry = archive.GetEntry(dumpEntryName)
                                ?? archive.Entries.FirstOrDefault(e => e.FullName.EndsWith(".dmp", StringComparison.OrdinalIgnoreCase));

                if (dumpEntry != null)
                {
                    string dumpTargetName = !string.IsNullOrWhiteSpace(manifest.Dumpulator.DumpOriginalFileName)
                        ? Path.GetFileName(manifest.Dumpulator.DumpOriginalFileName)
                        : "dump.dmp";

                    string extractedDumpPath = Path.Combine(sessionDir, dumpTargetName);
                    using (var src = dumpEntry.Open())
                    using (var dst = new FileStream(extractedDumpPath, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
                    {
                        src.CopyTo(dst);
                    }

                    project.DumpFilePath = extractedDumpPath;
                    project.DumpFileName = manifest.Dumpulator.DumpOriginalFileName;
                }
            }

            var legacyScriptEntry = archive.GetEntry("dumpulator/script.py")
                                    ?? archive.GetEntry("script.py");
            if (legacyScriptEntry != null)
            {
                using var src = legacyScriptEntry.Open();
                using var reader = new StreamReader(src, Encoding.UTF8);
                project.DumpulatorScript = reader.ReadToEnd();
            }

            project.Traces.Add(new ProjectTraceEntry
            {
                DisplayName = singleTraceTargetName,
                TraceData = project.TraceData,
                Comments = project.Comments,
                HiddenRows = project.HiddenRows,
                DeObHiddenRows = project.DeObHiddenRows,
                Blocks = project.Blocks,
                Bookmarks = project.Bookmarks,
                Notes = project.Notes,
                DumpFilePath = project.DumpFilePath,
                DumpFileName = project.DumpFileName,
                DumpulatorScript = project.DumpulatorScript
            });
            project.ActiveTraceIndex = 0;

            return project;
        }
    }

    #endregion

    #region Legacy Project Loader (v1 TRVI binary)

    internal readonly record struct FileHeader(char[] Magic, int Version, int BlockSize);
    internal readonly record struct BlockDescriptor(char[] SubMagic, int TraceLength);

    internal static class LegacyProjectLoader
    {
        public static Project OpenProject(Stream stream)
        {
            var project = new Project { Version = 1 };
            string sessionDir = ProjectSessionManager.CreateSessionDirectory();

            using var reader = new BinaryReader(stream, Encoding.UTF8, leaveOpen: true);
            var header = ReadHeader(reader);

            if (new string(header.Magic) != "TRVI")
                throw new InvalidDataException("Invalid Magic!");
            if (header.Version != 1)
                throw new InvalidDataException("Invalid Version!");

            byte[] compressedBlock = reader.ReadBytes(header.BlockSize);

            byte[] decompressedBlock;
            using (var compressedStream = new MemoryStream(compressedBlock))
            using (var deflateStream = new DeflateStream(compressedStream, CompressionMode.Decompress))
            using (var decompressedStream = new MemoryStream())
            {
                deflateStream.CopyTo(decompressedStream);
                decompressedBlock = decompressedStream.ToArray();
            }

            BlockDescriptor descriptor;
            byte[] traceDataBlock;
            using (var decompressedMs = new MemoryStream(decompressedBlock))
            using (var decompressedReader = new BinaryReader(decompressedMs))
            {
                descriptor = ReadDescriptor(decompressedReader);
                if (new string(descriptor.SubMagic) != "DESC")
                    throw new InvalidDataException("Invalid SubMagic in descriptor.");

                traceDataBlock = decompressedReader.ReadBytes(descriptor.TraceLength);
            }

            string sessionTraceFilename = Path.Combine(sessionDir, "legacy_trace.trace64");
            File.WriteAllBytes(sessionTraceFilename, traceDataBlock);
            project.TraceData = TraceLoader.OpenX64dbgTrace(sessionTraceFilename);

            using (var decompressedMs = new MemoryStream(decompressedBlock))
            using (var decompressedReader = new BinaryReader(decompressedMs))
            {
                decompressedMs.Position = 0;
                ReadDescriptor(decompressedReader);
                decompressedReader.BaseStream.Seek(descriptor.TraceLength, SeekOrigin.Current);

                project.Comments = ReadComments(decompressedReader);
                project.HiddenRows = ReadHiddenRows(decompressedReader);
                project.DeObHiddenRows = ReadHiddenRows(decompressedReader);
                project.Blocks = ReadBlocks(decompressedReader);
                project.Notes = ReadNotes(decompressedReader);
            }

            project.Traces.Add(new ProjectTraceEntry
            {
                DisplayName = "legacy_trace.trace64",
                TraceData = project.TraceData,
                Comments = project.Comments,
                HiddenRows = project.HiddenRows,
                DeObHiddenRows = project.DeObHiddenRows,
                Blocks = project.Blocks,
                Notes = project.Notes
            });
            project.ActiveTraceIndex = 0;

            return project;
        }

        private static FileHeader ReadHeader(BinaryReader reader) =>
            new(reader.ReadChars(4), reader.ReadInt32(), reader.ReadInt32());

        private static BlockDescriptor ReadDescriptor(BinaryReader reader) =>
            new(reader.ReadChars(4), reader.ReadInt32());

        private static List<(int Id, string Text)> ReadComments(BinaryReader reader)
        {
            int commentCount = reader.ReadInt32();
            var comments = new List<(int, string)>(commentCount);
            for (int i = 0; i < commentCount; i++)
            {
                int id = reader.ReadInt32();
                short len = reader.ReadInt16();
                string comment = new string(reader.ReadChars(len));
                comments.Add((id, comment));
            }
            return comments;
        }

        private static HashSet<int> ReadHiddenRows(BinaryReader reader)
        {
            int hiddenRowCount = reader.ReadInt32();
            var hiddenRows = new HashSet<int>(hiddenRowCount);
            for (int i = 0; i < hiddenRowCount; i++)
                hiddenRows.Add(reader.ReadInt32());
            return hiddenRows;
        }

        private static List<(int Id, string Name)> ReadBlocks(BinaryReader reader)
        {
            int blockCount = reader.ReadInt32();
            var blocks = new List<(int, string)>(blockCount);
            for (int i = 0; i < blockCount; i++)
            {
                int id = reader.ReadInt32();
                short len = reader.ReadInt16();
                string block = new string(reader.ReadChars(len));
                blocks.Add((id, block));
            }
            return blocks;
        }

        private static string ReadNotes(BinaryReader reader) =>
            Encoding.UTF8.GetString(reader.ReadBytes((int)(reader.BaseStream.Length - reader.BaseStream.Position)));
    }

    #endregion
}
