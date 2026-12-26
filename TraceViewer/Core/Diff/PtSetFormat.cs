using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using Gee.External.Capstone.X86;

namespace TraceViewer.Core.Diff
{
    public readonly record struct PtSetEdge(
        ushort SrcModIdx,
        uint SrcRva,
        ushort DstModIdx,
        uint DstRva,
        uint HitCount);

    public sealed class PtSetSample
    {
        public byte Group { get; init; } // 0 = A, 1 = B
        public bool Wrapped { get; init; }
        public uint SampleIndex { get; init; }
        public List<PtSetEdge> Edges { get; init; } = [];
    }

    public sealed class PtSetOpcodeEntry
    {
        public ushort ModIdx { get; init; }
        public uint Rva { get; init; }
        public byte[] Bytes { get; init; } = [];
    }

    public sealed class PtSetDocument
    {
        public const ushort InvalidModIdx = 0xFFFF;
        public const ushort CurrentVersion = 1;
        public static readonly byte[] MagicBytes = "PTST"u8.ToArray();

        public string FilePath { get; set; } = "";
        public string GroupNameA { get; set; } = "A";
        public string GroupNameB { get; set; } = "B";
        public List<string> Modules { get; set; } = [];
        public List<PtSetSample> Samples { get; set; } = [];
        public List<PtSetOpcodeEntry> Opcodes { get; set; } = [];
        public Dictionary<(ushort ModIdx, uint Rva), string> DisasmMap { get; set; } = new();

        public int CountA
        {
            get
            {
                int n = 0;
                foreach (var s in Samples) if (s.Group == 0) n++;
                return n;
            }
        }

        public int CountB
        {
            get
            {
                int n = 0;
                foreach (var s in Samples) if (s.Group == 1) n++;
                return n;
            }
        }

        public string FormatLocation(ushort modIdx, uint rva)
        {
            if (modIdx == InvalidModIdx)
                return rva == 0 ? "<end>" : $"0x{rva:X}";
            string name = modIdx < Modules.Count ? Modules[modIdx] : $"mod{modIdx}";
            return $"{name}+0x{rva:X}";
        }

        public void EnsureDisassembled()
        {
            if (Opcodes.Count == 0 || DisasmMap.Count >= Opcodes.Count)
                return;

            using var dis = TraceLoader.CreateX64Disassembler();
            var sb = new StringBuilder(64);
            foreach (var op in Opcodes)
            {
                var key = (op.ModIdx, op.Rva);
                if (DisasmMap.ContainsKey(key) || op.Bytes.Length == 0)
                    continue;
                try
                {
                    var ins = dis.Disassemble(op.Bytes, op.Rva);
                    if (ins != null && ins.Length > 0 && ins[0].Bytes != null && ins[0].Bytes.Length > 0)
                    {
                        DisasmMap[key] = TraceLoader.DisassembleFormatted(dis, ins[0].Bytes, op.Rva, sb);
                    }
                }
                catch
                {
                    DisasmMap[key] = "";
                }
            }
        }

        public static void Save(PtSetDocument doc, string filePath)
        {
            string? dir = Path.GetDirectoryName(filePath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            using var fs = new FileStream(filePath, FileMode.Create, FileAccess.Write, FileShare.None);
            using var bw = new BinaryWriter(fs, Encoding.UTF8, false);

            bw.Write(MagicBytes);
            bw.Write(CurrentVersion);
            bw.Write((ushort)0); // flags
            bw.Write((uint)doc.Modules.Count);
            bw.Write((uint)doc.Samples.Count);

            WriteStr32(bw, doc.GroupNameA);
            WriteStr32(bw, doc.GroupNameB);

            foreach (var m in doc.Modules)
            {
                byte[] mb = Encoding.UTF8.GetBytes(m ?? "");
                if (mb.Length > 65535) mb = mb[..65535];
                bw.Write((ushort)mb.Length);
                bw.Write(mb);
            }

            foreach (var s in doc.Samples)
            {
                bw.Write(s.Group);
                bw.Write(s.Wrapped ? (byte)1 : (byte)0);
                bw.Write((ushort)0);
                bw.Write(s.SampleIndex);
                bw.Write((uint)s.Edges.Count);
                foreach (var e in s.Edges)
                {
                    bw.Write(e.SrcModIdx);
                    bw.Write(e.SrcRva);
                    bw.Write(e.DstModIdx);
                    bw.Write(e.DstRva);
                    bw.Write(e.HitCount);
                }
            }

            bw.Write((uint)doc.Opcodes.Count);
            foreach (var op in doc.Opcodes)
            {
                bw.Write(op.ModIdx);
                bw.Write(op.Rva);
                int len = Math.Min(op.Bytes.Length, 15);
                bw.Write((byte)len);
                if (len > 0)
                    bw.Write(op.Bytes, 0, len);
            }

            doc.FilePath = filePath;
        }

        public static PtSetDocument Load(string filePath)
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var br = new BinaryReader(fs, Encoding.UTF8, false);

            byte[] magic = br.ReadBytes(4);
            if (magic.Length != 4 || magic[0] != (byte)'P' || magic[1] != (byte)'T' || magic[2] != (byte)'S' || magic[3] != (byte)'T')
                throw new InvalidDataException("Invalid .ptset file magic (expected 'PTST').");

            ushort version = br.ReadUInt16();
            if (version != CurrentVersion)
                throw new InvalidDataException($"Unsupported .ptset version: {version}");

            _ = br.ReadUInt16(); // flags
            uint moduleCount = br.ReadUInt32();
            uint sampleCount = br.ReadUInt32();

            var doc = new PtSetDocument
            {
                FilePath = filePath,
                GroupNameA = ReadStr32(br),
                GroupNameB = ReadStr32(br),
                Modules = new List<string>((int)Math.Min(moduleCount, 4096)),
                Samples = new List<PtSetSample>((int)Math.Min(sampleCount, 1024))
            };

            for (uint i = 0; i < moduleCount; i++)
            {
                ushort nameLen = br.ReadUInt16();
                byte[] nameBytes = nameLen > 0 ? br.ReadBytes(nameLen) : [];
                doc.Modules.Add(Encoding.UTF8.GetString(nameBytes));
            }

            for (uint i = 0; i < sampleCount; i++)
            {
                byte group = br.ReadByte();
                bool wrapped = br.ReadByte() != 0;
                _ = br.ReadUInt16();
                uint sampleIdx = br.ReadUInt32();
                uint edgeCount = br.ReadUInt32();
                var edges = new List<PtSetEdge>((int)Math.Min(edgeCount, 65536));
                for (uint e = 0; e < edgeCount; e++)
                {
                    ushort sm = br.ReadUInt16();
                    uint sr = br.ReadUInt32();
                    ushort dm = br.ReadUInt16();
                    uint dr = br.ReadUInt32();
                    uint hc = br.ReadUInt32();
                    edges.Add(new PtSetEdge(sm, sr, dm, dr, hc));
                }
                doc.Samples.Add(new PtSetSample
                {
                    Group = group,
                    Wrapped = wrapped,
                    SampleIndex = sampleIdx,
                    Edges = edges
                });
            }

            if (fs.Position < fs.Length)
            {
                uint opCount = br.ReadUInt32();
                doc.Opcodes = new List<PtSetOpcodeEntry>((int)Math.Min(opCount, 65536));
                for (uint i = 0; i < opCount && fs.Position < fs.Length; i++)
                {
                    ushort modIdx = br.ReadUInt16();
                    uint rva = br.ReadUInt32();
                    byte opLen = br.ReadByte();
                    byte[] bytes = opLen > 0 ? br.ReadBytes(opLen) : [];
                    doc.Opcodes.Add(new PtSetOpcodeEntry
                    {
                        ModIdx = modIdx,
                        Rva = rva,
                        Bytes = bytes
                    });
                }
            }

            doc.EnsureDisassembled();
            return doc;
        }

        private static void WriteStr32(BinaryWriter bw, string s)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(s ?? "");
            bw.Write((uint)bytes.Length);
            if (bytes.Length > 0)
                bw.Write(bytes);
        }

        private static string ReadStr32(BinaryReader br)
        {
            uint len = br.ReadUInt32();
            if (len == 0) return "";
            if (len > 65536) throw new InvalidDataException($"Invalid string length in .ptset: {len}");
            return Encoding.UTF8.GetString(br.ReadBytes((int)len));
        }
    }
}
