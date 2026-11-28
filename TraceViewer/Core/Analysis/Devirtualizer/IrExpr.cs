using System;
using System.Collections.Generic;
using System.Numerics;
using System.Text;

namespace TraceViewer.Core.Analysis.Devirtualizer
{
    public enum IrOp
    {
        Const,
        SymReg,
        Load,
        CallResult,
        Opaque,

        // Unary
        Not,
        Neg,
        Bswap,
        Popcnt,
        Bsf,
        Bsr,
        Parity, // 1-bit even parity of low 8 bits (x86 PF: 1 if even number of set bits in low byte)

        // Width / Bitwise Extraction & Composition
        Extract, // Extract(A, Offset, Bits)
        ZExt,    // ZExt(A, Bits)
        SExt,    // SExt(A, Bits)
        Concat,  // Concat(hi=A, lo=B) -> Bits = A.Bits + B.Bits

        // Binary Arithmetic
        Add,
        Sub,
        Mul,
        UMulHi,
        SMulHi,
        UDiv,
        SDiv,
        URem,
        SRem,

        // Binary Bitwise & Shifts/Rotates
        And,
        Or,
        Xor,
        Shl,
        LShr,
        AShr,
        Rol,
        Ror,

        // Comparisons (always Bits == 1)
        Eq,
        Ne,
        Ult,
        Ule,
        Slt,
        Sle,

        // Ternary
        Select // Select(cond=A (1-bit), trueVal=B, falseVal=C)
    }

    public sealed class IrExpr
    {
        public int Id { get; }
        public IrOp Op { get; }
        public int Bits { get; }
        public ulong ConcreteValue { get; }
        public ulong KnownZero { get; }
        public ulong KnownOne { get; }
        public int OriginRowId { get; }
        public int Cost { get; }
        public bool HasSymbolicInput { get; }

        public IrExpr? A { get; }
        public IrExpr? B { get; }
        public IrExpr? C { get; }

        public ulong Imm { get; }
        public int Offset { get; }
        public string? Name { get; }
        public ulong ConcreteAddress { get; }
        public string? Segment { get; }
        public IrExpr[]? ExtraArgs { get; }

        internal IrExpr(
            int id,
            IrOp op,
            int bits,
            ulong concreteValue,
            ulong knownZero,
            ulong knownOne,
            int originRowId,
            int cost,
            bool hasSymbolicInput,
            IrExpr? a = null,
            IrExpr? b = null,
            IrExpr? c = null,
            ulong imm = 0,
            int offset = 0,
            string? name = null,
            ulong concreteAddress = 0,
            string? segment = null,
            IrExpr[]? extraArgs = null)
        {
            Id = id;
            Op = op;
            Bits = bits;
            ulong mask = IrBitMath.Mask(bits);
            ConcreteValue = concreteValue & mask;
            KnownZero = knownZero & mask;
            KnownOne = knownOne & mask;
            OriginRowId = originRowId;
            Cost = cost > 100_000 ? 100_000 : (cost < 0 ? 100_000 : cost);
            HasSymbolicInput = hasSymbolicInput;
            A = a;
            B = b;
            C = c;
            Imm = imm;
            Offset = offset;
            Name = name;
            ConcreteAddress = concreteAddress;
            Segment = segment;
            ExtraArgs = extraArgs;
        }

        public bool IsConst => Op == IrOp.Const;
        public bool IsZero => Op == IrOp.Const && ConcreteValue == 0;
        public bool IsOne => Op == IrOp.Const && ConcreteValue == 1;
        public bool IsAllOnes => Op == IrOp.Const && ConcreteValue == IrBitMath.Mask(Bits);

        public override string ToString()
        {
            var sb = new StringBuilder(64);
            int budget = 64;
            FormatBounded(sb, 0, ref budget);
            return sb.ToString();
        }

        private void FormatBounded(StringBuilder sb, int depth, ref int budget)
        {
            if (sb.Length >= 256 || budget <= 0 || depth > 14)
            {
                sb.Append("...");
                return;
            }
            budget--;

            switch (Op)
            {
                case IrOp.Const:
                    sb.Append("0x").Append(ConcreteValue.ToString("X"));
                    break;
                case IrOp.SymReg:
                    sb.Append(Name ?? "sym");
                    break;
                case IrOp.Load:
                    if (Segment != null) sb.Append(Segment).Append(':');
                    else sb.Append("Load").Append(Bits);
                    sb.Append('[');
                    if (A != null) A.FormatBounded(sb, depth + 1, ref budget);
                    else sb.Append("0x").Append(ConcreteAddress.ToString("X"));
                    sb.Append(']');
                    if (Segment != null) sb.Append(':').Append(Bits);
                    break;
                case IrOp.CallResult:
                    sb.Append(Name ?? "call_ret");
                    break;
                case IrOp.Opaque:
                    sb.Append(Name ?? "opaque").Append("(...)");
                    break;
                case IrOp.Not:
                    sb.Append("~("); A!.FormatBounded(sb, depth + 1, ref budget); sb.Append(')');
                    break;
                case IrOp.Neg:
                    sb.Append("-("); A!.FormatBounded(sb, depth + 1, ref budget); sb.Append(')');
                    break;
                case IrOp.Bswap:
                    sb.Append("bswap").Append(Bits).Append('('); A!.FormatBounded(sb, depth + 1, ref budget); sb.Append(')');
                    break;
                case IrOp.Popcnt:
                    sb.Append("popcnt("); A!.FormatBounded(sb, depth + 1, ref budget); sb.Append(')');
                    break;
                case IrOp.Bsf:
                    sb.Append("bsf("); A!.FormatBounded(sb, depth + 1, ref budget); sb.Append(')');
                    break;
                case IrOp.Bsr:
                    sb.Append("bsr("); A!.FormatBounded(sb, depth + 1, ref budget); sb.Append(')');
                    break;
                case IrOp.Parity:
                    sb.Append("parity8("); A!.FormatBounded(sb, depth + 1, ref budget); sb.Append(')');
                    break;
                case IrOp.Extract:
                    A!.FormatBounded(sb, depth + 1, ref budget);
                    sb.Append('[');
                    if (Offset == 0) sb.Append(Bits - 1).Append(":0]");
                    else sb.Append(Offset + Bits - 1).Append(':').Append(Offset).Append(']');
                    break;
                case IrOp.ZExt:
                    sb.Append("zext").Append(Bits).Append('('); A!.FormatBounded(sb, depth + 1, ref budget); sb.Append(')');
                    break;
                case IrOp.SExt:
                    sb.Append("sext").Append(Bits).Append('('); A!.FormatBounded(sb, depth + 1, ref budget); sb.Append(')');
                    break;
                case IrOp.Concat:
                    sb.Append("concat("); A!.FormatBounded(sb, depth + 1, ref budget); sb.Append(", "); B!.FormatBounded(sb, depth + 1, ref budget); sb.Append(')');
                    break;
                case IrOp.Rol or IrOp.Ror or IrOp.UMulHi or IrOp.SMulHi:
                    sb.Append(Op == IrOp.Rol ? "rol(" : Op == IrOp.Ror ? "ror(" : Op == IrOp.UMulHi ? "umulhi(" : "smulhi(");
                    A!.FormatBounded(sb, depth + 1, ref budget); sb.Append(", "); B!.FormatBounded(sb, depth + 1, ref budget); sb.Append(')');
                    break;
                case IrOp.Select:
                    sb.Append('('); A!.FormatBounded(sb, depth + 1, ref budget); sb.Append(" ? ");
                    B!.FormatBounded(sb, depth + 1, ref budget); sb.Append(" : ");
                    C!.FormatBounded(sb, depth + 1, ref budget); sb.Append(')');
                    break;
                default:
                {
                    string sym = Op switch
                    {
                        IrOp.Add => " + ",
                        IrOp.Sub => " - ",
                        IrOp.Mul => " * ",
                        IrOp.UDiv => " /u ",
                        IrOp.SDiv => " /s ",
                        IrOp.URem => " %u ",
                        IrOp.SRem => " %s ",
                        IrOp.And => " & ",
                        IrOp.Or => " | ",
                        IrOp.Xor => " ^ ",
                        IrOp.Shl => " << ",
                        IrOp.LShr => " >>u ",
                        IrOp.AShr => " >>s ",
                        IrOp.Eq => " == ",
                        IrOp.Ne => " != ",
                        IrOp.Ult => " <u ",
                        IrOp.Ule => " <=u ",
                        IrOp.Slt => " <s ",
                        IrOp.Sle => " <=s ",
                        _ => null!
                    };
                    if (sym != null && A != null && B != null)
                    {
                        sb.Append('('); A.FormatBounded(sb, depth + 1, ref budget); sb.Append(sym); B.FormatBounded(sb, depth + 1, ref budget); sb.Append(')');
                    }
                    else
                    {
                        sb.Append(Op);
                    }
                    break;
                }
            }
        }
    }

    public static class IrBitMath
    {
        public static ulong Mask(int bits)
        {
            if (bits <= 0) return 0;
            if (bits >= 64) return ulong.MaxValue;
            return (1UL << bits) - 1UL;
        }

        public static ulong SignBit(int bits)
        {
            if (bits <= 0 || bits > 64) return 0;
            return 1UL << (bits - 1);
        }

        public static ulong SignExtend(ulong val, int fromBits, int toBits = 64)
        {
            ulong mFrom = Mask(fromBits);
            ulong v = val & mFrom;
            if (fromBits > 0 && fromBits < toBits && (v & SignBit(fromBits)) != 0)
            {
                v |= ~mFrom;
            }
            return v & Mask(toBits);
        }

        public static long SignExtendSigned(ulong val, int bits)
        {
            return unchecked((long)SignExtend(val, bits, 64));
        }

        public static ulong SafeShl(ulong val, ulong shift, int bits)
        {
            if (bits <= 0) return 0;
            if (shift >= (ulong)bits) return 0;
            return (val << (int)shift) & Mask(bits);
        }

        public static ulong SafeLShr(ulong val, ulong shift, int bits)
        {
            if (bits <= 0) return 0;
            ulong masked = val & Mask(bits);
            if (shift >= (ulong)bits) return 0;
            return masked >> (int)shift;
        }

        public static ulong SafeAShr(ulong val, ulong shift, int bits)
        {
            if (bits <= 0) return 0;
            ulong signed = SignExtend(val, bits, 64);
            if (shift >= 64)
                return ((long)signed < 0) ? Mask(bits) : 0UL;
            ulong shifted = unchecked((ulong)((long)signed >> (int)shift));
            return shifted & Mask(bits);
        }

        public static ulong SafeRol(ulong val, ulong shift, int bits)
        {
            if (bits <= 0) return 0;
            ulong m = Mask(bits);
            ulong v = val & m;
            int rot = (int)(shift % (ulong)bits);
            if (rot == 0) return v;
            return ((v << rot) | (v >> (bits - rot))) & m;
        }

        public static ulong SafeRor(ulong val, ulong shift, int bits)
        {
            if (bits <= 0) return 0;
            ulong m = Mask(bits);
            ulong v = val & m;
            int rot = (int)(shift % (ulong)bits);
            if (rot == 0) return v;
            return ((v >> rot) | (v << (bits - rot))) & m;
        }

        public static ulong ComputeParity8(byte b)
        {
            // x86 PF = 1 when low 8 bits have an EVEN number of 1 bits
            return (BitOperations.PopCount(b) & 1) == 0 ? 1UL : 0UL;
        }

        public static ulong ByteSwap(ulong val, int bits)
        {
            return bits switch
            {
                64 => BinaryPrimitivesReverse64(val),
                32 => BinaryPrimitivesReverse32((uint)val),
                16 => 0UL, // x86 bswap r16 is undefined and zeroes the 16-bit register on Intel/AMD
                _ => val & Mask(bits)
            };
        }

        private static ulong BinaryPrimitivesReverse64(ulong v)
        {
            return System.Buffers.Binary.BinaryPrimitives.ReverseEndianness(v);
        }

        private static ulong BinaryPrimitivesReverse32(uint v)
        {
            return System.Buffers.Binary.BinaryPrimitives.ReverseEndianness(v);
        }

        public static ulong ComputeUMulHi(ulong a, ulong b, int bits)
        {
            if (bits == 64)
            {
                UInt128 prod = (UInt128)a * (UInt128)b;
                return (ulong)(prod >> 64);
            }
            ulong m = Mask(bits);
            UInt128 p = (UInt128)(a & m) * (UInt128)(b & m);
            return (ulong)(p >> bits) & m;
        }

        public static ulong ComputeSMulHi(ulong a, ulong b, int bits)
        {
            if (bits == 64)
            {
                Int128 sa = (long)a;
                Int128 sb = (long)b;
                Int128 prod = sa * sb;
                return (ulong)(prod >> 64);
            }
            Int128 s1 = SignExtendSigned(a, bits);
            Int128 s2 = SignExtendSigned(b, bits);
            Int128 p = s1 * s2;
            return (ulong)(p >> bits) & Mask(bits);
        }
    }

    public sealed class IrArena
    {
        private readonly struct NodeKey : IEquatable<NodeKey>
        {
            public readonly IrOp Op;
            public readonly int Bits;
            public readonly int AId;
            public readonly int BId;
            public readonly int CId;
            public readonly ulong Imm;
            public readonly int Offset;
            public readonly ulong ConcreteAddr;
            public readonly string? Name;
            public readonly string? Segment;

            public NodeKey(
                IrOp op,
                int bits,
                int aId,
                int bId,
                int cId,
                ulong imm,
                int offset,
                ulong concreteAddr,
                string? name,
                string? segment)
            {
                Op = op;
                Bits = bits;
                AId = aId;
                BId = bId;
                CId = cId;
                Imm = imm;
                Offset = offset;
                ConcreteAddr = concreteAddr;
                Name = name;
                Segment = segment;
            }

            public bool Equals(NodeKey other) =>
                Op == other.Op &&
                Bits == other.Bits &&
                AId == other.AId &&
                BId == other.BId &&
                CId == other.CId &&
                Imm == other.Imm &&
                Offset == other.Offset &&
                ConcreteAddr == other.ConcreteAddr &&
                string.Equals(Name, other.Name, StringComparison.Ordinal) &&
                string.Equals(Segment, other.Segment, StringComparison.Ordinal);

            public override bool Equals(object? obj) => obj is NodeKey k && Equals(k);

            public override int GetHashCode()
            {
                var hc = new HashCode();
                hc.Add(Op);
                hc.Add(Bits);
                hc.Add(AId);
                hc.Add(BId);
                hc.Add(CId);
                hc.Add(Imm);
                hc.Add(Offset);
                hc.Add(ConcreteAddr);
                hc.Add(Name, StringComparer.Ordinal);
                hc.Add(Segment, StringComparer.Ordinal);
                return hc.ToHashCode();
            }
        }

        private readonly Dictionary<NodeKey, IrExpr> _intern = new();
        private readonly Dictionary<(int NodeId, int Offset, int Width), IrExpr> _extractCache = new();
        private readonly List<IrExpr> _allNodes = new();
        private int _nextId = 1;

        public IReadOnlyList<IrExpr> AllNodes => _allNodes;

        private IrExpr Intern(
            IrOp op,
            int bits,
            ulong concreteVal,
            ulong knownZero,
            ulong knownOne,
            int originRowId,
            int cost,
            bool hasSym,
            IrExpr? a = null,
            IrExpr? b = null,
            IrExpr? c = null,
            ulong imm = 0,
            int offset = 0,
            string? name = null,
            ulong concreteAddress = 0,
            string? segment = null,
            IrExpr[]? extraArgs = null)
        {
            ulong mask = IrBitMath.Mask(bits);
            concreteVal &= mask;
            knownZero &= mask;
            knownOne &= mask;
            // Ensure consistency
            knownZero &= ~knownOne;

            // If all bits are known, collapse directly to Const
            if (op != IrOp.Const && (knownZero | knownOne) == mask)
            {
                return Const(knownOne, bits, originRowId);
            }

            bool canHashCons = extraArgs == null && op != IrOp.Opaque && op != IrOp.CallResult;
            if (canHashCons)
            {
                var key = new NodeKey(
                    op,
                    bits,
                    a?.Id ?? 0,
                    b?.Id ?? 0,
                    c?.Id ?? 0,
                    imm,
                    offset,
                    concreteAddress,
                    name,
                    segment);

                if (_intern.TryGetValue(key, out var existing))
                {
                    if (existing.ConcreteValue == concreteVal)
                        return existing;
                }

                var created = new IrExpr(
                    _nextId++, op, bits, concreteVal, knownZero, knownOne,
                    originRowId, cost, hasSym, a, b, c, imm, offset, name, concreteAddress, segment, extraArgs);
                _intern[key] = created;
                _allNodes.Add(created);
                return created;
            }
            else
            {
                var created = new IrExpr(
                    _nextId++, op, bits, concreteVal, knownZero, knownOne,
                    originRowId, cost, hasSym, a, b, c, imm, offset, name, concreteAddress, segment, extraArgs);
                _allNodes.Add(created);
                return created;
            }
        }

        public IrExpr Const(ulong val, int bits, int originRowId = -1)
        {
            ulong mask = IrBitMath.Mask(bits);
            ulong v = val & mask;
            var key = new NodeKey(IrOp.Const, bits, 0, 0, 0, v, 0, 0, null, null);
            if (_intern.TryGetValue(key, out var existing))
                return existing;

            var node = new IrExpr(
                _nextId++, IrOp.Const, bits, v, (~v) & mask, v,
                originRowId, cost: 0, hasSymbolicInput: false, imm: v);
            _intern[key] = node;
            _allNodes.Add(node);
            return node;
        }

        public IrExpr SymReg(string regName, int bits, ulong concreteVal, int originRowId = -1)
        {
            return Intern(
                IrOp.SymReg, bits, concreteVal, 0, 0, originRowId,
                cost: 1, hasSym: true, name: regName);
        }

        public IrExpr SymInput(string name, int bits, int originId = -1)
        {
            ulong h = 14695981039346656037UL;
            foreach (char ch in name)
            {
                h ^= ch;
                h *= 1099511628211UL;
            }
            h += 0x9E3779B97F4A7C15UL;
            h = (h ^ (h >> 30)) * 0xBF58476D1CE4E5B9UL;
            h = (h ^ (h >> 27)) * 0x94D049BB133111EBUL;
            h ^= h >> 31;
            if (h == 0) h = 0x9E3779B97F4A7C15UL;
            return SymReg(name, bits, h & IrBitMath.Mask(bits), originId);
        }

        public IrExpr Load(IrExpr? addrExpr, ulong concreteAddr, int bits, ulong observedVal, int originRowId, string? segment = null)
        {
            // Keep symbolic address expression if present, otherwise use concrete address
            return Intern(
                IrOp.Load, bits, observedVal, 0, 0, originRowId,
                cost: 2, hasSym: true, a: addrExpr, concreteAddress: concreteAddr, segment: segment);
        }

        public IrExpr CallResult(string name, int bits, ulong observedVal, int originRowId, IrExpr[]? args = null)
        {
            return Intern(
                IrOp.CallResult, bits, observedVal, 0, 0, originRowId,
                cost: 2, hasSym: true, name: name, extraArgs: args);
        }

        public IrExpr Opaque(string name, int bits, ulong observedVal, int originRowId, IrExpr[]? inputs = null)
        {
            return Intern(
                IrOp.Opaque, bits, observedVal, 0, 0, originRowId,
                cost: 3, hasSym: true, name: name, extraArgs: inputs);
        }

        // ==================== UNARY ====================

        public IrExpr Not(IrExpr x, int rowId = -1)
        {
            int bits = x.Bits;
            ulong mask = IrBitMath.Mask(bits);
            if (x.IsConst) return Const((~x.ConcreteValue) & mask, bits, rowId);
            if (x.Op == IrOp.Not && x.A != null) return x.A;

            // ~(-x) == x - 1
            if (x.Op == IrOp.Neg && x.A != null)
                return Sub(x.A, Const(1, bits, rowId), rowId);

            // ~(a + C) -> (-1 - C) - a
            if (x.Op == IrOp.Add && x.A != null && x.B != null && x.B.IsConst)
            {
                ulong k = (~x.B.ConcreteValue) & mask;
                return Sub(Const(k, bits, rowId), x.A, rowId);
            }

            // ~(C - a) -> a - (C + 1)
            if (x.Op == IrOp.Sub && x.A != null && x.B != null && x.A.IsConst)
            {
                ulong k = (x.A.ConcreteValue + 1) & mask;
                return Sub(x.B, Const(k, bits, rowId), rowId);
            }

            // ~(SExt(bit1, W)) -> SExt(Not(bit1), W)
            if (x.Op == IrOp.SExt && x.A != null && x.A.Bits == 1)
                return SExt(Not(x.A, rowId), bits, rowId);

            if (x.Op == IrOp.Select && x.A != null && x.B != null && x.C != null && x.B.IsConst && x.C.IsConst)
                return Select(x.A, Not(x.B, rowId), Not(x.C, rowId), rowId);

            // ~(ZExt(bit1, W) - 1) -> SExt(bit1, W)  (used by VMProtect vJcc mask!)
            if (x.Op == IrOp.Add && x.A != null && x.B != null &&
                x.A.Op == IrOp.ZExt && x.A.A != null && x.A.A.Bits == 1 &&
                x.B.IsAllOnes)
                return SExt(x.A.A, bits, rowId);

            // De Morgan on SExt(bit1) OR-mask: ~(SExt(bit1) | y) -> Select(bit1, 0, ~y)
            if (x.Op == IrOp.Or && x.A != null && x.B != null)
            {
                if (x.A.Op == IrOp.SExt && x.A.A != null && x.A.A.Bits == 1)
                    return Select(x.A.A, Const(0, bits, rowId), Not(x.B, rowId), rowId);
                if (x.B.Op == IrOp.SExt && x.B.A != null && x.B.A.Bits == 1)
                    return Select(x.B.A, Const(0, bits, rowId), Not(x.A, rowId), rowId);
            }

            // Safe De Morgan / push Not into Concat when at least one half simplifies or is Const
            if (x.Op == IrOp.Concat && x.A != null && x.B != null &&
                (x.A.IsConst || x.B.IsConst || x.A.Op == IrOp.Not || x.B.Op == IrOp.Not))
                return Concat(Not(x.A, rowId), Not(x.B, rowId), rowId);

            // Comparison negation
            if (bits == 1 && x.A != null && x.B != null)
            {
                switch (x.Op)
                {
                    case IrOp.Eq: return Ne(x.A, x.B, rowId);
                    case IrOp.Ne: return Eq(x.A, x.B, rowId);
                    case IrOp.Ult: return Ule(x.B, x.A, rowId);
                    case IrOp.Ule: return Ult(x.B, x.A, rowId);
                    case IrOp.Slt: return Sle(x.B, x.A, rowId);
                    case IrOp.Sle: return Slt(x.B, x.A, rowId);
                }
            }

            ulong val = (~x.ConcreteValue) & mask;
            return Intern(IrOp.Not, bits, val, x.KnownOne, x.KnownZero, rowId, x.Cost + 1, x.HasSymbolicInput, a: x);
        }

        public IrExpr Neg(IrExpr x, int rowId = -1)
        {
            int bits = x.Bits;
            ulong mask = IrBitMath.Mask(bits);
            if (x.IsConst) return Const((0UL - x.ConcreteValue) & mask, bits, rowId);
            if (x.Op == IrOp.Neg && x.A != null) return x.A;
            if (x.Op == IrOp.Sub && x.A != null && x.B != null) return Sub(x.B, x.A, rowId);

            // -(~x) == x + 1
            if (x.Op == IrOp.Not && x.A != null)
                return Add(x.A, Const(1, bits, rowId), rowId);

            // -(ZExt(bit1, W)) -> SExt(bit1, W)  (0 -> 0, 1 -> -1)
            if (x.Op == IrOp.ZExt && x.A != null && x.A.Bits == 1)
                return SExt(x.A, bits, rowId);

            // -(x + C) -> (-C) - x
            if (x.Op == IrOp.Add && x.A != null && x.B != null && x.B.IsConst)
            {
                ulong negC = (0UL - x.B.ConcreteValue) & mask;
                return Sub(Const(negC, bits, rowId), x.A, rowId);
            }

            if (x.Op == IrOp.Select && x.A != null && x.B != null && x.C != null && x.B.IsConst && x.C.IsConst)
                return Select(x.A, Neg(x.B, rowId), Neg(x.C, rowId), rowId);

            ulong val = (0UL - x.ConcreteValue) & mask;
            ulong kz = ComputeNegKnownZero(x.KnownZero, bits);
            return Intern(IrOp.Neg, bits, val, kz, 0, rowId, x.Cost + 1, x.HasSymbolicInput, a: x);
        }

        public IrExpr Bswap(IrExpr x, int rowId = -1)
        {
            int bits = x.Bits;
            if (bits == 16) return Const(0, 16, rowId); // x86 bswap r16 produces 0
            if (x.IsConst) return Const(IrBitMath.ByteSwap(x.ConcreteValue, bits), bits, rowId);
            if (x.Op == IrOp.Bswap && x.A != null && x.A.Bits == bits) return x.A;

            ulong val = IrBitMath.ByteSwap(x.ConcreteValue, bits);
            ulong kz = IrBitMath.ByteSwap(x.KnownZero, bits);
            ulong ko = IrBitMath.ByteSwap(x.KnownOne, bits);
            return Intern(IrOp.Bswap, bits, val, kz, ko, rowId, x.Cost + 1, x.HasSymbolicInput, a: x);
        }

        public IrExpr Popcnt(IrExpr x, int rowId = -1)
        {
            int bits = x.Bits;
            if (x.IsConst) return Const((ulong)BitOperations.PopCount(x.ConcreteValue & IrBitMath.Mask(bits)), bits, rowId);
            ulong val = (ulong)BitOperations.PopCount(x.ConcreteValue & IrBitMath.Mask(bits));
            return Intern(IrOp.Popcnt, bits, val, 0, 0, rowId, x.Cost + 1, x.HasSymbolicInput, a: x);
        }

        public IrExpr Bsf(IrExpr x, int rowId = -1)
        {
            int bits = x.Bits;
            ulong masked = x.ConcreteValue & IrBitMath.Mask(bits);
            ulong val = masked == 0 ? 0 : (ulong)BitOperations.TrailingZeroCount(masked);
            if (x.IsConst) return Const(val, bits, rowId);
            return Intern(IrOp.Bsf, bits, val, 0, 0, rowId, x.Cost + 1, x.HasSymbolicInput, a: x);
        }

        public IrExpr Bsr(IrExpr x, int rowId = -1)
        {
            int bits = x.Bits;
            ulong masked = x.ConcreteValue & IrBitMath.Mask(bits);
            ulong val = masked == 0 ? 0 : (ulong)(63 - BitOperations.LeadingZeroCount(masked));
            if (x.IsConst) return Const(val, bits, rowId);
            return Intern(IrOp.Bsr, bits, val, 0, 0, rowId, x.Cost + 1, x.HasSymbolicInput, a: x);
        }

        public IrExpr Parity(IrExpr x, int rowId = -1)
        {
            IrExpr low8 = x.Bits >= 8 ? Extract(x, 0, 8, rowId) : ZExt(x, 8, rowId);
            if (low8.IsConst) return Const(IrBitMath.ComputeParity8((byte)low8.ConcreteValue), 1, rowId);

            // Known-bits single-bit collapse: if <= 1 bit in low8 can possibly be 1, Parity == ~thatBit
            ulong mayBeOne = (~low8.KnownZero) & 0xFFUL;
            if (mayBeOne == 0)
                return Const(1, 1, rowId);
            if (BitOperations.PopCount(mayBeOne) == 1)
                return Not(Extract(low8, BitOperations.TrailingZeroCount(mayBeOne), 1, rowId), rowId);

            ulong val = IrBitMath.ComputeParity8((byte)low8.ConcreteValue);
            return Intern(IrOp.Parity, 1, val, 0, 0, rowId, low8.Cost + 1, low8.HasSymbolicInput, a: low8);
        }

        // ==================== BIT-WIDTH / SLICE ====================

        public IrExpr Extract(IrExpr x, int offset, int width, int rowId = -1)
        {
            if (offset < 0) offset = 0;
            if (width <= 0) width = 1;
            if (offset == 0 && width == x.Bits) return x;
            if (offset >= x.Bits) return Const(0, width, rowId);
            if (offset + width > x.Bits) width = x.Bits - offset;

            var cacheKey = (x.Id, offset, width);
            if (_extractCache.TryGetValue(cacheKey, out var cachedExtract))
                return cachedExtract;

            IrExpr res = ExtractCore(x, offset, width, rowId);
            _extractCache[cacheKey] = res;
            return res;
        }

        private IrExpr ExtractCore(IrExpr x, int offset, int width, int rowId)
        {
            ulong mask = IrBitMath.Mask(width);
            if (x.IsConst)
                return Const((x.ConcreteValue >> offset) & mask, width, rowId);

            // Known bits collapse
            ulong kz = (x.KnownZero >> offset) & mask;
            ulong ko = (x.KnownOne >> offset) & mask;
            if ((kz | ko) == mask)
                return Const(ko, width, rowId);

            // Extract(Extract(y, off0, w0), off1, w1) -> Extract(y, off0 + off1, w1)
            if (x.Op == IrOp.Extract && x.A != null)
                return Extract(x.A, x.Offset + offset, width, rowId);

            // Extract(ZExt(y, W), off, w)
            if (x.Op == IrOp.ZExt && x.A != null)
            {
                if (offset >= x.A.Bits) return Const(0, width, rowId);
                if (offset + width <= x.A.Bits) return Extract(x.A, offset, width, rowId);
                int lowLen = x.A.Bits - offset;
                return ZExt(Extract(x.A, offset, lowLen, rowId), width, rowId);
            }

            // Extract(SExt(y, W), off, w)
            if (x.Op == IrOp.SExt && x.A != null)
            {
                if (offset + width <= x.A.Bits) return Extract(x.A, offset, width, rowId);
                if (offset == 0) return SExt(x.A, width, rowId);
            }

            // Extract(Concat(hi, lo), off, w)
            if (x.Op == IrOp.Concat && x.A != null && x.B != null)
            {
                int loBits = x.B.Bits;
                if (offset + width <= loBits)
                    return Extract(x.B, offset, width, rowId);
                if (offset >= loBits)
                    return Extract(x.A, offset - loBits, width, rowId);
                // Spans boundary: split and re-concat
                int lowPartW = loBits - offset;
                int hiPartW = width - lowPartW;
                var loSlice = Extract(x.B, offset, lowPartW, rowId);
                var hiSlice = Extract(x.A, 0, hiPartW, rowId);
                return Concat(hiSlice, loSlice, rowId);
            }

            // Extract(LShr(y, k), 0, w) when k is const -> Extract(y, k, w)
            if (offset == 0 && x.Op == IrOp.LShr && x.A != null && x.B != null && x.B.IsConst)
            {
                ulong k = x.B.ConcreteValue;
                if (k + (ulong)width <= (ulong)x.A.Bits)
                    return Extract(x.A, (int)k, width, rowId);
            }

            // Extract(Shl(y, k), off, w) when k is const
            if (x.Op == IrOp.Shl && x.A != null && x.B != null && x.B.IsConst)
            {
                ulong k = x.B.ConcreteValue;
                if ((ulong)(offset + width) <= k)
                    return Const(0, width, rowId);
                if ((ulong)offset >= k && offset - (int)k + width <= x.A.Bits)
                    return Extract(x.A, offset - (int)k, width, rowId);
            }

            // Extract(And/Or/Xor(y, Const C), off, w) -> push down when y is already an Extract or low slice helps!
            if ((x.Op == IrOp.And || x.Op == IrOp.Or || x.Op == IrOp.Xor) && x.A != null && x.B != null && x.B.IsConst)
            {
                ulong cSlice = (x.B.ConcreteValue >> offset) & mask;
                if (x.Op == IrOp.And)
                {
                    if (cSlice == 0) return Const(0, width, rowId);
                    if (cSlice == mask) return Extract(x.A, offset, width, rowId);
                }
                else if (x.Op == IrOp.Or)
                {
                    if (cSlice == mask) return Const(mask, width, rowId);
                    if (cSlice == 0) return Extract(x.A, offset, width, rowId);
                }
                else if (x.Op == IrOp.Xor && cSlice == 0)
                {
                    return Extract(x.A, offset, width, rowId);
                }
            }

            // Extract(Not(y), off, w) -> Not(Extract(y, off, w))
            if (x.Op == IrOp.Not && x.A != null)
                return Not(Extract(x.A, offset, width, rowId), rowId);

            // 1-bit boolean extraction distributes cleanly over And/Or/Xor
            if (width == 1 && x.A != null && x.B != null)
            {
                if (x.Op == IrOp.And) return And(Extract(x.A, offset, 1, rowId), Extract(x.B, offset, 1, rowId), rowId);
                if (x.Op == IrOp.Or) return Or(Extract(x.A, offset, 1, rowId), Extract(x.B, offset, 1, rowId), rowId);
                if (x.Op == IrOp.Xor) return Xor(Extract(x.A, offset, 1, rowId), Extract(x.B, offset, 1, rowId), rowId);
            }

            if (x.Op == IrOp.Select && x.A != null && x.B != null && x.C != null &&
                ((x.B.IsConst && x.C.IsConst) || x.Cost <= 32))
            {
                return Select(x.A, Extract(x.B, offset, width, rowId), Extract(x.C, offset, width, rowId), rowId);
            }

            // Low-bit truncation (offset == 0) distributes cleanly over mod-2^w ops,
            // collapsing 64-bit LEA/ZExt32 wrappers (e.g. lea eax, [rax + r8*2]) back to 32-bit MBA!
            if (offset == 0)
            {
                switch (x.Op)
                {
                    case IrOp.Neg when x.A != null:
                        return Neg(Extract(x.A, 0, width, rowId), rowId);
                    case IrOp.Add when x.A != null && x.B != null:
                        return Add(Extract(x.A, 0, width, rowId), Extract(x.B, 0, width, rowId), rowId);
                    case IrOp.Sub when x.A != null && x.B != null:
                        return Sub(Extract(x.A, 0, width, rowId), Extract(x.B, 0, width, rowId), rowId);
                    case IrOp.Mul when x.A != null && x.B != null:
                        return Mul(Extract(x.A, 0, width, rowId), Extract(x.B, 0, width, rowId), rowId);
                    case IrOp.And when x.A != null && x.B != null:
                        return And(Extract(x.A, 0, width, rowId), Extract(x.B, 0, width, rowId), rowId);
                    case IrOp.Or when x.A != null && x.B != null:
                        return Or(Extract(x.A, 0, width, rowId), Extract(x.B, 0, width, rowId), rowId);
                    case IrOp.Xor when x.A != null && x.B != null:
                        return Xor(Extract(x.A, 0, width, rowId), Extract(x.B, 0, width, rowId), rowId);
                    case IrOp.Shl when x.A != null && x.B != null && x.B.IsConst:
                        if (x.B.ConcreteValue >= (ulong)width)
                            return Const(0, width, rowId);
                        return Shl(Extract(x.A, 0, width, rowId), Const(x.B.ConcreteValue, width, rowId), rowId);
                }
            }

            // Extract(Add/Sub/Mul/And/Or/Xor(a, b), 0, w) when a, b are ZExt or simple? Keep algebraic ops intact unless trivial
            ulong val = (x.ConcreteValue >> offset) & mask;
            return Intern(IrOp.Extract, width, val, kz, ko, rowId, x.Cost + 1, x.HasSymbolicInput, a: x, offset: offset);
        }

        public IrExpr ZExt(IrExpr x, int targetBits, int rowId = -1)
        {
            if (targetBits <= x.Bits) return Extract(x, 0, targetBits, rowId);
            if (x.IsConst) return Const(x.ConcreteValue, targetBits, rowId);
            if (x.Op == IrOp.ZExt && x.A != null) return ZExt(x.A, targetBits, rowId);
            if (x.Op == IrOp.Select && x.A != null && x.B != null && x.C != null)
                return Select(x.A, ZExt(x.B, targetBits, rowId), ZExt(x.C, targetBits, rowId), rowId);

            // ZExt(Extract(y, 0, k), W) where y.Bits == W and y's bits [k..W-1] are known zero -> y!
            if (x.Op == IrOp.Extract && x.Offset == 0 && x.A != null && x.A.Bits == targetBits)
            {
                ulong upperMask = IrBitMath.Mask(targetBits) & ~IrBitMath.Mask(x.Bits);
                if ((x.A.KnownZero & upperMask) == upperMask)
                    return x.A;
            }

            // ZExt(~(Extract(y, 0, k) | C), W) -> (~y) & ((~C) & mask(k)) when y.Bits == W
            if (x.Op == IrOp.Not && x.A is { Op: IrOp.Or, A: { Op: IrOp.Extract, Offset: 0, A: { } y1 }, B: { IsConst: true } c1 } &&
                y1.Bits == targetBits)
            {
                ulong keep = (~c1.ConcreteValue) & IrBitMath.Mask(x.Bits);
                return And(Not(y1, rowId), Const(keep, targetBits, rowId), rowId);
            }
            // ZExt((~Extract(y, 0, k)) & C, W) -> (~y) & (C & mask(k)) when y.Bits == W
            if (x.Op == IrOp.And && x.A is { Op: IrOp.Not, A: { Op: IrOp.Extract, Offset: 0, A: { } y2 } } &&
                x.B is { IsConst: true } c2 && y2.Bits == targetBits)
            {
                ulong keep = c2.ConcreteValue & IrBitMath.Mask(x.Bits);
                return And(Not(y2, rowId), Const(keep, targetBits, rowId), rowId);
            }

            ulong val = x.ConcreteValue & IrBitMath.Mask(x.Bits);
            ulong upperZero = IrBitMath.Mask(targetBits) & ~IrBitMath.Mask(x.Bits);
            ulong kz = x.KnownZero | upperZero;
            return Intern(IrOp.ZExt, targetBits, val, kz, x.KnownOne, rowId, x.Cost + 1, x.HasSymbolicInput, a: x);
        }

        public IrExpr SExt(IrExpr x, int targetBits, int rowId = -1)
        {
            if (targetBits <= x.Bits) return Extract(x, 0, targetBits, rowId);
            if (x.IsConst) return Const(IrBitMath.SignExtend(x.ConcreteValue, x.Bits, targetBits), targetBits, rowId);
            if (x.Op == IrOp.SExt && x.A != null) return SExt(x.A, targetBits, rowId);
            if (x.Op == IrOp.Select && x.A != null && x.B != null && x.C != null)
                return Select(x.A, SExt(x.B, targetBits, rowId), SExt(x.C, targetBits, rowId), rowId);

            // If sign bit of x is known 0 -> ZExt
            ulong signBit = IrBitMath.SignBit(x.Bits);
            if ((x.KnownZero & signBit) != 0)
                return ZExt(x, targetBits, rowId);

            ulong val = IrBitMath.SignExtend(x.ConcreteValue, x.Bits, targetBits);
            ulong upperMask = IrBitMath.Mask(targetBits) & ~IrBitMath.Mask(x.Bits);
            ulong kz = x.KnownZero;
            ulong ko = x.KnownOne;
            if ((x.KnownOne & signBit) != 0)
                ko |= upperMask;

            return Intern(IrOp.SExt, targetBits, val, kz, ko, rowId, x.Cost + 1, x.HasSymbolicInput, a: x);
        }

        public IrExpr Concat(IrExpr hi, IrExpr lo, int rowId = -1)
        {
            int totalBits = hi.Bits + lo.Bits;
            if (totalBits > 64)
                throw new ArgumentException($"Concat width {totalBits} exceeds 64 bits.");

            if (hi.IsConst && lo.IsConst)
            {
                ulong combined = (hi.ConcreteValue << lo.Bits) | (lo.ConcreteValue & IrBitMath.Mask(lo.Bits));
                return Const(combined, totalBits, rowId);
            }

            if (hi.IsZero)
                return ZExt(lo, totalBits, rowId);

            // Unwrap ZExt on hi: Concat(ZExt(hInner, W), lo) -> ZExt(Concat(hInner, lo), W + lo.Bits)
            if (hi.Op == IrOp.ZExt && hi.A != null)
                return ZExt(Concat(hi.A, lo, rowId), totalBits, rowId);

            // Factor bitwise Not outside Concat so contiguous byte-slices of Not(X) merge back to Not(X)
            if (hi.Op == IrOp.Not && lo.Op == IrOp.Not && hi.A != null && lo.A != null)
                return Not(Concat(hi.A, lo.A, rowId), rowId);

            // Contiguous slice merging: Concat(Extract(x, o2, w2), Extract(x, o1, w1))
            if (TryGetBaseSlice(hi, out var hBase, out int hOff, out int hW) &&
                TryGetBaseSlice(lo, out var lBase, out int lOff, out int lW) &&
                hBase.Id == lBase.Id &&
                hOff == lOff + lW)
            {
                return Extract(hBase, lOff, lW + hW, rowId);
            }

            // Distributed low-slice merge: Concat(Extract(x, lo.Bits, w), lo) where Extract(x, 0, lo.Bits) == lo
            if (TryGetBaseSlice(hi, out var hdBase, out int hdOff, out int hdW) &&
                hdOff == lo.Bits &&
                hdBase.Bits >= lo.Bits + hdW &&
                Extract(hdBase, 0, lo.Bits, rowId).Id == lo.Id)
            {
                return Extract(hdBase, 0, lo.Bits + hdW, rowId);
            }

            // Recombine Concat(Extract(x, loBits, hiBits), Op(Extract(x, 0, loBits), Const(c)))
            if (hi.Op == IrOp.Extract && hi.A != null && hi.Offset == lo.Bits && hi.Bits + lo.Bits == hi.A.Bits)
            {
                var full = hi.A;
                if (lo.Op == IrOp.Xor && lo.A != null && lo.B != null && lo.B.IsConst &&
                    Extract(full, 0, lo.Bits, rowId).Id == lo.A.Id)
                {
                    return Xor(full, Const(lo.B.ConcreteValue, full.Bits, rowId), rowId);
                }
                if (lo.Op == IrOp.Or && lo.A != null && lo.B != null && lo.B.IsConst &&
                    Extract(full, 0, lo.Bits, rowId).Id == lo.A.Id)
                {
                    return Or(full, Const(lo.B.ConcreteValue, full.Bits, rowId), rowId);
                }
                if (lo.Op == IrOp.And && lo.A != null && lo.B != null && lo.B.IsConst &&
                    Extract(full, 0, lo.Bits, rowId).Id == lo.A.Id)
                {
                    ulong hiAllOnes = IrBitMath.Mask(full.Bits) & ~IrBitMath.Mask(lo.Bits);
                    return And(full, Const(lo.B.ConcreteValue | hiAllOnes, full.Bits, rowId), rowId);
                }
            }

            // Right-nested contiguous merge: Concat(hi, Concat(mid, lo)) where hi & mid are contiguous slices of same base
            if (lo.Op == IrOp.Concat && lo.A != null && lo.B != null &&
                TryGetBaseSlice(hi, out var h2Base, out int h2Off, out int h2W) &&
                TryGetBaseSlice(lo.A, out var mBase, out int mOff, out int mW) &&
                h2Base.Id == mBase.Id &&
                h2Off == mOff + mW)
            {
                var merged = Extract(h2Base, mOff, mW + h2W, rowId);
                return Concat(merged, lo.B, rowId);
            }

            // Left-nested contiguous merge: Concat(Concat(hi, mid), lo) where mid & lo are contiguous slices of same base
            if (hi.Op == IrOp.Concat && hi.A != null && hi.B != null &&
                TryGetBaseSlice(hi.B, out var m2Base, out int m2Off, out int m2W))
            {
                if (TryGetBaseSlice(lo, out var l2Base, out int l2Off, out int l2W) &&
                    m2Base.Id == l2Base.Id &&
                    m2Off == l2Off + l2W)
                {
                    var merged = Extract(m2Base, l2Off, l2W + m2W, rowId);
                    return Concat(hi.A, merged, rowId);
                }
                if (m2Off == lo.Bits && m2Base.Bits >= lo.Bits + m2W &&
                    Extract(m2Base, 0, lo.Bits, rowId).Id == lo.Id)
                {
                    var merged = Extract(m2Base, 0, lo.Bits + m2W, rowId);
                    return Concat(hi.A, merged, rowId);
                }
            }

            // Concat(Const(hi), Concat(Const(mid), lo)) -> fold adjacent constants
            if (hi.IsConst && lo.Op == IrOp.Concat && lo.A != null && lo.B != null && lo.A.IsConst)
            {
                ulong mergedC = (hi.ConcreteValue << lo.A.Bits) | lo.A.ConcreteValue;
                return Concat(Const(mergedC, hi.Bits + lo.A.Bits, rowId), lo.B, rowId);
            }

            // Concat(Concat(hi, Const(mid)), Const(lo)) -> fold adjacent constants
            if (lo.IsConst && hi.Op == IrOp.Concat && hi.A != null && hi.B != null && hi.B.IsConst)
            {
                ulong mergedC = (hi.B.ConcreteValue << lo.Bits) | lo.ConcreteValue;
                return Concat(hi.A, Const(mergedC, hi.B.Bits + lo.Bits, rowId), rowId);
            }

            ulong val = (hi.ConcreteValue << lo.Bits) | (lo.ConcreteValue & IrBitMath.Mask(lo.Bits));
            ulong kz = (hi.KnownZero << lo.Bits) | lo.KnownZero;
            ulong ko = (hi.KnownOne << lo.Bits) | lo.KnownOne;
            return Intern(
                IrOp.Concat, totalBits, val, kz, ko, rowId,
                hi.Cost + lo.Cost + 1, hi.HasSymbolicInput || lo.HasSymbolicInput, a: hi, b: lo);
        }

        private static bool TryGetBaseSlice(IrExpr expr, out IrExpr baseExpr, out int offset, out int width)
        {
            if (expr.Op == IrOp.Extract && expr.A != null)
            {
                baseExpr = expr.A;
                offset = expr.Offset;
                width = expr.Bits;
                return true;
            }
            baseExpr = expr;
            offset = 0;
            width = expr.Bits;
            return false;
        }

        // ==================== ARITHMETIC ====================

        public IrExpr Add(IrExpr a, IrExpr b, int rowId = -1)
        {
            int bits = a.Bits;
            ulong mask = IrBitMath.Mask(bits);
            if (a.IsConst && b.IsConst) return Const((a.ConcreteValue + b.ConcreteValue) & mask, bits, rowId);
            if (a.IsZero) return b;
            if (b.IsZero) return a;

            if (a.IsConst && !b.IsConst) (a, b) = (b, a);

            // ZExt(bit1, W) - 1 == ZExt(bit1, W) + allOnes -> SExt(Not(bit1), W)
            if (a.Op == IrOp.ZExt && a.A != null && a.A.Bits == 1 && b.IsAllOnes)
                return SExt(Not(a.A, rowId), bits, rowId);

            // (x + c1) + c2 -> x + (c1 + c2)
            if (a.Op == IrOp.Add && a.A != null && a.B != null && a.B.IsConst && b.IsConst)
                return Add(a.A, Const((a.B.ConcreteValue + b.ConcreteValue) & mask, bits, rowId), rowId);

            // (c1 - x) + c2 -> (c1 + c2) - x
            if (a.Op == IrOp.Sub && a.A != null && a.B != null && a.A.IsConst && b.IsConst)
                return Sub(Const((a.A.ConcreteValue + b.ConcreteValue) & mask, bits, rowId), a.B, rowId);

            // (~x) + 1 -> -x
            if (a.Op == IrOp.Not && a.A != null && b.IsOne)
                return Neg(a.A, rowId);

            // x + (-y) -> x - y
            if (b.Op == IrOp.Neg && b.A != null) return Sub(a, b.A, rowId);
            if (a.Op == IrOp.Neg && a.A != null) return Sub(b, a.A, rowId);

            // (x - y) + y -> x
            if (a.Op == IrOp.Sub && a.A != null && a.B != null && a.B.Id == b.Id) return a.A;
            if (b.Op == IrOp.Sub && b.A != null && b.B != null && b.B.Id == a.Id) return b.A;

            // x + x -> x * 2
            if (a.Id == b.Id) return Mul(a, Const(2, bits, rowId), rowId);

            // ~(~a + b) identity handled in Not; handle (~a) + (~b) + 1 -> ~(a + b)... no, x + ~x == -1!
            if ((a.Op == IrOp.Not && a.A != null && a.A.Id == b.Id) ||
                (b.Op == IrOp.Not && b.A != null && b.A.Id == a.Id))
                return Const(mask, bits, rowId);

            if (TryMergeSelectMux(a, b, rowId, out var muxMerged))
                return muxMerged;

            if (a.Op == IrOp.Select && a.A != null && a.B != null && a.C != null &&
                b.IsConst && a.B.IsConst && a.C.IsConst)
                return Select(a.A, Add(a.B, b, rowId), Add(a.C, b, rowId), rowId);

            // Disjoint bit addition: no bit can be 1 in both operands -> zero carries -> bitwise OR
            if ((a.KnownZero | b.KnownZero) == mask)
                return Or(a, b, rowId);

            // Commutative order for non-const operands
            if (!b.IsConst && a.Id > b.Id) (a, b) = (b, a);

            ulong val = (a.ConcreteValue + b.ConcreteValue) & mask;
            ulong kz = ComputeAddKnownZero(a.KnownZero, b.KnownZero, bits);
            return Intern(IrOp.Add, bits, val, kz, 0, rowId, a.Cost + b.Cost + 1, a.HasSymbolicInput || b.HasSymbolicInput, a: a, b: b);
        }

        public IrExpr Sub(IrExpr a, IrExpr b, int rowId = -1)
        {
            int bits = a.Bits;
            ulong mask = IrBitMath.Mask(bits);
            if (a.IsConst && b.IsConst) return Const((a.ConcreteValue - b.ConcreteValue) & mask, bits, rowId);
            if (b.IsZero) return a;
            if (a.IsZero) return Neg(b, rowId);
            if (a.Id == b.Id) return Const(0, bits, rowId);

            // Sub(x, C) -> Add(x, (-C) & mask) so constant folding unifies!
            if (b.IsConst)
                return Add(a, Const((0UL - b.ConcreteValue) & mask, bits, rowId), rowId);

            // x - (-y) -> x + y
            if (b.Op == IrOp.Neg && b.A != null) return Add(a, b.A, rowId);

            // (x + y) - y -> x, (x + y) - x -> y
            if (a.Op == IrOp.Add && a.A != null && a.B != null)
            {
                if (a.B.Id == b.Id) return a.A;
                if (a.A.Id == b.Id) return a.B;
            }

            // x - (x + y) -> -y, x - (y + x) -> -y
            if (b.Op == IrOp.Add && b.A != null && b.B != null)
            {
                if (b.A.Id == a.Id) return Neg(b.B, rowId);
                if (b.B.Id == a.Id) return Neg(b.A, rowId);
            }

            // (x - y) - x -> -y
            if (a.Op == IrOp.Sub && a.A != null && a.B != null && a.A.Id == b.Id)
                return Neg(a.B, rowId);

            if (a.IsConst && b.Op == IrOp.Select && b.A != null && b.B != null && b.C != null && b.B.IsConst && b.C.IsConst)
                return Select(b.A, Sub(a, b.B, rowId), Sub(a, b.C, rowId), rowId);
            if (b.IsConst && a.Op == IrOp.Select && a.A != null && a.B != null && a.C != null && a.B.IsConst && a.C.IsConst)
                return Select(a.A, Sub(a.B, b, rowId), Sub(a.C, b, rowId), rowId);

            // ~(~x + y) -> x - y pattern: here ~(x) - ... or x - (~y) -> x + y + 1
            ulong val = (a.ConcreteValue - b.ConcreteValue) & mask;
            return Intern(IrOp.Sub, bits, val, 0, 0, rowId, a.Cost + b.Cost + 1, a.HasSymbolicInput || b.HasSymbolicInput, a: a, b: b);
        }

        public IrExpr Mul(IrExpr a, IrExpr b, int rowId = -1)
        {
            int bits = a.Bits;
            ulong mask = IrBitMath.Mask(bits);
            if (a.IsConst && b.IsConst) return Const((a.ConcreteValue * b.ConcreteValue) & mask, bits, rowId);
            if (a.IsZero || b.IsZero) return Const(0, bits, rowId);
            if (a.IsOne) return b;
            if (b.IsOne) return a;

            if (a.IsConst && !b.IsConst) (a, b) = (b, a);

            if (b.IsConst && b.ConcreteValue == mask)
                return Neg(a, rowId);

            // (x * c1) * c2 -> x * (c1 * c2)
            if (a.Op == IrOp.Mul && a.A != null && a.B != null && a.B.IsConst && b.IsConst)
                return Mul(a.A, Const((a.B.ConcreteValue * b.ConcreteValue) & mask, bits, rowId), rowId);

            if (!b.IsConst && a.Id > b.Id) (a, b) = (b, a);

            ulong val = (a.ConcreteValue * b.ConcreteValue) & mask;
            ulong kz = ComputeMulKnownZero(a.KnownZero, b.KnownZero, bits);
            return Intern(IrOp.Mul, bits, val, kz, 0, rowId, a.Cost + b.Cost + 2, a.HasSymbolicInput || b.HasSymbolicInput, a: a, b: b);
        }

        public IrExpr UMulHi(IrExpr a, IrExpr b, int rowId = -1)
        {
            int bits = a.Bits;
            if (a.IsConst && b.IsConst) return Const(IrBitMath.ComputeUMulHi(a.ConcreteValue, b.ConcreteValue, bits), bits, rowId);
            if (a.IsZero || b.IsZero) return Const(0, bits, rowId);
            if (a.Id > b.Id) (a, b) = (b, a);
            ulong val = IrBitMath.ComputeUMulHi(a.ConcreteValue, b.ConcreteValue, bits);
            return Intern(IrOp.UMulHi, bits, val, 0, 0, rowId, a.Cost + b.Cost + 3, a.HasSymbolicInput || b.HasSymbolicInput, a: a, b: b);
        }

        public IrExpr SMulHi(IrExpr a, IrExpr b, int rowId = -1)
        {
            int bits = a.Bits;
            if (a.IsConst && b.IsConst) return Const(IrBitMath.ComputeSMulHi(a.ConcreteValue, b.ConcreteValue, bits), bits, rowId);
            if (a.IsZero || b.IsZero) return Const(0, bits, rowId);
            if (a.Id > b.Id) (a, b) = (b, a);
            ulong val = IrBitMath.ComputeSMulHi(a.ConcreteValue, b.ConcreteValue, bits);
            return Intern(IrOp.SMulHi, bits, val, 0, 0, rowId, a.Cost + b.Cost + 3, a.HasSymbolicInput || b.HasSymbolicInput, a: a, b: b);
        }

        public IrExpr UDiv(IrExpr a, IrExpr b, ulong concreteRes, int rowId = -1)
        {
            int bits = a.Bits;
            ulong mask = IrBitMath.Mask(bits);
            if (a.IsConst && b.IsConst && b.ConcreteValue != 0)
                return Const((a.ConcreteValue / b.ConcreteValue) & mask, bits, rowId);
            if (b.IsOne) return a;
            return Intern(IrOp.UDiv, bits, concreteRes, 0, 0, rowId, a.Cost + b.Cost + 3, a.HasSymbolicInput || b.HasSymbolicInput, a: a, b: b);
        }

        public IrExpr SDiv(IrExpr a, IrExpr b, ulong concreteRes, int rowId = -1)
        {
            int bits = a.Bits;
            ulong mask = IrBitMath.Mask(bits);
            if (a.IsConst && b.IsConst && b.ConcreteValue != 0)
            {
                long sa = IrBitMath.SignExtendSigned(a.ConcreteValue, bits);
                long sb = IrBitMath.SignExtendSigned(b.ConcreteValue, bits);
                long q = (sa == long.MinValue && sb == -1) ? long.MinValue : (sa / sb);
                return Const(unchecked((ulong)q) & mask, bits, rowId);
            }
            if (b.IsOne) return a;
            return Intern(IrOp.SDiv, bits, concreteRes & mask, 0, 0, rowId, a.Cost + b.Cost + 3, a.HasSymbolicInput || b.HasSymbolicInput, a: a, b: b);
        }

        public IrExpr URem(IrExpr a, IrExpr b, ulong concreteRes, int rowId = -1)
        {
            int bits = a.Bits;
            ulong mask = IrBitMath.Mask(bits);
            if (a.IsConst && b.IsConst && b.ConcreteValue != 0)
                return Const((a.ConcreteValue % b.ConcreteValue) & mask, bits, rowId);
            if (b.IsOne) return Const(0, bits, rowId);
            return Intern(IrOp.URem, bits, concreteRes & mask, 0, 0, rowId, a.Cost + b.Cost + 3, a.HasSymbolicInput || b.HasSymbolicInput, a: a, b: b);
        }

        public IrExpr SRem(IrExpr a, IrExpr b, ulong concreteRes, int rowId = -1)
        {
            int bits = a.Bits;
            ulong mask = IrBitMath.Mask(bits);
            if (a.IsConst && b.IsConst && b.ConcreteValue != 0)
            {
                long sa = IrBitMath.SignExtendSigned(a.ConcreteValue, bits);
                long sb = IrBitMath.SignExtendSigned(b.ConcreteValue, bits);
                long r = (sa == long.MinValue && sb == -1) ? 0 : (sa % sb);
                return Const(unchecked((ulong)r) & mask, bits, rowId);
            }
            if (b.IsOne) return Const(0, bits, rowId);
            return Intern(IrOp.SRem, bits, concreteRes & mask, 0, 0, rowId, a.Cost + b.Cost + 3, a.HasSymbolicInput || b.HasSymbolicInput, a: a, b: b);
        }

        // ==================== BITWISE & SHIFTS ====================

        public IrExpr And(IrExpr a, IrExpr b, int rowId = -1)
        {
            int bits = a.Bits;
            ulong mask = IrBitMath.Mask(bits);
            if (a.IsConst && b.IsConst) return Const(a.ConcreteValue & b.ConcreteValue, bits, rowId);
            if (a.IsZero || b.IsZero) return Const(0, bits, rowId);
            if (a.IsAllOnes) return b;
            if (b.IsAllOnes) return a;
            if (a.Id == b.Id) return a;

            if (a.IsConst && !b.IsConst) (a, b) = (b, a);

            // a & ~a == 0
            if ((a.Op == IrOp.Not && a.A?.Id == b.Id) || (b.Op == IrOp.Not && b.A?.Id == a.Id))
                return Const(0, bits, rowId);

            // SExt(bit1, W) & x -> Select(bit1, x, 0)
            if (a.Op == IrOp.SExt && a.A != null && a.A.Bits == 1)
                return Select(a.A, b, Const(0, bits, rowId), rowId);
            if (b.Op == IrOp.SExt && b.A != null && b.A.Bits == 1)
                return Select(b.A, a, Const(0, bits, rowId), rowId);

            // KnownBits absorption: if every 0-bit of b is already known zero in a -> return a!
            if (b.IsConst)
            {
                ulong clearedByB = (~b.ConcreteValue) & mask;
                if ((a.KnownZero & clearedByB) == clearedByB)
                    return a;
            }

            // (x & c1) & c2 -> x & (c1 & c2)
            if (a.Op == IrOp.And && a.A != null && a.B != null && a.B.IsConst && b.IsConst)
                return And(a.A, Const(a.B.ConcreteValue & b.ConcreteValue, bits, rowId), rowId);

            // (x | c1) & (x | c2) -> x | (c1 & c2)
            if (a.Op == IrOp.Or && b.Op == IrOp.Or &&
                a.A != null && a.B != null && b.A != null && b.B != null &&
                a.A.Id == b.A.Id && a.B.IsConst && b.B.IsConst)
                return Or(a.A, Const(a.B.ConcreteValue & b.B.ConcreteValue, bits, rowId), rowId);

            if (a.Op == IrOp.Select && a.A != null && a.B != null && a.C != null &&
                b.IsConst && a.B.IsConst && a.C.IsConst)
                return Select(a.A, And(a.B, b, rowId), And(a.C, b, rowId), rowId);

            if (a.Op == IrOp.Concat && b.Op == IrOp.Concat &&
                a.A != null && a.B != null && b.A != null && b.B != null &&
                a.A.Bits == b.A.Bits && a.B.Bits == b.B.Bits)
                return Concat(And(a.A, b.A, rowId), And(a.B, b.B, rowId), rowId);

            if (a.Op == IrOp.Concat && a.A != null && a.B != null && b.IsConst)
            {
                int loW = a.B.Bits, hiW = a.A.Bits;
                ulong loMask = IrBitMath.Mask(loW), hiMask = IrBitMath.Mask(hiW);
                ulong hiC = (b.ConcreteValue >> loW) & hiMask;
                ulong loC = b.ConcreteValue & loMask;
                if (a.A.IsConst || a.B.IsConst || hiC == 0 || hiC == hiMask || loC == 0 || loC == loMask)
                    return Concat(And(a.A, Const(hiC, hiW, rowId), rowId), And(a.B, Const(loC, loW, rowId), rowId), rowId);
            }

            if (a.Op == IrOp.Concat && a.A != null && a.B != null && a.A.IsConst && a.A.IsAllOnes)
            {
                int loW = a.B.Bits, hiW = a.A.Bits;
                return Concat(Extract(b, loW, hiW, rowId), And(a.B, Extract(b, 0, loW, rowId), rowId), rowId);
            }
            if (b.Op == IrOp.Concat && b.A != null && b.B != null && b.A.IsConst && b.A.IsAllOnes)
            {
                int loW = b.B.Bits, hiW = b.A.Bits;
                return Concat(Extract(a, loW, hiW, rowId), And(b.B, Extract(a, 0, loW, rowId), rowId), rowId);
            }

            // (~a & ~b) -> ~(a | b) only if helpful? Keep De Morgan in MbaSimplifier/Not
            if (!b.IsConst && a.Id > b.Id) (a, b) = (b, a);

            ulong val = a.ConcreteValue & b.ConcreteValue;
            ulong kz = a.KnownZero | b.KnownZero;
            ulong ko = a.KnownOne & b.KnownOne;
            return Intern(IrOp.And, bits, val, kz, ko, rowId, a.Cost + b.Cost + 1, a.HasSymbolicInput || b.HasSymbolicInput, a: a, b: b);
        }

        public IrExpr Or(IrExpr a, IrExpr b, int rowId = -1)
        {
            int bits = a.Bits;
            ulong mask = IrBitMath.Mask(bits);
            if (a.IsConst && b.IsConst) return Const(a.ConcreteValue | b.ConcreteValue, bits, rowId);
            if (a.IsZero) return b;
            if (b.IsZero) return a;
            if (a.IsAllOnes || b.IsAllOnes) return Const(mask, bits, rowId);
            if (a.Id == b.Id) return a;

            if (a.IsConst && !b.IsConst) (a, b) = (b, a);

            // a | ~a == all ones
            if ((a.Op == IrOp.Not && a.A?.Id == b.Id) || (b.Op == IrOp.Not && b.A?.Id == a.Id))
                return Const(mask, bits, rowId);

            // (x | c1) | c2 -> x | (c1 | c2)
            if (a.Op == IrOp.Or && a.A != null && a.B != null && a.B.IsConst && b.IsConst)
                return Or(a.A, Const(a.B.ConcreteValue | b.ConcreteValue, bits, rowId), rowId);

            // (x & c1) | (x & c2) -> x & (c1 | c2)
            if (a.Op == IrOp.And && b.Op == IrOp.And &&
                a.A != null && a.B != null && b.A != null && b.B != null &&
                a.A.Id == b.A.Id && a.B.IsConst && b.B.IsConst)
                return And(a.A, Const(a.B.ConcreteValue | b.B.ConcreteValue, bits, rowId), rowId);

            // (~a | ~b) in VMProtect NOR: if both operands are Not, ~(a & b)
            if (a.Op == IrOp.Not && b.Op == IrOp.Not && a.A != null && b.A != null)
                return Not(And(a.A, b.A, rowId), rowId);

            if (TryMergeSelectMux(a, b, rowId, out var muxMerged))
                return muxMerged;

            if (a.Op == IrOp.Select && a.A != null && a.B != null && a.C != null &&
                b.IsConst && a.B.IsConst && a.C.IsConst)
                return Select(a.A, Or(a.B, b, rowId), Or(a.C, b, rowId), rowId);

            if (a.Op == IrOp.Concat && b.Op == IrOp.Concat &&
                a.A != null && a.B != null && b.A != null && b.B != null &&
                a.A.Bits == b.A.Bits && a.B.Bits == b.B.Bits)
                return Concat(Or(a.A, b.A, rowId), Or(a.B, b.B, rowId), rowId);

            if (a.Op == IrOp.Concat && a.A != null && a.B != null && b.IsConst)
            {
                int loW = a.B.Bits, hiW = a.A.Bits;
                ulong loMask = IrBitMath.Mask(loW), hiMask = IrBitMath.Mask(hiW);
                ulong hiC = (b.ConcreteValue >> loW) & hiMask;
                ulong loC = b.ConcreteValue & loMask;
                if (a.A.IsConst || a.B.IsConst || hiC == 0 || hiC == hiMask || loC == 0 || loC == loMask)
                    return Concat(Or(a.A, Const(hiC, hiW, rowId), rowId), Or(a.B, Const(loC, loW, rowId), rowId), rowId);
            }

            if (!b.IsConst && a.Id > b.Id) (a, b) = (b, a);

            ulong val = a.ConcreteValue | b.ConcreteValue;
            ulong kz = a.KnownZero & b.KnownZero;
            ulong ko = a.KnownOne | b.KnownOne;
            return Intern(IrOp.Or, bits, val, kz, ko, rowId, a.Cost + b.Cost + 1, a.HasSymbolicInput || b.HasSymbolicInput, a: a, b: b);
        }

        public IrExpr Xor(IrExpr a, IrExpr b, int rowId = -1)
        {
            int bits = a.Bits;
            ulong mask = IrBitMath.Mask(bits);
            if (a.IsConst && b.IsConst) return Const(a.ConcreteValue ^ b.ConcreteValue, bits, rowId);
            if (a.IsZero) return b;
            if (b.IsZero) return a;
            if (a.Id == b.Id) return Const(0, bits, rowId);

            if (a.IsConst && !b.IsConst) (a, b) = (b, a);

            if (b.IsConst && b.ConcreteValue == mask)
                return Not(a, rowId);

            // a ^ ~a == all ones
            if ((a.Op == IrOp.Not && a.A?.Id == b.Id) || (b.Op == IrOp.Not && b.A?.Id == a.Id))
                return Const(mask, bits, rowId);

            // ~a ^ ~b -> a ^ b
            if (a.Op == IrOp.Not && b.Op == IrOp.Not && a.A != null && b.A != null)
                return Xor(a.A, b.A, rowId);

            // (x ^ y) ^ y -> x
            if (a.Op == IrOp.Xor && a.A != null && a.B != null)
            {
                if (a.B.Id == b.Id) return a.A;
                if (a.A.Id == b.Id) return a.B;
            }
            if (b.Op == IrOp.Xor && b.A != null && b.B != null)
            {
                if (b.B.Id == a.Id) return b.A;
                if (b.A.Id == a.Id) return b.B;
            }

            // (x ^ c1) ^ c2 -> x ^ (c1 ^ c2)
            if (a.Op == IrOp.Xor && a.A != null && a.B != null && a.B.IsConst && b.IsConst)
                return Xor(a.A, Const(a.B.ConcreteValue ^ b.ConcreteValue, bits, rowId), rowId);

            if (TryMergeSelectMux(a, b, rowId, out var muxMerged))
                return muxMerged;

            if (a.Op == IrOp.Select && a.A != null && a.B != null && a.C != null &&
                b.IsConst && a.B.IsConst && a.C.IsConst)
                return Select(a.A, Xor(a.B, b, rowId), Xor(a.C, b, rowId), rowId);

            if (a.Op == IrOp.Concat && b.Op == IrOp.Concat &&
                a.A != null && a.B != null && b.A != null && b.B != null &&
                a.A.Bits == b.A.Bits && a.B.Bits == b.B.Bits)
                return Concat(Xor(a.A, b.A, rowId), Xor(a.B, b.B, rowId), rowId);

            if (a.Op == IrOp.Concat && a.A != null && a.B != null && b.IsConst)
            {
                int loW = a.B.Bits, hiW = a.A.Bits;
                ulong loMask = IrBitMath.Mask(loW), hiMask = IrBitMath.Mask(hiW);
                ulong hiC = (b.ConcreteValue >> loW) & hiMask;
                ulong loC = b.ConcreteValue & loMask;
                if (a.A.IsConst || a.B.IsConst || hiC == 0 || hiC == hiMask || loC == 0 || loC == loMask)
                    return Concat(Xor(a.A, Const(hiC, hiW, rowId), rowId), Xor(a.B, Const(loC, loW, rowId), rowId), rowId);
            }

            if (!b.IsConst && a.Id > b.Id) (a, b) = (b, a);

            ulong val = a.ConcreteValue ^ b.ConcreteValue;
            ulong kz = (a.KnownZero & b.KnownZero) | (a.KnownOne & b.KnownOne);
            ulong ko = (a.KnownZero & b.KnownOne) | (a.KnownOne & b.KnownZero);
            return Intern(IrOp.Xor, bits, val, kz, ko, rowId, a.Cost + b.Cost + 1, a.HasSymbolicInput || b.HasSymbolicInput, a: a, b: b);
        }

        public IrExpr Shl(IrExpr a, IrExpr shift, int rowId = -1)
        {
            int bits = a.Bits;
            if (shift.IsConst)
            {
                ulong k = shift.ConcreteValue;
                if (k == 0) return a;
                if (k >= (ulong)bits) return Const(0, bits, rowId);
                if (a.IsConst) return Const(IrBitMath.SafeShl(a.ConcreteValue, k, bits), bits, rowId);
                if (a.Op == IrOp.Shl && a.A != null && a.B != null && a.B.IsConst)
                    return Shl(a.A, Const(a.B.ConcreteValue + k, shift.Bits, rowId), rowId);
            }
            ulong val = IrBitMath.SafeShl(a.ConcreteValue, shift.ConcreteValue, bits);
            ulong kz = shift.IsConst ? (IrBitMath.SafeShl(a.KnownZero, shift.ConcreteValue, bits) | IrBitMath.Mask((int)Math.Min(shift.ConcreteValue, (ulong)bits))) : 0;
            ulong ko = shift.IsConst ? IrBitMath.SafeShl(a.KnownOne, shift.ConcreteValue, bits) : 0;
            return Intern(IrOp.Shl, bits, val, kz, ko, rowId, a.Cost + shift.Cost + 1, a.HasSymbolicInput || shift.HasSymbolicInput, a: a, b: shift);
        }

        public IrExpr LShr(IrExpr a, IrExpr shift, int rowId = -1)
        {
            int bits = a.Bits;
            if (shift.IsConst)
            {
                ulong k = shift.ConcreteValue;
                if (k == 0) return a;
                if (k >= (ulong)bits) return Const(0, bits, rowId);
                if (a.IsConst) return Const(IrBitMath.SafeLShr(a.ConcreteValue, k, bits), bits, rowId);
                if (a.Op == IrOp.LShr && a.A != null && a.B != null && a.B.IsConst)
                    return LShr(a.A, Const(a.B.ConcreteValue + k, shift.Bits, rowId), rowId);

                // Single-bit KnownBits collapse: if all bits above bit k are known zero, (a >> k) == ZExt(Extract(a, k, 1), bits)
                ulong upperMask = k + 1 >= (ulong)bits ? 0UL : (IrBitMath.Mask(bits) & ~IrBitMath.Mask((int)k + 1));
                if ((a.KnownZero & upperMask) == upperMask)
                    return ZExt(Extract(a, (int)k, 1, rowId), bits, rowId);
            }
            ulong val = IrBitMath.SafeLShr(a.ConcreteValue, shift.ConcreteValue, bits);
            ulong kz = 0;
            ulong ko = 0;
            if (shift.IsConst)
            {
                int kInt = (int)shift.ConcreteValue;
                ulong upperZero = IrBitMath.Mask(bits) & ~IrBitMath.Mask(Math.Max(0, bits - kInt));
                kz = IrBitMath.SafeLShr(a.KnownZero, shift.ConcreteValue, bits) | upperZero;
                ko = IrBitMath.SafeLShr(a.KnownOne, shift.ConcreteValue, bits);
            }
            return Intern(IrOp.LShr, bits, val, kz, ko, rowId, a.Cost + shift.Cost + 1, a.HasSymbolicInput || shift.HasSymbolicInput, a: a, b: shift);
        }

        public IrExpr AShr(IrExpr a, IrExpr shift, int rowId = -1)
        {
            int bits = a.Bits;
            if (shift.IsConst)
            {
                ulong k = shift.ConcreteValue;
                if (k == 0) return a;
                if (a.IsConst) return Const(IrBitMath.SafeAShr(a.ConcreteValue, k, bits), bits, rowId);
            }
            ulong val = IrBitMath.SafeAShr(a.ConcreteValue, shift.ConcreteValue, bits);
            return Intern(IrOp.AShr, bits, val, 0, 0, rowId, a.Cost + shift.Cost + 1, a.HasSymbolicInput || shift.HasSymbolicInput, a: a, b: shift);
        }

        public IrExpr Rol(IrExpr a, IrExpr shift, int rowId = -1)
        {
            int bits = a.Bits;
            if (shift.IsConst)
            {
                ulong k = shift.ConcreteValue % (ulong)bits;
                if (k == 0) return a;
                if (a.IsConst) return Const(IrBitMath.SafeRol(a.ConcreteValue, k, bits), bits, rowId);
                if (a.Op == IrOp.Rol && a.A != null && a.B != null && a.B.IsConst)
                    return Rol(a.A, Const((a.B.ConcreteValue + k) % (ulong)bits, shift.Bits, rowId), rowId);
                if (a.Op == IrOp.Ror && a.A != null && a.B != null && a.B.IsConst)
                {
                    ulong net = ((k - (a.B.ConcreteValue % (ulong)bits)) + (ulong)bits) % (ulong)bits;
                    return Rol(a.A, Const(net, shift.Bits, rowId), rowId);
                }
                shift = Const(k, shift.Bits, rowId);
            }
            ulong val = IrBitMath.SafeRol(a.ConcreteValue, shift.ConcreteValue, bits);
            ulong kz = shift.IsConst ? IrBitMath.SafeRol(a.KnownZero, shift.ConcreteValue, bits) : 0;
            ulong ko = shift.IsConst ? IrBitMath.SafeRol(a.KnownOne, shift.ConcreteValue, bits) : 0;
            return Intern(IrOp.Rol, bits, val, kz, ko, rowId, a.Cost + shift.Cost + 1, a.HasSymbolicInput || shift.HasSymbolicInput, a: a, b: shift);
        }

        public IrExpr Ror(IrExpr a, IrExpr shift, int rowId = -1)
        {
            int bits = a.Bits;
            if (shift.IsConst)
            {
                ulong k = shift.ConcreteValue % (ulong)bits;
                if (k == 0) return a;
                if (a.IsConst) return Const(IrBitMath.SafeRor(a.ConcreteValue, k, bits), bits, rowId);
                if (a.Op == IrOp.Ror && a.A != null && a.B != null && a.B.IsConst)
                    return Ror(a.A, Const((a.B.ConcreteValue + k) % (ulong)bits, shift.Bits, rowId), rowId);
                if (a.Op == IrOp.Rol && a.A != null && a.B != null && a.B.IsConst)
                {
                    ulong net = ((k - (a.B.ConcreteValue % (ulong)bits)) + (ulong)bits) % (ulong)bits;
                    return Ror(a.A, Const(net, shift.Bits, rowId), rowId);
                }
                shift = Const(k, shift.Bits, rowId);
            }
            ulong val = IrBitMath.SafeRor(a.ConcreteValue, shift.ConcreteValue, bits);
            ulong kz = shift.IsConst ? IrBitMath.SafeRor(a.KnownZero, shift.ConcreteValue, bits) : 0;
            ulong ko = shift.IsConst ? IrBitMath.SafeRor(a.KnownOne, shift.ConcreteValue, bits) : 0;
            return Intern(IrOp.Ror, bits, val, kz, ko, rowId, a.Cost + shift.Cost + 1, a.HasSymbolicInput || shift.HasSymbolicInput, a: a, b: shift);
        }

        // ==================== COMPARISONS (1-BIT) ====================

        public IrExpr Eq(IrExpr a, IrExpr b, int rowId = -1)
        {
            if (a.IsConst && b.IsConst) return Const(a.ConcreteValue == b.ConcreteValue ? 1UL : 0UL, 1, rowId);
            if (a.Id == b.Id) return Const(1, 1, rowId);
            if (((a.KnownOne & b.KnownZero) | (a.KnownZero & b.KnownOne)) != 0)
                return Const(0, 1, rowId);
            if (a.IsConst && !b.IsConst) (a, b) = (b, a);

            // (x ^ y) == 0 -> x == y; (x - y) == 0 -> x == y
            if (b.IsZero)
            {
                if (a.Op == IrOp.Xor && a.A != null && a.B != null) return Eq(a.A, a.B, rowId);
                if (a.Op == IrOp.Sub && a.A != null && a.B != null) return Eq(a.A, a.B, rowId);
                if (a.Op == IrOp.ZExt && a.A != null)
                    return a.A.Bits == 1 ? Not(a.A, rowId) : Eq(a.A, Const(0, a.A.Bits, rowId), rowId);
                if (a.Bits == 1) return Not(a, rowId);
                if (a.Op == IrOp.And && a.A != null && a.B != null && a.B.IsConst && BitOperations.PopCount(a.B.ConcreteValue) == 1)
                {
                    int bitPos = BitOperations.TrailingZeroCount(a.B.ConcreteValue);
                    return Not(Extract(a.A, bitPos, 1, rowId), rowId);
                }
            }

            if (b.IsOne && a.Bits == 1) return a;
            if (b.IsOne && a.Op == IrOp.ZExt && a.A != null && a.A.Bits == 1) return a.A;
            if (b.IsConst && a.Op == IrOp.Not && a.A != null)
                return Eq(a.A, Const((~b.ConcreteValue) & IrBitMath.Mask(a.Bits), a.Bits, rowId), rowId);

            // (x | ~(1 << k)) == allOnes -> Extract(x, k, 1)
            if (b.IsAllOnes && a.Op == IrOp.Or && a.A != null && a.B != null && a.B.IsConst)
            {
                ulong cleared = (~a.B.ConcreteValue) & IrBitMath.Mask(a.Bits);
                if (BitOperations.PopCount(cleared) == 1)
                    return Extract(a.A, BitOperations.TrailingZeroCount(cleared), 1, rowId);
            }

            // (x + C) == K -> x == (K - C)
            if (b.IsConst && a.Op == IrOp.Add && a.A != null && a.B != null && a.B.IsConst)
            {
                ulong rhs = (b.ConcreteValue - a.B.ConcreteValue) & IrBitMath.Mask(a.Bits);
                return Eq(a.A, Const(rhs, a.Bits, rowId), rowId);
            }

            // Select(c, c1, c2) == k (when c1, c2, k are distinct constants) -> c or !c
            if (b.IsConst && a.Op == IrOp.Select && a.A != null && a.B != null && a.C != null &&
                a.B.IsConst && a.C.IsConst && a.B.ConcreteValue != a.C.ConcreteValue)
            {
                if (b.ConcreteValue == a.B.ConcreteValue) return a.A;
                if (b.ConcreteValue == a.C.ConcreteValue) return Not(a.A, rowId);
                return Const(0, 1, rowId);
            }

            if (!b.IsConst && a.Id > b.Id) (a, b) = (b, a);
            ulong val = a.ConcreteValue == b.ConcreteValue ? 1UL : 0UL;
            return Intern(IrOp.Eq, 1, val, 0, 0, rowId, a.Cost + b.Cost + 1, a.HasSymbolicInput || b.HasSymbolicInput, a: a, b: b);
        }

        public IrExpr Ne(IrExpr a, IrExpr b, int rowId = -1)
        {
            if (a.IsConst && b.IsConst) return Const(a.ConcreteValue != b.ConcreteValue ? 1UL : 0UL, 1, rowId);
            if (a.Id == b.Id) return Const(0, 1, rowId);
            if (((a.KnownOne & b.KnownZero) | (a.KnownZero & b.KnownOne)) != 0)
                return Const(1, 1, rowId);
            if (a.IsConst && !b.IsConst) (a, b) = (b, a);

            if (b.IsZero)
            {
                if (a.Op == IrOp.Xor && a.A != null && a.B != null) return Ne(a.A, a.B, rowId);
                if (a.Op == IrOp.Sub && a.A != null && a.B != null) return Ne(a.A, a.B, rowId);
                if (a.Op == IrOp.ZExt && a.A != null && a.A.Bits == 1) return a.A;
                if (a.Bits == 1) return a;
                // (x & (1 << k)) != 0 -> Extract(x, k, 1)
                if (a.Op == IrOp.And && a.A != null && a.B != null && a.B.IsConst && BitOperations.PopCount(a.B.ConcreteValue) == 1)
                {
                    int bitPos = BitOperations.TrailingZeroCount(a.B.ConcreteValue);
                    return Extract(a.A, bitPos, 1, rowId);
                }
            }

            if (b.IsAllOnes && a.Op == IrOp.Or && a.A != null && a.B != null && a.B.IsConst)
            {
                ulong cleared = (~a.B.ConcreteValue) & IrBitMath.Mask(a.Bits);
                if (BitOperations.PopCount(cleared) == 1)
                    return Not(Extract(a.A, BitOperations.TrailingZeroCount(cleared), 1, rowId), rowId);
            }
            if (b.IsConst && a.Op == IrOp.Not && a.A != null)
                return Ne(a.A, Const((~b.ConcreteValue) & IrBitMath.Mask(a.Bits), a.Bits, rowId), rowId);

            if (!b.IsConst && a.Id > b.Id) (a, b) = (b, a);
            ulong val = a.ConcreteValue != b.ConcreteValue ? 1UL : 0UL;
            return Intern(IrOp.Ne, 1, val, 0, 0, rowId, a.Cost + b.Cost + 1, a.HasSymbolicInput || b.HasSymbolicInput, a: a, b: b);
        }

        public IrExpr Ult(IrExpr a, IrExpr b, int rowId = -1)
        {
            if (a.IsConst && b.IsConst) return Const(a.ConcreteValue < b.ConcreteValue ? 1UL : 0UL, 1, rowId);
            if (a.Id == b.Id || b.IsZero) return Const(0, 1, rowId);
            ulong mask = IrBitMath.Mask(a.Bits);
            ulong maxA = (~a.KnownZero) & mask;
            ulong minA = a.KnownOne;
            ulong maxB = (~b.KnownZero) & mask;
            ulong minB = b.KnownOne;
            if (maxA < minB) return Const(1, 1, rowId);
            if (minA >= maxB) return Const(0, 1, rowId);
            ulong val = a.ConcreteValue < b.ConcreteValue ? 1UL : 0UL;
            return Intern(IrOp.Ult, 1, val, 0, 0, rowId, a.Cost + b.Cost + 1, a.HasSymbolicInput || b.HasSymbolicInput, a: a, b: b);
        }

        public IrExpr Ule(IrExpr a, IrExpr b, int rowId = -1)
        {
            if (a.IsConst && b.IsConst) return Const(a.ConcreteValue <= b.ConcreteValue ? 1UL : 0UL, 1, rowId);
            if (a.Id == b.Id || a.IsZero || b.IsAllOnes) return Const(1, 1, rowId);
            ulong mask = IrBitMath.Mask(a.Bits);
            ulong maxA = (~a.KnownZero) & mask;
            ulong minA = a.KnownOne;
            ulong maxB = (~b.KnownZero) & mask;
            ulong minB = b.KnownOne;
            if (maxA <= minB) return Const(1, 1, rowId);
            if (minA > maxB) return Const(0, 1, rowId);
            ulong val = a.ConcreteValue <= b.ConcreteValue ? 1UL : 0UL;
            return Intern(IrOp.Ule, 1, val, 0, 0, rowId, a.Cost + b.Cost + 1, a.HasSymbolicInput || b.HasSymbolicInput, a: a, b: b);
        }

        public IrExpr Slt(IrExpr a, IrExpr b, int rowId = -1)
        {
            long sa = IrBitMath.SignExtendSigned(a.ConcreteValue, a.Bits);
            long sb = IrBitMath.SignExtendSigned(b.ConcreteValue, b.Bits);
            if (a.IsConst && b.IsConst) return Const(sa < sb ? 1UL : 0UL, 1, rowId);
            if (a.Id == b.Id) return Const(0, 1, rowId);
            ulong val = sa < sb ? 1UL : 0UL;
            return Intern(IrOp.Slt, 1, val, 0, 0, rowId, a.Cost + b.Cost + 1, a.HasSymbolicInput || b.HasSymbolicInput, a: a, b: b);
        }

        public IrExpr Sle(IrExpr a, IrExpr b, int rowId = -1)
        {
            long sa = IrBitMath.SignExtendSigned(a.ConcreteValue, a.Bits);
            long sb = IrBitMath.SignExtendSigned(b.ConcreteValue, b.Bits);
            if (a.IsConst && b.IsConst) return Const(sa <= sb ? 1UL : 0UL, 1, rowId);
            if (a.Id == b.Id) return Const(1, 1, rowId);
            ulong val = sa <= sb ? 1UL : 0UL;
            return Intern(IrOp.Sle, 1, val, 0, 0, rowId, a.Cost + b.Cost + 1, a.HasSymbolicInput || b.HasSymbolicInput, a: a, b: b);
        }

        // ==================== TERNARY ====================

        public IrExpr Select(IrExpr cond, IrExpr trueVal, IrExpr falseVal, int rowId = -1)
        {
            if (cond.IsOne) return trueVal;
            if (cond.IsZero) return falseVal;
            if (trueVal.Id == falseVal.Id) return trueVal;

            if (cond.Op == IrOp.Not && cond.A != null)
                return Select(cond.A, falseVal, trueVal, rowId);

            if (trueVal.Bits == 1 && trueVal.IsOne && falseVal.IsZero)
                return cond;
            if (trueVal.Bits == 1 && trueVal.IsZero && falseVal.IsOne)
                return Not(cond, rowId);

            ulong val = cond.ConcreteValue != 0 ? trueVal.ConcreteValue : falseVal.ConcreteValue;
            ulong kz = trueVal.KnownZero & falseVal.KnownZero;
            ulong ko = trueVal.KnownOne & falseVal.KnownOne;
            int cost = cond.Cost + trueVal.Cost + falseVal.Cost + 1;
            bool hasSym = cond.HasSymbolicInput || trueVal.HasSymbolicInput || falseVal.HasSymbolicInput;
            return Intern(IrOp.Select, trueVal.Bits, val, kz, ko, rowId, cost, hasSym, a: cond, b: trueVal, c: falseVal);
        }

        private bool TryMergeSelectMux(IrExpr a, IrExpr b, int rowId, out IrExpr merged)
        {
            merged = null!;
            if (a.Op != IrOp.Select || b.Op != IrOp.Select ||
                a.A == null || a.B == null || a.C == null ||
                b.A == null || b.B == null || b.C == null)
                return false;

            // Same condition: Select(c, x, 0) op Select(c, 0, y) -> Select(c, x, y)
            if (a.A.Id == b.A.Id)
            {
                if (a.C.IsZero && b.B.IsZero)
                {
                    merged = Select(a.A, a.B, b.C, rowId);
                    return true;
                }
                if (a.B.IsZero && b.C.IsZero)
                {
                    merged = Select(a.A, b.B, a.C, rowId);
                    return true;
                }
            }

            // Complementary conditions: Select(c, x, 0) op Select(Not(c), y, 0) -> Select(c, x, y)
            if (a.C.IsZero && b.C.IsZero)
            {
                if (b.A.Op == IrOp.Not && b.A.A?.Id == a.A.Id)
                {
                    merged = Select(a.A, a.B, b.B, rowId);
                    return true;
                }
                if (a.A.Op == IrOp.Not && a.A.A?.Id == b.A.Id)
                {
                    merged = Select(b.A, b.B, a.B, rowId);
                    return true;
                }
            }

            // Complementary in false arms: Select(c, 0, x) op Select(Not(c), 0, y) -> Select(c, y, x)
            if (a.B.IsZero && b.B.IsZero)
            {
                if (b.A.Op == IrOp.Not && b.A.A?.Id == a.A.Id)
                {
                    merged = Select(a.A, b.C, a.C, rowId);
                    return true;
                }
                if (a.A.Op == IrOp.Not && a.A.A?.Id == b.A.Id)
                {
                    merged = Select(b.A, a.C, b.C, rowId);
                    return true;
                }
            }

            return false;
        }

        /// <summary>
        /// Memoized bottom-up DAG substitution: replaces any node whose Id is in <paramref name="replacements"/>
        /// and folds upward through all parent constructors.
        /// </summary>
        public IrExpr Substitute(IrExpr root, IReadOnlyDictionary<int, IrExpr> replacements, Dictionary<int, IrExpr> memo)
        {
            if (replacements.Count == 0 || !root.HasSymbolicInput)
                return root;

            if (replacements.TryGetValue(root.Id, out var direct))
                return direct;

            if (memo.TryGetValue(root.Id, out var cached))
                return cached;

            IrExpr? nA = root.A != null ? Substitute(root.A, replacements, memo) : null;
            IrExpr? nB = root.B != null ? Substitute(root.B, replacements, memo) : null;
            IrExpr? nC = root.C != null ? Substitute(root.C, replacements, memo) : null;

            bool changed = (nA?.Id != root.A?.Id) || (nB?.Id != root.B?.Id) || (nC?.Id != root.C?.Id);
            IrExpr[]? nExtra = root.ExtraArgs;
            if (root.ExtraArgs != null)
            {
                for (int i = 0; i < root.ExtraArgs.Length; i++)
                {
                    var subArg = Substitute(root.ExtraArgs[i], replacements, memo);
                    if (subArg.Id != root.ExtraArgs[i].Id)
                    {
                        if (!changed || ReferenceEquals(nExtra, root.ExtraArgs))
                            nExtra = (IrExpr[])root.ExtraArgs.Clone();
                        nExtra![i] = subArg;
                        changed = true;
                    }
                }
            }

            if (!changed)
            {
                memo[root.Id] = root;
                return root;
            }

            int r = root.OriginRowId;
            IrExpr rebuilt = root.Op switch
            {
                IrOp.Load => Load(nA, root.ConcreteAddress, root.Bits, root.ConcreteValue, r, root.Segment),
                IrOp.CallResult => CallResult(root.Name ?? "call_ret", root.Bits, root.ConcreteValue, r, nExtra),
                IrOp.Opaque => Opaque(root.Name ?? "opaque", root.Bits, root.ConcreteValue, r, nExtra),
                IrOp.Not => Not(nA!, r),
                IrOp.Neg => Neg(nA!, r),
                IrOp.Bswap => Bswap(nA!, r),
                IrOp.Popcnt => Popcnt(nA!, r),
                IrOp.Bsf => Bsf(nA!, r),
                IrOp.Bsr => Bsr(nA!, r),
                IrOp.Parity => Parity(nA!, r),
                IrOp.Extract => Extract(nA!, root.Offset, root.Bits, r),
                IrOp.ZExt => ZExt(nA!, root.Bits, r),
                IrOp.SExt => SExt(nA!, root.Bits, r),
                IrOp.Concat => Concat(nA!, nB!, r),
                IrOp.Add => Add(nA!, nB!, r),
                IrOp.Sub => Sub(nA!, nB!, r),
                IrOp.Mul => Mul(nA!, nB!, r),
                IrOp.UMulHi => UMulHi(nA!, nB!, r),
                IrOp.SMulHi => SMulHi(nA!, nB!, r),
                IrOp.UDiv => UDiv(nA!, nB!, root.ConcreteValue, r),
                IrOp.SDiv => SDiv(nA!, nB!, root.ConcreteValue, r),
                IrOp.URem => URem(nA!, nB!, root.ConcreteValue, r),
                IrOp.SRem => SRem(nA!, nB!, root.ConcreteValue, r),
                IrOp.And => And(nA!, nB!, r),
                IrOp.Or => Or(nA!, nB!, r),
                IrOp.Xor => Xor(nA!, nB!, r),
                IrOp.Shl => Shl(nA!, nB!, r),
                IrOp.LShr => LShr(nA!, nB!, r),
                IrOp.AShr => AShr(nA!, nB!, r),
                IrOp.Rol => Rol(nA!, nB!, r),
                IrOp.Ror => Ror(nA!, nB!, r),
                IrOp.Eq => Eq(nA!, nB!, r),
                IrOp.Ne => Ne(nA!, nB!, r),
                IrOp.Ult => Ult(nA!, nB!, r),
                IrOp.Ule => Ule(nA!, nB!, r),
                IrOp.Slt => Slt(nA!, nB!, r),
                IrOp.Sle => Sle(nA!, nB!, r),
                IrOp.Select => Select(nA!, nB!, nC!, r),
                _ => root
            };

            memo[root.Id] = rebuilt;
            return rebuilt;
        }

        // ==================== KNOWN-BITS HELPERS ====================

        private static ulong ComputeNegKnownZero(ulong kz, int bits)
        {
            int trailingZero = BitOperations.TrailingZeroCount(~kz);
            return IrBitMath.Mask(Math.Min(trailingZero, bits));
        }

        private static ulong ComputeAddKnownZero(ulong kzA, ulong kzB, int bits)
        {
            int tzA = BitOperations.TrailingZeroCount(~kzA);
            int tzB = BitOperations.TrailingZeroCount(~kzB);
            return IrBitMath.Mask(Math.Min(Math.Min(tzA, tzB), bits));
        }

        private static ulong ComputeMulKnownZero(ulong kzA, ulong kzB, int bits)
        {
            int tzA = BitOperations.TrailingZeroCount(~kzA);
            int tzB = BitOperations.TrailingZeroCount(~kzB);
            return IrBitMath.Mask(Math.Min(tzA + tzB, bits));
        }
    }
}
