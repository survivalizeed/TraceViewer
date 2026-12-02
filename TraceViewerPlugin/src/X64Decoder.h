#pragma once

#include <cstdint>
#include <cstring>

namespace tvagent
{
    enum class FlowKind : uint8_t
    {
        None = 0,
        JmpRel,
        JccRel,
        Jrcxz,
        Loopne,
        Loope,
        Loop,
        CallRel,
        CallIndirectReg,
        CallIndirectMem,
        JmpIndirectReg,
        JmpIndirectMem,
        Ret,
        RetImm,
        Pushfq,
        Popfq,
        LeaRipRel,
        SyscallOrTrap,
    };

    enum class MemAccessKind : uint8_t
    {
        None = 0,
        Read,
        Write,
        Rmw,
        Push,
        Pop,
        Call,
        Ret,
    };

    enum class SegOverride : uint8_t
    {
        None = 0,
        GS,
        FS,
        Other
    };

    struct DecodedX64
    {
        bool valid = false;
        uint8_t length = 0;

        // Offsets for slot relocation / RIP-rel rewriting
        uint8_t rexOffset = 0xFF;
        uint8_t rexValue = 0;
        uint8_t modrmOffset = 0xFF;
        uint8_t modrmValue = 0;
        uint8_t dispOffset = 0xFF;
        uint8_t dispSize = 0;

        bool hasModRM = false;
        bool hasSIB = false;
        bool isRipRelative = false;
        bool addr32 = false;
        int32_t ripDisp32 = 0;
        int64_t imm = 0;

        FlowKind flow = FlowKind::None;
        uint8_t jccCode = 0;     // 0..15 for JccRel
        uint8_t dstReg = 0;      // For LeaRipRel or CallIndirectReg/JmpIndirectReg
        uint8_t modrmRegField = 0;

        MemAccessKind memKind = MemAccessKind::None;
        SegOverride segOverride = SegOverride::None;
        bool hasBase = false;
        bool hasIndex = false;
        bool hasSrcReg = false;
        bool hasImmWrite = false;
        uint8_t memSize = 8;
        uint8_t baseReg = 0;
        uint8_t indexReg = 0;
        uint8_t srcReg = 0;
        uint8_t scale = 1;
        int64_t memDisp = 0;
        int64_t memWriteImm = 0;
    };

    inline bool EvalJcc(uint8_t cc, uint64_t rf)
    {
        const bool cf = (rf & (1ULL << 0)) != 0;
        const bool pf = (rf & (1ULL << 2)) != 0;
        const bool zf = (rf & (1ULL << 6)) != 0;
        const bool sf = (rf & (1ULL << 7)) != 0;
        const bool of = (rf & (1ULL << 11)) != 0;

        switch (cc & 0x0Fu)
        {
            case 0x0: return of;                    // JO
            case 0x1: return !of;                   // JNO
            case 0x2: return cf;                    // JB/JC
            case 0x3: return !cf;                   // JNB/JAE/JNC
            case 0x4: return zf;                    // JZ/JE
            case 0x5: return !zf;                   // JNZ/JNE
            case 0x6: return cf || zf;              // JBE/JNA
            case 0x7: return !cf && !zf;            // JA/JNBE
            case 0x8: return sf;                    // JS
            case 0x9: return !sf;                   // JNS
            case 0xA: return pf;                    // JP/JPE
            case 0xB: return !pf;                   // JNP/JPO
            case 0xC: return sf != of;              // JL/JNGE
            case 0xD: return sf == of;              // JGE/JNL
            case 0xE: return zf || (sf != of);      // JLE/JNG
            case 0xF: return !zf && (sf == of);     // JG/JNLE
            default:  return false;
        }
    }

    namespace detail
    {
        inline bool ReadSigned(const uint8_t* code, size_t maxLen, size_t& pos, size_t sz, int64_t& out)
        {
            if (pos + sz > maxLen) return false;
            if (sz == 1) out = static_cast<int8_t>(code[pos]);
            else if (sz == 2)
            {
                int16_t v = 0;
                std::memcpy(&v, code + pos, 2);
                out = v;
            }
            else if (sz == 4)
            {
                int32_t v = 0;
                std::memcpy(&v, code + pos, 4);
                out = v;
            }
            else if (sz == 8)
            {
                int64_t v = 0;
                std::memcpy(&v, code + pos, 8);
                out = v;
            }
            pos += sz;
            return true;
        }

        // Opcode group immediate sizing for 1-byte x64 opcodes without ModRM vs with ModRM
        enum class ImmKind : uint8_t
        {
            None = 0,
            I8,
            I16,
            Iz,    // 16 if 66 else 32
            Iv,    // 16 if 66, 64 if REX.W, else 32
            I16_8, // enter: imm16 + imm8
            Rel8,
            Relz,  // rel32 (16 if 66)
            Moffs, // 64-bit unless 67 prefix -> 32-bit
            GrpF6, // F6: /0 or /1 has imm8
            GrpF7, // F7: /0 or /1 has immz
            NoneModRm
        };

        inline bool DecodeModRmAndSib(const uint8_t* code, size_t maxLen, size_t& pos, uint8_t rex, bool addr32, DecodedX64& out)
        {
            if (pos >= maxLen) return false;
            out.hasModRM = true;
            out.modrmOffset = static_cast<uint8_t>(pos);
            uint8_t modrm = code[pos++];
            out.modrmValue = modrm;

            uint8_t mod = (modrm >> 6) & 3;
            uint8_t regField = (modrm >> 3) & 7;
            uint8_t rm = modrm & 7;
            out.modrmRegField = regField;

            if (mod == 3)
                return true;

            uint8_t rexB = (rex & 1) ? 8 : 0;
            uint8_t rexX = (rex & 2) ? 8 : 0;

            uint8_t dispSz = 0;
            if (rm == 4)
            {
                if (pos >= maxLen) return false;
                out.hasSIB = true;
                uint8_t sib = code[pos++];
                uint8_t ss = (sib >> 6) & 3;
                uint8_t idx = ((sib >> 3) & 7) | rexX;
                uint8_t base = (sib & 7) | rexB;

                if (idx != 4)
                {
                    out.hasIndex = true;
                    out.indexReg = idx;
                    out.scale = static_cast<uint8_t>(1u << ss);
                }

                if ((base & 7) == 5 && mod == 0)
                {
                    out.hasBase = false;
                    dispSz = 4;
                }
                else
                {
                    out.hasBase = true;
                    out.baseReg = base;
                    if (mod == 1) dispSz = 1;
                    else if (mod == 2) dispSz = 4;
                }
            }
            else if (mod == 0 && rm == 5)
            {
                (void)addr32;
                out.isRipRelative = true; // in x64 mode mod=0,rm=5 is ALWAYS RIP-relative (RIP+disp32 or zero-ext EIP+disp32)
                dispSz = 4;
            }
            else
            {
                out.hasBase = true;
                out.baseReg = rm | rexB;
                if (mod == 1) dispSz = 1;
                else if (mod == 2) dispSz = 4;
            }

            if (dispSz > 0)
            {
                out.dispOffset = static_cast<uint8_t>(pos);
                out.dispSize = dispSz;
                int64_t dv = 0;
                if (!ReadSigned(code, maxLen, pos, dispSz, dv))
                    return false;
                out.memDisp = dv;
                if (out.isRipRelative)
                    out.ripDisp32 = static_cast<int32_t>(dv);
            }
            return true;
        }
    }

    inline DecodedX64 DecodeX64Instruction(const uint8_t* code, size_t maxLen = 15)
    {
        DecodedX64 d{};
        if (!code || maxLen == 0) return d;
        if (maxLen > 15) maxLen = 15;

        size_t pos = 0;
        bool has66 = false;
        bool has67 = false;
        bool hasF2 = false;
        bool hasF3 = false;

        // 1. Legacy prefixes
        while (pos < maxLen)
        {
            uint8_t b = code[pos];
            bool isPref = true;
            switch (b)
            {
                case 0x64: d.segOverride = SegOverride::FS; break;
                case 0x65: d.segOverride = SegOverride::GS; break;
                case 0x26: case 0x2E: case 0x36: case 0x3E:
                    if (d.segOverride == SegOverride::None) d.segOverride = SegOverride::Other;
                    break;
                case 0x66: has66 = true; break;
                case 0x67: has67 = true; break;
                case 0xF0: break; // LOCK
                case 0xF2: hasF2 = true; break;
                case 0xF3: hasF3 = true; break;
                default: isPref = false; break;
            }
            if (!isPref) break;
            ++pos;
        }

        uint8_t rex = 0;
        while (pos < maxLen && (code[pos] & 0xF0) == 0x40)
        {
            d.rexOffset = static_cast<uint8_t>(pos);
            rex = code[pos++];
            d.rexValue = rex;
        }

        if (pos >= maxLen) return d;

        d.addr32 = has67;
        bool rexW = (rex & 8) != 0;
        uint8_t rexB = (rex & 1) ? 8 : 0;
        uint8_t rexR = (rex & 4) ? 8 : 0;
        uint8_t opSize = rexW ? 8 : (has66 ? 2 : 4);
        uint8_t immZ = has66 && !rexW ? 2 : 4;
        uint8_t immV = rexW ? 8 : (has66 ? 2 : 4);
        (void)hasF2;
        (void)hasF3;

        uint8_t op = code[pos++];

        // 2. VEX / XOP / EVEX
        if (op == 0xC5 || op == 0xC4 || op == 0x62)
        {
            size_t headerExtra = (op == 0xC5) ? 1 : (op == 0xC4 ? 2 : 3);
            if (pos + headerExtra >= maxLen) return d;

            uint8_t map = 1;
            if (op == 0xC4) map = code[pos] & 0x1F;
            else if (op == 0x62) map = code[pos] & 0x07;

            if (op == 0xC5 && (code[pos] & 0x80) == 0) rex |= 4;
            if (op == 0xC4 || op == 0x62)
            {
                uint8_t p0 = code[pos];
                if ((p0 & 0x80) == 0) rex |= 4;
                if ((p0 & 0x40) == 0) rex |= 2;
                if ((p0 & 0x20) == 0) rex |= 1;
                if (op == 0xC4 && (code[pos + 1] & 0x80)) rex |= 8;
            }
            pos += headerExtra;
            if (pos >= maxLen) return d;
            uint8_t vop = code[pos++];

            // VEX map 1 opcode 0x77 is VZEROUPPER / VZEROALL — has NO ModRM byte!
            if (map == 1 && vop == 0x77 && op != 0x62)
            {
                d.length = static_cast<uint8_t>(pos);
                d.valid = pos <= 15;
                return d;
            }

            if (!detail::DecodeModRmAndSib(code, maxLen, pos, rex, has67, d))
                return d;

            // VEX/EVEX map 3 (0F 3A) instructions always carry an imm8, plus select AVX imm8 opcodes on map 1
            bool vexImm8 = (map == 3) ||
                           (map == 1 && (vop == 0x70 || vop == 0x71 || vop == 0x72 || vop == 0x73 ||
                                         vop == 0xC2 || vop == 0xC4 || vop == 0xC5 || vop == 0xC6));
            if (vexImm8)
            {
                if (pos + 1 > maxLen) return d;
                d.imm = static_cast<int8_t>(code[pos++]);
            }

            d.length = static_cast<uint8_t>(pos);
            d.valid = pos <= 15;
            return d;
        }

        // 3. 2-byte / 3-byte 0F escape
        if (op == 0x0F)
        {
            if (pos >= maxLen) return d;
            uint8_t op2 = code[pos++];

            // 3-byte 0F 38 / 0F 3A
            if (op2 == 0x38 || op2 == 0x3A)
            {
                if (pos >= maxLen) return d;
                uint8_t op3 = code[pos++];
                (void)op3;
                if (!detail::DecodeModRmAndSib(code, maxLen, pos, rex, has67, d))
                    return d;
                if (op2 == 0x3A)
                {
                    if (pos + 1 > maxLen) return d;
                    d.imm = static_cast<int8_t>(code[pos++]);
                }
                d.length = static_cast<uint8_t>(pos);
                d.valid = pos <= 15;
                return d;
            }

            // No-ModRM 0F opcodes
            if (op2 >= 0x80 && op2 <= 0x8F)
            {
                int64_t rel = 0;
                if (!detail::ReadSigned(code, maxLen, pos, immZ, rel)) return d;
                d.flow = FlowKind::JccRel;
                d.jccCode = static_cast<uint8_t>(op2 & 0x0F);
                d.imm = rel;
                d.length = static_cast<uint8_t>(pos);
                d.valid = pos <= 15;
                return d;
            }

            if ((op2 >= 0xA0 && op2 <= 0xA2) || op2 == 0x05 || op2 == 0x06 || op2 == 0x07 || op2 == 0x08 ||
                op2 == 0x09 || op2 == 0x0B || op2 == 0x30 || op2 == 0x31 || op2 == 0x32 || op2 == 0x33 ||
                op2 == 0x34 || op2 == 0x35 || op2 == 0x77 || op2 == 0xA8 || op2 == 0xA9 || op2 == 0xAA ||
                (op2 >= 0xC8 && op2 <= 0xCF))
            {
                if (op2 == 0x05 || op2 == 0x34 || op2 == 0x35 || op2 == 0x07 || op2 == 0x0B)
                    d.flow = FlowKind::SyscallOrTrap;
                else if (op2 == 0xA0 || op2 == 0xA8) { d.memKind = MemAccessKind::Push; d.memSize = 8; }
                else if (op2 == 0xA1 || op2 == 0xA9) { d.memKind = MemAccessKind::Pop; d.memSize = 8; }
                d.length = static_cast<uint8_t>(pos);
                d.valid = pos <= 15;
                return d;
            }

            // Remaining 0F opcodes all have ModRM
            if (!detail::DecodeModRmAndSib(code, maxLen, pos, rex, has67, d))
                return d;

            // Check imm8 on select 0F opcodes
            if (op2 == 0x70 || op2 == 0x71 || op2 == 0x72 || op2 == 0x73 ||
                op2 == 0xA4 || op2 == 0xAC || op2 == 0xBA || op2 == 0xC2 ||
                op2 == 0xC4 || op2 == 0xC5 || op2 == 0xC6)
            {
                if (pos + 1 > maxLen) return d;
                d.imm = static_cast<int8_t>(code[pos++]);
            }

            if ((d.modrmValue >> 6) != 3)
            {
                if (op2 == 0xB6 || op2 == 0xBE || (op2 >= 0x90 && op2 <= 0x9F))
                    d.memSize = 1;
                else if (op2 == 0xB7 || op2 == 0xBF)
                    d.memSize = 2;
                else
                    d.memSize = opSize;

                if (op2 >= 0x90 && op2 <= 0x9F)
                    d.memKind = MemAccessKind::Write;
                else if (op2 == 0xAB || op2 == 0xB3 || op2 == 0xBB || op2 == 0xB0 || op2 == 0xB1 ||
                         op2 == 0xC0 || op2 == 0xC1 || op2 == 0xA4 || op2 == 0xAC)
                    d.memKind = MemAccessKind::Rmw;
                else if (op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF || op2 == 0xAF ||
                         (op2 >= 0x40 && op2 <= 0x4F) || op2 == 0xA3 || op2 == 0xBC || op2 == 0xBD)
                    d.memKind = MemAccessKind::Read;
                else if (op2 == 0x11 || op2 == 0x29 || op2 == 0x7F || op2 == 0xE7 || op2 == 0xD6)
                    d.memKind = MemAccessKind::Write;
                else if (op2 == 0x10 || op2 == 0x28 || op2 == 0x6F || op2 == 0x7E)
                    d.memKind = MemAccessKind::Read;
            }

            d.length = static_cast<uint8_t>(pos);
            d.valid = pos <= 15;
            return d;
        }

        // 4. 1-byte opcodes
        // Control flow without ModRM
        if (op == 0xEB)
        {
            if (!detail::ReadSigned(code, maxLen, pos, 1, d.imm)) return d;
            d.flow = FlowKind::JmpRel;
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }
        if (op == 0xE9)
        {
            if (!detail::ReadSigned(code, maxLen, pos, immZ, d.imm)) return d;
            d.flow = FlowKind::JmpRel;
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }
        if (op >= 0x70 && op <= 0x7F)
        {
            if (!detail::ReadSigned(code, maxLen, pos, 1, d.imm)) return d;
            d.flow = FlowKind::JccRel;
            d.jccCode = static_cast<uint8_t>(op & 0x0F);
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }
        if (op == 0xE3 || op == 0xE0 || op == 0xE1 || op == 0xE2)
        {
            if (!detail::ReadSigned(code, maxLen, pos, 1, d.imm)) return d;
            d.flow = (op == 0xE3) ? FlowKind::Jrcxz : (op == 0xE0 ? FlowKind::Loopne : (op == 0xE1 ? FlowKind::Loope : FlowKind::Loop));
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }
        if (op == 0xE8)
        {
            if (!detail::ReadSigned(code, maxLen, pos, immZ, d.imm)) return d;
            d.flow = FlowKind::CallRel;
            d.memKind = MemAccessKind::Call;
            d.memSize = 8;
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }
        if (op == 0xC3)
        {
            d.flow = FlowKind::Ret;
            d.memKind = MemAccessKind::Ret;
            d.memSize = 8;
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }
        if (op == 0xC2)
        {
            if (!detail::ReadSigned(code, maxLen, pos, 2, d.imm)) return d;
            d.imm = static_cast<uint16_t>(d.imm);
            d.flow = FlowKind::RetImm;
            d.memKind = MemAccessKind::Ret;
            d.memSize = 8;
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }
        if (op == 0xCB || op == 0xCA || op == 0xCC || op == 0xCD || op == 0xCE || op == 0xCF ||
            op == 0xF1 || op == 0xF4 || op == 0xFA || op == 0xFB || op == 0xEA || op == 0x9A || op == 0xE4 || op == 0xE5 || op == 0xE6 || op == 0xE7 || op == 0xEC || op == 0xED || op == 0xEE || op == 0xEF)
        {
            if (op == 0xCA || op == 0xE4 || op == 0xE5 || op == 0xE6 || op == 0xE7 || op == 0xCD)
            {
                size_t extra = (op == 0xCA) ? 2 : 1;
                if (pos + extra > maxLen) return d;
                pos += extra;
            }
            d.flow = FlowKind::SyscallOrTrap;
            d.length = static_cast<uint8_t>(pos);
            d.valid = pos <= 15;
            return d;
        }
        if (op == 0x9C)
        {
            d.flow = FlowKind::Pushfq;
            d.memKind = MemAccessKind::Push;
            d.memSize = (has66 && !rexW) ? 2 : 8;
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }
        if (op == 0x9D)
        {
            d.flow = FlowKind::Popfq;
            d.memKind = MemAccessKind::Pop;
            d.memSize = (has66 && !rexW) ? 2 : 8;
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }

        // Stack push/pop reg/imm without ModRM
        if (op >= 0x50 && op <= 0x57)
        {
            d.memKind = MemAccessKind::Push;
            d.memSize = has66 && !rexW ? 2 : 8;
            d.srcReg = static_cast<uint8_t>((op - 0x50) | rexB);
            d.hasSrcReg = true;
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }
        if (op >= 0x58 && op <= 0x5F)
        {
            d.memKind = MemAccessKind::Pop;
            d.memSize = has66 && !rexW ? 2 : 8;
            d.dstReg = static_cast<uint8_t>((op - 0x58) | rexB);
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }
        if (op == 0x6A)
        {
            if (!detail::ReadSigned(code, maxLen, pos, 1, d.imm)) return d;
            d.memKind = MemAccessKind::Push;
            d.memSize = 8;
            d.memWriteImm = d.imm;
            d.hasImmWrite = true;
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }
        if (op == 0x68)
        {
            if (!detail::ReadSigned(code, maxLen, pos, immZ, d.imm)) return d;
            d.memKind = MemAccessKind::Push;
            d.memSize = 8;
            d.memWriteImm = d.imm;
            d.hasImmWrite = true;
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }

        // MOV reg, imm (B0..BF)
        if (op >= 0xB0 && op <= 0xB7)
        {
            if (!detail::ReadSigned(code, maxLen, pos, 1, d.imm)) return d;
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }
        if (op >= 0xB8 && op <= 0xBF)
        {
            if (!detail::ReadSigned(code, maxLen, pos, immV, d.imm)) return d;
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }

        // Accumulator immediate ops
        if ((op <= 0x3F && (op & 0x06) == 0x04) || op == 0xA8 || op == 0xA9)
        {
            size_t sz = (op & 1) ? immZ : 1;
            if (!detail::ReadSigned(code, maxLen, pos, sz, d.imm)) return d;
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }

        // Moffs A0..A3
        if (op >= 0xA0 && op <= 0xA3)
        {
            size_t msz = has67 ? 4 : 8;
            if (pos + msz > maxLen) return d;
            std::memcpy(&d.memDisp, code + pos, msz);
            pos += msz;
            d.memSize = (op & 1) ? opSize : 1;
            d.memKind = (op >= 0xA2) ? MemAccessKind::Write : MemAccessKind::Read;
            d.srcReg = 0;
            d.hasSrcReg = (op >= 0xA2);
            d.length = static_cast<uint8_t>(pos);
            d.valid = pos <= 15;
            return d;
        }

        // ENTER C8, LEAVE C9
        if (op == 0xC8)
        {
            if (pos + 3 > maxLen) return d;
            pos += 3;
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }
        if (op == 0xC9)
        {
            // LEAVE: mov rsp, rbp; pop rbp (uses [rbp])
            d.memKind = MemAccessKind::Read;
            d.hasBase = true;
            d.baseReg = 5; // RBP
            d.memSize = 8;
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }

        // Standalone 1-byte opcodes (NOP/XCHG EAX,r/CBW/CDQ/WAIT/SAHF/LAHF/STOS/MOVS/SCAS/CMPS/LODS/CLC/STC/CLD/STD...)
        if ((op >= 0x90 && op <= 0x9B) || op == 0x9E || op == 0x9F ||
            (op >= 0xA4 && op <= 0xA7) || (op >= 0xAA && op <= 0xAF) ||
            op == 0xD7 || op == 0xF5 || (op >= 0xF8 && op <= 0xFD))
        {
            d.length = static_cast<uint8_t>(pos);
            d.valid = true;
            return d;
        }

        // Remaining 1-byte opcodes all have ModRM!
        if (!detail::DecodeModRmAndSib(code, maxLen, pos, rex, has67, d))
            return d;

        uint8_t mod = (d.modrmValue >> 6) & 3;
        uint8_t regField = d.modrmRegField;
        uint8_t rm = d.modrmValue & 7;
        bool isMem = (mod != 3);
        bool byteOp = (op == 0x80 || op == 0x82 || op == 0x84 || op == 0x86 || op == 0x88 || op == 0x8A ||
                       op == 0xC0 || op == 0xC6 || op == 0xD0 || op == 0xD2 || op == 0xF6 || op == 0xFE ||
                       (op <= 0x3F && (op & 1) == 0));
        d.memSize = byteOp ? 1 : opSize;

        // Immediate bytes after ModRM+SIB+Disp
        size_t extraImm = 0;
        bool signExtendImm = false;
        if (op == 0x80 || op == 0x82 || op == 0x83 || op == 0xC0 || op == 0xC1 || op == 0xC6 || op == 0x6B)
        {
            extraImm = 1;
            signExtendImm = true;
        }
        else if (op == 0x81 || op == 0xC7 || op == 0x69)
        {
            extraImm = immZ;
            signExtendImm = true;
        }
        else if (op == 0xF6 && (regField == 0 || regField == 1))
        {
            extraImm = 1;
        }
        else if (op == 0xF7 && (regField == 0 || regField == 1))
        {
            extraImm = immZ;
        }

        if (extraImm > 0)
        {
            if (signExtendImm)
            {
                if (!detail::ReadSigned(code, maxLen, pos, extraImm, d.imm)) return d;
            }
            else
            {
                if (pos + extraImm > maxLen) return d;
                std::memcpy(&d.imm, code + pos, extraImm);
                pos += extraImm;
            }
        }

        // Control-flow & special ModRM classifications
        if (op == 0xFF)
        {
            if (regField == 2)
            {
                if (!isMem)
                {
                    d.flow = FlowKind::CallIndirectReg;
                    d.dstReg = static_cast<uint8_t>(rm | rexB);
                }
                else
                {
                    d.flow = FlowKind::CallIndirectMem;
                }
                d.memKind = MemAccessKind::Call;
                d.memSize = 8;
            }
            else if (regField == 4)
            {
                if (!isMem)
                {
                    d.flow = FlowKind::JmpIndirectReg;
                    d.dstReg = static_cast<uint8_t>(rm | rexB);
                }
                else
                {
                    d.flow = FlowKind::JmpIndirectMem;
                }
                d.memSize = 8;
            }
            else if (regField == 6 && isMem)
            {
                d.memKind = MemAccessKind::Push;
                d.memSize = 8;
            }
            else if (regField == 0 || regField == 1)
            {
                if (isMem) d.memKind = MemAccessKind::Rmw;
            }
            else if (regField == 3 || regField == 5)
            {
                d.flow = FlowKind::SyscallOrTrap; // far call/jmp
            }
        }
        else if (op == 0x8D)
        {
            if (d.isRipRelative)
            {
                d.flow = FlowKind::LeaRipRel;
                d.dstReg = static_cast<uint8_t>(regField | rexR);
            }
            d.memKind = MemAccessKind::None; // LEA never accesses memory!
        }
        else if (isMem)
        {
            if (op == 0x88 || op == 0x89)
            {
                d.memKind = MemAccessKind::Write;
                if (!(op == 0x88 && rex == 0 && regField >= 4))
                {
                    d.srcReg = static_cast<uint8_t>(regField | rexR);
                    d.hasSrcReg = true;
                }
            }
            else if ((op == 0xC6 || op == 0xC7) && regField == 0)
            {
                d.memKind = MemAccessKind::Write;
                d.memWriteImm = d.imm;
                d.hasImmWrite = true;
            }
            else if (op == 0x8A || op == 0x8B || op == 0x63 || op == 0x69 || op == 0x6B ||
                     op == 0x84 || op == 0x85 || op == 0x38 || op == 0x39 || op == 0x3A || op == 0x3B)
            {
                d.memKind = MemAccessKind::Read;
            }
            else if (op == 0x8F && regField == 0)
            {
                d.memKind = MemAccessKind::Pop;
            }
            else if (op == 0x86 || op == 0x87 || op == 0xFE || op == 0xC0 || op == 0xC1 || (op >= 0xD0 && op <= 0xD3))
            {
                d.memKind = MemAccessKind::Rmw;
            }
            else if (op <= 0x3F && (op & 0x04) == 0)
            {
                d.memKind = ((op & 0x02) == 0) ? MemAccessKind::Rmw : MemAccessKind::Read;
            }
            else if (op >= 0x80 && op <= 0x83)
            {
                d.memKind = (regField == 7) ? MemAccessKind::Read : MemAccessKind::Rmw;
            }
            else if (op == 0xF6 || op == 0xF7)
            {
                d.memKind = (regField <= 1) ? MemAccessKind::Read : (regField >= 4 ? MemAccessKind::Read : MemAccessKind::Rmw);
            }
            else if (op == 0xD8 || op == 0xD9 || op == 0xDA || op == 0xDB || op == 0xDC || op == 0xDD || op == 0xDE || op == 0xDF)
            {
                d.memKind = MemAccessKind::Read;
            }
        }

        d.length = static_cast<uint8_t>(pos);
        d.valid = pos <= 15;
        return d;
    }
}
