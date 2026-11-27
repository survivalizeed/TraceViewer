#include "FastTracer.h"
#include "_scriptapi_debug.h"
#include <algorithm>
#include <cctype>
#include <cstdio>

namespace tvbridge
{
    namespace
    {
        struct GuiQuietGuard
        {
            bool reenableUpdate = false;
            bool reenableLog = false;

            void Enter()
            {
                if (!GuiIsUpdateDisabled())
                {
                    GuiUpdateDisable();
                    reenableUpdate = true;
                }
                if (GuiIsLogEnabled())
                {
                    GuiDisableLog();
                    reenableLog = true;
                }
            }

            ~GuiQuietGuard()
            {
                if (reenableLog)
                    GuiEnableLog();
                if (reenableUpdate)
                    GuiUpdateEnable(true);
            }
        };

        uint64_t ReadGprByIdx(const CONTEXT& ctx, uint8_t idx)
        {
            switch (idx)
            {
                case 0:  return ctx.Rax;
                case 1:  return ctx.Rcx;
                case 2:  return ctx.Rdx;
                case 3:  return ctx.Rbx;
                case 4:  return ctx.Rsp;
                case 5:  return ctx.Rbp;
                case 6:  return ctx.Rsi;
                case 7:  return ctx.Rdi;
                case 8:  return ctx.R8;
                case 9:  return ctx.R9;
                case 10: return ctx.R10;
                case 11: return ctx.R11;
                case 12: return ctx.R12;
                case 13: return ctx.R13;
                case 14: return ctx.R14;
                case 15: return ctx.R15;
                default: return 0;
            }
        }

        uint64_t ReadRemoteScalar(HANDLE hProc, uint64_t addr, uint8_t sz)
        {
            if (!hProc || addr < 0x10000 || sz == 0 || sz > 8)
                return 0;
            uint64_t val = 0;
            SIZE_T read = 0;
            ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(addr), &val, sz, &read);
            return val;
        }

        bool StartsWithCaseInsensitive(const char* str, const char* prefix)
        {
            while (*prefix)
            {
                if (!*str) return false;
                if (std::tolower(static_cast<unsigned char>(*str)) != std::tolower(static_cast<unsigned char>(*prefix)))
                    return false;
                ++str;
                ++prefix;
            }
            return true;
        }

        uint8_t MemorySizeToBytes(MEMORY_SIZE ms)
        {
            switch (ms)
            {
                case size_byte:    return 1;
                case size_word:    return 2;
                case size_dword:   return 4;
                case size_qword:   return 8;
                case size_xmmword: return 8;
                case size_ymmword: return 8;
                case size_zmmword: return 8;
                default:           return 8;
            }
        }

        void DecodeSimpleX64Mem(const uint8_t* bytes, uint8_t len, bool isCall, bool isBranch, uint8_t memSize,
                                bool& outNeedSlow, FastTracer::MemKind& outKind,
                                bool& outRipRel, bool& outHasBase, bool& outHasIndex,
                                uint8_t& outBase, uint8_t& outIndex, uint8_t& outScale, int64_t& outDisp)
        {
            outNeedSlow = true;
            outKind = FastTracer::MemKind::SlowFallback;
            outRipRel = false;
            outHasBase = false;
            outHasIndex = false;
            outBase = 0;
            outIndex = 0;
            outScale = 1;
            outDisp = 0;

            if (len == 0) return;

            size_t i = 0;
            uint8_t rex = 0;
            bool hasSegOverride = false;
            bool addr32 = false;
            bool hasPrefix = true;

            while (i < len && hasPrefix)
            {
                uint8_t b = bytes[i];
                switch (b)
                {
                    case 0x64: case 0x65: case 0x26: case 0x2E: case 0x36: case 0x3E:
                        hasSegOverride = true;
                        ++i;
                        break;
                    case 0x67:
                        addr32 = true;
                        ++i;
                        break;
                    case 0x66: case 0xF0: case 0xF2: case 0xF3:
                        ++i;
                        break;
                    default:
                        hasPrefix = false;
                        break;
                }
            }

            if (i < len && (bytes[i] & 0xF0) == 0x40)
                rex = bytes[i++];

            if (i >= len) return;
            uint8_t op = bytes[i++];

            // Direct stack operations without ModRM
            if ((op >= 0x50 && op <= 0x57) || op == 0x6A || op == 0x68 || op == 0x9C)
            {
                outKind = FastTracer::MemKind::Push;
                outNeedSlow = false;
                return;
            }
            if ((op >= 0x58 && op <= 0x5F) || op == 0x9D)
            {
                outKind = FastTracer::MemKind::Pop;
                outNeedSlow = false;
                return;
            }
            if (op == 0xE8)
            {
                outKind = FastTracer::MemKind::Call;
                outNeedSlow = false;
                return;
            }
            if (op == 0xC3 || op == 0xC2 || op == 0xCB || op == 0xCA)
            {
                outKind = FastTracer::MemKind::Ret;
                outNeedSlow = false;
                return;
            }

            //bail out to slow eval for segment overrides, 32-bit address prefix, or VEX/EVEX
            if (hasSegOverride || addr32 || op == 0xC4 || op == 0xC5 || op == 0x62)
                return;

            bool twoByte = false;
            if (op == 0x0F)
            {
                if (i >= len) return;
                twoByte = true;
                op = bytes[i++];
                if (op == 0x38 || op == 0x3A)
                    return; // 3-byte opcode -> fallback
            }

            // Determine whether opcode + ModRM direction is a clean single memory read/write/RMW
            bool hasModRm = false;
            bool isMemWrite = false;
            bool isMemRead = false;
            bool regIsMemDestCheck = false;

            if (!twoByte)
            {
                // MOV r/m, r (88/89) or MOV r, r/m (8A/8B) or LEA (8D - no actual mem access!)
                if (op == 0x8D)
                {
                    outKind = FastTracer::MemKind::None;
                    outNeedSlow = false;
                    return;
                }
                if (op == 0x88 || op == 0x89) { hasModRm = true; isMemWrite = true; }
                else if (op == 0x8A || op == 0x8B) { hasModRm = true; isMemRead = true; }
                else if (op == 0xC6 || op == 0xC7) { hasModRm = true; isMemWrite = true; } // MOV r/m, imm
                else if (op == 0x38 || op == 0x39 || op == 0x3A || op == 0x3B || op == 0x84 || op == 0x85)
                {
                    // CMP / TEST with memory
                    hasModRm = true;
                    isMemRead = true;
                }
                else if (op <= 0x3F && (op & 0x04) == 0)
                {
                    // ADD/OR/ADC/SBB/AND/SUB/XOR/CMP ModRM ops (op & 2 == 0 => dest r/m, except CMP 38..3B handled above)
                    hasModRm = true;
                    if ((op & 0x02) == 0) { isMemRead = true; isMemWrite = true; } // e.g. add [mem], reg
                    else { isMemRead = true; } // add reg, [mem]
                }
                else if (op >= 0x80 && op <= 0x83)
                {
                    hasModRm = true;
                    regIsMemDestCheck = true; // check ModRM.reg: 7=cmp (read-only), else RMW
                }
                else if (op == 0xF6 || op == 0xF7)
                {
                    hasModRm = true;
                    if (i < len && ((bytes[i] >> 3) & 7) <= 1) isMemRead = true; // TEST r/m, imm
                    else { isMemRead = true; isMemWrite = true; } // NOT/NEG
                }
                else if (op == 0xFE || op == 0xFF)
                {
                    hasModRm = true;
                    uint8_t regField = (i < len) ? ((bytes[i] >> 3) & 7) : 7;
                    if (regField <= 1) { isMemRead = true; isMemWrite = true; } // INC/DEC
                    else if (regField == 2 || regField == 4) { isMemRead = true; } // CALL/JMP [mem]
                    else if (regField == 6) { outKind = FastTracer::MemKind::SlowFallback; return; } // PUSH [mem] -> push+read
                    else return;
                }
                else if (op == 0x8F)
                {
                    return; // POP [mem] -> fallback
                }
                else if (op == 0x69 || op == 0x6B)
                {
                    hasModRm = true; isMemRead = true; // IMUL reg, r/m, imm
                }
                else
                {
                    return;
                }
            }
            else
            {
                // MOVZX / MOVSX / CMOVcc / IMUL r, r/m
                if (op == 0xB6 || op == 0xB7 || op == 0xBE || op == 0xBF || op == 0xAF || (op >= 0x40 && op <= 0x4F))
                {
                    hasModRm = true;
                    isMemRead = true;
                }
                else
                {
                    return;
                }
            }

            if (!hasModRm || i >= len) return;

            uint8_t modrm = bytes[i++];
            uint8_t mod = (modrm >> 6) & 3;
            uint8_t regField = (modrm >> 3) & 7;
            uint8_t rm = modrm & 7;

            if (regIsMemDestCheck)
            {
                if (regField == 7) isMemRead = true;
                else { isMemRead = true; isMemWrite = true; }
            }

            if (mod == 3)
            {
                outKind = FastTracer::MemKind::None;
                outNeedSlow = false;
                return;
            }

            uint8_t rexB = (rex & 1) ? 8 : 0;
            uint8_t rexX = (rex & 2) ? 8 : 0;

            if (rm == 4)
            {
                if (i >= len) return;
                uint8_t sib = bytes[i++];
                uint8_t ss = (sib >> 6) & 3;
                uint8_t idx = ((sib >> 3) & 7) | rexX;
                uint8_t base = (sib & 7) | rexB;

                if (idx != 4) // idx == 4 (without rexX=8 -> rsp; with rexX -> r12 IS valid index!)
                {
                    outHasIndex = true;
                    outIndex = idx;
                    outScale = static_cast<uint8_t>(1u << ss);
                }

                if ((base & 7) == 5 && mod == 0)
                {
                    outHasBase = false; // disp32 only
                    mod = 2; // force read of 32-bit disp below
                }
                else
                {
                    outHasBase = true;
                    outBase = base;
                }
            }
            else if (mod == 0 && rm == 5)
            {
                outRipRel = true;
                if (i + 4 > len) return;
                int32_t d32 = 0;
                std::memcpy(&d32, bytes + i, 4);
                outDisp = d32;
                i += 4;
            }
            else
            {
                outHasBase = true;
                outBase = rm | rexB;
            }

            if (!outRipRel)
            {
                if (mod == 1)
                {
                    if (i + 1 > len) return;
                    outDisp = static_cast<int8_t>(bytes[i]);
                    ++i;
                }
                else if (mod == 2)
                {
                    if (i + 4 > len) return;
                    int32_t d32 = 0;
                    std::memcpy(&d32, bytes + i, 4);
                    outDisp = d32;
                    i += 4;
                }
            }

            if (isMemRead && isMemWrite) outKind = FastTracer::MemKind::ModRmRmw;
            else if (isMemWrite) outKind = FastTracer::MemKind::ModRmWrite;
            else if (isMemRead) outKind = FastTracer::MemKind::ModRmRead;
            else return;

            // Call indirect [mem] still pushes return address too -> use slow or record push separately
            if (isCall)
            {
                outNeedSlow = true;
                outKind = FastTracer::MemKind::SlowFallback;
                return;
            }

            (void)isBranch;
            (void)memSize;
            outNeedSlow = false;
        }
    }

    FastTracer::FastTracer(ModuleCache& moduleCache, PipeClient& pipeClient)
        : m_moduleCache(moduleCache)
        , m_pipeClient(pipeClient)
    {
    }

    FastTracer::~FastTracer()
    {
        RequestStop();
        if (m_workerThread.joinable())
            m_workerThread.join();
    }

    bool FastTracer::StartTrace(const TraceStartConfig& config)
    {
        std::lock_guard lock(m_startMutex);
        if (m_tracing.load(std::memory_order_acquire))
            return false;

        if (!DbgIsDebugging() || DbgIsRunning())
            return false;

        if (m_workerThread.joinable())
            m_workerThread.join();

        m_config = config;
        m_stopRequested.store(false, std::memory_order_release);
        m_tracing.store(true, std::memory_order_release);
        m_workerThread = std::thread(&FastTracer::TraceWorkerProc, this, config);
        return true;
    }

    void FastTracer::RequestStop()
    {
        m_stopRequested.store(true, std::memory_order_release);
    }

    const FastTracer::CachedInstr& FastTracer::GetOrDecodeInstr(HANDLE hProc, duint cip)
    {
        uint8_t opBuf[16]{};
        size_t readBytes = 0;
        m_codeCache.ReadCode(hProc, cip, opBuf, 15, readBytes);

        uint64_t sig = 0;
        if (readBytes > 0)
            std::memcpy(&sig, opBuf, std::min<size_t>(readBytes, 8));

        auto it = m_instrCache.find(cip);
        if (it != m_instrCache.end() && it->second.opSig == sig && it->second.length > 0)
            return it->second;

        CachedInstr ci{};
        ci.opSig = sig;
        if (readBytes > 0)
            std::memcpy(ci.opcodes, opBuf, std::min<size_t>(readBytes, 15));

        BASIC_INSTRUCTION_INFO basic{};
        const auto* funcs = DbgFunctions();
        if (funcs && funcs->DisasmFast && funcs->DisasmFast(ci.opcodes, cip, &basic) && basic.size > 0)
        {
            ci.length = static_cast<uint8_t>(std::clamp(basic.size, 1, 15));
            ci.isCall = basic.call;
            ci.isBranch = basic.branch;
            ci.hasMem = (basic.type & TYPE_MEMORY) != 0;
            ci.memSize = ci.hasMem ? MemorySizeToBytes(basic.memory.size) : 8;
            ci.directTarget = basic.addr;

            DecodeSimpleX64Mem(
                ci.opcodes, ci.length, ci.isCall, ci.isBranch, ci.memSize,
                ci.needSlowMemEval, ci.memKind, ci.memRipRel,
                ci.hasBase, ci.hasIndex, ci.baseReg, ci.indexReg, ci.scale, ci.disp);
        }
        else
        {
            ci.length = static_cast<uint8_t>(std::max<size_t>(1, std::min<size_t>(readBytes, 15)));
            ci.needSlowMemEval = true;
        }

        if (m_instrCache.size() > 65536)
            m_instrCache.clear();

        return m_instrCache.insert_or_assign(cip, ci).first->second;
    }

    uint64_t FastTracer::EvalMemAddress(const CachedInstr& instr, const CONTEXT& ctx, duint cip) const
    {
        if (instr.memRipRel)
            return static_cast<uint64_t>(static_cast<int64_t>(cip) + static_cast<int64_t>(instr.length) + instr.disp);

        int64_t ea = instr.disp;
        if (instr.hasBase)
            ea += static_cast<int64_t>(ReadGprByIdx(ctx, instr.baseReg));
        if (instr.hasIndex)
            ea += static_cast<int64_t>(ReadGprByIdx(ctx, instr.indexReg)) * static_cast<int64_t>(instr.scale);
        return static_cast<uint64_t>(ea);
    }

    std::string FastTracer::FormatArgWithOptionalString(HANDLE hProc, uint64_t val) const
    {
        char numBuf[32]{};
        std::snprintf(numBuf, sizeof(numBuf), "0x%llX", static_cast<unsigned long long>(val));
        std::string res(numBuf);

        if (!m_config.captureApiStrings || val < 0x10000 || val > 0x00007FFFFFFFFFFFULL)
            return res;

        uint8_t buf[50]{};
        SIZE_T got = 0;
        if (!ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(val), buf, 48, &got) || got < 3)
            return res;

        // Check ASCII printable string
        size_t asciiLen = 0;
        while (asciiLen < got && buf[asciiLen] >= 0x20 && buf[asciiLen] <= 0x7E)
            ++asciiLen;

        if (asciiLen >= 3 && (asciiLen == got || buf[asciiLen] == 0))
        {
            std::string preview(reinterpret_cast<const char*>(buf), std::min<size_t>(asciiLen, 28));
            for (char& c : preview) if (c == '"') c = '\'';
            res += "(\"";
            res += preview;
            if (asciiLen > 28) res += "...";
            res += "\")";
            return res;
        }

        // Check UTF-16LE printable string
        size_t utf16Chars = 0;
        while (utf16Chars * 2 + 1 < got &&
               buf[utf16Chars * 2] >= 0x20 && buf[utf16Chars * 2] <= 0x7E &&
               buf[utf16Chars * 2 + 1] == 0)
        {
            ++utf16Chars;
        }
        if (utf16Chars >= 3 && (utf16Chars * 2 + 1 >= got || (buf[utf16Chars * 2] == 0 && buf[utf16Chars * 2 + 1] == 0)))
        {
            std::string preview;
            size_t take = std::min<size_t>(utf16Chars, 28);
            preview.reserve(take);
            for (size_t k = 0; k < take; ++k)
            {
                char ch = static_cast<char>(buf[k * 2]);
                preview.push_back(ch == '"' ? '\'' : ch);
            }
            res += "(L\"";
            res += preview;
            if (utf16Chars > 28) res += "...";
            res += "\")";
        }

        return res;
    }

    std::string FastTracer::FormatApiCallComment(HANDLE hProc, duint target, const CONTEXT& ctx, bool postEntry) const
    {
        char mod[MAX_MODULE_SIZE]{};
        char lbl[MAX_LABEL_SIZE]{};
        std::string targetName;

        if (DbgGetModuleAt(target, mod) && mod[0])
        {
            targetName = mod;
            targetName.push_back('!');
        }

        if (DbgGetLabelAt(target, SEG_DEFAULT, lbl) && lbl[0])
        {
            targetName += lbl;
        }
        else
        {
            SYMBOLINFOCPP sym{};
            if (DbgGetSymbolInfoAt(target, &sym))
            {
                if (sym.undecoratedSymbol && sym.undecoratedSymbol[0])
                    targetName += sym.undecoratedSymbol;
                else if (sym.decoratedSymbol && sym.decoratedSymbol[0])
                    targetName += sym.decoratedSymbol;
            }
            if (targetName.empty() || targetName.back() == '!')
            {
                char addrBuf[32]{};
                std::snprintf(addrBuf, sizeof(addrBuf), "0x%llX", static_cast<unsigned long long>(target));
                targetName += addrBuf;
            }
        }

        // Stack args offset shifts by 8 bytes after CALL has pushed the return address
        uint64_t stackArg0Off = postEntry ? 0x28 : 0x20;
        uint64_t stackArg1Off = postEntry ? 0x30 : 0x28;
        uint64_t a5 = ReadRemoteScalar(hProc, ctx.Rsp + stackArg0Off, 8);
        uint64_t a6 = ReadRemoteScalar(hProc, ctx.Rsp + stackArg1Off, 8);

        std::string out = "[API: ";
        out += targetName;
        out += "(";
        out += "rcx=" + FormatArgWithOptionalString(hProc, ctx.Rcx);
        out += ", rdx=" + FormatArgWithOptionalString(hProc, ctx.Rdx);
        out += ", r8=" + FormatArgWithOptionalString(hProc, ctx.R8);
        out += ", r9=" + FormatArgWithOptionalString(hProc, ctx.R9);
        if (a5 != 0)
        {
            char sbuf[40]{};
            std::snprintf(sbuf, sizeof(sbuf), ", [rsp+0x%llX]=0x%llX",
                static_cast<unsigned long long>(stackArg0Off),
                static_cast<unsigned long long>(a5));
            out += sbuf;
        }
        if (a6 != 0 && a5 != 0)
        {
            char sbuf[40]{};
            std::snprintf(sbuf, sizeof(sbuf), ", [rsp+0x%llX]=0x%llX",
                static_cast<unsigned long long>(stackArg1Off),
                static_cast<unsigned long long>(a6));
            out += sbuf;
        }
        out += ")]";
        return out;
    }

    void FastTracer::ResolvePendingMemWrite(HANDLE hProc)
    {
        if (!m_hasPendingWrite || m_batch.empty())
        {
            m_hasPendingWrite = false;
            return;
        }

        auto& lastRow = m_batch.back();
        if (m_pendingWriteMemIdx < lastRow.mems.size())
        {
            uint64_t newVal = ReadRemoteScalar(hProc, m_pendingWriteAddr, m_pendingWriteSize);
            lastRow.mems[m_pendingWriteMemIdx].value = newVal;
        }
        m_hasPendingWrite = false;
    }

    void FastTracer::SendAnnotation(uint32_t rowId, bool appendMode, const std::string& text)
    {
        std::vector<uint8_t> payload;
        payload.reserve(16 + text.size());
        AppendU32(payload, m_sessionId.load(std::memory_order_acquire));
        AppendU32(payload, rowId);
        AppendU8(payload, appendMode ? 1 : 0);
        AppendStr16(payload, text);
        m_pipeClient.EnqueuePacket(MsgType::TraceAnnotation, payload, true);
    }

    void FastTracer::FlushBatch(bool force)
    {
        if (m_batch.empty()) return;

        // If a memory write's post-execution value is still pending, keep the very last row until resolved unless forcing flush at trace end/skip
        size_t sendCount = m_batch.size();
        if (!force && m_hasPendingWrite)
        {
            if (sendCount <= 1) return;
            sendCount -= 1;
        }

        std::vector<uint8_t> payload;
        payload.reserve(sendCount * 96);
        AppendU32(payload, m_sessionId.load(std::memory_order_acquire));
        AppendU32(payload, static_cast<uint32_t>(sendCount));

        for (size_t i = 0; i < sendCount; ++i)
        {
            const auto& r = m_batch[i];
            AppendU32(payload, r.rowId);
            AppendU64(payload, r.ip);
            AppendU8(payload, r.opLen);
            AppendBytes(payload, r.opcodes, r.opLen);

            uint8_t regCnt = static_cast<uint8_t>(std::min<size_t>(r.regChanges.size(), 255));
            AppendU8(payload, regCnt);
            for (uint8_t c = 0; c < regCnt; ++c)
            {
                const auto& rc = r.regChanges[c];
                AppendU8(payload, rc.regIdx);
                AppendU8(payload, rc.len);
                AppendBytes(payload, rc.data, rc.len);
            }

            uint8_t memCnt = static_cast<uint8_t>(std::min<size_t>(r.mems.size(), 255));
            AppendU8(payload, memCnt);
            for (uint8_t m = 0; m < memCnt; ++m)
            {
                const auto& mem = r.mems[m];
                AppendU8(payload, mem.isWrite);
                AppendU8(payload, mem.size);
                AppendU64(payload, mem.addr);
                AppendU64(payload, mem.value);
            }

            AppendStr16(payload, r.comment);
        }

        m_pipeClient.EnqueuePacket(MsgType::TraceBatch, payload, true);

        if (sendCount == m_batch.size())
        {
            m_batch.clear();
        }
        else
        {
            m_batch.erase(m_batch.begin(), m_batch.begin() + static_cast<ptrdiff_t>(sendCount));
        }

        m_lastFlushTick = GetTickCount64();
    }

    bool FastTracer::RecordAndCheckStep(duint cip, bool fromTraceCallback, bool& outShouldStopStepLoop)
    {
        outShouldStopStepLoop = false;

        if (m_stopRequested.load(std::memory_order_acquire))
        {
            outShouldStopStepLoop = true;
            return false;
        }

        if (m_config.maxSteps > 0 && m_rowCount.load(std::memory_order_acquire) >= m_config.maxSteps)
        {
            outShouldStopStepLoop = true;
            return false;
        }

        if (fromTraceCallback && m_config.stopAddress != 0 && cip == m_config.stopAddress)
        {
            outShouldStopStepLoop = true;
            return false;
        }

        HANDLE hThread = DbgGetThreadHandle();
        HANDLE hProc = DbgGetProcessHandle();
        if (!hThread || !hProc)
        {
            outShouldStopStepLoop = true;
            return false;
        }

        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
        if (m_config.captureXmm)
            ctx.ContextFlags |= CONTEXT_FLOATING_POINT;

        if (!GetThreadContext(hThread, &ctx))
        {
            outShouldStopStepLoop = true;
            return false;
        }

        // Complete any pending memory write from the immediately preceding instruction before checks/flush
        ResolvePendingMemWrite(hProc);

        // Fallback catch: indirect jump/push+ret into skipped DLL without a CALL instruction
        if ((m_config.skipSystemDlls || m_config.skipNonMainModule) &&
            m_moduleCache.ShouldSkipAddress(cip, m_config.skipSystemDlls, m_config.skipNonMainModule))
        {
            duint retAddr = static_cast<duint>(ReadRemoteScalar(hProc, ctx.Rsp, 8));
            if (retAddr >= 0x10000 && !m_moduleCache.ShouldSkipAddress(retAddr, m_config.skipSystemDlls, m_config.skipNonMainModule))
            {
                std::string apiNote = FormatApiCallComment(hProc, cip, ctx, true);
                if (m_hasRecordedRow)
                {
                    m_lastApiRowId = m_lastRecordedRowId;
                    FlushBatch(true);
                    SendAnnotation(m_lastApiRowId, true, apiNote);
                }
                m_pendingSkipRetAddr = retAddr;
                ++m_skippedApiCalls;
                outShouldStopStepLoop = true;
                return false;
            }
        }

        const CachedInstr& instr = GetOrDecodeInstr(hProc, cip);

        BufferedRow row;
        row.rowId = m_rowCount.load(std::memory_order_acquire);
        row.ip = cip;
        row.opLen = instr.length;
        std::memcpy(row.opcodes, instr.opcodes, instr.length);

        // Emit compact register deltas (REGDUMP.X64_REGS indexes: 0..15 GPR, 16=RIP, 17=RFLAGS, 18..23=DR0..7, 24..39=XMM0..15)
        uint64_t curScalar[24] = {
            ctx.Rax, ctx.Rcx, ctx.Rdx, ctx.Rbx, ctx.Rsp, ctx.Rbp, ctx.Rsi, ctx.Rdi,
            ctx.R8,  ctx.R9,  ctx.R10, ctx.R11, ctx.R12, ctx.R13, ctx.R14, ctx.R15,
            cip,
            static_cast<uint64_t>(ctx.EFlags),
            ctx.Dr0, ctx.Dr1, ctx.Dr2, ctx.Dr3, ctx.Dr6, ctx.Dr7
        };

        for (uint8_t r = 0; r < 24; ++r)
        {
            if (!m_hasPrevContext || curScalar[r] != m_prevScalar[r])
            {
                BufferedRegChange rc{};
                rc.regIdx = r;
                rc.len = 8;
                std::memcpy(rc.data, &curScalar[r], 8);
                row.regChanges.push_back(rc);
                m_prevScalar[r] = curScalar[r];
            }
        }

        if (m_config.captureXmm)
        {
            const auto* xmms = reinterpret_cast<const uint8_t*>(&ctx.Xmm0);
            for (uint8_t x = 0; x < 16; ++x)
            {
                const uint8_t* ptr = xmms + static_cast<size_t>(x) * 16;
                if (!m_hasPrevContext || std::memcmp(ptr, m_prevXmm[x], 16) != 0)
                {
                    BufferedRegChange rc{};
                    rc.regIdx = static_cast<uint8_t>(24 + x);
                    rc.len = 16;
                    std::memcpy(rc.data, ptr, 16);
                    row.regChanges.push_back(rc);
                    std::memcpy(m_prevXmm[x], ptr, 16);
                }
            }
        }
        m_hasPrevContext = true;

        // Fast memory capture + write tracking
        auto recordMemRead = [&](uint64_t addr, uint8_t sz)
        {
            BufferedMem m{};
            m.isWrite = 0;
            m.size = sz;
            m.addr = addr;
            m.value = ReadRemoteScalar(hProc, addr, sz);
            row.mems.push_back(m);
        };
        auto recordMemWrite = [&](uint64_t addr, uint8_t sz, uint64_t knownVal, bool deferReadAfter)
        {
            BufferedMem m{};
            m.isWrite = 1;
            m.size = sz;
            m.addr = addr;
            m.value = knownVal;
            row.mems.push_back(m);
            if (deferReadAfter)
            {
                m_hasPendingWrite = true;
                m_pendingWriteMemIdx = row.mems.size() - 1;
                m_pendingWriteAddr = addr;
                m_pendingWriteSize = sz;
            }
        };

        switch (instr.memKind)
        {
            case MemKind::Push:
                recordMemWrite(ctx.Rsp - 8, 8, 0, true);
                break;
            case MemKind::Pop:
                recordMemRead(ctx.Rsp, 8);
                break;
            case MemKind::Call:
                recordMemWrite(ctx.Rsp - 8, 8, cip + instr.length, false);
                break;
            case MemKind::Ret:
                recordMemRead(ctx.Rsp, 8);
                break;
            case MemKind::ModRmRead:
                recordMemRead(EvalMemAddress(instr, ctx, cip), instr.memSize);
                break;
            case MemKind::ModRmWrite:
                recordMemWrite(EvalMemAddress(instr, ctx, cip), instr.memSize, 0, true);
                break;
            case MemKind::ModRmRmw:
            {
                uint64_t ea = EvalMemAddress(instr, ctx, cip);
                recordMemRead(ea, instr.memSize);
                recordMemWrite(ea, instr.memSize, 0, true);
                break;
            }
            case MemKind::SlowFallback:
            {
                DISASM_INSTR dis{};
                DbgDisasmAt(cip, &dis);
                if (instr.isCall)
                {
                    recordMemWrite(ctx.Rsp - 8, 8, cip + instr.length, false);
                }
                for (int a = 0; a < dis.argcount && a < 3; ++a)
                {
                    if (dis.arg[a].type == arg_memory)
                    {
                        uint64_t ea = dis.arg[a].value;
                        uint8_t sz = instr.memSize > 0 ? instr.memSize : 8;
                        bool isCmpOrTest = StartsWithCaseInsensitive(dis.instruction, "cmp") ||
                                           StartsWithCaseInsensitive(dis.instruction, "test") ||
                                           StartsWithCaseInsensitive(dis.instruction, "lea");
                        if (!StartsWithCaseInsensitive(dis.instruction, "lea"))
                        {
                            if (a == 0 && !isCmpOrTest && !instr.isCall && !instr.isBranch)
                                recordMemWrite(ea, sz, 0, true);
                            else
                                recordMemRead(ea, sz);
                        }
                    }
                }
                break;
            }
            case MemKind::None:
            default:
                break;
        }

        // Pre-CALL System-DLL Skip: capture call row + args, then run directly to return address!
        bool willSkipCall = false;
        duint callRetAddr = 0;
        if ((m_config.skipSystemDlls || m_config.skipNonMainModule) && instr.isCall)
        {
            duint callTarget = instr.directTarget;
            if (callTarget == 0)
            {
                // Resolve indirect call target e.g. call qword ptr [iat] or call rax
                DISASM_INSTR dis{};
                DbgDisasmAt(cip, &dis);
                if (dis.argcount >= 1)
                {
                    callTarget = (dis.arg[0].type == arg_memory)
                        ? static_cast<duint>(ReadRemoteScalar(hProc, dis.arg[0].value, 8))
                        : dis.arg[0].value;
                }
            }

            if (callTarget != 0 && m_moduleCache.ShouldSkipAddress(callTarget, m_config.skipSystemDlls, m_config.skipNonMainModule))
            {
                row.comment = FormatApiCallComment(hProc, callTarget, ctx, false);
                willSkipCall = true;
                callRetAddr = cip + instr.length;
            }
        }

        m_batch.push_back(std::move(row));
        m_lastRecordedRowId = m_rowCount.fetch_add(1, std::memory_order_acq_rel);
        m_hasRecordedRow = true;

        if (willSkipCall)
        {
            m_pendingSkipRetAddr = callRetAddr;
            m_lastApiRowId = m_lastRecordedRowId;
            ++m_skippedApiCalls;
            FlushBatch(true);
            outShouldStopStepLoop = true;
            return true;
        }

        uint64_t now = GetTickCount64();
        if (m_batch.size() >= kBatchSize || (now - m_lastFlushTick) >= 40)
            FlushBatch(false);

        return true;
    }

    void FastTracer::OnTraceExecute(PLUG_CB_TRACEEXECUTE* info)
    {
        if (!info || !m_tracing.load(std::memory_order_acquire))
            return;

        if (DbgGetThreadId() != m_traceThreadId)
            return;

        bool shouldStop = false;
        RecordAndCheckStep(info->cip, true, shouldStop);
        if (shouldStop)
            info->stop = true;
    }

    void FastTracer::TraceWorkerProc(TraceStartConfig config)
    {
        m_moduleCache.Refresh();
        m_codeCache.Clear();
        m_instrCache.clear();
        m_batch.clear();
        m_hasPrevContext = false;
        m_hasPendingWrite = false;
        m_pendingSkipRetAddr = 0;
        m_hasRecordedRow = false;
        m_skippedApiCalls = 0;
        m_rowCount.store(0, std::memory_order_release);
        m_traceStartTick = GetTickCount64();
        m_lastFlushTick = m_traceStartTick;

        uint32_t sessionId = m_sessionId.fetch_add(1, std::memory_order_acq_rel) + 1;
        DWORD pid = DbgGetProcessId();
        DWORD tid = DbgGetThreadId();
        m_traceThreadId = tid;
        duint startRip = DbgValFromString("cip");
        duint mainBase = m_moduleCache.MainBase();
        duint mainSize = m_moduleCache.MainSize();
        std::string targetName = m_moduleCache.MainName();
        if (targetName.empty()) targetName = "x64dbg_live";

        {
            std::vector<uint8_t> startPayload;
            AppendU32(startPayload, sessionId);
            AppendU32(startPayload, pid);
            AppendU32(startPayload, tid);
            AppendU64(startPayload, startRip);
            AppendU64(startPayload, mainBase);
            AppendU64(startPayload, mainSize);
            AppendU8(startPayload, config.skipSystemDlls ? 1 : 0);
            AppendU8(startPayload, config.skipNonMainModule ? 1 : 0);
            AppendU16(startPayload, 0);
            AppendStr16(startPayload, targetName);
            m_pipeClient.EnqueuePacket(MsgType::TraceStart, startPayload, true);
        }

        std::string stopReason = "Completed";
        {
            GuiQuietGuard quietGuard;
            quietGuard.Enter();

            duint curCip = startRip;
            while (!m_stopRequested.load(std::memory_order_acquire) && DbgIsDebugging())
            {
                // Record the current instruction BEFORE ticnd steps onto the next IP!
                bool shouldStop = false;
                RecordAndCheckStep(curCip, false, shouldStop);

                if (m_pendingSkipRetAddr != 0)
                {
                    duint retAddr = m_pendingSkipRetAddr;
                    m_pendingSkipRetAddr = 0;

                    bool hadUserBp = (DbgGetBpxTypeAt(retAddr) & bp_normal) != 0;
                    if (!hadUserBp)
                        Script::Debug::SetBreakpoint(retAddr);

                    while (DbgIsDebugging() && !m_stopRequested.load(std::memory_order_acquire))
                    {
                        Script::Debug::Run();
                        Script::Debug::Wait();
                        if (!DbgIsDebugging()) break;
                        if (DbgGetThreadId() == m_traceThreadId) break;
                    }

                    if (!hadUserBp)
                        Script::Debug::DeleteBreakpoint(retAddr);

                    if (!DbgIsDebugging())
                    {
                        stopReason = "Process exited during API skip";
                        break;
                    }

                    curCip = DbgValFromString("cip");
                    if (curCip != retAddr)
                    {
                        stopReason = m_stopRequested.load(std::memory_order_acquire) ? "Stopped by user" : "Paused at breakpoint/exception during API skip";
                        break;
                    }

                    // Annotate the CALL row with the return value
                    duint raxRet = DbgValFromString("cax");
                    char retBuf[32]{};
                    std::snprintf(retBuf, sizeof(retBuf), "-> RAX=0x%llX", static_cast<unsigned long long>(raxRet));
                    SendAnnotation(m_lastApiRowId, true, retBuf);
                    m_hasPendingWrite = false;

                    if (config.maxSteps > 0 && m_rowCount.load(std::memory_order_acquire) >= config.maxSteps)
                    {
                        stopReason = "Max steps reached";
                        break;
                    }
                    if (config.stopAddress != 0 && curCip == config.stopAddress)
                    {
                        stopReason = "Reached stop address";
                        break;
                    }
                    continue;
                }

                if (shouldStop)
                {
                    if (m_stopRequested.load(std::memory_order_acquire)) stopReason = "Stopped by user";
                    else if (config.maxSteps > 0 && m_rowCount.load(std::memory_order_acquire) >= config.maxSteps) stopReason = "Max steps reached";
                    else stopReason = "Reached stop condition";
                    break;
                }

                uint32_t curCount = m_rowCount.load(std::memory_order_acquire);
                uint32_t chunkSteps = 1000000u;
                if (config.maxSteps > 0)
                {
                    if (curCount >= config.maxSteps)
                    {
                        stopReason = "Max steps reached";
                        break;
                    }
                    chunkSteps = std::min<uint32_t>(config.maxSteps - curCount, 1000000u);
                }

                char cmd[64]{};
                std::snprintf(cmd, sizeof(cmd), "ticnd 0, %u", chunkSteps);
                if (!DbgCmdExecDirect(cmd))
                {
                    stopReason = "Trace command failed";
                    break;
                }
                Script::Debug::Wait();

                if (!DbgIsDebugging())
                {
                    stopReason = "Process exited";
                    break;
                }

                if (m_pendingSkipRetAddr != 0)
                {
                    m_hasPendingWrite = false;

                    duint retAddr = m_pendingSkipRetAddr;
                    m_pendingSkipRetAddr = 0;

                    bool hadUserBp = (DbgGetBpxTypeAt(retAddr) & bp_normal) != 0;
                    if (!hadUserBp)
                        Script::Debug::SetBreakpoint(retAddr);

                    while (DbgIsDebugging() && !m_stopRequested.load(std::memory_order_acquire))
                    {
                        Script::Debug::Run();
                        Script::Debug::Wait();
                        if (!DbgIsDebugging()) break;
                        if (DbgGetThreadId() == m_traceThreadId) break;
                    }

                    if (!hadUserBp)
                        Script::Debug::DeleteBreakpoint(retAddr);

                    if (!DbgIsDebugging())
                    {
                        stopReason = "Process exited during API skip";
                        break;
                    }

                    curCip = DbgValFromString("cip");
                    if (curCip != retAddr)
                    {
                        stopReason = m_stopRequested.load(std::memory_order_acquire) ? "Stopped by user" : "Paused at breakpoint/exception during API skip";
                        break;
                    }

                    duint raxRet = DbgValFromString("cax");
                    char retBuf[32]{};
                    std::snprintf(retBuf, sizeof(retBuf), "-> RAX=0x%llX", static_cast<unsigned long long>(raxRet));
                    SendAnnotation(m_lastApiRowId, true, retBuf);

                    if (config.maxSteps > 0 && m_rowCount.load(std::memory_order_acquire) >= config.maxSteps)
                    {
                        stopReason = "Max steps reached";
                        break;
                    }
                    if (config.stopAddress != 0 && curCip == config.stopAddress)
                    {
                        stopReason = "Reached stop address";
                        break;
                    }
                    continue;
                }

                // If unlimited (or chunked > 1M) and we simply exhausted the 1M ticnd chunk without stopping, keep going!
                curCip = DbgValFromString("cip");
                uint32_t afterCount = m_rowCount.load(std::memory_order_acquire);
                if (!m_stopRequested.load(std::memory_order_acquire) &&
                    (config.maxSteps == 0 || afterCount < config.maxSteps) &&
                    (config.stopAddress == 0 || curCip != config.stopAddress) &&
                    (afterCount - curCount) >= chunkSteps)
                {
                    continue;
                }

                // Stopped for non-skip reason (maxSteps, stopAddress, user stop, or breakpoint/exception)
                if (m_stopRequested.load(std::memory_order_acquire))
                    stopReason = "Stopped by user";
                else if (config.maxSteps > 0 && afterCount >= config.maxSteps)
                    stopReason = "Max steps reached";
                else if (config.stopAddress != 0 && curCip == config.stopAddress)
                    stopReason = "Reached stop address";
                else
                    stopReason = "Trace paused";
                break;
            }
        }

        // Flush any final pending rows cleanly
        if (HANDLE hProc = DbgGetProcessHandle())
            ResolvePendingMemWrite(hProc);
        FlushBatch(true);

        uint32_t elapsedMs = static_cast<uint32_t>(GetTickCount64() - m_traceStartTick);
        uint32_t totalRows = m_rowCount.load(std::memory_order_acquire);

        std::vector<uint8_t> endPayload;
        AppendU32(endPayload, sessionId);
        AppendU32(endPayload, totalRows);
        AppendU32(endPayload, m_skippedApiCalls);
        AppendU32(endPayload, elapsedMs);
        AppendStr16(endPayload, stopReason);
        m_pipeClient.EnqueuePacket(MsgType::TraceEnd, endPayload, true);

        m_tracing.store(false, std::memory_order_release);
        GuiUpdateAllViews();

        _plugin_logprintf("[TraceViewerPlugin] Trace finished: %u rows, %u skipped API calls in %u ms (%s)\n",
            totalRows, m_skippedApiCalls, elapsedMs, stopReason.c_str());
    }
}
