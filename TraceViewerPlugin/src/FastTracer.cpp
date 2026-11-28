#include "FastTracer.h"
#include "_scriptapi_debug.h"
#include <algorithm>
#include <cctype>
#include <cstdio>

namespace tvbridge
{
    FastTracer* FastTracer::s_activeInstance = nullptr;

    namespace
    {
        constexpr DWORD kUeSingleShoot = 1;
        using TitanStepFn = void(__stdcall*)(void(*traceCallBack)());
        using TitanSetBpxFn = bool(__stdcall*)(ULONG_PTR bpxAddress, DWORD bpxType, void(*bpxCallBack)());
        using TitanDeleteBpxFn = bool(__stdcall*)(ULONG_PTR bpxAddress);
        using TitanGetDebugDataFn = void*(__stdcall*)();

        struct TitanApi
        {
            TitanStepFn StepInto = nullptr;
            TitanSetBpxFn SetBPX = nullptr;
            TitanDeleteBpxFn DeleteBPX = nullptr;
            TitanGetDebugDataFn GetDebugData = nullptr;
            bool loaded = false;

            bool EnsureLoaded()
            {
                if (loaded)
                    return StepInto && SetBPX && DeleteBPX && GetDebugData;
                loaded = true;
                HMODULE hTitan = GetModuleHandleW(L"TitanEngine.dll");
                if (!hTitan)
                    return false;
                StepInto = reinterpret_cast<TitanStepFn>(GetProcAddress(hTitan, "StepInto"));
                SetBPX = reinterpret_cast<TitanSetBpxFn>(GetProcAddress(hTitan, "SetBPX"));
                DeleteBPX = reinterpret_cast<TitanDeleteBpxFn>(GetProcAddress(hTitan, "DeleteBPX"));
                GetDebugData = reinterpret_cast<TitanGetDebugDataFn>(GetProcAddress(hTitan, "GetDebugData"));
                return StepInto && SetBPX && DeleteBPX && GetDebugData;
            }
        };

        TitanApi& GetTitanApi()
        {
            static TitanApi api;
            return api;
        }
        inline uint64_t ReadGprByIdx(const CONTEXT& ctx, uint8_t idx)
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

        inline uint64_t MaskBySize(uint64_t v, uint8_t sz)
        {
            switch (sz)
            {
                case 1: return v & 0xFFULL;
                case 2: return v & 0xFFFFULL;
                case 4: return v & 0xFFFFFFFFULL;
                default: return v;
            }
        }

        inline uint64_t ReadRemoteScalar(HANDLE hProc, uint64_t addr, uint8_t sz)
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

        struct DecodedMemDetails
        {
            FastTracer::MemKind kind = FastTracer::MemKind::SlowFallback;
            bool needSlow = true;
            bool ripRel = false;
            bool hasBase = false;
            bool hasIndex = false;
            bool hasSrcReg = false;
            bool hasImmWrite = false;
            uint8_t baseReg = 0;
            uint8_t indexReg = 0;
            uint8_t srcReg = 0;
            uint8_t scale = 1;
            int64_t disp = 0;
            int64_t immVal = 0;
        };

        DecodedMemDetails DecodeSimpleX64Mem(const uint8_t* bytes, uint8_t len, bool isCall, uint8_t memSize)
        {
            DecodedMemDetails d{};
            if (len == 0) return d;

            size_t i = 0;
            uint8_t rex = 0;
            bool hasSegOverride = false;
            bool addr32 = false;
            bool has66 = false;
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
                    case 0x66:
                        has66 = true;
                        ++i;
                        break;
                    case 0xF0: case 0xF2: case 0xF3:
                        ++i;
                        break;
                    default:
                        hasPrefix = false;
                        break;
                }
            }

            if (i < len && (bytes[i] & 0xF0) == 0x40)
                rex = bytes[i++];

            if (i >= len) return d;
            uint8_t op = bytes[i++];
            uint8_t rexB = (rex & 1) ? 8 : 0;
            uint8_t rexX = (rex & 2) ? 8 : 0;
            uint8_t rexR = (rex & 4) ? 8 : 0;

            // Direct stack operations without ModRM
            if (op >= 0x50 && op <= 0x57)
            {
                d.kind = FastTracer::MemKind::PushReg;
                d.srcReg = static_cast<uint8_t>((op - 0x50) | rexB);
                d.hasSrcReg = true;
                d.needSlow = false;
                return d;
            }
            if (op == 0x6A && i < len)
            {
                d.kind = FastTracer::MemKind::PushImm;
                d.immVal = static_cast<int8_t>(bytes[i]);
                d.hasImmWrite = true;
                d.needSlow = false;
                return d;
            }
            if (op == 0x68 && i + 4 <= len)
            {
                int32_t imm32 = 0;
                std::memcpy(&imm32, bytes + i, 4);
                d.kind = FastTracer::MemKind::PushImm;
                d.immVal = imm32;
                d.hasImmWrite = true;
                d.needSlow = false;
                return d;
            }
            if (op == 0x9C)
            {
                // pushfq (write value unknown directly without full rflags recomputation -> defer 8 bytes read)
                d.kind = FastTracer::MemKind::ModRmWrite;
                d.hasImmWrite = false;
                d.needSlow = true; // fallback handles pushfq safely
                return d;
            }
            if ((op >= 0x58 && op <= 0x5F) || op == 0x9D)
            {
                d.kind = FastTracer::MemKind::Pop;
                d.needSlow = false;
                return d;
            }
            if (op == 0xE8)
            {
                d.kind = FastTracer::MemKind::Call;
                d.needSlow = false;
                return d;
            }
            if (op == 0xC3 || op == 0xC2 || op == 0xCB || op == 0xCA)
            {
                d.kind = FastTracer::MemKind::Ret;
                d.needSlow = false;
                return d;
            }

            if (hasSegOverride || addr32 || op == 0xC4 || op == 0xC5 || op == 0x62)
                return d;

            bool twoByte = false;
            if (op == 0x0F)
            {
                if (i >= len) return d;
                twoByte = true;
                op = bytes[i++];
                if (op == 0x38 || op == 0x3A)
                    return d;
            }

            bool hasModRm = false;
            bool isMemWrite = false;
            bool isMemRead = false;
            bool regIsMemDestCheck = false;
            bool canUseSrcRegFastWrite = false;
            bool checkImmWrite = false;
            uint8_t immSize = 0;

            if (!twoByte)
            {
                if (op == 0x8D) // LEA: computes EA, no memory access
                {
                    d.kind = FastTracer::MemKind::None;
                    d.needSlow = false;
                    return d;
                }
                if (op == 0x88 || op == 0x89)
                {
                    hasModRm = true;
                    isMemWrite = true;
                    canUseSrcRegFastWrite = true;
                }
                else if (op == 0x8A || op == 0x8B || op == 0x63) // MOV r, r/m ; MOVSXD
                {
                    hasModRm = true;
                    isMemRead = true;
                }
                else if (op == 0xC6)
                {
                    hasModRm = true;
                    isMemWrite = true;
                    checkImmWrite = true;
                    immSize = 1;
                }
                else if (op == 0xC7)
                {
                    hasModRm = true;
                    isMemWrite = true;
                    checkImmWrite = true;
                    immSize = has66 && !(rex & 8) ? 2 : 4;
                }
                else if (op == 0x86 || op == 0x87) // XCHG
                {
                    hasModRm = true;
                    isMemRead = true;
                    isMemWrite = true;
                }
                else if (op == 0x38 || op == 0x39 || op == 0x3A || op == 0x3B || op == 0x84 || op == 0x85)
                {
                    hasModRm = true;
                    isMemRead = true;
                }
                else if (op <= 0x3F && (op & 0x04) == 0)
                {
                    hasModRm = true;
                    if ((op & 0x02) == 0) { isMemRead = true; isMemWrite = true; }
                    else { isMemRead = true; }
                }
                else if (op >= 0x80 && op <= 0x83)
                {
                    hasModRm = true;
                    regIsMemDestCheck = true;
                }
                else if (op == 0xC0 || op == 0xC1 || (op >= 0xD0 && op <= 0xD3))
                {
                    hasModRm = true;
                    isMemRead = true;
                    isMemWrite = true;
                }
                else if (op == 0xF6 || op == 0xF7)
                {
                    hasModRm = true;
                    if (i < len && ((bytes[i] >> 3) & 7) <= 1) isMemRead = true;
                    else { isMemRead = true; isMemWrite = true; }
                }
                else if (op == 0xFE || op == 0xFF)
                {
                    hasModRm = true;
                    uint8_t regField = (i < len) ? ((bytes[i] >> 3) & 7) : 7;
                    if (regField <= 1) { isMemRead = true; isMemWrite = true; }
                    else if (regField == 2 || regField == 4) { isMemRead = true; }
                    else if (regField == 6) { return d; } // push [mem]
                    else return d;
                }
                else if (op == 0x69 || op == 0x6B)
                {
                    hasModRm = true;
                    isMemRead = true;
                }
                else
                {
                    return d;
                }
            }
            else
            {
                if (op == 0xB6 || op == 0xB7 || op == 0xBE || op == 0xBF || op == 0xAF ||
                    (op >= 0x40 && op <= 0x4F) || op == 0xBC || op == 0xBD || op == 0xA3)
                {
                    hasModRm = true;
                    isMemRead = true;
                }
                else if (op == 0xAB || op == 0xB3 || op == 0xBB || op == 0xB0 || op == 0xB1 || op == 0xC0 || op == 0xC1)
                {
                    hasModRm = true;
                    isMemRead = true;
                    isMemWrite = true;
                }
                else if (op >= 0x90 && op <= 0x9F) // SETcc
                {
                    hasModRm = true;
                    isMemWrite = true;
                }
                else
                {
                    return d;
                }
            }

            if (!hasModRm || i >= len) return d;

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
                if (isCall && !twoByte && op == 0xFF && regField == 2)
                {
                    d.kind = FastTracer::MemKind::CallIndirectReg;
                    d.srcReg = rm | rexB;
                    d.hasSrcReg = true;
                    d.needSlow = false;
                }
                else
                {
                    d.kind = FastTracer::MemKind::None;
                    d.needSlow = false;
                }
                return d;
            }

            if (rm == 4)
            {
                if (i >= len) return d;
                uint8_t sib = bytes[i++];
                uint8_t ss = (sib >> 6) & 3;
                uint8_t idx = ((sib >> 3) & 7) | rexX;
                uint8_t base = (sib & 7) | rexB;

                if (idx != 4)
                {
                    d.hasIndex = true;
                    d.indexReg = idx;
                    d.scale = static_cast<uint8_t>(1u << ss);
                }

                if ((base & 7) == 5 && mod == 0)
                {
                    d.hasBase = false;
                    mod = 2;
                }
                else
                {
                    d.hasBase = true;
                    d.baseReg = base;
                }
            }
            else if (mod == 0 && rm == 5)
            {
                d.ripRel = true;
                if (i + 4 > len) return d;
                int32_t d32 = 0;
                std::memcpy(&d32, bytes + i, 4);
                d.disp = d32;
                i += 4;
            }
            else
            {
                d.hasBase = true;
                d.baseReg = rm | rexB;
            }

            if (!d.ripRel)
            {
                if (mod == 1)
                {
                    if (i + 1 > len) return d;
                    d.disp = static_cast<int8_t>(bytes[i]);
                    ++i;
                }
                else if (mod == 2)
                {
                    if (i + 4 > len) return d;
                    int32_t d32 = 0;
                    std::memcpy(&d32, bytes + i, 4);
                    d.disp = d32;
                    i += 4;
                }
            }

            if (isCall)
            {
                d.kind = FastTracer::MemKind::CallIndirectMem;
                d.needSlow = false;
                return d;
            }

            if (isMemRead && isMemWrite) d.kind = FastTracer::MemKind::ModRmRmw;
            else if (isMemWrite) d.kind = FastTracer::MemKind::ModRmWrite;
            else if (isMemRead) d.kind = FastTracer::MemKind::ModRmRead;
            else return d;

            if (canUseSrcRegFastWrite && !(op == 0x88 && rex == 0 && regField >= 4))
            {
                d.srcReg = static_cast<uint8_t>(regField | rexR);
                d.hasSrcReg = true;
            }

            if (checkImmWrite && regField == 0 && i + immSize <= len)
            {
                int64_t iv = 0;
                if (immSize == 1) iv = static_cast<int8_t>(bytes[i]);
                else if (immSize == 2)
                {
                    int16_t v16 = 0;
                    std::memcpy(&v16, bytes + i, 2);
                    iv = v16;
                }
                else
                {
                    int32_t v32 = 0;
                    std::memcpy(&v32, bytes + i, 4);
                    iv = v32;
                }
                d.immVal = iv;
                d.hasImmWrite = true;
            }

            (void)memSize;
            d.needSlow = false;
            return d;
        }
    }

    FastTracer::FastTracer(ModuleCache& moduleCache, PipeClient& pipeClient)
        : m_moduleCache(moduleCache)
        , m_pipeClient(pipeClient)
    {
        m_wireBuf.reserve(kInitialWireCapacity);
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
        m_titanActive.store(false, std::memory_order_release);
        m_tracing.store(true, std::memory_order_release);
        m_workerThread = std::thread(&FastTracer::TraceWorkerProc, this, config);
        return true;
    }

    void FastTracer::RequestStop()
    {
        m_stopRequested.store(true, std::memory_order_release);
    }

    void FastTracer::BeginBatchBuffer()
    {
        m_wireBuf.clear();
        m_wireBuf.resize(sizeof(FrameHeader) + 8, 0);
        m_batchRowCount = 0;
    }

    void FastTracer::ResolvePendingMemWrite(HANDLE hProc)
    {
        if (!m_hasPendingWrite)
            return;

        if (m_pendingWriteValueOffset + 8 <= m_wireBuf.size())
        {
            uint64_t newVal = ReadRemoteScalar(hProc, m_pendingWriteAddr, m_pendingWriteSize);
            std::memcpy(m_wireBuf.data() + m_pendingWriteValueOffset, &newVal, 8);
        }
        m_hasPendingWrite = false;
    }

    void FastTracer::FlushBatch()
    {
        if (m_batchRowCount == 0 || m_wireBuf.size() < sizeof(FrameHeader) + 8)
            return;

        uint32_t payloadLen = static_cast<uint32_t>(m_wireBuf.size() - sizeof(FrameHeader));
        FrameHeader hdr{};
        hdr.magic = kBridgeMagic;
        hdr.type = static_cast<uint16_t>(MsgType::TraceBatch);
        hdr.flags = 0;
        hdr.payloadLen = payloadLen;
        std::memcpy(m_wireBuf.data(), &hdr, sizeof(hdr));

        uint32_t sid = m_sessionId.load(std::memory_order_acquire);
        std::memcpy(m_wireBuf.data() + sizeof(FrameHeader), &sid, 4);
        std::memcpy(m_wireBuf.data() + sizeof(FrameHeader) + 4, &m_batchRowCount, 4);

        m_pipeClient.EnqueueRawFrame(std::move(m_wireBuf), false);
        m_wireBuf.reserve(kInitialWireCapacity);
        BeginBatchBuffer();
        m_lastFlushTick = GetTickCount64();
    }

    void FastTracer::SendAnnotation(uint32_t rowId, bool appendMode, const std::string& text)
    {
        std::vector<uint8_t> payload;
        payload.reserve(16 + text.size());
        AppendU32(payload, m_sessionId.load(std::memory_order_acquire));
        AppendU32(payload, rowId);
        AppendU8(payload, appendMode ? 1 : 0);
        AppendStr16(payload, text);
        m_pipeClient.EnqueuePacket(MsgType::TraceAnnotation, payload, false);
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

            DecodedMemDetails dm = DecodeSimpleX64Mem(ci.opcodes, ci.length, ci.isCall, ci.memSize);
            ci.needSlowMemEval = dm.needSlow;
            ci.memKind = dm.kind;
            ci.memRipRel = dm.ripRel;
            ci.hasBase = dm.hasBase;
            ci.hasIndex = dm.hasIndex;
            ci.hasSrcReg = dm.hasSrcReg;
            ci.hasImmWrite = dm.hasImmWrite;
            ci.baseReg = dm.baseReg;
            ci.indexReg = dm.indexReg;
            ci.srcReg = dm.srcReg;
            ci.scale = dm.scale;
            ci.disp = dm.disp;
            ci.immVal = dm.immVal;
        }
        else
        {
            ci.length = static_cast<uint8_t>(std::max<size_t>(1, std::min<size_t>(readBytes, 15)));
            ci.needSlowMemEval = true;
            ci.memKind = MemKind::SlowFallback;
        }

        if (m_instrCache.size() > 131072)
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

    std::string FastTracer::ResolveApiName(duint target)
    {
        auto it = m_apiSymbolCache.find(target);
        if (it != m_apiSymbolCache.end())
            return it->second;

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

        if (m_apiSymbolCache.size() < 16384)
            m_apiSymbolCache.emplace(target, targetName);

        return targetName;
    }

    std::string FastTracer::FormatApiCallComment(HANDLE hProc, duint target, const CONTEXT& ctx, bool postEntry)
    {
        const std::string& targetName = ResolveApiName(target);
        uint64_t stackArg0Off = postEntry ? 0x28 : 0x20;
        uint64_t stackArg1Off = postEntry ? 0x30 : 0x28;
        uint64_t a5 = ReadRemoteScalar(hProc, ctx.Rsp + stackArg0Off, 8);
        uint64_t a6 = ReadRemoteScalar(hProc, ctx.Rsp + stackArg1Off, 8);

        std::string out;
        out.reserve(192);
        out = "[API: ";
        out += targetName;
        out += "(rcx=" + FormatArgWithOptionalString(hProc, ctx.Rcx);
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

    bool FastTracer::RecordAndCheckStep(duint cip, bool fromTraceCallback, bool& outShouldStopStepLoop, bool isFirstStep)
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

        HANDLE hThread = m_hThread ? m_hThread : DbgGetThreadHandle();
        HANDLE hProc = m_hProc ? m_hProc : DbgGetProcessHandle();
        if (!hThread || !hProc)
        {
            outShouldStopStepLoop = true;
            return false;
        }

        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL;
        if (m_config.captureXmm)
            ctx.ContextFlags |= CONTEXT_FLOATING_POINT;

        if (!GetThreadContext(hThread, &ctx))
        {
            outShouldStopStepLoop = true;
            return false;
        }

        // Complete deferred write for row N before checking batch flush or appending row N+1
        ResolvePendingMemWrite(hProc);

        if (m_batchRowCount >= kBatchSize || (m_batchRowCount > 0 && (GetTickCount64() - m_lastFlushTick) >= 50))
            FlushBatch();

        // Fallback catch: indirect jmp / push+ret into skipped DLL without a CALL instruction
        if (!isFirstStep && (m_config.skipSystemDlls || m_config.skipNonMainModule) &&
            m_moduleCache.ShouldSkipAddress(cip, m_config.skipSystemDlls, m_config.skipNonMainModule))
        {
            duint retAddr = static_cast<duint>(ReadRemoteScalar(hProc, ctx.Rsp, 8));
            if (retAddr >= 0x10000 &&
                DbgMemIsValidReadPtr(retAddr) &&
                !m_moduleCache.ShouldSkipAddress(retAddr, m_config.skipSystemDlls, m_config.skipNonMainModule))
            {
                std::string apiNote = FormatApiCallComment(hProc, cip, ctx, true);
                if (m_hasRecordedRow)
                {
                    m_lastApiRowId = m_lastRecordedRowId;
                    FlushBatch();
                    SendAnnotation(m_lastApiRowId, true, apiNote);
                }
                m_pendingSkipRetAddr = retAddr;
                ++m_skippedApiCalls;
                outShouldStopStepLoop = true;
                return false;
            }
        }

        const CachedInstr& instr = GetOrDecodeInstr(hProc, cip);

        // Check pre-CALL System-DLL skip BEFORE serializing so we can embed the comment directly in one pass
        bool willSkipCall = false;
        duint callRetAddr = 0;
        std::string callComment;
        duint indirectMemEa = 0;

        if ((m_config.skipSystemDlls || m_config.skipNonMainModule) && instr.isCall)
        {
            duint callTarget = instr.directTarget;
            if (callTarget == 0)
            {
                if (instr.memKind == MemKind::CallIndirectReg && instr.hasSrcReg)
                {
                    callTarget = static_cast<duint>(ReadGprByIdx(ctx, instr.srcReg));
                }
                else if (instr.memKind == MemKind::CallIndirectMem)
                {
                    indirectMemEa = EvalMemAddress(instr, ctx, cip);
                    if (instr.memRipRel)
                    {
                        auto iatIt = m_iatTargetCache.find(cip);
                        if (iatIt != m_iatTargetCache.end())
                        {
                            callTarget = iatIt->second;
                        }
                        else
                        {
                            callTarget = static_cast<duint>(ReadRemoteScalar(hProc, indirectMemEa, 8));
                            if (callTarget != 0 && m_iatTargetCache.size() < 8192)
                                m_iatTargetCache.emplace(cip, callTarget);
                        }
                    }
                    else
                    {
                        callTarget = static_cast<duint>(ReadRemoteScalar(hProc, indirectMemEa, 8));
                    }
                }
                else
                {
                    DISASM_INSTR dis{};
                    DbgDisasmAt(cip, &dis);
                    if (dis.argcount >= 1)
                    {
                        callTarget = (dis.arg[0].type == arg_memory)
                            ? static_cast<duint>(ReadRemoteScalar(hProc, dis.arg[0].value, 8))
                            : dis.arg[0].value;
                    }
                }
            }

            if (callTarget != 0 && m_moduleCache.ShouldSkipAddress(callTarget, m_config.skipSystemDlls, m_config.skipNonMainModule))
            {
                callComment = FormatApiCallComment(hProc, callTarget, ctx, false);
                willSkipCall = true;
                callRetAddr = cip + instr.length;
            }
        }

        // Write row directly into flat m_wireBuf (ZERO intermediate allocations)
        uint32_t rowId = m_rowCount.fetch_add(1, std::memory_order_acq_rel);
        m_lastRecordedRowId = rowId;
        m_hasRecordedRow = true;

        AppendU32(m_wireBuf, rowId);
        AppendU64(m_wireBuf, cip);
        AppendU8(m_wireBuf, instr.length);
        AppendBytes(m_wireBuf, instr.opcodes, instr.length);

        // Delta register emission (indices 0..17, plus 24..39 if captureXmm)
        size_t regCountPos = m_wireBuf.size();
        AppendU8(m_wireBuf, 0);
        uint8_t regChangesEmitted = 0;

        uint64_t curScalar[18] = {
            ctx.Rax, ctx.Rcx, ctx.Rdx, ctx.Rbx, ctx.Rsp, ctx.Rbp, ctx.Rsi, ctx.Rdi,
            ctx.R8,  ctx.R9,  ctx.R10, ctx.R11, ctx.R12, ctx.R13, ctx.R14, ctx.R15,
            cip,
            static_cast<uint64_t>(ctx.EFlags & ~0x100u)
        };

        for (uint8_t r = 0; r < 18; ++r)
        {
            if (!m_hasPrevContext || curScalar[r] != m_prevScalar[r])
            {
                AppendU8(m_wireBuf, r);
                AppendU8(m_wireBuf, 8);
                AppendU64(m_wireBuf, curScalar[r]);
                m_prevScalar[r] = curScalar[r];
                ++regChangesEmitted;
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
                    AppendU8(m_wireBuf, static_cast<uint8_t>(24 + x));
                    AppendU8(m_wireBuf, 16);
                    AppendBytes(m_wireBuf, ptr, 16);
                    std::memcpy(m_prevXmm[x], ptr, 16);
                    ++regChangesEmitted;
                }
            }
        }
        m_hasPrevContext = true;
        m_wireBuf[regCountPos] = regChangesEmitted;

        // Memory accesses
        size_t memCountPos = m_wireBuf.size();
        AppendU8(m_wireBuf, 0);
        uint8_t memEmitted = 0;

        auto emitMem = [&](uint8_t isWrite, uint8_t sz, uint64_t addr, uint64_t val, bool deferReadAfter)
        {
            if (memEmitted == 255) return;
            AppendU8(m_wireBuf, isWrite);
            AppendU8(m_wireBuf, sz);
            AppendU64(m_wireBuf, addr);
            size_t valOff = m_wireBuf.size();
            AppendU64(m_wireBuf, val);
            ++memEmitted;
            if (isWrite && deferReadAfter)
            {
                m_hasPendingWrite = true;
                m_pendingWriteValueOffset = valOff;
                m_pendingWriteAddr = addr;
                m_pendingWriteSize = sz;
            }
        };

        switch (instr.memKind)
        {
            case MemKind::PushReg:
                emitMem(1, 8, ctx.Rsp - 8, ReadGprByIdx(ctx, instr.srcReg), false);
                break;
            case MemKind::PushImm:
                emitMem(1, 8, ctx.Rsp - 8, static_cast<uint64_t>(instr.immVal), false);
                break;
            case MemKind::Pop:
                emitMem(0, 8, ctx.Rsp, ReadRemoteScalar(hProc, ctx.Rsp, 8), false);
                break;
            case MemKind::Call:
            case MemKind::CallIndirectReg:
                emitMem(1, 8, ctx.Rsp - 8, cip + instr.length, false);
                break;
            case MemKind::CallIndirectMem:
            {
                uint64_t ea = indirectMemEa != 0 ? indirectMemEa : EvalMemAddress(instr, ctx, cip);
                emitMem(0, 8, ea, ReadRemoteScalar(hProc, ea, 8), false);
                emitMem(1, 8, ctx.Rsp - 8, cip + instr.length, false);
                break;
            }
            case MemKind::Ret:
                emitMem(0, 8, ctx.Rsp, ReadRemoteScalar(hProc, ctx.Rsp, 8), false);
                break;
            case MemKind::ModRmRead:
            {
                uint64_t ea = EvalMemAddress(instr, ctx, cip);
                emitMem(0, instr.memSize, ea, ReadRemoteScalar(hProc, ea, instr.memSize), false);
                break;
            }
            case MemKind::ModRmWrite:
            {
                uint64_t ea = EvalMemAddress(instr, ctx, cip);
                if (instr.hasSrcReg)
                {
                    uint64_t known = MaskBySize(ReadGprByIdx(ctx, instr.srcReg), instr.memSize);
                    emitMem(1, instr.memSize, ea, known, false);
                }
                else if (instr.hasImmWrite)
                {
                    uint64_t known = MaskBySize(static_cast<uint64_t>(instr.immVal), instr.memSize);
                    emitMem(1, instr.memSize, ea, known, false);
                }
                else
                {
                    emitMem(1, instr.memSize, ea, 0, true);
                }
                break;
            }
            case MemKind::ModRmRmw:
            {
                uint64_t ea = EvalMemAddress(instr, ctx, cip);
                emitMem(0, instr.memSize, ea, ReadRemoteScalar(hProc, ea, instr.memSize), false);
                emitMem(1, instr.memSize, ea, 0, true);
                break;
            }
            case MemKind::SlowFallback:
            {
                DISASM_INSTR dis{};
                DbgDisasmAt(cip, &dis);
                if (instr.isCall)
                    emitMem(1, 8, ctx.Rsp - 8, cip + instr.length, false);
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
                                emitMem(1, sz, ea, 0, true);
                            else
                                emitMem(0, sz, ea, ReadRemoteScalar(hProc, ea, sz), false);
                        }
                    }
                }
                break;
            }
            case MemKind::None:
            default:
                break;
        }
        m_wireBuf[memCountPos] = memEmitted;
        AppendStr16(m_wireBuf, callComment);
        ++m_batchRowCount;

        if (willSkipCall)
        {
            m_pendingSkipRetAddr = callRetAddr;
            m_lastApiRowId = rowId;
            ++m_skippedApiCalls;
            FlushBatch();
            outShouldStopStepLoop = true;
            return true;
        }

        if (m_batchRowCount >= kBatchSize || (GetTickCount64() - m_lastFlushTick) >= 50)
        {
            if (!m_hasPendingWrite)
                FlushBatch();
        }

        return true;
    }

    void FastTracer::FinishTraceCommon(const char* reason)
    {
        std::lock_guard lock(m_stateMutex);
        if (!m_tracing.load(std::memory_order_acquire))
            return;

        m_titanActive.store(false, std::memory_order_release);
        m_titanSkipRetAddr = 0;

        if (m_hProc)
            ResolvePendingMemWrite(m_hProc);
        FlushBatch();

        uint32_t elapsedMs = static_cast<uint32_t>(std::max<uint64_t>(1, GetTickCount64() - m_traceStartTick));
        uint32_t totalRows = m_rowCount.load(std::memory_order_acquire);
        uint32_t sid = m_sessionId.load(std::memory_order_acquire);

        std::vector<uint8_t> endPayload;
        AppendU32(endPayload, sid);
        AppendU32(endPayload, totalRows);
        AppendU32(endPayload, m_skippedApiCalls);
        AppendU32(endPayload, elapsedMs);
        AppendStr16(endPayload, reason ? reason : "Completed");
        m_pipeClient.EnqueuePacket(MsgType::TraceEnd, endPayload, true);

        if (m_logDisabledByUs)
        {
            GuiEnableLog();
            m_logDisabledByUs = false;
        }
        if (m_guiDisabledByUs)
        {
            GuiUpdateEnable(true);
            m_guiDisabledByUs = false;
        }

        m_tracing.store(false, std::memory_order_release);
        if (s_activeInstance == this)
            s_activeInstance = nullptr;

        double rateK = static_cast<double>(totalRows) / static_cast<double>(elapsedMs);
        duint curRip = DbgIsDebugging() ? DbgValFromString("cip") : 0;
        _plugin_logprintf("[TraceViewerPlugin] Trace finished @ 0x%llX: %u rows in %u ms (%.1f k steps/s, %u skipped API calls) - %s\n",
            static_cast<unsigned long long>(curRip), totalRows, elapsedMs, rateK, m_skippedApiCalls, reason ? reason : "Completed");
    }

    void FastTracer::TitanStepCallback()
    {
        FastTracer* self = s_activeInstance;
        if (!self || !self->m_titanActive.load(std::memory_order_acquire))
            return;

        if (!DbgIsDebugging())
        {
            self->FinishTraceCommon("Process exited");
            return;
        }

        if (DbgGetThreadId() != self->m_traceThreadId)
        {
            GetTitanApi().StepInto(&FastTracer::TitanStepCallback);
            return;
        }

        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(self->m_hThread, &ctx))
        {
            self->FinishTraceCommon("GetThreadContext failed");
            GuiUpdateAllViews();
            _plugin_debugpause();
            return;
        }

        duint cip = static_cast<duint>(ctx.Rip);
        bool shouldStop = false;
        self->RecordAndCheckStep(cip, true, shouldStop, false);

        if (self->m_pendingSkipRetAddr != 0)
        {
            duint retAddr = self->m_pendingSkipRetAddr;
            self->m_pendingSkipRetAddr = 0;

            bool hadUserBp = (DbgGetBpxTypeAt(retAddr) & bp_normal) != 0;
            if (!hadUserBp)
            {
                if (GetTitanApi().SetBPX(retAddr, kUeSingleShoot, &FastTracer::TitanApiRetCallback))
                {
                    self->m_titanSkipRetAddr = retAddr;
                    // Return WITHOUT StepInto -> runs natively through system DLL until retAddr hits!
                    return;
                }
                // If SetBPX failed (e.g. non-writable page), fall back to single-stepping cleanly
                GetTitanApi().StepInto(&FastTracer::TitanStepCallback);
                return;
            }
            // User already has a BP at retAddr: let TitanEngine run straight to it (CB_BREAKPOINT will close cleanly)
            return;
        }

        if (shouldStop || self->m_stopRequested.load(std::memory_order_acquire))
        {
            const char* reason = "Completed";
            if (self->m_stopRequested.load(std::memory_order_acquire)) reason = "Stopped by user";
            else if (self->m_config.maxSteps > 0 && self->m_rowCount.load(std::memory_order_acquire) >= self->m_config.maxSteps) reason = "Max steps reached";
            else if (self->m_config.stopAddress != 0 && cip == self->m_config.stopAddress) reason = "Reached stop address";

            self->FinishTraceCommon(reason);
            GuiUpdateAllViews();
            _plugin_debugpause();
            return;
        }

        GetTitanApi().StepInto(&FastTracer::TitanStepCallback);
    }

    void FastTracer::TitanApiRetCallback()
    {
        FastTracer* self = s_activeInstance;
        if (!self || !self->m_titanActive.load(std::memory_order_acquire))
            return;

        auto* de = static_cast<DEBUG_EVENT*>(GetTitanApi().GetDebugData());
        if (de && de->dwThreadId != self->m_traceThreadId)
            return; // Wrong thread: keep BP armed and resume

        duint retAddr = self->m_titanSkipRetAddr;
        self->m_titanSkipRetAddr = 0;
        if (retAddr != 0)
            self->m_codeCache.InvalidateAddress(retAddr);

        // Read RAX directly from debuggee thread context to annotate CALL row
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL;
        if (GetThreadContext(self->m_hThread, &ctx))
        {
            char retBuf[32]{};
            std::snprintf(retBuf, sizeof(retBuf), "-> RAX=0x%llX", static_cast<unsigned long long>(ctx.Rax));
            self->SendAnnotation(self->m_lastApiRowId, true, retBuf);
        }
        self->m_hasPendingWrite = false;

        duint curCip = static_cast<duint>(ctx.Rip);
        if (self->m_stopRequested.load(std::memory_order_acquire) ||
            (self->m_config.maxSteps > 0 && self->m_rowCount.load(std::memory_order_acquire) >= self->m_config.maxSteps) ||
            (self->m_config.stopAddress != 0 && curCip == self->m_config.stopAddress))
        {
            const char* reason = self->m_stopRequested.load(std::memory_order_acquire)
                ? "Stopped by user"
                : (self->m_config.stopAddress != 0 && curCip == self->m_config.stopAddress ? "Reached stop address" : "Max steps reached");
            self->FinishTraceCommon(reason);
            GuiUpdateAllViews();
            _plugin_debugpause();
            return;
        }

        // Record retAddr step cleanly and re-arm single-stepping
        bool shouldStop = false;
        self->RecordAndCheckStep(curCip, true, shouldStop, false);

        if (self->m_pendingSkipRetAddr != 0)
        {
            duint nextRet = self->m_pendingSkipRetAddr;
            self->m_pendingSkipRetAddr = 0;
            bool hadUserBp = (DbgGetBpxTypeAt(nextRet) & bp_normal) != 0;
            if (!hadUserBp)
            {
                if (GetTitanApi().SetBPX(nextRet, kUeSingleShoot, &FastTracer::TitanApiRetCallback))
                {
                    self->m_titanSkipRetAddr = nextRet;
                    return;
                }
                GetTitanApi().StepInto(&FastTracer::TitanStepCallback);
                return;
            }
            return;
        }

        if (shouldStop || self->m_stopRequested.load(std::memory_order_acquire))
        {
            self->FinishTraceCommon("Completed");
            GuiUpdateAllViews();
            _plugin_debugpause();
            return;
        }

        GetTitanApi().StepInto(&FastTracer::TitanStepCallback);
    }

    void FastTracer::OnExternalPauseOrStop(const char* reason)
    {
        if (!m_tracing.load(std::memory_order_acquire) || !m_titanActive.load(std::memory_order_acquire))
            return;

        if (m_titanSkipRetAddr != 0)
        {
            GetTitanApi().DeleteBPX(m_titanSkipRetAddr);
            m_titanSkipRetAddr = 0;
        }

        FinishTraceCommon(reason ? reason : "Paused externally");
        GuiUpdateAllViews();
    }

    void FastTracer::OnTraceExecute(PLUG_CB_TRACEEXECUTE* info)
    {
        if (!info || !m_tracing.load(std::memory_order_acquire) || m_titanActive.load(std::memory_order_acquire))
            return;

        if (DbgGetThreadId() != m_traceThreadId)
            return;

        bool shouldStop = false;
        RecordAndCheckStep(info->cip, true, shouldStop, false);
        if (shouldStop)
            info->stop = true;
    }

    void FastTracer::TraceWorkerProc(TraceStartConfig config)
    {
        m_moduleCache.Refresh();
        m_codeCache.Clear();
        m_instrCache.clear();
        m_iatTargetCache.clear();
        m_apiSymbolCache.clear();
        BeginBatchBuffer();

        m_hasPrevContext = false;
        m_hasPendingWrite = false;
        m_pendingSkipRetAddr = 0;
        m_titanSkipRetAddr = 0;
        m_hasRecordedRow = false;
        m_skippedApiCalls = 0;
        m_rowCount.store(0, std::memory_order_release);
        m_traceStartTick = GetTickCount64();
        m_lastFlushTick = m_traceStartTick;

        m_hProc = DbgGetProcessHandle();
        m_hThread = DbgGetThreadHandle();
        DWORD pid = DbgGetProcessId();
        DWORD tid = DbgGetThreadId();
        m_traceThreadId = tid;

        uint32_t sessionId = m_sessionId.fetch_add(1, std::memory_order_acq_rel) + 1;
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

        if (!GuiIsUpdateDisabled())
        {
            GuiUpdateDisable();
            m_guiDisabledByUs = true;
        }
        if (GuiIsLogEnabled())
        {
            GuiDisableLog();
            m_logDisabledByUs = true;
        }

        // Fast Path: Direct TitanEngine callback stepping (10x-30x faster than ticnd 0)
        if (DbgGetDebugEngine() == DebugEngineTitanEngine && m_hProc && m_hThread && GetTitanApi().EnsureLoaded())
        {
            // If RIP sits on a user software BP, execute one x64dbg step cleanly so TitanEngine steps past INT3 safely
            if ((DbgGetBpxTypeAt(startRip) & bp_normal) != 0)
            {
                bool unusedStop = false;
                RecordAndCheckStep(startRip, false, unusedStop, true);

                if (m_pendingSkipRetAddr != 0)
                {
                    duint retAddr = m_pendingSkipRetAddr;
                    m_pendingSkipRetAddr = 0;
                    s_activeInstance = this;
                    m_titanActive.store(true, std::memory_order_release);

                    bool hadUserBp = (DbgGetBpxTypeAt(retAddr) & bp_normal) != 0;
                    if (!hadUserBp)
                    {
                        m_titanSkipRetAddr = retAddr;
                        GetTitanApi().SetBPX(retAddr, kUeSingleShoot, &FastTracer::TitanApiRetCallback);
                    }
                    Script::Debug::Run();
                    return;
                }

                DbgCmdExecDirect("sti");
                Script::Debug::Wait();
                if (!DbgIsDebugging())
                {
                    FinishTraceCommon("Process exited");
                    GuiUpdateAllViews();
                    return;
                }
                startRip = DbgValFromString("cip");
            }

            bool shouldStop = false;
            RecordAndCheckStep(startRip, false, shouldStop, true);

            if (m_pendingSkipRetAddr != 0)
            {
                duint retAddr = m_pendingSkipRetAddr;
                m_pendingSkipRetAddr = 0;
                s_activeInstance = this;
                m_titanActive.store(true, std::memory_order_release);

                bool hadUserBp = (DbgGetBpxTypeAt(retAddr) & bp_normal) != 0;
                if (!hadUserBp)
                {
                    m_titanSkipRetAddr = retAddr;
                    GetTitanApi().SetBPX(retAddr, kUeSingleShoot, &FastTracer::TitanApiRetCallback);
                }
                Script::Debug::Run();
                return;
            }

            if (shouldStop)
            {
                FinishTraceCommon("Completed");
                GuiUpdateAllViews();
                return;
            }

            s_activeInstance = this;
            m_titanActive.store(true, std::memory_order_release);
            GetTitanApi().StepInto(&FastTracer::TitanStepCallback);
            Script::Debug::Run();
            return;
        }

        // Fallback Path: GleeBug / non-TitanEngine ticnd stepping
        const char* stopReason = "Completed";
        duint curCip = startRip;
        bool firstStep = true;
        while (!m_stopRequested.load(std::memory_order_acquire) && DbgIsDebugging())
        {
            bool shouldStop = false;
            RecordAndCheckStep(curCip, false, shouldStop, firstStep);
            firstStep = false;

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

                if (!DbgIsDebugging()) { stopReason = "Process exited during API skip"; break; }
                curCip = DbgValFromString("cip");
                if (curCip != retAddr) { stopReason = "Paused during API skip"; break; }

                duint raxRet = DbgValFromString("cax");
                char retBuf[32]{};
                std::snprintf(retBuf, sizeof(retBuf), "-> RAX=0x%llX", static_cast<unsigned long long>(raxRet));
                SendAnnotation(m_lastApiRowId, true, retBuf);
                m_hasPendingWrite = false;
                continue;
            }

            if (shouldStop)
            {
                stopReason = m_stopRequested.load(std::memory_order_acquire) ? "Stopped by user" : "Completed";
                break;
            }

            uint32_t curCount = m_rowCount.load(std::memory_order_acquire);
            uint32_t chunkSteps = 1000000u;
            if (config.maxSteps > 0)
            {
                if (curCount >= config.maxSteps) { stopReason = "Max steps reached"; break; }
                chunkSteps = std::min<uint32_t>(config.maxSteps - curCount, 1000000u);
            }

            char cmd[64]{};
            std::snprintf(cmd, sizeof(cmd), "ticnd 0, %u", chunkSteps);
            if (!DbgCmdExecDirect(cmd)) { stopReason = "Trace command failed"; break; }
            Script::Debug::Wait();
            if (!DbgIsDebugging()) { stopReason = "Process exited"; break; }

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

                if (!DbgIsDebugging()) { stopReason = "Process exited during API skip"; break; }
                curCip = DbgValFromString("cip");
                if (curCip != retAddr) { stopReason = "Paused during API skip"; break; }

                duint raxRet = DbgValFromString("cax");
                char retBuf[32]{};
                std::snprintf(retBuf, sizeof(retBuf), "-> RAX=0x%llX", static_cast<unsigned long long>(raxRet));
                SendAnnotation(m_lastApiRowId, true, retBuf);
                continue;
            }

            curCip = DbgValFromString("cip");
            uint32_t afterCount = m_rowCount.load(std::memory_order_acquire);
            if (!m_stopRequested.load(std::memory_order_acquire) &&
                (config.maxSteps == 0 || afterCount < config.maxSteps) &&
                (config.stopAddress == 0 || curCip != config.stopAddress) &&
                (afterCount - curCount) >= chunkSteps)
            {
                continue;
            }

            stopReason = m_stopRequested.load(std::memory_order_acquire) ? "Stopped by user" : "Completed";
            break;
        }

        FinishTraceCommon(stopReason);
        GuiUpdateAllViews();
    }
}
