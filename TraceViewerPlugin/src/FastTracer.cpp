#include "FastTracer.h"
#include "_scriptapi_debug.h"
#include "_scriptapi_module.h"
#include <algorithm>
#include <cctype>
#include <cstdio>

namespace tvbridge
{
    FastTracer* FastTracer::s_activeInstance = nullptr;

    namespace
    {
        constexpr DWORD kUeBreakPoint = 0; // persistent software BP (singleshoot = false)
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

        bool HasEnabledUserBpAt(duint addr)
        {
            if (addr == 0)
                return false;
            if (DbgFunctions() && DbgFunctions()->GetBridgeBp)
            {
                BRIDGEBP bp{};
                if (DbgFunctions()->GetBridgeBp(bp_normal, addr, &bp) && bp.enabled)
                    return true;
                if (DbgFunctions()->GetBridgeBp(bp_hardware, addr, &bp) && bp.enabled)
                    return true;
                return false;
            }
            return (DbgGetBpxTypeAt(addr) & (bp_normal | bp_hardware)) != 0;
        }

        bool IsRepStringInstruction(const uint8_t* bytes, uint8_t len)
        {
            bool hasRep = false;
            size_t i = 0;
            while (i < len)
            {
                uint8_t b = bytes[i];
                if (b == 0xF2 || b == 0xF3)
                {
                    hasRep = true;
                    ++i;
                }
                else if (b == 0x66 || b == 0x67 || b == 0x26 || b == 0x2E || b == 0x36 ||
                         b == 0x3E || b == 0x64 || b == 0x65 || b == 0xF0)
                {
                    ++i;
                }
                else
                {
                    break;
                }
            }
            if (!hasRep || i >= len)
                return false;
            if ((bytes[i] & 0xF0) == 0x40)
            {
                if (++i >= len)
                    return false;
            }
            uint8_t op = bytes[i];
            return (op >= 0xA4 && op <= 0xA7) || (op >= 0xAA && op <= 0xAF);
        }

        bool DbgMemReadCallback(uint64_t addr, void* buf, size_t len)
        {
            return DbgMemRead(static_cast<duint>(addr), buf, static_cast<duint>(len));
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

    void FastTracer::RequestStopFromUser()
    {
        RequestStop();
        if (!m_tracing.load(std::memory_order_acquire))
            return;

        if (m_titanActive.load(std::memory_order_acquire) &&
            m_titanSkipRetAddr.load(std::memory_order_acquire) != 0 &&
            DbgIsDebugging() && DbgIsRunning())
        {
            _plugin_logputs("[TraceViewerPlugin] Safe tracer waiting on native API return; pausing debuggee...");
            Script::Debug::Pause();
        }
    }

    void FastTracer::OnModulesChanged()
    {
        m_modulesDirty.store(true, std::memory_order_release);
    }

    void FastTracer::RefreshFastSnapshots()
    {
        m_modulesDirty.store(false, std::memory_order_release);
        m_moduleCache.Refresh();

        m_fastModules.clear();
        BridgeList<Script::Module::ModuleInfo> modList;
        if (Script::Module::GetList(&modList))
        {
            int cnt = modList.Count();
            m_fastModules.reserve(static_cast<size_t>(cnt));
            for (int i = 0; i < cnt; ++i)
            {
                const auto& m = modList[i];
                FastModRange r{};
                r.base = m.base;
                r.end = m.base + m.size;
                r.isSystem = m_moduleCache.IsSystemAddress(m.base);
                m_fastModules.push_back(r);
            }
            std::sort(m_fastModules.begin(), m_fastModules.end(), [](const FastModRange& a, const FastModRange& b) {
                return a.base < b.base;
            });
        }
        m_fastMainBase = m_moduleCache.MainBase();
        m_fastMainEnd = m_fastMainBase + m_moduleCache.MainSize();
        m_lastModBase = 0;
        m_lastModEnd = 0;
        m_lastModSkip = false;

        m_userBps.clear();
        {
            BPMAP bpmap{};
            if (DbgGetBpList(bp_normal, &bpmap) > 0 && bpmap.bp)
            {
                for (int i = 0; i < bpmap.count; ++i)
                {
                    if (bpmap.bp[i].enabled)
                        m_userBps.push_back(bpmap.bp[i].addr);
                }
                BridgeFree(bpmap.bp);
            }
            if (DbgGetBpList(bp_hardware, &bpmap) > 0 && bpmap.bp)
            {
                for (int i = 0; i < bpmap.count; ++i)
                {
                    if (bpmap.bp[i].enabled)
                        m_userBps.push_back(bpmap.bp[i].addr);
                }
                BridgeFree(bpmap.bp);
            }
        }

        m_tebBase = 0;
        if (m_hThread)
        {
            using NtQitFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
            HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
            auto pNtQit = hNtdll ? reinterpret_cast<NtQitFn>(GetProcAddress(hNtdll, "NtQueryInformationThread")) : nullptr;
            struct ThreadBasicInfo { LONG ExitStatus; ULONG Pad0; uint64_t TebBaseAddress; uint64_t ClientId[2]; ULONG_PTR AffinityMask; LONG Priority; LONG BasePriority; };
            ThreadBasicInfo tbi{};
            if (pNtQit && pNtQit(m_hThread, 0, &tbi, sizeof(tbi), nullptr) == 0 && tbi.TebBaseAddress >= 0x10000)
                m_tebBase = tbi.TebBaseAddress;
        }
    }

    bool FastTracer::ShouldSkipFast(duint addr)
    {
        if (m_modulesDirty.load(std::memory_order_acquire))
            RefreshFastSnapshots();

        if (m_config.skipNonMainModule && m_fastMainBase != 0)
        {
            if (addr < m_fastMainBase || addr >= m_fastMainEnd)
                return true;
        }
        if (!m_config.skipSystemDlls)
            return false;

        if (addr >= m_lastModBase && addr < m_lastModEnd)
            return m_lastModSkip;

        auto it = std::upper_bound(m_fastModules.begin(), m_fastModules.end(), addr,
            [](duint a, const FastModRange& m) { return a < m.base; });
        if (it != m_fastModules.begin())
        {
            --it;
            if (addr >= it->base && addr < it->end)
            {
                m_lastModBase = it->base;
                m_lastModEnd = it->end;
                m_lastModSkip = it->isSystem;
                return it->isSystem;
            }
        }
        return false;
    }

    bool FastTracer::IsUserBpFast(duint addr) const
    {
        for (duint bp : m_userBps)
        {
            if (bp == addr)
                return true;
        }
        return false;
    }

    bool FastTracer::PageHasUserBp(duint pageBase) const
    {
        duint pageEnd = pageBase + CodePageCache::kPageSize;
        for (duint bp : m_userBps)
        {
            if (bp >= pageBase && bp < pageEnd)
                return true;
        }
        return false;
    }

    void FastTracer::InvalidateCodeAndL1(duint addr)
    {
        m_codeCache.InvalidateAddress(addr);
        size_t slot = ((addr >> 1) ^ (addr >> 13)) & (kL1InstrSize - 1);
        if (m_l1Instr[slot].cip == addr)
            m_l1Instr[slot] = {};
    }

    void FastTracer::BeginBatchBuffer()
    {
        m_wireBuf.clear();
        m_wireBuf.resize(sizeof(FrameHeader) + 8, 0);
        m_batchRowCount = 0;
        m_pendingApiRowInWireBuf = false;
        m_pendingApiCommentLenOff = 0;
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
        m_pendingApiRowInWireBuf = false;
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

    void FastTracer::AppendApiReturnToLastRow(uint64_t raxVal)
    {
        char retBuf[40]{};
        int addLen = std::snprintf(retBuf, sizeof(retBuf), " -> RAX=0x%llX", static_cast<unsigned long long>(raxVal));
        if (addLen <= 0)
        {
            m_pendingApiRowInWireBuf = false;
            return;
        }

        if (m_pendingApiRowInWireBuf && m_pendingApiCommentLenOff + 2 <= m_wireBuf.size())
        {
            uint16_t oldLen = 0;
            std::memcpy(&oldLen, m_wireBuf.data() + m_pendingApiCommentLenOff, 2);
            if (m_pendingApiCommentLenOff + 2 + oldLen == m_wireBuf.size() &&
                static_cast<size_t>(oldLen) + static_cast<size_t>(addLen) <= 65535u)
            {
                uint16_t newLen = static_cast<uint16_t>(oldLen + static_cast<size_t>(addLen));
                std::memcpy(m_wireBuf.data() + m_pendingApiCommentLenOff, &newLen, 2);
                AppendBytes(m_wireBuf, retBuf, static_cast<size_t>(addLen));
                m_pendingApiRowInWireBuf = false;
                return;
            }
        }

        m_pendingApiRowInWireBuf = false;
        SendAnnotation(m_lastApiRowId, true, retBuf + 1);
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
        size_t l1Slot = ((cip >> 1) ^ (cip >> 13)) & (kL1InstrSize - 1);
        const auto& l1 = m_l1Instr[l1Slot];
        if (l1.cip == cip && l1.ptr != nullptr)
            return *l1.ptr;

        uint8_t opBuf[16]{};
        size_t readBytes = 0;
        auto dbgRead = PageHasUserBp(cip & ~static_cast<duint>(CodePageCache::kPageMask)) ? &DbgMemReadCallback : nullptr;
        m_codeCache.ReadCode(hProc, cip, opBuf, 15, readBytes, dbgRead);

        uint64_t sig = 0;
        if (readBytes > 0)
            std::memcpy(&sig, opBuf, std::min<size_t>(readBytes, 8));

        auto it = m_instrCache.find(cip);
        if (it != m_instrCache.end() && it->second.opSig == sig && it->second.dec.length > 0)
        {
            m_l1Instr[l1Slot] = { cip, &it->second };
            return it->second;
        }

        CachedInstr ci{};
        ci.opSig = sig;
        if (readBytes > 0)
            std::memcpy(ci.opcodes, opBuf, std::min<size_t>(readBytes, 15));

        ci.dec = tvagent::DecodeX64Instruction(ci.opcodes, static_cast<uint8_t>(std::min<size_t>(readBytes, 15)));
        if (ci.dec.valid && ci.dec.length > 0)
        {
            using tvagent::FlowKind;
            ci.isCall = (ci.dec.flow == FlowKind::CallRel ||
                         ci.dec.flow == FlowKind::CallIndirectReg ||
                         ci.dec.flow == FlowKind::CallIndirectMem);
            ci.isBranch = (ci.dec.flow == FlowKind::JmpRel ||
                           ci.dec.flow == FlowKind::JccRel ||
                           ci.dec.flow == FlowKind::Jrcxz ||
                           ci.dec.flow == FlowKind::Loop ||
                           ci.dec.flow == FlowKind::Loope ||
                           ci.dec.flow == FlowKind::Loopne ||
                           ci.dec.flow == FlowKind::JmpIndirectReg ||
                           ci.dec.flow == FlowKind::JmpIndirectMem);
            ci.directTarget = (ci.dec.flow == FlowKind::CallRel)
                ? static_cast<duint>(static_cast<int64_t>(cip + ci.dec.length) + ci.dec.imm)
                : 0;
            ci.isRepString = IsRepStringInstruction(ci.opcodes, ci.dec.length);
            ci.useSlowFallback = false;
        }
        else
        {
            ci.useSlowFallback = true;
            BASIC_INSTRUCTION_INFO basic{};
            const auto* funcs = DbgFunctions();
            if (funcs && funcs->DisasmFast && funcs->DisasmFast(ci.opcodes, cip, &basic) && basic.size > 0)
            {
                ci.dec.length = static_cast<uint8_t>(std::clamp(basic.size, 1, 15));
                ci.isCall = basic.call;
                ci.isBranch = basic.branch;
                ci.fallbackMemSize = (basic.type & TYPE_MEMORY) ? MemorySizeToBytes(basic.memory.size) : 8;
                ci.directTarget = basic.addr;
            }
            else
            {
                ci.dec.length = static_cast<uint8_t>(std::max<size_t>(1, std::min<size_t>(readBytes, 15)));
            }
        }

        if (m_instrCache.size() > 131072)
        {
            m_instrCache.clear();
            m_l1Instr.fill({});
        }

        auto inserted = m_instrCache.insert_or_assign(cip, ci).first;
        m_l1Instr[l1Slot] = { cip, &inserted->second };
        return inserted->second;
    }

    uint64_t FastTracer::EvalMemAddress(const tvagent::DecodedX64& dec, const CONTEXT& ctx, duint cip) const
    {
        uint64_t baseOffset = 0;
        if (dec.isRipRelative)
        {
            baseOffset = static_cast<uint64_t>(static_cast<int64_t>(cip) + static_cast<int64_t>(dec.length) + static_cast<int64_t>(dec.ripDisp32));
        }
        else
        {
            int64_t ea = dec.memDisp;
            if (dec.hasBase)
                ea += static_cast<int64_t>(ReadGprByIdx(ctx, dec.baseReg));
            if (dec.hasIndex)
                ea += static_cast<int64_t>(ReadGprByIdx(ctx, dec.indexReg)) * static_cast<int64_t>(dec.scale);
            baseOffset = static_cast<uint64_t>(ea);
        }
        if (dec.addr32)
            baseOffset &= 0xFFFFFFFFULL;
        if (dec.segOverride == tvagent::SegOverride::GS && m_tebBase != 0)
            return m_tebBase + baseOffset;
        return baseOffset;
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
        uint64_t stackArgs[2]{};
        if (hProc && ctx.Rsp >= 0x10000)
        {
            SIZE_T gotStack = 0;
            ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(ctx.Rsp + stackArg0Off), stackArgs, sizeof(stackArgs), &gotStack);
        }
        uint64_t a5 = stackArgs[0];
        uint64_t a6 = stackArgs[1];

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

    bool FastTracer::RecordAndCheckStep(duint cip, bool fromTraceCallback, bool& outShouldStopStepLoop, bool isFirstStep, const CONTEXT* preFetchedCtx)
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

        CONTEXT localCtx{};
        const CONTEXT* ctxPtr = preFetchedCtx;
        if (!ctxPtr)
        {
            localCtx.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL;
            if (m_config.captureXmm)
                localCtx.ContextFlags |= CONTEXT_FLOATING_POINT;
            if (!GetThreadContext(hThread, &localCtx))
            {
                outShouldStopStepLoop = true;
                return false;
            }
            ctxPtr = &localCtx;
        }
        const CONTEXT& ctx = *ctxPtr;

        // Complete deferred write for row N before checking batch flush or appending row N+1
        ResolvePendingMemWrite(hProc);

        if (m_batchRowCount >= kBatchSize ||
            (m_batchRowCount > 0 && (m_batchRowCount & 63u) == 0 && (GetTickCount64() - m_lastFlushTick) >= 50))
        {
            FlushBatch();
        }

        // Fallback catch: indirect jmp / push+ret into skipped DLL without a CALL instruction
        if (!isFirstStep && (m_config.skipSystemDlls || m_config.skipNonMainModule) && ShouldSkipFast(cip))
        {
            duint retAddr = static_cast<duint>(ReadRemoteScalar(hProc, ctx.Rsp, 8));
            if (retAddr >= 0x10000 &&
                !ShouldSkipFast(retAddr) &&
                DbgMemIsValidReadPtr(retAddr))
            {
                std::string apiNote = FormatApiCallComment(hProc, cip, ctx, true);
                if (m_hasRecordedRow)
                {
                    m_lastApiRowId = m_lastRecordedRowId;
                    FlushBatch();
                    SendAnnotation(m_lastApiRowId, true, apiNote);
                }
                m_pendingSkipRetAddr = retAddr;
                m_skipIsRep = false;
                m_pendingApiRowInWireBuf = false;
                ++m_skippedApiCalls;
                outShouldStopStepLoop = true;
                return false;
            }
        }

        const CachedInstr& instr = GetOrDecodeInstr(hProc, cip);
        const tvagent::DecodedX64& dec = instr.dec;

        // Check pre-CALL System-DLL skip BEFORE serializing so we can embed the comment directly in one pass
        bool willSkipCall = false;
        duint callRetAddr = 0;
        std::string callComment;
        duint indirectMemEa = 0;
        duint cachedCallIndirectTarget = 0;
        bool hasCachedCallIndirectTarget = false;

        if ((m_config.skipSystemDlls || m_config.skipNonMainModule) && instr.isCall)
        {
            duint callTarget = instr.directTarget;
            if (callTarget == 0)
            {
                if (!instr.useSlowFallback && dec.flow == tvagent::FlowKind::CallIndirectReg)
                {
                    callTarget = static_cast<duint>(ReadGprByIdx(ctx, dec.dstReg));
                }
                else if (!instr.useSlowFallback && dec.flow == tvagent::FlowKind::CallIndirectMem)
                {
                    indirectMemEa = EvalMemAddress(dec, ctx, cip);
                    if (dec.isRipRelative)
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
                    cachedCallIndirectTarget = callTarget;
                    hasCachedCallIndirectTarget = (callTarget != 0);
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

            if (callTarget != 0 && ShouldSkipFast(callTarget))
            {
                callComment = FormatApiCallComment(hProc, callTarget, ctx, false);
                willSkipCall = true;
                callRetAddr = cip + dec.length;
            }
        }

        // Write row directly into flat m_wireBuf (ZERO intermediate allocations)
        uint32_t rowId = m_rowCount.fetch_add(1, std::memory_order_acq_rel);
        m_lastRecordedRowId = rowId;
        m_hasRecordedRow = true;

        AppendU32(m_wireBuf, rowId);
        AppendU64(m_wireBuf, cip);
        AppendU8(m_wireBuf, dec.length);
        AppendBytes(m_wireBuf, instr.opcodes, dec.length);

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

        if (!instr.useSlowFallback)
        {
            using tvagent::FlowKind;
            using tvagent::MemAccessKind;
            switch (dec.flow)
            {
                case FlowKind::Pushfq:
                {
                    uint64_t flagsVal = MaskBySize(static_cast<uint64_t>(ctx.EFlags & ~0x100u), dec.memSize);
                    emitMem(1, dec.memSize, ctx.Rsp - dec.memSize, flagsVal, false);
                    break;
                }
                case FlowKind::Popfq:
                {
                    emitMem(0, dec.memSize, ctx.Rsp, ReadRemoteScalar(hProc, ctx.Rsp, dec.memSize), false);
                    break;
                }
                case FlowKind::CallRel:
                case FlowKind::CallIndirectReg:
                {
                    emitMem(1, 8, ctx.Rsp - 8, cip + dec.length, false);
                    break;
                }
                case FlowKind::CallIndirectMem:
                {
                    uint64_t ea = (indirectMemEa != 0) ? indirectMemEa : EvalMemAddress(dec, ctx, cip);
                    uint64_t targetVal = hasCachedCallIndirectTarget ? cachedCallIndirectTarget : ReadRemoteScalar(hProc, ea, 8);
                    emitMem(0, 8, ea, targetVal, false);
                    emitMem(1, 8, ctx.Rsp - 8, cip + dec.length, false);
                    break;
                }
                case FlowKind::Ret:
                case FlowKind::RetImm:
                {
                    emitMem(0, 8, ctx.Rsp, ReadRemoteScalar(hProc, ctx.Rsp, 8), false);
                    break;
                }
                case FlowKind::JmpIndirectMem:
                {
                    uint64_t ea = EvalMemAddress(dec, ctx, cip);
                    emitMem(0, 8, ea, ReadRemoteScalar(hProc, ea, 8), false);
                    break;
                }
                case FlowKind::None:
                default:
                {
                    if (dec.memKind == MemAccessKind::Push)
                    {
                        uint64_t ea = ctx.Rsp - dec.memSize;
                        if (dec.hasSrcReg)
                            emitMem(1, dec.memSize, ea, MaskBySize(ReadGprByIdx(ctx, dec.srcReg), dec.memSize), false);
                        else if (dec.hasImmWrite)
                            emitMem(1, dec.memSize, ea, MaskBySize(static_cast<uint64_t>(dec.memWriteImm), dec.memSize), false);
                        else
                            emitMem(1, dec.memSize, ea, 0, true);
                    }
                    else if (dec.memKind == MemAccessKind::Pop)
                    {
                        emitMem(0, dec.memSize, ctx.Rsp, ReadRemoteScalar(hProc, ctx.Rsp, dec.memSize), false);
                    }
                    else if (dec.memKind == MemAccessKind::Read)
                    {
                        uint64_t ea = EvalMemAddress(dec, ctx, cip);
                        emitMem(0, dec.memSize, ea, ReadRemoteScalar(hProc, ea, dec.memSize), false);
                    }
                    else if (dec.memKind == MemAccessKind::Write)
                    {
                        uint64_t ea = EvalMemAddress(dec, ctx, cip);
                        if (dec.hasSrcReg)
                            emitMem(1, dec.memSize, ea, MaskBySize(ReadGprByIdx(ctx, dec.srcReg), dec.memSize), false);
                        else if (dec.hasImmWrite)
                            emitMem(1, dec.memSize, ea, MaskBySize(static_cast<uint64_t>(dec.memWriteImm), dec.memSize), false);
                        else
                            emitMem(1, dec.memSize, ea, 0, true);
                    }
                    else if (dec.memKind == MemAccessKind::Rmw)
                    {
                        uint64_t ea = EvalMemAddress(dec, ctx, cip);
                        emitMem(0, dec.memSize, ea, ReadRemoteScalar(hProc, ea, dec.memSize), false);
                        emitMem(1, dec.memSize, ea, 0, true);
                    }
                    break;
                }
            }
        }
        else
        {
            DISASM_INSTR dis{};
            DbgDisasmAt(cip, &dis);
            if (instr.isCall)
                emitMem(1, 8, ctx.Rsp - 8, cip + dec.length, false);
            for (int a = 0; a < dis.argcount && a < 3; ++a)
            {
                if (dis.arg[a].type == arg_memory)
                {
                    uint64_t ea = dis.arg[a].value;
                    uint8_t sz = instr.fallbackMemSize > 0 ? instr.fallbackMemSize : 8;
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
        }

        m_wireBuf[memCountPos] = memEmitted;
        m_pendingApiCommentLenOff = m_wireBuf.size();
        AppendStr16(m_wireBuf, callComment);
        ++m_batchRowCount;

        if (willSkipCall)
        {
            m_pendingSkipRetAddr = callRetAddr;
            m_skipIsRep = false;
            m_pendingApiRowInWireBuf = !m_hasPendingWrite;
            m_lastApiRowId = rowId;
            ++m_skippedApiCalls;
            outShouldStopStepLoop = true;
            if (m_batchRowCount >= kBatchSize && !m_hasPendingWrite)
                FlushBatch();
            return true;
        }

        if (instr.isRepString && ctx.Rcx > 16 && m_titanActive.load(std::memory_order_acquire))
        {
            m_pendingSkipRetAddr = cip + dec.length;
            m_skipIsRep = true;
            m_pendingApiRowInWireBuf = false;
            outShouldStopStepLoop = true;
            if (m_batchRowCount >= kBatchSize && !m_hasPendingWrite)
                FlushBatch();
            return true;
        }

        if (m_batchRowCount >= kBatchSize || ((m_batchRowCount & 63u) == 0 && (GetTickCount64() - m_lastFlushTick) >= 50))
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
        m_titanSkipRetAddr.store(0, std::memory_order_release);
        m_skipIsRep = false;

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
        _plugin_logprintf("[TraceViewerPlugin] Safe Trace finished @ 0x%llX: %u rows in %u ms (%.1f k steps/s, %u skipped APIs) - %s\n",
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

        auto* de = static_cast<DEBUG_EVENT*>(GetTitanApi().GetDebugData());
        DWORD curTid = (de && de->dwThreadId != 0) ? de->dwThreadId : DbgGetThreadId();
        if (curTid != self->m_traceThreadId)
            return;

        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL;
        if (self->m_config.captureXmm)
            ctx.ContextFlags |= CONTEXT_FLOATING_POINT;
        if (!GetThreadContext(self->m_hThread, &ctx))
        {
            self->FinishTraceCommon("GetThreadContext failed");
            GuiUpdateAllViews();
            _plugin_debugpause();
            return;
        }

        duint cip = static_cast<duint>(ctx.Rip);
        if (self->m_hasRecordedRow && self->IsUserBpFast(cip))
        {
            self->FinishTraceCommon("Hit user breakpoint");
            GuiUpdateAllViews();
            _plugin_debugpause();
            return;
        }

        bool shouldStop = false;
        self->RecordAndCheckStep(cip, true, shouldStop, false, &ctx);

        if (self->m_pendingSkipRetAddr != 0)
        {
            duint retAddr = self->m_pendingSkipRetAddr;
            self->m_pendingSkipRetAddr = 0;

            bool hadUserBp = HasEnabledUserBpAt(retAddr);
            if (!hadUserBp)
            {
                if (GetTitanApi().SetBPX(retAddr, kUeBreakPoint, &FastTracer::TitanApiRetCallback))
                {
                    self->m_titanSkipRetAddr.store(retAddr, std::memory_order_release);
                    // Return WITHOUT StepInto -> runs natively through system DLL / REP string loop until retAddr hits!
                    return;
                }
                self->m_skipIsRep = false;
                GetTitanApi().StepInto(&FastTracer::TitanStepCallback);
                return;
            }
            self->m_skipIsRep = false;
            // User already has a BP at retAddr: run straight to it (CB_BREAKPOINT will close cleanly)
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
        if (de && de->dwThreadId != 0 && de->dwThreadId != self->m_traceThreadId)
            return; // Wrong thread hit shared retAddr: keep persistent BP armed and resume

        duint retAddr = self->m_titanSkipRetAddr.exchange(0, std::memory_order_acq_rel);
        if (retAddr != 0)
        {
            GetTitanApi().DeleteBPX(retAddr);
            self->InvalidateCodeAndL1(retAddr);
        }

        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL;
        if (self->m_config.captureXmm)
            ctx.ContextFlags |= CONTEXT_FLOATING_POINT;
        if (!GetThreadContext(self->m_hThread, &ctx))
        {
            self->FinishTraceCommon("GetThreadContext failed");
            GuiUpdateAllViews();
            _plugin_debugpause();
            return;
        }

        if (!self->m_skipIsRep)
            self->AppendApiReturnToLastRow(ctx.Rax);
        self->m_skipIsRep = false;
        self->m_hasPendingWrite = false;

        duint curCip = static_cast<duint>(ctx.Rip);
        if (self->m_stopRequested.load(std::memory_order_acquire) ||
            (self->m_config.maxSteps > 0 && self->m_rowCount.load(std::memory_order_acquire) >= self->m_config.maxSteps) ||
            (self->m_config.stopAddress != 0 && curCip == self->m_config.stopAddress) ||
            self->IsUserBpFast(curCip))
        {
            const char* reason = self->m_stopRequested.load(std::memory_order_acquire)
                ? "Stopped by user"
                : (self->IsUserBpFast(curCip)
                    ? "Hit user breakpoint"
                    : (self->m_config.stopAddress != 0 && curCip == self->m_config.stopAddress ? "Reached stop address" : "Max steps reached"));
            self->FinishTraceCommon(reason);
            GuiUpdateAllViews();
            _plugin_debugpause();
            return;
        }

        // Record curCip cleanly and re-arm single-stepping
        bool shouldStop = false;
        self->RecordAndCheckStep(curCip, true, shouldStop, false, &ctx);

        if (self->m_pendingSkipRetAddr != 0)
        {
            duint nextRet = self->m_pendingSkipRetAddr;
            self->m_pendingSkipRetAddr = 0;
            bool hadUserBp = HasEnabledUserBpAt(nextRet);
            if (!hadUserBp)
            {
                if (GetTitanApi().SetBPX(nextRet, kUeBreakPoint, &FastTracer::TitanApiRetCallback))
                {
                    self->m_titanSkipRetAddr.store(nextRet, std::memory_order_release);
                    return;
                }
                self->m_skipIsRep = false;
                GetTitanApi().StepInto(&FastTracer::TitanStepCallback);
                return;
            }
            self->m_skipIsRep = false;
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

        duint retAddr = m_titanSkipRetAddr.exchange(0, std::memory_order_acq_rel);
        if (retAddr != 0)
        {
            GetTitanApi().DeleteBPX(retAddr);
            InvalidateCodeAndL1(retAddr);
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
        RecordAndCheckStep(info->cip, true, shouldStop, false, nullptr);
        if (shouldStop)
            info->stop = true;
    }

    void FastTracer::TraceWorkerProc(TraceStartConfig config)
    {
        m_hProc = DbgGetProcessHandle();
        m_hThread = DbgGetThreadHandle();
        DWORD pid = DbgGetProcessId();
        DWORD tid = DbgGetThreadId();
        m_traceThreadId = tid;

        m_codeCache.Clear();
        m_instrCache.clear();
        m_l1Instr.fill({});
        m_iatTargetCache.clear();
        m_apiSymbolCache.clear();
        RefreshFastSnapshots();
        BeginBatchBuffer();

        m_hasPrevContext = false;
        m_hasPendingWrite = false;
        m_pendingSkipRetAddr = 0;
        m_skipIsRep = false;
        m_titanSkipRetAddr.store(0, std::memory_order_release);
        m_hasRecordedRow = false;
        m_skippedApiCalls = 0;
        m_rowCount.store(0, std::memory_order_release);
        m_traceStartTick = GetTickCount64();
        m_lastFlushTick = m_traceStartTick;

        uint32_t sessionId = m_sessionId.fetch_add(1, std::memory_order_acq_rel) + 1;
        duint startRip = DbgValFromString("cip");
        duint mainBase = m_fastMainBase;
        duint mainSize = (m_fastMainEnd >= m_fastMainBase) ? (m_fastMainEnd - m_fastMainBase) : 0;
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

        // Fast Path: Direct callback stepping on both TitanEngine and GleeBug (10x-30x faster than ticnd)
        DEBUG_ENGINE eng = DbgGetDebugEngine();
        if ((eng == DebugEngineTitanEngine || eng == DebugEngineGleeBug) &&
            m_hProc && m_hThread && GetTitanApi().EnsureLoaded())
        {
            // If RIP sits on a user software BP, execute one x64dbg step cleanly so engine steps past INT3 safely
            if ((DbgGetBpxTypeAt(startRip) & bp_normal) != 0)
            {
                bool step0Stop = false;
                RecordAndCheckStep(startRip, false, step0Stop, true, nullptr);

                if (m_pendingSkipRetAddr != 0)
                {
                    duint retAddr = m_pendingSkipRetAddr;
                    m_pendingSkipRetAddr = 0;
                    s_activeInstance = this;
                    m_titanActive.store(true, std::memory_order_release);

                    bool hadUserBp = HasEnabledUserBpAt(retAddr);
                    if (!hadUserBp)
                    {
                        if (GetTitanApi().SetBPX(retAddr, kUeBreakPoint, &FastTracer::TitanApiRetCallback))
                            m_titanSkipRetAddr.store(retAddr, std::memory_order_release);
                        else
                            GetTitanApi().StepInto(&FastTracer::TitanStepCallback);
                    }
                    Script::Debug::Run();
                    return;
                }

                if (step0Stop)
                {
                    FinishTraceCommon("Completed");
                    GuiUpdateAllViews();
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
            RecordAndCheckStep(startRip, false, shouldStop, !m_hasRecordedRow, nullptr);

            if (m_pendingSkipRetAddr != 0)
            {
                duint retAddr = m_pendingSkipRetAddr;
                m_pendingSkipRetAddr = 0;
                s_activeInstance = this;
                m_titanActive.store(true, std::memory_order_release);

                bool hadUserBp = HasEnabledUserBpAt(retAddr);
                if (!hadUserBp)
                {
                    if (GetTitanApi().SetBPX(retAddr, kUeBreakPoint, &FastTracer::TitanApiRetCallback))
                        m_titanSkipRetAddr.store(retAddr, std::memory_order_release);
                    else
                        GetTitanApi().StepInto(&FastTracer::TitanStepCallback);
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

        // Fallback Path: StaticEngine / non-TitanEngine ticnd stepping
        const char* stopReason = "Completed";
        duint curCip = startRip;
        bool firstStep = true;
        while (!m_stopRequested.load(std::memory_order_acquire) && DbgIsDebugging())
        {
            bool shouldStop = false;
            RecordAndCheckStep(curCip, false, shouldStop, firstStep, nullptr);
            firstStep = false;

            if (m_pendingSkipRetAddr != 0)
            {
                duint retAddr = m_pendingSkipRetAddr;
                m_pendingSkipRetAddr = 0;

                bool hadUserBp = HasEnabledUserBpAt(retAddr);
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
                AppendApiReturnToLastRow(raxRet);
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

                bool hadUserBp = HasEnabledUserBpAt(retAddr);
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
                AppendApiReturnToLastRow(raxRet);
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
