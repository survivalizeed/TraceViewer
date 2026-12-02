#include "../src/AgentShared.h"
#include "../src/X64Decoder.h"
#include <Windows.h>
#include <intrin.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <unordered_map>

using namespace tvagent;

extern "C"
{
    uint32_t RunRelocatedInsn(AgentCpuState* cpu, void* rwxSlot);
    void RunRelocatedInsnReturn();
    void RunRelocatedInsnFaulted();
    uint32_t CallNativeApiStub(AgentCpuState* cpu, void* apiTarget);
    void AgentInitAvxState(const AgentCpuState* cpu);
    void AgentFinishAvxState();
    void AgentRecoverAfterFault();
    extern AgentCpuState g_detachCpu;
    void AgentEntry();
    void AgentDoneTrap();
}

namespace
{
    volatile LONG g_inRelocatedSlot = 0;
    volatile DWORD g_traceThreadId = 0;
    uint64_t g_unwindApis[64]{};
    uint32_t g_unwindApiCount = 0;

    void ResolveUnwindApis()
    {
        g_unwindApiCount = 0;
        auto addApi = [](const char* dll, const char* fn) {
            if (g_unwindApiCount >= 64) return;
            HMODULE hm = GetModuleHandleA(dll);
            if (!hm) return;
            FARPROC fp = GetProcAddress(hm, fn);
            if (!fp) return;
            uint64_t addr = reinterpret_cast<uint64_t>(fp);
            for (uint32_t i = 0; i < g_unwindApiCount; ++i)
            {
                if (g_unwindApis[i] == addr) return;
            }
            g_unwindApis[g_unwindApiCount++] = addr;
        };

        const char* kb[] = { "RaiseException", "RtlUnwind", "RtlUnwindEx" };
        for (const char* f : kb) { addApi("kernelbase.dll", f); addApi("kernel32.dll", f); }

        const char* nt[] = {
            "RtlRaiseException", "RtlRaiseStatus", "NtRaiseException", "ZwRaiseException",
            "RtlUnwind", "RtlUnwindEx", "RtlRestoreContext",
            "NtContinue", "ZwContinue", "NtContinueEx", "ZwContinueEx", "RtlLongJmp"
        };
        for (const char* f : nt) addApi("ntdll.dll", f);

        const char* crt[] = { "_CxxThrowException", "CxxThrowException", "longjmp", "_longjmp", "__CxxLongjmpUnwind" };
        for (const char* f : crt)
        {
            addApi("vcruntime140.dll", f);
            addApi("vcruntime140_1.dll", f);
            addApi("ucrtbase.dll", f);
            addApi("msvcrt.dll", f);
        }
    }

    inline bool IsUnwindApi(uint64_t addr)
    {
        for (uint32_t i = 0; i < g_unwindApiCount; ++i)
        {
            if (g_unwindApis[i] == addr)
                return true;
        }
        return false;
    }

    enum BlockingWaitKind : uint8_t
    {
        WaitAlways = 0,
        WaitArg1Dword,
        WaitArg2Dword,
        WaitArg3Dword,
        WaitArg4Dword,
        WaitArg3NtTimeoutPtr,
    };

    struct BlockingWaitEntry
    {
        uint64_t addr;
        BlockingWaitKind kind;
    };

    BlockingWaitEntry g_blockingApis[64]{};
    uint32_t g_blockingApiCount = 0;

    void ResolveBlockingWaitApis()
    {
        g_blockingApiCount = 0;
        auto addWait = [](const char* dll, const char* fn, BlockingWaitKind kind) {
            if (g_blockingApiCount >= 64) return;
            HMODULE hm = GetModuleHandleA(dll);
            if (!hm) return;
            FARPROC fp = GetProcAddress(hm, fn);
            if (!fp) return;
            uint64_t addr = reinterpret_cast<uint64_t>(fp);
            for (uint32_t i = 0; i < g_blockingApiCount; ++i)
            {
                if (g_blockingApis[i].addr == addr) return;
            }
            g_blockingApis[g_blockingApiCount++] = { addr, kind };
        };

        // kernelbase / kernel32 waits & condition variables
        const char* k32Wait1[] = { "Sleep", "SleepEx" };
        for (const char* f : k32Wait1) { addWait("kernelbase.dll", f, WaitArg1Dword); addWait("kernel32.dll", f, WaitArg1Dword); }

        const char* k32Wait2[] = { "WaitForSingleObject", "WaitForSingleObjectEx" };
        for (const char* f : k32Wait2) { addWait("kernelbase.dll", f, WaitArg2Dword); addWait("kernel32.dll", f, WaitArg2Dword); }

        const char* k32Wait3[] = { "SleepConditionVariableCS", "SleepConditionVariableSRW", "SignalObjectAndWait" };
        for (const char* f : k32Wait3) { addWait("kernelbase.dll", f, WaitArg3Dword); addWait("kernel32.dll", f, WaitArg3Dword); }

        const char* k32Wait4[] = { "WaitForMultipleObjects", "WaitForMultipleObjectsEx", "WaitOnAddress" };
        for (const char* f : k32Wait4) { addWait("kernelbase.dll", f, WaitArg4Dword); addWait("kernel32.dll", f, WaitArg4Dword); }

        // user32 blocking waits
        const char* u32WaitAlways[] = { "GetMessageA", "GetMessageW", "WaitMessage" };
        for (const char* f : u32WaitAlways) addWait("user32.dll", f, WaitAlways);
        const char* u32Wait4[] = { "MsgWaitForMultipleObjects", "MsgWaitForMultipleObjectsEx" };
        for (const char* f : u32Wait4) addWait("user32.dll", f, WaitArg4Dword);

        // ntdll waits & condition variables
        const char* ntWaitAlways[] = { "NtWaitForMultipleObjects", "ZwWaitForMultipleObjects", "NtDelayExecution", "ZwDelayExecution" };
        for (const char* f : ntWaitAlways) addWait("ntdll.dll", f, WaitAlways);

        const char* ntWait3Ptr[] = {
            "RtlSleepConditionVariableCS", "RtlSleepConditionVariableSRW",
            "NtWaitForSingleObject", "ZwWaitForSingleObject",
            "NtWaitForAlertByThreadId", "ZwWaitForAlertByThreadId"
        };
        for (const char* f : ntWait3Ptr) addWait("ntdll.dll", f, WaitArg3NtTimeoutPtr);
    }

    bool SafeReadScalar(uint64_t addr, uint8_t sz, uint64_t& out);

    inline bool IsBlockingWaitCall(uint64_t addr, const AgentCpuState& cpu)
    {
        for (uint32_t i = 0; i < g_blockingApiCount; ++i)
        {
            if (g_blockingApis[i].addr != addr)
                continue;

            switch (g_blockingApis[i].kind)
            {
                case WaitAlways:
                    return true;
                case WaitArg1Dword:
                    return (cpu.gprs[1] & 0xFFFFFFFFULL) != 0;
                case WaitArg2Dword:
                    return (cpu.gprs[2] & 0xFFFFFFFFULL) != 0;
                case WaitArg3Dword:
                    return (cpu.gprs[8] & 0xFFFFFFFFULL) != 0;
                case WaitArg4Dword:
                    return (cpu.gprs[9] & 0xFFFFFFFFULL) != 0;
                case WaitArg3NtTimeoutPtr:
                {
                    if (cpu.gprs[8] == 0)
                        return true; // NULL PLARGE_INTEGER = infinite wait
                    uint64_t timeoutVal = 0;
                    if (!SafeReadScalar(cpu.gprs[8], 8, timeoutVal))
                        return true;
                    return timeoutVal != 0;
                }
                default:
                    return false;
            }
        }
        return false;
    }

    LONG CALLBACK AgentVectoredHandler(PEXCEPTION_POINTERS ep)
    {
        if (InterlockedCompareExchange(&g_inRelocatedSlot, 0, 0) != 0 &&
            GetCurrentThreadId() == g_traceThreadId &&
            ep && ep->ExceptionRecord && ep->ContextRecord)
        {
            DWORD code = ep->ExceptionRecord->ExceptionCode;
            if (code != DBG_PRINTEXCEPTION_C && code != DBG_PRINTEXCEPTION_WIDE_C)
            {
                InterlockedExchange(&g_inRelocatedSlot, 0);
                ep->ContextRecord->Rip = reinterpret_cast<DWORD64>(&RunRelocatedInsnFaulted);
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
        return EXCEPTION_CONTINUE_SEARCH;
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

    bool SafeReadScalar(uint64_t addr, uint8_t sz, uint64_t& out)
    {
        out = 0;
        if (addr < 0x10000 || sz == 0 || sz > 8)
            return false;
        __try
        {
            std::memcpy(&out, reinterpret_cast<const void*>(addr), sz);
            return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }
    }

    inline bool IsReadableProtection(DWORD protect)
    {
        if (protect == 0 || (protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0)
            return false;
        DWORD base = protect & 0xFFu;
        return base == PAGE_READONLY || base == PAGE_READWRITE || base == PAGE_WRITECOPY ||
               base == PAGE_EXECUTE_READ || base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
    }

    bool SafeCopyCode15(uint64_t rip, uint8_t out[16])
    {
        if (rip < 0x10000) return false;

        // Fast path (99.6% of instructions): all 15 bytes reside on the same 4 KB page
        uint64_t pageOff = rip & 0xFFFULL;
        if (pageOff <= (0x1000ULL - 15ULL))
        {
            __try
            {
                std::memcpy(out, reinterpret_cast<const void*>(rip), 15);
                out[15] = 0;
                return true;
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                return false;
            }
        }

        // Page-boundary path: NEVER fault on an unmapped/PAGE_NOACCESS next page when fetching
        // a short instruction (e.g. ret/jmp) near the end of a code page!
        std::memset(out, 0, 16);
        size_t firstLen = static_cast<size_t>(0x1000ULL - pageOff);
        __try
        {
            std::memcpy(out, reinterpret_cast<const void*>(rip), firstLen);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }

        if (firstLen < 15)
        {
            uint64_t nextPage = rip + firstLen;
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(reinterpret_cast<LPCVOID>(nextPage), &mbi, sizeof(mbi)) == sizeof(mbi) &&
                mbi.State == MEM_COMMIT && IsReadableProtection(mbi.Protect))
            {
                __try
                {
                    std::memcpy(out + firstLen, reinterpret_cast<const void*>(nextPage), 15 - firstLen);
                }
                __except (EXCEPTION_EXECUTE_HANDLER)
                {
                    // Keep firstLen bytes from page 1 cleanly
                }
            }
        }
        return true;
    }

    bool SafeWriteWord(uint64_t addr, uint16_t val)
    {
        if (addr < 0x10000) return false;
        __try
        {
            *reinterpret_cast<uint16_t*>(addr) = val;
            return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }
    }

    bool SafeWriteQword(uint64_t addr, uint64_t val)
    {
        if (addr < 0x10000) return false;
        __try
        {
            *reinterpret_cast<uint64_t*>(addr) = val;
            return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            return false;
        }
    }

    bool SafeCallNativeApi(AgentCpuState* cpu, uint64_t target)
    {
        __try
        {
            CallNativeApiStub(cpu, reinterpret_cast<void*>(target));
            return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            AgentRecoverAfterFault();
            return false;
        }
    }

    inline bool ShouldSkipAddress(const AgentSharedHeader* hdr, uint64_t addr)
    {
        if (hdr->skipNonMainModule && hdr->mainModBase != 0)
        {
            if (addr < hdr->mainModBase || addr >= hdr->mainModEnd)
                return true;
        }
        if (hdr->skipSystemDlls && hdr->moduleCount > 0)
        {
            uint32_t lo = 0;
            uint32_t hi = hdr->moduleCount;
            while (lo < hi)
            {
                uint32_t mid = lo + ((hi - lo) >> 1);
                if (hdr->modules[mid].base <= addr)
                    lo = mid + 1;
                else
                    hi = mid;
            }
            if (lo > 0)
            {
                const auto& m = hdr->modules[lo - 1];
                if (addr >= m.base && addr < m.end && m.isSystem)
                    return true;
            }
        }
        return false;
    }

    inline bool IsUserBreakpoint(const AgentSharedHeader* hdr, uint64_t rip)
    {
        for (uint32_t i = 0; i < hdr->userBpCount; ++i)
        {
            if (hdr->userBps[i] == rip)
                return true;
        }
        return false;
    }

    inline uint64_t EvalEffectiveAddr(const DecodedX64& d, const AgentCpuState& cpu, uint64_t origRip)
    {
        uint64_t baseOffset = 0;
        if (d.isRipRelative)
        {
            baseOffset = static_cast<uint64_t>(static_cast<int64_t>(origRip + d.length) + static_cast<int64_t>(d.ripDisp32));
        }
        else
        {
            int64_t ea = d.memDisp;
            if (d.hasBase) ea += static_cast<int64_t>(cpu.gprs[d.baseReg]);
            if (d.hasIndex) ea += static_cast<int64_t>(cpu.gprs[d.indexReg]) * static_cast<int64_t>(d.scale);
            baseOffset = static_cast<uint64_t>(ea);
        }
        if (d.addr32)
            baseOffset &= 0xFFFFFFFFULL;

        if (d.segOverride == SegOverride::GS)
            return __readgsqword(0x30) + baseOffset; // Win64 TEB linear base + offset
        if (d.segOverride == SegOverride::FS)
            return baseOffset;
        return baseOffset;
    }

    struct CompiledSlot
    {
        uint64_t opSig = 0;
        uint8_t opcodes[16]{};
        DecodedX64 decoded{};
        void* rwxCode = nullptr;
        uint8_t tempRegIdx = 0xFF; // For RIP-relative ModRM rewrite
    };

    class RwxArena
    {
    public:
        static constexpr size_t kArenaBytes = 16u * 1024u * 1024u;
        uint8_t* base = nullptr;
        size_t offset = 0;

        bool Init()
        {
            if (base) return true;
            base = static_cast<uint8_t*>(VirtualAlloc(nullptr, kArenaBytes, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
            offset = 0;
            return base != nullptr;
        }

        void* AllocSlot(size_t bytes)
        {
            size_t aligned = (bytes + 15) & ~size_t(15);
            if (offset + aligned > kArenaBytes)
                offset = 0;
            void* p = base + offset;
            offset += aligned;
            return p;
        }

        void Destroy()
        {
            if (base)
            {
                VirtualFree(base, 0, MEM_RELEASE);
                base = nullptr;
                offset = 0;
            }
        }
    };

    void AppendReturnJump(uint8_t* dst, size_t pos)
    {
        // jmp qword ptr [rip + 0]; dq &RunRelocatedInsnReturn
        dst[pos + 0] = 0xFF;
        dst[pos + 1] = 0x25;
        dst[pos + 2] = 0x00;
        dst[pos + 3] = 0x00;
        dst[pos + 4] = 0x00;
        dst[pos + 5] = 0x00;
        uint64_t retTarget = reinterpret_cast<uint64_t>(&RunRelocatedInsnReturn);
        std::memcpy(dst + pos + 6, &retTarget, 8);
    }

    CompiledSlot CompileSlot(RwxArena& arena, uint64_t rip, const uint8_t code[16])
    {
        CompiledSlot cs{};
        std::memcpy(&cs.opSig, code, 8);
        std::memcpy(cs.opcodes, code, 15);
        cs.decoded = DecodeX64Instruction(code, 15);
        const auto& d = cs.decoded;

        if (!d.valid || d.flow != FlowKind::None)
            return cs;

        uint8_t slotBuf[32]{};
        size_t outPos = 0;

        if (d.isRipRelative && d.hasModRM && d.dispOffset != 0xFF && d.dispSize == 4)
        {
            bool isVex2 = (d.rexOffset == 0xFF && d.modrmOffset >= 3 && code[d.modrmOffset - 3] == 0xC5);
            bool isVex3 = (d.rexOffset == 0xFF && d.modrmOffset >= 4 && code[d.modrmOffset - 4] == 0xC4);
            bool isEvex = (d.rexOffset == 0xFF && d.modrmOffset >= 5 && code[d.modrmOffset - 5] == 0x62);
            uint8_t vvvv = 0xFF;
            if (isVex2 || isVex3)
                vvvv = static_cast<uint8_t>((~code[d.modrmOffset - 2] >> 3) & 0x0Fu);
            else if (isEvex)
                vvvv = static_cast<uint8_t>((~code[d.modrmOffset - 3] >> 3) & 0x0Fu);

            // Rewrite [rip + disp32] -> [tempReg] picking RSI(6), RDI(7), RBX(3), or RCX(1)
            // avoiding modrmRegField and VEX/EVEX vvvv operand register
            static constexpr uint8_t kCands[4] = { 6, 7, 3, 1 };
            uint8_t chosen = 6;
            for (uint8_t c : kCands)
            {
                if ((d.modrmRegField & 7) != c && vvvv != c)
                {
                    chosen = c;
                    break;
                }
            }
            cs.tempRegIdx = chosen;

            uint8_t vexBOffset = isVex3 ? static_cast<uint8_t>(d.modrmOffset - 3)
                               : (isEvex ? static_cast<uint8_t>(d.modrmOffset - 4) : 0xFF);

            for (uint8_t i = 0; i < d.length; ++i)
            {
                if (i >= d.dispOffset && i < d.dispOffset + 4)
                    continue; // drop 4-byte RIP disp32
                uint8_t b = code[i];
                if (i == d.rexOffset)
                    b &= ~0x01u; // clear REX.B so tempReg stays 6/7/3/1 rather than 14/15/11/9
                else if (i == vexBOffset)
                    b |= isEvex ? 0x60u : 0x20u; // set VEX.~B (and EVEX.~X) = 1 so tempReg stays in 0..7
                else if (i == d.modrmOffset)
                    b = static_cast<uint8_t>((d.modrmValue & 0x38u) | chosen); // mod=0, rm=chosen
                slotBuf[outPos++] = b;
            }
        }
        else
        {
            std::memcpy(slotBuf, code, d.length);
            outPos = d.length;
        }

        AppendReturnJump(slotBuf, outPos);
        outPos += 14;

        void* rwx = arena.AllocSlot(outPos);
        std::memcpy(rwx, slotBuf, outPos);
        cs.rwxCode = rwx;
        return cs;
    }

    class RingWriter
    {
    public:
        RingWriter(AgentSharedHeader* hdr, uint8_t* ringBase)
            : m_hdr(hdr)
            , m_ring(ringBase)
            , m_cap(static_cast<uint32_t>(hdr->ringCapacity))
        {
            m_writeLocal = static_cast<uint32_t>(hdr->ringWritePos);
        }

        void WriteStep(uint32_t rowId, uint64_t rip, const uint8_t* opcodes, uint8_t opLen,
                       const RecMemItem* mems, uint8_t memCount,
                       const AgentCpuState& cpu, AgentCpuState& prevCpu,
                       bool& hasPrev, bool captureXmm)
        {
            uint32_t scalarMask = 0;
            uint64_t changedScalars[18]{};
            uint8_t scalarCount = 0;

            for (uint8_t r = 0; r < 16; ++r)
            {
                if (!hasPrev || cpu.gprs[r] != prevCpu.gprs[r])
                {
                    scalarMask |= (1u << r);
                    changedScalars[scalarCount++] = cpu.gprs[r];
                    prevCpu.gprs[r] = cpu.gprs[r];
                }
            }
            if (!hasPrev || rip != prevCpu.rip)
            {
                scalarMask |= (1u << 16);
                changedScalars[scalarCount++] = rip;
                prevCpu.rip = rip;
            }
            uint64_t cleanFlags = cpu.rflags & ~0x100ULL;
            if (!hasPrev || cleanFlags != prevCpu.rflags)
            {
                scalarMask |= (1u << 17);
                changedScalars[scalarCount++] = cleanFlags;
                prevCpu.rflags = cleanFlags;
            }

            uint16_t xmmMask = 0;
            uint8_t changedXmms[16][16]{};
            uint8_t xmmCount = 0;
            if (captureXmm)
            {
                for (uint8_t x = 0; x < 16; ++x)
                {
                    if (!hasPrev || std::memcmp(cpu.xmm[x], prevCpu.xmm[x], 16) != 0)
                    {
                        xmmMask |= static_cast<uint16_t>(1u << x);
                        std::memcpy(changedXmms[xmmCount++], cpu.xmm[x], 16);
                        std::memcpy(prevCpu.xmm[x], cpu.xmm[x], 16);
                    }
                }
            }
            hasPrev = true;

            uint32_t recSize = static_cast<uint32_t>(
                sizeof(RecStepHeader) + opLen +
                1 + memCount * sizeof(RecMemItem) +
                4 + 2 +
                scalarCount * 8 +
                xmmCount * 16);

            uint8_t* dst = ReserveSpace(recSize);
            if (!dst) return;

            size_t p = 0;
            RecStepHeader sh{};
            sh.recType = RecTypeStep;
            sh.rowId = rowId;
            sh.rip = rip;
            sh.opLen = opLen;
            std::memcpy(dst + p, &sh, sizeof(sh));
            p += sizeof(sh);

            if (opLen > 0)
            {
                std::memcpy(dst + p, opcodes, opLen);
                p += opLen;
            }

            dst[p++] = memCount;
            if (memCount > 0)
            {
                std::memcpy(dst + p, mems, memCount * sizeof(RecMemItem));
                p += memCount * sizeof(RecMemItem);
            }

            std::memcpy(dst + p, &scalarMask, 4); p += 4;
            std::memcpy(dst + p, &xmmMask, 2); p += 2;
            if (scalarCount > 0)
            {
                std::memcpy(dst + p, changedScalars, scalarCount * 8);
                p += scalarCount * 8;
            }
            if (xmmCount > 0)
            {
                std::memcpy(dst + p, changedXmms, xmmCount * 16);
                p += xmmCount * 16;
            }

            CommitWrite(recSize);
        }

        void WriteApiCall(uint32_t rowId, uint64_t target, const AgentCpuState& cpu, bool postEntry)
        {
            uint32_t recSize = sizeof(RecApiCall);
            uint8_t* dst = ReserveSpace(recSize);
            if (!dst) return;

            uint64_t off5 = postEntry ? 0x28 : 0x20;
            uint64_t off6 = postEntry ? 0x30 : 0x28;
            uint64_t a5 = 0, a6 = 0;
            SafeReadScalar(cpu.gprs[4] + off5, 8, a5);
            SafeReadScalar(cpu.gprs[4] + off6, 8, a6);

            RecApiCall rec{};
            rec.recType = RecTypeApiCall;
            rec.rowId = rowId;
            rec.target = target;
            rec.rcx = cpu.gprs[1];
            rec.rdx = cpu.gprs[2];
            rec.r8 = cpu.gprs[8];
            rec.r9 = cpu.gprs[9];
            rec.stackArg5 = a5;
            rec.stackArg6 = a6;
            std::memcpy(dst, &rec, recSize);
            CommitWrite(recSize);
            FlushCursor();
            m_pendingFlushBytes = 0;
        }

        void WriteApiRet(uint32_t rowId, uint64_t raxRet)
        {
            uint32_t recSize = sizeof(RecApiRet);
            uint8_t* dst = ReserveSpace(recSize);
            if (!dst) return;

            RecApiRet rec{};
            rec.recType = RecTypeApiRet;
            rec.rowId = rowId;
            rec.raxRet = raxRet;
            std::memcpy(dst, &rec, recSize);
            CommitWrite(recSize);
            FlushCursor();
            m_pendingFlushBytes = 0;
        }

        void FlushCursor()
        {
            MemoryBarrier();
            InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&m_hdr->ringWritePos), static_cast<LONG64>(m_writeLocal));
        }

    private:
        uint8_t* ReserveSpace(uint32_t recSize)
        {
            // Ensure contiguous chunk before wrap; insert RecWrap sentinel at tail if needed
            if (m_writeLocal + recSize + 4 > m_cap)
            {
                WaitUntilFree(m_cap - m_writeLocal + 1);
                if (m_hdr->stopRequested) return nullptr;
                m_ring[m_writeLocal] = RecTypeWrap;
                m_writeLocal = 0;
                FlushCursor();
            }

            if (m_pendingFlushBytes >= 16384)
            {
                FlushCursor();
                m_pendingFlushBytes = 0;
            }

            WaitUntilFree(recSize + 64);
            if (m_hdr->stopRequested) return nullptr;
            return m_ring + m_writeLocal;
        }

        void CommitWrite(uint32_t recSize)
        {
            m_writeLocal += recSize;
            m_pendingFlushBytes += recSize;
            if (m_pendingFlushBytes >= 32768)
            {
                FlushCursor();
                m_pendingFlushBytes = 0;
            }
        }

        void WaitUntilFree(uint32_t needed)
        {
            for (;;)
            {
                uint32_t r = static_cast<uint32_t>(InterlockedCompareExchange64(
                    reinterpret_cast<volatile LONG64*>(&m_hdr->ringReadPos), 0, 0));
                uint32_t freeBytes = (r > m_writeLocal) ? (r - m_writeLocal) : (m_cap - (m_writeLocal - r));
                if (freeBytes > needed)
                    return;

                FlushCursor();
                if (m_hdr->stopRequested)
                    return;
                Sleep(0);
            }
        }

        AgentSharedHeader* m_hdr;
        uint8_t* m_ring;
        uint32_t m_cap;
        uint32_t m_writeLocal = 0;
        uint32_t m_pendingFlushBytes = 0;
    };

    bool ExecuteAgentLoop(AgentSharedHeader* hdr)
    {
        AgentCpuState cpu = hdr->cpu;
        AgentInitAvxState(&cpu);

        uint8_t* ringBase = reinterpret_cast<uint8_t*>(hdr) + kHeaderSize;
        RingWriter ring(hdr, ringBase);

        RwxArena arena;
        if (!arena.Init())
        {
            hdr->exitReasonCode = ExitInvalidState;
            InterlockedExchange(&hdr->agentDone, 1);
            AgentFinishAvxState();
            return false;
        }
        InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&hdr->arenaBase), reinterpret_cast<LONG64>(arena.base));
        InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&hdr->arenaSize), static_cast<LONG64>(RwxArena::kArenaBytes));

        ResolveUnwindApis();
        ResolveBlockingWaitApis();
        g_traceThreadId = GetCurrentThreadId();
        PVOID veh = AddVectoredExceptionHandler(1, AgentVectoredHandler);

        std::unordered_map<uint64_t, CompiledSlot> slotCache;
        slotCache.reserve(16384);

        AgentCpuState prevCpu{};
        bool hasPrev = false;

        uint32_t rowId = static_cast<uint32_t>(hdr->totalSteps);
        uint32_t localSteps = 0;
        uint32_t lastRecordedRowId = (rowId > 0) ? (rowId - 1) : 0;
        bool hasRecordedRow = (rowId > 0);
        uint64_t skippedApis = hdr->skippedApiCalls;
        int32_t exitReason = ExitMaxSteps;

        const bool skipAny = (hdr->skipSystemDlls != 0) || (hdr->skipNonMainModule != 0);
        const bool capXmm = (hdr->captureXmm != 0);

        for (;;)
        {
            if (InterlockedCompareExchange(&hdr->stopRequested, 0, 0) != 0)
            {
                exitReason = ExitStopRequested;
                break;
            }

            if (hdr->maxSteps > 0 && rowId >= hdr->maxSteps)
            {
                exitReason = ExitMaxSteps;
                break;
            }

            uint64_t origRip = cpu.rip;
            if ((rowId & 0xFFu) == 0)
            {
                hdr->liveRip = origRip;
                hdr->totalSteps = rowId;
            }
            if (rowId > 0 && hdr->stopAddress != 0 && origRip == hdr->stopAddress)
            {
                exitReason = ExitStopAddress;
                break;
            }

            if (rowId > 0 && IsUserBreakpoint(hdr, origRip))
            {
                exitReason = ExitUserBreakpoint;
                break;
            }

            // Native SEH / C++ EH / longjmp unwind handoff via tail-jump or trampoline
            if (localSteps > 0 && IsUnwindApi(origRip))
            {
                uint64_t retAddr = 0;
                if (SafeReadScalar(cpu.gprs[4], 8, retAddr) && retAddr >= 0x10000)
                {
                    if (hasRecordedRow)
                        ring.WriteApiCall(lastRecordedRowId, origRip, cpu, true);
                    hdr->handoffReturnIp = retAddr;
                    hdr->handoffTarget = origRip;
                    ++skippedApis;
                    exitReason = ExitHandoffUnwind;
                    break;
                }
            }

            // Native blocking wait API handoff via tail-jump into system DLL
            if (skipAny && localSteps > 0 && IsBlockingWaitCall(origRip, cpu))
            {
                uint64_t retAddr = 0;
                if (SafeReadScalar(cpu.gprs[4], 8, retAddr) && retAddr >= 0x10000 && !ShouldSkipAddress(hdr, retAddr))
                {
                    if (hasRecordedRow)
                        ring.WriteApiCall(lastRecordedRowId, origRip, cpu, true);
                    hdr->handoffReturnIp = retAddr;
                    hdr->handoffTarget = origRip;
                    hdr->handoffApiRowId = lastRecordedRowId;
                    ++skippedApis;
                    exitReason = ExitHandoffBlockingApi;
                    break;
                }
            }

            // Case B Native System-DLL Skip: jumped via jmp [iat] / push+ret directly into skipped DLL
            if (skipAny && rowId > 0 && ShouldSkipAddress(hdr, origRip))
            {
                uint64_t retAddr = 0;
                if (SafeReadScalar(cpu.gprs[4], 8, retAddr) && retAddr >= 0x10000 && !ShouldSkipAddress(hdr, retAddr))
                {
                    if (hasRecordedRow)
                        ring.WriteApiCall(lastRecordedRowId, origRip, cpu, true);

                    uint64_t savedRsp = cpu.gprs[4];
                    cpu.gprs[4] += 8; // pop origRet so CallNativeApiStub pushes a clean return frame (RSP % 16 == 8)
                    hdr->liveRip = origRip;
                    hdr->totalSteps = rowId;
                    InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&hdr->activeApiTarget), static_cast<LONG64>(origRip));
                    bool apiOk = SafeCallNativeApi(&cpu, origRip);
                    InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&hdr->activeApiTarget), 0);
                    if (!apiOk)
                    {
                        cpu.gprs[4] = savedRsp;
                        cpu.rip = origRip;
                        exitReason = ExitException;
                        break;
                    }

                    if (hasRecordedRow)
                        ring.WriteApiRet(lastRecordedRowId, cpu.gprs[0]);

                    ++skippedApis;
                    cpu.rip = retAddr;
                    continue;
                }
            }

            uint8_t opBuf[16]{};
            if (!SafeCopyCode15(origRip, opBuf))
            {
                exitReason = ExitException;
                break;
            }

            uint64_t sig = 0;
            std::memcpy(&sig, opBuf, 8);
            auto it = slotCache.find(origRip);
            if (it == slotCache.end() || it->second.opSig != sig)
            {
                if (slotCache.size() >= 131072)
                    slotCache.clear();
                CompiledSlot compiled = CompileSlot(arena, origRip, opBuf);
                it = slotCache.insert_or_assign(origRip, compiled).first;
            }

            const CompiledSlot& slot = it->second;
            const DecodedX64& d = slot.decoded;
            if (!d.valid)
            {
                exitReason = ExitUnsupportedInsn;
                break;
            }

            uint64_t nextIp = origRip + d.length;
            uint32_t thisRow = rowId;
            RecMemItem mems[2]{};
            uint8_t memCount = 0;

            // Handle Control-Flow, Special, and Normal instructions
            switch (d.flow)
            {
                case FlowKind::SyscallOrTrap:
                {
                    exitReason = ExitSyscallOrTrap;
                    goto done_loop;
                }
                case FlowKind::JmpRel:
                {
                    ring.WriteStep(thisRow, origRip, slot.opcodes, d.length, nullptr, 0, cpu, prevCpu, hasPrev, capXmm);
                    cpu.rip = static_cast<uint64_t>(static_cast<int64_t>(nextIp) + d.imm);
                    break;
                }
                case FlowKind::JccRel:
                {
                    ring.WriteStep(thisRow, origRip, slot.opcodes, d.length, nullptr, 0, cpu, prevCpu, hasPrev, capXmm);
                    cpu.rip = EvalJcc(d.jccCode, cpu.rflags)
                        ? static_cast<uint64_t>(static_cast<int64_t>(nextIp) + d.imm)
                        : nextIp;
                    break;
                }
                case FlowKind::Jrcxz:
                {
                    ring.WriteStep(thisRow, origRip, slot.opcodes, d.length, nullptr, 0, cpu, prevCpu, hasPrev, capXmm);
                    cpu.rip = (cpu.gprs[1] == 0)
                        ? static_cast<uint64_t>(static_cast<int64_t>(nextIp) + d.imm)
                        : nextIp;
                    break;
                }
                case FlowKind::Loop:
                case FlowKind::Loope:
                case FlowKind::Loopne:
                {
                    cpu.gprs[1] -= 1;
                    ring.WriteStep(thisRow, origRip, slot.opcodes, d.length, nullptr, 0, cpu, prevCpu, hasPrev, capXmm);
                    bool zf = (cpu.rflags & 0x40ULL) != 0;
                    bool cond = (d.flow == FlowKind::Loop) ? true : (d.flow == FlowKind::Loope ? zf : !zf);
                    cpu.rip = (cpu.gprs[1] != 0 && cond)
                        ? static_cast<uint64_t>(static_cast<int64_t>(nextIp) + d.imm)
                        : nextIp;
                    break;
                }
                case FlowKind::LeaRipRel:
                {
                    uint64_t absTarget = static_cast<uint64_t>(static_cast<int64_t>(nextIp) + static_cast<int64_t>(d.ripDisp32));
                    ring.WriteStep(thisRow, origRip, slot.opcodes, d.length, nullptr, 0, cpu, prevCpu, hasPrev, capXmm);
                    cpu.gprs[d.dstReg] = (d.rexValue & 8) ? absTarget : (absTarget & 0xFFFFFFFFULL);
                    cpu.rip = nextIp;
                    break;
                }
                case FlowKind::Pushfq:
                {
                    uint64_t maskedFlags = MaskBySize(cpu.rflags & ~0x100ULL, d.memSize);
                    mems[0] = { 1, d.memSize, cpu.gprs[4] - d.memSize, maskedFlags };
                    ring.WriteStep(thisRow, origRip, slot.opcodes, d.length, mems, 1, cpu, prevCpu, hasPrev, capXmm);
                    cpu.gprs[4] -= d.memSize;
                    bool writeOk = (d.memSize == 2)
                        ? SafeWriteWord(cpu.gprs[4], static_cast<uint16_t>(maskedFlags))
                        : SafeWriteQword(cpu.gprs[4], maskedFlags);
                    if (!writeOk) { exitReason = ExitException; goto done_loop; }
                    cpu.rip = nextIp;
                    break;
                }
                case FlowKind::Popfq:
                {
                    uint64_t v = 0;
                    if (!SafeReadScalar(cpu.gprs[4], d.memSize, v)) { exitReason = ExitException; goto done_loop; }
                    mems[0] = { 0, d.memSize, cpu.gprs[4], v };
                    ring.WriteStep(thisRow, origRip, slot.opcodes, d.length, mems, 1, cpu, prevCpu, hasPrev, capXmm);
                    cpu.gprs[4] += d.memSize;
                    if (d.memSize == 2)
                        cpu.rflags = (cpu.rflags & ~0xFFFFULL) | ((v & 0x7FD5ULL) | 0x202ULL);
                    else
                        cpu.rflags = (v & 0x3F7FD5ULL) | 0x202ULL;
                    cpu.rip = nextIp;
                    break;
                }
                case FlowKind::Ret:
                case FlowKind::RetImm:
                {
                    uint64_t retAddr = 0;
                    if (!SafeReadScalar(cpu.gprs[4], 8, retAddr)) { exitReason = ExitException; goto done_loop; }
                    mems[0] = { 0, 8, cpu.gprs[4], retAddr };
                    ring.WriteStep(thisRow, origRip, slot.opcodes, d.length, mems, 1, cpu, prevCpu, hasPrev, capXmm);
                    cpu.gprs[4] += 8 + (d.flow == FlowKind::RetImm ? static_cast<uint64_t>(d.imm) : 0ULL);
                    cpu.rip = retAddr;
                    break;
                }
                case FlowKind::CallRel:
                case FlowKind::CallIndirectReg:
                case FlowKind::CallIndirectMem:
                {
                    uint64_t target = 0;
                    if (d.flow == FlowKind::CallRel)
                    {
                        target = static_cast<uint64_t>(static_cast<int64_t>(nextIp) + d.imm);
                    }
                    else if (d.flow == FlowKind::CallIndirectReg)
                    {
                        target = cpu.gprs[d.dstReg];
                    }
                    else
                    {
                        uint64_t ea = EvalEffectiveAddr(d, cpu, origRip);
                        if (!SafeReadScalar(ea, 8, target)) { exitReason = ExitException; goto done_loop; }
                        mems[memCount++] = { 0, 8, ea, target };
                    }
                    mems[memCount++] = { 1, 8, cpu.gprs[4] - 8, nextIp };

                    ring.WriteStep(thisRow, origRip, slot.opcodes, d.length, mems, memCount, cpu, prevCpu, hasPrev, capXmm);

                    if (IsUnwindApi(target))
                    {
                        ring.WriteApiCall(thisRow, target, cpu, false);
                        cpu.gprs[4] -= 8;
                        if (!SafeWriteQword(cpu.gprs[4], nextIp)) { exitReason = ExitException; goto done_loop; }
                        cpu.rip = target;
                        hdr->handoffReturnIp = nextIp;
                        hdr->handoffTarget = target;
                        hdr->handoffApiRowId = thisRow;
                        ++skippedApis;
                        ++rowId;
                        exitReason = ExitHandoffUnwind;
                        goto done_loop;
                    }
                    else if (skipAny && ShouldSkipAddress(hdr, target) && IsBlockingWaitCall(target, cpu))
                    {
                        ring.WriteApiCall(thisRow, target, cpu, false);
                        cpu.gprs[4] -= 8;
                        if (!SafeWriteQword(cpu.gprs[4], nextIp)) { exitReason = ExitException; goto done_loop; }
                        cpu.rip = target;
                        hdr->handoffReturnIp = nextIp;
                        hdr->handoffTarget = target;
                        hdr->handoffApiRowId = thisRow;
                        ++skippedApis;
                        ++rowId;
                        exitReason = ExitHandoffBlockingApi;
                        goto done_loop;
                    }
                    else if (skipAny && ShouldSkipAddress(hdr, target))
                    {
                        ring.WriteApiCall(thisRow, target, cpu, false);
                        hdr->liveRip = origRip;
                        hdr->totalSteps = thisRow + 1;
                        InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&hdr->activeApiTarget), static_cast<LONG64>(target));
                        bool apiOk = SafeCallNativeApi(&cpu, target);
                        InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&hdr->activeApiTarget), 0);
                        if (!apiOk)
                        {
                            cpu.rip = target;
                            exitReason = ExitException;
                            goto done_loop;
                        }
                        ring.WriteApiRet(thisRow, cpu.gprs[0]);
                        ++skippedApis;
                        cpu.rip = nextIp;
                    }
                    else
                    {
                        cpu.gprs[4] -= 8;
                        if (!SafeWriteQword(cpu.gprs[4], nextIp)) { exitReason = ExitException; goto done_loop; }
                        cpu.rip = target;
                    }
                    break;
                }
                case FlowKind::JmpIndirectReg:
                case FlowKind::JmpIndirectMem:
                {
                    uint64_t target = 0;
                    if (d.flow == FlowKind::JmpIndirectReg)
                    {
                        target = cpu.gprs[d.dstReg];
                    }
                    else
                    {
                        uint64_t ea = EvalEffectiveAddr(d, cpu, origRip);
                        if (!SafeReadScalar(ea, 8, target)) { exitReason = ExitException; goto done_loop; }
                        mems[0] = { 0, 8, ea, target };
                        memCount = 1;
                    }
                    ring.WriteStep(thisRow, origRip, slot.opcodes, d.length, mems, memCount, cpu, prevCpu, hasPrev, capXmm);
                    cpu.rip = target;
                    break;
                }
                case FlowKind::None:
                default:
                {
                    if (!slot.rwxCode)
                    {
                        exitReason = ExitUnsupportedInsn;
                        goto done_loop;
                    }

                    uint64_t ea = 0;
                    bool hasDeferredPostWrite = false;
                    if (d.memKind != MemAccessKind::None)
                    {
                        if (d.memKind == MemAccessKind::Push)
                        {
                            ea = cpu.gprs[4] - d.memSize;
                            uint64_t known = d.hasSrcReg
                                ? MaskBySize(cpu.gprs[d.srcReg], d.memSize)
                                : (d.hasImmWrite ? MaskBySize(static_cast<uint64_t>(d.memWriteImm), d.memSize) : 0);
                            mems[0] = { 1, d.memSize, ea, known };
                            memCount = 1;
                            hasDeferredPostWrite = (!d.hasSrcReg && !d.hasImmWrite);
                        }
                        else if (d.memKind == MemAccessKind::Pop)
                        {
                            ea = cpu.gprs[4];
                            uint64_t v = 0;
                            SafeReadScalar(ea, d.memSize, v);
                            mems[0] = { 0, d.memSize, ea, v };
                            memCount = 1;
                        }
                        else
                        {
                            ea = EvalEffectiveAddr(d, cpu, origRip);
                            if (d.memKind == MemAccessKind::Read)
                            {
                                uint64_t v = 0;
                                SafeReadScalar(ea, d.memSize, v);
                                mems[0] = { 0, d.memSize, ea, v };
                                memCount = 1;
                            }
                            else if (d.memKind == MemAccessKind::Write)
                            {
                                uint64_t known = d.hasSrcReg
                                    ? MaskBySize(cpu.gprs[d.srcReg], d.memSize)
                                    : (d.hasImmWrite ? MaskBySize(static_cast<uint64_t>(d.memWriteImm), d.memSize) : 0);
                                mems[0] = { 1, d.memSize, ea, known };
                                memCount = 1;
                                hasDeferredPostWrite = (!d.hasSrcReg && !d.hasImmWrite);
                            }
                            else if (d.memKind == MemAccessKind::Rmw)
                            {
                                uint64_t v = 0;
                                SafeReadScalar(ea, d.memSize, v);
                                mems[0] = { 0, d.memSize, ea, v };
                                mems[1] = { 1, d.memSize, ea, 0 };
                                memCount = 2;
                                hasDeferredPostWrite = true;
                            }
                        }
                    }

                    // Emit pre-step record BEFORE executing, then patch post-write scalar if RMW/unknown write!
                    uint64_t savedTempRegVal = 0;
                    if (slot.tempRegIdx < 16)
                    {
                        savedTempRegVal = cpu.gprs[slot.tempRegIdx];
                        uint64_t absEa = static_cast<uint64_t>(static_cast<int64_t>(nextIp) + static_cast<int64_t>(d.ripDisp32));
                        if (d.addr32)
                            absEa &= 0xFFFFFFFFULL;
                        cpu.gprs[slot.tempRegIdx] = absEa;
                    }

                    // Capture pre-execution row state & opcodes first? Wait: TraceViewer associates row[i].Regs with BEFORE instruction i executes!
                    // IMPORTANT: WriteStep records pre-execution CPU state (just like x64dbg trace rows)!
                    if (slot.tempRegIdx < 16)
                    {
                        // Temporarily restore before recording pre-execution GPRs so tempReg isn't polluted in trace!
                        uint64_t absTarget = cpu.gprs[slot.tempRegIdx];
                        cpu.gprs[slot.tempRegIdx] = savedTempRegVal;

                        if (!hasDeferredPostWrite)
                            ring.WriteStep(thisRow, origRip, slot.opcodes, d.length, mems, memCount, cpu, prevCpu, hasPrev, capXmm);

                        cpu.gprs[slot.tempRegIdx] = absTarget;
                    }
                    else if (!hasDeferredPostWrite)
                    {
                        ring.WriteStep(thisRow, origRip, slot.opcodes, d.length, mems, memCount, cpu, prevCpu, hasPrev, capXmm);
                    }

                    // Snapshot pre-exec registers only if post-exec write needs delayed ring emission
                    AgentCpuState preExecCpu;
                    if (hasDeferredPostWrite)
                    {
                        preExecCpu = cpu;
                        if (slot.tempRegIdx < 16)
                            preExecCpu.gprs[slot.tempRegIdx] = savedTempRegVal;
                    }

                    InterlockedExchange(&g_inRelocatedSlot, 1);
                    uint32_t execOk = RunRelocatedInsn(&cpu, slot.rwxCode);
                    InterlockedExchange(&g_inRelocatedSlot, 0);

                    if (slot.tempRegIdx < 16)
                        cpu.gprs[slot.tempRegIdx] = savedTempRegVal;

                    if (!execOk)
                    {
                        if (hasDeferredPostWrite) cpu = preExecCpu;
                        cpu.rip = origRip;
                        exitReason = ExitException;
                        goto done_loop;
                    }

                    if (hasDeferredPostWrite)
                    {
                        uint64_t postVal = 0;
                        SafeReadScalar(ea, d.memSize, postVal);
                        mems[memCount - 1].value = MaskBySize(postVal, d.memSize);
                        ring.WriteStep(thisRow, origRip, slot.opcodes, d.length, mems, memCount, preExecCpu, prevCpu, hasPrev, capXmm);
                    }

                    cpu.rip = nextIp;
                    break;
                }
            }

            lastRecordedRowId = thisRow;
            hasRecordedRow = true;
            ++rowId;
            ++localSteps;
        }

    done_loop:
        if (veh)
            RemoveVectoredExceptionHandler(veh);
        g_traceThreadId = 0;

        bool detachNative = (InterlockedCompareExchange(&hdr->stopRequested, 0, 0) == 2);
        hdr->cpu = cpu;
        hdr->liveRip = cpu.rip;
        InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&hdr->arenaBase), 0);
        InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&hdr->arenaSize), 0);
        InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&hdr->activeApiTarget), 0);
        InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&hdr->totalSteps), static_cast<LONG64>(rowId));
        InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&hdr->skippedApiCalls), static_cast<LONG64>(skippedApis));
        ring.FlushCursor();
        InterlockedExchange(&hdr->exitReasonCode, exitReason);
        if (detachNative)
            g_detachCpu = cpu;
        else
            InterlockedExchange(&hdr->agentDone, 1);
        AgentFinishAvxState();
        arena.Destroy();
        return detachNative;
    }
}

extern "C" __declspec(dllexport) uint32_t AgentMain(uint64_t hostPid)
{
    wchar_t shmName[64]{};
    std::swprintf(shmName, 64, L"Local\\TraceViewerAgent_%llu", static_cast<unsigned long long>(hostPid));

    HANDLE hMap = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, shmName);
    if (!hMap)
        return 0;

    auto* hdr = static_cast<AgentSharedHeader*>(MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, kSharedMemSize));
    if (!hdr || hdr->magic != kAgentMagic)
    {
        if (hdr) UnmapViewOfFile(hdr);
        CloseHandle(hMap);
        return 0;
    }
    if (hdr->version != kAgentVersion)
    {
        InterlockedExchange(&hdr->exitReasonCode, ExitInvalidState);
        InterlockedExchange(&hdr->agentDone, 1);
        UnmapViewOfFile(hdr);
        CloseHandle(hMap);
        return 0;
    }

    bool detachNative = ExecuteAgentLoop(hdr);

    UnmapViewOfFile(hdr);
    CloseHandle(hMap);
    return detachNative ? 1u : 0u;
}

extern "C" __declspec(dllexport) void RunAgentOnLocalState(AgentSharedHeader* hdr)
{
    if (!hdr || hdr->magic != kAgentMagic)
        return;
    ExecuteAgentLoop(hdr);
}

BOOL APIENTRY DllMain(HMODULE, DWORD, LPVOID)
{
    return TRUE;
}
