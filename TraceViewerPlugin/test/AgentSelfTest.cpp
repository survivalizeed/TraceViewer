#include "../src/AgentShared.h"
#include "../src/StalkerProtocol.h"
#include "../src/X64Decoder.h"
#include <Windows.h>
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace tvagent;

namespace
{
    using RunAgentFn = void(*)(AgentSharedHeader*);

    void EmitU16(uint8_t* dst, size_t& pos, uint16_t v)
    {
        std::memcpy(dst + pos, &v, 2);
        pos += 2;
    }

    void EmitU64(uint8_t* dst, size_t& pos, uint64_t v)
    {
        std::memcpy(dst + pos, &v, 8);
        pos += 8;
    }

    bool VerifyDecoderOnTrace64(const char* path, size_t& outTested)
    {
        outTested = 0;
        std::ifstream f(path, std::ios::binary | std::ios::ate);
        if (!f)
        {
            std::printf("  [SKIP] %s not found.\n", path);
            return true;
        }
        size_t sz = static_cast<size_t>(f.tellg());
        f.seekg(0);
        std::vector<uint8_t> data(sz);
        f.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(sz));

        if (sz < 8 || std::memcmp(data.data(), "TRAC", 4) != 0)
            return false;

        int32_t hdrLen = 0;
        std::memcpy(&hdrLen, data.data() + 4, 4);
        size_t pos = 8 + static_cast<size_t>(hdrLen);

        size_t mismatches = 0;
        while (pos < sz)
        {
            if (pos + 4 > sz) break;
            uint8_t blockType = data[pos++];
            if (blockType != 0x00) break;

            uint8_t regChanges = data[pos++];
            uint8_t memAccesses = data[pos++];
            uint8_t flagsOp = data[pos++];
            bool hasTid = (flagsOp & 0x80) != 0;
            uint8_t opLen = flagsOp & 0x0F;

            if (hasTid) pos += 4;
            if (pos + opLen > sz) break;

            DecodedX64 dec = DecodeX64Instruction(data.data() + pos, opLen);
            if (!dec.valid || dec.length != opLen)
            {
                if (mismatches < 10)
                {
                    std::printf("  [DECODER MISMATCH] row=%zu expectedLen=%u decodedValid=%d decodedLen=%u bytes:",
                        outTested, opLen, dec.valid ? 1 : 0, dec.length);
                    for (uint8_t k = 0; k < opLen; ++k)
                        std::printf(" %02X", data[pos + k]);
                    std::printf("\n");
                }
                ++mismatches;
            }
            ++outTested;
            pos += opLen;

            pos += regChanges;
            pos += regChanges * size_t(8);

            if (memAccesses > 0)
            {
                if (pos + memAccesses > sz) break;
                size_t writes = 0;
                for (uint8_t m = 0; m < memAccesses; ++m)
                {
                    if ((data[pos + m] & 1) == 0)
                        ++writes;
                }
                pos += memAccesses;
                pos += memAccesses * size_t(8);
                pos += memAccesses * size_t(8);
                pos += writes * size_t(8);
            }
        }

        std::printf("  [%s] %s: %zu instructions checked, %zu mismatches.\n",
            mismatches == 0 ? "PASS" : "FAIL", path, outTested, mismatches);
        return mismatches == 0;
    }

    std::wstring GetExeDirW()
    {
        wchar_t buf[MAX_PATH]{};
        DWORD len = GetModuleFileNameW(nullptr, buf, MAX_PATH);
        std::wstring p(buf, len);
        size_t s = p.find_last_of(L"\\/");
        return (s != std::wstring::npos) ? p.substr(0, s + 1) : L"";
    }

    bool TestLiveJitAndBenchmark()
    {
        std::wstring dllPath = GetExeDirW() + L"TraceAgent64.dll";
        HMODULE hAgent = LoadLibraryW(dllPath.c_str());
        auto runFn = hAgent ? reinterpret_cast<RunAgentFn>(GetProcAddress(hAgent, "RunAgentOnLocalState")) : nullptr;
        if (!runFn)
        {
            std::printf("  [FAIL] Could not dynamically load TraceAgent64.dll for SELF-TEST 2.\n");
            return false;
        }

        uint8_t* mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        if (!mem) return false;

        uint64_t* qData = reinterpret_cast<uint64_t*>(mem + 0x800);
        qData[0] = 100ULL;
        qData[1] = reinterpret_cast<uint64_t>(&GetCurrentThreadId);
        qData[2] = reinterpret_cast<uint64_t>(&GetCurrentProcessId);

        uint8_t stub[] = {
            0x48, 0xC7, 0xC1, 0x50, 0xC3, 0x00, 0x00,             // mov rcx, 50000
            0x48, 0x31, 0xC0,                                     // xor rax, rax
            0x48, 0x01, 0xC8,                                     // add rax, rcx
            0x48, 0xFF, 0xC9,                                     // dec rcx
            0x75, 0xF8,                                           // jnz -8
            0xFF, 0x15, 0xF0, 0x07, 0x00, 0x00,                   // call [rip+0x7F0] -> 0x808
            0x49, 0x89, 0xC4,                                     // mov r12, rax
            0x48, 0x8B, 0x15, 0xDE, 0x07, 0x00, 0x00,             // mov rdx, [rip+0x7DE] -> 0x800
            0x48, 0x83, 0x05, 0xD6, 0x07, 0x00, 0x00, 0x07,       // add qword ptr [rip+0x7D6], 7 -> 0x800
            0xC5, 0xF8, 0x77,                                     // vzeroupper (regression test: must NOT eat ret!)
            0xC3                                                  // ret
        };
        std::memcpy(mem, stub, sizeof(stub));

        uint64_t doneAddr = reinterpret_cast<uint64_t>(mem + 0x100);
        mem[0x100] = 0xCC;

        auto* shmBuf = static_cast<uint8_t*>(VirtualAlloc(nullptr, kSharedMemSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        std::vector<uint8_t> targetStack(65536, 0);
        uint64_t rspInit = reinterpret_cast<uint64_t>(targetStack.data() + targetStack.size() - 64);
        rspInit &= ~15ULL;
        *reinterpret_cast<uint64_t*>(rspInit) = doneAddr;

        auto* hdr = reinterpret_cast<AgentSharedHeader*>(shmBuf);
        hdr->magic = kAgentMagic;
        hdr->version = kAgentVersion;
        hdr->sessionId = 1;
        hdr->maxSteps = 0;
        hdr->stopAddress = doneAddr;
        hdr->skipSystemDlls = 1;
        hdr->captureXmm = 0;
        hdr->ringCapacity = kRingCapacity;

        hdr->moduleCount = 0;
        const char* sysMods[] = { "kernel32.dll", "kernelbase.dll", "ntdll.dll" };
        for (const char* name : sysMods)
        {
            HMODULE hm = GetModuleHandleA(name);
            if (hm && hdr->moduleCount < kMaxModules)
            {
                auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hm);
                auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(reinterpret_cast<const uint8_t*>(hm) + dos->e_lfanew);
                AgentModuleRange mr{};
                mr.base = reinterpret_cast<uint64_t>(hm);
                mr.end = mr.base + nt->OptionalHeader.SizeOfImage;
                mr.isSystem = 1;
                hdr->modules[hdr->moduleCount++] = mr;
            }
        }
        std::sort(hdr->modules, hdr->modules + hdr->moduleCount, [](const auto& a, const auto& b) { return a.base < b.base; });

        hdr->cpu.gprs[4] = rspInit;
        hdr->cpu.rip = reinterpret_cast<uint64_t>(mem);
        hdr->cpu.rflags = 0x202;

        std::atomic<bool> stopDrain{ false };
        uint64_t drainedSteps = 0;
        uint64_t drainedApiCalls = 0;
        uint64_t drainedApiRets = 0;

        uint8_t* ring = shmBuf + kHeaderSize;
        uint32_t cap = static_cast<uint32_t>(hdr->ringCapacity);
        std::thread drainer([&]() {
            uint32_t rPos = 0;
            while (!stopDrain.load(std::memory_order_acquire) ||
                   rPos != static_cast<uint32_t>(InterlockedCompareExchange64(reinterpret_cast<volatile LONG64*>(&hdr->ringWritePos), 0, 0)))
            {
                uint32_t wPos = static_cast<uint32_t>(InterlockedCompareExchange64(
                    reinterpret_cast<volatile LONG64*>(&hdr->ringWritePos), 0, 0));
                if (rPos == wPos)
                {
                    Sleep(0);
                    continue;
                }
                while (rPos != wPos)
                {
                    uint8_t t = ring[rPos];
                    if (t == RecTypeWrap) { rPos = 0; continue; }
                    if (t == RecTypeStep)
                    {
                        RecStepHeader sh{};
                        std::memcpy(&sh, ring + rPos, sizeof(sh));
                        size_t q = rPos + sizeof(sh) + sh.opLen;
                        uint8_t mc = ring[q++];
                        q += mc * sizeof(RecMemItem);
                        uint32_t sm = 0; uint16_t xm = 0;
                        std::memcpy(&sm, ring + q, 4); q += 4;
                        std::memcpy(&xm, ring + q, 2); q += 2;
                        for (; sm; sm &= (sm - 1)) q += 8;
                        for (; xm; xm &= static_cast<uint16_t>(xm - 1)) q += 16;
                        rPos = static_cast<uint32_t>(q);
                        ++drainedSteps;
                    }
                    else if (t == RecTypeApiCall)
                    {
                        rPos += sizeof(RecApiCall);
                        ++drainedApiCalls;
                    }
                    else if (t == RecTypeApiRet)
                    {
                        rPos += sizeof(RecApiRet);
                        ++drainedApiRets;
                    }
                    else
                    {
                        break;
                    }
                    if (rPos >= cap) rPos = 0;
                }
                InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&hdr->ringReadPos), static_cast<LONG64>(rPos));
            }
        });

        LARGE_INTEGER freq{}, t0{}, t1{};
        QueryPerformanceFrequency(&freq);
        QueryPerformanceCounter(&t0);

        runFn(hdr);

        QueryPerformanceCounter(&t1);
        stopDrain.store(true, std::memory_order_release);
        drainer.join();

        double ms = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
        double kPerSec = static_cast<double>(hdr->totalSteps) / ms;

        uint64_t actualTid = GetCurrentThreadId();
        uint64_t expectedSteps = 2 + 50000ULL * 3 + 6;

        bool ok =
            hdr->exitReasonCode == ExitStopAddress &&
            hdr->totalSteps == expectedSteps &&
            drainedSteps == expectedSteps &&
            drainedApiCalls == 1 &&
            drainedApiRets == 1 &&
            hdr->skippedApiCalls == 1 &&
            hdr->cpu.gprs[12] == actualTid &&
            hdr->cpu.gprs[2] == 100ULL &&
            qData[0] == 107ULL &&
            hdr->cpu.gprs[4] == rspInit + 8 &&
            hdr->cpu.rip == doneAddr;

        std::printf("  [%s] Live JIT Execution: %llu steps in %.2f ms (%.1f k steps/s = %.2f M/s), SkippedAPIs=%llu (TID=%llu, Global=100->%llu), ExitReason=%d\n",
            ok ? "PASS" : "FAIL",
            static_cast<unsigned long long>(hdr->totalSteps),
            ms,
            kPerSec,
            kPerSec / 1000.0,
            static_cast<unsigned long long>(hdr->skippedApiCalls),
            static_cast<unsigned long long>(hdr->cpu.gprs[12]),
            static_cast<unsigned long long>(qData[0]),
            hdr->exitReasonCode);

        VirtualFree(shmBuf, 0, MEM_RELEASE);
        VirtualFree(mem, 0, MEM_RELEASE);

        if (!ok)
            return false;

        // Verify full 256-bit YMM0 preservation across step round-trips + TEB LastError preservation
        if (IsProcessorFeaturePresent(PF_AVX_INSTRUCTIONS_AVAILABLE))
        {
            uint8_t* avxMem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
            auto* avxShm = static_cast<uint8_t*>(VirtualAlloc(nullptr, kSharedMemSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
            std::vector<uint8_t> avxStack(65536, 0);
            if (!avxMem || !avxShm) return false;

            uint64_t* aData = reinterpret_cast<uint64_t*>(avxMem + 0x800);
            aData[0] = reinterpret_cast<uint64_t>(&GetLastError);
            for (int b = 0; b < 32; ++b)
            {
                avxMem[0x840 + b] = static_cast<uint8_t>(0xA0 + b);
                avxMem[0x860 + b] = 0;
            }

            uint8_t avxStub[] = {
                0xC5, 0xFE, 0x6F, 0x05, 0x38, 0x08, 0x00, 0x00, // vmovdqu ymm0, [rip+0x838] -> 0x840 (nextIp=8)
                0x90,                                           // nop (forces C++ round-trip!)
                0xC5, 0xFE, 0x7F, 0x05, 0x4F, 0x08, 0x00, 0x00, // vmovdqu [rip+0x84F], ymm0 -> 0x860 (nextIp=17)
                0xFF, 0x15, 0xE9, 0x07, 0x00, 0x00,             // call [rip+0x7E9] -> &GetLastError (nextIp=23)
                0x48, 0x89, 0xC3,                               // mov rbx, rax
                0xC5, 0xF8, 0x77,                               // vzeroupper
                0xC3                                            // ret
            };
            std::memcpy(avxMem, avxStub, sizeof(avxStub));
            uint64_t avxDone = reinterpret_cast<uint64_t>(avxMem + 0x100);
            avxMem[0x100] = 0xCC;

            uint64_t aRsp = (reinterpret_cast<uint64_t>(avxStack.data() + avxStack.size() - 64)) & ~15ULL;
            *reinterpret_cast<uint64_t*>(aRsp) = avxDone;

            auto* aHdr = reinterpret_cast<AgentSharedHeader*>(avxShm);
            aHdr->magic = kAgentMagic;
            aHdr->version = kAgentVersion;
            aHdr->sessionId = 2;
            aHdr->stopAddress = avxDone;
            aHdr->skipSystemDlls = 1;
            aHdr->ringCapacity = kRingCapacity;
            aHdr->moduleCount = 0;
            for (const char* name : sysMods)
            {
                HMODULE hm = GetModuleHandleA(name);
                if (hm && aHdr->moduleCount < kMaxModules)
                {
                    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hm);
                    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(reinterpret_cast<const uint8_t*>(hm) + dos->e_lfanew);
                    aHdr->modules[aHdr->moduleCount++] = {
                        reinterpret_cast<uint64_t>(hm),
                        reinterpret_cast<uint64_t>(hm) + nt->OptionalHeader.SizeOfImage,
                        1
                    };
                }
            }
            std::sort(aHdr->modules, aHdr->modules + aHdr->moduleCount, [](const auto& a, const auto& b) { return a.base < b.base; });
            aHdr->cpu.gprs[4] = aRsp;
            aHdr->cpu.rip = reinterpret_cast<uint64_t>(avxMem);
            aHdr->cpu.rflags = 0x202;

            SetLastError(0x1337BEEFu);
            runFn(aHdr);

            bool ymmMatch = (std::memcmp(avxMem + 0x840, avxMem + 0x860, 32) == 0);
            bool gleMatch = (aHdr->cpu.gprs[3] == 0x1337BEEFULL);
            ok = ymmMatch && gleMatch && (aHdr->exitReasonCode == ExitStopAddress);
            std::printf("  [%s] AVX2 256-bit YMM + TEB LastError preservation (ymmMatch=%d, gle=0x%llX).\n",
                ok ? "PASS" : "FAIL", ymmMatch ? 1 : 0, static_cast<unsigned long long>(aHdr->cpu.gprs[3]));

            VirtualFree(avxShm, 0, MEM_RELEASE);
            VirtualFree(avxMem, 0, MEM_RELEASE);
        }

        if (!ok)
            return false;

        // Verify SafeCopyCode15 across a 4 KB page boundary followed by PAGE_NOACCESS (no fault / clean ret at +0xFFF!)
        {
            uint8_t* pagePair = static_cast<uint8_t*>(VirtualAlloc(nullptr, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
            auto* pbShm = static_cast<uint8_t*>(VirtualAlloc(nullptr, kSharedMemSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
            std::vector<uint8_t> pbStack(65536, 0);
            if (!pagePair || !pbShm) return false;

            DWORD oldProt = 0;
            VirtualProtect(pagePair + 4096, 4096, PAGE_NOACCESS, &oldProt);

            // Place a 3-byte instruction + 1-byte ret right at the very end of page 0 (+0xFFC..+0xFFF)
            pagePair[0xFFC] = 0x48; // xor rax, rax (48 31 C0)
            pagePair[0xFFD] = 0x31;
            pagePair[0xFFE] = 0xC0;
            pagePair[0xFFF] = 0xC3; // ret at last byte before PAGE_NOACCESS!

            uint64_t pbDone = reinterpret_cast<uint64_t>(pagePair + 0x100);
            pagePair[0x100] = 0xCC;

            uint64_t pRsp = (reinterpret_cast<uint64_t>(pbStack.data() + pbStack.size() - 64)) & ~15ULL;
            *reinterpret_cast<uint64_t*>(pRsp) = pbDone;

            auto* pHdr = reinterpret_cast<AgentSharedHeader*>(pbShm);
            pHdr->magic = kAgentMagic;
            pHdr->version = kAgentVersion;
            pHdr->sessionId = 3;
            pHdr->stopAddress = pbDone;
            pHdr->skipSystemDlls = 1;
            pHdr->ringCapacity = kRingCapacity;
            pHdr->cpu.gprs[0] = 0xDEADBEEFULL;
            pHdr->cpu.gprs[4] = pRsp;
            pHdr->cpu.rip = reinterpret_cast<uint64_t>(pagePair + 0xFFC);
            pHdr->cpu.rflags = 0x202;

            runFn(pHdr);

            ok = (pHdr->exitReasonCode == ExitStopAddress) &&
                 (pHdr->totalSteps == 2) &&
                 (pHdr->cpu.gprs[0] == 0) &&
                 (pHdr->cpu.rip == pbDone);
            std::printf("  [%s] 4 KB page-boundary code fetch before PAGE_NOACCESS (steps=%llu, exit=%ld).\n",
                ok ? "PASS" : "FAIL",
                static_cast<unsigned long long>(pHdr->totalSteps),
                pHdr->exitReasonCode);

            VirtualFree(pbShm, 0, MEM_RELEASE);
            VirtualFree(pagePair, 0, MEM_RELEASE);
        }

        return ok;
    }

    int RunChildProcessWorkload()
    {
        uint8_t* mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        if (!mem) return 10;

        // Data area at mem + 0x800:
        //   qData[0] = 100 (updated to 107 by traced workload)
        //   qData[1] = &GetCurrentThreadId
        //   qData[2] = output RAX (loop sum = 20,000,100,000)
        //   qData[3] = output RDX (read before add = 100)
        //   qData[4] = output R12 (GetCurrentThreadId return value)
        //   qData[5] = stopAddress (mem + 0x200)
        uint64_t* qData = reinterpret_cast<uint64_t*>(mem + 0x800);
        qData[0] = 100ULL;
        qData[1] = reinterpret_cast<uint64_t>(&GetCurrentThreadId);
        qData[2] = 0;
        qData[3] = 0;
        qData[4] = 0;
        uint64_t doneAddr = reinterpret_cast<uint64_t>(mem + 0x200);
        qData[5] = doneAddr;

        // Entry wrapper at mem + 0x000:
        //   0x000: 53 55 41 54 41 55  push rbx, rbp, r12, r13 (6B -> 0x006)
        //   0x006: 49 BF <doneAddr>   mov r15, doneAddr        (10B -> 0x010)
        //   0x010: CC                 int 3                    (1B -> 0x011 = workload start)
        // Traced workload starting at mem + 0x011:
        //   0x011: 9C                       pushfq                    (1B) -> 0x012
        //   0x012: 41 5D                    pop r13                   (2B) -> 0x014
        //   0x014: 41 55                    push r13                  (2B) -> 0x016
        //   0x016: 9D                       popfq                     (1B) -> 0x017
        //   0x017: 48 C7 C1 40 0D 03 00     mov rcx, 200000           (7B) -> 0x01E
        //   0x01E: 48 31 C0                 xor rax, rax              (3B) -> 0x021
        //   0x021: 48 01 C8                 add rax, rcx              (3B) -> 0x024
        //   0x024: 48 FF C9                 dec rcx                   (3B) -> 0x027
        //   0x027: 75 F8                    jnz -8                    (2B) -> 0x029
        //   0x029: 48 89 05 E0 07 00 00     mov [0x810], rax          (disp = 0x810 - 0x030 = 0x7E0) -> 0x030
        //   0x030: FF 15 D2 07 00 00        call [0x808]              (disp = 0x808 - 0x036 = 0x7D2) -> 0x036
        //   0x036: 49 89 C4                 mov r12, rax              (3B) -> 0x039
        //   0x039: 48 8B 15 C0 07 00 00     mov rdx, [0x800]          (disp = 0x800 - 0x040 = 0x7C0) -> 0x040
        //   0x040: 48 83 05 B8 07 00 00 07  add qword ptr [0x800], 7  (disp = 0x800 - 0x048 = 0x7B8) -> 0x048
        //   0x048: 4C 89 25 D1 07 00 00     mov [0x820], r12          (disp = 0x820 - 0x04F = 0x7D1) -> 0x04F
        //   0x04F: 48 89 15 C2 07 00 00     mov [0x818], rdx          (disp = 0x818 - 0x056 = 0x7C2) -> 0x056
        //   0x200: (doneAddr) restore R13, R12, RBP, RBX + ret
        size_t p = 0;
        mem[p++] = 0x53; // push rbx
        mem[p++] = 0x55; // push rbp
        mem[p++] = 0x41; mem[p++] = 0x54; // push r12
        mem[p++] = 0x41; mem[p++] = 0x55; // push r13
        mem[p++] = 0x49; mem[p++] = 0xBF; EmitU64(mem, p, doneAddr); // mov r15, doneAddr
        mem[p++] = 0xCC; // int 3 -> next IP is 0x11!

        uint8_t work[] = {
            0x9C,                                                 // pushfq
            0x41, 0x5D,                                           // pop r13
            0x41, 0x55,                                           // push r13
            0x9D,                                                 // popfq
            0x48, 0xC7, 0xC1, 0x40, 0x0D, 0x03, 0x00,             // mov rcx, 200000
            0x48, 0x31, 0xC0,                                     // xor rax, rax
            0x48, 0x01, 0xC8,                                     // add rax, rcx
            0x48, 0xFF, 0xC9,                                     // dec rcx
            0x75, 0xF8,                                           // jnz -8
            0x48, 0x89, 0x05, 0xE0, 0x07, 0x00, 0x00,             // mov [0x810], rax
            0xFF, 0x15, 0xD2, 0x07, 0x00, 0x00,                   // call [0x808]
            0x49, 0x89, 0xC4,                                     // mov r12, rax
            0x48, 0x8B, 0x15, 0xC0, 0x07, 0x00, 0x00,             // mov rdx, [0x800]
            0x48, 0x83, 0x05, 0xB8, 0x07, 0x00, 0x00, 0x07,       // add qword ptr [0x800], 7
            0x4C, 0x89, 0x25, 0xD1, 0x07, 0x00, 0x00,             // mov [0x820], r12
            0x48, 0x89, 0x15, 0xC2, 0x07, 0x00, 0x00,             // mov [0x818], rdx
        };
        std::memcpy(mem + p, work, sizeof(work));
        p += sizeof(work);

        // Jump straight to doneAddr (mem + 0x200)
        int32_t jmpOff = static_cast<int32_t>(0x200 - (p + 5));
        mem[p++] = 0xE9;
        std::memcpy(mem + p, &jmpOff, 4);

        // Epilogue at mem + 0x200 (doneAddr)
        size_t q = 0x200;
        mem[q++] = 0x41; mem[q++] = 0x5D; // pop r13
        mem[q++] = 0x41; mem[q++] = 0x5C; // pop r12
        mem[q++] = 0x5D; // pop rbp
        mem[q++] = 0x5B; // pop rbx
        mem[q++] = 0xC3; // ret

        using EntryFn = void(*)();
        reinterpret_cast<EntryFn>(mem)();

        uint64_t actualTid = GetCurrentThreadId();
        uint64_t expectedSum = 20000100000ULL;
        int code = 0;
        if (qData[2] != expectedSum) code = 11;
        else if (qData[3] != 100ULL) code = 12;
        else if (qData[0] != 107ULL) code = 13;
        else if (qData[4] != actualTid) code = 14;

        VirtualFree(mem, 0, MEM_RELEASE);
        return code;
    }

    bool RunUntilBreakpoint(HANDLE hProc, HANDLE hThread, DWORD targetTid, uint64_t expectedAddr, bool checkExpectedAddr)
    {
        DEBUG_EVENT ev{};
        while (WaitForDebugEvent(&ev, 10000))
        {
            DWORD contStatus = DBG_CONTINUE;
            bool stoppedHere = false;

            if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT)
            {
                DWORD exCode = ev.u.Exception.ExceptionRecord.ExceptionCode;
                if (exCode == EXCEPTION_BREAKPOINT || exCode == EXCEPTION_SINGLE_STEP)
                {
                    if (ev.dwThreadId == targetTid)
                    {
                        uint64_t excAddr = reinterpret_cast<uint64_t>(ev.u.Exception.ExceptionRecord.ExceptionAddress);
                        if (!checkExpectedAddr || excAddr == expectedAddr)
                            return true;
                    }
                    contStatus = DBG_CONTINUE;
                }
                else
                {
                    // Pass non-BP exceptions to child VEH (AgentVectoredHandler) if first-chance
                    contStatus = DBG_EXCEPTION_NOT_HANDLED;
                }
            }
            else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT)
            {
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                return false;
            }
            else if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && ev.u.CreateProcessInfo.hFile)
            {
                CloseHandle(ev.u.CreateProcessInfo.hFile);
            }
            else if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile)
            {
                CloseHandle(ev.u.LoadDll.hFile);
            }

            if (stoppedHere) return true;
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, contStatus);
            (void)hProc;
            (void)hThread;
        }
        return false;
    }

    bool TestCrossProcessDebuggerInjection()
    {
        wchar_t exePath[MAX_PATH]{};
        GetModuleFileNameW(nullptr, exePath, MAX_PATH);
        std::wstring dllPath = GetExeDirW() + L"TraceAgent64.dll";

        HMODULE hAgentRef = LoadLibraryExW(dllPath.c_str(), nullptr, DONT_RESOLVE_DLL_REFERENCES);
        if (!hAgentRef) return false;
        FARPROC pEntry = GetProcAddress(hAgentRef, "AgentEntry");
        FARPROC pDone  = GetProcAddress(hAgentRef, "AgentDoneTrap");
        if (!pEntry || !pDone) { FreeLibrary(hAgentRef); return false; }
        uintptr_t rvaEntry = reinterpret_cast<uintptr_t>(pEntry) - reinterpret_cast<uintptr_t>(hAgentRef);
        uintptr_t rvaDone  = reinterpret_cast<uintptr_t>(pDone) - reinterpret_cast<uintptr_t>(hAgentRef);
        FreeLibrary(hAgentRef);

        std::wstring cmdLine = L"\"" + std::wstring(exePath) + L"\" --child";
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(exePath, cmdLine.data(), nullptr, nullptr, FALSE, DEBUG_ONLY_THIS_PROCESS, nullptr, nullptr, &si, &pi))
        {
            std::printf("  [FAIL] CreateProcessW(--child) failed (err=%u).\n", GetLastError());
            return false;
        }

        // Wait past loader initial system breakpoint, then hit workload's explicit int 3
        uint64_t workloadRip = 0;
        uint64_t stopAddress = 0;
        CONTEXT origCtx{};
        origCtx.ContextFlags = CONTEXT_ALL;

        DEBUG_EVENT ev{};
        bool seenLoaderBp = false;
        bool reachedStart = false;
        while (WaitForDebugEvent(&ev, 10000))
        {
            DWORD cont = DBG_CONTINUE;
            if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT)
            {
                if (ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT)
                {
                    if (!seenLoaderBp)
                    {
                        seenLoaderBp = true;
                    }
                    else if (ev.dwThreadId == pi.dwThreadId)
                    {
                        GetThreadContext(pi.hThread, &origCtx);
                        workloadRip = origCtx.Rip; // byte right after 0xCC = start of work[]!
                        stopAddress = origCtx.R15; // child stored doneAddr into R15
                        reachedStart = true;
                        break;
                    }
                }
                else
                {
                    cont = DBG_EXCEPTION_NOT_HANDLED;
                }
            }
            else if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && ev.u.CreateProcessInfo.hFile)
            {
                CloseHandle(ev.u.CreateProcessInfo.hFile);
            }
            else if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile)
            {
                CloseHandle(ev.u.LoadDll.hFile);
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
        }

        if (!reachedStart)
        {
            std::printf("  [FAIL] Child did not reach workload start marker.\n");
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return false;
        }

        // 1. Run exact LoadLibraryW bootstrap machine code via VirtualAllocEx + CC BP
        HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
        uint64_t pLoadLibW = reinterpret_cast<uint64_t>(GetProcAddress(hK32, "LoadLibraryW"));

        LPVOID remoteBlockMem = VirtualAllocEx(pi.hProcess, nullptr, 131072, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        uint64_t remoteBlock = reinterpret_cast<uint64_t>(remoteBlockMem);
        uint64_t outHModAddr = remoteBlock + 0x0100ULL;
        uint64_t dllPathAddr = remoteBlock + 0x0200ULL;
        uint64_t stackTop    = remoteBlock + 0x1FF00ULL;

        SIZE_T wr = 0;
        uint64_t zeroQ = 0;
        WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(outHModAddr), &zeroQ, 8, &wr);
        WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(dllPathAddr), dllPath.c_str(), (dllPath.size() + 1) * sizeof(wchar_t), &wr);

        uint8_t stub[64]{};
        size_t sp = 0;
        EmitU16(stub, sp, 0xBC48); EmitU64(stub, sp, stackTop);
        stub[sp++] = 0x48; stub[sp++] = 0x83; stub[sp++] = 0xEC; stub[sp++] = 0x20;
        EmitU16(stub, sp, 0xB948); EmitU64(stub, sp, dllPathAddr);
        EmitU16(stub, sp, 0xB848); EmitU64(stub, sp, pLoadLibW);
        stub[sp++] = 0xFF; stub[sp++] = 0xD0;
        EmitU16(stub, sp, 0xBA48); EmitU64(stub, sp, outHModAddr);
        stub[sp++] = 0x48; stub[sp++] = 0x89; stub[sp++] = 0x02;
        uint64_t trapAddr = remoteBlock + sp;
        stub[sp++] = 0xCC; // int 3 breakpoint for test debugger
        stub[sp++] = 0xEB; stub[sp++] = 0xFE;
        WriteProcessMemory(pi.hProcess, remoteBlockMem, stub, sp, &wr);
        FlushInstructionCache(pi.hProcess, remoteBlockMem, sp);

        CONTEXT runCtx = origCtx;
        runCtx.Rip = remoteBlock;
        runCtx.EFlags &= ~0x100u;
        SetThreadContext(pi.hThread, &runCtx);
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);

        if (!RunUntilBreakpoint(pi.hProcess, pi.hThread, pi.dwThreadId, trapAddr, true))
        {
            std::printf("  [FAIL] Child did not hit LoadLibraryW bootstrap trap.\n");
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return false;
        }

        uint64_t remoteBase = 0;
        SIZE_T rd = 0;
        ReadProcessMemory(pi.hProcess, reinterpret_cast<LPCVOID>(outHModAddr), &remoteBase, 8, &rd);
        VirtualFreeEx(pi.hProcess, remoteBlockMem, 0, MEM_RELEASE);

        if (remoteBase == 0)
        {
            std::printf("  [FAIL] Remote LoadLibraryW(TraceAgent64.dll) returned 0!\n");
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return false;
        }

        // 2. Map shared memory, write origCtx state + system modules, set INT3 at AgentDoneTrap
        wchar_t shmName[64]{};
        std::swprintf(shmName, 64, L"Local\\TraceViewerAgent_%u", GetCurrentProcessId());
        HANDLE hShm = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, kSharedMemSize, shmName);
        auto* hdr = static_cast<AgentSharedHeader*>(MapViewOfFile(hShm, FILE_MAP_ALL_ACCESS, 0, 0, kSharedMemSize));
        std::memset(hdr, 0, kHeaderSize);

        hdr->magic = kAgentMagic;
        hdr->version = kAgentVersion;
        hdr->sessionId = 99;
        hdr->maxSteps = 0;
        hdr->stopAddress = stopAddress;
        hdr->skipSystemDlls = 1;
        hdr->captureXmm = 0;
        hdr->ringCapacity = kRingCapacity;

        const char* sysMods[] = { "kernel32.dll", "kernelbase.dll", "ntdll.dll" };
        for (const char* name : sysMods)
        {
            HMODULE hm = GetModuleHandleA(name);
            if (hm && hdr->moduleCount < kMaxModules)
            {
                auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hm);
                auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(reinterpret_cast<const uint8_t*>(hm) + dos->e_lfanew);
                AgentModuleRange mr{};
                mr.base = reinterpret_cast<uint64_t>(hm);
                mr.end = mr.base + nt->OptionalHeader.SizeOfImage;
                mr.isSystem = 1;
                hdr->modules[hdr->moduleCount++] = mr;
            }
        }
        std::sort(hdr->modules, hdr->modules + hdr->moduleCount, [](const auto& a, const auto& b) { return a.base < b.base; });

        hdr->cpu.gprs[0]  = origCtx.Rax; hdr->cpu.gprs[1]  = origCtx.Rcx; hdr->cpu.gprs[2]  = origCtx.Rdx; hdr->cpu.gprs[3]  = origCtx.Rbx;
        hdr->cpu.gprs[4]  = origCtx.Rsp; hdr->cpu.gprs[5]  = origCtx.Rbp; hdr->cpu.gprs[6]  = origCtx.Rsi; hdr->cpu.gprs[7]  = origCtx.Rdi;
        hdr->cpu.gprs[8]  = origCtx.R8;  hdr->cpu.gprs[9]  = origCtx.R9;  hdr->cpu.gprs[10] = origCtx.R10; hdr->cpu.gprs[11] = origCtx.R11;
        hdr->cpu.gprs[12] = origCtx.R12; hdr->cpu.gprs[13] = origCtx.R13; hdr->cpu.gprs[14] = origCtx.R14; hdr->cpu.gprs[15] = origCtx.R15;
        hdr->cpu.rip = workloadRip;
        hdr->cpu.rflags = origCtx.EFlags & ~0x100ULL;
        std::memcpy(hdr->cpu.xmm, &origCtx.Xmm0, 16 * 16);

        uint64_t remoteEntry = remoteBase + rvaEntry;
        uint64_t remoteDoneTrap = remoteBase + rvaDone;
        uint8_t origDoneByte = 0, cc = 0xCC;
        ReadProcessMemory(pi.hProcess, reinterpret_cast<LPCVOID>(remoteDoneTrap), &origDoneByte, 1, &rd);
        WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(remoteDoneTrap), &cc, 1, &wr);
        FlushInstructionCache(pi.hProcess, reinterpret_cast<LPCVOID>(remoteDoneTrap), 1);

        // Concurrent drainer thread across process boundary!
        std::atomic<bool> stopDrain{ false };
        uint64_t drainedSteps = 0;
        uint8_t* ring = reinterpret_cast<uint8_t*>(hdr) + kHeaderSize;
        uint32_t cap = static_cast<uint32_t>(hdr->ringCapacity);
        std::thread drainer([&]() {
            uint32_t rPos = 0;
            while (!stopDrain.load(std::memory_order_acquire) ||
                   rPos != static_cast<uint32_t>(InterlockedCompareExchange64(reinterpret_cast<volatile LONG64*>(&hdr->ringWritePos), 0, 0)))
            {
                uint32_t wPos = static_cast<uint32_t>(InterlockedCompareExchange64(
                    reinterpret_cast<volatile LONG64*>(&hdr->ringWritePos), 0, 0));
                if (rPos == wPos) { Sleep(0); continue; }
                while (rPos != wPos)
                {
                    uint8_t t = ring[rPos];
                    if (t == RecTypeWrap) { rPos = 0; continue; }
                    if (t == RecTypeStep)
                    {
                        RecStepHeader sh{};
                        std::memcpy(&sh, ring + rPos, sizeof(sh));
                        size_t q = rPos + sizeof(sh) + sh.opLen;
                        uint8_t mc = ring[q++];
                        q += mc * sizeof(RecMemItem);
                        uint32_t sm = 0; uint16_t xm = 0;
                        std::memcpy(&sm, ring + q, 4); q += 4;
                        std::memcpy(&xm, ring + q, 2); q += 2;
                        for (; sm; sm &= (sm - 1)) q += 8;
                        for (; xm; xm &= static_cast<uint16_t>(xm - 1)) q += 16;
                        rPos = static_cast<uint32_t>(q);
                        ++drainedSteps;
                    }
                    else if (t == RecTypeApiCall) rPos += sizeof(RecApiCall);
                    else if (t == RecTypeApiRet) rPos += sizeof(RecApiRet);
                    else break;
                    if (rPos >= cap) rPos = 0;
                }
                InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&hdr->ringReadPos), static_cast<LONG64>(rPos));
            }
        });

        LARGE_INTEGER freq{}, t0{}, t1{};
        QueryPerformanceFrequency(&freq);
        QueryPerformanceCounter(&t0);

        CONTEXT agentCtx = origCtx;
        agentCtx.Rip = remoteEntry;
        agentCtx.Rcx = static_cast<DWORD64>(GetCurrentProcessId());
        agentCtx.EFlags &= ~0x100u;
        SetThreadContext(pi.hThread, &agentCtx);
        ContinueDebugEvent(pi.dwProcessId, pi.dwThreadId, DBG_CONTINUE);

        bool hitDone = RunUntilBreakpoint(pi.hProcess, pi.hThread, pi.dwThreadId, remoteDoneTrap, true);
        QueryPerformanceCounter(&t1);

        // Restore orig byte at AgentDoneTrap & restore child CPU state from hdr->cpu
        WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(remoteDoneTrap), &origDoneByte, 1, &wr);
        FlushInstructionCache(pi.hProcess, reinterpret_cast<LPCVOID>(remoteDoneTrap), 1);

        stopDrain.store(true, std::memory_order_release);
        drainer.join();

        CONTEXT finalCtx = origCtx;
        finalCtx.Rax = hdr->cpu.gprs[0]; finalCtx.Rcx = hdr->cpu.gprs[1]; finalCtx.Rdx = hdr->cpu.gprs[2]; finalCtx.Rbx = hdr->cpu.gprs[3];
        finalCtx.Rsp = hdr->cpu.gprs[4]; finalCtx.Rbp = hdr->cpu.gprs[5]; finalCtx.Rsi = hdr->cpu.gprs[6]; finalCtx.Rdi = hdr->cpu.gprs[7];
        finalCtx.R8  = hdr->cpu.gprs[8]; finalCtx.R9  = hdr->cpu.gprs[9]; finalCtx.R10 = hdr->cpu.gprs[10]; finalCtx.R11 = hdr->cpu.gprs[11];
        finalCtx.R12 = hdr->cpu.gprs[12]; finalCtx.R13 = hdr->cpu.gprs[13]; finalCtx.R14 = hdr->cpu.gprs[14]; finalCtx.R15 = hdr->cpu.gprs[15];
        finalCtx.Rip = hdr->cpu.rip;
        finalCtx.EFlags = static_cast<DWORD>(hdr->cpu.rflags & ~0x100ULL);
        std::memcpy(&finalCtx.Xmm0, hdr->cpu.xmm, 16 * 16);
        SetThreadContext(pi.hThread, &finalCtx);
        ContinueDebugEvent(pi.dwProcessId, pi.dwThreadId, DBG_CONTINUE);

        // Drain final debug events cleanly until child exits!
        DWORD exitCode = 999;
        while (WaitForDebugEvent(&ev, 10000))
        {
            if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT)
            {
                exitCode = ev.u.ExitProcess.dwExitCode;
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                break;
            }
            if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile)
                CloseHandle(ev.u.LoadDll.hFile);
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
        }
        WaitForSingleObject(pi.hProcess, 3000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        double ms = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
        double rowsPerSec = static_cast<double>(hdr->totalSteps) * 1000.0 / (std::max)(0.01, ms);
        uint64_t expectedSteps = 4 + 2 + 200000ULL * 3 + 7 + 1; // pushfq..popfq(4) + mov,xor(2) + 200k*3 + mov..jmp(7+1)

        bool ok = hitDone &&
                  hdr->agentDone == 1 &&
                  hdr->exitReasonCode == ExitStopAddress &&
                  hdr->totalSteps == expectedSteps &&
                  drainedSteps == expectedSteps &&
                  hdr->skippedApiCalls >= 1 &&
                  exitCode == 0 &&
                  rowsPerSec > 2'000'000.0;

        std::printf("  [%s] Cross-Process Bootstrap+JIT: %llu steps in %.2f ms (%.2f M steps/s), SkippedAPIs=%llu, ChildExit=%u\n",
            ok ? "PASS" : "FAIL",
            static_cast<unsigned long long>(hdr->totalSteps),
            ms,
            rowsPerSec / 1'000'000.0,
            static_cast<unsigned long long>(hdr->skippedApiCalls),
            exitCode);

        UnmapViewOfFile(hdr);
        CloseHandle(hShm);
        return ok;
    }

    __declspec(noinline) int ExcInner(std::mutex& m, int iter)
    {
        std::lock_guard<std::mutex> lk(m);
        if ((iter & 1) == 0)
            throw std::runtime_error("jit_exc_test");
        return 10;
    }

    __declspec(noinline) int ExcTracedRegion()
    {
        std::mutex m;
        int sum = 0;
        for (int i = 0; i < 6; ++i)
        {
            try
            {
                sum += ExcInner(m, i);
            }
            catch (const std::exception&)
            {
                // Verify mutex was unlocked by RAII unwind by relocking cleanly!
                std::lock_guard<std::mutex> lk2(m);
                sum += 1;
            }
        }
        return sum; // expected: 3*10 + 3*1 = 33
    }

    int RunChildExceptionWorkload()
    {
        int (*volatile fn)() = &ExcTracedRegion;
        __debugbreak(); // parent sets stopAddress=[RSP] after stepping into ExcTracedRegion or sets BP at fn
        int res = fn();
        return (res == 33) ? 0 : 77;
    }

    bool TestCrossProcessCppExceptionHandoff()
    {
        wchar_t exePath[MAX_PATH]{};
        GetModuleFileNameW(nullptr, exePath, MAX_PATH);
        std::wstring dllPath = GetExeDirW() + L"TraceAgent64.dll";

        HMODULE hAgentRef = LoadLibraryExW(dllPath.c_str(), nullptr, DONT_RESOLVE_DLL_REFERENCES);
        if (!hAgentRef) return false;
        uintptr_t rvaEntry = reinterpret_cast<uintptr_t>(GetProcAddress(hAgentRef, "AgentEntry")) - reinterpret_cast<uintptr_t>(hAgentRef);
        uintptr_t rvaDone  = reinterpret_cast<uintptr_t>(GetProcAddress(hAgentRef, "AgentDoneTrap")) - reinterpret_cast<uintptr_t>(hAgentRef);
        FreeLibrary(hAgentRef);

        uint64_t rvaFn = reinterpret_cast<uint64_t>(&ExcTracedRegion) - reinterpret_cast<uint64_t>(GetModuleHandleW(nullptr));
        std::wstring cmdLine = L"\"" + std::wstring(exePath) + L"\" --child-exc";
        STARTUPINFOW si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(exePath, cmdLine.data(), nullptr, nullptr, FALSE, DEBUG_ONLY_THIS_PROCESS, nullptr, nullptr, &si, &pi))
            return false;

        uint64_t imageBase = 0, fnAddr = 0;
        uint8_t origFnB = 0, cc = 0xCC;
        bool fnBpArmed = false, atFn = false;
        DEBUG_EVENT ev{};
        while (WaitForDebugEvent(&ev, 10000))
        {
            DWORD cont = DBG_CONTINUE;
            if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT)
            {
                imageBase = reinterpret_cast<uint64_t>(ev.u.CreateProcessInfo.lpBaseOfImage);
                fnAddr = imageBase + rvaFn;
                if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
            }
            else if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT)
            {
                if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
            }
            else if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT)
            {
                uint64_t addr = reinterpret_cast<uint64_t>(ev.u.Exception.ExceptionRecord.ExceptionAddress);
                if (ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT)
                {
                    if (!fnBpArmed)
                    {
                        SIZE_T n;
                        ReadProcessMemory(pi.hProcess, reinterpret_cast<LPCVOID>(fnAddr), &origFnB, 1, &n);
                        WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(fnAddr), &cc, 1, &n);
                        FlushInstructionCache(pi.hProcess, reinterpret_cast<LPCVOID>(fnAddr), 1);
                        fnBpArmed = true;
                    }
                    else if (addr == fnAddr)
                    {
                        SIZE_T n;
                        WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(fnAddr), &origFnB, 1, &n);
                        FlushInstructionCache(pi.hProcess, reinterpret_cast<LPCVOID>(fnAddr), 1);
                        atFn = true;
                        break;
                    }
                }
                else cont = DBG_EXCEPTION_NOT_HANDLED;
            }
            else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) break;
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
        }
        if (!atFn) { TerminateProcess(pi.hProcess, 1); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); return false; }

        CONTEXT origCtx{}; origCtx.ContextFlags = CONTEXT_ALL;
        GetThreadContext(pi.hThread, &origCtx);
        origCtx.Rip = fnAddr;
        uint64_t stopAddr = 0; SIZE_T rd = 0;
        ReadProcessMemory(pi.hProcess, reinterpret_cast<LPCVOID>(origCtx.Rsp), &stopAddr, 8, &rd);

        HMODULE hLocalK32 = GetModuleHandleW(L"kernel32.dll");
        uint64_t pLoadLibW = reinterpret_cast<uint64_t>(GetProcAddress(hLocalK32, "LoadLibraryW"));
        LPVOID remoteBlkMem = VirtualAllocEx(pi.hProcess, nullptr, 131072, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        uint64_t remoteBlk = reinterpret_cast<uint64_t>(remoteBlkMem);
        uint64_t outH = remoteBlk + 0x100, pathA = remoteBlk + 0x200, stk = remoteBlk + 0x1FF00;
        SIZE_T wr = 0; uint64_t z = 0;
        WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(outH), &z, 8, &wr);
        WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(pathA), dllPath.c_str(), (dllPath.size() + 1) * sizeof(wchar_t), &wr);
        uint8_t stub[64]{}; size_t sp = 0;
        EmitU16(stub, sp, 0xBC48); EmitU64(stub, sp, stk);
        stub[sp++] = 0x48; stub[sp++] = 0x83; stub[sp++] = 0xEC; stub[sp++] = 0x20;
        EmitU16(stub, sp, 0xB948); EmitU64(stub, sp, pathA);
        EmitU16(stub, sp, 0xB848); EmitU64(stub, sp, pLoadLibW);
        stub[sp++] = 0xFF; stub[sp++] = 0xD0;
        EmitU16(stub, sp, 0xBA48); EmitU64(stub, sp, outH);
        stub[sp++] = 0x48; stub[sp++] = 0x89; stub[sp++] = 0x02;
        uint64_t trapA = remoteBlk + sp;
        stub[sp++] = 0xCC; stub[sp++] = 0xEB; stub[sp++] = 0xFE;
        WriteProcessMemory(pi.hProcess, remoteBlkMem, stub, sp, &wr);
        FlushInstructionCache(pi.hProcess, remoteBlkMem, sp);
        CONTEXT rctx = origCtx; rctx.Rip = remoteBlk; rctx.EFlags &= ~0x100u;
        SetThreadContext(pi.hThread, &rctx);
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
        if (!RunUntilBreakpoint(pi.hProcess, pi.hThread, pi.dwThreadId, trapA, true))
        {
            TerminateProcess(pi.hProcess, 1); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); return false;
        }
        uint64_t remoteBase = 0;
        ReadProcessMemory(pi.hProcess, reinterpret_cast<LPCVOID>(outH), &remoteBase, 8, &rd);
        VirtualFreeEx(pi.hProcess, remoteBlkMem, 0, MEM_RELEASE);

        wchar_t shmName[64]{}; std::swprintf(shmName, 64, L"Local\\TraceViewerAgent_%u", GetCurrentProcessId());
        HANDLE hShm = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, kSharedMemSize, shmName);
        auto* hdr = static_cast<AgentSharedHeader*>(MapViewOfFile(hShm, FILE_MAP_ALL_ACCESS, 0, 0, kSharedMemSize));
        std::memset(hdr, 0, kHeaderSize);
        hdr->magic = kAgentMagic; hdr->version = kAgentVersion; hdr->sessionId = 4;
        hdr->stopAddress = stopAddr; hdr->skipSystemDlls = 1; hdr->ringCapacity = kRingCapacity;
        const char* sysMods[] = { "kernel32.dll", "kernelbase.dll", "ntdll.dll", "vcruntime140.dll", "ucrtbase.dll" };
        for (const char* name : sysMods)
        {
            HMODULE hm = GetModuleHandleA(name);
            if (hm && hdr->moduleCount < kMaxModules)
            {
                auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hm);
                auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(reinterpret_cast<const uint8_t*>(hm) + dos->e_lfanew);
                hdr->modules[hdr->moduleCount++] = { reinterpret_cast<uint64_t>(hm), reinterpret_cast<uint64_t>(hm) + nt->OptionalHeader.SizeOfImage, 1 };
            }
        }
        std::sort(hdr->modules, hdr->modules + hdr->moduleCount, [](const auto& a, const auto& b) { return a.base < b.base; });
        hdr->cpu.gprs[0]=origCtx.Rax; hdr->cpu.gprs[1]=origCtx.Rcx; hdr->cpu.gprs[2]=origCtx.Rdx; hdr->cpu.gprs[3]=origCtx.Rbx;
        hdr->cpu.gprs[4]=origCtx.Rsp; hdr->cpu.gprs[5]=origCtx.Rbp; hdr->cpu.gprs[6]=origCtx.Rsi; hdr->cpu.gprs[7]=origCtx.Rdi;
        hdr->cpu.gprs[8]=origCtx.R8;  hdr->cpu.gprs[9]=origCtx.R9;  hdr->cpu.gprs[10]=origCtx.R10; hdr->cpu.gprs[11]=origCtx.R11;
        hdr->cpu.gprs[12]=origCtx.R12; hdr->cpu.gprs[13]=origCtx.R13; hdr->cpu.gprs[14]=origCtx.R14; hdr->cpu.gprs[15]=origCtx.R15;
        hdr->cpu.rip = fnAddr; hdr->cpu.rflags = origCtx.EFlags & ~0x100ULL;
        std::memcpy(hdr->cpu.xmm, &origCtx.Xmm0, 256);

        uint64_t remoteEntry = remoteBase + rvaEntry, remoteDone = remoteBase + rvaDone;
        uint8_t origDoneB = 0;
        ReadProcessMemory(pi.hProcess, reinterpret_cast<LPCVOID>(remoteDone), &origDoneB, 1, &rd);
        WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(remoteDone), &cc, 1, &wr);
        FlushInstructionCache(pi.hProcess, reinterpret_cast<LPCVOID>(remoteDone), 1);

        std::atomic<bool> stopD{ false };
        uint64_t drainedSteps = 0;
        uint8_t* ring = reinterpret_cast<uint8_t*>(hdr) + kHeaderSize;
        uint32_t cap = static_cast<uint32_t>(hdr->ringCapacity);
        std::thread drainer([&]() {
            uint32_t r = 0;
            auto wp = [&]() { return static_cast<uint32_t>(InterlockedCompareExchange64(reinterpret_cast<volatile LONG64*>(&hdr->ringWritePos), 0, 0)); };
            while (!stopD.load() || r != wp())
            {
                uint32_t w = wp();
                if (r == w) { Sleep(0); continue; }
                while (r != w)
                {
                    uint8_t t = ring[r];
                    if (t == RecTypeWrap) { r = 0; continue; }
                    if (t == RecTypeStep)
                    {
                        RecStepHeader sh{}; std::memcpy(&sh, ring + r, sizeof(sh));
                        size_t q = r + sizeof(sh) + sh.opLen;
                        uint8_t mc = ring[q++]; q += mc * sizeof(RecMemItem);
                        uint32_t sm; uint16_t xm;
                        std::memcpy(&sm, ring + q, 4); q += 4; std::memcpy(&xm, ring + q, 2); q += 2;
                        for (; sm; sm &= sm - 1) q += 8;
                        for (; xm; xm &= static_cast<uint16_t>(xm - 1)) q += 16;
                        r = static_cast<uint32_t>(q); ++drainedSteps;
                    }
                    else if (t == RecTypeApiCall) r += sizeof(RecApiCall);
                    else if (t == RecTypeApiRet) r += sizeof(RecApiRet);
                    else break;
                    if (r >= cap) r = 0;
                }
                InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&hdr->ringReadPos), r);
            }
        });

        uint64_t rtlRestoreAddr = reinterpret_cast<uint64_t>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlRestoreContext"));
        uint32_t handoffs = 0;
        uint64_t bpRestore = 0, bpResume = 0;
        uint8_t obRestore = 0, obResume = 0;

        CONTEXT actx = origCtx; actx.Rip = remoteEntry; actx.Rcx = GetCurrentProcessId(); actx.EFlags &= ~0x100u;
        SetThreadContext(pi.hThread, &actx);
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);

        bool doneOk = false;
        while (WaitForDebugEvent(&ev, 10000))
        {
            if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) break;
            if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) { if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile); ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE); continue; }
            if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT)
            {
                auto& er = ev.u.Exception.ExceptionRecord;
                uint64_t addr = reinterpret_cast<uint64_t>(er.ExceptionAddress);
                if (er.ExceptionCode == EXCEPTION_BREAKPOINT && addr == remoteDone)
                {
                    if (hdr->exitReasonCode == ExitHandoffUnwind)
                    {
                        ++handoffs;
                        CONTEXT uc = origCtx;
                        uc.Rax=hdr->cpu.gprs[0]; uc.Rcx=hdr->cpu.gprs[1]; uc.Rdx=hdr->cpu.gprs[2]; uc.Rbx=hdr->cpu.gprs[3];
                        uc.Rsp=hdr->cpu.gprs[4]; uc.Rbp=hdr->cpu.gprs[5]; uc.Rsi=hdr->cpu.gprs[6]; uc.Rdi=hdr->cpu.gprs[7];
                        uc.R8=hdr->cpu.gprs[8];  uc.R9=hdr->cpu.gprs[9];  uc.R10=hdr->cpu.gprs[10]; uc.R11=hdr->cpu.gprs[11];
                        uc.R12=hdr->cpu.gprs[12]; uc.R13=hdr->cpu.gprs[13]; uc.R14=hdr->cpu.gprs[14]; uc.R15=hdr->cpu.gprs[15];
                        uc.Rip=hdr->cpu.rip; uc.EFlags=static_cast<DWORD>(hdr->cpu.rflags & ~0x100ULL);
                        std::memcpy(&uc.Xmm0, hdr->cpu.xmm, 256);
                        SetThreadContext(pi.hThread, &uc);
                        ReadProcessMemory(pi.hProcess, reinterpret_cast<LPCVOID>(rtlRestoreAddr), &obRestore, 1, &rd);
                        WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(rtlRestoreAddr), &cc, 1, &wr);
                        FlushInstructionCache(pi.hProcess, reinterpret_cast<LPCVOID>(rtlRestoreAddr), 1);
                        bpRestore = rtlRestoreAddr;
                        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                        continue;
                    }
                    doneOk = true;
                    break;
                }
                if (er.ExceptionCode == EXCEPTION_BREAKPOINT && addr == bpRestore)
                {
                    CONTEXT hc{}; hc.ContextFlags = CONTEXT_ALL; GetThreadContext(pi.hThread, &hc);
                    uint64_t resumeRip = 0;
                    ReadProcessMemory(pi.hProcess, reinterpret_cast<LPCVOID>(hc.Rcx + offsetof(CONTEXT, Rip)), &resumeRip, 8, &rd);
                    WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(bpRestore), &obRestore, 1, &wr);
                    FlushInstructionCache(pi.hProcess, reinterpret_cast<LPCVOID>(bpRestore), 1);
                    bpRestore = 0;
                    ReadProcessMemory(pi.hProcess, reinterpret_cast<LPCVOID>(resumeRip), &obResume, 1, &rd);
                    WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(resumeRip), &cc, 1, &wr);
                    FlushInstructionCache(pi.hProcess, reinterpret_cast<LPCVOID>(resumeRip), 1);
                    bpResume = resumeRip;
                    hc.Rip = addr; SetThreadContext(pi.hThread, &hc);
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                    continue;
                }
                if (er.ExceptionCode == EXCEPTION_BREAKPOINT && addr == bpResume)
                {
                    WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(bpResume), &obResume, 1, &wr);
                    FlushInstructionCache(pi.hProcess, reinterpret_cast<LPCVOID>(bpResume), 1);
                    CONTEXT hc{}; hc.ContextFlags = CONTEXT_ALL; GetThreadContext(pi.hThread, &hc);
                    hc.Rip = bpResume;
                    bpResume = 0;
                    hdr->cpu.gprs[0]=hc.Rax; hdr->cpu.gprs[1]=hc.Rcx; hdr->cpu.gprs[2]=hc.Rdx; hdr->cpu.gprs[3]=hc.Rbx;
                    hdr->cpu.gprs[4]=hc.Rsp; hdr->cpu.gprs[5]=hc.Rbp; hdr->cpu.gprs[6]=hc.Rsi; hdr->cpu.gprs[7]=hc.Rdi;
                    hdr->cpu.gprs[8]=hc.R8;  hdr->cpu.gprs[9]=hc.R9;  hdr->cpu.gprs[10]=hc.R10; hdr->cpu.gprs[11]=hc.R11;
                    hdr->cpu.gprs[12]=hc.R12; hdr->cpu.gprs[13]=hc.R13; hdr->cpu.gprs[14]=hc.R14; hdr->cpu.gprs[15]=hc.R15;
                    hdr->cpu.rip = hc.Rip; hdr->cpu.rflags = hc.EFlags & ~0x100ULL;
                    std::memcpy(hdr->cpu.xmm, &hc.Xmm0, 256);
                    hdr->exitReasonCode = 0; hdr->agentDone = 0;
                    CONTEXT re = hc; re.Rip = remoteEntry; re.Rcx = GetCurrentProcessId(); re.EFlags &= ~0x100u;
                    SetThreadContext(pi.hThread, &re);
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                    continue;
                }
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_EXCEPTION_NOT_HANDLED);
                continue;
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
        }

        stopD = true; drainer.join();
        WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(remoteDone), &origDoneB, 1, &wr);
        FlushInstructionCache(pi.hProcess, reinterpret_cast<LPCVOID>(remoteDone), 1);

        CONTEXT finalCtx = origCtx;
        finalCtx.Rax=hdr->cpu.gprs[0]; finalCtx.Rcx=hdr->cpu.gprs[1]; finalCtx.Rdx=hdr->cpu.gprs[2]; finalCtx.Rbx=hdr->cpu.gprs[3];
        finalCtx.Rsp=hdr->cpu.gprs[4]; finalCtx.Rbp=hdr->cpu.gprs[5]; finalCtx.Rsi=hdr->cpu.gprs[6]; finalCtx.Rdi=hdr->cpu.gprs[7];
        finalCtx.R8=hdr->cpu.gprs[8];  finalCtx.R9=hdr->cpu.gprs[9];  finalCtx.R10=hdr->cpu.gprs[10]; finalCtx.R11=hdr->cpu.gprs[11];
        finalCtx.R12=hdr->cpu.gprs[12]; finalCtx.R13=hdr->cpu.gprs[13]; finalCtx.R14=hdr->cpu.gprs[14]; finalCtx.R15=hdr->cpu.gprs[15];
        finalCtx.Rip=hdr->cpu.rip; finalCtx.EFlags=static_cast<DWORD>(hdr->cpu.rflags & ~0x100ULL);
        std::memcpy(&finalCtx.Xmm0, hdr->cpu.xmm, 256);
        SetThreadContext(pi.hThread, &finalCtx);
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);

        DWORD exitCode = 999;
        while (WaitForDebugEvent(&ev, 10000))
        {
            if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT)
            {
                exitCode = ev.u.ExitProcess.dwExitCode;
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                break;
            }
            if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
        }
        WaitForSingleObject(pi.hProcess, 3000);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);

        bool ok = doneOk && hdr->agentDone == 1 && hdr->exitReasonCode == ExitStopAddress &&
                  handoffs == 3 && hdr->totalSteps > 100 && drainedSteps == hdr->totalSteps && exitCode == 0;
        std::printf("  [%s] C++ throw/catch + RAII mutex unwind handoff: handoffs=%u, steps=%llu, ChildExit=%u\n",
            ok ? "PASS" : "FAIL", handoffs, static_cast<unsigned long long>(hdr->totalSteps), exitCode);

        UnmapViewOfFile(hdr); CloseHandle(hShm);
        return ok;
    }

    struct WaitChildState
    {
        CRITICAL_SECTION cs{};
        CONDITION_VARIABLE workerCv{};
        CONDITION_VARIABLE mainCv{};
        bool workerReady = false;
        bool go = false;
        bool done = false;
        bool workerCaughtExc = false;
    };

    __declspec(noinline) int WaitTracedRegion(WaitChildState* st)
    {
        EnterCriticalSection(&st->cs);
        st->go = true;
        LeaveCriticalSection(&st->cs);
        WakeConditionVariable(&st->workerCv);

        EnterCriticalSection(&st->cs);
        while (!st->done)
            SleepConditionVariableCS(&st->mainCv, &st->cs, INFINITE);
        LeaveCriticalSection(&st->cs);

        // Execute measurable post-wake instructions inside JIT after re-entry
        volatile int acc = 0;
        for (int i = 0; i < 64; ++i)
            acc += (i * 3) + 1;
        return 0x1234 + (acc & 0);
    }

    int RunChildBlockingWaitWorkload()
    {
        WaitChildState st{};
        InitializeCriticalSection(&st.cs);
        InitializeConditionVariable(&st.workerCv);
        InitializeConditionVariable(&st.mainCv);

        std::thread worker([&]() {
            EnterCriticalSection(&st.cs);
            st.workerReady = true;
            WakeConditionVariable(&st.mainCv);
            while (!st.go)
                SleepConditionVariableCS(&st.workerCv, &st.cs, INFINITE);
            LeaveCriticalSection(&st.cs);

            Sleep(40);
            try
            {
                throw std::runtime_error("worker_exc");
            }
            catch (const std::exception&)
            {
                st.workerCaughtExc = true;
            }

            EnterCriticalSection(&st.cs);
            st.done = true;
            LeaveCriticalSection(&st.cs);
            WakeConditionVariable(&st.mainCv);
        });

        EnterCriticalSection(&st.cs);
        while (!st.workerReady)
            SleepConditionVariableCS(&st.mainCv, &st.cs, INFINITE);
        LeaveCriticalSection(&st.cs);

        int (*volatile fn)(WaitChildState*) = &WaitTracedRegion;
        int res = fn(&st);
        worker.join();
        DeleteCriticalSection(&st.cs);
        return (res == 0x1234 && st.workerCaughtExc) ? 0 : 88;
    }

    bool TestCrossProcessBlockingWaitHandoff()
    {
        wchar_t exePath[MAX_PATH]{};
        GetModuleFileNameW(nullptr, exePath, MAX_PATH);
        std::wstring dllPath = GetExeDirW() + L"TraceAgent64.dll";

        HMODULE hAgentRef = LoadLibraryExW(dllPath.c_str(), nullptr, DONT_RESOLVE_DLL_REFERENCES);
        if (!hAgentRef) return false;
        uintptr_t rvaEntry = reinterpret_cast<uintptr_t>(GetProcAddress(hAgentRef, "AgentEntry")) - reinterpret_cast<uintptr_t>(hAgentRef);
        uintptr_t rvaDone  = reinterpret_cast<uintptr_t>(GetProcAddress(hAgentRef, "AgentDoneTrap")) - reinterpret_cast<uintptr_t>(hAgentRef);
        FreeLibrary(hAgentRef);

        uint64_t rvaFn = reinterpret_cast<uint64_t>(&WaitTracedRegion) - reinterpret_cast<uint64_t>(GetModuleHandleW(nullptr));
        std::wstring cmdLine = L"\"" + std::wstring(exePath) + L"\" --child-wait";
        STARTUPINFOW si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(exePath, cmdLine.data(), nullptr, nullptr, FALSE, DEBUG_ONLY_THIS_PROCESS, nullptr, nullptr, &si, &pi))
            return false;

        uint64_t imageBase = 0, fnAddr = 0;
        uint8_t origFnB = 0, cc = 0xCC;
        bool fnBpArmed = false, atFn = false;
        DEBUG_EVENT ev{};
        while (WaitForDebugEvent(&ev, 10000))
        {
            DWORD cont = DBG_CONTINUE;
            if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT)
            {
                imageBase = reinterpret_cast<uint64_t>(ev.u.CreateProcessInfo.lpBaseOfImage);
                fnAddr = imageBase + rvaFn;
                if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
            }
            else if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT)
            {
                if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
            }
            else if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT)
            {
                uint64_t addr = reinterpret_cast<uint64_t>(ev.u.Exception.ExceptionRecord.ExceptionAddress);
                if (ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT)
                {
                    if (!fnBpArmed)
                    {
                        SIZE_T n;
                        ReadProcessMemory(pi.hProcess, reinterpret_cast<LPCVOID>(fnAddr), &origFnB, 1, &n);
                        WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(fnAddr), &cc, 1, &n);
                        FlushInstructionCache(pi.hProcess, reinterpret_cast<LPCVOID>(fnAddr), 1);
                        fnBpArmed = true;
                    }
                    else if (ev.dwThreadId == pi.dwThreadId && addr == fnAddr)
                    {
                        SIZE_T n;
                        WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(fnAddr), &origFnB, 1, &n);
                        FlushInstructionCache(pi.hProcess, reinterpret_cast<LPCVOID>(fnAddr), 1);
                        atFn = true;
                        break;
                    }
                }
                else cont = DBG_EXCEPTION_NOT_HANDLED;
            }
            else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) break;
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
        }
        if (!atFn) { TerminateProcess(pi.hProcess, 1); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); return false; }

        CONTEXT origCtx{}; origCtx.ContextFlags = CONTEXT_ALL;
        GetThreadContext(pi.hThread, &origCtx);
        origCtx.Rip = fnAddr;
        uint64_t stopAddr = 0; SIZE_T rd = 0;
        ReadProcessMemory(pi.hProcess, reinterpret_cast<LPCVOID>(origCtx.Rsp), &stopAddr, 8, &rd);

        HMODULE hLocalK32 = GetModuleHandleW(L"kernel32.dll");
        uint64_t pLoadLibW = reinterpret_cast<uint64_t>(GetProcAddress(hLocalK32, "LoadLibraryW"));
        LPVOID remoteBlkMem = VirtualAllocEx(pi.hProcess, nullptr, 131072, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        uint64_t remoteBlk = reinterpret_cast<uint64_t>(remoteBlkMem);
        uint64_t outH = remoteBlk + 0x200, pathA = remoteBlk + 0x300, stk = remoteBlk + 0x1FF00;
        SIZE_T wr = 0; uint64_t z = 0;
        WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(outH), &z, 8, &wr);
        WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(pathA), dllPath.c_str(), (dllPath.size() + 1) * sizeof(wchar_t), &wr);
        uint8_t stub[64]{}; size_t sp = 0;
        EmitU16(stub, sp, 0xBC48); EmitU64(stub, sp, stk);
        stub[sp++] = 0x48; stub[sp++] = 0x83; stub[sp++] = 0xEC; stub[sp++] = 0x20;
        EmitU16(stub, sp, 0xB948); EmitU64(stub, sp, pathA);
        EmitU16(stub, sp, 0xB848); EmitU64(stub, sp, pLoadLibW);
        stub[sp++] = 0xFF; stub[sp++] = 0xD0;
        EmitU16(stub, sp, 0xBA48); EmitU64(stub, sp, outH);
        stub[sp++] = 0x48; stub[sp++] = 0x89; stub[sp++] = 0x02;
        uint64_t trapA = remoteBlk + sp;
        stub[sp++] = 0xCC; stub[sp++] = 0xEB; stub[sp++] = 0xFE;
        WriteProcessMemory(pi.hProcess, remoteBlkMem, stub, sp, &wr);
        FlushInstructionCache(pi.hProcess, remoteBlkMem, sp);
        CONTEXT rctx = origCtx; rctx.Rip = remoteBlk; rctx.EFlags &= ~0x100u;
        SetThreadContext(pi.hThread, &rctx);
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
        if (!RunUntilBreakpoint(pi.hProcess, pi.hThread, pi.dwThreadId, trapA, true))
        {
            TerminateProcess(pi.hProcess, 1); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); return false;
        }
        uint64_t remoteBase = 0;
        ReadProcessMemory(pi.hProcess, reinterpret_cast<LPCVOID>(outH), &remoteBase, 8, &rd);
        VirtualFreeEx(pi.hProcess, remoteBlkMem, 0, MEM_RELEASE);

        wchar_t shmName[64]{}; std::swprintf(shmName, 64, L"Local\\TraceViewerAgent_%u", GetCurrentProcessId());
        HANDLE hShm = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, kSharedMemSize, shmName);
        auto* hdr = static_cast<AgentSharedHeader*>(MapViewOfFile(hShm, FILE_MAP_ALL_ACCESS, 0, 0, kSharedMemSize));
        std::memset(hdr, 0, kHeaderSize);
        hdr->magic = kAgentMagic; hdr->version = kAgentVersion; hdr->sessionId = 5;
        hdr->stopAddress = stopAddr; hdr->skipSystemDlls = 1; hdr->ringCapacity = kRingCapacity;
        const char* sysMods[] = { "kernel32.dll", "kernelbase.dll", "ntdll.dll", "vcruntime140.dll", "ucrtbase.dll" };
        for (const char* name : sysMods)
        {
            HMODULE hm = GetModuleHandleA(name);
            if (hm && hdr->moduleCount < kMaxModules)
            {
                auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hm);
                auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(reinterpret_cast<const uint8_t*>(hm) + dos->e_lfanew);
                hdr->modules[hdr->moduleCount++] = { reinterpret_cast<uint64_t>(hm), reinterpret_cast<uint64_t>(hm) + nt->OptionalHeader.SizeOfImage, 1 };
            }
        }
        std::sort(hdr->modules, hdr->modules + hdr->moduleCount, [](const auto& a, const auto& b) { return a.base < b.base; });
        hdr->cpu.gprs[0]=origCtx.Rax; hdr->cpu.gprs[1]=origCtx.Rcx; hdr->cpu.gprs[2]=origCtx.Rdx; hdr->cpu.gprs[3]=origCtx.Rbx;
        hdr->cpu.gprs[4]=origCtx.Rsp; hdr->cpu.gprs[5]=origCtx.Rbp; hdr->cpu.gprs[6]=origCtx.Rsi; hdr->cpu.gprs[7]=origCtx.Rdi;
        hdr->cpu.gprs[8]=origCtx.R8;  hdr->cpu.gprs[9]=origCtx.R9;  hdr->cpu.gprs[10]=origCtx.R10; hdr->cpu.gprs[11]=origCtx.R11;
        hdr->cpu.gprs[12]=origCtx.R12; hdr->cpu.gprs[13]=origCtx.R13; hdr->cpu.gprs[14]=origCtx.R14; hdr->cpu.gprs[15]=origCtx.R15;
        hdr->cpu.rip = fnAddr; hdr->cpu.rflags = origCtx.EFlags & ~0x100ULL;
        std::memcpy(hdr->cpu.xmm, &origCtx.Xmm0, 256);

        uint64_t remoteEntry = remoteBase + rvaEntry, remoteDone = remoteBase + rvaDone;
        uint8_t origDoneB = 0;
        ReadProcessMemory(pi.hProcess, reinterpret_cast<LPCVOID>(remoteDone), &origDoneB, 1, &rd);
        WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(remoteDone), &cc, 1, &wr);
        FlushInstructionCache(pi.hProcess, reinterpret_cast<LPCVOID>(remoteDone), 1);

        std::atomic<bool> stopD{ false };
        uint64_t drainedSteps = 0;
        uint8_t* ring = reinterpret_cast<uint8_t*>(hdr) + kHeaderSize;
        uint32_t cap = static_cast<uint32_t>(hdr->ringCapacity);
        std::thread drainer([&]() {
            uint32_t r = 0;
            auto wp = [&]() { return static_cast<uint32_t>(InterlockedCompareExchange64(reinterpret_cast<volatile LONG64*>(&hdr->ringWritePos), 0, 0)); };
            while (!stopD.load() || r != wp())
            {
                uint32_t w = wp();
                if (r == w) { Sleep(0); continue; }
                while (r != w)
                {
                    uint8_t t = ring[r];
                    if (t == RecTypeWrap) { r = 0; continue; }
                    if (t == RecTypeStep)
                    {
                        RecStepHeader sh{}; std::memcpy(&sh, ring + r, sizeof(sh));
                        size_t q = r + sizeof(sh) + sh.opLen;
                        uint8_t mc = ring[q++]; q += mc * sizeof(RecMemItem);
                        uint32_t sm; uint16_t xm;
                        std::memcpy(&sm, ring + q, 4); q += 4; std::memcpy(&xm, ring + q, 2); q += 2;
                        for (; sm; sm &= sm - 1) q += 8;
                        for (; xm; xm &= static_cast<uint16_t>(xm - 1)) q += 16;
                        r = static_cast<uint32_t>(q); ++drainedSteps;
                    }
                    else if (t == RecTypeApiCall) r += sizeof(RecApiCall);
                    else if (t == RecTypeApiRet) r += sizeof(RecApiRet);
                    else break;
                    if (r >= cap) r = 0;
                }
                InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&hdr->ringReadPos), r);
            }
        });

        uint32_t blockingHandoffs = 0;
        uint32_t workerExceptionsPassed = 0;
        uint64_t preHandoffSteps = 0;
        uint64_t bpWaitRet = 0;
        uint8_t obWaitRet = 0;

        CONTEXT actx = origCtx; actx.Rip = remoteEntry; actx.Rcx = GetCurrentProcessId(); actx.EFlags &= ~0x100u;
        SetThreadContext(pi.hThread, &actx);
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);

        bool doneOk = false;
        while (WaitForDebugEvent(&ev, 10000))
        {
            if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) break;
            if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT)
            {
                if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                continue;
            }
            if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT)
            {
                auto& er = ev.u.Exception.ExceptionRecord;
                uint64_t addr = reinterpret_cast<uint64_t>(er.ExceptionAddress);
                if (ev.dwThreadId == pi.dwThreadId && er.ExceptionCode == EXCEPTION_BREAKPOINT && addr == remoteDone)
                {
                    if (hdr->exitReasonCode == ExitHandoffBlockingApi)
                    {
                        ++blockingHandoffs;
                        preHandoffSteps = hdr->totalSteps;
                        CONTEXT uc = origCtx;
                        uc.Rax=hdr->cpu.gprs[0]; uc.Rcx=hdr->cpu.gprs[1]; uc.Rdx=hdr->cpu.gprs[2]; uc.Rbx=hdr->cpu.gprs[3];
                        uc.Rsp=hdr->cpu.gprs[4]; uc.Rbp=hdr->cpu.gprs[5]; uc.Rsi=hdr->cpu.gprs[6]; uc.Rdi=hdr->cpu.gprs[7];
                        uc.R8=hdr->cpu.gprs[8];  uc.R9=hdr->cpu.gprs[9];  uc.R10=hdr->cpu.gprs[10]; uc.R11=hdr->cpu.gprs[11];
                        uc.R12=hdr->cpu.gprs[12]; uc.R13=hdr->cpu.gprs[13]; uc.R14=hdr->cpu.gprs[14]; uc.R15=hdr->cpu.gprs[15];
                        uc.Rip=hdr->cpu.rip; uc.EFlags=static_cast<DWORD>(hdr->cpu.rflags & ~0x100ULL);
                        std::memcpy(&uc.Xmm0, hdr->cpu.xmm, 256);
                        SetThreadContext(pi.hThread, &uc);

                        bpWaitRet = hdr->handoffReturnIp;
                        ReadProcessMemory(pi.hProcess, reinterpret_cast<LPCVOID>(bpWaitRet), &obWaitRet, 1, &rd);
                        WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(bpWaitRet), &cc, 1, &wr);
                        FlushInstructionCache(pi.hProcess, reinterpret_cast<LPCVOID>(bpWaitRet), 1);
                        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                        continue;
                    }
                    doneOk = true;
                    break;
                }
                if (bpWaitRet != 0 && ev.dwThreadId == pi.dwThreadId && er.ExceptionCode == EXCEPTION_BREAKPOINT && addr == bpWaitRet)
                {
                    WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(bpWaitRet), &obWaitRet, 1, &wr);
                    FlushInstructionCache(pi.hProcess, reinterpret_cast<LPCVOID>(bpWaitRet), 1);
                    CONTEXT hc{}; hc.ContextFlags = CONTEXT_ALL; GetThreadContext(pi.hThread, &hc);
                    hc.Rip = bpWaitRet;
                    bpWaitRet = 0;
                    hdr->cpu.gprs[0]=hc.Rax; hdr->cpu.gprs[1]=hc.Rcx; hdr->cpu.gprs[2]=hc.Rdx; hdr->cpu.gprs[3]=hc.Rbx;
                    hdr->cpu.gprs[4]=hc.Rsp; hdr->cpu.gprs[5]=hc.Rbp; hdr->cpu.gprs[6]=hc.Rsi; hdr->cpu.gprs[7]=hc.Rdi;
                    hdr->cpu.gprs[8]=hc.R8;  hdr->cpu.gprs[9]=hc.R9;  hdr->cpu.gprs[10]=hc.R10; hdr->cpu.gprs[11]=hc.R11;
                    hdr->cpu.gprs[12]=hc.R12; hdr->cpu.gprs[13]=hc.R13; hdr->cpu.gprs[14]=hc.R14; hdr->cpu.gprs[15]=hc.R15;
                    hdr->cpu.rip = hc.Rip; hdr->cpu.rflags = hc.EFlags & ~0x100ULL;
                    std::memcpy(hdr->cpu.xmm, &hc.Xmm0, 256);
                    hdr->handoffReturnIp = 0; hdr->handoffTarget = 0; hdr->handoffApiRowId = 0;
                    hdr->exitReasonCode = 0; hdr->agentDone = 0;
                    CONTEXT re = hc; re.Rip = remoteEntry; re.Rcx = GetCurrentProcessId(); re.EFlags &= ~0x100u;
                    SetThreadContext(pi.hThread, &re);
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                    continue;
                }
                if (ev.dwThreadId != pi.dwThreadId &&
                    er.ExceptionCode != EXCEPTION_BREAKPOINT &&
                    er.ExceptionCode != EXCEPTION_SINGLE_STEP)
                {
                    ++workerExceptionsPassed;
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_EXCEPTION_NOT_HANDLED);
                    continue;
                }
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId,
                    (er.ExceptionCode == EXCEPTION_BREAKPOINT || er.ExceptionCode == EXCEPTION_SINGLE_STEP)
                        ? DBG_CONTINUE
                        : DBG_EXCEPTION_NOT_HANDLED);
                continue;
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
        }

        stopD = true; drainer.join();
        WriteProcessMemory(pi.hProcess, reinterpret_cast<LPVOID>(remoteDone), &origDoneB, 1, &wr);
        FlushInstructionCache(pi.hProcess, reinterpret_cast<LPCVOID>(remoteDone), 1);

        CONTEXT finalCtx = origCtx;
        finalCtx.Rax=hdr->cpu.gprs[0]; finalCtx.Rcx=hdr->cpu.gprs[1]; finalCtx.Rdx=hdr->cpu.gprs[2]; finalCtx.Rbx=hdr->cpu.gprs[3];
        finalCtx.Rsp=hdr->cpu.gprs[4]; finalCtx.Rbp=hdr->cpu.gprs[5]; finalCtx.Rsi=hdr->cpu.gprs[6]; finalCtx.Rdi=hdr->cpu.gprs[7];
        finalCtx.R8=hdr->cpu.gprs[8];  finalCtx.R9=hdr->cpu.gprs[9];  finalCtx.R10=hdr->cpu.gprs[10]; finalCtx.R11=hdr->cpu.gprs[11];
        finalCtx.R12=hdr->cpu.gprs[12]; finalCtx.R13=hdr->cpu.gprs[13]; finalCtx.R14=hdr->cpu.gprs[14]; finalCtx.R15=hdr->cpu.gprs[15];
        finalCtx.Rip=hdr->cpu.rip; finalCtx.EFlags=static_cast<DWORD>(hdr->cpu.rflags & ~0x100ULL);
        std::memcpy(&finalCtx.Xmm0, hdr->cpu.xmm, 256);
        SetThreadContext(pi.hThread, &finalCtx);
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);

        DWORD exitCode = 999;
        while (WaitForDebugEvent(&ev, 10000))
        {
            if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT)
            {
                exitCode = ev.u.ExitProcess.dwExitCode;
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                break;
            }
            if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
        }
        WaitForSingleObject(pi.hProcess, 3000);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);

        uint64_t postWakeSteps = (hdr->totalSteps > preHandoffSteps) ? (hdr->totalSteps - preHandoffSteps) : 0;
        bool ok = doneOk && hdr->agentDone == 1 && hdr->exitReasonCode == ExitStopAddress &&
                  blockingHandoffs >= 1 && workerExceptionsPassed >= 1 &&
                  postWakeSteps > 100 && drainedSteps == hdr->totalSteps && exitCode == 0;
        std::printf("  [%s] Multi-thread SleepConditionVariableCS handoff + worker C++ exc: handoffs=%u, workerExc=%u, postWakeSteps=%llu, totalSteps=%llu, ChildExit=%u\n",
            ok ? "PASS" : "FAIL",
            blockingHandoffs,
            workerExceptionsPassed,
            static_cast<unsigned long long>(postWakeSteps),
            static_cast<unsigned long long>(hdr->totalSteps),
            exitCode);

        UnmapViewOfFile(hdr); CloseHandle(hShm);
        return ok;
    }

    __declspec(noinline) static void ChildStalkerStopMarker()
    {
        volatile uint32_t touch = 0x5A5AA5A5u;
        (void)touch;
    }

    __declspec(noinline) static void ChildStalkerThrowAndCatch(int iter)
    {
        try
        {
            if ((iter & 1) == 0)
                throw std::runtime_error("stalker_eh_selftest");
        }
        catch (const std::exception&)
        {
            volatile int x = iter + 1;
            (void)x;
        }
    }

    __declspec(noinline) static int ChildStalkerSehTest()
    {
        int caught = 0;
        __try
        {
            RaiseException(0x12345678u, 0, 0, nullptr);
        }
        __except (GetExceptionCode() == 0x12345678u ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH)
        {
            caught = 1;
        }
        return caught;
    }

    int RunChildStalkerEhWorkload()
    {
        SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS);
        wchar_t evName[128]{};
        std::swprintf(evName, sizeof(evName) / sizeof(wchar_t),
            L"Local\\TvStalkerEhReady_%lu", GetCurrentProcessId());
        if (HANDLE hEv = OpenEventW(EVENT_MODIFY_STATE, FALSE, evName))
        {
            SetEvent(hEv);
            CloseHandle(hEv);
        }
        Sleep(250);

        volatile uint64_t sink = 0;
        for (int i = 0; i < 40; ++i)
        {
            ChildStalkerThrowAndCatch(i);
            sink += static_cast<uint64_t>(ChildStalkerSehTest());
        }
        return (sink == 40) ? 0 : 2;
    }

    bool TestFridaStalkerExceptionSafetyE2E(bool aggregate)
    {
        std::wstring hostExe = GetExeDirW() + L"TraceStalkerHost.exe";
        if (GetFileAttributesW(hostExe.c_str()) == INVALID_FILE_ATTRIBUTES)
        {
            std::printf("  [SKIP] TraceStalkerHost.exe not found next to AgentSelfTest.exe.\n");
            return true;
        }

        wchar_t selfExe[MAX_PATH]{};
        GetModuleFileNameW(nullptr, selfExe, MAX_PATH);
        std::wstring childCmd = std::wstring(L"\"") + selfExe + L"\" --child-stalker-eh";

        STARTUPINFOW csi{};
        csi.cb = sizeof(csi);
        PROCESS_INFORMATION cpi{};
        if (!CreateProcessW(selfExe, childCmd.data(), nullptr, nullptr, FALSE,
                CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &csi, &cpi))
        {
            std::printf("  [FAIL] Failed to spawn --child-stalker-eh (err=%lu).\n", GetLastError());
            return false;
        }

        wchar_t evName[128]{};
        std::swprintf(evName, sizeof(evName) / sizeof(wchar_t),
            L"Local\\TvStalkerEhReady_%lu", cpi.dwProcessId);
        HANDLE hReadyEv = CreateEventW(nullptr, TRUE, FALSE, evName);
        ResumeThread(cpi.hThread);
        if (hReadyEv)
        {
            WaitForSingleObject(hReadyEv, 5000);
            CloseHandle(hReadyEv);
        }
        SuspendThread(cpi.hThread);

        wchar_t pipeName[128]{};
        wchar_t ctlPipeName[144]{};
        std::swprintf(pipeName, sizeof(pipeName) / sizeof(wchar_t),
            L"\\\\.\\pipe\\TraceViewerStalkerEh_%lu_%d", GetCurrentProcessId(), aggregate ? 1 : 0);
        std::swprintf(ctlPipeName, sizeof(ctlPipeName) / sizeof(wchar_t), L"%s_ctl", pipeName);
        HANDLE hDataPipe = CreateNamedPipeW(pipeName, PIPE_ACCESS_INBOUND,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 0, 256 * 1024, 10000, nullptr);
        HANDLE hCtlPipe = CreateNamedPipeW(ctlPipeName, PIPE_ACCESS_OUTBOUND,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 16 * 1024, 0, 10000, nullptr);

        wchar_t hostCmd[1024]{};
        std::swprintf(hostCmd, sizeof(hostCmd) / sizeof(wchar_t),
            L"\"%s\" --pipe \"%s\" --pid %lu --tid %lu --skip-sys 1 --aggregate %d",
            hostExe.c_str(), pipeName, cpi.dwProcessId, cpi.dwThreadId, aggregate ? 1 : 0);

        STARTUPINFOW hsi{};
        hsi.cb = sizeof(hsi);
        PROCESS_INFORMATION hpi{};
        CreateProcessW(hostExe.c_str(), hostCmd, nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW, nullptr, nullptr, &hsi, &hpi);
        CloseHandle(hpi.hThread);

        bool dataConn = ConnectNamedPipe(hDataPipe, nullptr) || (GetLastError() == ERROR_PIPE_CONNECTED);
        bool ctlConn = dataConn && (ConnectNamedPipe(hCtlPipe, nullptr) || (GetLastError() == ERROR_PIPE_CONNECTED));
        bool gotReady = false;
        uint64_t aggEdges = 0;
        std::string stopReason;
        std::vector<uint8_t> payload;
        auto readExact = [&](void* dst, size_t len) -> bool {
            auto* p = static_cast<uint8_t*>(dst);
            size_t total = 0;
            while (total < len)
            {
                DWORD got = 0;
                if (!ReadFile(hDataPipe, p + total, static_cast<DWORD>(len - total), &got, nullptr) || got == 0)
                    return false;
                total += got;
            }
            return true;
        };

        while (ctlConn)
        {
            tvbridge::StalkerFrameHeader hdr{};
            if (!readExact(&hdr, sizeof(hdr))) break;
            payload.resize(hdr.payloadLen);
            if (hdr.payloadLen > 0 && !readExact(payload.data(), hdr.payloadLen)) break;
            auto type = static_cast<tvbridge::StalkerMsgType>(hdr.type);
            if (type == tvbridge::StalkerMsgType::Ready)
            {
                gotReady = true;
                ResumeThread(cpi.hThread);
            }
            else if (type == tvbridge::StalkerMsgType::AggregatedEdges && payload.size() >= 4)
            {
                uint32_t count = 0;
                std::memcpy(&count, payload.data(), 4);
                aggEdges += count;
            }
            else if (type == tvbridge::StalkerMsgType::Log && payload.size() >= 2)
            {
                uint16_t len = 0;
                std::memcpy(&len, payload.data(), 2);
                if (2u + len <= payload.size())
                {
                    std::string msg(reinterpret_cast<const char*>(payload.data() + 2), len);
                    std::printf("  [FS-EH-LOG] %s\n", msg.c_str());
                }
            }
            else if (type == tvbridge::StalkerMsgType::Stopped)
            {
                if (payload.size() >= 10)
                {
                    uint16_t rlen = 0;
                    std::memcpy(&rlen, payload.data() + 8, 2);
                    if (10u + rlen <= payload.size() && rlen > 0)
                        stopReason.assign(reinterpret_cast<const char*>(payload.data() + 10), rlen);
                }
                break;
            }
        }
        if (!gotReady) ResumeThread(cpi.hThread);

        WaitForSingleObject(hpi.hProcess, 5000);
        CloseHandle(hpi.hProcess);
        CloseHandle(hCtlPipe);
        CloseHandle(hDataPipe);

        WaitForSingleObject(cpi.hProcess, 5000);
        DWORD childExit = 999;
        GetExitCodeProcess(cpi.hProcess, &childExit);
        CloseHandle(cpi.hThread);
        CloseHandle(cpi.hProcess);

        bool exitFlushOk = (stopReason == "Process exiting");
        bool ok = gotReady && childExit == 0 && exitFlushOk && (!aggregate || aggEdges > 0);
        std::printf("  [%s] TraceStalkerHost.exe C++ EH + SEH survival (skipSys=1, agg=%d): ready=%d, childExit=0x%lX, reason='%s', aggEdges=%llu\n",
            ok ? "PASS" : "FAIL", aggregate ? 1 : 0, gotReady ? 1 : 0, childExit, stopReason.c_str(),
            static_cast<unsigned long long>(aggEdges));
        return ok;
    }

    int RunChildStalkerSuspendedWorkload()
    {
        constexpr size_t kBlocks = 15000;
        uint8_t* code = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, (kBlocks + 1) * 16, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        if (!code)
            return 2;
        for (size_t i = 0; i < kBlocks; ++i)
        {
            uint8_t* b = code + i * 16;
            b[0] = 0x48; b[1] = 0xFF; b[2] = 0xC0; // inc rax
            b[3] = 0xE9;                           // jmp next block
            int32_t rel = 8;
            std::memcpy(b + 4, &rel, 4);
        }
        code[kBlocks * 16] = 0xC3;

        wchar_t evReady[128]{}, evDone[128]{};
        std::swprintf(evReady, 128, L"Local\\TvStalkerSuspReady_%lu", GetCurrentProcessId());
        std::swprintf(evDone, 128, L"Local\\TvStalkerSuspDone_%lu", GetCurrentProcessId());
        if (HANDLE h = OpenEventW(EVENT_MODIFY_STATE, FALSE, evReady))
        {
            SetEvent(h);
            CloseHandle(h);
        }
        Sleep(300);

        using Fn = uint64_t(*)();
        volatile uint64_t r = reinterpret_cast<Fn>(code)();
        (void)r;

        if (HANDLE h = OpenEventW(EVENT_MODIFY_STATE, FALSE, evDone))
        {
            SetEvent(h);
            CloseHandle(h);
        }
        wchar_t evWake[128]{};
        std::swprintf(evWake, 128, L"Local\\TvStalkerSuspWake_%lu", GetCurrentProcessId());
        if (HANDLE hWake = OpenEventW(SYNCHRONIZE, FALSE, evWake))
        {
            WaitForSingleObject(hWake, 10000);
            CloseHandle(hWake);
        }
        return 0;
    }

    bool TestFridaStalkerSuspendedStopE2E()
    {
        std::wstring hostExe = GetExeDirW() + L"TraceStalkerHost.exe";
        if (GetFileAttributesW(hostExe.c_str()) == INVALID_FILE_ATTRIBUTES)
        {
            std::printf("  [FAIL] TraceStalkerHost.exe not found next to AgentSelfTest.exe.\n");
            return false;
        }

        wchar_t selfExe[MAX_PATH]{};
        GetModuleFileNameW(nullptr, selfExe, MAX_PATH);
        std::wstring childCmd = std::wstring(L"\"") + selfExe + L"\" --child-stalker-susp";

        STARTUPINFOW csi{};
        csi.cb = sizeof(csi);
        PROCESS_INFORMATION cpi{};
        if (!CreateProcessW(selfExe, childCmd.data(), nullptr, nullptr, FALSE,
                CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &csi, &cpi))
        {
            std::printf("  [FAIL] Failed to spawn --child-stalker-susp (err=%lu).\n", GetLastError());
            return false;
        }

        wchar_t evReadyName[128]{}, evDoneName[128]{}, evWakeName[128]{};
        std::swprintf(evReadyName, 128, L"Local\\TvStalkerSuspReady_%lu", cpi.dwProcessId);
        std::swprintf(evDoneName, 128, L"Local\\TvStalkerSuspDone_%lu", cpi.dwProcessId);
        std::swprintf(evWakeName, 128, L"Local\\TvStalkerSuspWake_%lu", cpi.dwProcessId);
        HANDLE hReady = CreateEventW(nullptr, TRUE, FALSE, evReadyName);
        HANDLE hDone = CreateEventW(nullptr, TRUE, FALSE, evDoneName);
        HANDLE hWake = CreateEventW(nullptr, TRUE, FALSE, evWakeName);
        ResumeThread(cpi.hThread);
        if (hReady) { WaitForSingleObject(hReady, 5000); CloseHandle(hReady); }
        SuspendThread(cpi.hThread);

        wchar_t pipeName[128]{}, ctlPipeName[144]{};
        std::swprintf(pipeName, 128, L"\\\\.\\pipe\\TraceViewerStalkerSusp_%lu", GetCurrentProcessId());
        std::swprintf(ctlPipeName, 144, L"%s_ctl", pipeName);
        HANDLE hDataPipe = CreateNamedPipeW(pipeName, PIPE_ACCESS_INBOUND,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 0, 512 * 1024, 10000, nullptr);
        HANDLE hCtlPipe = CreateNamedPipeW(ctlPipeName, PIPE_ACCESS_OUTBOUND,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 16 * 1024, 0, 10000, nullptr);

        wchar_t hostCmd[1024]{};
        std::swprintf(hostCmd, 1024,
            L"\"%s\" --pipe \"%s\" --pid %lu --tid %lu --skip-sys 1 --aggregate 1",
            hostExe.c_str(), pipeName, cpi.dwProcessId, cpi.dwThreadId);

        STARTUPINFOW hsi{};
        hsi.cb = sizeof(hsi);
        PROCESS_INFORMATION hpi{};
        CreateProcessW(hostExe.c_str(), hostCmd, nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW, nullptr, nullptr, &hsi, &hpi);
        CloseHandle(hpi.hThread);

        HANDLE hMainThread = nullptr;
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &hMainThread,
            0, FALSE, DUPLICATE_SAME_ACCESS);
        std::atomic<bool> watchdogDone{ false };
        std::thread watchdog([&]() {
            for (int i = 0; i < 100 && !watchdogDone.load(std::memory_order_acquire); ++i)
                Sleep(100);
            if (!watchdogDone.load(std::memory_order_acquire))
            {
                std::printf("  [TIMEOUT] Suspended-thread stop test exceeded 10s (deadlock!).\n");
                std::fflush(stdout);
                TerminateProcess(hpi.hProcess, 99);
                TerminateProcess(cpi.hProcess, 99);
                if (hMainThread) CancelSynchronousIo(hMainThread);
                CloseHandle(hCtlPipe);
                CloseHandle(hDataPipe);
            }
        });

        bool dataConn = ConnectNamedPipe(hDataPipe, nullptr) || (GetLastError() == ERROR_PIPE_CONNECTED);
        bool ctlConn = dataConn && (ConnectNamedPipe(hCtlPipe, nullptr) || (GetLastError() == ERROR_PIPE_CONNECTED));
        bool gotReady = false;
        bool gotStopped = false;
        uint64_t aggEdges = 0;
        uint32_t aggChunks = 0;
        uint64_t stopSendTick = 0;
        uint64_t stoppedLatencyMs = 0;
        std::string stopReason;
        std::vector<uint8_t> payload;

        auto readExact = [&](void* dst, size_t len) -> bool {
            auto* p = static_cast<uint8_t*>(dst);
            size_t total = 0;
            while (total < len)
            {
                DWORD got = 0;
                if (!ReadFile(hDataPipe, p + total, static_cast<DWORD>(len - total), &got, nullptr) || got == 0)
                    return false;
                total += got;
            }
            return true;
        };

        while (ctlConn)
        {
            tvbridge::StalkerFrameHeader hdr{};
            if (!readExact(&hdr, sizeof(hdr))) break;
            payload.resize(hdr.payloadLen);
            if (hdr.payloadLen > 0 && !readExact(payload.data(), hdr.payloadLen)) break;
            auto type = static_cast<tvbridge::StalkerMsgType>(hdr.type);
            if (type == tvbridge::StalkerMsgType::Ready)
            {
                gotReady = true;
                ResumeThread(cpi.hThread);
                if (hDone) { WaitForSingleObject(hDone, 10000); CloseHandle(hDone); hDone = nullptr; }
                Sleep(50);
                // Simulate DR0 stop fallback: suspend targetTid, send Stop while targetTid remains suspended.
                SuspendThread(cpi.hThread);
                tvbridge::StalkerFrameHeader sh{};
                sh.magic = tvbridge::kStalkerMagic;
                sh.type = static_cast<uint16_t>(tvbridge::StalkerMsgType::Stop);
                DWORD wr = 0;
                WriteFile(hCtlPipe, &sh, sizeof(sh), &wr, nullptr);
                stopSendTick = GetTickCount64();
            }
            else if (type == tvbridge::StalkerMsgType::AggregatedEdges && payload.size() >= 4)
            {
                uint32_t count = 0;
                std::memcpy(&count, payload.data(), 4);
                aggEdges += count;
                ++aggChunks;
            }
            else if (type == tvbridge::StalkerMsgType::Stopped)
            {
                if (payload.size() >= 10)
                {
                    uint16_t rlen = 0;
                    std::memcpy(&rlen, payload.data() + 8, 2);
                    if (10u + rlen <= payload.size() && rlen > 0)
                        stopReason.assign(reinterpret_cast<const char*>(payload.data() + 10), rlen);
                }
                stoppedLatencyMs = (stopSendTick > 0) ? (GetTickCount64() - stopSendTick) : 0;
                gotStopped = true;
                break;
            }
        }

        watchdogDone.store(true, std::memory_order_release);
        if (watchdog.joinable()) watchdog.join();
        if (hMainThread) CloseHandle(hMainThread);
        if (hDone) CloseHandle(hDone);

        if (hWake) { SetEvent(hWake); CloseHandle(hWake); hWake = nullptr; }
        ResumeThread(cpi.hThread);
        bool hostExitedCleanly = (WaitForSingleObject(hpi.hProcess, 5000) == WAIT_OBJECT_0);
        if (!hostExitedCleanly)
            TerminateProcess(hpi.hProcess, 1);
        DWORD childExit = 999;
        if (WaitForSingleObject(cpi.hProcess, 3000) != WAIT_OBJECT_0)
            TerminateProcess(cpi.hProcess, 0);
        else
            GetExitCodeProcess(cpi.hProcess, &childExit);
        CloseHandle(hpi.hProcess);
        CloseHandle(hCtlPipe);
        CloseHandle(hDataPipe);
        CloseHandle(cpi.hThread);
        CloseHandle(cpi.hProcess);

        bool ok = gotReady && gotStopped && hostExitedCleanly && childExit == 0 && aggChunks >= 4 && aggEdges >= 15000 && stoppedLatencyMs < 3000;
        std::printf("  [%s] TraceStalkerHost.exe suspended-thread stop (DR0 fallback): ready=%d, stopped=%d, latency=%llums, chunks=%u, aggEdges=%llu, hostClean=%d, childExit=%lu, reason='%s'\n",
            ok ? "PASS" : "FAIL",
            gotReady ? 1 : 0,
            gotStopped ? 1 : 0,
            static_cast<unsigned long long>(stoppedLatencyMs),
            aggChunks,
            static_cast<unsigned long long>(aggEdges),
            hostExitedCleanly ? 1 : 0,
            childExit,
            stopReason.c_str());
        return ok;
    }

    int RunChildStalkerWorkload()
    {
        // Signal readiness after Windows loader (ntdll/kernel32) is fully initialized
        wchar_t evName[128]{};
        std::swprintf(evName, sizeof(evName) / sizeof(wchar_t),
            L"Local\\TvStalkerSelfTestReady_%lu", GetCurrentProcessId());
        HANDLE hEv = OpenEventW(EVENT_MODIFY_STATE, FALSE, evName);
        if (hEv)
        {
            SetEvent(hEv);
            CloseHandle(hEv);
        }
        // Small settle window so the test harness can suspend this thread and arm Frida Stalker
        Sleep(250);

        volatile uint64_t sink = 0;
        for (int i = 0; i < 40000; ++i)
        {
            if ((i & 3) == 0)
                sink += static_cast<uint64_t>(i * 7);
            else if ((i & 3) == 1)
                sink ^= static_cast<uint64_t>(i + 13);
            else
                sink += (sink >> 3) + 1;
            if (i == 20000)
                ChildStalkerStopMarker();
            if ((i & 4095) == 0)
                Sleep(1);
        }
        return (sink != 0) ? 0 : 1;
    }

    bool TestFridaStalkerHostE2E(bool useStopTrigger = false, bool aggregate = false)
    {
        std::wstring exeDir = GetExeDirW();
        std::wstring hostExe = exeDir + L"TraceStalkerHost.exe";
        if (GetFileAttributesW(hostExe.c_str()) == INVALID_FILE_ATTRIBUTES)
        {
            std::printf("  [SKIP] TraceStalkerHost.exe not found next to AgentSelfTest.exe.\n");
            return true;
        }

        wchar_t selfExe[MAX_PATH]{};
        GetModuleFileNameW(nullptr, selfExe, MAX_PATH);
        std::wstring childCmd = std::wstring(L"\"") + selfExe + L"\" --child-stalker";

        STARTUPINFOW csi{};
        csi.cb = sizeof(csi);
        PROCESS_INFORMATION cpi{};
        // Start suspended only long enough to create the readiness event for child PID
        if (!CreateProcessW(selfExe, childCmd.data(), nullptr, nullptr, FALSE,
                CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &csi, &cpi))
        {
            std::printf("  [FAIL] Failed to spawn --child-stalker (err=%lu).\n", GetLastError());
            return false;
        }

        wchar_t evName[128]{};
        std::swprintf(evName, sizeof(evName) / sizeof(wchar_t),
            L"Local\\TvStalkerSelfTestReady_%lu", cpi.dwProcessId);
        HANDLE hReadyEv = CreateEventW(nullptr, TRUE, FALSE, evName);
        ResumeThread(cpi.hThread);
        if (hReadyEv)
        {
            WaitForSingleObject(hReadyEv, 5000);
            CloseHandle(hReadyEv);
        }
        // Suspend after loader initialization (mirrors x64dbg paused on a real target thread!)
        SuspendThread(cpi.hThread);

        // Same image RVA because AgentSelfTest spawns itself; compute ASLR-safe stop address from remote main base?
        // Actually in Windows same-boot sessions exe base matches our own module handle; verify against Ready mainBase too.
        uint64_t selfBase = reinterpret_cast<uint64_t>(GetModuleHandleW(nullptr));
        uint64_t stopRva = reinterpret_cast<uint64_t>(&ChildStalkerStopMarker) - selfBase;
        uint64_t expectedStopAddr = useStopTrigger ? (selfBase + stopRva) : 0;

        wchar_t pipeName[128]{};
        wchar_t ctlPipeName[144]{};
        std::swprintf(pipeName, sizeof(pipeName) / sizeof(wchar_t),
            L"\\\\.\\pipe\\TraceViewerStalkerSelfTest_%lu_%d_%d", GetCurrentProcessId(), useStopTrigger ? 2 : 1, aggregate ? 1 : 0);
        std::swprintf(ctlPipeName, sizeof(ctlPipeName) / sizeof(wchar_t),
            L"%s_ctl", pipeName);
        HANDLE hDataPipe = CreateNamedPipeW(pipeName, PIPE_ACCESS_INBOUND,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 0, 256 * 1024, 10000, nullptr);
        HANDLE hCtlPipe = CreateNamedPipeW(ctlPipeName, PIPE_ACCESS_OUTBOUND,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 16 * 1024, 0, 10000, nullptr);
        if (hDataPipe == INVALID_HANDLE_VALUE || hCtlPipe == INVALID_HANDLE_VALUE)
        {
            if (hDataPipe != INVALID_HANDLE_VALUE) CloseHandle(hDataPipe);
            if (hCtlPipe != INVALID_HANDLE_VALUE) CloseHandle(hCtlPipe);
            ResumeThread(cpi.hThread);
            TerminateProcess(cpi.hProcess, 1);
            CloseHandle(cpi.hThread); CloseHandle(cpi.hProcess);
            std::printf("  [FAIL] Failed to create FSH1 pipes (err=%lu).\n", GetLastError());
            return false;
        }

        wchar_t hostCmd[1024]{};
        if (useStopTrigger)
        {
            std::swprintf(hostCmd, sizeof(hostCmd) / sizeof(wchar_t),
                L"\"%s\" --pipe \"%s\" --pid %lu --tid %lu --skip-sys 1 --aggregate %d --stop-addrs \"0x%llX\"",
                hostExe.c_str(), pipeName, cpi.dwProcessId, cpi.dwThreadId,
                aggregate ? 1 : 0,
                static_cast<unsigned long long>(expectedStopAddr));
        }
        else
        {
            std::swprintf(hostCmd, sizeof(hostCmd) / sizeof(wchar_t),
                L"\"%s\" --pipe \"%s\" --pid %lu --tid %lu --skip-sys 1 --aggregate %d --stop-addr 0x0",
                hostExe.c_str(), pipeName, cpi.dwProcessId, cpi.dwThreadId,
                aggregate ? 1 : 0);
        }

        STARTUPINFOW hsi{};
        hsi.cb = sizeof(hsi);
        PROCESS_INFORMATION hpi{};
        if (!CreateProcessW(hostExe.c_str(), hostCmd, nullptr, nullptr, FALSE,
                CREATE_NO_WINDOW, nullptr, nullptr, &hsi, &hpi))
        {
            CloseHandle(hDataPipe);
            CloseHandle(hCtlPipe);
            ResumeThread(cpi.hThread);
            TerminateProcess(cpi.hProcess, 1);
            CloseHandle(cpi.hThread); CloseHandle(cpi.hProcess);
            std::printf("  [FAIL] Failed to spawn TraceStalkerHost.exe (err=%lu).\n", GetLastError());
            return false;
        }
        CloseHandle(hpi.hThread);

        // Safety watchdog so a failure can never hang AgentSelfTest indefinitely
        HANDLE hMainThread = nullptr;
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &hMainThread, 0, FALSE, DUPLICATE_SAME_ACCESS);
        std::atomic<bool> watchdogDone{ false };
        std::thread watchdog([&]() {
            for (int i = 0; i < 150 && !watchdogDone.load(std::memory_order_acquire); ++i)
                Sleep(100);
            if (!watchdogDone.load(std::memory_order_acquire))
            {
                std::printf("  [TIMEOUT] TraceStalkerHost.exe E2E exceeded 15s; terminating.\n");
                std::fflush(stdout);
                TerminateProcess(hpi.hProcess, 99);
                TerminateProcess(cpi.hProcess, 99);
                if (hMainThread)
                    CancelSynchronousIo(hMainThread);
                CloseHandle(hCtlPipe);
                CloseHandle(hDataPipe);
            }
        });

        bool dataConn = ConnectNamedPipe(hDataPipe, nullptr) || (GetLastError() == ERROR_PIPE_CONNECTED);
        bool ctlConn = dataConn && (ConnectNamedPipe(hCtlPipe, nullptr) || (GetLastError() == ERROR_PIPE_CONNECTED));
        bool connected = dataConn && ctlConn;
        bool gotReady = false;
        bool gotStopped = false;
        std::string stopReason;
        uint32_t excludedDlls = 0;
        uint64_t eventsSeen = 0;
        uint64_t validUserSpans = 0;
        uint64_t totalAggHits = 0;
        uint32_t maxAggHit = 0;
        uint64_t mainBase = 0;
        uint64_t mainSize = 0;

        auto readExact = [&](void* dst, size_t len) -> bool {
            auto* p = static_cast<uint8_t*>(dst);
            size_t total = 0;
            while (total < len)
            {
                DWORD got = 0;
                if (!ReadFile(hDataPipe, p + total, static_cast<DWORD>(len - total), &got, nullptr) || got == 0)
                    return false;
                total += got;
            }
            return true;
        };

        std::vector<uint8_t> payload;
        while (connected)
        {
            tvbridge::StalkerFrameHeader hdr{};
            if (!readExact(&hdr, sizeof(hdr)))
                break;
            if (hdr.magic != tvbridge::kStalkerMagic || hdr.payloadLen > 32u * 1024u * 1024u)
                break;
            payload.resize(hdr.payloadLen);
            if (hdr.payloadLen > 0 && !readExact(payload.data(), hdr.payloadLen))
                break;

            auto type = static_cast<tvbridge::StalkerMsgType>(hdr.type);
            if (type == tvbridge::StalkerMsgType::Ready)
            {
                if (payload.size() >= 24)
                {
                    std::memcpy(&mainBase, payload.data() + 0, 8);
                    std::memcpy(&mainSize, payload.data() + 8, 8);
                    std::memcpy(&excludedDlls, payload.data() + 16, 4);
                }
                gotReady = true;
                ResumeThread(cpi.hThread);
            }
            else if (type == tvbridge::StalkerMsgType::Events && payload.size() >= 4)
            {
                uint32_t count = 0;
                std::memcpy(&count, payload.data(), 4);
                size_t maxCount = (payload.size() - 4) / sizeof(tvbridge::StalkerBlockSpan);
                if (count > maxCount) count = static_cast<uint32_t>(maxCount);
                eventsSeen += count;
                for (uint32_t i = 0; i < count; ++i)
                {
                    tvbridge::StalkerBlockSpan span{};
                    std::memcpy(&span, payload.data() + 4 + i * sizeof(tvbridge::StalkerBlockSpan), sizeof(span));
                    if (mainBase != 0 && span.start >= mainBase && span.start < mainBase + mainSize && span.end > span.start)
                        ++validUserSpans;
                }
            }
            else if (type == tvbridge::StalkerMsgType::AggregatedEdges && payload.size() >= 4)
            {
                uint32_t count = 0;
                std::memcpy(&count, payload.data(), 4);
                size_t maxCount = (payload.size() - 4) / sizeof(tvbridge::StalkerAggEdge);
                if (count > maxCount) count = static_cast<uint32_t>(maxCount);
                eventsSeen += count;
                for (uint32_t i = 0; i < count; ++i)
                {
                    tvbridge::StalkerAggEdge ae{};
                    std::memcpy(&ae, payload.data() + 4 + i * sizeof(tvbridge::StalkerAggEdge), sizeof(ae));
                    totalAggHits += ae.hitCount;
                    if (ae.hitCount > maxAggHit) maxAggHit = ae.hitCount;
                    if (mainBase != 0 && ae.srcStart >= mainBase && ae.srcStart < mainBase + mainSize && ae.srcEnd > ae.srcStart)
                        ++validUserSpans;
                }
            }
            else if (type == tvbridge::StalkerMsgType::Log && payload.size() >= 2)
            {
                uint16_t len = 0;
                std::memcpy(&len, payload.data(), 2);
                if (2u + len <= payload.size())
                    std::printf("  [FS-LOG] %.*s\n", static_cast<int>(len), reinterpret_cast<const char*>(payload.data() + 2));
            }
            else if (type == tvbridge::StalkerMsgType::Stopped)
            {
                if (payload.size() >= 10)
                {
                    uint16_t rlen = 0;
                    std::memcpy(&rlen, payload.data() + 8, 2);
                    if (10u + rlen <= payload.size() && rlen > 0)
                        stopReason.assign(reinterpret_cast<const char*>(payload.data() + 10), rlen);
                }
                gotStopped = true;
                break;
            }
        }

        watchdogDone.store(true, std::memory_order_release);
        if (watchdog.joinable())
            watchdog.join();
        if (hMainThread)
            CloseHandle(hMainThread);

        if (!gotReady)
            ResumeThread(cpi.hThread);

        WaitForSingleObject(hpi.hProcess, 5000);
        CloseHandle(hpi.hProcess);
        CloseHandle(hCtlPipe);
        CloseHandle(hDataPipe);

        WaitForSingleObject(cpi.hProcess, 5000);
        DWORD childExit = 999;
        GetExitCodeProcess(cpi.hProcess, &childExit);
        CloseHandle(cpi.hThread);
        CloseHandle(cpi.hProcess);

        bool reasonOk = !useStopTrigger || (stopReason.rfind("Hit stop address", 0) == 0);
        bool aggOk = !aggregate || (eventsSeen < 5000 && maxAggHit >= 10000 && totalAggHits >= 50000);
        bool ok = connected && gotReady && gotStopped && reasonOk && aggOk && eventsSeen > 0 && validUserSpans > 0 && excludedDlls > 0 && childExit == 0;
        const char* label = aggregate ? "block + CModule agg + --stop-addrs" : (useStopTrigger ? "block + --stop-addrs" : "block, FSH1 pipe");
        std::printf("  [%s] TraceStalkerHost.exe E2E (%s): ready=%d, stopped=%d, reason='%s', events=%llu, userSpans=%llu, aggHits=%llu (max=%u), excludedSysDlls=%u, childExit=%lu\n",
            ok ? "PASS" : "FAIL",
            label,
            gotReady ? 1 : 0,
            gotStopped ? 1 : 0,
            stopReason.c_str(),
            static_cast<unsigned long long>(eventsSeen),
            static_cast<unsigned long long>(validUserSpans),
            static_cast<unsigned long long>(totalAggHits),
            maxAggHit,
            excludedDlls,
            childExit);
        return ok;
    }
}

int main(int argc, char** argv)
{
    if (argc >= 2 && std::strcmp(argv[1], "--child") == 0)
        return RunChildProcessWorkload();
    if (argc >= 2 && std::strcmp(argv[1], "--child-exc") == 0)
        return RunChildExceptionWorkload();
    if (argc >= 2 && std::strcmp(argv[1], "--child-wait") == 0)
        return RunChildBlockingWaitWorkload();
    if (argc >= 2 && std::strcmp(argv[1], "--child-stalker") == 0)
        return RunChildStalkerWorkload();
    if (argc >= 2 && std::strcmp(argv[1], "--child-stalker-eh") == 0)
        return RunChildStalkerEhWorkload();
    if (argc >= 2 && std::strcmp(argv[1], "--child-stalker-susp") == 0)
        return RunChildStalkerSuspendedWorkload();

    int failures = 0;

    std::printf("[SELF-TEST 1] X64Decoder verification on real trace files...\n");
    size_t count1 = 0, count2 = 0, countC4d = 0;
    if (!VerifyDecoderOnTrace64("F:\\Tools\\Reversing\\x64dbg\\release\\x64\\db\\vmp_trace.trace64", count1))
        ++failures;
    if (!VerifyDecoderOnTrace64("F:\\Tools\\Reversing\\x64dbg\\release\\x64\\db\\vmp_if_test_2.trace64", count2))
        ++failures;
    const char* c4dTracePath = "C:\\Users\\gerbd\\Desktop\\[LIVE] cinema 4d.exe.trace64";
    if (GetFileAttributesA(c4dTracePath) != INVALID_FILE_ATTRIBUTES)
    {
        if (!VerifyDecoderOnTrace64(c4dTracePath, countC4d))
            ++failures;
    }

    {
        const uint8_t vzUpper[4] = { 0xC5, 0xF8, 0x77, 0xC3 };
        const uint8_t vzAll[4]   = { 0xC5, 0xFC, 0x77, 0xC3 };
        const uint8_t vzVex3[5]  = { 0xC4, 0xE1, 0x78, 0x77, 0xC3 };
        auto d1 = DecodeX64Instruction(vzUpper, sizeof(vzUpper));
        auto d2 = DecodeX64Instruction(vzAll, sizeof(vzAll));
        auto d3 = DecodeX64Instruction(vzVex3, sizeof(vzVex3));
        bool vzOk = d1.valid && d1.length == 3 && d1.flow == FlowKind::None &&
                    d2.valid && d2.length == 3 && d2.flow == FlowKind::None &&
                    d3.valid && d3.length == 4 && d3.flow == FlowKind::None;
        std::printf("  [%s] VZEROUPPER/VZEROALL no-ModRM edge-case regression check.\n", vzOk ? "PASS" : "FAIL");
        if (!vzOk) ++failures;
    }

    std::printf("[SELF-TEST 2] TraceAgent64.dll live JIT execution + API skip + throughput...\n");
    if (!TestLiveJitAndBenchmark())
        ++failures;

    std::printf("[SELF-TEST 3] Cross-process LoadLibraryW bootstrap + JIT debugger trace...\n");
    if (!TestCrossProcessDebuggerInjection())
        ++failures;

    std::printf("[SELF-TEST 4] Cross-process C++ throw/catch + RAII mutex unwind handoff...\n");
    if (!TestCrossProcessCppExceptionHandoff())
        ++failures;

    std::printf("[SELF-TEST 5] Cross-process multi-thread SleepConditionVariableCS blocking-API handoff...\n");
    if (!TestCrossProcessBlockingWaitHandoff())
        ++failures;

    std::printf("[SELF-TEST 6] TraceStalkerHost.exe block mode + --stop-addrs trigger E2E...\n");
    if (!TestFridaStalkerHostE2E(true, false))
        ++failures;

    std::printf("[SELF-TEST 7] TraceStalkerHost.exe in-process CModule hitcount aggregation E2E...\n");
    if (!TestFridaStalkerHostE2E(true, true))
        ++failures;

    std::printf("[SELF-TEST 8] TraceStalkerHost.exe C++ EH (0xE06D7363) + SEH survival (skipSys=1)...\n");
    if (!TestFridaStalkerExceptionSafetyE2E(false) || !TestFridaStalkerExceptionSafetyE2E(true))
        ++failures;

    std::printf("[SELF-TEST 9] TraceStalkerHost.exe suspended-thread stop flush (DR0 fallback, 15k blocks)...\n");
    if (!TestFridaStalkerSuspendedStopE2E())
        ++failures;

    std::printf("\nAGENT SELF-TEST FAILURES: %d\n", failures);
    return failures == 0 ? 0 : 1;
}
