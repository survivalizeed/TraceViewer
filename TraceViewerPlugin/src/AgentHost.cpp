#include "AgentHost.h"
#include "_scriptapi_debug.h"
#include "_scriptapi_module.h"
#include "_scriptapi_register.h"
#include <TlHelp32.h>
#include <algorithm>
#include <cstdio>
#include <cstring>

namespace tvbridge
{
    namespace
    {
        bool GetSelfDirectoryW(std::wstring& outDir)
        {
            HMODULE hSelf = nullptr;
            if (!GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCWSTR>(&GetSelfDirectoryW),
                &hSelf))
            {
                return false;
            }
            wchar_t pathBuf[MAX_PATH]{};
            DWORD len = GetModuleFileNameW(hSelf, pathBuf, MAX_PATH);
            if (len == 0 || len >= MAX_PATH)
                return false;

            std::wstring p(pathBuf, len);
            size_t slash = p.find_last_of(L"\\/");
            if (slash == std::wstring::npos) return false;
            outDir = p.substr(0, slash + 1);
            return true;
        }

        std::string WideToUtf8(const std::wstring& w)
        {
            if (w.empty()) return {};
            int needed = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
            if (needed <= 0) return {};
            std::string res(needed, '\0');
            WideCharToMultiByte(CP_UTF8, 0, w.c_str(), static_cast<int>(w.size()), res.data(), needed, nullptr, nullptr);
            return res;
        }

        const char* ExitReasonToString(int32_t code)
        {
            switch (code)
            {
                case tvagent::ExitMaxSteps:        return "Max steps reached";
                case tvagent::ExitStopAddress:     return "Reached stop address";
                case tvagent::ExitStopRequested:   return "Stopped by user";
                case tvagent::ExitUserBreakpoint:  return "Hit user breakpoint";
                case tvagent::ExitSyscallOrTrap:   return "Reached syscall/trap";
                case tvagent::ExitException:       return "Target exception";
                case tvagent::ExitUnsupportedInsn: return "Reached unsupported instruction";
                case tvagent::ExitInvalidState:        return "Agent init error";
                case tvagent::ExitHandoffUnwind:       return "Native unwind handoff";
                case tvagent::ExitHandoffBlockingApi:  return "Native blocking-API handoff";
                default:                               return "Completed";
            }
        }

        const char* DebugEngineName(DEBUG_ENGINE eng)
        {
            switch (eng)
            {
                case DebugEngineTitanEngine:  return "TitanEngine";
                case DebugEngineGleeBug:      return "GleeBug";
                case DebugEngineStaticEngine: return "Static";
                default:                      return "Unknown";
            }
        }

        bool ReadPausedCpuState(HANDLE hThread, tvagent::AgentCpuState& outCpu, CONTEXT& outCtx)
        {
            std::memset(&outCpu, 0, sizeof(outCpu));
            std::memset(&outCtx, 0, sizeof(outCtx));
            outCtx.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL | CONTEXT_FLOATING_POINT;
            if (!hThread || !GetThreadContext(hThread, &outCtx))
                return false;

            std::memcpy(outCpu.xmm, &outCtx.Xmm0, 16 * 16);

            // Overlay logical debugger registers so GleeBug & TitanEngine are always exact
            outCpu.gprs[0]  = Script::Register::GetRAX();
            outCpu.gprs[1]  = Script::Register::GetRCX();
            outCpu.gprs[2]  = Script::Register::GetRDX();
            outCpu.gprs[3]  = Script::Register::GetRBX();
            outCpu.gprs[4]  = Script::Register::GetRSP();
            outCpu.gprs[5]  = Script::Register::GetRBP();
            outCpu.gprs[6]  = Script::Register::GetRSI();
            outCpu.gprs[7]  = Script::Register::GetRDI();
            outCpu.gprs[8]  = Script::Register::GetR8();
            outCpu.gprs[9]  = Script::Register::GetR9();
            outCpu.gprs[10] = Script::Register::GetR10();
            outCpu.gprs[11] = Script::Register::GetR11();
            outCpu.gprs[12] = Script::Register::GetR12();
            outCpu.gprs[13] = Script::Register::GetR13();
            outCpu.gprs[14] = Script::Register::GetR14();
            outCpu.gprs[15] = Script::Register::GetR15();
            outCpu.rip      = Script::Register::GetRIP();
            outCpu.rflags   = Script::Register::GetCFLAGS() & ~0x100ULL;
            return true;
        }

        void WritePausedCpuState(HANDLE hThread, const tvagent::AgentCpuState& cpu, const CONTEXT& baseCtx)
        {
            if (hThread)
            {
                CONTEXT ctx{};
                ctx.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL | CONTEXT_FLOATING_POINT;
                if (!GetThreadContext(hThread, &ctx))
                    ctx = baseCtx;
                ctx.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL | CONTEXT_FLOATING_POINT;
                ctx.Rax = cpu.gprs[0];
                ctx.Rcx = cpu.gprs[1];
                ctx.Rdx = cpu.gprs[2];
                ctx.Rbx = cpu.gprs[3];
                ctx.Rsp = cpu.gprs[4];
                ctx.Rbp = cpu.gprs[5];
                ctx.Rsi = cpu.gprs[6];
                ctx.Rdi = cpu.gprs[7];
                ctx.R8  = cpu.gprs[8];
                ctx.R9  = cpu.gprs[9];
                ctx.R10 = cpu.gprs[10];
                ctx.R11 = cpu.gprs[11];
                ctx.R12 = cpu.gprs[12];
                ctx.R13 = cpu.gprs[13];
                ctx.R14 = cpu.gprs[14];
                ctx.R15 = cpu.gprs[15];
                ctx.Rip = cpu.rip;
                ctx.EFlags = static_cast<DWORD>(cpu.rflags & ~0x100ULL);
                std::memcpy(&ctx.Xmm0, cpu.xmm, 16 * 16);
                SetThreadContext(hThread, &ctx);
            }

            Script::Register::SetRAX(cpu.gprs[0]);
            Script::Register::SetRCX(cpu.gprs[1]);
            Script::Register::SetRDX(cpu.gprs[2]);
            Script::Register::SetRBX(cpu.gprs[3]);
            Script::Register::SetRSP(cpu.gprs[4]);
            Script::Register::SetRBP(cpu.gprs[5]);
            Script::Register::SetRSI(cpu.gprs[6]);
            Script::Register::SetRDI(cpu.gprs[7]);
            Script::Register::SetR8(cpu.gprs[8]);
            Script::Register::SetR9(cpu.gprs[9]);
            Script::Register::SetR10(cpu.gprs[10]);
            Script::Register::SetR11(cpu.gprs[11]);
            Script::Register::SetR12(cpu.gprs[12]);
            Script::Register::SetR13(cpu.gprs[13]);
            Script::Register::SetR14(cpu.gprs[14]);
            Script::Register::SetR15(cpu.gprs[15]);
            Script::Register::SetRIP(cpu.rip);
            Script::Register::SetCFLAGS(cpu.rflags & ~0x100ULL);
        }

        void AppendMemU16(uint8_t* dst, size_t& pos, uint16_t v)
        {
            std::memcpy(dst + pos, &v, 2);
            pos += 2;
        }

        void AppendMemU32(uint8_t* dst, size_t& pos, uint32_t v)
        {
            std::memcpy(dst + pos, &v, 4);
            pos += 4;
        }

        void AppendMemU64(uint8_t* dst, size_t& pos, uint64_t v)
        {
            std::memcpy(dst + pos, &v, 8);
            pos += 8;
        }
    }

    AgentHost::AgentHost(ModuleCache& moduleCache, PipeClient& pipeClient)
        : m_moduleCache(moduleCache)
        , m_pipeClient(pipeClient)
    {
    }

    AgentHost::~AgentHost()
    {
        RequestStop();
        if (m_launchThread.joinable())
            m_launchThread.join();
        m_stopDrainer.store(true, std::memory_order_release);
        if (m_drainerThread.joinable())
            m_drainerThread.join();
        if (m_hdr)
        {
            UnmapViewOfFile(m_hdr);
            m_hdr = nullptr;
        }
        if (m_hShm)
        {
            CloseHandle(m_hShm);
            m_hShm = nullptr;
        }
    }

    bool AgentHost::ResolveAgentRvas(const std::wstring& dllPath)
    {
        HMODULE hMod = LoadLibraryExW(dllPath.c_str(), nullptr, DONT_RESOLVE_DLL_REFERENCES);
        if (!hMod)
            return false;

        FARPROC pEntry = GetProcAddress(hMod, "AgentEntry");
        FARPROC pDone = GetProcAddress(hMod, "AgentDoneTrap");
        bool ok = (pEntry != nullptr && pDone != nullptr);
        if (ok)
        {
            m_rvaEntry = reinterpret_cast<uintptr_t>(pEntry) - reinterpret_cast<uintptr_t>(hMod);
            m_rvaDoneTrap = reinterpret_cast<uintptr_t>(pDone) - reinterpret_cast<uintptr_t>(hMod);
        }
        FreeLibrary(hMod);
        return ok;
    }

    bool AgentHost::InjectAgentViaBootstrapStub(
        HANDLE hProc,
        HANDLE hThread,
        const std::wstring& dllPath,
        const CONTEXT& origCtx,
        const tvagent::AgentCpuState& origCpu,
        duint& outRemoteBase)
    {
        outRemoteBase = 0;
        HMODULE hLocalK32 = GetModuleHandleW(L"kernel32.dll");
        FARPROC pLocalLoadLib = hLocalK32 ? GetProcAddress(hLocalK32, "LoadLibraryW") : nullptr;
        if (!hLocalK32 || !pLocalLoadLib)
        {
            _plugin_logputs("[TraceViewerPlugin] InjectBootstrap: failed to resolve local kernel32!LoadLibraryW.");
            return false;
        }

        uintptr_t k32Rva = reinterpret_cast<uintptr_t>(pLocalLoadLib) - reinterpret_cast<uintptr_t>(hLocalK32);
        duint remoteK32 = Script::Module::BaseFromName("kernel32.dll");
        if (remoteK32 == 0)
            remoteK32 = reinterpret_cast<duint>(hLocalK32);
        uint64_t remoteLoadLibW = static_cast<uint64_t>(remoteK32) + k32Rva;

        LPVOID remoteMem = VirtualAllocEx(hProc, nullptr, 131072, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!remoteMem)
        {
            _plugin_logprintf("[TraceViewerPlugin] InjectBootstrap: VirtualAllocEx failed (err=%u).\n", GetLastError());
            return false;
        }

        uint64_t remoteBlock   = reinterpret_cast<uint64_t>(remoteMem);
        uint64_t outHModAddr   = remoteBlock + 0x0200ULL;
        uint64_t savedBaseAddr = remoteBlock + 0x0208ULL;
        uint64_t savedLimAddr  = remoteBlock + 0x0210ULL;
        uint64_t dllPathAddr   = remoteBlock + 0x0300ULL;
        uint64_t stackLimit    = remoteBlock + 0x1000ULL;
        uint64_t stackTop      = remoteBlock + 0x1FF00ULL;

        SIZE_T written = 0;
        uint64_t zeroQ = 0;
        SIZE_T pathBytes = (dllPath.size() + 1) * sizeof(wchar_t);
        if (!WriteProcessMemory(hProc, reinterpret_cast<LPVOID>(outHModAddr), &zeroQ, 8, &written) ||
            !WriteProcessMemory(hProc, reinterpret_cast<LPVOID>(savedBaseAddr), &zeroQ, 8, &written) ||
            !WriteProcessMemory(hProc, reinterpret_cast<LPVOID>(savedLimAddr), &zeroQ, 8, &written) ||
            !WriteProcessMemory(hProc, reinterpret_cast<LPVOID>(dllPathAddr), dllPath.c_str(), pathBytes, &written))
        {
            _plugin_logprintf("[TraceViewerPlugin] InjectBootstrap: WriteProcessMemory (data) failed (err=%u).\n", GetLastError());
            VirtualFreeEx(hProc, remoteMem, 0, MEM_RELEASE);
            return false;
        }

        uint8_t stub[256]{};
        size_t sp = 0;
        auto emitMovRaxFromGs = [&](uint32_t tebOff) {
            stub[sp++] = 0x65; stub[sp++] = 0x48; stub[sp++] = 0x8B; stub[sp++] = 0x04; stub[sp++] = 0x25;
            AppendMemU32(stub, sp, tebOff);
        };
        auto emitMovGsFromRax = [&](uint32_t tebOff) {
            stub[sp++] = 0x65; stub[sp++] = 0x48; stub[sp++] = 0x89; stub[sp++] = 0x04; stub[sp++] = 0x25;
            AppendMemU32(stub, sp, tebOff);
        };

        // Save TEB->StackBase (gs:[0x08]) and TEB->StackLimit (gs:[0x10]) before moving RSP
        emitMovRaxFromGs(0x08);
        AppendMemU16(stub, sp, 0xBA48); AppendMemU64(stub, sp, savedBaseAddr);
        stub[sp++] = 0x48; stub[sp++] = 0x89; stub[sp++] = 0x02; // mov [rdx], rax
        emitMovRaxFromGs(0x10);
        AppendMemU16(stub, sp, 0xBA48); AppendMemU64(stub, sp, savedLimAddr);
        stub[sp++] = 0x48; stub[sp++] = 0x89; stub[sp++] = 0x02; // mov [rdx], rax

        // Point TEB->StackBase/StackLimit at the bootstrap stack while LoadLibraryW runs
        AppendMemU16(stub, sp, 0xB848); AppendMemU64(stub, sp, stackTop);
        emitMovGsFromRax(0x08);
        AppendMemU16(stub, sp, 0xB848); AppendMemU64(stub, sp, stackLimit);
        emitMovGsFromRax(0x10);

        // mov rsp, stackTop; sub rsp, 0x20
        AppendMemU16(stub, sp, 0xBC48); AppendMemU64(stub, sp, stackTop);
        stub[sp++] = 0x48; stub[sp++] = 0x83; stub[sp++] = 0xEC; stub[sp++] = 0x20;
        // mov rcx, dllPathAddr; mov rax, remoteLoadLibW; call rax
        AppendMemU16(stub, sp, 0xB948); AppendMemU64(stub, sp, dllPathAddr);
        AppendMemU16(stub, sp, 0xB848); AppendMemU64(stub, sp, remoteLoadLibW);
        stub[sp++] = 0xFF; stub[sp++] = 0xD0;
        // mov rdx, outHModAddr; mov [rdx], rax
        AppendMemU16(stub, sp, 0xBA48); AppendMemU64(stub, sp, outHModAddr);
        stub[sp++] = 0x48; stub[sp++] = 0x89; stub[sp++] = 0x02;

        // Restore TEB->StackBase/StackLimit cleanly before trapping
        AppendMemU16(stub, sp, 0xBA48); AppendMemU64(stub, sp, savedBaseAddr);
        stub[sp++] = 0x48; stub[sp++] = 0x8B; stub[sp++] = 0x02; // mov rax, [rdx]
        emitMovGsFromRax(0x08);
        AppendMemU16(stub, sp, 0xBA48); AppendMemU64(stub, sp, savedLimAddr);
        stub[sp++] = 0x48; stub[sp++] = 0x8B; stub[sp++] = 0x02; // mov rax, [rdx]
        emitMovGsFromRax(0x10);

        duint trapAddr = static_cast<duint>(remoteBlock + sp);
        stub[sp++] = 0x90;
        stub[sp++] = 0xEB; stub[sp++] = 0xFE;

        if (!WriteProcessMemory(hProc, remoteMem, stub, sp, &written) || written != sp)
        {
            _plugin_logprintf("[TraceViewerPlugin] InjectBootstrap: WriteProcessMemory (stub) failed (err=%u).\n", GetLastError());
            VirtualFreeEx(hProc, remoteMem, 0, MEM_RELEASE);
            return false;
        }
        FlushInstructionCache(hProc, remoteMem, sp);

        if (DbgFunctions() && DbgFunctions()->MemUpdateMap)
            DbgFunctions()->MemUpdateMap();

        if (!Script::Debug::SetBreakpoint(trapAddr))
        {
            _plugin_logprintf("[TraceViewerPlugin] InjectBootstrap: SetBreakpoint(0x%llX) failed.\n",
                static_cast<unsigned long long>(trapAddr));
            VirtualFreeEx(hProc, remoteMem, 0, MEM_RELEASE);
            return false;
        }

        uint32_t savedLastError = 0;
        uint64_t tebLastErrorAddr = 0;
        {
            using NtQitFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
            HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
            auto pNtQit = hNtdll ? reinterpret_cast<NtQitFn>(GetProcAddress(hNtdll, "NtQueryInformationThread")) : nullptr;
            struct ThreadBasicInfo { LONG ExitStatus; ULONG Pad0; uint64_t TebBaseAddress; uint64_t ClientId[2]; ULONG_PTR AffinityMask; LONG Priority; LONG BasePriority; };
            ThreadBasicInfo tbi{};
            if (pNtQit && pNtQit(hThread, 0, &tbi, sizeof(tbi), nullptr) == 0 && tbi.TebBaseAddress >= 0x10000)
            {
                SIZE_T gotErr = 0;
                uint64_t addr = tbi.TebBaseAddress + 0x68ULL;
                if (ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(addr), &savedLastError, 4, &gotErr) && gotErr == 4)
                    tebLastErrorAddr = addr;
            }
        }

        CONTEXT runCtx = origCtx;
        runCtx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        runCtx.Rip = remoteBlock;
        runCtx.EFlags = static_cast<DWORD>(origCpu.rflags & ~0x100ULL);
        SetThreadContext(hThread, &runCtx);
        Script::Register::SetRIP(static_cast<duint>(remoteBlock));
        Script::Register::SetCFLAGS(static_cast<duint>(origCpu.rflags & ~0x100ULL));

        DWORD traceTid = DbgGetThreadId();
        for (int attempt = 0; attempt < 128; ++attempt)
        {
            duint curRipPre = Script::Register::GetRIP();
            DWORD curTidPre = DbgGetThreadId();
            bool passExc = (attempt > 0) && ShouldPassLastException(curTidPre, curRipPre);
            ResetLastDebugEvent();
            if (!passExc)
                Script::Debug::Run();
            else if (!DbgCmdExecDirect("erun"))
                Script::Debug::Run();
            Script::Debug::Wait();
            if (!DbgIsDebugging())
                break;
            if (DbgGetThreadId() == traceTid && Script::Register::GetRIP() == trapAddr)
                break;
        }

        Script::Debug::DeleteBreakpoint(trapAddr);

        uint64_t hMod = 0;
        SIZE_T got = 0;
        ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(outHModAddr), &hMod, 8, &got);

        VirtualFreeEx(hProc, remoteMem, 0, MEM_RELEASE);
        if (DbgIsDebugging())
        {
            if (tebLastErrorAddr != 0)
            {
                SIZE_T wrErr = 0;
                WriteProcessMemory(hProc, reinterpret_cast<LPVOID>(tebLastErrorAddr), &savedLastError, 4, &wrErr);
            }
            if (DbgGetThreadId() != traceTid && traceTid != 0)
            {
                char swCmd[32]{};
                std::snprintf(swCmd, sizeof(swCmd), "switchthread %X", static_cast<unsigned>(traceTid));
                DbgCmdExecDirect(swCmd);
            }
            HANDLE curT = DbgGetThreadHandle();
            WritePausedCpuState(curT ? curT : hThread, origCpu, origCtx);
        }

        if (hMod == 0)
        {
            _plugin_logputs("[TraceViewerPlugin] InjectBootstrap: remote LoadLibraryW returned NULL.");
            return false;
        }

        outRemoteBase = static_cast<duint>(hMod);
        return true;
    }

    bool AgentHost::EnsureRemoteAgentLoaded(
        HANDLE hProc,
        HANDLE hThread,
        DWORD pid,
        std::wstring& outDllPath,
        const CONTEXT& origCtx,
        const tvagent::AgentCpuState& origCpu,
        duint& outRemoteBase)
    {
        std::wstring dir;
        if (!GetSelfDirectoryW(dir))
        {
            _plugin_logputs("[TraceViewerPlugin] EnsureRemoteAgentLoaded: GetSelfDirectoryW failed.");
            return false;
        }

        outDllPath = dir + L"TraceAgent64.dll";
        if (GetFileAttributesW(outDllPath.c_str()) == INVALID_FILE_ATTRIBUTES)
        {
            _plugin_logprintf("[TraceViewerPlugin] EnsureRemoteAgentLoaded: missing '%s' (err=%u).\n",
                WideToUtf8(outDllPath).c_str(), GetLastError());
            return false;
        }

        if (!ResolveAgentRvas(outDllPath))
        {
            _plugin_logputs("[TraceViewerPlugin] EnsureRemoteAgentLoaded: ResolveAgentRvas failed.");
            return false;
        }

        // Fast-path cached remote module check (verify "MZ" signature is still mapped in target PID)
        if (m_loadedPid == pid && m_loadedRemoteBase != 0)
        {
            uint16_t mz = 0;
            SIZE_T got = 0;
            if (ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(m_loadedRemoteBase), &mz, 2, &got) &&
                got == 2 && mz == 0x5A4D)
            {
                outRemoteBase = m_loadedRemoteBase;
                return true;
            }
            m_loadedPid = 0;
            m_loadedRemoteBase = 0;
        }

        outRemoteBase = Script::Module::BaseFromName("TraceAgent64.dll");
        if (outRemoteBase != 0)
        {
            m_loadedPid = pid;
            m_loadedRemoteBase = outRemoteBase;
            return true;
        }

        if (InjectAgentViaBootstrapStub(hProc, hThread, outDllPath, origCtx, origCpu, outRemoteBase) &&
            outRemoteBase != 0)
        {
            m_loadedPid = pid;
            m_loadedRemoteBase = outRemoteBase;
            return true;
        }

        // Fallback to x64dbg built-in loadlib command if bootstrap failed
        std::string utf8Path = WideToUtf8(outDllPath);
        std::string cmd = (utf8Path.find(' ') == std::string::npos)
            ? ("loadlib " + utf8Path)
            : ("loadlib \"" + utf8Path + "\"");
        if (DbgCmdExecDirect(cmd.c_str()))
        {
            Script::Debug::Wait();
            if (DbgIsDebugging())
            {
                outRemoteBase = Script::Module::BaseFromName("TraceAgent64.dll");
                if (outRemoteBase == 0)
                {
                    m_moduleCache.Refresh();
                    outRemoteBase = Script::Module::BaseFromName("TraceAgent64.dll");
                }
                if (outRemoteBase != 0)
                {
                    m_loadedPid = pid;
                    m_loadedRemoteBase = outRemoteBase;
                    return true;
                }
            }
        }

        _plugin_logputs("[TraceViewerPlugin] EnsureRemoteAgentLoaded: all injection attempts failed.");
        return false;
    }

    bool AgentHost::StartTrace(const AgentTraceConfig& config)
    {
        std::lock_guard lock(m_startMutex);
        if (m_tracing.load(std::memory_order_acquire))
            return false;

        if (!DbgIsDebugging() || DbgIsRunning() || DbgGetDebugEngine() == DebugEngineStaticEngine)
            return false;

        if (m_launchThread.joinable())
            m_launchThread.join();
        if (m_drainerThread.joinable())
            m_drainerThread.join();

        m_config = config;
        m_streamedRows.store(0, std::memory_order_release);
        m_stopDrainer.store(false, std::memory_order_release);
        m_agentDoneSignaled.store(false, std::memory_order_release);
        m_agentActive.store(false, std::memory_order_release);
        m_inNativeHandoff.store(false, std::memory_order_release);
        m_nativeHandoffTarget.store(0, std::memory_order_release);
        m_unrelatedEventCount.store(0, std::memory_order_release);
        m_handoffCount.store(0, std::memory_order_release);
        m_lastEventCode.store(0, std::memory_order_release);
        m_lastEventTid.store(0, std::memory_order_release);
        m_lastExcCode.store(0, std::memory_order_release);
        m_lastExcFirstChance.store(0, std::memory_order_release);
        m_lastExcAddr.store(0, std::memory_order_release);
        m_tracing.store(true, std::memory_order_release);

        m_launchThread = std::thread(&AgentHost::StartDrainerAndRun, this);
        return true;
    }

    void AgentHost::OnDebugEvent(const PLUG_CB_DEBUGEVENT* info)
    {
        if (!info || !info->DebugEvent)
            return;

        const DEBUG_EVENT* ev = info->DebugEvent;
        m_lastEventCode.store(ev->dwDebugEventCode, std::memory_order_release);
        m_lastEventTid.store(ev->dwThreadId, std::memory_order_release);
        if (ev->dwDebugEventCode == EXCEPTION_DEBUG_EVENT)
        {
            m_lastExcCode.store(ev->u.Exception.ExceptionRecord.ExceptionCode, std::memory_order_release);
            m_lastExcFirstChance.store(ev->u.Exception.dwFirstChance, std::memory_order_release);
            m_lastExcAddr.store(reinterpret_cast<uint64_t>(ev->u.Exception.ExceptionRecord.ExceptionAddress), std::memory_order_release);
        }
        else
        {
            m_lastExcCode.store(0, std::memory_order_release);
            m_lastExcFirstChance.store(0, std::memory_order_release);
            m_lastExcAddr.store(0, std::memory_order_release);
        }
    }

    void AgentHost::ResetLastDebugEvent()
    {
        m_lastEventCode.store(0, std::memory_order_release);
        m_lastEventTid.store(0, std::memory_order_release);
        m_lastExcCode.store(0, std::memory_order_release);
        m_lastExcFirstChance.store(0, std::memory_order_release);
        m_lastExcAddr.store(0, std::memory_order_release);
    }

    bool AgentHost::HasEnabledUserBreakpointAt(duint addr) const
    {
        if (addr == 0)
            return false;

        if (DbgFunctions() && DbgFunctions()->GetBridgeBp)
        {
            static constexpr BPXTYPE kTypes[3] = { bp_normal, bp_hardware, bp_memory };
            for (BPXTYPE t : kTypes)
            {
                BRIDGEBP bp{};
                if (DbgFunctions()->GetBridgeBp(t, addr, &bp) && bp.enabled)
                    return true;
            }
            return false;
        }

        return (DbgGetBpxTypeAt(addr) & (bp_normal | bp_hardware | bp_memory)) != 0;
    }

    bool AgentHost::ShouldPassLastException(DWORD curTid, duint curRip) const
    {
        if (HasEnabledUserBreakpointAt(curRip))
            return false;

        if (m_lastEventCode.load(std::memory_order_acquire) != EXCEPTION_DEBUG_EVENT ||
            m_lastEventTid.load(std::memory_order_acquire) != curTid ||
            m_lastExcFirstChance.load(std::memory_order_acquire) == 0)
        {
            return false;
        }

        DWORD exc = m_lastExcCode.load(std::memory_order_acquire);
        if (exc == EXCEPTION_BREAKPOINT ||
            exc == EXCEPTION_SINGLE_STEP ||
            exc == 0x4000001Fu || // STATUS_WX86_BREAKPOINT
            exc == 0x4000001Eu)   // STATUS_WX86_SINGLE_STEP
        {
            return false;
        }

        return true;
    }

    void AgentHost::DumpProcessThreadsSummary()
    {
        if (!DbgIsDebugging() || DbgIsRunning())
            return;

        DWORD pid = DbgGetProcessId();
        HANDLE hProc = m_hProc ? m_hProc : DbgGetProcessHandle();
        if (pid == 0 || !hProc)
            return;

        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE)
            return;

        _plugin_logprintf("[TraceViewerPlugin] --- Thread Summary (pid=%u, traceTid=%u) ---\n",
            static_cast<unsigned>(pid), static_cast<unsigned>(m_traceThreadId));

        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        int listed = 0;
        if (Thread32First(snap, &te))
        {
            do
            {
                if (te.th32OwnerProcessID != pid)
                    continue;
                if (++listed > 64)
                    break;

                HANDLE hT = OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
                if (!hT)
                {
                    _plugin_logprintf("  TID %u%s: <OpenThread failed err=%u>\n",
                        static_cast<unsigned>(te.th32ThreadID),
                        (te.th32ThreadID == m_traceThreadId) ? " *TRACE*" : "",
                        GetLastError());
                    continue;
                }

                CONTEXT tctx{};
                tctx.ContextFlags = CONTEXT_CONTROL;
                if (GetThreadContext(hT, &tctx))
                {
                    std::string ripSym = ResolveApiName(hProc, static_cast<duint>(tctx.Rip));
                    uint64_t stackWords[64]{};
                    SIZE_T got = 0;
                    std::string callers;
                    if (ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(tctx.Rsp), stackWords, sizeof(stackWords), &got) && got >= 8)
                    {
                        size_t nWords = got / 8;
                        int found = 0;
                        for (size_t i = 0; i < nWords && found < 3; ++i)
                        {
                            CachedModule mod{};
                            if (stackWords[i] >= 0x10000 && m_moduleCache.FindModule(static_cast<duint>(stackWords[i]), mod) && !mod.isSystem)
                            {
                                char cbuf[96]{};
                                std::snprintf(cbuf, sizeof(cbuf), "%s%s+0x%llX",
                                    (found > 0) ? ", " : "",
                                    mod.name.c_str(),
                                    static_cast<unsigned long long>(stackWords[i] - mod.base));
                                callers += cbuf;
                                ++found;
                            }
                        }
                    }
                    _plugin_logprintf("  TID %u%s: RIP=0x%llX (%s)%s%s\n",
                        static_cast<unsigned>(te.th32ThreadID),
                        (te.th32ThreadID == m_traceThreadId) ? " *TRACE*" : "",
                        static_cast<unsigned long long>(tctx.Rip),
                        ripSym.c_str(),
                        callers.empty() ? "" : " | callers: ",
                        callers.c_str());
                }
                CloseHandle(hT);
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);
    }

    void AgentHost::RequestStop()
    {
        if (m_hdr)
            InterlockedExchange(&m_hdr->stopRequested, 1);
    }

    void AgentHost::RequestStopFromUser()
    {
        RequestStop();
        if (!m_tracing.load(std::memory_order_acquire))
            return;

        LogDetailedStatus();
        if (m_inNativeHandoff.load(std::memory_order_acquire))
        {
            if (DbgIsDebugging() && DbgIsRunning())
            {
                _plugin_logputs("[TraceViewerPlugin] Agent is in native blocking-API handoff; pausing debuggee...");
                Script::Debug::Pause();
                for (int i = 0; i < 20 && DbgIsDebugging() && DbgIsRunning(); ++i)
                    Sleep(15);
            }
            if (DbgIsDebugging() && !DbgIsRunning())
                DumpProcessThreadsSummary();
            return;
        }

        // If agent is currently executing, give it a brief moment to return on its own before pausing the debuggee.
        for (int i = 0; i < 10 && m_agentActive.load(std::memory_order_acquire); ++i)
            Sleep(25);

        if (m_agentActive.load(std::memory_order_acquire) && DbgIsDebugging() && DbgIsRunning())
        {
            _plugin_logputs("[TraceViewerPlugin] Agent did not exit immediately (likely blocked in native API); pausing debuggee...");
            Script::Debug::Pause();
            for (int i = 0; i < 20 && DbgIsDebugging() && DbgIsRunning(); ++i)
                Sleep(15);
        }
        if (DbgIsDebugging() && !DbgIsRunning())
            DumpProcessThreadsSummary();
    }

    void AgentHost::LogDetailedStatus()
    {
        if (!m_hdr)
        {
            _plugin_logprintf("[TraceViewerPlugin] JIT Status: active=%d, streamed=%u, pipe=%s\n",
                m_tracing.load(std::memory_order_acquire) ? 1 : 0,
                m_streamedRows.load(std::memory_order_acquire),
                m_pipeClient.IsConnected() ? "yes" : "no");
            return;
        }

        uint64_t agentSteps = static_cast<uint64_t>(InterlockedCompareExchange64(
            reinterpret_cast<volatile LONG64*>(&m_hdr->totalSteps), 0, 0));
        uint64_t rW = static_cast<uint64_t>(InterlockedCompareExchange64(
            reinterpret_cast<volatile LONG64*>(&m_hdr->ringWritePos), 0, 0));
        uint64_t rR = static_cast<uint64_t>(InterlockedCompareExchange64(
            reinterpret_cast<volatile LONG64*>(&m_hdr->ringReadPos), 0, 0));
        uint64_t liveRip = static_cast<uint64_t>(InterlockedCompareExchange64(
            reinterpret_cast<volatile LONG64*>(&m_hdr->liveRip), 0, 0));
        uint64_t activeApi = static_cast<uint64_t>(InterlockedCompareExchange64(
            reinterpret_cast<volatile LONG64*>(&m_hdr->activeApiTarget), 0, 0));
        uint64_t handoffTarget = m_nativeHandoffTarget.load(std::memory_order_acquire);
        LONG done = InterlockedCompareExchange(&m_hdr->agentDone, 0, 0);
        LONG exitCode = InterlockedCompareExchange(&m_hdr->exitReasonCode, 0, 0);
        LONG stopReq = InterlockedCompareExchange(&m_hdr->stopRequested, 0, 0);

        std::string apiStr = activeApi ? ResolveApiName(m_hProc, static_cast<duint>(activeApi)) : "none";
        std::string handoffStr = handoffTarget ? ResolveApiName(m_hProc, static_cast<duint>(handoffTarget)) : "none";
        _plugin_logprintf("[TraceViewerPlugin] JIT Status: agentSteps=%llu, streamed=%u, ringW=%llu, ringR=%llu, liveRip=0x%llX, activeApi=%s, inHandoff=%d(%s), handoffs=%u, otherEvents=%u, lastExc=0x%lX(tid=%u), done=%ld, exit=%s, stopReq=%ld, pipe=%s\n",
            static_cast<unsigned long long>(agentSteps),
            m_streamedRows.load(std::memory_order_acquire),
            static_cast<unsigned long long>(rW),
            static_cast<unsigned long long>(rR),
            static_cast<unsigned long long>(liveRip),
            apiStr.c_str(),
            m_inNativeHandoff.load(std::memory_order_acquire) ? 1 : 0,
            handoffStr.c_str(),
            m_handoffCount.load(std::memory_order_acquire),
            m_unrelatedEventCount.load(std::memory_order_acquire),
            static_cast<unsigned long>(m_lastExcCode.load(std::memory_order_acquire)),
            static_cast<unsigned>(m_lastEventTid.load(std::memory_order_acquire)),
            done,
            ExitReasonToString(exitCode),
            stopReq,
            m_pipeClient.IsConnected() ? "yes" : "no");
    }

    void AgentHost::ForceStopOnDebugEnd(const char* reason)
    {
        if (!m_tracing.load(std::memory_order_acquire))
            return;

        if (m_hdr)
            InterlockedExchange(&m_hdr->stopRequested, 1);

        if (m_remoteDoneTrap != 0 && DbgIsDebugging())
            Script::Debug::DeleteBreakpoint(m_remoteDoneTrap);

        FinishAgentTrace(false, reason);
    }

    void AgentHost::RestoreUiAndLog()
    {
        if (m_logDisabledByUs) { GuiEnableLog(); m_logDisabledByUs = false; }
        if (m_guiDisabledByUs) { GuiUpdateEnable(true); m_guiDisabledByUs = false; }
        GuiUpdateAllViews();
    }

    void AgentHost::StartDrainerAndRun()
    {
        {
            std::lock_guard symLock(m_symbolCacheMutex);
            m_apiSymbolCache.clear();
            m_moduleExportCache.clear();
        }
        m_disabledStartBpAddr = 0;

        m_hProc = DbgGetProcessHandle();
        m_hThread = DbgGetThreadHandle();
        m_traceThreadId = DbgGetThreadId();
        DWORD pid = DbgGetProcessId();
        DEBUG_ENGINE eng = DbgGetDebugEngine();

        tvagent::AgentCpuState origCpu{};
        if (!m_hProc || !m_hThread || !ReadPausedCpuState(m_hThread, origCpu, m_origCtx))
        {
            m_tracing.store(false, std::memory_order_release);
            _plugin_logputs("[TraceViewerPlugin] JIT start failed: could not read paused thread context.");
            return;
        }

        // Disable user software BP at startRip BEFORE bootstrap & JIT run so debuggee never hits CC during setup
        duint startRip = static_cast<duint>(origCpu.rip);
        if ((DbgGetBpxTypeAt(startRip) & bp_normal) != 0)
        {
            BRIDGEBP bp{};
            if (DbgFunctions()->GetBridgeBp && DbgFunctions()->GetBridgeBp(bp_normal, startRip, &bp) && bp.enabled)
            {
                char cmd[64]{};
                std::snprintf(cmd, sizeof(cmd), "bd 0x%llX", static_cast<unsigned long long>(startRip));
                if (DbgCmdExecDirect(cmd))
                    m_disabledStartBpAddr = startRip;
            }
        }

        std::wstring dllPath;
        if (!EnsureRemoteAgentLoaded(m_hProc, m_hThread, pid, dllPath, m_origCtx, origCpu, m_remoteBase))
        {
            if (m_disabledStartBpAddr != 0 && DbgIsDebugging())
            {
                char cmd[64]{};
                std::snprintf(cmd, sizeof(cmd), "be 0x%llX", static_cast<unsigned long long>(m_disabledStartBpAddr));
                DbgCmdExecDirect(cmd);
                m_disabledStartBpAddr = 0;
            }
            m_agentActive.store(false, std::memory_order_release);
            m_tracing.store(false, std::memory_order_release);
            _plugin_logputs("[TraceViewerPlugin] TraceAgent64.dll injection failed; use Safe Debugger trace instead.");
            if (m_pipeClient.IsConnected())
            {
                std::vector<uint8_t> logPayload;
                AppendStr16(logPayload, "TraceAgent64.dll injection failed; use Safe Debugger trace instead.");
                m_pipeClient.EnqueuePacket(MsgType::StatusLog, logPayload, false);
            }
            return;
        }

        m_moduleCache.Refresh();
        if (DbgFunctions() && DbgFunctions()->MemUpdateMap)
            DbgFunctions()->MemUpdateMap();

        m_remoteDoneTrap = m_remoteBase + m_rvaDoneTrap;
        duint remoteEntry = m_remoteBase + m_rvaEntry;

        _plugin_logprintf("[TraceViewerPlugin] In-Process JIT Agent active (engine=%s, base=0x%llX, entry=0x%llX).\n",
            DebugEngineName(eng),
            static_cast<unsigned long long>(m_remoteBase),
            static_cast<unsigned long long>(remoteEntry));
        if (m_pipeClient.IsConnected())
        {
            char msg[160]{};
            std::snprintf(msg, sizeof(msg), "In-Process JIT Agent active (engine=%s, base=0x%llX)",
                DebugEngineName(eng), static_cast<unsigned long long>(m_remoteBase));
            std::vector<uint8_t> logPayload;
            AppendStr16(logPayload, msg);
            m_pipeClient.EnqueuePacket(MsgType::StatusLog, logPayload, false);
        }

        // Keep x64dbg GUI and log responsive during in-process JIT execution (zero debugger stepping overhead)

        wchar_t shmName[64]{};
        std::swprintf(shmName, 64, L"Local\\TraceViewerAgent_%u", GetCurrentProcessId());
        if (m_hdr) { UnmapViewOfFile(m_hdr); m_hdr = nullptr; }
        if (m_hShm) { CloseHandle(m_hShm); m_hShm = nullptr; }

        m_hShm = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, tvagent::kSharedMemSize, shmName);
        if (!m_hShm)
        {
            FinishAgentTrace(false, "CreateFileMappingW failed");
            return;
        }
        m_hdr = static_cast<tvagent::AgentSharedHeader*>(MapViewOfFile(m_hShm, FILE_MAP_ALL_ACCESS, 0, 0, tvagent::kSharedMemSize));
        if (!m_hdr)
        {
            FinishAgentTrace(false, "MapViewOfFile failed");
            return;
        }
        std::memset(m_hdr, 0, tvagent::kHeaderSize);
        m_ring = reinterpret_cast<uint8_t*>(m_hdr) + tvagent::kHeaderSize;

        uint32_t sid = m_sessionId.fetch_add(1, std::memory_order_acq_rel) + 1;
        m_hdr->magic = tvagent::kAgentMagic;
        m_hdr->version = tvagent::kAgentVersion;
        m_hdr->sessionId = sid;
        m_hdr->maxSteps = m_config.maxSteps;
        m_hdr->stopAddress = m_config.stopAddress;
        m_hdr->skipSystemDlls = m_config.skipSystemDlls ? 1 : 0;
        m_hdr->skipNonMainModule = m_config.skipNonMainModule ? 1 : 0;
        m_hdr->captureXmm = m_config.captureXmm ? 1 : 0;
        m_hdr->captureApiStrings = m_config.captureApiStrings ? 1 : 0;
        m_hdr->mainModBase = m_moduleCache.MainBase();
        m_hdr->mainModEnd = m_moduleCache.MainBase() + m_moduleCache.MainSize();
        m_hdr->ringCapacity = tvagent::kRingCapacity;

        // Snapshot sorted module ranges into shared header
        auto snapshotModulesToHeader = [&](bool refreshCache) {
            if (refreshCache)
                m_moduleCache.Refresh();
            BridgeList<Script::Module::ModuleInfo> modList;
            if (Script::Module::GetList(&modList))
            {
                std::vector<tvagent::AgentModuleRange> mods;
                int cnt = modList.Count();
                mods.reserve(static_cast<size_t>(cnt));
                for (int i = 0; i < cnt; ++i)
                {
                    const auto& m = modList[i];
                    tvagent::AgentModuleRange mr{};
                    mr.base = m.base;
                    mr.end = m.base + m.size;
                    mr.isSystem = m_moduleCache.IsSystemAddress(m.base) ? 1 : 0;
                    mods.push_back(mr);
                }
                std::sort(mods.begin(), mods.end(), [](const auto& a, const auto& b) { return a.base < b.base; });
                uint32_t copyCnt = static_cast<uint32_t>(std::min<size_t>(mods.size(), tvagent::kMaxModules));
                m_hdr->moduleCount = copyCnt;
                if (copyCnt > 0)
                    std::memcpy(m_hdr->modules, mods.data(), copyCnt * sizeof(tvagent::AgentModuleRange));
            }
        };
        snapshotModulesToHeader(false);

        // Snapshot active software user BPs so agent pauses accurately if hit
        {
            BPMAP bpmap{};
            if (DbgGetBpList(bp_normal, &bpmap) > 0 && bpmap.bp)
            {
                uint32_t outIdx = 0;
                for (int i = 0; i < bpmap.count && outIdx < tvagent::kMaxUserBps; ++i)
                {
                    if (bpmap.bp[i].enabled)
                        m_hdr->userBps[outIdx++] = bpmap.bp[i].addr;
                }
                m_hdr->userBpCount = outIdx;
                BridgeFree(bpmap.bp);
            }
        }

        m_hdr->cpu = origCpu;

        auto armDoneTrap = [&]() -> bool {
            if (m_remoteDoneTrap == 0 || !DbgIsDebugging())
                return false;
            if (HasEnabledUserBreakpointAt(m_remoteDoneTrap))
                return true;
            if ((DbgGetBpxTypeAt(m_remoteDoneTrap) & bp_normal) != 0)
            {
                char cmd[64]{};
                std::snprintf(cmd, sizeof(cmd), "be 0x%llX", static_cast<unsigned long long>(m_remoteDoneTrap));
                if (DbgCmdExecDirect(cmd))
                    return true;
            }
            if (Script::Debug::SetBreakpoint(m_remoteDoneTrap))
                return true;
            if (DbgFunctions() && DbgFunctions()->MemUpdateMap)
                DbgFunctions()->MemUpdateMap();
            return Script::Debug::SetBreakpoint(m_remoteDoneTrap);
        };

        auto disarmDoneTrap = [&]() {
            if (DbgIsDebugging() && m_remoteDoneTrap != 0 && (DbgGetBpxTypeAt(m_remoteDoneTrap) & bp_normal) != 0)
                Script::Debug::DeleteBreakpoint(m_remoteDoneTrap);
        };

        if (!armDoneTrap())
        {
            RestoreUiAndLog();
            _plugin_logprintf("[TraceViewerPlugin] Failed to set AgentDoneTrap breakpoint @ 0x%llX.\n",
                static_cast<unsigned long long>(m_remoteDoneTrap));
            if (m_pipeClient.IsConnected())
            {
                std::vector<uint8_t> logPayload;
                AppendStr16(logPayload, "Failed to set AgentDoneTrap breakpoint.");
                m_pipeClient.EnqueuePacket(MsgType::StatusLog, logPayload, false);
            }
            if (m_disabledStartBpAddr != 0 && DbgIsDebugging())
            {
                char cmd[64]{};
                std::snprintf(cmd, sizeof(cmd), "be 0x%llX", static_cast<unsigned long long>(m_disabledStartBpAddr));
                DbgCmdExecDirect(cmd);
                m_disabledStartBpAddr = 0;
            }
            UnmapViewOfFile(m_hdr); m_hdr = nullptr;
            CloseHandle(m_hShm); m_hShm = nullptr;
            m_ring = nullptr;
            m_tracing.store(false, std::memory_order_release);
            return;
        }

        // Notify TraceViewer of TraceStart
        std::string targetName = m_moduleCache.MainName();
        if (targetName.empty()) targetName = "x64dbg_jit";
        {
            std::vector<uint8_t> startPayload;
            AppendU32(startPayload, sid);
            AppendU32(startPayload, pid);
            AppendU32(startPayload, m_traceThreadId);
            AppendU64(startPayload, startRip);
            AppendU64(startPayload, m_moduleCache.MainBase());
            AppendU64(startPayload, m_moduleCache.MainSize());
            AppendU8(startPayload, m_config.skipSystemDlls ? 1 : 0);
            AppendU8(startPayload, m_config.skipNonMainModule ? 1 : 0);
            AppendU16(startPayload, 0);
            AppendStr16(startPayload, targetName);
            m_pipeClient.EnqueuePacket(MsgType::TraceStart, startPayload, true);
        }

        m_traceStartTick = GetTickCount64();
        m_drainerThread = std::thread(&AgentHost::DrainerThreadProc, this);

        // Resolve remote ntdll!RtlRestoreContext and ntdll!DbgBreakPoint once
        duint remoteRtlRestoreContext = 0;
        duint remoteDbgBreakPoint = 0;
        if (HMODULE hLocalNtdll = GetModuleHandleW(L"ntdll.dll"))
        {
            duint remoteNtdll = Script::Module::BaseFromName("ntdll.dll");
            if (remoteNtdll != 0)
            {
                if (FARPROC pLocalRestore = GetProcAddress(hLocalNtdll, "RtlRestoreContext"))
                {
                    remoteRtlRestoreContext = remoteNtdll +
                        (reinterpret_cast<uintptr_t>(pLocalRestore) - reinterpret_cast<uintptr_t>(hLocalNtdll));
                }
                if (FARPROC pLocalDbgBreak = GetProcAddress(hLocalNtdll, "DbgBreakPoint"))
                {
                    remoteDbgBreakPoint = remoteNtdll +
                        (reinterpret_cast<uintptr_t>(pLocalDbgBreak) - reinterpret_cast<uintptr_t>(hLocalNtdll));
                }
            }
        }

        auto runAndWait = [this](bool passException) -> bool {
            ResetLastDebugEvent();
            bool started = false;
            if (passException)
                started = DbgCmdExecDirect("erun");
            if (!started)
                started = DbgCmdExecDirect("run");
            if (started)
                Script::Debug::Wait();
            return started;
        };

        auto resumeOrPassException = [this, &runAndWait](DWORD tid, duint rip) -> bool {
            // Only pass genuine non-breakpoint first-chance exceptions via erun;
            // hardware/memory/software BPs and non-exception events MUST resume with Run()
            // so worker threads are never killed with DBG_EXCEPTION_NOT_HANDLED!
            bool pass = ShouldPassLastException(tid, rip);
            runAndWait(pass);
            return pass;
        };

        auto launchAgentEntry = [&](const tvagent::AgentCpuState& cpuState, const CONTEXT& baseCtx) -> bool {
            if (!armDoneTrap())
            {
                _plugin_logprintf("[TraceViewerPlugin] Failed to re-arm AgentDoneTrap @ 0x%llX.\n",
                    static_cast<unsigned long long>(m_remoteDoneTrap));
                return false;
            }
            if (DbgGetThreadId() != m_traceThreadId && m_traceThreadId != 0)
            {
                char swCmd[32]{};
                std::snprintf(swCmd, sizeof(swCmd), "switchthread %X", static_cast<unsigned>(m_traceThreadId));
                DbgCmdExecDirect(swCmd);
            }
            HANDLE curThread = DbgGetThreadHandle();
            if (!curThread) curThread = m_hThread;

            CONTEXT launchCtx = baseCtx;
            launchCtx.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL | CONTEXT_FLOATING_POINT;
            launchCtx.Rip = remoteEntry;
            launchCtx.Rcx = static_cast<DWORD64>(GetCurrentProcessId());
            launchCtx.EFlags = static_cast<DWORD>(cpuState.rflags & ~0x100ULL);
            SetThreadContext(curThread, &launchCtx);
            Script::Register::SetRCX(static_cast<duint>(GetCurrentProcessId()));
            Script::Register::SetRIP(remoteEntry);
            Script::Register::SetCFLAGS(static_cast<duint>(cpuState.rflags & ~0x100ULL));

            m_agentActive.store(true, std::memory_order_release);
            bool ran = runAndWait(false);
            if (!ran)
            {
                _plugin_logprintf("[TraceViewerPlugin] Failed to launch AgentEntry (run returned false, running=%d, rip=0x%llX).\n",
                    DbgIsRunning() ? 1 : 0,
                    static_cast<unsigned long long>(Script::Register::GetRIP()));
            }
            return ran;
        };

        tvagent::AgentCpuState curLaunchCpu = origCpu;
        CONTEXT curBaseCtx = m_origCtx;

        for (int handoffIter = 0; handoffIter < 65536 && DbgIsDebugging() && m_hdr; ++handoffIter)
        {
            if (!launchAgentEntry(curLaunchCpu, curBaseCtx))
                break;

            int unrelatedContinues = 0;
            int agentExcPasses = 0;
            int stopRetries = 0;
            int loggedOtherPauses = 0;
            int agentNonExcEvents = 0;
            bool loggedUnrelatedStop = false;
            while (DbgIsDebugging() && m_hdr)
            {
                DWORD curTid = DbgGetThreadId();
                duint curRip = Script::Register::GetRIP();
                LONG doneFlag = InterlockedCompareExchange(&m_hdr->agentDone, 0, 0);
                uint64_t activeApi = static_cast<uint64_t>(InterlockedCompareExchange64(
                    reinterpret_cast<volatile LONG64*>(&m_hdr->activeApiTarget), 0, 0));
                uint64_t arenaBase = static_cast<uint64_t>(InterlockedCompareExchange64(
                    reinterpret_cast<volatile LONG64*>(&m_hdr->arenaBase), 0, 0));
                uint64_t arenaSize = static_cast<uint64_t>(InterlockedCompareExchange64(
                    reinterpret_cast<volatile LONG64*>(&m_hdr->arenaSize), 0, 0));

                if (doneFlag != 0 && curTid == m_traceThreadId &&
                    curRip >= m_remoteDoneTrap && curRip <= m_remoteDoneTrap + 8)
                {
                    break;
                }

                if (curTid != m_traceThreadId)
                {
                    m_unrelatedEventCount.fetch_add(1, std::memory_order_acq_rel);
                    bool stopping = InterlockedCompareExchange(&m_hdr->stopRequested, 0, 0) != 0;
                    if (stopping)
                    {
                        if (!loggedUnrelatedStop)
                        {
                            _plugin_logprintf("[TraceViewerPlugin] Unrelated thread event (tid=%u != %u) during stop; waiting for trace thread...\n",
                                static_cast<unsigned>(curTid), static_cast<unsigned>(m_traceThreadId));
                            loggedUnrelatedStop = true;
                        }
                        if (++stopRetries > 64)
                            break;
                    }
                    else if (++unrelatedContinues > 2048)
                    {
                        _plugin_logprintf("[TraceViewerPlugin] Aborting JIT wait after %d unrelated thread events (last tid=%u).\n",
                            unrelatedContinues - 1, static_cast<unsigned>(curTid));
                        InterlockedExchange(&m_hdr->stopRequested, 1);
                        break;
                    }
                    bool willPassExc = ShouldPassLastException(curTid, curRip);
                    if (loggedOtherPauses < 24)
                    {
                        std::string ripSym = ResolveApiName(m_hProc, curRip);
                        _plugin_logprintf("[TraceViewerPlugin] Other thread pause: tid=%u, ev=%u, exc=0x%lX, rip=0x%llX (%s) -> %s\n",
                            static_cast<unsigned>(curTid),
                            static_cast<unsigned>(m_lastEventCode.load(std::memory_order_acquire)),
                            static_cast<unsigned long>(m_lastExcCode.load(std::memory_order_acquire)),
                            static_cast<unsigned long long>(curRip),
                            ripSym.c_str(),
                            willPassExc ? "erun" : "run");
                        ++loggedOtherPauses;
                    }
                    resumeOrPassException(curTid, curRip);
                    continue;
                }

                bool inAgentDll = (curRip >= m_remoteBase && curRip < m_remoteBase + 0x200000ULL);
                bool inRwxArena = (arenaBase != 0 && curRip >= arenaBase && curRip < arenaBase + arenaSize);
                if (inAgentDll || inRwxArena)
                {
                    _plugin_logprintf("[TraceViewerPlugin] Paused inside %s @ 0x%llX (done=%ld, activeApi=0x%llX); passing to agent handler...\n",
                        inRwxArena ? "RWX arena" : "TraceAgent64",
                        static_cast<unsigned long long>(curRip),
                        doneFlag,
                        static_cast<unsigned long long>(activeApi));
                    if (++agentExcPasses > 24)
                    {
                        InterlockedExchange(&m_hdr->stopRequested, 1);
                        break;
                    }
                    if (agentExcPasses >= 4)
                        InterlockedExchange(&m_hdr->stopRequested, 1);
                    resumeOrPassException(curTid, curRip);
                    continue;
                }

                DWORD evCode = m_lastEventCode.load(std::memory_order_acquire);
                if (InterlockedCompareExchange(&m_hdr->stopRequested, 0, 0) == 0 &&
                    !HasEnabledUserBreakpointAt(curRip) &&
                    (evCode == LOAD_DLL_DEBUG_EVENT || evCode == UNLOAD_DLL_DEBUG_EVENT ||
                     evCode == CREATE_THREAD_DEBUG_EVENT || evCode == EXIT_THREAD_DEBUG_EVENT ||
                     evCode == OUTPUT_DEBUG_STRING_EVENT) &&
                    ++agentNonExcEvents <= 256)
                {
                    runAndWait(false);
                    continue;
                }

                if (activeApi != 0 &&
                    InterlockedCompareExchange(&m_hdr->stopRequested, 0, 0) == 0 &&
                    !HasEnabledUserBreakpointAt(curRip) &&
                    ++agentExcPasses <= 24)
                {
                    _plugin_logprintf("[TraceViewerPlugin] Exception/event inside skipped API @ 0x%llX (activeApi=0x%llX); continuing...\n",
                        static_cast<unsigned long long>(curRip),
                        static_cast<unsigned long long>(activeApi));
                    resumeOrPassException(curTid, curRip);
                    continue;
                }

                _plugin_logprintf("[TraceViewerPlugin] Paused outside TraceAgent64 @ 0x%llX (tid=%u, ev=%u, exc=0x%lX, done=%ld, activeApi=0x%llX).\n",
                    static_cast<unsigned long long>(curRip),
                    static_cast<unsigned>(curTid),
                    static_cast<unsigned>(evCode),
                    static_cast<unsigned long>(m_lastExcCode.load(std::memory_order_acquire)),
                    doneFlag,
                    static_cast<unsigned long long>(activeApi));
                break;
            }

            m_agentActive.store(false, std::memory_order_release);
            // Always disarm AgentDoneTrap BEFORE redirecting RIP away from AgentDoneTrap,
            // otherwise GleeBug may single-step (TF=1) the redirected instruction!
            disarmDoneTrap();

            // Handle ExitHandoffBlockingApi / ExitHandoffUnwind
            if (DbgIsDebugging() && m_hdr &&
                InterlockedCompareExchange(&m_hdr->agentDone, 0, 0) != 0)
            {
                LONG exitReason = InterlockedCompareExchange(&m_hdr->exitReasonCode, 0, 0);

                // 1. Native blocking wait API handoff (e.g. SleepConditionVariableCS / WaitForSingleObject)
                if (exitReason == tvagent::ExitHandoffBlockingApi)
                {
                    m_handoffCount.fetch_add(1, std::memory_order_acq_rel);
                    if (DbgGetThreadId() != m_traceThreadId && m_traceThreadId != 0)
                    {
                        char swCmd[32]{};
                        std::snprintf(swCmd, sizeof(swCmd), "switchthread %X", static_cast<unsigned>(m_traceThreadId));
                        DbgCmdExecDirect(swCmd);
                    }
                    HANDLE curThread = DbgGetThreadHandle();
                    if (!curThread) curThread = m_hThread;
                    WritePausedCpuState(curThread, m_hdr->cpu, curBaseCtx);

                    duint retIp = static_cast<duint>(m_hdr->handoffReturnIp);
                    uint64_t handoffTarget = m_hdr->handoffTarget;
                    uint32_t handoffRowId = m_hdr->handoffApiRowId;

                    BRIDGEBP retBpInfo{};
                    bool hasExistingNormalRet = (retIp != 0 && DbgFunctions() && DbgFunctions()->GetBridgeBp &&
                                                 DbgFunctions()->GetBridgeBp(bp_normal, retIp, &retBpInfo));
                    bool hadEnabledUserBpRet = hasExistingNormalRet
                        ? retBpInfo.enabled
                        : (retIp != 0 && (DbgGetBpxTypeAt(retIp) & bp_normal) != 0);
                    bool enabledDisabledRetBp = false;
                    bool addedRetBp = false;
                    bool addedRetHwBp = false;

                    if (retIp != 0 && !hadEnabledUserBpRet)
                    {
                        if (hasExistingNormalRet && !retBpInfo.enabled)
                        {
                            char cmd[64]{};
                            std::snprintf(cmd, sizeof(cmd), "be 0x%llX", static_cast<unsigned long long>(retIp));
                            enabledDisabledRetBp = DbgCmdExecDirect(cmd);
                        }
                        else
                        {
                            addedRetBp = Script::Debug::SetBreakpoint(retIp);
                            if (!addedRetBp)
                            {
                                if (DbgFunctions() && DbgFunctions()->MemUpdateMap)
                                    DbgFunctions()->MemUpdateMap();
                                addedRetBp = Script::Debug::SetBreakpoint(retIp);
                            }
                            if (!addedRetBp && (DbgGetBpxTypeAt(retIp) & bp_hardware) == 0)
                            {
                                addedRetHwBp = Script::Debug::SetHardwareBreakpoint(retIp, Script::Debug::HardwareExecute);
                            }
                        }
                    }

                    auto clearRetBp = [&]() {
                        if (!DbgIsDebugging() || retIp == 0)
                        {
                            addedRetBp = false;
                            addedRetHwBp = false;
                            enabledDisabledRetBp = false;
                            return;
                        }
                        if (addedRetBp)
                        {
                            Script::Debug::DeleteBreakpoint(retIp);
                            addedRetBp = false;
                        }
                        if (addedRetHwBp)
                        {
                            Script::Debug::DeleteHardwareBreakpoint(retIp);
                            addedRetHwBp = false;
                        }
                        if (enabledDisabledRetBp)
                        {
                            char cmd[64]{};
                            std::snprintf(cmd, sizeof(cmd), "bd 0x%llX", static_cast<unsigned long long>(retIp));
                            DbgCmdExecDirect(cmd);
                            enabledDisabledRetBp = false;
                        }
                    };

                    bool haveRetTrap = (addedRetBp || addedRetHwBp || enabledDisabledRetBp || hadEnabledUserBpRet);
                    if (!haveRetTrap)
                    {
                        std::string tgtSym = ResolveApiName(m_hProc, static_cast<duint>(handoffTarget));
                        _plugin_logprintf("[TraceViewerPlugin] Blocking handoff FAILED to set return BP @ 0x%llX (target=0x%llX %s)!\n",
                            static_cast<unsigned long long>(retIp),
                            static_cast<unsigned long long>(handoffTarget),
                            tgtSym.c_str());
                    }

                    m_nativeHandoffTarget.store(handoffTarget, std::memory_order_release);
                    m_inNativeHandoff.store(true, std::memory_order_release);

                    bool reenterAgent = false;
                    if (haveRetTrap)
                    {
                        int traceExcPasses = 0;
                        int traceSingleSteps = 0;
                        int traceNonExcEvents = 0;
                        int zeroEventRetries = 0;
                        int runFailRetries = 0;
                        int loggedWaitOtherPauses = 0;
                        bool passNextExc = false;

                        for (int bwIter = 0; DbgIsDebugging() &&
                             InterlockedCompareExchange(&m_hdr->stopRequested, 0, 0) == 0; ++bwIter)
                        {
                            bool ran = runAndWait(passNextExc);
                            passNextExc = false;
                            if (!ran)
                            {
                                if (++runFailRetries <= 3)
                                {
                                    _plugin_logprintf("[TraceViewerPlugin] Blocking handoff run failed (bwIter=%d, running=%d, rip=0x%llX); retrying...\n",
                                        bwIter,
                                        DbgIsRunning() ? 1 : 0,
                                        static_cast<unsigned long long>(Script::Register::GetRIP()));
                                    Sleep(5);
                                    continue;
                                }
                                break;
                            }
                            if (!DbgIsDebugging())
                                break;

                            DWORD tid = DbgGetThreadId();
                            duint rip = Script::Register::GetRIP();
                            DWORD evCode = m_lastEventCode.load(std::memory_order_acquire);
                            DWORD evTid = m_lastEventTid.load(std::memory_order_acquire);
                            DWORD excCode = m_lastExcCode.load(std::memory_order_acquire);
                            DWORD excFirst = m_lastExcFirstChance.load(std::memory_order_acquire);
                            uint64_t excAddr = m_lastExcAddr.load(std::memory_order_acquire);

                            if (InterlockedCompareExchange(&m_hdr->stopRequested, 0, 0) != 0)
                                break;

                            if (tid != m_traceThreadId)
                            {
                                m_unrelatedEventCount.fetch_add(1, std::memory_order_acq_rel);
                                if (remoteDbgBreakPoint != 0 && rip == remoteDbgBreakPoint &&
                                    evCode == EXCEPTION_DEBUG_EVENT && excCode == EXCEPTION_BREAKPOINT)
                                {
                                    _plugin_logprintf("[TraceViewerPlugin] Blocking handoff interrupted by manual debug break (tid=%u @ ntdll!DbgBreakPoint).\n",
                                        static_cast<unsigned>(tid));
                                    break;
                                }
                                // Do NOT log/cap if worker threads hit the shared retIp BP repeatedly;
                                // immediately resume them so native execution stays deadlock-free.
                                if (rip != retIp && loggedWaitOtherPauses < 16)
                                {
                                    std::string ripSym = ResolveApiName(m_hProc, rip);
                                    bool willPassExc = ShouldPassLastException(tid, rip);
                                    _plugin_logprintf("[TraceViewerPlugin] Handoff other thread pause: tid=%u, ev=%u, exc=0x%lX, rip=0x%llX (%s) -> %s\n",
                                        static_cast<unsigned>(tid),
                                        static_cast<unsigned>(evCode),
                                        static_cast<unsigned long>(excCode),
                                        static_cast<unsigned long long>(rip),
                                        ripSym.c_str(),
                                        willPassExc ? "erun" : "run");
                                    ++loggedWaitOtherPauses;
                                }
                                passNextExc = ShouldPassLastException(tid, rip);
                                continue;
                            }

                            if (retIp != 0 && rip == retIp)
                            {
                                reenterAgent = !hadEnabledUserBpRet;
                                break;
                            }

                            if (HasEnabledUserBreakpointAt(rip))
                            {
                                _plugin_logprintf("[TraceViewerPlugin] Blocking handoff hit user breakpoint @ 0x%llX.\n",
                                    static_cast<unsigned long long>(rip));
                                break;
                            }

                            if (evCode == LOAD_DLL_DEBUG_EVENT || evCode == UNLOAD_DLL_DEBUG_EVENT ||
                                evCode == CREATE_THREAD_DEBUG_EVENT || evCode == EXIT_THREAD_DEBUG_EVENT ||
                                evCode == OUTPUT_DEBUG_STRING_EVENT)
                            {
                                if (++traceNonExcEvents <= 256)
                                    continue;
                            }

                            if (evCode == EXCEPTION_DEBUG_EVENT && excCode == EXCEPTION_SINGLE_STEP && rip != retIp)
                            {
                                Script::Register::SetCFLAGS(Script::Register::GetCFLAGS() & ~0x100ULL);
                                if (traceSingleSteps < 4)
                                {
                                    std::string ripSym = ResolveApiName(m_hProc, rip);
                                    _plugin_logprintf("[TraceViewerPlugin] Ignoring stray single-step during blocking-API handoff @ 0x%llX (%s).\n",
                                        static_cast<unsigned long long>(rip),
                                        ripSym.c_str());
                                }
                                if (++traceSingleSteps <= 64)
                                    continue;
                            }

                            if (ShouldPassLastException(tid, rip) && ++traceExcPasses <= 64)
                            {
                                passNextExc = true;
                                continue;
                            }

                            if (evCode == 0 && rip == static_cast<duint>(handoffTarget) && ++zeroEventRetries <= 3)
                            {
                                _plugin_logprintf("[TraceViewerPlugin] Blocking handoff returned with no debug event @ 0x%llX; retrying...\n",
                                    static_cast<unsigned long long>(rip));
                                Sleep(5);
                                continue;
                            }

                            std::string ripSym = ResolveApiName(m_hProc, rip);
                            _plugin_logprintf("[TraceViewerPlugin] Trace thread paused unexpectedly during blocking-API handoff @ 0x%llX (%s) "
                                "[iter=%d, ev=%u, evTid=%u, exc=0x%lX, first=%u, excAddr=0x%llX, retIp=0x%llX, bpType=%u, swBp=%d, hwBp=%d].\n",
                                static_cast<unsigned long long>(rip),
                                ripSym.c_str(),
                                bwIter,
                                static_cast<unsigned>(evCode),
                                static_cast<unsigned>(evTid),
                                static_cast<unsigned long>(excCode),
                                static_cast<unsigned>(excFirst),
                                static_cast<unsigned long long>(excAddr),
                                static_cast<unsigned long long>(retIp),
                                static_cast<unsigned>(DbgGetBpxTypeAt(rip)),
                                addedRetBp ? 1 : 0,
                                addedRetHwBp ? 1 : 0);
                            break;
                        }
                    }

                    m_inNativeHandoff.store(false, std::memory_order_release);
                    m_nativeHandoffTarget.store(0, std::memory_order_release);
                    clearRetBp();

                    if (reenterAgent && DbgIsDebugging() && m_hdr &&
                        InterlockedCompareExchange(&m_hdr->stopRequested, 0, 0) == 0)
                    {
                        // Ensure drainer flushed the pre-call RecTypeApiCall before appending return value annotation
                        for (int w = 0; w < 50; ++w)
                        {
                            uint64_t rW = static_cast<uint64_t>(InterlockedCompareExchange64(
                                reinterpret_cast<volatile LONG64*>(&m_hdr->ringWritePos), 0, 0));
                            uint64_t rR = static_cast<uint64_t>(InterlockedCompareExchange64(
                                reinterpret_cast<volatile LONG64*>(&m_hdr->ringReadPos), 0, 0));
                            if (rW == rR)
                                break;
                            Sleep(1);
                        }

                        snapshotModulesToHeader(true);

                        if (DbgGetThreadId() != m_traceThreadId && m_traceThreadId != 0)
                        {
                            char swCmd[32]{};
                            std::snprintf(swCmd, sizeof(swCmd), "switchthread %X", static_cast<unsigned>(m_traceThreadId));
                            DbgCmdExecDirect(swCmd);
                        }
                        HANDLE tHandle = DbgGetThreadHandle();
                        if (!tHandle) tHandle = m_hThread;
                        if (ReadPausedCpuState(tHandle, curLaunchCpu, curBaseCtx))
                        {
                            char retBuf[32]{};
                            std::snprintf(retBuf, sizeof(retBuf), "-> RAX=0x%llX", static_cast<unsigned long long>(curLaunchCpu.gprs[0]));
                            std::vector<uint8_t> ann;
                            ann.reserve(40);
                            AppendU32(ann, m_hdr->sessionId);
                            AppendU32(ann, handoffRowId);
                            AppendU8(ann, 1);
                            AppendStr16(ann, retBuf);
                            m_pipeClient.EnqueuePacket(MsgType::TraceAnnotation, ann, true);

                            m_hdr->cpu = curLaunchCpu;
                            m_hdr->handoffReturnIp = 0;
                            m_hdr->handoffTarget = 0;
                            m_hdr->handoffApiRowId = 0;
                            InterlockedExchange(&m_hdr->exitReasonCode, tvagent::ExitRunning);
                            InterlockedExchange(&m_hdr->agentDone, 0);
                            continue;
                        }
                    }
                    break;
                }

                // 2. If agent handed off cleanly for native SEH / C++ throw / RtlUnwindEx, let OS unwind natively
                // until RtlRestoreContext lands back in traced code or the call returns to handoffReturnIp!
                if (exitReason == tvagent::ExitHandoffUnwind)
                {
                    m_handoffCount.fetch_add(1, std::memory_order_acq_rel);
                    if (DbgGetThreadId() != m_traceThreadId && m_traceThreadId != 0)
                    {
                        char swCmd[32]{};
                        std::snprintf(swCmd, sizeof(swCmd), "switchthread %X", static_cast<unsigned>(m_traceThreadId));
                        DbgCmdExecDirect(swCmd);
                    }
                    HANDLE curThread = DbgGetThreadHandle();
                    if (!curThread) curThread = m_hThread;
                    WritePausedCpuState(curThread, m_hdr->cpu, curBaseCtx);

                    duint retIp = static_cast<duint>(m_hdr->handoffReturnIp);
                    bool addedRetBp = false;
                    bool addedRestoreBp = false;
                    if (retIp != 0 && (DbgGetBpxTypeAt(retIp) & bp_normal) == 0)
                    {
                        addedRetBp = Script::Debug::SetBreakpoint(retIp);
                        if (!addedRetBp)
                        {
                            if (DbgFunctions() && DbgFunctions()->MemUpdateMap)
                                DbgFunctions()->MemUpdateMap();
                            addedRetBp = Script::Debug::SetBreakpoint(retIp);
                        }
                    }
                    if (remoteRtlRestoreContext != 0 && (DbgGetBpxTypeAt(remoteRtlRestoreContext) & bp_normal) == 0)
                    {
                        addedRestoreBp = Script::Debug::SetBreakpoint(remoteRtlRestoreContext);
                        if (!addedRestoreBp)
                        {
                            if (DbgFunctions() && DbgFunctions()->MemUpdateMap)
                                DbgFunctions()->MemUpdateMap();
                            addedRestoreBp = Script::Debug::SetBreakpoint(remoteRtlRestoreContext);
                        }
                    }

                    auto clearHandoffBps = [&]() {
                        if (addedRetBp) { Script::Debug::DeleteBreakpoint(retIp); addedRetBp = false; }
                        if (addedRestoreBp) { Script::Debug::DeleteBreakpoint(remoteRtlRestoreContext); addedRestoreBp = false; }
                    };

                    bool reenterAgent = false;
                    bool passNextExc = false;
                    for (int uhSteps = 0; uhSteps < 2048 && DbgIsDebugging() &&
                         InterlockedCompareExchange(&m_hdr->stopRequested, 0, 0) == 0; ++uhSteps)
                    {
                        if (!runAndWait(passNextExc))
                            break;
                        passNextExc = false;
                        if (!DbgIsDebugging())
                            break;

                        DWORD tid = DbgGetThreadId();
                        duint rip = Script::Register::GetRIP();
                        if (tid != m_traceThreadId)
                        {
                            passNextExc = ShouldPassLastException(tid, rip);
                            continue;
                        }

                        if (retIp != 0 && rip == retIp)
                        {
                            clearHandoffBps();
                            reenterAgent = !HasEnabledUserBreakpointAt(retIp);
                            break;
                        }

                        if (remoteRtlRestoreContext != 0 && rip == remoteRtlRestoreContext)
                        {
                            duint pCtx = Script::Register::GetRCX();
                            uint64_t resumeRip = 0;
                            SIZE_T got = 0;
                            if (pCtx >= 0x10000 &&
                                ReadProcessMemory(m_hProc, reinterpret_cast<LPCVOID>(pCtx + offsetof(CONTEXT, Rip)), &resumeRip, 8, &got) &&
                                got == 8 && resumeRip >= 0x10000 &&
                                !m_moduleCache.ShouldSkipAddress(static_cast<duint>(resumeRip), m_config.skipSystemDlls, m_config.skipNonMainModule))
                            {
                                clearHandoffBps();
                                bool hadUserBpResume = HasEnabledUserBreakpointAt(static_cast<duint>(resumeRip));
                                bool addedResumeBp = false;
                                if (!hadUserBpResume && (DbgGetBpxTypeAt(static_cast<duint>(resumeRip)) & bp_normal) == 0)
                                {
                                    addedResumeBp = Script::Debug::SetBreakpoint(static_cast<duint>(resumeRip));
                                    if (!addedResumeBp && DbgFunctions() && DbgFunctions()->MemUpdateMap)
                                    {
                                        DbgFunctions()->MemUpdateMap();
                                        addedResumeBp = Script::Debug::SetBreakpoint(static_cast<duint>(resumeRip));
                                    }
                                }

                                bool passResumeExc = false;
                                for (int rWait = 0; rWait < 512 && DbgIsDebugging(); ++rWait)
                                {
                                    if (!runAndWait(passResumeExc))
                                        break;
                                    passResumeExc = false;
                                    if (!DbgIsDebugging()) break;
                                    DWORD rTid = DbgGetThreadId();
                                    duint rRip = Script::Register::GetRIP();
                                    if (rTid == m_traceThreadId && rRip == static_cast<duint>(resumeRip))
                                        break;
                                    passResumeExc = ShouldPassLastException(rTid, rRip);
                                }

                                if (addedResumeBp)
                                    Script::Debug::DeleteBreakpoint(static_cast<duint>(resumeRip));
                                reenterAgent = DbgIsDebugging() && !hadUserBpResume &&
                                               DbgGetThreadId() == m_traceThreadId &&
                                               Script::Register::GetRIP() == static_cast<duint>(resumeRip);
                                break;
                            }
                            continue; // multi-stage unwind inside system DLL: keep going
                        }

                        // Stopped for some other reason on trace thread (user BP / external pause)
                        if (HasEnabledUserBreakpointAt(rip) ||
                            InterlockedCompareExchange(&m_hdr->stopRequested, 0, 0) != 0)
                        {
                            clearHandoffBps();
                            break;
                        }
                        passNextExc = ShouldPassLastException(tid, rip);
                    }

                    clearHandoffBps();
                    if (reenterAgent && DbgIsDebugging() && m_hdr)
                    {
                        snapshotModulesToHeader(true);
                        if (DbgGetThreadId() != m_traceThreadId && m_traceThreadId != 0)
                        {
                            char swCmd[32]{};
                            std::snprintf(swCmd, sizeof(swCmd), "switchthread %X", static_cast<unsigned>(m_traceThreadId));
                            DbgCmdExecDirect(swCmd);
                        }
                        HANDLE tHandle = DbgGetThreadHandle();
                        if (!tHandle) tHandle = m_hThread;
                        if (ReadPausedCpuState(tHandle, curLaunchCpu, curBaseCtx))
                        {
                            m_hdr->cpu = curLaunchCpu;
                            m_hdr->handoffReturnIp = 0;
                            m_hdr->handoffTarget = 0;
                            m_hdr->handoffApiRowId = 0;
                            InterlockedExchange(&m_hdr->exitReasonCode, tvagent::ExitRunning);
                            InterlockedExchange(&m_hdr->agentDone, 0);
                            continue;
                        }
                    }
                }
            }
            break;
        }

        disarmDoneTrap();

        FinishAgentTrace(true, nullptr);
    }

    const std::vector<AgentHost::RemoteExportEntry>& AgentHost::EnsureModuleExportsLoaded(HANDLE hProc, duint modBase, duint modEnd)
    {
        auto it = m_moduleExportCache.find(modBase);
        if (it != m_moduleExportCache.end())
            return it->second;

        auto& entries = m_moduleExportCache[modBase];
        if (!hProc || modBase == 0 || modEnd <= modBase)
            return entries;

        const uint64_t modSize = static_cast<uint64_t>(modEnd - modBase);
        IMAGE_DOS_HEADER dos{};
        SIZE_T got = 0;
        if (!ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(modBase), &dos, sizeof(dos), &got) ||
            got != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
            dos.e_lfanew <= 0 || static_cast<uint64_t>(dos.e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > modSize)
        {
            return entries;
        }

        IMAGE_NT_HEADERS64 nt{};
        if (!ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(modBase + dos.e_lfanew), &nt, sizeof(nt), &got) ||
            got != sizeof(nt) || nt.Signature != IMAGE_NT_SIGNATURE ||
            nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        {
            return entries;
        }

        const auto& expDirData = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (expDirData.VirtualAddress == 0 || expDirData.Size < sizeof(IMAGE_EXPORT_DIRECTORY) ||
            static_cast<uint64_t>(expDirData.VirtualAddress) + sizeof(IMAGE_EXPORT_DIRECTORY) > modSize)
        {
            return entries;
        }

        IMAGE_EXPORT_DIRECTORY expDir{};
        if (!ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(modBase + expDirData.VirtualAddress), &expDir, sizeof(expDir), &got) ||
            got != sizeof(expDir) || expDir.NumberOfFunctions == 0 || expDir.NumberOfFunctions > 65536 ||
            expDir.NumberOfNames > 65536)
        {
            return entries;
        }

        std::vector<uint32_t> funcRvas(expDir.NumberOfFunctions);
        if (!ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(modBase + expDir.AddressOfFunctions),
                funcRvas.data(), funcRvas.size() * sizeof(uint32_t), &got) ||
            got != funcRvas.size() * sizeof(uint32_t))
        {
            return entries;
        }

        if (expDir.NumberOfNames > 0 && expDir.AddressOfNames != 0 && expDir.AddressOfNameOrdinals != 0)
        {
            std::vector<uint32_t> nameRvas(expDir.NumberOfNames);
            std::vector<uint16_t> nameOrds(expDir.NumberOfNames);
            if (ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(modBase + expDir.AddressOfNames),
                    nameRvas.data(), nameRvas.size() * sizeof(uint32_t), &got) &&
                got == nameRvas.size() * sizeof(uint32_t) &&
                ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(modBase + expDir.AddressOfNameOrdinals),
                    nameOrds.data(), nameOrds.size() * sizeof(uint16_t), &got) &&
                got == nameOrds.size() * sizeof(uint16_t))
            {
                // Bulk-read the export name string table in one ReadProcessMemory call when contiguous
                uint32_t minRva = UINT32_MAX;
                uint32_t maxRva = 0;
                for (uint32_t rva : nameRvas)
                {
                    if (rva > 0 && static_cast<uint64_t>(rva) < modSize)
                    {
                        if (rva < minRva) minRva = rva;
                        if (rva > maxRva) maxRva = rva;
                    }
                }

                std::vector<char> nameBlob;
                uint64_t blobBaseRva = 0;
                if (minRva < UINT32_MAX && maxRva >= minRva)
                {
                    uint64_t span = static_cast<uint64_t>(maxRva - minRva) + 256ULL;
                    if (minRva + span > modSize) span = modSize - minRva;
                    if (span <= 8ULL * 1024ULL * 1024ULL)
                    {
                        nameBlob.resize(static_cast<size_t>(span));
                        SIZE_T blobGot = 0;
                        if (ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(modBase + minRva),
                                nameBlob.data(), nameBlob.size(), &blobGot) && blobGot > 0)
                        {
                            nameBlob.resize(static_cast<size_t>(blobGot));
                            blobBaseRva = minRva;
                        }
                        else
                        {
                            nameBlob.clear();
                        }
                    }
                }

                entries.reserve(expDir.NumberOfNames);
                const uint32_t expStart = expDirData.VirtualAddress;
                const uint32_t expEnd = expDirData.VirtualAddress + expDirData.Size;

                for (uint32_t i = 0; i < expDir.NumberOfNames; ++i)
                {
                    uint16_t ord = nameOrds[i];
                    if (ord >= funcRvas.size()) continue;
                    uint32_t fRva = funcRvas[ord];
                    if (fRva == 0 || (fRva >= expStart && fRva < expEnd))
                        continue; // skip forwarded/empty export

                    std::string symName;
                    uint32_t nRva = nameRvas[i];
                    if (!nameBlob.empty() && nRva >= blobBaseRva && (nRva - blobBaseRva) < nameBlob.size())
                    {
                        size_t start = static_cast<size_t>(nRva - blobBaseRva);
                        size_t end = start;
                        size_t limit = std::min<size_t>(nameBlob.size(), start + 192);
                        while (end < limit && nameBlob[end] != '\0') ++end;
                        symName.assign(nameBlob.data() + start, end - start);
                    }
                    else if (nRva > 0 && static_cast<uint64_t>(nRva) < modSize)
                    {
                        char tmp[192]{};
                        SIZE_T nGot = 0;
                        if (ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(modBase + nRva), tmp, sizeof(tmp) - 1, &nGot) && nGot > 0)
                        {
                            tmp[nGot] = '\0';
                            symName = tmp;
                        }
                    }

                    if (!symName.empty())
                        entries.push_back({ static_cast<uint64_t>(modBase) + fRva, std::move(symName) });
                }
            }
        }

        std::sort(entries.begin(), entries.end(), [](const RemoteExportEntry& a, const RemoteExportEntry& b) {
            return a.addr < b.addr;
        });
        return entries;
    }

    std::string AgentHost::ResolveApiName(HANDLE hProc, duint target)
    {
        std::lock_guard symLock(m_symbolCacheMutex);
        auto it = m_apiSymbolCache.find(target);
        if (it != m_apiSymbolCache.end())
            return it->second;

        // 100% lock-free with respect to x64dbg! Never call DbgGetModuleAt/DbgGetLabelAt/DbgGetSymbolInfoAt
        // from DrainerThreadProc while the debuggee is running under GleeBug/TitanEngine.
        std::string name;
        CachedModule mod{};
        if (m_moduleCache.FindModule(target, mod))
        {
            name = mod.name;
            size_t dot = name.rfind('.');
            if (dot != std::string::npos && dot > 0)
                name.resize(dot);
            name.push_back('!');

            const auto& exports = EnsureModuleExportsLoaded(hProc, mod.base, mod.end);
            if (!exports.empty())
            {
                auto ub = std::upper_bound(exports.begin(), exports.end(), static_cast<uint64_t>(target),
                    [](uint64_t addr, const RemoteExportEntry& e) { return addr < e.addr; });
                if (ub != exports.begin())
                {
                    --ub;
                    uint64_t delta = static_cast<uint64_t>(target) - ub->addr;
                    if (delta == 0)
                    {
                        name += ub->name;
                    }
                    else if (delta < 0x4000ULL)
                    {
                        char offBuf[32]{};
                        std::snprintf(offBuf, sizeof(offBuf), "+0x%llX", static_cast<unsigned long long>(delta));
                        name += ub->name;
                        name += offBuf;
                    }
                }
            }
        }

        if (name.empty() || name.back() == '!')
        {
            char buf[32]{};
            std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(target));
            name += buf;
        }

        if (m_apiSymbolCache.size() < 16384)
            m_apiSymbolCache.emplace(target, name);
        return name;
    }

    std::string AgentHost::FormatArgWithOptionalString(HANDLE hProc, uint64_t val) const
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
        while (asciiLen < got && buf[asciiLen] >= 0x20 && buf[asciiLen] <= 0x7E) ++asciiLen;
        if (asciiLen >= 3 && (asciiLen == got || buf[asciiLen] == 0))
        {
            std::string preview(reinterpret_cast<const char*>(buf), std::min<size_t>(asciiLen, 28));
            for (char& c : preview) if (c == '"') c = '\'';
            res += "(\"" + preview + (asciiLen > 28 ? "...\")" : "\")");
            return res;
        }

        size_t u16 = 0;
        while (u16 * 2 + 1 < got && buf[u16 * 2] >= 0x20 && buf[u16 * 2] <= 0x7E && buf[u16 * 2 + 1] == 0) ++u16;
        if (u16 >= 3 && (u16 * 2 + 1 >= got || (buf[u16 * 2] == 0 && buf[u16 * 2 + 1] == 0)))
        {
            std::string preview;
            size_t take = std::min<size_t>(u16, 28);
            for (size_t k = 0; k < take; ++k) preview.push_back(buf[k * 2] == '"' ? '\'' : static_cast<char>(buf[k * 2]));
            res += "(L\"" + preview + (u16 > 28 ? "...\")" : "\")");
        }
        return res;
    }

    std::string AgentHost::FormatApiCallText(HANDLE hProc, const tvagent::RecApiCall& ac)
    {
        std::string out = "[API: ";
        out += ResolveApiName(hProc, static_cast<duint>(ac.target));
        out += "(rcx=" + FormatArgWithOptionalString(hProc, ac.rcx);
        out += ", rdx=" + FormatArgWithOptionalString(hProc, ac.rdx);
        out += ", r8=" + FormatArgWithOptionalString(hProc, ac.r8);
        out += ", r9=" + FormatArgWithOptionalString(hProc, ac.r9);
        if (ac.stackArg5 != 0)
        {
            char sbuf[40]{};
            std::snprintf(sbuf, sizeof(sbuf), ", [rsp+0x20]=0x%llX", static_cast<unsigned long long>(ac.stackArg5));
            out += sbuf;
        }
        if (ac.stackArg6 != 0 && ac.stackArg5 != 0)
        {
            char sbuf[40]{};
            std::snprintf(sbuf, sizeof(sbuf), ", [rsp+0x28]=0x%llX", static_cast<unsigned long long>(ac.stackArg6));
            out += sbuf;
        }
        out += ")]";
        return out;
    }

    void AgentHost::EmitTraceBatchFrame(std::vector<uint8_t>& batchBuf, uint32_t rowCount, uint32_t sessionId)
    {
        if (rowCount == 0 || batchBuf.size() < sizeof(FrameHeader) + 8)
            return;

        uint32_t payloadLen = static_cast<uint32_t>(batchBuf.size() - sizeof(FrameHeader));
        FrameHeader hdr{};
        hdr.magic = kBridgeMagic;
        hdr.type = static_cast<uint16_t>(MsgType::TraceBatch);
        hdr.flags = 0;
        hdr.payloadLen = payloadLen;
        std::memcpy(batchBuf.data(), &hdr, sizeof(hdr));
        std::memcpy(batchBuf.data() + sizeof(FrameHeader), &sessionId, 4);
        std::memcpy(batchBuf.data() + sizeof(FrameHeader) + 4, &rowCount, 4);

        m_pipeClient.EnqueueRawFrame(std::move(batchBuf), true);
        m_streamedRows.fetch_add(rowCount, std::memory_order_acq_rel);

        batchBuf.clear();
        batchBuf.reserve(384 * 1024);
        batchBuf.resize(sizeof(FrameHeader) + 8, 0);
    }

    void AgentHost::DrainerThreadProc()
    {
        uint32_t sid = m_hdr->sessionId;
        uint32_t cap = static_cast<uint32_t>(m_hdr->ringCapacity);
        uint32_t rPos = 0;

        std::vector<uint8_t> batchBuf;
        batchBuf.reserve(384 * 1024);
        batchBuf.resize(sizeof(FrameHeader) + 8, 0);
        uint32_t batchCount = 0;
        uint64_t lastFlushTick = GetTickCount64();

        auto resetBatch = [&]() {
            batchBuf.clear();
            batchBuf.reserve(384 * 1024);
            batchBuf.resize(sizeof(FrameHeader) + 8, 0);
            batchCount = 0;
        };

        for (;;)
        {
            uint32_t wPos = static_cast<uint32_t>(InterlockedCompareExchange64(
                reinterpret_cast<volatile LONG64*>(&m_hdr->ringWritePos), 0, 0));

            if (rPos == wPos)
            {
                // Brief busy-spin with YieldProcessor before falling back to Sleep(1)
                bool gotData = false;
                for (int spin = 0; spin < 256; ++spin)
                {
                    YieldProcessor();
                    wPos = static_cast<uint32_t>(InterlockedCompareExchange64(
                        reinterpret_cast<volatile LONG64*>(&m_hdr->ringWritePos), 0, 0));
                    if (wPos != rPos)
                    {
                        gotData = true;
                        break;
                    }
                    if (m_stopDrainer.load(std::memory_order_acquire))
                        break;
                }

                if (!gotData)
                {
                    if (m_stopDrainer.load(std::memory_order_acquire) &&
                        static_cast<uint32_t>(InterlockedCompareExchange64(
                            reinterpret_cast<volatile LONG64*>(&m_hdr->ringWritePos), 0, 0)) == rPos)
                    {
                        break;
                    }
                    if (batchCount > 0 && (GetTickCount64() - lastFlushTick) >= 35)
                    {
                        EmitTraceBatchFrame(batchBuf, batchCount, sid);
                        resetBatch();
                        lastFlushTick = GetTickCount64();
                    }
                    Sleep(1);
                    continue;
                }
            }

            bool ringCorrupt = false;
            while (rPos != wPos)
            {
                uint8_t recType = m_ring[rPos];
                if (recType == tvagent::RecTypeWrap)
                {
                    rPos = 0;
                    continue;
                }

                if (recType == tvagent::RecTypeStep)
                {
                    tvagent::RecStepHeader sh{};
                    std::memcpy(&sh, m_ring + rPos, sizeof(sh));
                    if (sh.opLen > 15)
                    {
                        _plugin_logprintf("[TraceViewerPlugin] Drainer error: invalid opLen=%u at rPos=%u, wPos=%u.\n",
                            static_cast<unsigned>(sh.opLen), rPos, wPos);
                        ringCorrupt = true;
                        break;
                    }
                    size_t p = rPos + sizeof(sh);

                    const uint8_t* opcodes = m_ring + p;
                    p += sh.opLen;

                    uint8_t memCount = m_ring[p++];
                    const uint8_t* memPtr = m_ring + p;
                    p += memCount * sizeof(tvagent::RecMemItem);

                    uint32_t scalarMask = 0;
                    uint16_t xmmMask = 0;
                    std::memcpy(&scalarMask, m_ring + p, 4); p += 4;
                    std::memcpy(&xmmMask, m_ring + p, 2); p += 2;

                    uint8_t scalarCnt = 0;
                    for (uint32_t m = scalarMask; m != 0; m &= (m - 1)) ++scalarCnt;
                    uint8_t xmmCnt = 0;
                    for (uint16_t m = xmmMask; m != 0; m &= static_cast<uint16_t>(m - 1)) ++xmmCnt;

                    AppendU32(batchBuf, sh.rowId);
                    AppendU64(batchBuf, sh.rip);
                    AppendU8(batchBuf, sh.opLen);
                    AppendBytes(batchBuf, opcodes, sh.opLen);

                    AppendU8(batchBuf, static_cast<uint8_t>(scalarCnt + xmmCnt));
                    const uint8_t* sData = m_ring + p;
                    for (uint8_t bit = 0; bit < 18; ++bit)
                    {
                        if (scalarMask & (1u << bit))
                        {
                            AppendU8(batchBuf, bit);
                            AppendU8(batchBuf, 8);
                            AppendBytes(batchBuf, sData, 8);
                            sData += 8;
                        }
                    }
                    p += scalarCnt * 8;

                    const uint8_t* xData = m_ring + p;
                    for (uint8_t x = 0; x < 16; ++x)
                    {
                        if (xmmMask & (1u << x))
                        {
                            AppendU8(batchBuf, static_cast<uint8_t>(24 + x));
                            AppendU8(batchBuf, 16);
                            AppendBytes(batchBuf, xData, 16);
                            xData += 16;
                        }
                    }
                    p += xmmCnt * 16;

                    AppendU8(batchBuf, memCount);
                    for (uint8_t m = 0; m < memCount; ++m)
                    {
                        tvagent::RecMemItem mi{};
                        std::memcpy(&mi, memPtr + m * sizeof(tvagent::RecMemItem), sizeof(mi));
                        AppendU8(batchBuf, mi.isWrite);
                        AppendU8(batchBuf, mi.size);
                        AppendU64(batchBuf, mi.addr);
                        AppendU64(batchBuf, mi.value);
                    }
                    AppendU16(batchBuf, 0);

                    rPos = static_cast<uint32_t>(p);
                    ++batchCount;
                    if (batchCount >= 4096)
                    {
                        EmitTraceBatchFrame(batchBuf, batchCount, sid);
                        resetBatch();
                        lastFlushTick = GetTickCount64();
                    }
                }
                else if (recType == tvagent::RecTypeApiCall)
                {
                    if (batchCount > 0)
                    {
                        EmitTraceBatchFrame(batchBuf, batchCount, sid);
                        resetBatch();
                        lastFlushTick = GetTickCount64();
                    }
                    tvagent::RecApiCall ac{};
                    std::memcpy(&ac, m_ring + rPos, sizeof(ac));
                    rPos += sizeof(ac);

                    std::string apiText = FormatApiCallText(m_hProc, ac);
                    std::vector<uint8_t> ann;
                    ann.reserve(16 + apiText.size());
                    AppendU32(ann, sid);
                    AppendU32(ann, ac.rowId);
                    AppendU8(ann, 1);
                    AppendStr16(ann, apiText);
                    m_pipeClient.EnqueuePacket(MsgType::TraceAnnotation, ann, true);
                }
                else if (recType == tvagent::RecTypeApiRet)
                {
                    if (batchCount > 0)
                    {
                        EmitTraceBatchFrame(batchBuf, batchCount, sid);
                        resetBatch();
                        lastFlushTick = GetTickCount64();
                    }
                    tvagent::RecApiRet ar{};
                    std::memcpy(&ar, m_ring + rPos, sizeof(ar));
                    rPos += sizeof(ar);

                    char retBuf[32]{};
                    std::snprintf(retBuf, sizeof(retBuf), "-> RAX=0x%llX", static_cast<unsigned long long>(ar.raxRet));
                    std::vector<uint8_t> ann;
                    ann.reserve(40);
                    AppendU32(ann, sid);
                    AppendU32(ann, ar.rowId);
                    AppendU8(ann, 1);
                    AppendStr16(ann, retBuf);
                    m_pipeClient.EnqueuePacket(MsgType::TraceAnnotation, ann, true);
                }
                else
                {
                    _plugin_logprintf("[TraceViewerPlugin] Drainer error: unexpected recType=0x%02X at rPos=%u, wPos=%u, streamed=%u.\n",
                        static_cast<unsigned>(recType), rPos, wPos, m_streamedRows.load(std::memory_order_acquire));
                    ringCorrupt = true;
                    break;
                }

                if (rPos >= cap) rPos = 0;
            }

            if (ringCorrupt)
                break;

            MemoryBarrier();
            InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&m_hdr->ringReadPos), static_cast<LONG64>(rPos));
        }

        if (batchCount > 0)
            EmitTraceBatchFrame(batchBuf, batchCount, sid);
    }

    void AgentHost::FinishAgentTrace(bool fromCallback, const char* fallbackReason)
    {
        std::lock_guard lock(m_finishMutex);
        m_agentActive.store(false, std::memory_order_release);
        m_inNativeHandoff.store(false, std::memory_order_release);
        m_nativeHandoffTarget.store(0, std::memory_order_release);
        if (!m_tracing.load(std::memory_order_acquire))
            return;

        LONG doneVal = m_hdr ? InterlockedCompareExchange(&m_hdr->agentDone, 0, 0) : 0;
        LONG exitVal = m_hdr ? InterlockedCompareExchange(&m_hdr->exitReasonCode, 0, 0) : 0;
        if (m_hdr && doneVal != 0 &&
            exitVal != tvagent::ExitHandoffBlockingApi &&
            exitVal != tvagent::ExitHandoffUnwind &&
            DbgIsDebugging())
        {
            if (DbgGetThreadId() != m_traceThreadId && m_traceThreadId != 0)
            {
                char swCmd[32]{};
                std::snprintf(swCmd, sizeof(swCmd), "switchthread %X", static_cast<unsigned>(m_traceThreadId));
                DbgCmdExecDirect(swCmd);
            }
            HANDLE curThread = DbgGetThreadHandle();
            if (!curThread) curThread = m_hThread;
            WritePausedCpuState(curThread, m_hdr->cpu, m_origCtx);
        }
        else if (m_hdr && doneVal == 0)
        {
            // Agent did not reach AgentDoneTrap (e.g. blocked API woken later on F9):
            // tell AgentMain to detach directly back to native target execution without trapping!
            InterlockedExchange(&m_hdr->stopRequested, 2);
        }

        m_stopDrainer.store(true, std::memory_order_release);
        if (m_drainerThread.joinable())
            m_drainerThread.join();

        if (m_disabledStartBpAddr != 0 && DbgIsDebugging())
        {
            char cmd[64]{};
            std::snprintf(cmd, sizeof(cmd), "be 0x%llX", static_cast<unsigned long long>(m_disabledStartBpAddr));
            DbgCmdExecDirect(cmd);
            m_disabledStartBpAddr = 0;
        }

        uint32_t elapsedMs = static_cast<uint32_t>(std::max<uint64_t>(1, GetTickCount64() - m_traceStartTick));
        uint32_t totalRows = m_hdr ? static_cast<uint32_t>(m_hdr->totalSteps) : m_streamedRows.load();
        uint32_t skippedApis = m_hdr ? static_cast<uint32_t>(m_hdr->skippedApiCalls) : 0;
        uint32_t sid = m_hdr ? m_hdr->sessionId : m_sessionId.load();
        const char* reason = (m_hdr && m_hdr->agentDone) ? ExitReasonToString(m_hdr->exitReasonCode) : (fallbackReason ? fallbackReason : "Completed");

        std::vector<uint8_t> endPayload;
        AppendU32(endPayload, sid);
        AppendU32(endPayload, totalRows);
        AppendU32(endPayload, skippedApis);
        AppendU32(endPayload, elapsedMs);
        AppendStr16(endPayload, reason);
        m_pipeClient.EnqueuePacket(MsgType::TraceEnd, endPayload, true);

        RestoreUiAndLog();

        double rateK = static_cast<double>(totalRows) / static_cast<double>(elapsedMs);
        duint curRip = m_hdr ? static_cast<duint>(m_hdr->cpu.rip) : 0;
        if (DbgIsDebugging() && !DbgIsRunning() &&
            (doneVal == 0 || exitVal == tvagent::ExitHandoffBlockingApi || exitVal == tvagent::ExitHandoffUnwind))
        {
            duint livePausedRip = Script::Register::GetRIP();
            if (livePausedRip != 0)
                curRip = livePausedRip;
        }
        if (m_hdr && InterlockedCompareExchange(&m_hdr->agentDone, 0, 0) == 0)
        {
            uint64_t liveRip = static_cast<uint64_t>(InterlockedCompareExchange64(
                reinterpret_cast<volatile LONG64*>(&m_hdr->liveRip), 0, 0));
            uint64_t activeApi = static_cast<uint64_t>(InterlockedCompareExchange64(
                reinterpret_cast<volatile LONG64*>(&m_hdr->activeApiTarget), 0, 0));
            _plugin_logprintf("[TraceViewerPlugin] JIT Trace interrupted before AgentDoneTrap (liveRip=0x%llX, activeApi=0x%llX, streamed=%u).\n",
                static_cast<unsigned long long>(liveRip),
                static_cast<unsigned long long>(activeApi),
                m_streamedRows.load(std::memory_order_acquire));
        }
        _plugin_logprintf("[TraceViewerPlugin] JIT Trace finished @ 0x%llX: %u rows in %u ms (%.1f k steps/s, %u skipped APIs, handoffs=%u) - %s\n",
            static_cast<unsigned long long>(curRip), totalRows, elapsedMs, rateK, skippedApis,
            m_handoffCount.load(std::memory_order_acquire), reason);

        if (m_hdr) { UnmapViewOfFile(m_hdr); m_hdr = nullptr; }
        if (m_hShm) { CloseHandle(m_hShm); m_hShm = nullptr; }
        m_ring = nullptr;
        m_remoteDoneTrap = 0;
        m_tracing.store(false, std::memory_order_release);

        (void)fromCallback;
    }
}
