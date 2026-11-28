#include "AgentHost.h"
#include "_scriptapi_debug.h"
#include "_scriptapi_module.h"
#include "_scriptapi_register.h"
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
                case tvagent::ExitInvalidState:    return "Agent init error";
                default:                           return "Completed";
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
                CONTEXT ctx = baseCtx;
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

        uint64_t remoteBlock = reinterpret_cast<uint64_t>(remoteMem);
        uint64_t outHModAddr = remoteBlock + 0x0100ULL;
        uint64_t dllPathAddr = remoteBlock + 0x0200ULL;
        uint64_t stackTop    = remoteBlock + 0x1FF00ULL;

        SIZE_T written = 0;
        uint64_t zeroQ = 0;
        SIZE_T pathBytes = (dllPath.size() + 1) * sizeof(wchar_t);
        if (!WriteProcessMemory(hProc, reinterpret_cast<LPVOID>(outHModAddr), &zeroQ, 8, &written) ||
            !WriteProcessMemory(hProc, reinterpret_cast<LPVOID>(dllPathAddr), dllPath.c_str(), pathBytes, &written))
        {
            _plugin_logprintf("[TraceViewerPlugin] InjectBootstrap: WriteProcessMemory (data) failed (err=%u).\n", GetLastError());
            VirtualFreeEx(hProc, remoteMem, 0, MEM_RELEASE);
            return false;
        }

        uint8_t stub[64]{};
        size_t sp = 0;
        // +0x00: mov rsp, stackTop
        AppendMemU16(stub, sp, 0xBC48); AppendMemU64(stub, sp, stackTop);
        // +0x0A: sub rsp, 0x20
        stub[sp++] = 0x48; stub[sp++] = 0x83; stub[sp++] = 0xEC; stub[sp++] = 0x20;
        // +0x0E: mov rcx, dllPathAddr
        AppendMemU16(stub, sp, 0xB948); AppendMemU64(stub, sp, dllPathAddr);
        // +0x18: mov rax, remoteLoadLibW
        AppendMemU16(stub, sp, 0xB848); AppendMemU64(stub, sp, remoteLoadLibW);
        // +0x22: call rax
        stub[sp++] = 0xFF; stub[sp++] = 0xD0;
        // +0x24: mov rdx, outHModAddr
        AppendMemU16(stub, sp, 0xBA48); AppendMemU64(stub, sp, outHModAddr);
        // +0x2E: mov [rdx], rax
        stub[sp++] = 0x48; stub[sp++] = 0x89; stub[sp++] = 0x02;
        // +0x31: nop (trapAddr)
        duint trapAddr = static_cast<duint>(remoteBlock + sp);
        stub[sp++] = 0x90;
        // +0x32: jmp -2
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

        CONTEXT runCtx = origCtx;
        runCtx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        runCtx.Rip = remoteBlock;
        runCtx.EFlags = static_cast<DWORD>(origCpu.rflags & ~0x100ULL);
        SetThreadContext(hThread, &runCtx);
        Script::Register::SetRIP(static_cast<duint>(remoteBlock));
        Script::Register::SetCFLAGS(static_cast<duint>(origCpu.rflags & ~0x100ULL));

        for (int attempt = 0; attempt < 8; ++attempt)
        {
            Script::Debug::Run();
            Script::Debug::Wait();
            if (!DbgIsDebugging())
                break;
            if (Script::Register::GetRIP() == trapAddr)
                break;
        }

        Script::Debug::DeleteBreakpoint(trapAddr);

        uint64_t hMod = 0;
        SIZE_T got = 0;
        ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(outHModAddr), &hMod, 8, &got);

        VirtualFreeEx(hProc, remoteMem, 0, MEM_RELEASE);
        if (DbgIsDebugging())
            WritePausedCpuState(hThread, origCpu, origCtx);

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
        m_tracing.store(true, std::memory_order_release);

        m_launchThread = std::thread(&AgentHost::StartDrainerAndRun, this);
        return true;
    }

    void AgentHost::RequestStop()
    {
        if (m_hdr)
            InterlockedExchange(&m_hdr->stopRequested, 1);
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
        m_apiSymbolCache.clear();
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

        // Disable GUI updates & logging during active ring draining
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
        {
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
        }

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

        if (!Script::Debug::SetBreakpoint(m_remoteDoneTrap))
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

        // Redirect paused thread directly into TraceAgent64!AgentEntry(hostPid)
        CONTEXT launchCtx = m_origCtx;
        launchCtx.ContextFlags = CONTEXT_INTEGER | CONTEXT_CONTROL | CONTEXT_FLOATING_POINT;
        launchCtx.Rip = remoteEntry;
        launchCtx.Rcx = static_cast<DWORD64>(GetCurrentProcessId());
        launchCtx.EFlags = static_cast<DWORD>(origCpu.rflags & ~0x100ULL);
        SetThreadContext(m_hThread, &launchCtx);
        Script::Register::SetRCX(static_cast<duint>(GetCurrentProcessId()));
        Script::Register::SetRIP(remoteEntry);
        Script::Register::SetCFLAGS(static_cast<duint>(origCpu.rflags & ~0x100ULL));

        m_agentActive.store(true, std::memory_order_release);
        Script::Debug::Run();
        Script::Debug::Wait();

        // Handle external pause or unrelated thread event cleanly while AgentMain is active
        for (int waitRetry = 0;
             waitRetry < 4 && DbgIsDebugging() && m_hdr &&
             InterlockedCompareExchange(&m_hdr->agentDone, 0, 0) == 0;
             ++waitRetry)
        {
            duint curRip = Script::Register::GetRIP();
            if (DbgGetThreadId() != m_traceThreadId)
            {
                Script::Debug::Run();
                Script::Debug::Wait();
                continue;
            }
            if (curRip >= m_remoteBase && curRip < m_remoteBase + 0x200000ULL)
            {
                InterlockedExchange(&m_hdr->stopRequested, 1);
                Script::Debug::Run();
                Script::Debug::Wait();
                continue;
            }
            break;
        }

        if (DbgIsDebugging() && m_remoteDoneTrap != 0)
            Script::Debug::DeleteBreakpoint(m_remoteDoneTrap);

        FinishAgentTrace(true, nullptr);
    }

    std::string AgentHost::ResolveApiName(duint target)
    {
        auto it = m_apiSymbolCache.find(target);
        if (it != m_apiSymbolCache.end())
            return it->second;

        char mod[MAX_MODULE_SIZE]{};
        char lbl[MAX_LABEL_SIZE]{};
        std::string name;
        if (DbgGetModuleAt(target, mod) && mod[0])
        {
            name = mod;
            name.push_back('!');
        }
        if (DbgGetLabelAt(target, SEG_DEFAULT, lbl) && lbl[0])
        {
            name += lbl;
        }
        else
        {
            SYMBOLINFOCPP sym{};
            if (DbgGetSymbolInfoAt(target, &sym))
            {
                if (sym.undecoratedSymbol && sym.undecoratedSymbol[0])
                    name += sym.undecoratedSymbol;
                else if (sym.decoratedSymbol && sym.decoratedSymbol[0])
                    name += sym.decoratedSymbol;
            }
            if (name.empty() || name.back() == '!')
            {
                char buf[32]{};
                std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(target));
                name += buf;
            }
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
        out += ResolveApiName(static_cast<duint>(ac.target));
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
                    break;
                }

                if (rPos >= cap) rPos = 0;
            }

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
        if (!m_tracing.load(std::memory_order_acquire))
            return;

        if (m_hdr && InterlockedCompareExchange(&m_hdr->agentDone, 0, 0) != 0 && m_hThread && DbgIsDebugging())
        {
            WritePausedCpuState(m_hThread, m_hdr->cpu, m_origCtx);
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
        _plugin_logprintf("[TraceViewerPlugin] JIT Trace finished @ 0x%llX: %u rows in %u ms (%.1f k steps/s, %u skipped API calls) - %s\n",
            static_cast<unsigned long long>(curRip), totalRows, elapsedMs, rateK, skippedApis, reason);

        if (m_hdr) { UnmapViewOfFile(m_hdr); m_hdr = nullptr; }
        if (m_hShm) { CloseHandle(m_hShm); m_hShm = nullptr; }
        m_ring = nullptr;
        m_remoteDoneTrap = 0;
        m_tracing.store(false, std::memory_order_release);

        (void)fromCallback;
    }
}
