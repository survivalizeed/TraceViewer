#include "FridaStalkerTracer.h"

#include "X64Decoder.h"
#include "_scriptapi_debug.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>

namespace tvbridge
{
    namespace
    {
        constexpr size_t kPageSize = 4096;

        bool IsExecutableProtect(DWORD protect)
        {
            if ((protect & PAGE_NOACCESS) != 0 || (protect & PAGE_GUARD) != 0)
                return false;
            DWORD p = protect & 0xFF;
            return p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ ||
                   p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
        }

        bool ReadExact(HANDLE hPipe, void* dst, size_t len)
        {
            auto* p = static_cast<uint8_t*>(dst);
            size_t gotTotal = 0;
            while (gotTotal < len)
            {
                DWORD chunk = 0;
                DWORD toRead = static_cast<DWORD>(std::min<size_t>(len - gotTotal, 0x1000000u));
                if (!ReadFile(hPipe, p + gotTotal, toRead, &chunk, nullptr) || chunk == 0)
                    return false;
                gotTotal += chunk;
            }
            return true;
        }

        bool WriteAll(HANDLE hPipe, const void* src, size_t len)
        {
            const auto* p = static_cast<const uint8_t*>(src);
            size_t sentTotal = 0;
            while (sentTotal < len)
            {
                DWORD chunk = 0;
                DWORD toWrite = static_cast<DWORD>(std::min<size_t>(len - sentTotal, 0x1000000u));
                if (!WriteFile(hPipe, p + sentTotal, toWrite, &chunk, nullptr) || chunk == 0)
                    return false;
                sentTotal += chunk;
            }
            return true;
        }

        void AnchorForModuleHandle() {}
    }

    FridaStalkerTracer::FridaStalkerTracer(ModuleCache& moduleCache, PipeClient& pipeClient)
        : m_moduleCache(moduleCache)
        , m_pipeClient(pipeClient)
    {
    }

    FridaStalkerTracer::~FridaStalkerTracer()
    {
        m_shutdown.store(true, std::memory_order_release);
        RequestStopFromUser();
        if (m_workerThread.joinable())
            m_workerThread.join();
    }

    std::wstring FridaStalkerTracer::FindHostExePath()
    {
        HMODULE hMod = nullptr;
        if (!GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCWSTR>(&AnchorForModuleHandle),
                &hMod))
        {
            return {};
        }

        wchar_t path[MAX_PATH]{};
        DWORD len = GetModuleFileNameW(hMod, path, MAX_PATH);
        if (len == 0 || len >= MAX_PATH)
            return {};

        std::wstring dir(path, len);
        size_t slash = dir.find_last_of(L"\\/");
        if (slash != std::wstring::npos)
            dir.resize(slash + 1);
        dir += L"TraceStalkerHost.exe";
        return dir;
    }

    void FridaStalkerTracer::SendStatusLog(const std::string& text)
    {
        if (!m_pipeClient.IsConnected())
            return;
        std::vector<uint8_t> payload;
        AppendStr16(payload, text);
        m_pipeClient.EnqueuePacket(MsgType::StatusLog, payload, false);
    }

    bool FridaStalkerTracer::IsSystemAddr(const std::vector<CachedModule>& mods, uint64_t addr) const
    {
        if (mods.empty())
            return false;
        auto it = std::upper_bound(mods.begin(), mods.end(), static_cast<duint>(addr),
            [](duint a, const CachedModule& m) { return a < m.base; });
        if (it == mods.begin())
            return false;
        --it;
        return addr >= it->base && addr < it->end && it->isSystem;
    }

    bool FridaStalkerTracer::FindModuleRange(const std::vector<CachedModule>& mods, uint64_t addr,
        uint64_t& outBase, uint64_t& outEnd) const
    {
        if (mods.empty())
            return false;
        auto it = std::upper_bound(mods.begin(), mods.end(), static_cast<duint>(addr),
            [](duint a, const CachedModule& m) { return a < m.base; });
        if (it == mods.begin())
            return false;
        --it;
        if (addr >= it->base && addr < it->end)
        {
            outBase = it->base;
            outEnd = it->end;
            return true;
        }
        return false;
    }

    size_t FridaStalkerTracer::ReadMemoryCached(SessionState& st, uint64_t ip, uint8_t* dst, size_t maxLen)
    {
        if (!dst || maxLen == 0)
            return 0;

        const auto& segs = st.snapshot.segments;
        if (!segs.empty())
        {
            auto it = std::upper_bound(segs.begin(), segs.end(), ip,
                [](uint64_t a, const SnapshotSegment& s) { return a < s.baseAddress; });
            if (it != segs.begin())
            {
                --it;
                uint64_t segEnd = it->baseAddress + it->bytes.size();
                if (ip >= it->baseAddress && ip < segEnd)
                {
                    size_t off = static_cast<size_t>(ip - it->baseAddress);
                    size_t avail = std::min(maxLen, it->bytes.size() - off);
                    std::memcpy(dst, it->bytes.data() + off, avail);
                    return avail;
                }
            }
        }

        if (!st.hTargetProc)
            return 0;

        uint64_t pageBase = ip & ~(static_cast<uint64_t>(kPageSize) - 1);
        auto cachedIt = st.fallbackCache.find(pageBase);
        if (cachedIt == st.fallbackCache.end())
        {
            if (st.fallbackFailed.find(pageBase) != st.fallbackFailed.end())
                return 0;

            std::array<uint8_t, 4096> page{};
            SIZE_T got = 0;
            if (ReadProcessMemory(st.hTargetProc, reinterpret_cast<LPCVOID>(pageBase),
                    page.data(), page.size(), &got) && got > 0)
            {
                auto [insIt, _] = st.fallbackCache.emplace(pageBase, page);
                cachedIt = insIt;
                if (!st.sampleMode && (!st.skipSystemDlls || !IsSystemAddr(st.modules, pageBase)))
                    st.pendingFallbackPages.push_back(pageBase);
            }
            else
            {
                st.fallbackFailed.emplace(pageBase, true);
                return 0;
            }
        }

        size_t pageOff = static_cast<size_t>(ip - pageBase);
        size_t avail = std::min(maxLen, kPageSize - pageOff);
        std::memcpy(dst, cachedIt->second.data() + pageOff, avail);
        return avail;
    }

    uint64_t FridaStalkerTracer::FindLastInstructionIp(SessionState& st, uint64_t startIp, uint64_t endIp)
    {
        if (endIp <= startIp)
            return startIp;

        auto key = std::make_pair(startIp, endIp);
        auto it = st.blockLastIpCache.find(key);
        if (it != st.blockLastIpCache.end())
            return it->second;

        uint64_t cur = startIp;
        uint64_t lastIp = startIp;
        uint8_t tmp[16]{};

        for (int steps = 0; steps < 512 && cur < endIp; ++steps)
        {
            size_t want = std::min<size_t>(15, static_cast<size_t>(endIp - cur));
            size_t got = ReadMemoryCached(st, cur, tmp, want);
            if (got == 0)
                break;

            auto dec = tvagent::DecodeX64Instruction(tmp, got);
            if (!dec.valid || dec.length == 0)
                break;

            lastIp = cur;
            cur += dec.length;
        }

        if (st.blockLastIpCache.size() < 262144)
            st.blockLastIpCache.emplace(key, lastIp);
        return lastIp;
    }

    void FridaStalkerTracer::StreamModuleSnapshot(uint32_t sessionId, const MemorySnapshot& snap)
    {
        if (snap.segments.empty() || !m_pipeClient.IsConnected())
            return;

        for (const auto& seg : snap.segments)
        {
            size_t total = seg.bytes.size();
            size_t offset = 0;
            while (offset < total)
            {
                size_t chunkLen = std::min(kSnapshotChunkBytes, total - offset);
                std::vector<uint8_t> payload;
                payload.reserve(32 + chunkLen);
                AppendU32(payload, sessionId);
                AppendU64(payload, seg.baseAddress);
                AppendU64(payload, static_cast<uint64_t>(total));
                AppendU64(payload, static_cast<uint64_t>(offset));
                AppendU32(payload, static_cast<uint32_t>(chunkLen));
                AppendBytes(payload, seg.bytes.data() + offset, chunkLen);
                m_pipeClient.EnqueuePacket(MsgType::ModuleSnapshot, payload, true);
                offset += chunkLen;
            }
        }
    }

    void FridaStalkerTracer::ResumeTargetThreadIfSuspended(SessionState& st)
    {
        bool expected = true;
        if (st.threadSuspendedByUs.compare_exchange_strong(expected, false, std::memory_order_acq_rel))
        {
            if (st.hTargetThread)
                ResumeThread(st.hTargetThread);
        }
    }

    bool FridaStalkerTracer::SendHostStop(SessionState& st)
    {
        bool expected = false;
        if (!st.stopSent.compare_exchange_strong(expected, true, std::memory_order_acq_rel))
            return true;

        std::lock_guard lock(st.pipeWriteMutex);
        if (st.hCtlPipe == INVALID_HANDLE_VALUE)
            return false;
        StalkerFrameHeader hdr{};
        hdr.magic = kStalkerMagic;
        hdr.type = static_cast<uint16_t>(StalkerMsgType::Stop);
        hdr.flags = 0;
        hdr.payloadLen = 0;
        return WriteAll(st.hCtlPipe, &hdr, sizeof(hdr));
    }

    void FridaStalkerTracer::SaveAndDisableBreakpoints(
        SessionState& st,
        const std::vector<CachedModule>& mods,
        uint64_t startRip,
        uint64_t explicitStopAddr)
    {
        st.savedBps.clear();
        st.stopAddresses.clear();

        auto addStopAddr = [&](uint64_t addr) {
            if (addr == 0)
                return;
            for (uint64_t existing : st.stopAddresses)
            {
                if (existing == addr)
                    return;
            }
            st.stopAddresses.push_back(addr);
        };

        addStopAddr(explicitStopAddr);

        auto findMod = [&](duint addr) -> const CachedModule* {
            if (mods.empty())
                return nullptr;
            auto it = std::upper_bound(mods.begin(), mods.end(), addr,
                [](duint a, const CachedModule& m) { return a < m.base; });
            if (it == mods.begin())
                return nullptr;
            --it;
            return (addr >= it->base && addr < it->end) ? &(*it) : nullptr;
        };

        const auto* funcs = DbgFunctions();
        const bool hasBpRefVa = (funcs && funcs->BpRefVa && funcs->BpSetFieldNumber);
        const bool hasBpRefRva = (funcs && funcs->BpRefRva && funcs->BpSetFieldNumber);

        auto resolveModNameRva = [&](const std::string& name, uint32_t rva) -> duint {
            std::string want = name;
            for (char& c : want) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            for (const auto& m : mods)
            {
                std::string have = m.name;
                for (char& c : have) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                if (have == want)
                    return m.base + rva;
            }
            return 0;
        };

        const BPXTYPE types[] = { bp_normal, bp_hardware, bp_memory };
        for (BPXTYPE t : types)
        {
            BPMAP bpmap{};
            if (DbgGetBpList(t, &bpmap) > 0 && bpmap.bp)
            {
                for (int i = 0; i < bpmap.count; ++i)
                {
                    const BRIDGEBP& bp = bpmap.bp[i];
                    if (!bp.enabled)
                        continue;

                    duint bpAddr = bp.addr;
                    SavedBp sb{};
                    sb.type = t;
                    sb.singleShot = bp.singleshoot;
                    sb.fallbackAddr = bpAddr;
                    if (const CachedModule* mod = findMod(bpAddr))
                    {
                        sb.hasMod = true;
                        sb.mod = mod->name;
                        sb.rva = static_cast<uint32_t>(bpAddr - mod->base);
                    }
                    else if (bp.mod[0] != '\0')
                    {
                        duint modBase = resolveModNameRva(bp.mod, 0);
                        if (modBase != 0 && bpAddr >= modBase)
                        {
                            sb.hasMod = true;
                            sb.mod = bp.mod;
                            sb.rva = static_cast<uint32_t>(bpAddr - modBase);
                        }
                        else if (!bp.active || bpAddr < 0x100000000ULL)
                        {
                            sb.hasMod = true;
                            sb.mod = bp.mod;
                            sb.rva = static_cast<uint32_t>(bpAddr);
                            sb.fallbackAddr = 0;
                        }
                    }
                    st.savedBps.push_back(sb);

                    duint liveAddr = sb.hasMod ? resolveModNameRva(sb.mod, sb.rva) : (bp.active ? bpAddr : 0);

                    // Convert non-start execution breakpoints into Stalker transform stop triggers
                    // so Frida never copies INT3 (0xCC) into its JIT cache or triggers x64dbg trap-flag conflicts.
                    if (liveAddr != 0 && (t == bp_normal || t == bp_hardware) && liveAddr != static_cast<duint>(startRip))
                        addStopAddr(static_cast<uint64_t>(liveAddr));

                    bool disabled = false;
                    if (liveAddr != 0 && hasBpRefVa)
                    {
                        BP_REF ref{};
                        if (funcs->BpRefVa(&ref, t, liveAddr) && funcs->BpSetFieldNumber(&ref, bpf_enabled, 0))
                            disabled = true;
                    }
                    if (!disabled && sb.hasMod && hasBpRefRva)
                    {
                        BP_REF ref{};
                        if (funcs->BpRefRva(&ref, t, sb.mod.c_str(), sb.rva) && funcs->BpSetFieldNumber(&ref, bpf_enabled, 0))
                            disabled = true;
                    }
                    if (!disabled && liveAddr != 0 && DbgMemIsValidReadPtr(liveAddr))
                    {
                        char cmd[64]{};
                        if (t == bp_normal)
                            std::snprintf(cmd, sizeof(cmd), "bd 0x%llX", static_cast<unsigned long long>(liveAddr));
                        else if (t == bp_hardware)
                            std::snprintf(cmd, sizeof(cmd), "bphd 0x%llX", static_cast<unsigned long long>(liveAddr));
                        else
                            std::snprintf(cmd, sizeof(cmd), "bpmd 0x%llX", static_cast<unsigned long long>(liveAddr));
                        DbgCmdExecDirect(cmd);
                    }
                }
                BridgeFree(bpmap.bp);
            }
        }

        if (!st.savedBps.empty())
        {
            GuiUpdateBreakpointsView();
            _plugin_logprintf("[TraceViewerPlugin] Frida Stalker: temporarily disabled %zu x64dbg breakpoint(s) (%zu stop trigger(s) moved to Stalker).\n",
                st.savedBps.size(), st.stopAddresses.size());
        }
    }

    void FridaStalkerTracer::RestoreSavedBreakpoints(SessionState& st)
    {
        if (st.savedBps.empty() || !DbgIsDebugging())
            return;

        m_moduleCache.Refresh();
        auto mods = m_moduleCache.GetAllModules();
        const auto* funcs = DbgFunctions();
        const bool hasBpRefVa = (funcs && funcs->BpRefVa && funcs->BpSetFieldNumber);
        const bool hasBpRefRva = (funcs && funcs->BpRefRva && funcs->BpSetFieldNumber);
        auto resolveModRva = [&](const std::string& name, uint32_t rva) -> duint {
            std::string want = name;
            for (char& c : want) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            for (const auto& m : mods)
            {
                std::string have = m.name;
                for (char& c : have) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                if (have == want)
                    return m.base + rva;
            }
            return 0;
        };

        size_t restored = 0;
        for (const auto& sb : st.savedBps)
        {
            duint addr = sb.hasMod ? resolveModRva(sb.mod, sb.rva) : sb.fallbackAddr;
            if (addr != 0 && DbgMemIsValidReadPtr(addr))
            {
                bool ok = false;
                if ((DbgGetBpxTypeAt(addr) & sb.type) != 0 && hasBpRefVa)
                {
                    BP_REF ref{};
                    if (funcs->BpRefVa(&ref, sb.type, addr) && funcs->BpSetFieldNumber(&ref, bpf_enabled, 1))
                        ok = true;
                }
                if (!ok)
                {
                    char cmd[64]{};
                    if (sb.type == bp_normal)
                    {
                        if ((DbgGetBpxTypeAt(addr) & bp_normal) == 0)
                            std::snprintf(cmd, sizeof(cmd), sb.singleShot ? "bp 0x%llX, , ss" : "bp 0x%llX", static_cast<unsigned long long>(addr));
                        else
                            std::snprintf(cmd, sizeof(cmd), "be 0x%llX", static_cast<unsigned long long>(addr));
                    }
                    else if (sb.type == bp_hardware)
                    {
                        if ((DbgGetBpxTypeAt(addr) & bp_hardware) == 0)
                            std::snprintf(cmd, sizeof(cmd), "bph 0x%llX, x", static_cast<unsigned long long>(addr));
                        else
                            std::snprintf(cmd, sizeof(cmd), "bphe 0x%llX", static_cast<unsigned long long>(addr));
                    }
                    else
                    {
                        std::snprintf(cmd, sizeof(cmd), "bpme 0x%llX", static_cast<unsigned long long>(addr));
                    }
                    ok = DbgCmdExecDirect(cmd);
                }
                if (ok)
                    ++restored;
            }
            else if (sb.hasMod && hasBpRefRva)
            {
                BP_REF ref{};
                if (funcs->BpRefRva(&ref, sb.type, sb.mod.c_str(), sb.rva) &&
                    funcs->BpSetFieldNumber(&ref, bpf_enabled, 1))
                {
                    ++restored;
                }
            }
        }

        if (restored > 0)
            GuiUpdateBreakpointsView();

        _plugin_logprintf("[TraceViewerPlugin] Frida Stalker: restored %zu/%zu x64dbg breakpoint(s).\n",
            restored, st.savedBps.size());
        st.savedBps.clear();
    }

    void FridaStalkerTracer::CleanupSessionHandles(SessionState& st)
    {
        ResumeTargetThreadIfSuspended(st);

        {
            std::lock_guard lock(st.pipeWriteMutex);
            if (st.hCtlPipe != INVALID_HANDLE_VALUE)
            {
                DisconnectNamedPipe(st.hCtlPipe);
                CloseHandle(st.hCtlPipe);
                st.hCtlPipe = INVALID_HANDLE_VALUE;
            }
        }
        if (st.hDataPipe != INVALID_HANDLE_VALUE)
        {
            DisconnectNamedPipe(st.hDataPipe);
            CloseHandle(st.hDataPipe);
            st.hDataPipe = INVALID_HANDLE_VALUE;
        }
        if (st.hHostProc)
        {
            DWORD hostWaitMs = st.dr0StopResumeForFlush.load(std::memory_order_acquire) ? 1500u : 3000u;
            if (WaitForSingleObject(st.hHostProc, hostWaitMs) == WAIT_TIMEOUT)
                TerminateProcess(st.hHostProc, 1);
            CloseHandle(st.hHostProc);
            st.hHostProc = nullptr;
        }
        if (st.ownsTargetThread && st.hTargetThread)
            CloseHandle(st.hTargetThread);
        st.hTargetThread = nullptr;
        st.ownsTargetThread = false;

        if (st.ownsTargetProc && st.hTargetProc)
            CloseHandle(st.hTargetProc);
        st.hTargetProc = nullptr;
        st.ownsTargetProc = false;
    }

    bool FridaStalkerTracer::StartTrace(const FridaStalkerConfig& config)
    {
        std::unique_lock lock(m_mutex);

        if (m_tracing.load(std::memory_order_acquire))
        {
            _plugin_logputs("[TraceViewerPlugin] Frida Stalker trace is already running.");
            return false;
        }
        if (m_finalizing.load(std::memory_order_acquire))
        {
            _plugin_logputs("[TraceViewerPlugin] Previous Frida Stalker trace is still finalizing; please wait.");
            SendStatusLog("Frida Stalker trace is still finalizing; please wait.");
            return false;
        }
        if (!DbgIsDebugging())
        {
            _plugin_logputs("[TraceViewerPlugin] Cannot start Frida Stalker trace: no active debuggee.");
            SendStatusLog("Cannot start Frida Stalker trace: no active debuggee.");
            return false;
        }
        if (DbgIsRunning())
        {
            _plugin_logputs("[TraceViewerPlugin] Cannot start Frida Stalker trace while debuggee is running. Pause first.");
            SendStatusLog("Cannot start Frida Stalker trace while debuggee is running. Pause first.");
            return false;
        }

        std::wstring hostExe = FindHostExePath();
        if (hostExe.empty() || GetFileAttributesW(hostExe.c_str()) == INVALID_FILE_ATTRIBUTES)
        {
            _plugin_logputs("[TraceViewerPlugin] TraceStalkerHost.exe not found next to TraceViewerPlugin.dp64. Rebuild with FRIDA_CORE_DEVKIT_DIR.");
            SendStatusLog("TraceStalkerHost.exe missing next to TraceViewerPlugin.dp64.");
            return false;
        }

        if (m_workerThread.joinable())
            m_workerThread.join();

        m_moduleCache.Refresh();

        uint32_t pid = DbgGetProcessId();
        uint32_t tid = DbgGetThreadId();
        uint64_t startRip = DbgValFromString("cip");
        uint64_t mainBase = m_moduleCache.MainBase();
        uint64_t mainSize = m_moduleCache.MainSize();
        std::string targetName = m_moduleCache.MainName();
        if (targetName.empty())
            targetName = "x64dbg_fs";

        std::vector<CachedModule> allModules = m_moduleCache.GetAllModules();
        uint32_t sessionId = m_sessionId.fetch_add(1, std::memory_order_acq_rel) + 1;

        HANDLE hTargetProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        bool ownsProc = (hTargetProc != nullptr);
        if (!hTargetProc)
        {
            hTargetProc = DbgGetProcessHandle();
            ownsProc = false;
        }

        HANDLE hTargetThread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, tid);
        bool ownsThread = (hTargetThread != nullptr);
        if (!hTargetThread)
        {
            hTargetThread = DbgGetThreadHandle();
            ownsThread = false;
        }

        if (!hTargetProc || hTargetProc == INVALID_HANDLE_VALUE || !hTargetThread || hTargetThread == INVALID_HANDLE_VALUE)
        {
            _plugin_logprintf("[TraceViewerPlugin] Frida Stalker: failed to open target handles (err=%lu).\n", GetLastError());
            if (ownsThread && hTargetThread && hTargetThread != INVALID_HANDLE_VALUE) CloseHandle(hTargetThread);
            if (ownsProc && hTargetProc && hTargetProc != INVALID_HANDLE_VALUE) CloseHandle(hTargetProc);
            return false;
        }

        // Create separate unidirectional pipes (prevents Win32 synchronous ReadFile/WriteFile deadlock)
        wchar_t pipeNameW[128]{};
        wchar_t ctlPipeNameW[144]{};
        std::swprintf(pipeNameW, sizeof(pipeNameW) / sizeof(wchar_t),
            L"\\\\.\\pipe\\TraceViewerStalker_%u_%u", pid, sessionId);
        std::swprintf(ctlPipeNameW, sizeof(ctlPipeNameW) / sizeof(wchar_t),
            L"%s_ctl", pipeNameW);
        HANDLE hDataPipe = CreateNamedPipeW(
            pipeNameW,
            PIPE_ACCESS_INBOUND,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            0,
            512 * 1024,
            10000,
            nullptr);
        HANDLE hCtlPipe = CreateNamedPipeW(
            ctlPipeNameW,
            PIPE_ACCESS_OUTBOUND,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            16 * 1024,
            0,
            10000,
            nullptr);
        if (hDataPipe == INVALID_HANDLE_VALUE || hCtlPipe == INVALID_HANDLE_VALUE)
        {
            _plugin_logprintf("[TraceViewerPlugin] Frida Stalker: failed to create host pipes (err=%lu).\n", GetLastError());
            if (hDataPipe != INVALID_HANDLE_VALUE) CloseHandle(hDataPipe);
            if (hCtlPipe != INVALID_HANDLE_VALUE) CloseHandle(hCtlPipe);
            if (ownsThread && hTargetThread) CloseHandle(hTargetThread);
            if (ownsProc && hTargetProc) CloseHandle(hTargetProc);
            return false;
        }

        auto st = std::make_shared<SessionState>();
        st->sessionId = sessionId;
        st->targetPid = pid;
        st->targetTid = tid;
        st->startRip = startRip;
        st->stopAddress = config.stopAddress;
        st->traceStartTick = GetTickCount64();
        st->skipSystemDlls = config.skipSystemDlls;
        st->sampleMode = config.sampleMode;
        st->aggregateEdges = config.aggregateEdges || config.sampleMode;
        st->onSampleDone = config.onSampleDone;
        st->hDataPipe = hDataPipe;
        st->hCtlPipe = hCtlPipe;
        st->hTargetProc = hTargetProc;
        st->ownsTargetProc = ownsProc;
        st->hTargetThread = hTargetThread;
        st->ownsTargetThread = ownsThread;
        st->modules = allModules;

        // Disable x64dbg software/hardware BPs BEFORE snapshotting code bytes and launching Frida Stalker
        // so Stalker never copies INT3 (0xCC) into its RWX code cache or collides with startRip step-over.
        if (config.manageBreakpoints)
        {
            SaveAndDisableBreakpoints(*st, allModules, startRip, config.stopAddress);
        }
        else if (config.stopAddress != 0)
        {
            st->stopAddresses.push_back(config.stopAddress);
        }

        // Arm a hardware execute BP on stopAddress as a zero-byte-patch safety net:
        // if a caught C++/SEH exception (RtlRestoreContext) escapes Stalker (frida-gum #792),
        // DR0 still catches <<FSEND>> natively so x64dbg pauses and flushes all edges recorded so far.
        if (config.stopAddress != 0 && config.stopAddress != startRip && (DbgGetBpxTypeAt(static_cast<duint>(config.stopAddress)) & bp_hardware) == 0)
        {
            char bphCmd[64]{};
            std::snprintf(bphCmd, sizeof(bphCmd), "bph 0x%llX, x", static_cast<unsigned long long>(config.stopAddress));
            if (DbgCmdExecDirect(bphCmd))
                st->tempStopHwBpAddr = config.stopAddress;
        }

        // Snapshot executable pages of all user modules (clean bytes, zero INT3 patches!)
        MemorySnapshot snap{};
        std::vector<const CachedModule*> snapOrder;
        for (const auto& m : allModules)
        {
            if (m.isSystem || m.end <= m.base) continue;
            if (startRip >= m.base && startRip < m.end) snapOrder.push_back(&m);
        }
        for (const auto& m : allModules)
        {
            if (m.isSystem || m.end <= m.base) continue;
            if (startRip >= m.base && startRip < m.end) continue;
            if (m.base == mainBase) snapOrder.push_back(&m);
        }
        for (const auto& m : allModules)
        {
            if (m.isSystem || m.end <= m.base) continue;
            if ((startRip >= m.base && startRip < m.end) || m.base == mainBase) continue;
            snapOrder.push_back(&m);
        }

        size_t userModSnapCount = 0;
        for (const CachedModule* mod : snapOrder)
        {
            if (snap.totalBytes >= kMaxTotalSnapshotBytes)
                break;
            bool modAdded = false;
            uint64_t cur = mod->base;
            while (cur < mod->end && snap.totalBytes < kMaxTotalSnapshotBytes)
            {
                MEMORY_BASIC_INFORMATION mbi{};
                if (VirtualQueryEx(hTargetProc, reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) == 0)
                {
                    cur += kPageSize;
                    continue;
                }
                uint64_t regionEnd = reinterpret_cast<uint64_t>(mbi.BaseAddress) + mbi.RegionSize;
                if (regionEnd <= cur)
                {
                    cur += kPageSize;
                    continue;
                }
                uint64_t readEnd = std::min(regionEnd, static_cast<uint64_t>(mod->end));
                if (mbi.State == MEM_COMMIT && IsExecutableProtect(mbi.Protect))
                {
                    size_t segSize = std::min<size_t>(static_cast<size_t>(readEnd - cur), kMaxTotalSnapshotBytes - snap.totalBytes);
                    if (segSize > 0)
                    {
                        SnapshotSegment seg{};
                        seg.baseAddress = cur;
                        seg.bytes.resize(segSize, 0);
                        size_t copied = 0;
                        bool anyOk = false;
                        while (copied < segSize)
                        {
                            size_t chunk = std::min<size_t>(64 * 1024, segSize - copied);
                            SIZE_T got = 0;
                            if (ReadProcessMemory(hTargetProc, reinterpret_cast<LPCVOID>(cur + copied),
                                    seg.bytes.data() + copied, chunk, &got) && got > 0)
                            {
                                anyOk = true;
                            }
                            copied += chunk;
                        }
                        if (anyOk)
                        {
                            snap.totalBytes += seg.bytes.size();
                            snap.segments.push_back(std::move(seg));
                            modAdded = true;
                        }
                    }
                }
                cur = readEnd;
            }
            if (modAdded)
                ++userModSnapCount;
        }
        std::sort(snap.segments.begin(), snap.segments.end(),
            [](const SnapshotSegment& a, const SnapshotSegment& b) { return a.baseAddress < b.baseAddress; });
        st->snapshot = std::move(snap);

        // Build comma-separated stop-address list for TraceStalkerHost.exe
        std::wstring stopAddrsCsv;
        for (size_t i = 0; i < st->stopAddresses.size(); ++i)
        {
            if (i > 0) stopAddrsCsv += L",";
            wchar_t ab[32]{};
            std::swprintf(ab, sizeof(ab) / sizeof(wchar_t), L"0x%llX", static_cast<unsigned long long>(st->stopAddresses[i]));
            stopAddrsCsv += ab;
        }

        // Launch TraceStalkerHost.exe hidden
        std::wstring cmdLine = L"\"" + hostExe + L"\" --pipe \"" + pipeNameW + L"\" --pid " +
            std::to_wstring(pid) + L" --tid " + std::to_wstring(tid) +
            L" --skip-sys " + (config.skipSystemDlls ? L"1" : L"0") +
            L" --aggregate " + (st->aggregateEdges ? L"1" : L"0");
        if (!stopAddrsCsv.empty())
            cmdLine += L" --stop-addrs \"" + stopAddrsCsv + L"\"";

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(hostExe.c_str(), cmdLine.data(), nullptr, nullptr, FALSE,
                CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        {
            DWORD err = GetLastError();
            _plugin_logprintf("[TraceViewerPlugin] Frida Stalker: failed to launch TraceStalkerHost.exe (err=%lu).\n", err);
            if (st->tempStopHwBpAddr != 0)
            {
                char bphcCmd[64]{};
                std::snprintf(bphcCmd, sizeof(bphcCmd), "bphc 0x%llX", static_cast<unsigned long long>(st->tempStopHwBpAddr));
                DbgCmdExecDirect(bphcCmd);
                st->tempStopHwBpAddr = 0;
            }
            RestoreSavedBreakpoints(*st);
            CloseHandle(hDataPipe);
            CloseHandle(hCtlPipe);
            if (ownsThread && hTargetThread) CloseHandle(hTargetThread);
            if (ownsProc && hTargetProc) CloseHandle(hTargetProc);
            return false;
        }
        CloseHandle(pi.hThread);
        st->hHostProc = pi.hProcess;

        // Hold target thread at startRip while x64dbg runs so Frida's injector thread can attach cleanly
        // without missing a single instruction of targetTid.
        if (SuspendThread(hTargetThread) != static_cast<DWORD>(-1))
        {
            st->threadSuspendedByUs.store(true, std::memory_order_release);
        }
        else
        {
            _plugin_logprintf("[TraceViewerPlugin] [WARN] Frida Stalker: SuspendThread(tid=%u) failed (err=%lu); target thread may race agent load.\n",
                tid, GetLastError());
        }

        if (!st->sampleMode)
        {
            std::vector<uint8_t> startPayload;
            AppendU32(startPayload, sessionId);
            AppendU32(startPayload, pid);
            AppendU32(startPayload, tid);
            AppendU64(startPayload, startRip);
            AppendU64(startPayload, mainBase);
            AppendU64(startPayload, mainSize);
            AppendU8(startPayload, config.skipSystemDlls ? 1 : 0);
            AppendU8(startPayload, 0);
            AppendU16(startPayload, static_cast<uint16_t>(kTraceStartFlagBranchOnly | kTraceStartFlagFridaStalker));
            AppendStr16(startPayload, targetName);
            m_pipeClient.EnqueuePacket(MsgType::TraceStart, startPayload, true);

            if (!st->snapshot.segments.empty())
                StreamModuleSnapshot(sessionId, st->snapshot);
        }

        m_activeSession = st;
        m_userStopRequested.store(false, std::memory_order_release);
        m_overrideStopReason.clear();
        m_edgeCount.store(0, std::memory_order_release);
        m_tracing.store(true, std::memory_order_release);
        m_finalizing.store(true, std::memory_order_release);

        m_workerThread = std::thread(&FridaStalkerTracer::WorkerThreadProc, this, st);

        _plugin_logprintf("[TraceViewerPlugin] Frida Stalker starting (pid=%u, tid=%u, skipSys=%d, startRip=0x%llX, stop=0x%llX, snapMods=%zu, snapMB=%.1f, pipe=%s)...\n",
            pid,
            tid,
            config.skipSystemDlls ? 1 : 0,
            static_cast<unsigned long long>(startRip),
            static_cast<unsigned long long>(config.stopAddress),
            userModSnapCount,
            static_cast<double>(st->snapshot.totalBytes) / (1024.0 * 1024.0),
            m_pipeClient.IsConnected() ? "connected" : "disconnected");

        lock.unlock();
        // Resume debuggee so Frida's remote injector executes; targetTid stays suspended until Ready arrives.
        DbgCmdExec("run");
        return true;
    }

    void FridaStalkerTracer::WorkerThreadProc(std::shared_ptr<SessionState> st)
    {
        std::string stopReason = "Stopped";
        bool dataConnected = ConnectNamedPipe(st->hDataPipe, nullptr) || (GetLastError() == ERROR_PIPE_CONNECTED);
        bool ctlConnected = dataConnected && (ConnectNamedPipe(st->hCtlPipe, nullptr) || (GetLastError() == ERROR_PIPE_CONNECTED));
        bool connected = dataConnected && ctlConnected;
        if (!connected)
        {
            stopReason = "TraceStalkerHost pipe connect failed";
            _plugin_logprintf("[TraceViewerPlugin] [ERROR] Frida Stalker host failed to connect pipes (err=%lu).\n", GetLastError());
            ResumeTargetThreadIfSuspended(*st);
        }

        // Flush batches promptly so TraceViewer updates live without waiting for 8192 edges.
        constexpr size_t kFlushEdgeThreshold = 1024;
        constexpr uint64_t kFlushIntervalMs = 50;
        uint64_t lastFlushTick = GetTickCount64();

        std::vector<uint8_t> batchBuf;
        uint32_t batchEdges = 0;

        auto flushFallbackPages = [&]() {
            if (st->sampleMode || st->pendingFallbackPages.empty() || !m_pipeClient.IsConnected())
            {
                st->pendingFallbackPages.clear();
                return;
            }
            auto& pages = st->pendingFallbackPages;
            std::sort(pages.begin(), pages.end());
            pages.erase(std::unique(pages.begin(), pages.end()), pages.end());

            size_t i = 0;
            while (i < pages.size())
            {
                uint64_t runStart = pages[i];
                size_t j = i + 1;
                while (j < pages.size() && pages[j] == pages[j - 1] + kPageSize && (j - i) < (kSnapshotChunkBytes / kPageSize))
                    ++j;

                size_t pageCount = j - i;
                size_t totalLen = pageCount * kPageSize;
                std::vector<uint8_t> payload;
                payload.reserve(32 + totalLen);
                AppendU32(payload, st->sessionId);
                AppendU64(payload, runStart);
                AppendU64(payload, static_cast<uint64_t>(totalLen));
                AppendU64(payload, 0);
                AppendU32(payload, static_cast<uint32_t>(totalLen));
                for (size_t k = i; k < j; ++k)
                {
                    auto it = st->fallbackCache.find(pages[k]);
                    if (it != st->fallbackCache.end())
                        AppendBytes(payload, it->second.data(), kPageSize);
                    else
                        payload.resize(payload.size() + kPageSize, 0);
                }
                m_pipeClient.EnqueuePacket(MsgType::ModuleSnapshot, payload, true);
                i = j;
            }
            pages.clear();
        };

        auto beginBatch = [&]() {
            batchBuf.clear();
            batchBuf.reserve(sizeof(FrameHeader) + 8 + kBranchBatchMaxEdges * 16);
            batchBuf.resize(sizeof(FrameHeader) + 8, 0);
            batchEdges = 0;
        };

        auto flushBatch = [&]() {
            flushFallbackPages();
            if (st->sampleMode || batchEdges == 0)
                return;
            FrameHeader hdr{};
            hdr.magic = kBridgeMagic;
            hdr.type = static_cast<uint16_t>(MsgType::BranchBatch);
            hdr.flags = 0;
            hdr.payloadLen = static_cast<uint32_t>(batchBuf.size() - sizeof(FrameHeader));
            std::memcpy(batchBuf.data(), &hdr, sizeof(hdr));
            std::memcpy(batchBuf.data() + sizeof(FrameHeader), &st->sessionId, 4);
            std::memcpy(batchBuf.data() + sizeof(FrameHeader) + 4, &batchEdges, 4);
            m_pipeClient.EnqueueRawFrame(std::move(batchBuf), true);
            lastFlushTick = GetTickCount64();
            beginBatch();
        };

        auto emitEdge = [&](uint64_t srcRip, uint64_t dstRip) {
            if (st->sampleMode)
            {
                if (srcRip != 0 && dstRip != 0)
                {
                    ++st->sampleEdgeCounts[{ srcRip, dstRip }];
                    if (st->sampleOpcodes.find(srcRip) == st->sampleOpcodes.end())
                    {
                        uint8_t tmp[15]{};
                        size_t got = ReadMemoryCached(*st, srcRip, tmp, sizeof(tmp));
                        if (got > 0)
                            st->sampleOpcodes.emplace(srcRip, std::vector<uint8_t>(tmp, tmp + got));
                    }
                }
                ++st->totalEdges;
                m_edgeCount.store(st->totalEdges, std::memory_order_release);
                return;
            }

            AppendU64(batchBuf, srcRip);
            AppendU64(batchBuf, dstRip);
            ++batchEdges;
            ++st->totalEdges;
            m_edgeCount.store(st->totalEdges, std::memory_order_release);
            if (batchEdges >= kBranchBatchMaxEdges)
                flushBatch();
        };

        beginBatch();

        std::vector<uint8_t> payload;
        while (connected && !m_shutdown.load(std::memory_order_acquire))
        {
            StalkerFrameHeader hdr{};
            if (!ReadExact(st->hDataPipe, &hdr, sizeof(hdr)))
            {
                if (!st->hostReady.load(std::memory_order_acquire))
                    stopReason = "TraceStalkerHost exited before Ready";
                break;
            }
            if (hdr.magic != kStalkerMagic || hdr.payloadLen > 32u * 1024u * 1024u)
            {
                stopReason = "Malformed frame from TraceStalkerHost";
                break;
            }

            payload.resize(hdr.payloadLen);
            if (hdr.payloadLen > 0 && !ReadExact(st->hDataPipe, payload.data(), hdr.payloadLen))
                break;

            auto type = static_cast<StalkerMsgType>(hdr.type);
            if (type == StalkerMsgType::Ready)
            {
                uint32_t excluded = 0, userMods = 0;
                if (payload.size() >= 24)
                {
                    std::memcpy(&excluded, payload.data() + 16, 4);
                    std::memcpy(&userMods, payload.data() + 20, 4);
                }
                st->hostReady.store(true, std::memory_order_release);
                ResumeTargetThreadIfSuspended(*st);
                _plugin_logprintf("[TraceViewerPlugin] Frida Stalker ARMED on tid=%u (excludedSysDlls=%u, activeMods=%u). Tracing...\n",
                    st->targetTid, excluded, userMods);
            }
            else if (type == StalkerMsgType::Events)
            {
                if (payload.size() < 4)
                    continue;
                uint32_t count = 0;
                std::memcpy(&count, payload.data(), 4);
                size_t maxCount = (payload.size() - 4) / sizeof(StalkerBlockSpan);
                if (count > maxCount)
                    count = static_cast<uint32_t>(maxCount);

                for (uint32_t i = 0; i < count; ++i)
                {
                    StalkerBlockSpan span{};
                    std::memcpy(&span, payload.data() + 4 + i * sizeof(StalkerBlockSpan), sizeof(span));
                    if (span.start == 0 || span.end <= span.start)
                        continue;

                    ++st->rawBlockEvents;

                    if (st->skipSystemDlls && IsSystemAddr(st->modules, span.start))
                    {
                        if (st->hasPrevBlock)
                        {
                            emitEdge(st->prevLastIp, 0);
                            st->hasPrevBlock = false;
                        }
                        continue;
                    }

                    uint64_t lastIp = FindLastInstructionIp(*st, span.start, span.end);

                    if (!st->hasPrevBlock)
                        emitEdge(0, span.start);
                    else
                        emitEdge(st->prevLastIp, span.start);
                    st->prevLastIp = lastIp;
                    st->hasPrevBlock = true;
                }

                if (!st->sampleMode && batchEdges > 0 &&
                    (batchEdges >= kFlushEdgeThreshold || (GetTickCount64() - lastFlushTick) >= kFlushIntervalMs))
                {
                    flushBatch();
                }
            }
            else if (type == StalkerMsgType::AggregatedEdges)
            {
                if (payload.size() < 4)
                    continue;
                uint32_t count = 0;
                std::memcpy(&count, payload.data(), 4);
                size_t maxCount = (payload.size() - 4) / sizeof(StalkerAggEdge);
                if (count > maxCount)
                    count = static_cast<uint32_t>(maxCount);

                for (uint32_t i = 0; i < count; ++i)
                {
                    StalkerAggEdge ae{};
                    std::memcpy(&ae, payload.data() + 4 + i * sizeof(StalkerAggEdge), sizeof(ae));
                    if (ae.srcStart == 0 || ae.srcEnd <= ae.srcStart || ae.dstStart == 0 || ae.hitCount == 0)
                        continue;

                    st->rawBlockEvents += ae.hitCount;

                    if (st->skipSystemDlls && (IsSystemAddr(st->modules, ae.srcStart) || IsSystemAddr(st->modules, ae.dstStart)))
                        continue;

                    uint64_t lastIp = FindLastInstructionIp(*st, ae.srcStart, ae.srcEnd);
                    uint64_t prev = st->sampleEdgeCounts[{ lastIp, ae.dstStart }];
                    uint64_t next = prev + ae.hitCount;
                    st->sampleEdgeCounts[{ lastIp, ae.dstStart }] = static_cast<uint32_t>((next > 0xFFFFFFFFull) ? 0xFFFFFFFFull : next);
                    if (st->sampleOpcodes.find(lastIp) == st->sampleOpcodes.end())
                    {
                        uint8_t tmp[15]{};
                        size_t got = ReadMemoryCached(*st, lastIp, tmp, sizeof(tmp));
                        if (got > 0)
                            st->sampleOpcodes.emplace(lastIp, std::vector<uint8_t>(tmp, tmp + got));
                    }
                    st->totalEdges = st->sampleEdgeCounts.size();
                    m_edgeCount.store(st->totalEdges, std::memory_order_release);
                }
            }
            else if (type == StalkerMsgType::Log)
            {
                if (payload.size() >= 2)
                {
                    uint16_t len = 0;
                    std::memcpy(&len, payload.data(), 2);
                    if (2u + len <= payload.size())
                    {
                        std::string msg(reinterpret_cast<const char*>(payload.data() + 2), len);
                        _plugin_logprintf("[TraceViewerPlugin] [FS] %s\n", msg.c_str());
                        SendStatusLog(msg);
                    }
                }
            }
            else if (type == StalkerMsgType::Stopped)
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

        if (st->hasPrevBlock)
        {
            emitEdge(st->prevLastIp, 0);
            st->hasPrevBlock = false;
        }
        flushBatch();

        bool dr0Flush = st->dr0StopResumeForFlush.load(std::memory_order_acquire);
        if (!dr0Flush)
            ResumeTargetThreadIfSuspended(*st);

        bool wasStillTracing = m_tracing.exchange(false, std::memory_order_acq_rel);
        {
            std::lock_guard lock(m_mutex);
            if (!m_overrideStopReason.empty())
            {
                stopReason = m_overrideStopReason;
                m_overrideStopReason.clear();
            }
            if (m_activeSession == st)
                m_activeSession.reset();
        }

        // If Stalker stopped itself on a stop address (or DR0 caught <<FSEND>> and briefly resumed for flush),
        // pause debuggee cleanly so user / tvfsset lands paused.
        bool hitStopAddr = (stopReason.rfind("Hit stop address", 0) == 0);
        uint64_t hitAddr = 0;
        if (hitStopAddr && stopReason.size() > 17)
        {
            hitAddr = std::strtoull(stopReason.c_str() + 17, nullptr, 0);
        }

        if ((wasStillTracing || dr0Flush) && DbgIsDebugging() && DbgIsRunning() && hitStopAddr)
        {
            Script::Debug::Pause();
            uint64_t deadline = GetTickCount64() + 1500;
            while (DbgIsDebugging() && DbgIsRunning() && GetTickCount64() < deadline)
                Sleep(10);
        }

        // Resume target thread only AFTER debuggee is paused (restores suspend count to 0 cleanly).
        if (dr0Flush)
            ResumeTargetThreadIfSuspended(*st);

        if (st->tempStopHwBpAddr != 0 && DbgIsDebugging())
        {
            char bphcCmd[64]{};
            std::snprintf(bphcCmd, sizeof(bphcCmd), "bphc 0x%llX", static_cast<unsigned long long>(st->tempStopHwBpAddr));
            DbgCmdExecDirect(bphcCmd);
            st->tempStopHwBpAddr = 0;
        }

        if (!st->savedBps.empty())
            RestoreSavedBreakpoints(*st);

        if (hitStopAddr && hitAddr != 0 && DbgIsDebugging() && !DbgIsRunning() && !st->sampleMode)
        {
            duint cip = DbgValFromString("cip");
            if (cip != static_cast<duint>(hitAddr))
            {
                _plugin_logprintf("[TraceViewerPlugin] [INFO] Stop trigger fired at 0x%llX; async pause landed at cip=0x%llX (Frida Stalker unfollow/JIT exit). Showing trigger address in disassembly.\n",
                    static_cast<unsigned long long>(hitAddr),
                    static_cast<unsigned long long>(cip));
            }
            GuiDisasmAt(static_cast<duint>(hitAddr), cip);
            GuiFocusView(GUI_DISASSEMBLY);
        }

        CleanupSessionHandles(*st);

        uint32_t elapsedMs = static_cast<uint32_t>(GetTickCount64() - st->traceStartTick);

        if (!st->sampleMode)
        {
            std::vector<uint8_t> endPayload;
            AppendU32(endPayload, st->sessionId);
            AppendU32(endPayload, static_cast<uint32_t>(std::min<uint64_t>(st->totalEdges, 0xFFFFFFFFull)));
            AppendU32(endPayload, 0); // no syncErrors in Frida Stalker
            AppendU32(endPayload, elapsedMs);
            AppendStr16(endPayload, stopReason);
            m_pipeClient.EnqueuePacket(MsgType::TraceEnd, endPayload, true);
        }

        char summary[256]{};
        std::snprintf(summary, sizeof(summary),
            "[TraceViewerPlugin] Frida Stalker finished (%s): %llu edges (%llu blocks), elapsed=%u ms.",
            stopReason.c_str(),
            static_cast<unsigned long long>(st->totalEdges),
            static_cast<unsigned long long>(st->rawBlockEvents),
            elapsedMs);
        _plugin_logputs(summary);
        SendStatusLog(summary);

        m_finalizing.store(false, std::memory_order_release);

        if (st->sampleMode && st->onSampleDone)
        {
            BranchSampleResult res{};
            res.wrapped = false; // Frida Stalker streams without ring-buffer wrap!
            res.uniqueEdges.reserve(st->sampleEdgeCounts.size());
            res.hitCounts.reserve(st->sampleEdgeCounts.size());
            for (const auto& [edge, count] : st->sampleEdgeCounts)
            {
                res.uniqueEdges.push_back(edge);
                res.hitCounts.push_back(count);
            }
            res.branchOpcodes = std::move(st->sampleOpcodes);
            res.modules = std::move(st->modules);
            res.stopReason = stopReason;
            st->onSampleDone(std::move(res));
        }
    }

    void FridaStalkerTracer::RequestStopFromUser()
    {
        std::shared_ptr<SessionState> st;
        {
            std::lock_guard lock(m_mutex);
            st = m_activeSession;
            if (st)
                m_overrideStopReason = "Stopped by user";
        }
        if (!st)
            return;

        m_userStopRequested.store(true, std::memory_order_release);
        m_tracing.store(false, std::memory_order_release);
        SendHostStop(*st);
        ResumeTargetThreadIfSuspended(*st);
    }

    void FridaStalkerTracer::OnBreakpoint(duint addr)
    {
        if (!m_tracing.load(std::memory_order_acquire))
            return;
        std::shared_ptr<SessionState> st;
        {
            std::lock_guard lock(m_mutex);
            st = m_activeSession;
        }
        if (!st)
            return;

        // If our DR0 hardware execute BP caught <<FSEND>> (e.g. after a caught C++ exception
        // escaped Stalker via RtlRestoreContext), pin targetTid right here, remove DR0, and
        // briefly resume the debuggee so Frida's agent thread can flush agg.table cleanly
        // instead of deadlocking inside frida_script_post / frida_script_unload_sync.
        if (st->stopAddress != 0 && addr == static_cast<duint>(st->stopAddress))
        {
            if (st->stopSent.load(std::memory_order_acquire))
                return;

            char reasonBuf[64]{};
            std::snprintf(reasonBuf, sizeof(reasonBuf), "Hit stop address 0x%llX",
                static_cast<unsigned long long>(addr));
            {
                std::lock_guard lock(m_mutex);
                m_overrideStopReason = reasonBuf;
            }
            m_tracing.store(false, std::memory_order_release);

            if (st->hTargetThread && SuspendThread(st->hTargetThread) != static_cast<DWORD>(-1))
                st->threadSuspendedByUs.store(true, std::memory_order_release);

            if (st->tempStopHwBpAddr != 0)
            {
                char bphcCmd[64]{};
                std::snprintf(bphcCmd, sizeof(bphcCmd), "bphc 0x%llX",
                    static_cast<unsigned long long>(st->tempStopHwBpAddr));
                DbgCmdExecDirect(bphcCmd);
                st->tempStopHwBpAddr = 0;
            }

            st->dr0StopResumeForFlush.store(true, std::memory_order_release);
            SendHostStop(*st);
            _plugin_logprintf("[TraceViewerPlugin] [INFO] DR0 fallback caught stop address 0x%llX; resuming briefly to flush Frida Stalker buffer...\n",
                static_cast<unsigned long long>(addr));
            DbgCmdExec("run");
            return;
        }

        OnExternalPauseOrStop("Hit breakpoint");
    }

    void FridaStalkerTracer::OnExternalPauseOrStop(const char* reason)
    {
        std::shared_ptr<SessionState> st;
        {
            std::lock_guard lock(m_mutex);
            st = m_activeSession;
            if (st)
                m_overrideStopReason = m_userStopRequested.load(std::memory_order_acquire)
                    ? "Stopped by user"
                    : (reason ? reason : "Paused");
        }
        if (!st)
            return;

        bool wasTracing = m_tracing.exchange(false, std::memory_order_acq_rel);
        if (!wasTracing && st->stopSent.load(std::memory_order_acquire))
            return;

        SendHostStop(*st);
        ResumeTargetThreadIfSuspended(*st);

        // If debuggee exited or stopped, disconnect pipe promptly after brief grace window so host shuts down.
        if (reason && (std::strstr(reason, "exit") != nullptr || std::strstr(reason, "Exit") != nullptr ||
                       std::strstr(reason, "stopped") != nullptr || std::strstr(reason, "Stopped") != nullptr ||
                       std::strstr(reason, "Paused") != nullptr || std::strstr(reason, "breakpoint") != nullptr))
        {
            // Closing wait is handled by worker thread once host flushes or exits (up to 1.5s timeout in host).
        }
    }
}
