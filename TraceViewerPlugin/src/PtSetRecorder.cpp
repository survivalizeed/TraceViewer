#include "PtSetRecorder.h"

#include "BridgeProtocol.h"
#include "_scriptapi_comment.h"
#include "_scriptapi_debug.h"
#include "_scriptapi_module.h"

#include <Windows.h>
#include <commdlg.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>

namespace tvbridge
{
    namespace
    {
        std::string ToLowerAscii(const std::string& s)
        {
            std::string out = s;
            for (char& c : out)
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            return out;
        }

        const CachedModule* FindModInList(const std::vector<CachedModule>& mods, uint64_t addr)
        {
            if (mods.empty())
                return nullptr;
            auto it = std::upper_bound(mods.begin(), mods.end(), static_cast<duint>(addr),
                [](duint a, const CachedModule& m) { return a < m.base; });
            if (it == mods.begin())
                return nullptr;
            --it;
            if (addr >= it->base && addr < it->end)
                return &(*it);
            return nullptr;
        }

        void WriteBytes(std::ofstream& out, const void* data, size_t len)
        {
            if (len > 0)
                out.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
        }

        template <typename T>
        void WriteVal(std::ofstream& out, T v)
        {
            out.write(reinterpret_cast<const char*>(&v), sizeof(T));
        }

        void WriteStr32(std::ofstream& out, const std::string& s)
        {
            uint32_t len = static_cast<uint32_t>(s.size());
            WriteVal(out, len);
            if (len > 0)
                WriteBytes(out, s.data(), len);
        }
    }

    PtSetRecorder::PtSetRecorder(FridaStalkerTracer& stalkerTracer,
                                 ModuleCache& moduleCache, PipeClient& pipeClient)
        : m_stalkerTracer(stalkerTracer)
        , m_moduleCache(moduleCache)
        , m_pipeClient(pipeClient)
    {
    }

    PtSetRecorder::~PtSetRecorder()
    {
        m_shutdown.store(true, std::memory_order_release);
        m_cancelRequested.store(true, std::memory_order_release);
        m_queueCv.notify_all();
        if (m_workerThread.joinable())
            m_workerThread.join();
    }

    void PtSetRecorder::EnsureWorkerStarted()
    {
        if (!m_workerThread.joinable())
            m_workerThread = std::thread(&PtSetRecorder::WorkerThreadProc, this);
    }

    void PtSetRecorder::EnqueueEvent(WorkerEvent&& ev)
    {
        {
            std::lock_guard qlock(m_queueMutex);
            m_eventQueue.push_back(std::move(ev));
        }
        m_queueCv.notify_one();
    }

    bool PtSetRecorder::WaitUntilPaused(uint32_t timeoutMs)
    {
        uint64_t deadline = GetTickCount64() + timeoutMs;
        while (!m_shutdown.load(std::memory_order_acquire) &&
               !m_cancelRequested.load(std::memory_order_acquire))
        {
            if (DbgIsDebugging() && !DbgIsRunning())
                return true;
            if (GetTickCount64() >= deadline)
                return false;
            Sleep(10);
        }
        return false;
    }

    void PtSetRecorder::WorkerThreadProc()
    {
        while (!m_shutdown.load(std::memory_order_acquire))
        {
            WorkerEvent ev{};
            {
                std::unique_lock qlock(m_queueMutex);
                m_queueCv.wait(qlock, [this]() {
                    return m_shutdown.load(std::memory_order_acquire) || !m_eventQueue.empty();
                });
                if (m_shutdown.load(std::memory_order_acquire))
                    break;
                ev = std::move(m_eventQueue.front());
                m_eventQueue.pop_front();
            }

            switch (ev.type)
            {
                case EventType::SystemBp:
                case EventType::NonStartBp:
                {
                    if (!m_active.load(std::memory_order_acquire) || m_cancelRequested.load(std::memory_order_acquire))
                        break;
                    if (!WaitUntilPaused(5000))
                        break;
                    // Small settle so x64dbg finishes leaving its breakpoint callback cleanly
                    Sleep(20);
                    if (!m_active.load(std::memory_order_acquire) || m_cancelRequested.load(std::memory_order_acquire))
                        break;
                    bool shouldRun = false;
                    {
                        std::lock_guard lock(m_mutex);
                        shouldRun = m_waitingForStartBp;
                    }
                    if (shouldRun)
                    {
                        TryArmStartBreakpoint();
                        DbgCmdExec("run");
                    }
                    break;
                }

                case EventType::StartBpHit:
                {
                    if (!m_active.load(std::memory_order_acquire) || m_cancelRequested.load(std::memory_order_acquire))
                        break;
                    if (!WaitUntilPaused(5000))
                        break;
                    // Ensure previous sample's finalize worker has fully exited before starting next trace
                    uint64_t decDeadline = GetTickCount64() + 10000;
                    while (m_stalkerTracer.IsFinalizing() &&
                           !m_shutdown.load(std::memory_order_acquire) &&
                           !m_cancelRequested.load(std::memory_order_acquire) &&
                           GetTickCount64() < decDeadline)
                    {
                        Sleep(10);
                    }
                    Sleep(20);
                    if (!m_active.load(std::memory_order_acquire) || m_cancelRequested.load(std::memory_order_acquire))
                        break;

                    duint stopAddr = 0;
                    {
                        std::lock_guard lock(m_mutex);
                        CleanupTempStartBp();
                        m_moduleCache.Refresh();
                        stopAddr = ResolveModRva(m_stopMod, m_stopRva);
                    }
                    if (stopAddr == 0)
                    {
                        std::lock_guard lock(m_mutex);
                        std::string errMsg = std::string(LogTag()) + " Could not resolve " + EndMarker() + " module+RVA after restart.";
                        FinishSessionLocked(false, errMsg.c_str());
                        break;
                    }
                    LaunchSampleOnCurrentPause(stopAddr);
                    break;
                }

                case EventType::SampleDone:
                {
                    HandleSampleDone(std::move(ev.sample));
                    break;
                }

                case EventType::Cancel:
                {
                    std::lock_guard lock(m_mutex);
                    if (m_active.load(std::memory_order_acquire))
                    {
                        std::string msg = std::string(LogTag()) + " Cancelled: " + ev.reason;
                        FinishSessionLocked(false, msg.c_str());
                    }
                    break;
                }
            }
        }
    }

    uint16_t PtSetRecorder::InternModuleLocked(const std::string& rawName)
    {
        std::string lower = ToLowerAscii(rawName);
        auto it = m_moduleToIdx.find(lower);
        if (it != m_moduleToIdx.end())
            return it->second;
        if (m_modules.size() >= 0xFFFE)
            return 0xFFFF;
        uint16_t idx = static_cast<uint16_t>(m_modules.size());
        m_modules.push_back(lower);
        m_moduleToIdx.emplace(std::move(lower), idx);
        return idx;
    }

    bool PtSetRecorder::NormalizeAddressLocked(const std::vector<CachedModule>& mods, uint64_t addr,
        uint16_t& outModIdx, uint32_t& outRva)
    {
        const CachedModule* mod = FindModInList(mods, addr);
        if (!mod)
        {
            outModIdx = 0xFFFF;
            outRva = 0;
            return false;
        }
        uint16_t idx = InternModuleLocked(mod->name);
        if (idx == 0xFFFF)
        {
            outModIdx = 0xFFFF;
            outRva = 0;
            return false;
        }
        outModIdx = idx;
        outRva = static_cast<uint32_t>(addr - mod->base);
        return true;
    }

    duint PtSetRecorder::ResolveModRva(const std::string& modName, uint32_t rva)
    {
        if (modName.empty())
            return 0;
        std::string want = ToLowerAscii(modName);
        auto mods = m_moduleCache.GetAllModules();
        for (const auto& m : mods)
        {
            if (ToLowerAscii(m.name) == want)
                return m.base + rva;
        }
        return 0;
    }

    void PtSetRecorder::CleanupTempStartBp()
    {
        if (m_tempStartBpAddr != 0)
        {
            Script::Debug::DeleteBreakpoint(m_tempStartBpAddr);
            m_tempStartBpAddr = 0;
        }
    }

    bool PtSetRecorder::FindCommentMarkersLocked()
    {
        BridgeList<Script::Comment::CommentInfo> list;
        if (!Script::Comment::GetList(&list))
        {
            _plugin_logprintf("%s Failed to enumerate x64dbg comments.\n", LogTag());
            return false;
        }

        const char* startMarker = StartMarker();
        const char* endMarker = EndMarker();
        bool foundStart = false;
        bool foundEnd = false;
        int count = list.Count();
        for (int i = 0; i < count; ++i)
        {
            const auto& c = list[i];
            if (!c.text[0])
                continue;
            if (std::strstr(c.text, startMarker) != nullptr)
            {
                m_startMod = c.mod;
                m_startRva = static_cast<uint32_t>(c.rva);
                foundStart = true;
            }
            if (std::strstr(c.text, endMarker) != nullptr)
            {
                m_stopMod = c.mod;
                m_stopRva = static_cast<uint32_t>(c.rva);
                foundEnd = true;
            }
        }

        if (!foundStart || !foundEnd)
        {
            _plugin_logprintf("%s Missing comment marker(s): %s=%s, %s=%s. Add both comments in x64dbg disassembly first.\n",
                LogTag(),
                startMarker, foundStart ? "OK" : "MISSING",
                endMarker, foundEnd ? "OK" : "MISSING");
            return false;
        }
        return true;
    }

    void PtSetRecorder::SaveAndDisableAllBreakpointsLocked(bool append)
    {
        if (!append)
            m_savedBps.clear();

        m_moduleCache.Refresh();
        auto mods = m_moduleCache.GetAllModules();
        const auto* funcs = DbgFunctions();
        const bool hasBpRefVa = (funcs && funcs->BpRefVa && funcs->BpSetFieldNumber);
        const bool hasBpRefRva = (funcs && funcs->BpRefRva && funcs->BpSetFieldNumber);
        const BPXTYPE types[] = { bp_normal, bp_hardware, bp_memory };

        auto alreadySaved = [&](const SavedBp& cand) -> bool {
            for (const auto& existing : m_savedBps)
            {
                if (existing.type != cand.type)
                    continue;
                if (cand.hasMod && existing.hasMod)
                {
                    if (existing.rva == cand.rva && ToLowerAscii(existing.mod) == ToLowerAscii(cand.mod))
                        return true;
                }
                else if (!cand.hasMod && !existing.hasMod && existing.fallbackAddr == cand.fallbackAddr)
                {
                    return true;
                }
            }
            return false;
        };

        size_t disabledNow = 0;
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

                    SavedBp sb{};
                    sb.type = t;
                    sb.singleShot = bp.singleshoot;
                    sb.fallbackAddr = bp.addr;
                    if (const CachedModule* mod = FindModInList(mods, bp.addr))
                    {
                        sb.hasMod = true;
                        sb.mod = mod->name;
                        sb.rva = static_cast<uint32_t>(bp.addr - mod->base);
                    }
                    else if (bp.mod[0] != '\0')
                    {
                        // When a DLL is not yet loaded (!bp.active), x64dbg stores the RVA in bp.addr and module name in bp.mod.
                        duint modBase = ResolveModRva(bp.mod, 0);
                        if (modBase != 0 && bp.addr >= modBase)
                        {
                            sb.hasMod = true;
                            sb.mod = bp.mod;
                            sb.rva = static_cast<uint32_t>(bp.addr - modBase);
                        }
                        else if (!bp.active || bp.addr < 0x100000000ULL)
                        {
                            sb.hasMod = true;
                            sb.mod = bp.mod;
                            sb.rva = static_cast<uint32_t>(bp.addr);
                            sb.fallbackAddr = 0;
                        }
                    }

                    if (!alreadySaved(sb))
                        m_savedBps.push_back(sb);

                    bool disabled = false;
                    duint liveAddr = sb.hasMod ? ResolveModRva(sb.mod, sb.rva) : (bp.active ? bp.addr : 0);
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
                        disabled = DbgCmdExecDirect(cmd);
                    }
                    if (disabled)
                        ++disabledNow;
                }
                BridgeFree(bpmap.bp);
            }
        }

        if (disabledNow > 0)
            GuiUpdateBreakpointsView();

        if (!append || disabledNow > 0)
        {
            _plugin_logprintf("[FSSET] Temporarily disabled %zu existing breakpoint(s) (tracked=%zu).\n",
                disabledNow, m_savedBps.size());
        }
    }

    void PtSetRecorder::RestoreSavedBreakpointsLocked()
    {
        if (m_savedBps.empty())
            return;

        m_moduleCache.Refresh();
        const auto* funcs = DbgFunctions();
        const bool hasBpRefVa = (funcs && funcs->BpRefVa && funcs->BpSetFieldNumber);
        const bool hasBpRefRva = (funcs && funcs->BpRefRva && funcs->BpSetFieldNumber);

        size_t restored = 0;
        for (const auto& sb : m_savedBps)
        {
            duint addr = sb.hasMod ? ResolveModRva(sb.mod, sb.rva) : sb.fallbackAddr;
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
                // Module currently unloaded: re-enable directly in x64dbg's breakpoint DB without failing on memread.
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

        _plugin_logprintf("[FSSET] Restored %zu/%zu original breakpoint(s).\n", restored, m_savedBps.size());
        m_savedBps.clear();
    }

    bool PtSetRecorder::StartStalkerSession(uint32_t countPerGroup, bool skipSystemDlls)
    {
        if (m_active.load(std::memory_order_acquire))
        {
            _plugin_logputs("[FSSET] A Set-Diff session is already active.");
            return false;
        }
        if (!DbgIsDebugging() || DbgIsRunning())
        {
            _plugin_logputs("[FSSET] Pause the debuggee before running tvfsset.");
            return false;
        }

        EnsureWorkerStarted();
        m_moduleCache.Refresh();
        m_cancelRequested.store(false, std::memory_order_release);

        duint startAddr = 0;
        duint stopAddr = 0;
        bool atStartNow = false;
        {
            std::lock_guard lock(m_mutex);
            if (!FindCommentMarkersLocked())
                return false;

            m_phase = Phase::GroupA;
            m_targetCount = std::clamp<uint32_t>(countPerGroup, 1, 100);
            m_groupCount = 0;
            m_skipSystemDlls = skipSystemDlls;
            m_targetName = m_moduleCache.MainName();
            if (m_targetName.empty())
                m_targetName = "target";

            char pathBuf[MAX_PATH]{};
            if (Script::Module::GetMainModulePath(pathBuf) && pathBuf[0])
                m_targetPath = pathBuf;
            else
                m_targetPath.clear();

            SaveAndDisableAllBreakpointsLocked();

            m_waitingForStartBp = false;
            m_needArmStartBp = false;
            m_tempStartBpAddr = 0;
            m_modules.clear();
            m_moduleToIdx.clear();
            m_samples.clear();
            m_opcodes.clear();

            startAddr = ResolveModRva(m_startMod, m_startRva);
            stopAddr = ResolveModRva(m_stopMod, m_stopRva);
            duint curRip = static_cast<duint>(DbgValFromString("cip"));
            atStartNow = (startAddr != 0 && stopAddr != 0 && curRip == startAddr);

            if (!atStartNow)
            {
                m_waitingForStartBp = true;
                m_needArmStartBp = true;
            }
            m_active.store(true, std::memory_order_release);
        }

        _plugin_logprintf("[FSSET] Starting 2x%u session: <<FSSTART>>=%s+0x%X, <<FSEND>>=%s+0x%X\n",
            countPerGroup,
            m_startMod.c_str(), m_startRva, m_stopMod.c_str(), m_stopRva);
        SendPtSetProgress(true, 0, 0, m_targetCount);

        if (atStartNow)
        {
            LaunchSampleOnCurrentPause(stopAddr);
        }
        else
        {
            TryArmStartBreakpoint();
            DbgCmdExec("run");
        }
        return true;
    }

    void PtSetRecorder::RestartDebuggee()
    {
        if (!m_targetPath.empty())
        {
            std::string cmd = "init \"" + m_targetPath + "\"";
            DbgCmdExec(cmd.c_str());
        }
        else
        {
            DbgCmdExec("init");
        }
    }

    void PtSetRecorder::LaunchSampleOnCurrentPause(duint stopAddr)
    {
        // Re-sweep right before Frida Stalker snapshots code bytes and attaches so no newly loaded DLL
        // breakpoint (or BP re-armed on restart) leaves an INT3 (0xCC) in target memory.
        {
            std::lock_guard lock(m_mutex);
            SaveAndDisableAllBreakpointsLocked(true);
        }

        FridaStalkerConfig scfg{};
        scfg.stopAddress = static_cast<uint64_t>(stopAddr);
        scfg.skipSystemDlls = m_skipSystemDlls;
        scfg.sampleMode = true;
        scfg.aggregateEdges = true;
        scfg.manageBreakpoints = false; // PtSetRecorder already saves/disables/restores all BPs
        scfg.onSampleDone = [this](BranchSampleResult&& res) {
            WorkerEvent ev{};
            ev.type = EventType::SampleDone;
            ev.sample = std::move(res);
            EnqueueEvent(std::move(ev));
        };

        if (!m_stalkerTracer.StartTrace(scfg))
        {
            std::lock_guard lock(m_mutex);
            FinishSessionLocked(false, "[FSSET] Failed to start Frida Stalker for sample; session aborted.");
        }
    }

    void PtSetRecorder::TryArmStartBreakpoint()
    {
        std::lock_guard lock(m_mutex);
        if (!m_active.load(std::memory_order_acquire) || !m_waitingForStartBp || !m_needArmStartBp)
            return;

        m_moduleCache.Refresh();
        duint startAddr = ResolveModRva(m_startMod, m_startRva);
        if (startAddr == 0)
            return;

        if (Script::Debug::SetBreakpoint(startAddr))
            m_tempStartBpAddr = startAddr;
        m_needArmStartBp = false;
        _plugin_logprintf("[FSSET] Armed start BP at %s+0x%X (0x%llX).\n",
            m_startMod.c_str(), m_startRva, static_cast<unsigned long long>(startAddr));
    }

    void PtSetRecorder::OnSystemBreakpoint()
    {
        if (!m_active.load(std::memory_order_acquire))
            return;
        // Never call Script::Debug::Run() synchronously inside CB_SYSTEMBREAKPOINT!
        WorkerEvent ev{};
        ev.type = EventType::SystemBp;
        EnqueueEvent(std::move(ev));
    }

    void PtSetRecorder::OnLoadDll()
    {
        if (!m_active.load(std::memory_order_acquire))
            return;
        // Only arm the BP here (no Run()); safe during LOAD_DLL_DEBUG_EVENT pause.
        TryArmStartBreakpoint();
    }

    bool PtSetRecorder::OnBreakpoint(duint addr)
    {
        if (!m_active.load(std::memory_order_acquire))
            return false;

        bool hitStart = false;
        bool shouldConsume = false;
        {
            std::lock_guard lock(m_mutex);
            if (!m_waitingForStartBp)
                return false;

            shouldConsume = true;
            duint expectedStart = ResolveModRva(m_startMod, m_startRva);
            if (expectedStart != 0 && addr == expectedStart)
            {
                m_waitingForStartBp = false;
                m_needArmStartBp = false;
                hitStart = true;
            }
        }

        if (!shouldConsume)
            return false;

        // Always dispatch asynchronously to PtSetRecorder's worker thread so we NEVER
        // call Run() / StartTrace() / m_decodeThread.join() inside CB_BREAKPOINT!
        WorkerEvent ev{};
        ev.type = hitStart ? EventType::StartBpHit : EventType::NonStartBp;
        EnqueueEvent(std::move(ev));
        return true;
    }

    void PtSetRecorder::HandleSampleDone(BranchSampleResult&& res)
    {
        enum class NextAction { None, Restart, PromptB, SaveAndFinish };
        NextAction action = NextAction::None;
        char logBuf[256]{};
        uint32_t doneCount = 0;
        uint32_t targetCount = 0;
        const char* groupLabel = "A";

        {
            std::lock_guard lock(m_mutex);
            if (!m_active.load(std::memory_order_acquire) || m_cancelRequested.load(std::memory_order_acquire))
                return;

            SampleRecord rec{};
            rec.group = (m_phase == Phase::GroupA) ? 0 : 1;
            rec.wrapped = res.wrapped;
            rec.sampleIndex = m_groupCount + 1;
            rec.edges.reserve(res.uniqueEdges.size());

            for (size_t i = 0; i < res.uniqueEdges.size(); ++i)
            {
                uint64_t srcRip = res.uniqueEdges[i].first;
                uint64_t dstRip = res.uniqueEdges[i].second;
                uint16_t sm = 0xFFFF, dm = 0xFFFF;
                uint32_t sr = 0, dr = 0;
                if (!NormalizeAddressLocked(res.modules, srcRip, sm, sr))
                    continue;
                if (!NormalizeAddressLocked(res.modules, dstRip, dm, dr))
                    continue;

                rec.edges.push_back(NormalizedEdge{ sm, sr, dm, dr, res.hitCounts[i] });

                uint64_t opKey = (static_cast<uint64_t>(sm) << 32) | sr;
                if (m_opcodes.find(opKey) == m_opcodes.end())
                {
                    auto opIt = res.branchOpcodes.find(srcRip);
                    if (opIt != res.branchOpcodes.end() && !opIt->second.empty())
                        m_opcodes.emplace(opKey, opIt->second);
                }
            }

            size_t edgeCount = rec.edges.size();
            m_samples.push_back(std::move(rec));
            ++m_groupCount;
            doneCount = m_groupCount;
            targetCount = m_targetCount;
            groupLabel = (m_phase == Phase::GroupA) ? "A" : "B";

            std::snprintf(logBuf, sizeof(logBuf),
                "%s Sample %s %u/%u captured (%zu unique ASLR-normalized edges%s).",
                LogTag(), groupLabel, doneCount, targetCount, edgeCount, res.wrapped ? ", WRAPPED!" : "");

            if (m_groupCount < m_targetCount)
            {
                m_waitingForStartBp = true;
                m_needArmStartBp = true;
                action = NextAction::Restart;
            }
            else if (m_phase == Phase::GroupA)
            {
                action = NextAction::PromptB;
            }
            else
            {
                action = NextAction::SaveAndFinish;
            }
        }

        _plugin_logputs(logBuf);
        SendPtSetProgress(true, (groupLabel[0] == 'B') ? 1 : 0, doneCount, targetCount);

        if (action == NextAction::Restart)
        {
            RestartDebuggee();
            return;
        }

        if (action == NextAction::PromptB)
        {
            char msg[256]{};
            char title[64]{};
            std::snprintf(title, sizeof(title), "TraceViewer %s", SetLabel());
            std::snprintf(msg, sizeof(msg),
                "Group A done (%u/%u).\n"
                "Change target state now.\n\n"
                "OK = Start Group B (%u runs)  |  Cancel = Save & finish",
                doneCount, targetCount, targetCount);
            int choice = MessageBoxA(nullptr, msg, title, MB_OKCANCEL | MB_ICONINFORMATION | MB_TOPMOST);
            if (choice == IDOK && !m_cancelRequested.load(std::memory_order_acquire))
            {
                {
                    std::lock_guard lock(m_mutex);
                    if (!m_active.load(std::memory_order_acquire))
                        return;
                    m_phase = Phase::GroupB;
                    m_groupCount = 0;
                    m_waitingForStartBp = true;
                    m_needArmStartBp = true;
                }
                _plugin_logprintf("%s Starting Group B...\n", LogTag());
                SendPtSetProgress(true, 1, 0, m_targetCount);
                RestartDebuggee();
            }
            else
            {
                std::lock_guard lock(m_mutex);
                std::string doneMsg = std::string(LogTag()) + " Session stopped after Group A.";
                FinishSessionLocked(true, doneMsg.c_str());
            }
            return;
        }

        if (action == NextAction::SaveAndFinish)
        {
            std::lock_guard lock(m_mutex);
            std::string doneMsg = std::string(LogTag()) + " 2-group capture complete!";
            FinishSessionLocked(true, doneMsg.c_str());
        }
    }

    std::string PtSetRecorder::BuildOutputPathLocked() const
    {
        char tempDir[MAX_PATH]{};
        GetTempPathA(MAX_PATH, tempDir);
        std::string dir = std::string(tempDir) + "TraceViewer";
        CreateDirectoryA(dir.c_str(), nullptr);

        SYSTEMTIME st{};
        GetLocalTime(&st);
        std::string cleanName = m_targetName;
        for (char& c : cleanName)
        {
            if (c == ' ' || c == '\\' || c == '/' || c == ':')
                c = '_';
        }
        char file[MAX_PATH]{};
        std::snprintf(file, sizeof(file), "%s\\fsset_%s_%04u%02u%02u_%02u%02u%02u.ptset",
            dir.c_str(), cleanName.c_str(),
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
        return file;
    }

    bool PtSetRecorder::SavePtSetFileLocked(const std::string& path) const
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        if (!out.is_open())
            return false;

        out.write("PTST", 4);
        WriteVal<uint16_t>(out, 1); // version
        WriteVal<uint16_t>(out, 0); // flags
        WriteVal<uint32_t>(out, static_cast<uint32_t>(m_modules.size()));
        WriteVal<uint32_t>(out, static_cast<uint32_t>(m_samples.size()));

        WriteStr32(out, "A");
        WriteStr32(out, "B");

        for (const auto& m : m_modules)
        {
            uint16_t len = static_cast<uint16_t>(std::min<size_t>(m.size(), 65535));
            WriteVal(out, len);
            WriteBytes(out, m.data(), len);
        }

        for (const auto& s : m_samples)
        {
            WriteVal<uint8_t>(out, s.group);
            WriteVal<uint8_t>(out, s.wrapped ? 1 : 0);
            WriteVal<uint16_t>(out, 0);
            WriteVal<uint32_t>(out, s.sampleIndex);
            WriteVal<uint32_t>(out, static_cast<uint32_t>(s.edges.size()));
            for (const auto& e : s.edges)
            {
                WriteVal(out, e.srcModIdx);
                WriteVal(out, e.srcRva);
                WriteVal(out, e.dstModIdx);
                WriteVal(out, e.dstRva);
                WriteVal(out, e.hitCount);
            }
        }

        WriteVal<uint32_t>(out, static_cast<uint32_t>(m_opcodes.size()));
        for (const auto& [key, bytes] : m_opcodes)
        {
            uint16_t modIdx = static_cast<uint16_t>(key >> 32);
            uint32_t rva = static_cast<uint32_t>(key & 0xFFFFFFFFULL);
            uint8_t opLen = static_cast<uint8_t>(std::min<size_t>(bytes.size(), 15));
            WriteVal(out, modIdx);
            WriteVal(out, rva);
            WriteVal(out, opLen);
            if (opLen > 0)
                WriteBytes(out, bytes.data(), opLen);
        }

        return out.good();
    }

    void PtSetRecorder::SendPtSetProgress(bool active, uint8_t group, uint32_t current, uint32_t total)
    {
        if (!m_pipeClient.IsConnected())
            return;
        std::vector<uint8_t> payload;
        AppendU8(payload, active ? 1 : 0);
        AppendU8(payload, group);
        AppendU16(payload, 0);
        AppendU32(payload, current);
        AppendU32(payload, total);
        m_pipeClient.EnqueuePacket(MsgType::PtSetProgress, payload, false);
    }

    void PtSetRecorder::FinishSessionLocked(bool saveFile, const char* msg)
    {
        uint8_t finalGroup = (m_phase == Phase::GroupB) ? 1 : 0;
        uint32_t finalDone = m_groupCount;
        uint32_t finalTotal = m_targetCount;
        CleanupTempStartBp();
        RestoreSavedBreakpointsLocked();
        m_waitingForStartBp = false;
        m_needArmStartBp = false;
        m_phase = Phase::Idle;
        m_active.store(false, std::memory_order_release);
        SendPtSetProgress(false, finalGroup, finalDone, finalTotal);

        if (msg)
            _plugin_logputs(msg);

        if (saveFile && !m_samples.empty())
        {
            std::string path = BuildOutputPathLocked();
            if (SavePtSetFileLocked(path))
            {
                size_t sampleCount = m_samples.size();
                _plugin_logprintf("[FSSET] Saved %zu samples (%zu modules, %zu branch opcodes) to: %s\n",
                    sampleCount, m_modules.size(), m_opcodes.size(), path.c_str());

                if (m_pipeClient.IsConnected())
                {
                    std::vector<uint8_t> payload;
                    AppendStr16(payload, path);
                    m_pipeClient.EnqueuePacket(MsgType::PtSetReady, payload, true);
                }

                char prompt[384]{};
                char title[64]{};
                std::snprintf(title, sizeof(title), "TraceViewer %s", SetLabel());
                std::snprintf(prompt, sizeof(prompt),
                    "%s capture complete (%zu samples saved).\n\n"
                    "Save an extra copy to a custom location?",
                    SetLabel(), sampleCount);
                int choice = MessageBoxA(nullptr, prompt, title,
                    MB_YESNO | MB_ICONINFORMATION | MB_TOPMOST);
                if (choice == IDYES)
                {
                    char dstFile[MAX_PATH]{};
                    size_t slash = path.find_last_of("\\/");
                    std::string defaultName = (slash != std::string::npos) ? path.substr(slash + 1) : path;
                    std::strncpy(dstFile, defaultName.c_str(), sizeof(dstFile) - 1);

                    OPENFILENAMEA ofn{};
                    ofn.lStructSize = sizeof(ofn);
                    ofn.lpstrFilter = "Set Diff Files (*.ptset)\0*.ptset\0All Files (*.*)\0*.*\0";
                    ofn.lpstrFile = dstFile;
                    ofn.nMaxFile = MAX_PATH;
                    ofn.lpstrDefExt = "ptset";
                    ofn.lpstrTitle = "Save Set-Diff Copy";
                    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;

                    if (GetSaveFileNameA(&ofn))
                    {
                        if (CopyFileA(path.c_str(), dstFile, FALSE))
                            _plugin_logprintf("[FSSET] Extra copy saved to: %s\n", dstFile);
                        else
                            _plugin_logprintf("[FSSET] [WARN] Failed to copy .ptset to %s (err=%lu).\n", dstFile, GetLastError());
                    }
                }
            }
            else
            {
                _plugin_logprintf("[FSSET] [ERROR] Failed to write .ptset file: %s\n", path.c_str());
            }
        }
    }

    void PtSetRecorder::Cancel(const char* reason)
    {
        if (!m_active.load(std::memory_order_acquire))
            return;
        m_cancelRequested.store(true, std::memory_order_release);
        WorkerEvent ev{};
        ev.type = EventType::Cancel;
        ev.reason = reason ? reason : "user";
        EnqueueEvent(std::move(ev));
    }
}
