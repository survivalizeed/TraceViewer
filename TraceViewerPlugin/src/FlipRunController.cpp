#include "FlipRunController.h"

#include "BridgeProtocol.h"
#include "_scriptapi_comment.h"
#include "_scriptapi_debug.h"
#include "_scriptapi_module.h"
#include "_scriptapi_register.h"

#include <Windows.h>
#include <cctype>
#include <cstdio>
#include <cstring>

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
    }

    FlipRunController::FlipRunController(ModuleCache& moduleCache, PipeClient& pipeClient)
        : m_moduleCache(moduleCache)
        , m_pipeClient(pipeClient)
    {
    }

    FlipRunController::~FlipRunController()
    {
        m_shutdown.store(true, std::memory_order_release);
        m_stopRequested.store(true, std::memory_order_release);
        m_queueCv.notify_all();
        if (m_workerThread.joinable())
            m_workerThread.join();
    }

    void FlipRunController::EnsureWorkerStarted()
    {
        if (!m_workerThread.joinable())
            m_workerThread = std::thread(&FlipRunController::WorkerThreadProc, this);
    }

    void FlipRunController::EnqueueEvent(WorkerEvent&& ev)
    {
        {
            std::lock_guard qlock(m_queueMutex);
            m_eventQueue.push_back(std::move(ev));
        }
        m_queueCv.notify_one();
    }

    bool FlipRunController::WaitUntilPaused(uint32_t timeoutMs)
    {
        uint64_t deadline = GetTickCount64() + timeoutMs;
        while (!m_shutdown.load(std::memory_order_acquire) &&
               !m_stopRequested.load(std::memory_order_acquire))
        {
            if (DbgIsDebugging() && !DbgIsRunning())
                return true;
            if (GetTickCount64() >= deadline)
                return false;
            Sleep(10);
        }
        return false;
    }

    duint FlipRunController::ResolveModRva(const std::string& modName, uint32_t rva)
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

    void FlipRunController::SendStatusLog(const std::string& text)
    {
        if (!m_pipeClient.IsConnected())
            return;
        std::vector<uint8_t> payload;
        AppendStr16(payload, text);
        m_pipeClient.EnqueuePacket(MsgType::StatusLog, payload, false);
    }

    bool FlipRunController::FindEndMarkerLocked()
    {
        m_hasEndMarker = false;
        m_endMod.clear();
        m_endRva = 0;

        BridgeList<Script::Comment::CommentInfo> list;
        if (!Script::Comment::GetList(&list))
            return false;

        int count = list.Count();
        for (int i = 0; i < count; ++i)
        {
            const auto& c = list[i];
            if (!c.text[0])
                continue;
            if (std::strstr(c.text, "<<FSEND>>") != nullptr)
            {
                m_endMod = c.mod;
                m_endRva = static_cast<uint32_t>(c.rva);
                m_hasEndMarker = true;
                return true;
            }
        }
        return false;
    }

    bool FlipRunController::ArmTempBpLocked(duint addr, bool singleShot)
    {
        if (addr == 0 || !DbgMemIsValidReadPtr(addr))
            return false;

        if (m_ownedBps.count(addr) > 0)
            return true;

        // Never overwrite or take ownership of a user's existing breakpoint.
        if ((DbgGetBpxTypeAt(addr) & bp_normal) != 0)
            return false;

        if (!Script::Debug::SetBreakpoint(addr))
            return false;

        if (singleShot)
        {
            const auto* funcs = DbgFunctions();
            if (funcs && funcs->BpRefVa && funcs->BpSetFieldNumber)
            {
                BP_REF ref{};
                if (!funcs->BpRefVa(&ref, bp_normal, addr) ||
                    !funcs->BpSetFieldNumber(&ref, bpf_singleshoot, 1))
                {
                    Script::Debug::DeleteBreakpoint(addr);
                    return false;
                }
            }
            else
            {
                Script::Debug::DeleteBreakpoint(addr);
                char cmd[64]{};
                std::snprintf(cmd, sizeof(cmd), "bp 0x%llX, , ss", static_cast<unsigned long long>(addr));
                if (!DbgCmdExecDirect(cmd) || (DbgGetBpxTypeAt(addr) & bp_normal) == 0)
                    return false;
            }
        }

        m_ownedBps.insert(addr);
        return true;
    }

    void FlipRunController::ClearTempBpsLocked()
    {
        if (DbgIsDebugging())
        {
            for (duint addr : m_ownedBps)
            {
                if ((DbgGetBpxTypeAt(addr) & bp_normal) != 0)
                    Script::Debug::DeleteBreakpoint(addr);
            }
            if (m_tempEndBpAddr != 0 && (DbgGetBpxTypeAt(m_tempEndBpAddr) & bp_normal) != 0)
                Script::Debug::DeleteBreakpoint(m_tempEndBpAddr);
            if (!m_ownedBps.empty() || m_tempEndBpAddr != 0)
                GuiUpdateBreakpointsView();
        }
        m_ownedBps.clear();
        m_tempEndBpAddr = 0;
    }

    uint32_t FlipRunController::TryArmCurrentTargetsLocked(uint32_t* outSkipped, uint32_t* outFailed)
    {
        m_moduleCache.Refresh();
        uint32_t armed = 0;
        uint32_t skipped = 0;
        uint32_t failed = 0;

        auto armEntry = [&](const FlipEntry& e) {
            if (e.hit)
                return;
            duint addr = ResolveModRva(e.srcMod, e.srcRva);
            if (addr == 0)
                return; // module not loaded yet; OnLoadDll will retry
            if (m_ownedBps.count(addr) > 0)
            {
                ++armed;
                return;
            }
            if ((DbgGetBpxTypeAt(addr) & bp_normal) != 0)
            {
                ++skipped;
                return;
            }
            if (ArmTempBpLocked(addr, /*singleShot=*/true))
                ++armed;
            else
                ++failed;
        };

        if (m_sweep)
        {
            if (m_currentIndex < m_entries.size())
                armEntry(m_entries[m_currentIndex]);

            if (m_hasEndMarker)
            {
                duint endAddr = ResolveModRva(m_endMod, m_endRva);
                if (endAddr != 0 && m_tempEndBpAddr == 0 && (DbgGetBpxTypeAt(endAddr) & bp_normal) == 0)
                {
                    if (ArmTempBpLocked(endAddr, /*singleShot=*/true))
                        m_tempEndBpAddr = endAddr;
                }
            }
        }
        else
        {
            for (const auto& e : m_entries)
                armEntry(e);
        }

        if (armed > 0 || m_tempEndBpAddr != 0)
            GuiUpdateBreakpointsView();

        if (outSkipped) *outSkipped = skipped;
        if (outFailed) *outFailed = failed;
        return armed;
    }

    void FlipRunController::RestartDebuggee()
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

    void FlipRunController::FinishSessionLocked(const std::string& summary)
    {
        ClearTempBpsLocked();
        m_sweep = false;
        m_expectingRestart = false;
        m_hasEndMarker = false;
        m_active.store(false, std::memory_order_release);

        _plugin_logprintf("[FLIP] %s\n", summary.c_str());
        SendStatusLog("[INFO] " + summary);
    }

    FlipStartSummary FlipRunController::Start(std::vector<FlipEntry> entries, bool sweep, bool forceTargetA)
    {
        FlipStartSummary res{};
        if (entries.empty())
        {
            SendStatusLog("[WARN] FlipRun ignored: no entries provided.");
            return res;
        }
        if (!DbgIsDebugging())
        {
            _plugin_logputs("[FLIP] Start ignored: no active debuggee in x64dbg.");
            SendStatusLog("[WARN] FlipRun ignored: no active debuggee in x64dbg.");
            return res;
        }

        if (IsActive())
            Stop("Replaced by new FlipRun");

        EnsureWorkerStarted();
        m_stopRequested.store(false, std::memory_order_release);
        m_moduleCache.Refresh();

        uint32_t count = static_cast<uint32_t>(entries.size());
        bool hasEnd = false;
        std::string endMod;
        uint32_t endRva = 0;

        {
            std::lock_guard lock(m_mutex);
            ClearTempBpsLocked();
            m_entries = std::move(entries);
            m_sweep = sweep;
            m_forceTargetA = forceTargetA;
            m_currentIndex = 0;
            m_totalHitEntries = 0;
            m_expectingRestart = sweep;

            char pathBuf[MAX_PATH]{};
            if (Script::Module::GetMainModulePath(pathBuf) && pathBuf[0])
                m_targetPath = pathBuf;
            else
                m_targetPath.clear();

            if (sweep)
            {
                FindEndMarkerLocked();
                hasEnd = m_hasEndMarker;
                endMod = m_endMod;
                endRva = m_endRva;
            }
            else
            {
                m_hasEndMarker = false;
                res.armedCount = TryArmCurrentTargetsLocked(&res.skippedCount, &res.failedCount);
            }
            m_active.store(true, std::memory_order_release);
        }

        res.accepted = true;
        if (sweep)
        {
            res.armedCount = count;
            char msg[256]{};
            if (hasEnd)
            {
                std::snprintf(msg, sizeof(msg),
                    "Flip sweep started: %u flip(s), force->%s, end=%s+0x%X.",
                    count, forceTargetA ? "A" : "B", endMod.c_str(), endRva);
            }
            else
            {
                std::snprintf(msg, sizeof(msg),
                    "Flip sweep started: %u flip(s), force->%s (runs until exit).",
                    count, forceTargetA ? "A" : "B");
            }
            _plugin_logprintf("[FLIP] %s\n", msg);
            SendStatusLog(std::string("[INFO] ") + msg);
            RestartDebuggee();
        }
        else
        {
            char msg[256]{};
            std::snprintf(msg, sizeof(msg),
                "Flip next-run armed: %u/%u armed (skipped=%u, failed=%u), force->%s. Resume target in x64dbg.",
                res.armedCount, count, res.skippedCount, res.failedCount, forceTargetA ? "A" : "B");
            _plugin_logprintf("[FLIP] %s\n", msg);
            SendStatusLog(std::string("[INFO] ") + msg);
        }

        return res;
    }

    bool FlipRunController::Stop(const char* reason)
    {
        if (!m_active.load(std::memory_order_acquire))
            return false;

        m_stopRequested.store(true, std::memory_order_release);
        std::lock_guard lock(m_mutex);
        if (!m_active.load(std::memory_order_acquire))
            return false;

        char summary[192]{};
        std::snprintf(summary, sizeof(summary), "%s (%zu/%zu flip(s) triggered).",
            reason ? reason : "FlipRun stopped",
            m_totalHitEntries, m_entries.size());
        FinishSessionLocked(summary);
        return true;
    }

    void FlipRunController::OnSystemBreakpoint()
    {
        if (!m_active.load(std::memory_order_acquire))
            return;
        EnqueueEvent(WorkerEvent{ EventType::SystemBp, 0 });
    }

    void FlipRunController::OnLoadDll()
    {
        if (!m_active.load(std::memory_order_acquire))
            return;
        std::lock_guard lock(m_mutex);
        if (!m_active.load(std::memory_order_acquire))
            return;
        TryArmCurrentTargetsLocked();
    }

    bool FlipRunController::OnBreakpoint(duint addr)
    {
        if (!m_active.load(std::memory_order_acquire) || addr == 0)
            return false;

        EventType evType = EventType::BpHit;
        bool mine = false;
        {
            std::lock_guard lock(m_mutex);
            if (!m_active.load(std::memory_order_acquire))
                return false;

            if (m_sweep && m_tempEndBpAddr != 0 && addr == m_tempEndBpAddr)
            {
                evType = EventType::EndBpHit;
                mine = true;
            }
            else if (m_ownedBps.count(addr) > 0)
            {
                evType = EventType::BpHit;
                mine = true;
            }
        }

        if (!mine)
            return false;

        EnqueueEvent(WorkerEvent{ evType, addr });
        return true;
    }

    void FlipRunController::OnExitProcess()
    {
        if (!m_active.load(std::memory_order_acquire))
            return;
        EnqueueEvent(WorkerEvent{ EventType::ProcessExited, 0 });
    }

    void FlipRunController::OnStopDebug()
    {
        if (!m_active.load(std::memory_order_acquire))
            return;
        std::lock_guard lock(m_mutex);
        if (!m_active.load(std::memory_order_acquire))
            return;
        if (m_sweep && m_expectingRestart)
            return;
        char summary[160]{};
        std::snprintf(summary, sizeof(summary), "Debug stopped (%zu/%zu flip(s) triggered).",
            m_totalHitEntries, m_entries.size());
        FinishSessionLocked(summary);
    }

    void FlipRunController::WorkerThreadProc()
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
                ev = m_eventQueue.front();
                m_eventQueue.pop_front();
            }

            if (!m_active.load(std::memory_order_acquire) || m_stopRequested.load(std::memory_order_acquire))
                continue;

            switch (ev.type)
            {
                case EventType::SystemBp:
                {
                    if (!WaitUntilPaused(5000))
                        break;
                    Sleep(20);
                    if (!m_active.load(std::memory_order_acquire) || m_stopRequested.load(std::memory_order_acquire))
                        break;
                    bool shouldRun = false;
                    {
                        std::lock_guard lock(m_mutex);
                        if (m_active.load(std::memory_order_acquire) && m_sweep)
                        {
                            m_expectingRestart = false;
                            TryArmCurrentTargetsLocked();
                            shouldRun = true;
                        }
                    }
                    if (shouldRun)
                        DbgCmdExec("run");
                    break;
                }

                case EventType::BpHit:
                {
                    if (!WaitUntilPaused(3000))
                        break;
                    Sleep(10);
                    if (!m_active.load(std::memory_order_acquire) || m_stopRequested.load(std::memory_order_acquire))
                        break;

                    std::string logMsg;
                    bool allDone = false;
                    {
                        std::lock_guard lock(m_mutex);
                        if (!m_active.load(std::memory_order_acquire))
                            break;

                        m_moduleCache.Refresh();
                        m_ownedBps.erase(ev.addr);
                        if ((DbgGetBpxTypeAt(ev.addr) & bp_normal) != 0)
                            Script::Debug::DeleteBreakpoint(ev.addr);

                        size_t matchedIdx = m_entries.size();
                        if (m_sweep)
                        {
                            if (m_currentIndex < m_entries.size())
                            {
                                const auto& cur = m_entries[m_currentIndex];
                                if (!cur.hit && ResolveModRva(cur.srcMod, cur.srcRva) == ev.addr)
                                    matchedIdx = m_currentIndex;
                            }
                        }
                        else
                        {
                            for (size_t i = 0; i < m_entries.size(); ++i)
                            {
                                if (!m_entries[i].hit && ResolveModRva(m_entries[i].srcMod, m_entries[i].srcRva) == ev.addr)
                                {
                                    matchedIdx = i;
                                    break;
                                }
                            }
                        }

                        if (matchedIdx < m_entries.size())
                        {
                            FlipEntry& e = m_entries[matchedIdx];
                            duint dstVa = ResolveModRva(e.dstMod, e.dstRva);
                            char buf[256]{};
                            if (dstVa != 0)
                            {
                                Script::Register::Set(Script::Register::RIP, dstVa);
                                e.hit = true;
                                e.hitCount++;
                                m_totalHitEntries++;
                                if (m_sweep)
                                {
                                    std::snprintf(buf, sizeof(buf),
                                        "Sweep %zu/%zu HIT: %s+0x%X -> %s+0x%X (RIP=0x%llX)",
                                        m_currentIndex + 1, m_entries.size(),
                                        e.srcMod.c_str(), e.srcRva,
                                        e.dstMod.c_str(), e.dstRva,
                                        static_cast<unsigned long long>(dstVa));
                                }
                                else
                                {
                                    std::snprintf(buf, sizeof(buf),
                                        "Flipped %zu/%zu: %s+0x%X -> %s+0x%X (RIP=0x%llX)",
                                        m_totalHitEntries, m_entries.size(),
                                        e.srcMod.c_str(), e.srcRva,
                                        e.dstMod.c_str(), e.dstRva,
                                        static_cast<unsigned long long>(dstVa));
                                }
                            }
                            else
                            {
                                std::snprintf(buf, sizeof(buf),
                                    "[WARN] Flip target module not loaded for %s+0x%X -> %s+0x%X; continuing unchanged.",
                                    e.srcMod.c_str(), e.srcRva, e.dstMod.c_str(), e.dstRva);
                            }
                            logMsg = buf;
                        }

                        if (!m_sweep && m_totalHitEntries >= m_entries.size())
                        {
                            allDone = true;
                            char sum[160]{};
                            std::snprintf(sum, sizeof(sum),
                                "Next-run complete: %zu/%zu flip(s) triggered.",
                                m_totalHitEntries, m_entries.size());
                            if (!logMsg.empty())
                            {
                                _plugin_logprintf("[FLIP] %s\n", logMsg.c_str());
                                SendStatusLog("[INFO] " + logMsg);
                                logMsg.clear();
                            }
                            FinishSessionLocked(sum);
                        }
                    }

                    if (!logMsg.empty())
                    {
                        _plugin_logprintf("[FLIP] %s\n", logMsg.c_str());
                        SendStatusLog("[INFO] " + logMsg);
                    }

                    if (DbgIsDebugging())
                        DbgCmdExec("run");
                    (void)allDone;
                    break;
                }

                case EventType::EndBpHit:
                case EventType::ProcessExited:
                {
                    if (ev.type == EventType::EndBpHit && !WaitUntilPaused(3000))
                        break;

                    bool needRestart = false;
                    std::string stepMsg;
                    {
                        std::lock_guard lock(m_mutex);
                        if (!m_active.load(std::memory_order_acquire))
                            break;

                        if (!m_sweep)
                        {
                            char sum[160]{};
                            std::snprintf(sum, sizeof(sum),
                                "Next-run complete: %zu/%zu flip(s) triggered.",
                                m_totalHitEntries, m_entries.size());
                            FinishSessionLocked(sum);
                            break;
                        }

                        ClearTempBpsLocked();
                        if (m_currentIndex < m_entries.size())
                        {
                            const auto& e = m_entries[m_currentIndex];
                            char buf[256]{};
                            std::snprintf(buf, sizeof(buf),
                                "Sweep %zu/%zu %s (%s): %s+0x%X -> %s+0x%X",
                                m_currentIndex + 1, m_entries.size(),
                                ev.type == EventType::EndBpHit ? "reached <<FSEND>>" : "exited",
                                e.hit ? "FLIPPED" : "NOT HIT",
                                e.srcMod.c_str(), e.srcRva,
                                e.dstMod.c_str(), e.dstRva);
                            stepMsg = buf;
                        }

                        m_currentIndex++;
                        if (m_currentIndex < m_entries.size())
                        {
                            m_expectingRestart = true;
                            needRestart = true;
                        }
                        else
                        {
                            if (!stepMsg.empty())
                            {
                                _plugin_logprintf("[FLIP] %s\n", stepMsg.c_str());
                                SendStatusLog("[INFO] " + stepMsg);
                                stepMsg.clear();
                            }
                            char sum[160]{};
                            std::snprintf(sum, sizeof(sum),
                                "Flip sweep complete: %zu/%zu flip(s) hit.",
                                m_totalHitEntries, m_entries.size());
                            FinishSessionLocked(sum);
                        }
                    }

                    if (!stepMsg.empty())
                    {
                        _plugin_logprintf("[FLIP] %s\n", stepMsg.c_str());
                        SendStatusLog("[INFO] " + stepMsg);
                    }
                    if (needRestart)
                        RestartDebuggee();
                    break;
                }
            }
        }
    }
}
