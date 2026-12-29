#pragma once

#include "_plugins.h"
#include "ModuleCache.h"
#include "PipeClient.h"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

namespace tvbridge
{
    struct FlipEntry
    {
        std::string srcMod;
        uint32_t srcRva = 0;
        std::string dstMod;
        uint32_t dstRva = 0;
        bool hit = false;
        uint32_t hitCount = 0;
    };

    struct FlipStartSummary
    {
        bool accepted = false;
        uint32_t armedCount = 0;
        uint32_t skippedCount = 0;
        uint32_t failedCount = 0;
    };

    /// <summary>
    /// Executes one-shot conditional-jump RIP redirections ("flip tests") in x64dbg:
    ///   - Next-Run mode (sweep=false): arms all entries once in the current/next run.
    ///   - Sweep mode (sweep=true): auto-restarts target via `init`, flipping 1 entry per run.
    /// Runs all debugger control commands asynchronously on a dedicated worker thread so
    /// CB_BREAKPOINT / CB_SYSTEMBREAKPOINT never invoke Run() or init() synchronously.
    /// </summary>
    class FlipRunController
    {
    public:
        FlipRunController(ModuleCache& moduleCache, PipeClient& pipeClient);
        ~FlipRunController();

        bool IsActive() const { return m_active.load(std::memory_order_acquire); }

        FlipStartSummary Start(std::vector<FlipEntry> entries, bool sweep, bool forceTargetA);
        bool Stop(const char* reason = "Stopped by user");

        void OnSystemBreakpoint();
        void OnLoadDll();
        bool OnBreakpoint(duint addr);
        void OnExitProcess();
        void OnStopDebug();

    private:
        enum class EventType
        {
            SystemBp,
            BpHit,
            EndBpHit,
            ProcessExited
        };

        struct WorkerEvent
        {
            EventType type = EventType::SystemBp;
            duint addr = 0;
        };

        void EnsureWorkerStarted();
        void EnqueueEvent(WorkerEvent&& ev);
        void WorkerThreadProc();
        bool WaitUntilPaused(uint32_t timeoutMs);

        duint ResolveModRva(const std::string& modName, uint32_t rva);
        void SendStatusLog(const std::string& text);
        bool FindEndMarkerLocked();
        void ClearTempBpsLocked();
        bool ArmTempBpLocked(duint addr, bool singleShot);
        uint32_t TryArmCurrentTargetsLocked(uint32_t* outSkipped = nullptr, uint32_t* outFailed = nullptr);
        void RestartDebuggee();
        void FinishSessionLocked(const std::string& summary);

        ModuleCache& m_moduleCache;
        PipeClient& m_pipeClient;

        std::atomic<bool> m_active{ false };
        std::atomic<bool> m_shutdown{ false };
        std::atomic<bool> m_stopRequested{ false };

        std::mutex m_mutex;
        bool m_sweep = false;
        bool m_forceTargetA = false;
        bool m_expectingRestart = false;
        std::string m_targetPath;
        bool m_hasEndMarker = false;
        std::string m_endMod;
        uint32_t m_endRva = 0;
        duint m_tempEndBpAddr = 0;
        size_t m_currentIndex = 0;
        size_t m_totalHitEntries = 0;
        std::vector<FlipEntry> m_entries;
        std::unordered_set<duint> m_ownedBps;

        std::mutex m_queueMutex;
        std::condition_variable m_queueCv;
        std::deque<WorkerEvent> m_eventQueue;
        std::thread m_workerThread;
    };
}
