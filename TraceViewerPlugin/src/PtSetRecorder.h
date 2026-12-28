#pragma once

#include "FridaStalkerTracer.h"
#include "IptTracer.h"
#include "ModuleCache.h"
#include "PipeClient.h"
#include "_plugins.h"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace tvbridge
{
    class PtSetRecorder
    {
    public:
        PtSetRecorder(IptTracer& iptTracer, FridaStalkerTracer& stalkerTracer, ModuleCache& moduleCache, PipeClient& pipeClient);
        ~PtSetRecorder();

        PtSetRecorder(const PtSetRecorder&) = delete;
        PtSetRecorder& operator=(const PtSetRecorder&) = delete;

        bool StartSession(uint32_t countPerGroup,
            uint8_t topaPow2, bool autoScale, bool skipSystemDlls);
        bool StartStalkerSession(uint32_t countPerGroup,
            FridaStalkerMode mode, bool skipSystemDlls);
        void Cancel(const char* reason = "Cancelled by user");

        bool IsActive() const { return m_active.load(std::memory_order_acquire); }

        void OnSystemBreakpoint();
        void OnLoadDll();
        bool OnBreakpoint(duint addr); // returns true if consumed by PtSetRecorder

    private:
        enum class SetBackend : uint8_t { IntelPt = 0, FridaStalker = 1 };
        enum class Phase { Idle, GroupA, GroupB };

        enum class EventType
        {
            SystemBp,
            NonStartBp,
            StartBpHit,
            SampleDone,
            Cancel,
        };

        struct WorkerEvent
        {
            EventType type = EventType::Cancel;
            IptSampleResult sample;
            std::string reason;
        };

        struct NormalizedEdge
        {
            uint16_t srcModIdx = 0xFFFF;
            uint32_t srcRva = 0;
            uint16_t dstModIdx = 0xFFFF;
            uint32_t dstRva = 0;
            uint32_t hitCount = 0;
        };

        struct SampleRecord
        {
            uint8_t group = 0; // 0 = A, 1 = B
            bool wrapped = false;
            uint32_t sampleIndex = 0;
            std::vector<NormalizedEdge> edges;
        };

        struct SavedBp
        {
            BPXTYPE type = bp_normal;
            std::string mod;
            uint32_t rva = 0;
            bool hasMod = false;
            duint fallbackAddr = 0;
        };

        struct OpcodeKeyHash
        {
            size_t operator()(uint64_t k) const noexcept { return std::hash<uint64_t>{}(k); }
        };

        void EnsureWorkerStarted();
        void EnqueueEvent(WorkerEvent&& ev);
        void WorkerThreadProc();
        bool WaitUntilPaused(uint32_t timeoutMs);

        uint16_t InternModuleLocked(const std::string& rawName);
        bool NormalizeAddressLocked(const std::vector<CachedModule>& mods, uint64_t addr,
            uint16_t& outModIdx, uint32_t& outRva);
        duint ResolveModRva(const std::string& modName, uint32_t rva);
        bool FindCommentMarkersLocked();
        void SaveAndDisableAllBreakpointsLocked();
        void RestoreSavedBreakpointsLocked();
        void TryArmStartBreakpoint();
        void RestartDebuggee();
        void LaunchSampleOnCurrentPause(duint stopAddr);
        void HandleSampleDone(IptSampleResult&& res);
        bool SavePtSetFileLocked(const std::string& path) const;
        std::string BuildOutputPathLocked() const;
        void FinishSessionLocked(bool saveFile, const char* msg);
        void CleanupTempStartBp();
        void SendPtSetProgress(bool active, uint8_t group, uint32_t current, uint32_t total);

        const char* StartMarker() const { return (m_backend == SetBackend::FridaStalker) ? "<<FSSTART>>" : "<<PTSTART>>"; }
        const char* EndMarker() const { return (m_backend == SetBackend::FridaStalker) ? "<<FSEND>>" : "<<PTEND>>"; }
        const char* LogTag() const { return (m_backend == SetBackend::FridaStalker) ? "[FSSET]" : "[PTSET]"; }
        const char* SetLabel() const { return (m_backend == SetBackend::FridaStalker) ? "FS-Set" : "PT-Set"; }
        const char* BackendName() const { return (m_backend == SetBackend::FridaStalker) ? "Frida Stalker" : "Intel PT"; }

        IptTracer& m_iptTracer;
        FridaStalkerTracer& m_stalkerTracer;
        ModuleCache& m_moduleCache;
        PipeClient& m_pipeClient;

        std::mutex m_mutex;
        std::atomic<bool> m_active{ false };
        std::atomic<bool> m_shutdown{ false };
        std::atomic<bool> m_cancelRequested{ false };
        SetBackend m_backend = SetBackend::IntelPt;
        Phase m_phase = Phase::Idle;

        uint32_t m_targetCount = 10;
        uint32_t m_groupCount = 0;
        uint8_t m_topaPow2 = 10;
        bool m_autoScale = true;
        bool m_skipSystemDlls = true;
        FridaStalkerMode m_stalkerMode = FridaStalkerMode::Compile;

        std::string m_targetName;
        std::string m_targetPath;
        std::string m_startMod;
        uint32_t m_startRva = 0;
        std::string m_stopMod;
        uint32_t m_stopRva = 0;

        bool m_waitingForStartBp = false;
        bool m_needArmStartBp = false;
        duint m_tempStartBpAddr = 0;
        std::vector<SavedBp> m_savedBps;

        std::vector<std::string> m_modules;
        std::unordered_map<std::string, uint16_t> m_moduleToIdx;
        std::vector<SampleRecord> m_samples;
        // Key = (uint64_t(modIdx) << 32) | rva
        std::unordered_map<uint64_t, std::vector<uint8_t>, OpcodeKeyHash> m_opcodes;

        std::mutex m_queueMutex;
        std::condition_variable m_queueCv;
        std::deque<WorkerEvent> m_eventQueue;
        std::thread m_workerThread;
    };
}
