#pragma once

#include "BridgeProtocol.h"
#include "IptHelpers.h"
#include "ModuleCache.h"
#include "PipeClient.h"
#include "_plugins.h"

#include <atomic>
#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

struct pt_asid;

namespace tvbridge
{
    struct IptSampleResult
    {
        bool wrapped = false;
        std::vector<std::pair<uint64_t, uint64_t>> uniqueEdges;
        std::vector<uint32_t> hitCounts;
        std::unordered_map<uint64_t, std::vector<uint8_t>> branchOpcodes;
        std::vector<CachedModule> modules;
        std::string stopReason;
    };

    struct IptTraceConfig
    {
        uint64_t stopAddress = 0;
        bool skipSystemDlls = true;
        uint8_t topaPagesPow2 = kIptDefaultAutoMaxPow2; // 32 MB ceiling for Auto (budget-scaled across threads)
        bool autoScaleBuffer = true;
        IptIpFilterMode ipFilterMode = IptIpFilterMode::AutoUserModules;
        bool sampleMode = false; // If true, skips streaming TraceStart/BranchBatch and invokes onSampleDone
        std::function<void(IptSampleResult&&)> onSampleDone;
    };

    class IptTracer
    {
    public:
        IptTracer(ModuleCache& moduleCache, PipeClient& pipeClient);
        ~IptTracer();

        IptTracer(const IptTracer&) = delete;
        IptTracer& operator=(const IptTracer&) = delete;

        bool StartTrace(const IptTraceConfig& config);
        void RequestStopFromUser();
        void OnExternalPauseOrStop(const char* reason);
        void OnBreakpoint(duint addr);

        bool IsTracing() const { return m_tracing.load(std::memory_order_acquire); }
        bool IsDecoding() const { return m_decoding.load(std::memory_order_acquire); }
        uint64_t CurrentEdgeCount() const { return m_edgeCount.load(std::memory_order_acquire); }

    private:
        struct SnapshotSegment
        {
            uint64_t baseAddress = 0;
            std::vector<uint8_t> bytes;
        };

        struct MemorySnapshot
        {
            std::vector<SnapshotSegment> segments; // sorted by baseAddress
            size_t totalBytes = 0;
        };

        struct DecodeJob
        {
            uint32_t sessionId = 0;
            uint32_t targetPid = 0;
            uint32_t targetTid = 0;
            uint64_t startRip = 0;
            uint64_t traceStartTick = 0;
            bool skipSystemDlls = true;
            bool sampleMode = false;
            bool wrapped = false;
            std::function<void(IptSampleResult&&)> onSampleDone;
            std::string stopReason;
            std::vector<uint8_t> ptBytes;
            MemorySnapshot snapshot;
            std::vector<CachedModule> modules; // sorted by base
        };

        struct ReadCallbackCtx
        {
            const MemorySnapshot* snapshot = nullptr;
            const std::vector<CachedModule>* modules = nullptr;
            bool skipSystemDlls = true;
            HANDLE hProcFallback = nullptr;
            std::unordered_map<uint64_t, std::array<uint8_t, 4096>> fallbackCache;
            std::unordered_map<uint64_t, bool> fallbackFailed;
            std::vector<uint64_t> pendingFallbackPages; // pages to stream to TraceViewer before next BranchBatch
        };

        static int ReadImageMemoryCallback(uint8_t* buffer, size_t size,
            const ::pt_asid* asid, uint64_t ip, void* context);

        void StopAndCollect(const char* reason);
        void DecodeWorkerProc(std::unique_ptr<DecodeJob> job);
        void SendStatusLog(const std::string& text);
        void StreamModuleSnapshot(uint32_t sessionId, const MemorySnapshot& snap);
        void CleanupActiveHandles();

        static constexpr size_t kBranchBatchMaxEdges = 8192;
        static constexpr size_t kSnapshotChunkBytes = 2 * 1024 * 1024; // 2 MB (< 32 MB pipe limit)
        static constexpr size_t kMaxTotalSnapshotBytes = 256ull * 1024 * 1024;

        ModuleCache& m_moduleCache;
        PipeClient& m_pipeClient;

        std::mutex m_mutex;
        std::atomic<bool> m_tracing{ false };
        std::atomic<bool> m_decoding{ false };
        std::atomic<bool> m_userStopRequested{ false };
        std::atomic<bool> m_shutdown{ false };
        std::atomic<uint32_t> m_sessionId{ 0 };
        std::atomic<uint64_t> m_edgeCount{ 0 };

        HANDLE m_hIpt = INVALID_HANDLE_VALUE;
        HANDLE m_hProc = nullptr;
        bool m_ownsProcHandle = false;
        HANDLE m_hThread = nullptr;
        bool m_ownsThreadHandle = false;

        uint16_t m_iptTraceVersion = 0;
        uint32_t m_activeSessionId = 0;
        uint32_t m_targetPid = 0;
        uint32_t m_targetTid = 0;
        uint64_t m_startRip = 0;
        uint64_t m_stopAddress = 0;
        bool m_skipSystemDlls = true;
        IptIpFilterMode m_ipFilterMode = IptIpFilterMode::AutoUserModules;
        bool m_hwFilterActive = false;
        std::vector<IptFilterRange> m_activeFilterRanges;
        bool m_sampleMode = false;
        bool m_lastWrapped = false;
        std::function<void(IptSampleResult&&)> m_onSampleDone;
        duint m_tempStopBpAddr = 0;
        uint64_t m_traceStartTick = 0;
        MemorySnapshot m_activeSnapshot;
        std::vector<CachedModule> m_activeModules;

        std::thread m_decodeThread;
    };
}
