#pragma once

#include "BridgeProtocol.h"
#include "ModuleCache.h"
#include "PipeClient.h"
#include "StalkerProtocol.h"
#include "_plugins.h"

#include <Windows.h>
#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace tvbridge
{
    struct BranchSampleResult
    {
        bool wrapped = false;
        std::vector<std::pair<uint64_t, uint64_t>> uniqueEdges;
        std::vector<uint32_t> hitCounts;
        std::unordered_map<uint64_t, std::vector<uint8_t>> branchOpcodes;
        std::vector<CachedModule> modules;
        std::string stopReason;
    };

    struct FridaStalkerConfig
    {
        uint64_t stopAddress = 0;
        bool skipSystemDlls = true;
        bool sampleMode = false; // If true, skips TraceStart/BranchBatch streaming and invokes onSampleDone
        bool aggregateEdges = false; // In-process CModule (src, dst) -> hitCount aggregation (auto-enabled in sampleMode)
        bool manageBreakpoints = true; // Temporarily disables x64dbg BPs and converts them to Stalker stop triggers
        std::function<void(BranchSampleResult&&)> onSampleDone;
    };

    class FridaStalkerTracer
    {
    public:
        FridaStalkerTracer(ModuleCache& moduleCache, PipeClient& pipeClient);
        ~FridaStalkerTracer();

        FridaStalkerTracer(const FridaStalkerTracer&) = delete;
        FridaStalkerTracer& operator=(const FridaStalkerTracer&) = delete;

        bool StartTrace(const FridaStalkerConfig& config);
        void RequestStopFromUser();
        void OnExternalPauseOrStop(const char* reason);
        void OnBreakpoint(duint addr);

        bool IsTracing() const { return m_tracing.load(std::memory_order_acquire); }
        bool IsFinalizing() const { return m_finalizing.load(std::memory_order_acquire); }
        uint64_t CurrentEdgeCount() const { return m_edgeCount.load(std::memory_order_acquire); }

    private:
        struct SnapshotSegment
        {
            uint64_t baseAddress = 0;
            std::vector<uint8_t> bytes;
        };

        struct MemorySnapshot
        {
            std::vector<SnapshotSegment> segments;
            size_t totalBytes = 0;
        };

        struct SpanKeyHash
        {
            size_t operator()(const std::pair<uint64_t, uint64_t>& k) const noexcept
            {
                return std::hash<uint64_t>{}(k.first) ^ (std::hash<uint64_t>{}(k.second) * 0x9E3779B97F4A7C15ULL);
            }
        };

        struct SavedBp
        {
            BPXTYPE type = bp_normal;
            std::string mod;
            uint32_t rva = 0;
            bool hasMod = false;
            bool singleShot = false;
            duint fallbackAddr = 0;
        };

        struct SessionState
        {
            uint32_t sessionId = 0;
            uint32_t targetPid = 0;
            uint32_t targetTid = 0;
            uint64_t startRip = 0;
            uint64_t stopAddress = 0;
            uint64_t traceStartTick = 0;
            bool skipSystemDlls = true;
            bool sampleMode = false;
            bool aggregateEdges = false;
            std::function<void(BranchSampleResult&&)> onSampleDone;
            std::vector<SavedBp> savedBps;
            std::vector<uint64_t> stopAddresses;
            uint64_t tempStopHwBpAddr = 0;

            HANDLE hDataPipe = INVALID_HANDLE_VALUE; // Host -> Plugin (inbound)
            HANDLE hCtlPipe = INVALID_HANDLE_VALUE;  // Plugin -> Host (outbound)
            HANDLE hHostProc = nullptr;
            HANDLE hTargetProc = nullptr;
            bool ownsTargetProc = false;
            HANDLE hTargetThread = nullptr;
            bool ownsTargetThread = false;
            std::atomic<bool> threadSuspendedByUs{ false };
            std::atomic<bool> hostReady{ false };
            std::atomic<bool> stopSent{ false };
            std::atomic<bool> dr0StopResumeForFlush{ false };
            std::mutex pipeWriteMutex;

            MemorySnapshot snapshot;
            std::vector<CachedModule> modules;
            std::unordered_map<uint64_t, std::array<uint8_t, 4096>> fallbackCache;
            std::unordered_map<uint64_t, bool> fallbackFailed;
            std::vector<uint64_t> pendingFallbackPages;
            std::unordered_map<std::pair<uint64_t, uint64_t>, uint64_t, SpanKeyHash> blockLastIpCache;

            bool hasPrevBlock = false;
            uint64_t prevLastIp = 0;
            uint64_t totalEdges = 0;
            uint64_t rawBlockEvents = 0;
            std::unordered_map<std::pair<uint64_t, uint64_t>, uint32_t, SpanKeyHash> sampleEdgeCounts;
            std::unordered_map<uint64_t, std::vector<uint8_t>> sampleOpcodes;
        };

        void WorkerThreadProc(std::shared_ptr<SessionState> st);
        void StreamModuleSnapshot(uint32_t sessionId, const MemorySnapshot& snap);
        void SendStatusLog(const std::string& text);
        bool SendHostStop(SessionState& st);
        void ResumeTargetThreadIfSuspended(SessionState& st);
        void SaveAndDisableBreakpoints(SessionState& st, const std::vector<CachedModule>& mods, uint64_t startRip, uint64_t explicitStopAddr);
        void RestoreSavedBreakpoints(SessionState& st);
        void CleanupSessionHandles(SessionState& st);
        size_t ReadMemoryCached(SessionState& st, uint64_t ip, uint8_t* dst, size_t maxLen);
        uint64_t FindLastInstructionIp(SessionState& st, uint64_t startIp, uint64_t endIp);
        bool IsSystemAddr(const std::vector<CachedModule>& mods, uint64_t addr) const;
        bool FindModuleRange(const std::vector<CachedModule>& mods, uint64_t addr, uint64_t& outBase, uint64_t& outEnd) const;

        static std::wstring FindHostExePath();

        static constexpr size_t kBranchBatchMaxEdges = 8192;
        static constexpr size_t kSnapshotChunkBytes = 2 * 1024 * 1024;
        static constexpr size_t kMaxTotalSnapshotBytes = 256ull * 1024 * 1024;

        ModuleCache& m_moduleCache;
        PipeClient& m_pipeClient;

        std::mutex m_mutex;
        std::atomic<bool> m_tracing{ false };
        std::atomic<bool> m_finalizing{ false };
        std::atomic<bool> m_shutdown{ false };
        std::atomic<uint32_t> m_sessionId{ 0 };
        std::atomic<uint64_t> m_edgeCount{ 0 };
        std::atomic<bool> m_userStopRequested{ false };
        std::string m_overrideStopReason;

        std::shared_ptr<SessionState> m_activeSession;
        std::thread m_workerThread;
    };
}
