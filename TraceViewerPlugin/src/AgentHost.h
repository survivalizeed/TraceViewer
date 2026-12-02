#pragma once

#include "AgentShared.h"
#include "BridgeProtocol.h"
#include "ModuleCache.h"
#include "PipeClient.h"
#include "_plugins.h"
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace tvbridge
{
    struct AgentTraceConfig
    {
        uint32_t maxSteps = 0; // 0 = Unlimited
        uint64_t stopAddress = 0;
        bool skipSystemDlls = true;
        bool skipNonMainModule = false;
        bool captureXmm = false;
        bool captureApiStrings = true;
    };

    class AgentHost
    {
    public:
        AgentHost(ModuleCache& moduleCache, PipeClient& pipeClient);
        ~AgentHost();

        AgentHost(const AgentHost&) = delete;
        AgentHost& operator=(const AgentHost&) = delete;

        bool StartTrace(const AgentTraceConfig& config);
        void RequestStop();
        void RequestStopFromUser();
        void LogDetailedStatus();
        void DumpProcessThreadsSummary();
        void OnDebugEvent(const PLUG_CB_DEBUGEVENT* info);
        bool IsTracing() const { return m_tracing.load(std::memory_order_acquire); }
        bool IsAgentRunning() const { return m_agentActive.load(std::memory_order_acquire); }
        uint32_t CurrentStepCount() const { return m_streamedRows.load(std::memory_order_acquire); }

        void ForceStopOnDebugEnd(const char* reason);

    private:
        bool EnsureRemoteAgentLoaded(
            HANDLE hProc,
            HANDLE hThread,
            DWORD pid,
            std::wstring& outDllPath,
            const CONTEXT& origCtx,
            const tvagent::AgentCpuState& origCpu,
            duint& outRemoteBase);
        bool InjectAgentViaBootstrapStub(
            HANDLE hProc,
            HANDLE hThread,
            const std::wstring& dllPath,
            const CONTEXT& origCtx,
            const tvagent::AgentCpuState& origCpu,
            duint& outRemoteBase);
        bool ResolveAgentRvas(const std::wstring& dllPath);
        void StartDrainerAndRun();
        void DrainerThreadProc();
        void EmitTraceBatchFrame(std::vector<uint8_t>& batchBuf, uint32_t rowCount, uint32_t sessionId);
        std::string ResolveApiName(HANDLE hProc, duint target);
        std::string FormatApiCallText(HANDLE hProc, const tvagent::RecApiCall& ac);
        std::string FormatArgWithOptionalString(HANDLE hProc, uint64_t val) const;
        void FinishAgentTrace(bool fromCallback, const char* fallbackReason);
        void RestoreUiAndLog();
        void ResetLastDebugEvent();
        bool HasEnabledUserBreakpointAt(duint addr) const;
        bool ShouldPassLastException(DWORD curTid, duint curRip) const;

        ModuleCache& m_moduleCache;
        PipeClient& m_pipeClient;

        std::atomic<bool> m_tracing{ false };
        std::atomic<bool> m_agentActive{ false };
        std::atomic<bool> m_inNativeHandoff{ false };
        std::atomic<bool> m_stopDrainer{ false };
        std::atomic<bool> m_agentDoneSignaled{ false };
        std::atomic<uint32_t> m_sessionId{ 0 };
        std::atomic<uint32_t> m_streamedRows{ 0 };
        std::atomic<uint64_t> m_nativeHandoffTarget{ 0 };
        std::atomic<DWORD> m_lastEventCode{ 0 };
        std::atomic<DWORD> m_lastEventTid{ 0 };
        std::atomic<DWORD> m_lastExcCode{ 0 };
        std::atomic<DWORD> m_lastExcFirstChance{ 0 };
        std::atomic<uint64_t> m_lastExcAddr{ 0 };
        std::atomic<uint32_t> m_unrelatedEventCount{ 0 };
        std::atomic<uint32_t> m_handoffCount{ 0 };

        std::mutex m_startMutex;
        std::mutex m_finishMutex;
        std::thread m_launchThread;
        std::thread m_drainerThread;

        AgentTraceConfig m_config{};
        HANDLE m_hProc = nullptr;
        HANDLE m_hThread = nullptr;
        DWORD m_traceThreadId = 0;
        HANDLE m_hShm = nullptr;
        tvagent::AgentSharedHeader* m_hdr = nullptr;
        uint8_t* m_ring = nullptr;

        uintptr_t m_rvaEntry = 0;
        uintptr_t m_rvaDoneTrap = 0;
        duint m_remoteBase = 0;
        duint m_remoteDoneTrap = 0;

        duint m_disabledStartBpAddr = 0;
        uint64_t m_traceStartTick = 0;
        bool m_guiDisabledByUs = false;
        bool m_logDisabledByUs = false;
        DWORD m_loadedPid = 0;
        duint m_loadedRemoteBase = 0;
        CONTEXT m_origCtx{};

        struct RemoteExportEntry
        {
            uint64_t addr = 0;
            std::string name;
        };

        const std::vector<RemoteExportEntry>& EnsureModuleExportsLoaded(HANDLE hProc, duint modBase, duint modEnd);

        std::mutex m_symbolCacheMutex;
        std::unordered_map<duint, std::string> m_apiSymbolCache;
        std::unordered_map<duint, std::vector<RemoteExportEntry>> m_moduleExportCache;
    };
}
