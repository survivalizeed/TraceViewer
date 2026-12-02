#pragma once

#include "BridgeProtocol.h"
#include "CodePageCache.h"
#include "ModuleCache.h"
#include "PipeClient.h"
#include "X64Decoder.h"
#include "_plugins.h"
#include <array>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace tvbridge
{
    struct TraceStartConfig
    {
        uint32_t maxSteps = 0; // 0 = Unlimited
        uint64_t stopAddress = 0;
        bool skipSystemDlls = true;
        bool skipNonMainModule = false;
        bool captureXmm = false;
        bool captureApiStrings = true;
    };

    class FastTracer
    {
    public:
        FastTracer(ModuleCache& moduleCache, PipeClient& pipeClient);
        ~FastTracer();

        FastTracer(const FastTracer&) = delete;
        FastTracer& operator=(const FastTracer&) = delete;

        bool StartTrace(const TraceStartConfig& config);
        void RequestStop();
        void RequestStopFromUser();
        void OnModulesChanged();
        bool IsTracing() const { return m_tracing.load(std::memory_order_acquire); }
        bool IsTitanActive() const { return m_titanActive.load(std::memory_order_acquire); }
        uint32_t CurrentStepCount() const { return m_rowCount.load(std::memory_order_acquire); }

        void OnTraceExecute(PLUG_CB_TRACEEXECUTE* info);
        void OnExternalPauseOrStop(const char* reason);

    private:
        struct CachedInstr
        {
            uint64_t opSig = 0;
            uint8_t opcodes[16]{};
            tvagent::DecodedX64 dec{};
            duint directTarget = 0;
            bool isCall = false;
            bool isBranch = false;
            bool isRepString = false;
            bool useSlowFallback = false;
            uint8_t fallbackMemSize = 8;
        };

        struct L1InstrEntry
        {
            duint cip = 0;
            const CachedInstr* ptr = nullptr;
        };

        struct FastModRange
        {
            duint base = 0;
            duint end = 0;
            bool isSystem = false;
        };

        void TraceWorkerProc(TraceStartConfig config);
        bool RecordAndCheckStep(duint cip, bool fromTraceCallback, bool& outShouldStopStepLoop, bool isFirstStep = false, const CONTEXT* preFetchedCtx = nullptr);
        const CachedInstr& GetOrDecodeInstr(HANDLE hProc, duint cip);
        uint64_t EvalMemAddress(const tvagent::DecodedX64& dec, const CONTEXT& ctx, duint cip) const;
        void RefreshFastSnapshots();
        bool ShouldSkipFast(duint addr);
        bool IsUserBpFast(duint addr) const;
        bool PageHasUserBp(duint pageBase) const;
        void AppendApiReturnToLastRow(uint64_t raxVal);
        void InvalidateCodeAndL1(duint addr);
        std::string ResolveApiName(duint target);
        std::string FormatApiCallComment(HANDLE hProc, duint target, const CONTEXT& ctx, bool postEntry);
        std::string FormatArgWithOptionalString(HANDLE hProc, uint64_t val) const;

        void BeginBatchBuffer();
        void ResolvePendingMemWrite(HANDLE hProc);
        void FlushBatch();
        void SendAnnotation(uint32_t rowId, bool appendMode, const std::string& text);
        void FinishTraceCommon(const char* reason);

        // Static TitanEngine / GleeBug callbacks (must be global/static cdecl with no args)
        static FastTracer* s_activeInstance;
        static void TitanStepCallback();
        static void TitanApiRetCallback();

        static constexpr size_t kBatchSize = 4096;
        static constexpr size_t kInitialWireCapacity = 384 * 1024;
        static constexpr size_t kL1InstrSize = 4096;

        ModuleCache& m_moduleCache;
        PipeClient& m_pipeClient;

        std::atomic<bool> m_tracing{ false };
        std::atomic<bool> m_stopRequested{ false };
        std::atomic<bool> m_titanActive{ false };
        std::atomic<bool> m_modulesDirty{ false };
        std::atomic<uint32_t> m_sessionId{ 0 };
        std::atomic<uint32_t> m_rowCount{ 0 };
        std::atomic<duint> m_titanSkipRetAddr{ 0 };
        std::thread m_workerThread;
        std::mutex m_startMutex;
        std::mutex m_stateMutex;

        TraceStartConfig m_config;
        HANDLE m_hProc = nullptr;
        HANDLE m_hThread = nullptr;
        DWORD m_traceThreadId = 0;

        CodePageCache m_codeCache;
        std::unordered_map<duint, CachedInstr> m_instrCache;
        std::array<L1InstrEntry, kL1InstrSize> m_l1Instr{};
        std::unordered_map<duint, duint> m_iatTargetCache;
        std::unordered_map<duint, std::string> m_apiSymbolCache;

        std::vector<FastModRange> m_fastModules;
        duint m_fastMainBase = 0;
        duint m_fastMainEnd = 0;
        duint m_lastModBase = 0;
        duint m_lastModEnd = 0;
        bool m_lastModSkip = false;
        std::vector<duint> m_userBps;
        uint64_t m_tebBase = 0;

        // Previous row register snapshot for delta emission (indexes 0..39 matching TraceRegisterStore)
        bool m_hasPrevContext = false;
        uint64_t m_prevScalar[24]{};
        uint8_t m_prevXmm[16][16]{};

        // Pre-allocated flat wire packet buffer (zero per-row heap allocations in hot loop)
        std::vector<uint8_t> m_wireBuf;
        uint32_t m_batchRowCount = 0;
        uint64_t m_lastFlushTick = 0;

        bool m_hasPendingWrite = false;
        size_t m_pendingWriteValueOffset = 0;
        uint64_t m_pendingWriteAddr = 0;
        uint8_t m_pendingWriteSize = 8;

        duint m_pendingSkipRetAddr = 0;
        bool m_skipIsRep = false;
        bool m_pendingApiRowInWireBuf = false;
        size_t m_pendingApiCommentLenOff = 0;
        uint32_t m_lastApiRowId = 0;
        uint32_t m_lastRecordedRowId = 0;
        bool m_hasRecordedRow = false;
        uint32_t m_skippedApiCalls = 0;
        uint64_t m_traceStartTick = 0;
        bool m_guiDisabledByUs = false;
        bool m_logDisabledByUs = false;
    };
}
