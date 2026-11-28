#pragma once

#include "BridgeProtocol.h"
#include "CodePageCache.h"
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
        bool IsTracing() const { return m_tracing.load(std::memory_order_acquire); }
        bool IsTitanActive() const { return m_titanActive.load(std::memory_order_acquire); }
        uint32_t CurrentStepCount() const { return m_rowCount.load(std::memory_order_acquire); }

        void OnTraceExecute(PLUG_CB_TRACEEXECUTE* info);
        void OnExternalPauseOrStop(const char* reason);

        enum class MemKind : uint8_t
        {
            None = 0,
            PushReg,
            PushImm,
            Pop,
            Call,
            CallIndirectMem,
            CallIndirectReg,
            Ret,
            ModRmRead,
            ModRmWrite,
            ModRmRmw,
            SlowFallback
        };

    private:
        struct CachedInstr
        {
            uint64_t opSig = 0;
            uint8_t opcodes[16]{};
            uint8_t length = 0;
            bool isCall = false;
            bool isBranch = false;
            bool hasMem = false;
            bool memRipRel = false;
            bool needSlowMemEval = false;
            bool hasBase = false;
            bool hasIndex = false;
            bool hasSrcReg = false;
            bool hasImmWrite = false;
            uint8_t memSize = 0;
            uint8_t baseReg = 0;
            uint8_t indexReg = 0;
            uint8_t srcReg = 0;
            uint8_t scale = 1;
            int64_t disp = 0;
            int64_t immVal = 0;
            duint directTarget = 0;
            MemKind memKind = MemKind::None;
        };

        void TraceWorkerProc(TraceStartConfig config);
        bool RecordAndCheckStep(duint cip, bool fromTraceCallback, bool& outShouldStopStepLoop, bool isFirstStep = false);
        const CachedInstr& GetOrDecodeInstr(HANDLE hProc, duint cip);
        uint64_t EvalMemAddress(const CachedInstr& instr, const CONTEXT& ctx, duint cip) const;
        std::string ResolveApiName(duint target);
        std::string FormatApiCallComment(HANDLE hProc, duint target, const CONTEXT& ctx, bool postEntry);
        std::string FormatArgWithOptionalString(HANDLE hProc, uint64_t val) const;

        void BeginBatchBuffer();
        void ResolvePendingMemWrite(HANDLE hProc);
        void FlushBatch();
        void SendAnnotation(uint32_t rowId, bool appendMode, const std::string& text);
        void FinishTraceCommon(const char* reason);

        // Static TitanEngine callbacks (must be global/static cdecl with no args)
        static FastTracer* s_activeInstance;
        static void TitanStepCallback();
        static void TitanApiRetCallback();

        static constexpr size_t kBatchSize = 1024;
        static constexpr size_t kInitialWireCapacity = 192 * 1024;

        ModuleCache& m_moduleCache;
        PipeClient& m_pipeClient;

        std::atomic<bool> m_tracing{ false };
        std::atomic<bool> m_stopRequested{ false };
        std::atomic<bool> m_titanActive{ false };
        std::atomic<uint32_t> m_sessionId{ 0 };
        std::atomic<uint32_t> m_rowCount{ 0 };
        std::thread m_workerThread;
        std::mutex m_startMutex;
        std::mutex m_stateMutex;

        TraceStartConfig m_config;
        HANDLE m_hProc = nullptr;
        HANDLE m_hThread = nullptr;
        DWORD m_traceThreadId = 0;

        CodePageCache m_codeCache;
        std::unordered_map<duint, CachedInstr> m_instrCache;
        std::unordered_map<duint, duint> m_iatTargetCache;
        std::unordered_map<duint, std::string> m_apiSymbolCache;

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
        duint m_titanSkipRetAddr = 0;
        uint32_t m_lastApiRowId = 0;
        uint32_t m_lastRecordedRowId = 0;
        bool m_hasRecordedRow = false;
        uint32_t m_skippedApiCalls = 0;
        uint64_t m_traceStartTick = 0;
        bool m_guiDisabledByUs = false;
        bool m_logDisabledByUs = false;
    };
}
