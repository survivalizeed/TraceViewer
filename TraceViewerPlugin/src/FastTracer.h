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
        uint32_t maxSteps = 100000;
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
        uint32_t CurrentStepCount() const { return m_rowCount.load(std::memory_order_acquire); }

        void OnTraceExecute(PLUG_CB_TRACEEXECUTE* info);

        enum class MemKind : uint8_t
        {
            None = 0,
            Push,
            Pop,
            Call,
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
            uint8_t memSize = 0;
            uint8_t baseReg = 0;
            uint8_t indexReg = 0;
            uint8_t scale = 1;
            int64_t disp = 0;
            duint directTarget = 0;
            MemKind memKind = MemKind::None;
        };

        struct BufferedMem
        {
            uint8_t isWrite = 0;
            uint8_t size = 8;
            uint64_t addr = 0;
            uint64_t value = 0;
        };

        struct BufferedRegChange
        {
            uint8_t regIdx = 0;
            uint8_t len = 8;
            uint8_t data[32]{};
        };

        struct BufferedRow
        {
            uint32_t rowId = 0;
            uint64_t ip = 0;
            uint8_t opLen = 0;
            uint8_t opcodes[16]{};
            std::vector<BufferedRegChange> regChanges;
            std::vector<BufferedMem> mems;
            std::string comment;
        };

        void TraceWorkerProc(TraceStartConfig config);
        bool RecordAndCheckStep(duint cip, bool fromTraceCallback, bool& outShouldStopStepLoop);
        const CachedInstr& GetOrDecodeInstr(HANDLE hProc, duint cip);
        uint64_t EvalMemAddress(const CachedInstr& instr, const CONTEXT& ctx, duint cip) const;
        std::string FormatApiCallComment(HANDLE hProc, duint target, const CONTEXT& ctx, bool postEntry) const;
        std::string FormatArgWithOptionalString(HANDLE hProc, uint64_t val) const;
        void ResolvePendingMemWrite(HANDLE hProc);
        void FlushBatch(bool force);
        void SendAnnotation(uint32_t rowId, bool appendMode, const std::string& text);

        static constexpr size_t kBatchSize = 256;

        ModuleCache& m_moduleCache;
        PipeClient& m_pipeClient;

        std::atomic<bool> m_tracing{ false };
        std::atomic<bool> m_stopRequested{ false };
        std::atomic<uint32_t> m_sessionId{ 0 };
        std::atomic<uint32_t> m_rowCount{ 0 };
        std::thread m_workerThread;
        std::mutex m_startMutex;

        TraceStartConfig m_config;
        HANDLE m_hProc = nullptr;
        HANDLE m_hThread = nullptr;
        DWORD m_traceThreadId = 0;

        CodePageCache m_codeCache;
        std::unordered_map<duint, CachedInstr> m_instrCache;

        // Previous row register snapshot for delta emission (indexes 0..39 matching TraceRegisterStore)
        bool m_hasPrevContext = false;
        uint64_t m_prevScalar[24]{};
        uint8_t m_prevXmm[16][16]{};

        std::vector<BufferedRow> m_batch;
        uint64_t m_lastFlushTick = 0;

        bool m_hasPendingWrite = false;
        size_t m_pendingWriteMemIdx = 0;
        uint64_t m_pendingWriteAddr = 0;
        uint8_t m_pendingWriteSize = 8;

        duint m_pendingSkipRetAddr = 0;
        uint32_t m_lastApiRowId = 0;
        uint32_t m_lastRecordedRowId = 0;
        bool m_hasRecordedRow = false;
        uint32_t m_skippedApiCalls = 0;
        uint64_t m_traceStartTick = 0;
    };
}
