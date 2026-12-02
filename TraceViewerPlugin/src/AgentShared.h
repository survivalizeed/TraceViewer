#pragma once

#include <cstddef>
#include <cstdint>
#include <Windows.h>

namespace tvagent
{
    constexpr uint32_t kAgentMagic = 0x54564131u; // 'TVA1'
    constexpr uint32_t kAgentVersion = 4u;
    constexpr uint32_t kSharedMemSize = 32u * 1024u * 1024u; // 32 MB
    constexpr uint32_t kHeaderSize = 65536u;                 // 64 KB
    constexpr uint32_t kRingCapacity = kSharedMemSize - kHeaderSize;
    constexpr size_t kMaxModules = 2048;
    constexpr size_t kMaxUserBps = 256;

    enum ExitReason : int32_t
    {
        ExitRunning = 0,
        ExitMaxSteps = 1,
        ExitStopAddress = 2,
        ExitStopRequested = 3,
        ExitUserBreakpoint = 4,
        ExitSyscallOrTrap = 5,
        ExitException = 6,
        ExitUnsupportedInsn = 7,
        ExitInvalidState = 8,
        ExitHandoffUnwind = 9,
        ExitHandoffBlockingApi = 10,
    };

    enum RingRecordType : uint8_t
    {
        RecTypeStep = 1,
        RecTypeApiCall = 2,
        RecTypeApiRet = 3,
        RecTypeWrap = 0xFF,
    };

#pragma pack(push, 8)
    // Exact byte layout shared directly with AgentStubs.asm!
    struct AgentCpuState
    {
        uint64_t gprs[16];     // +0x000: rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi,r8..r15
        uint64_t rip;          // +0x080
        uint64_t rflags;       // +0x088
        uint8_t xmm[16][16];   // +0x090..+0x18F (256 bytes)
        uint64_t tempAddr;     // +0x190
        uint64_t tempSavedReg; // +0x198
        uint32_t tempRegIdx;   // +0x1A0 (0xFFFFFFFF if none)
        uint32_t pad;          // +0x1A4
    };

    struct AgentModuleRange
    {
        uint64_t base;
        uint64_t end;
        uint8_t isSystem;
        uint8_t pad[7];
    };

    struct AgentSharedHeader
    {
        uint32_t magic;
        uint32_t version;
        uint32_t sessionId;
        uint32_t maxSteps; // 0 = unlimited
        uint64_t stopAddress;
        uint8_t skipSystemDlls;
        uint8_t skipNonMainModule;
        uint8_t captureXmm;
        uint8_t captureApiStrings;
        uint32_t reserved0;
        uint64_t mainModBase;
        uint64_t mainModEnd;
        uint64_t reservedAddr;

        uint32_t moduleCount;
        uint32_t userBpCount;
        AgentModuleRange modules[kMaxModules];
        uint64_t userBps[kMaxUserBps];

        AgentCpuState cpu;

        volatile LONG stopRequested;
        volatile LONG agentDone;
        volatile LONG exitReasonCode;
        volatile LONG padAtomic;

        volatile ULONG64 totalSteps;
        volatile ULONG64 skippedApiCalls;
        volatile ULONG64 ringWritePos; // monotonically increasing cursor mod ringCapacity
        volatile ULONG64 ringReadPos;  // updated by host drainer
        uint64_t ringCapacity;

        volatile ULONG64 liveRip;         // periodically updated by agent for live diagnostics
        volatile ULONG64 activeApiTarget; // non-zero while agent is executing a skipped native API
        volatile ULONG64 arenaBase;       // RWX relocated-instruction arena base in target process
        volatile ULONG64 arenaSize;       // RWX arena size in bytes
        uint64_t handoffReturnIp;         // normal return IP when agent yields for native SEH/unwind or blocking API
        uint64_t handoffTarget;           // API target IP when ExitHandoffUnwind / ExitHandoffBlockingApi triggers
        uint32_t handoffApiRowId;         // trace row ID associated with the active blocking API call
        uint32_t handoffPad;
    };
#pragma pack(pop)

    static_assert(offsetof(AgentCpuState, gprs) == 0x000, "AgentCpuState::gprs offset mismatch");
    static_assert(offsetof(AgentCpuState, rip) == 0x080, "AgentCpuState::rip offset mismatch");
    static_assert(offsetof(AgentCpuState, rflags) == 0x088, "AgentCpuState::rflags offset mismatch");
    static_assert(offsetof(AgentCpuState, xmm) == 0x090, "AgentCpuState::xmm offset mismatch");
    static_assert(sizeof(AgentCpuState) == 0x1A8, "AgentCpuState size mismatch");
    static_assert(sizeof(AgentSharedHeader) <= kHeaderSize, "AgentSharedHeader exceeds 64 KB header region");

#pragma pack(push, 1)
    struct RecStepHeader
    {
        uint8_t recType;   // RecStep
        uint32_t rowId;
        uint64_t rip;
        uint8_t opLen;
        // followed by: opcodes[opLen]
        // followed by: u8 memCount
        // followed by: memCount * RecMemItem
        // followed by: u32 gprRipFlagsMask (bits 0..17)
        // followed by: u16 xmmMask
        // followed by: popcnt(gprRipFlagsMask) * u64
        // followed by: popcnt(xmmMask) * 16 bytes
    };

    struct RecMemItem
    {
        uint8_t isWrite;
        uint8_t size;
        uint64_t addr;
        uint64_t value;
    };

    struct RecApiCall
    {
        uint8_t recType; // RecApiCall
        uint32_t rowId;
        uint64_t target;
        uint64_t rcx;
        uint64_t rdx;
        uint64_t r8;
        uint64_t r9;
        uint64_t stackArg5;
        uint64_t stackArg6;
    };

    struct RecApiRet
    {
        uint8_t recType; // RecApiRet
        uint32_t rowId;
        uint64_t raxRet;
    };
#pragma pack(pop)
}
