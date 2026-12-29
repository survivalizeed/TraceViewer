#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace tvbridge
{
    constexpr uint32_t kStalkerMagic = 0x31485346u; // 'FSH1'

    enum class FridaStalkerMode : uint8_t
    {
        Block = 0,   // Full dynamic execution order & hit counts (default for tvfs)
        Compile = 1, // Unique compiled basic blocks, very fast & tiny RAM (default for tvfsset)
    };

    inline const char* FridaStalkerModeName(FridaStalkerMode mode)
    {
        return (mode == FridaStalkerMode::Compile) ? "Compile (Fast Coverage)" : "Block (Full Order)";
    }

    inline const char* FridaStalkerModeCli(FridaStalkerMode mode)
    {
        return (mode == FridaStalkerMode::Compile) ? "compile" : "block";
    }

    enum class StalkerMsgType : uint16_t
    {
        // Host -> Plugin
        Ready = 1,           // uint64 mainBase, uint64 mainSize, uint32 excludedCount, uint32 userModCount
        Events = 2,          // uint32 count, count * { uint64 start, uint64 end }; flags & 1 => compile mode
        Stopped = 3,         // uint32 totalEvents, uint32 elapsedMs, uint16 reasonLen, reason bytes
        Log = 4,             // uint16 textLen, text bytes
        AggregatedEdges = 5, // uint32 count, count * StalkerAggEdge (in-host hitcount aggregation)

        // Plugin -> Host
        Stop = 10,           // empty payload
    };

    constexpr uint16_t kStalkerEventFlagCompile = 0x0001u;

#pragma pack(push, 1)
    struct StalkerFrameHeader
    {
        uint32_t magic;
        uint16_t type;
        uint16_t flags;
        uint32_t payloadLen;
    };

    struct StalkerBlockSpan
    {
        uint64_t start;
        uint64_t end;
    };

    struct StalkerAggEdge
    {
        uint64_t srcStart;
        uint64_t srcEnd;
        uint64_t dstStart; // 0 for compile-mode unique block records
        uint32_t hitCount;
        uint32_t reserved;
    };
#pragma pack(pop)

    static_assert(sizeof(StalkerFrameHeader) == 12, "StalkerFrameHeader must be 12 bytes");
    static_assert(sizeof(StalkerBlockSpan) == 16, "StalkerBlockSpan must be 16 bytes");
    static_assert(sizeof(StalkerAggEdge) == 32, "StalkerAggEdge must be 32 bytes");
}
