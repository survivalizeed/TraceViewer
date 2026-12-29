#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace tvbridge
{
    constexpr uint32_t kBridgeMagic = 0x54564231u; // 'TVB1'
    constexpr uint32_t kProtocolVersion = 1;
    constexpr wchar_t kPipeName[] = L"\\\\.\\pipe\\TraceViewerBridge";
    constexpr wchar_t kCmdPipeName[] = L"\\\\.\\pipe\\TraceViewerCmd";

    constexpr uint16_t kTraceStartFlagBranchOnly    = 0x0001u;
    constexpr uint16_t kTraceStartFlagFridaStalker  = 0x0004u;

    // Optional flags stored in DebugState/Hello reserved byte (backward-compatible)
    constexpr uint8_t kDebugStateFlagPtSetActive          = 0x02u;
    constexpr uint8_t kDebugStateFlagFridaStalkerActive   = 0x04u;

    enum class MsgType : uint16_t
    {
        // One-way: x64dbg Plugin -> TraceViewer
        Hello = 1,
        DebugState = 2,
        TraceStart = 10,
        TraceBatch = 11,
        TraceAnnotation = 12,
        TraceEnd = 13,
        StatusLog = 14,
        BranchBatch = 15,
        ModuleSnapshot = 16,
        PtSetReady = 17,
        PtSetProgress = 18,

        // One-way / Req-Resp: TraceViewer -> x64dbg Plugin (on kCmdPipeName)
        GotoAddress = 100,
        ReadMemory = 101,
        StartFlipRun = 103,
        StopFlipRun = 104,
    };

    constexpr uint32_t kMaxReadMemoryLen = 256u;
    constexpr uint32_t kMaxFlipEntries = 500u;
    constexpr uint32_t kMaxCmdPayloadLen = 524288u; // 512 KiB (supports 500-entry FlipRun batch)
    constexpr uint16_t kFlipFlagSweep = 0x0001u;
    constexpr uint16_t kFlipFlagTargetA = 0x0002u;

#pragma pack(push, 1)
    struct FrameHeader
    {
        uint32_t magic;
        uint16_t type;
        uint16_t flags;
        uint32_t payloadLen;
    };
#pragma pack(pop)

    static_assert(sizeof(FrameHeader) == 12, "FrameHeader must be 12 bytes");

    inline void AppendU8(std::vector<uint8_t>& buf, uint8_t v)
    {
        buf.push_back(v);
    }

    inline void AppendU16(std::vector<uint8_t>& buf, uint16_t v)
    {
        size_t pos = buf.size();
        buf.resize(pos + 2);
        std::memcpy(buf.data() + pos, &v, 2);
    }

    inline void AppendU32(std::vector<uint8_t>& buf, uint32_t v)
    {
        size_t pos = buf.size();
        buf.resize(pos + 4);
        std::memcpy(buf.data() + pos, &v, 4);
    }

    inline void AppendU64(std::vector<uint8_t>& buf, uint64_t v)
    {
        size_t pos = buf.size();
        buf.resize(pos + 8);
        std::memcpy(buf.data() + pos, &v, 8);
    }

    inline void AppendBytes(std::vector<uint8_t>& buf, const void* data, size_t len)
    {
        if (len == 0 || !data) return;
        size_t pos = buf.size();
        buf.resize(pos + len);
        std::memcpy(buf.data() + pos, data, len);
    }

    inline void AppendStr16(std::vector<uint8_t>& buf, const std::string& s)
    {
        uint16_t len = static_cast<uint16_t>(std::min<size_t>(s.size(), 65535));
        AppendU16(buf, len);
        if (len > 0)
            AppendBytes(buf, s.data(), len);
    }
}
