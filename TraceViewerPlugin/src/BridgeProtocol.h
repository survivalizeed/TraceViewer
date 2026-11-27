#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace tvbridge
{
    constexpr uint32_t kBridgeMagic = 0x54564231u; // 'TVB1'
    constexpr uint32_t kProtocolVersion = 1;
    constexpr wchar_t kPipeName[] = L"\\\\.\\pipe\\TraceViewerBridge";

    enum class MsgType : uint16_t
    {
        // Plugin -> TraceViewer
        Hello = 1,
        DebugState = 2,
        TraceStart = 10,
        TraceBatch = 11,
        TraceAnnotation = 12,
        TraceEnd = 13,
        StatusLog = 14,

        // TraceViewer -> Plugin
        CmdStartTrace = 100,
        CmdStopTrace = 101,
        CmdJumpDisasm = 102,
        CmdToggleBp = 103,
        CmdSetComment = 104,
        CmdSyncRequest = 105,
        CmdStepInto = 106,
        CmdStepOver = 107,
        CmdRun = 108,
        CmdPause = 109,
    };

#pragma pack(push, 1)
    struct FrameHeader
    {
        uint32_t magic;
        uint16_t type;
        uint16_t flags;
        uint32_t payloadLen;
    };

    struct CmdStartTracePayload
    {
        uint32_t maxSteps;
        uint64_t stopAddress;
        uint8_t skipSystemDlls;
        uint8_t skipNonMainModule;
        uint8_t captureXmm;
        uint8_t captureApiStrings;
    };
#pragma pack(pop)

    static_assert(sizeof(FrameHeader) == 12, "FrameHeader must be 12 bytes");
    static_assert(sizeof(CmdStartTracePayload) == 16, "CmdStartTracePayload must be 16 bytes");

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

    inline bool ReadU16(const uint8_t* data, size_t len, size_t& off, uint16_t& out)
    {
        if (off + 2 > len) return false;
        std::memcpy(&out, data + off, 2);
        off += 2;
        return true;
    }

    inline bool ReadU64(const uint8_t* data, size_t len, size_t& off, uint64_t& out)
    {
        if (off + 8 > len) return false;
        std::memcpy(&out, data + off, 8);
        off += 8;
        return true;
    }

    inline bool ReadStr16(const uint8_t* data, size_t len, size_t& off, std::string& out)
    {
        uint16_t slen = 0;
        if (!ReadU16(data, len, off, slen)) return false;
        if (off + slen > len) return false;
        out.assign(reinterpret_cast<const char*>(data + off), slen);
        off += slen;
        return true;
    }
}
