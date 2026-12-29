#include "_plugins.h"
#include "_scriptapi_debug.h"
#include "AgentHost.h"
#include "BridgeProtocol.h"
#include "FastTracer.h"
#include "FridaStalkerTracer.h"
#include "IptTracer.h"
#include "ModuleCache.h"
#include "PipeClient.h"
#include "PtSetRecorder.h"

#include <Windows.h>
#include <sddl.h>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <thread>

#define PLUGIN_NAME "TraceViewer Bridge"
#define PLUGIN_VERSION 2
#define SETTING_SECTION "TraceViewerBridge"

namespace
{
    int g_pluginHandle = 0;
    int g_hMenu = 0;
    int g_hMenuDisasm = 0;

    enum MenuItemId : int
    {
        MENU_TRACE_START_JIT = 1,
        MENU_TRACE_START_SAFE = 2,
        MENU_TRACE_START_IPT = 13,
        MENU_TRACE_STOP = 3,
        MENU_SET_MAX_STEPS = 4,
        MENU_SET_STOP_ADDR = 5,
        MENU_TOGGLE_SKIP_SYS = 6,
        MENU_TOGGLE_MAIN_ONLY = 7,
        MENU_TOGGLE_STRINGS = 8,
        MENU_TOGGLE_XMM = 9,
        MENU_TRACE_TO_SELECTION = 10,
        MENU_SYNC_RIP = 11,
        MENU_RECONNECT = 12,
        MENU_SET_IPT_BUF = 14,
        MENU_TRACE_START_PTSET = 15,
        MENU_TRACE_START_FS = 16,
        MENU_TRACE_START_FSSET = 17,
        MENU_TOGGLE_FS_MODE = 18,
    };

    uint32_t g_cfgMaxSteps = 0; // 0 = Unlimited
    uint64_t g_cfgStopAddr = 0;
    uint32_t g_cfgIptBufMb = 0; // 0 = Auto (up to ~384 MB total across threads)
    tvbridge::FridaStalkerMode g_cfgFsMode = tvbridge::FridaStalkerMode::Block;
    bool g_cfgSkipSystemDlls = true;
    bool g_cfgSkipNonMain = false;
    bool g_cfgCaptureStrings = true;
    bool g_cfgCaptureXmm = false;

    tvbridge::ModuleCache g_moduleCache;
    tvbridge::PipeClient g_pipeClient;
    std::unique_ptr<tvbridge::FastTracer> g_fastTracer;
    std::unique_ptr<tvbridge::IptTracer> g_iptTracer;
    std::unique_ptr<tvbridge::FridaStalkerTracer> g_stalkerTracer;
    std::unique_ptr<tvbridge::PtSetRecorder> g_ptSetRecorder;
    std::unique_ptr<tvbridge::AgentHost> g_agentHost;

    std::atomic<bool> g_cmdStop{ false };
    std::thread g_cmdThread;

    void SendStatusLog(const std::string& text);

    void HandleGotoCommand(const uint8_t* payload, uint32_t payloadLen)
    {
        if (payloadLen < 14)
        {
            _plugin_logprintf("[TraceViewerPlugin] Goto ignored: malformed payload (%u bytes).\n", payloadLen);
            return;
        }
        if (!DbgIsDebugging())
        {
            _plugin_logputs("[TraceViewerPlugin] Goto ignored: no active debuggee.");
            SendStatusLog("[WARN] Goto ignored: no active debuggee in x64dbg.");
            return;
        }

        uint64_t absAddr = 0;
        std::memcpy(&absAddr, payload, 8);
        uint16_t modLen = 0;
        std::memcpy(&modLen, payload + 8, 2);
        if (10u + modLen + 4u > payloadLen)
            return;

        std::string modName(reinterpret_cast<const char*>(payload + 10), modLen);
        uint32_t rva = 0;
        std::memcpy(&rva, payload + 10 + modLen, 4);

        duint target = 0;
        if (!modName.empty())
        {
            std::string want = modName;
            for (char& c : want) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            g_moduleCache.Refresh();
            auto mods = g_moduleCache.GetAllModules();
            for (const auto& m : mods)
            {
                std::string have = m.name;
                for (char& c : have) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                if (have == want)
                {
                    target = m.base + rva;
                    break;
                }
            }
        }

        if (target == 0 && absAddr != 0)
        {
            if (DbgMemIsValidReadPtr(static_cast<duint>(absAddr)))
                target = static_cast<duint>(absAddr);
        }

        if (target == 0)
        {
            char warn[192]{};
            std::snprintf(warn, sizeof(warn),
                "[WARN] Goto ignored: module '%s' not loaded or invalid address 0x%llX.",
                modName.c_str(), static_cast<unsigned long long>(absAddr));
            _plugin_logprintf("[TraceViewerPlugin] %s\n", warn);
            SendStatusLog(warn);
            return;
        }

        duint cip = DbgIsRunning() ? 0 : DbgValFromString("cip");
        GuiDisasmAt(target, cip);
        GuiFocusView(GUI_DISASSEMBLY);
        _plugin_logprintf("[TraceViewerPlugin] Goto -> 0x%llX\n", static_cast<unsigned long long>(target));
    }

    void HandleReadMemoryCommand(HANDLE hPipe, const uint8_t* payload, uint32_t len)
    {
        if (!hPipe || hPipe == INVALID_HANDLE_VALUE)
            return;

        uint64_t addr = 0;
        uint32_t reqLen = 0;
        if (payload && len >= 12)
        {
            std::memcpy(&addr, payload, 8);
            std::memcpy(&reqLen, payload + 8, 4);
        }

        if (reqLen > tvbridge::kMaxReadMemoryLen)
            reqLen = tvbridge::kMaxReadMemoryLen;

        std::vector<uint8_t> mem;
        if (reqLen > 0 && addr != 0 && DbgIsDebugging() && DbgMemIsValidReadPtr(static_cast<duint>(addr)))
        {
            mem.resize(reqLen);
            if (!DbgMemRead(static_cast<duint>(addr), mem.data(), static_cast<duint>(reqLen)))
                mem.clear();
        }

        tvbridge::FrameHeader resp{};
        resp.magic = tvbridge::kBridgeMagic;
        resp.type = static_cast<uint16_t>(tvbridge::MsgType::ReadMemory);
        resp.flags = mem.empty() ? 0u : 1u;
        resp.payloadLen = static_cast<uint32_t>(mem.size());

        DWORD written = 0;
        WriteFile(hPipe, &resp, sizeof(resp), &written, nullptr);
        if (!mem.empty())
            WriteFile(hPipe, mem.data(), static_cast<DWORD>(mem.size()), &written, nullptr);
        FlushFileBuffers(hPipe);
    }

    void CmdPipeThreadProc()
    {
        // Allow Medium-IL TraceViewer (non-admin) to connect to elevated (admin) x64dbg
        PSECURITY_DESCRIPTOR pSD = nullptr;
        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = FALSE;
        bool hasSa = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(A;;GRGW;;;AU)S:(ML;;NW;;;ME)",
            SDDL_REVISION_1, &pSD, nullptr) != FALSE;
        if (hasSa)
            sa.lpSecurityDescriptor = pSD;

        while (!g_cmdStop.load(std::memory_order_acquire))
        {
            HANDLE hPipe = CreateNamedPipeW(
                tvbridge::kCmdPipeName,
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                4096,
                4096,
                500,
                hasSa ? &sa : nullptr);
            if (hPipe == INVALID_HANDLE_VALUE)
            {
                Sleep(200);
                continue;
            }

            BOOL connected = ConnectNamedPipe(hPipe, nullptr) || (GetLastError() == ERROR_PIPE_CONNECTED);
            if (connected && !g_cmdStop.load(std::memory_order_acquire))
            {
                tvbridge::FrameHeader hdr{};
                DWORD read = 0;
                if (ReadFile(hPipe, &hdr, sizeof(hdr), &read, nullptr) &&
                    read == sizeof(hdr) &&
                    hdr.magic == tvbridge::kBridgeMagic &&
                    hdr.payloadLen <= 65536)
                {
                    std::vector<uint8_t> payload(hdr.payloadLen);
                    if (hdr.payloadLen == 0 ||
                        (ReadFile(hPipe, payload.data(), hdr.payloadLen, &read, nullptr) && read == hdr.payloadLen))
                    {
                        if (hdr.type == static_cast<uint16_t>(tvbridge::MsgType::GotoAddress))
                            HandleGotoCommand(payload.data(), hdr.payloadLen);
                        else if (hdr.type == static_cast<uint16_t>(tvbridge::MsgType::ReadMemory))
                            HandleReadMemoryCommand(hPipe, payload.data(), hdr.payloadLen);
                    }
                }
            }

            DisconnectNamedPipe(hPipe);
            CloseHandle(hPipe);
        }

        if (pSD)
            LocalFree(pSD);
    }

    void StartCmdPipe()
    {
        g_cmdStop.store(false, std::memory_order_release);
        if (!g_cmdThread.joinable())
            g_cmdThread = std::thread(CmdPipeThreadProc);
    }

    void StopCmdPipe()
    {
        g_cmdStop.store(true, std::memory_order_release);
        // Unblock ConnectNamedPipe cleanly by briefly connecting as client
        HANDLE hWake = CreateFileW(tvbridge::kCmdPipeName, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (hWake != INVALID_HANDLE_VALUE)
            CloseHandle(hWake);
        if (g_cmdThread.joinable())
            g_cmdThread.join();
    }

    void LoadSettings()
    {
        duint val = 0;
        if (BridgeSettingGetUint(SETTING_SECTION, "MaxSteps", &val))
            g_cfgMaxSteps = static_cast<uint32_t>(val);
        if (BridgeSettingGetUint(SETTING_SECTION, "SkipSystemDlls", &val))
            g_cfgSkipSystemDlls = (val != 0);
        if (BridgeSettingGetUint(SETTING_SECTION, "SkipNonMain", &val))
            g_cfgSkipNonMain = (val != 0);
        if (BridgeSettingGetUint(SETTING_SECTION, "CaptureStrings", &val))
            g_cfgCaptureStrings = (val != 0);
        if (BridgeSettingGetUint(SETTING_SECTION, "CaptureXmm", &val))
            g_cfgCaptureXmm = (val != 0);
        if (BridgeSettingGetUint(SETTING_SECTION, "IptBufferMb", &val))
            g_cfgIptBufMb = static_cast<uint32_t>(val);
        if (BridgeSettingGetUint(SETTING_SECTION, "FridaStalkerMode", &val))
            g_cfgFsMode = (val == 1) ? tvbridge::FridaStalkerMode::Compile : tvbridge::FridaStalkerMode::Block;
    }

    void SaveSettings()
    {
        BridgeSettingSetUint(SETTING_SECTION, "MaxSteps", g_cfgMaxSteps);
        BridgeSettingSetUint(SETTING_SECTION, "SkipSystemDlls", g_cfgSkipSystemDlls ? 1 : 0);
        BridgeSettingSetUint(SETTING_SECTION, "SkipNonMain", g_cfgSkipNonMain ? 1 : 0);
        BridgeSettingSetUint(SETTING_SECTION, "CaptureStrings", g_cfgCaptureStrings ? 1 : 0);
        BridgeSettingSetUint(SETTING_SECTION, "CaptureXmm", g_cfgCaptureXmm ? 1 : 0);
        BridgeSettingSetUint(SETTING_SECTION, "IptBufferMb", g_cfgIptBufMb);
        BridgeSettingSetUint(SETTING_SECTION, "FridaStalkerMode", static_cast<duint>(g_cfgFsMode));
    }

    void RefreshMenuLabels()
    {
        char buf[128]{};
        if (g_cfgMaxSteps == 0)
            std::snprintf(buf, sizeof(buf), "Set Max Steps (Current: Unlimited)...");
        else
            std::snprintf(buf, sizeof(buf), "Set Max Steps (Current: %u)...", g_cfgMaxSteps);
        _plugin_menuentrysetname(g_pluginHandle, MENU_SET_MAX_STEPS, buf);

        if (g_cfgStopAddr == 0)
            std::snprintf(buf, sizeof(buf), "Set Stop Address (Current: None)...");
        else
            std::snprintf(buf, sizeof(buf), "Set Stop Address (Current: 0x%llX)...", static_cast<unsigned long long>(g_cfgStopAddr));
        _plugin_menuentrysetname(g_pluginHandle, MENU_SET_STOP_ADDR, buf);

        if (g_cfgIptBufMb == 0)
            std::snprintf(buf, sizeof(buf), "Set Intel PT Buffer/Thread (Current: Auto)...");
        else
            std::snprintf(buf, sizeof(buf), "Set Intel PT Buffer/Thread (Current: %u MB)...", g_cfgIptBufMb);
        _plugin_menuentrysetname(g_pluginHandle, MENU_SET_IPT_BUF, buf);

        std::snprintf(buf, sizeof(buf), "Frida Stalker Mode: %s", tvbridge::FridaStalkerModeName(g_cfgFsMode));
        _plugin_menuentrysetname(g_pluginHandle, MENU_TOGGLE_FS_MODE, buf);

        _plugin_menuentrysetchecked(g_pluginHandle, MENU_TOGGLE_SKIP_SYS, g_cfgSkipSystemDlls);
        _plugin_menuentrysetchecked(g_pluginHandle, MENU_TOGGLE_MAIN_ONLY, g_cfgSkipNonMain);
        _plugin_menuentrysetchecked(g_pluginHandle, MENU_TOGGLE_STRINGS, g_cfgCaptureStrings);
        _plugin_menuentrysetchecked(g_pluginHandle, MENU_TOGGLE_XMM, g_cfgCaptureXmm);
    }

    bool IsAnyTraceActive()
    {
        return (g_agentHost && g_agentHost->IsTracing()) ||
               (g_fastTracer && g_fastTracer->IsTracing()) ||
               (g_iptTracer && g_iptTracer->IsTracing()) ||
               (g_stalkerTracer && g_stalkerTracer->IsTracing()) ||
               (g_ptSetRecorder && g_ptSetRecorder->IsActive());
    }

    void SendDebugStatePacket(tvbridge::MsgType msgType = tvbridge::MsgType::DebugState)
    {
        if (!g_pipeClient.IsConnected()) return;

        bool debugging = DbgIsDebugging();
        bool running = debugging && DbgIsRunning();
        bool tracing = IsAnyTraceActive();
        uint8_t stateFlags = 0;
        if (g_iptTracer && g_iptTracer->IsTracing())
            stateFlags |= tvbridge::kDebugStateFlagIntelPtActive;
        if (g_stalkerTracer && g_stalkerTracer->IsTracing())
            stateFlags |= tvbridge::kDebugStateFlagFridaStalkerActive;
        if (g_ptSetRecorder && g_ptSetRecorder->IsActive())
            stateFlags |= tvbridge::kDebugStateFlagPtSetActive;
        uint32_t pid = debugging ? DbgGetProcessId() : 0;
        uint32_t tid = debugging ? DbgGetThreadId() : 0;
        uint64_t rip = (debugging && !running) ? DbgValFromString("cip") : 0;

        std::string modName;
        if (debugging)
        {
            char modBuf[MAX_MODULE_SIZE]{};
            if (rip != 0 && DbgGetModuleAt(rip, modBuf) && modBuf[0])
                modName = modBuf;
            else
                modName = g_moduleCache.MainName();
        }

        std::vector<uint8_t> payload;
        if (msgType == tvbridge::MsgType::Hello)
        {
            tvbridge::AppendU32(payload, tvbridge::kProtocolVersion);
            tvbridge::AppendU32(payload, pid);
            tvbridge::AppendU8(payload, debugging ? 1 : 0);
            tvbridge::AppendU8(payload, running ? 1 : 0);
            tvbridge::AppendU8(payload, tracing ? 1 : 0);
            tvbridge::AppendU8(payload, stateFlags);
            tvbridge::AppendU64(payload, rip);
            tvbridge::AppendStr16(payload, modName);
        }
        else
        {
            tvbridge::AppendU32(payload, pid);
            tvbridge::AppendU32(payload, tid);
            tvbridge::AppendU8(payload, debugging ? 1 : 0);
            tvbridge::AppendU8(payload, running ? 1 : 0);
            tvbridge::AppendU8(payload, tracing ? 1 : 0);
            tvbridge::AppendU8(payload, stateFlags);
            tvbridge::AppendU64(payload, rip);
            tvbridge::AppendStr16(payload, modName);
        }

        g_pipeClient.EnqueuePacket(msgType, payload, false);
    }

    void SendStatusLog(const std::string& text)
    {
        if (!g_pipeClient.IsConnected()) return;
        std::vector<uint8_t> payload;
        tvbridge::AppendStr16(payload, text);
        g_pipeClient.EnqueuePacket(tvbridge::MsgType::StatusLog, payload, false);
    }

    void StartUltraFastJitTrace(bool skipSystemDlls, uint32_t maxSteps, uint64_t stopAddr,
                                bool skipNonMain, bool captureXmm, bool captureStrings)
    {
        if (!DbgIsDebugging())
        {
            _plugin_logputs("[TraceViewerPlugin] Cannot start trace: no active debuggee.");
            SendStatusLog("Cannot start trace: no active debuggee.");
            return;
        }
        if (DbgIsRunning())
        {
            _plugin_logputs("[TraceViewerPlugin] Cannot start trace while debuggee is running. Pause first.");
            SendStatusLog("Cannot start trace while debuggee is running. Pause first.");
            return;
        }
        if (IsAnyTraceActive())
        {
            _plugin_logputs("[TraceViewerPlugin] A trace is already running.");
            return;
        }

        tvbridge::AgentTraceConfig acfg{};
        acfg.maxSteps = maxSteps;
        acfg.stopAddress = stopAddr;
        acfg.skipSystemDlls = skipSystemDlls;
        acfg.skipNonMainModule = skipNonMain;
        acfg.captureXmm = captureXmm;
        acfg.captureApiStrings = captureStrings;

        if (g_agentHost && g_agentHost->StartTrace(acfg))
        {
            DEBUG_ENGINE eng = DbgGetDebugEngine();
            const char* engName = (eng == DebugEngineTitanEngine) ? "TitanEngine" : (eng == DebugEngineGleeBug ? "GleeBug" : "Unknown");
            _plugin_logprintf("[TraceViewerPlugin] Ultra-Fast In-Process JIT trace started (engine=%s, max=%u [0=Unlim], stop=0x%llX, skipSys=%d).\n",
                engName, acfg.maxSteps, static_cast<unsigned long long>(acfg.stopAddress), acfg.skipSystemDlls ? 1 : 0);
            SendDebugStatePacket();
            return;
        }

        _plugin_logputs("[TraceViewerPlugin] In-Process JIT start unavailable; falling back to Safe Debugger trace.");
        SendStatusLog("In-Process JIT start unavailable; falling back to Safe Debugger trace.");

        // Auto-fallback to Safe TitanEngine trace
        tvbridge::TraceStartConfig fcfg{};
        fcfg.maxSteps = maxSteps;
        fcfg.stopAddress = stopAddr;
        fcfg.skipSystemDlls = skipSystemDlls;
        fcfg.skipNonMainModule = skipNonMain;
        fcfg.captureXmm = captureXmm;
        fcfg.captureApiStrings = captureStrings;
        if (g_fastTracer && g_fastTracer->StartTrace(fcfg))
        {
            _plugin_logputs("[TraceViewerPlugin] Falling back to Safe TitanEngine trace.");
            SendDebugStatePacket();
        }
    }

    void StartSafeDebuggerTrace(bool skipSystemDlls, uint32_t maxSteps, uint64_t stopAddr,
                                bool skipNonMain, bool captureXmm, bool captureStrings)
    {
        if (!DbgIsDebugging())
        {
            _plugin_logputs("[TraceViewerPlugin] Cannot start trace: no active debuggee.");
            SendStatusLog("Cannot start trace: no active debuggee.");
            return;
        }
        if (DbgIsRunning())
        {
            _plugin_logputs("[TraceViewerPlugin] Cannot start trace while debuggee is running. Pause first.");
            SendStatusLog("Cannot start trace while debuggee is running. Pause first.");
            return;
        }
        if (IsAnyTraceActive())
        {
            _plugin_logputs("[TraceViewerPlugin] A trace is already running.");
            return;
        }

        tvbridge::TraceStartConfig fcfg{};
        fcfg.maxSteps = maxSteps;
        fcfg.stopAddress = stopAddr;
        fcfg.skipSystemDlls = skipSystemDlls;
        fcfg.skipNonMainModule = skipNonMain;
        fcfg.captureXmm = captureXmm;
        fcfg.captureApiStrings = captureStrings;

        if (g_fastTracer && g_fastTracer->StartTrace(fcfg))
        {
            DEBUG_ENGINE eng = DbgGetDebugEngine();
            const char* engName = (eng == DebugEngineTitanEngine) ? "TitanEngine" : (eng == DebugEngineGleeBug ? "GleeBug" : "Static");
            _plugin_logprintf("[TraceViewerPlugin] Safe Fast-Callback trace started (engine=%s, max=%u [0=Unlim], stop=0x%llX, skipSys=%d).\n",
                engName, fcfg.maxSteps, static_cast<unsigned long long>(fcfg.stopAddress), fcfg.skipSystemDlls ? 1 : 0);
            SendDebugStatePacket();
        }
    }

    uint8_t MbToTopaPow2(uint32_t mb)
    {
        if (mb >= 16) return 12; // max 16 MB/thread (further clamped to <=256 MB total)
        if (mb >= 8)  return 11;
        if (mb >= 4)  return 10;
        if (mb >= 2)  return 9;
        if (mb >= 1)  return 8;
        return 10; // default 4 MB ceiling for Auto
    }

    void StartIntelPtTrace(uint64_t stopAddr, uint8_t topaPagesPow2 = 10, bool autoScaleBuffer = true)
    {
        if (IsAnyTraceActive())
        {
            _plugin_logputs("[TraceViewerPlugin] A trace is already running.");
            return;
        }

        tvbridge::IptTraceConfig icfg{};
        icfg.stopAddress = stopAddr;
        icfg.skipSystemDlls = g_cfgSkipSystemDlls;
        icfg.topaPagesPow2 = topaPagesPow2;
        icfg.autoScaleBuffer = autoScaleBuffer;

        if (g_iptTracer && g_iptTracer->StartTrace(icfg))
            SendDebugStatePacket();
    }

    void StartFridaStalkerTrace(uint64_t stopAddr, tvbridge::FridaStalkerMode mode)
    {
        if (IsAnyTraceActive())
        {
            _plugin_logputs("[TraceViewerPlugin] A trace is already running.");
            return;
        }

        tvbridge::FridaStalkerConfig fcfg{};
        fcfg.stopAddress = stopAddr;
        fcfg.skipSystemDlls = g_cfgSkipSystemDlls;
        fcfg.mode = mode;

        if (g_stalkerTracer && g_stalkerTracer->StartTrace(fcfg))
            SendDebugStatePacket();
    }

    bool ParseFridaStalkerModeArg(const char* raw, tvbridge::FridaStalkerMode& outMode)
    {
        if (!raw || raw[0] == '\0')
            return false;
        std::string s(raw);
        for (char& c : s)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (s == "block" || s == "full" || s == "0")
        {
            outMode = tvbridge::FridaStalkerMode::Block;
            return true;
        }
        if (s == "compile" || s == "cov" || s == "coverage" || s == "1")
        {
            outMode = tvbridge::FridaStalkerMode::Compile;
            return true;
        }
        return false;
    }

    void StopAllTraces()
    {
        if (g_ptSetRecorder && g_ptSetRecorder->IsActive()) g_ptSetRecorder->Cancel("Stopped by user");
        if (g_stalkerTracer) g_stalkerTracer->RequestStopFromUser();
        if (g_iptTracer) g_iptTracer->RequestStopFromUser();
        if (g_agentHost) g_agentHost->RequestStopFromUser();
        if (g_fastTracer) g_fastTracer->RequestStopFromUser();
    }

    void cbTraceExecute(CBTYPE, void* callbackInfo)
    {
        if (g_fastTracer)
            g_fastTracer->OnTraceExecute(static_cast<PLUG_CB_TRACEEXECUTE*>(callbackInfo));
    }

    void cbInitDebug(CBTYPE, void*)
    {
        g_moduleCache.Refresh();
        SendDebugStatePacket();
    }

    void cbStopDebug(CBTYPE, void*)
    {
        if (g_stalkerTracer && g_stalkerTracer->IsTracing())
            g_stalkerTracer->OnExternalPauseOrStop("Debug stopped");
        if (g_iptTracer && g_iptTracer->IsTracing())
            g_iptTracer->OnExternalPauseOrStop("Debug stopped");
        if (g_agentHost && g_agentHost->IsTracing())
            g_agentHost->ForceStopOnDebugEnd("Debug stopped");
        if (g_fastTracer && g_fastTracer->IsTracing())
        {
            g_fastTracer->RequestStop();
            g_fastTracer->OnExternalPauseOrStop("Debug stopped");
        }
        g_moduleCache.Clear();
        SendDebugStatePacket();
    }

    void cbSystemBreakpoint(CBTYPE, void*)
    {
        g_moduleCache.Refresh();
        if (g_ptSetRecorder && g_ptSetRecorder->IsActive())
            g_ptSetRecorder->OnSystemBreakpoint();
        SendDebugStatePacket();
    }

    void cbCreateProcess(CBTYPE, void*)
    {
        g_moduleCache.Refresh();
        SendDebugStatePacket();
    }

    void cbAttach(CBTYPE, void*)
    {
        g_moduleCache.Refresh();
        SendDebugStatePacket();
    }

    void cbDetach(CBTYPE, void*)
    {
        g_moduleCache.Clear();
        SendDebugStatePacket();
    }

    void cbExitProcess(CBTYPE, void*)
    {
        if (g_stalkerTracer && g_stalkerTracer->IsTracing())
            g_stalkerTracer->OnExternalPauseOrStop("Process exited");
        if (g_iptTracer && g_iptTracer->IsTracing())
            g_iptTracer->OnExternalPauseOrStop("Process exited");
        if (g_agentHost && g_agentHost->IsTracing())
            g_agentHost->ForceStopOnDebugEnd("Process exited");
        if (g_fastTracer && g_fastTracer->IsTracing())
        {
            g_fastTracer->RequestStop();
            g_fastTracer->OnExternalPauseOrStop("Process exited");
        }
        SendDebugStatePacket();
    }

    void cbPauseDebug(CBTYPE, void*)
    {
        if (g_stalkerTracer && g_stalkerTracer->IsTracing())
            g_stalkerTracer->OnExternalPauseOrStop("Paused by debugger/exception");
        if (g_iptTracer && g_iptTracer->IsTracing())
            g_iptTracer->OnExternalPauseOrStop("Paused by debugger/exception");
        if (g_fastTracer && g_fastTracer->IsTitanActive())
        {
            g_fastTracer->RequestStop();
            g_fastTracer->OnExternalPauseOrStop("Paused by debugger/exception");
        }
        SendDebugStatePacket();
    }

    void cbBreakpoint(CBTYPE, void* callbackInfo)
    {
        auto* info = static_cast<PLUG_CB_BREAKPOINT*>(callbackInfo);
        duint addr = (info && info->breakpoint) ? info->breakpoint->addr : 0;
        if (g_ptSetRecorder && g_ptSetRecorder->IsActive() && g_ptSetRecorder->OnBreakpoint(addr))
            return;
        if (g_stalkerTracer && g_stalkerTracer->IsTracing())
        {
            g_stalkerTracer->OnBreakpoint(addr);
        }
        if (g_iptTracer && g_iptTracer->IsTracing())
        {
            g_iptTracer->OnBreakpoint(addr);
        }
        if (g_fastTracer && g_fastTracer->IsTitanActive())
        {
            g_fastTracer->RequestStop();
            g_fastTracer->OnExternalPauseOrStop("Hit breakpoint");
        }
        SendDebugStatePacket();
    }

    void cbResumeDebug(CBTYPE, void*)
    {
        if (IsAnyTraceActive()) return;
        SendDebugStatePacket();
    }

    void cbStepped(CBTYPE, void*)
    {
        if (IsAnyTraceActive()) return;
        SendDebugStatePacket();
    }

    void cbLoadUnloadDll(CBTYPE, void*)
    {
        g_moduleCache.Refresh();
        if (g_ptSetRecorder && g_ptSetRecorder->IsActive())
            g_ptSetRecorder->OnLoadDll();
        if (g_fastTracer && g_fastTracer->IsTracing())
            g_fastTracer->OnModulesChanged();
    }

    void cbDebugEvent(CBTYPE, void* callbackInfo)
    {
        if (g_agentHost)
            g_agentHost->OnDebugEvent(static_cast<const PLUG_CB_DEBUGEVENT*>(callbackInfo));
    }

    void cbMenuEntry(CBTYPE, void* callbackInfo)
    {
        auto* info = static_cast<PLUG_CB_MENUENTRY*>(callbackInfo);
        if (!info) return;

        switch (info->hEntry)
        {
            case MENU_TRACE_START_JIT:
                StartUltraFastJitTrace(
                    g_cfgSkipSystemDlls, g_cfgMaxSteps, g_cfgStopAddr,
                    g_cfgSkipNonMain, g_cfgCaptureXmm, g_cfgCaptureStrings);
                break;
            case MENU_TRACE_START_SAFE:
                StartSafeDebuggerTrace(
                    g_cfgSkipSystemDlls, g_cfgMaxSteps, g_cfgStopAddr,
                    g_cfgSkipNonMain, g_cfgCaptureXmm, g_cfgCaptureStrings);
                break;
            case MENU_TRACE_START_IPT:
                StartIntelPtTrace(
                    g_cfgStopAddr,
                    g_cfgIptBufMb > 0 ? MbToTopaPow2(g_cfgIptBufMb) : 10,
                    g_cfgIptBufMb == 0);
                break;
            case MENU_TRACE_START_FS:
                StartFridaStalkerTrace(g_cfgStopAddr, g_cfgFsMode);
                break;
            case MENU_TRACE_START_FSSET:
            {
                char line[GUI_MAX_LINE_SIZE]{};
                std::snprintf(line, sizeof(line), "10");
                if (GuiGetLineWindow("Frida Stalker Set Samples per Group (uses <<FSSTART>> / <<FSEND>> comments)", line))
                {
                    uint32_t count = static_cast<uint32_t>(std::strtoul(line, nullptr, 0));
                    if (count == 0) count = 10;
                    if (g_ptSetRecorder)
                    {
                        g_ptSetRecorder->StartStalkerSession(
                            count,
                            tvbridge::FridaStalkerMode::Block, // In-host hitcount aggregation makes block fast & detects loop-count diffs
                            g_cfgSkipSystemDlls);
                    }
                }
                break;
            }
            case MENU_TOGGLE_FS_MODE:
                g_cfgFsMode = (g_cfgFsMode == tvbridge::FridaStalkerMode::Block)
                    ? tvbridge::FridaStalkerMode::Compile
                    : tvbridge::FridaStalkerMode::Block;
                SaveSettings();
                RefreshMenuLabels();
                _plugin_logprintf("[TraceViewerPlugin] Frida Stalker Mode set to: %s\n",
                    tvbridge::FridaStalkerModeName(g_cfgFsMode));
                break;
            case MENU_TRACE_START_PTSET:
            {
                char line[GUI_MAX_LINE_SIZE]{};
                std::snprintf(line, sizeof(line), "10");
                if (GuiGetLineWindow("PT-Set Samples per Group (uses <<PTSTART>> / <<PTEND>> comments)", line))
                {
                    uint32_t count = static_cast<uint32_t>(std::strtoul(line, nullptr, 0));
                    if (count == 0) count = 10;
                    if (g_ptSetRecorder)
                    {
                        g_ptSetRecorder->StartSession(
                            count,
                            g_cfgIptBufMb > 0 ? MbToTopaPow2(g_cfgIptBufMb) : 10,
                            g_cfgIptBufMb == 0,
                            g_cfgSkipSystemDlls);
                    }
                }
                break;
            }
            case MENU_TRACE_STOP:
                StopAllTraces();
                break;
            case MENU_SET_MAX_STEPS:
            {
                char line[GUI_MAX_LINE_SIZE]{};
                std::snprintf(line, sizeof(line), "%u", g_cfgMaxSteps);
                if (GuiGetLineWindow("TraceViewer Max Steps (0 = Unlimited)", line))
                {
                    g_cfgMaxSteps = static_cast<uint32_t>(std::strtoul(line, nullptr, 0));
                    SaveSettings();
                    RefreshMenuLabels();
                }
                break;
            }
            case MENU_SET_STOP_ADDR:
            {
                char line[GUI_MAX_LINE_SIZE]{};
                if (g_cfgStopAddr != 0)
                    std::snprintf(line, sizeof(line), "0x%llX", static_cast<unsigned long long>(g_cfgStopAddr));
                if (GuiGetLineWindow("TraceViewer Stop Address (0 or empty = None, supports expressions)", line))
                {
                    if (line[0] == '\0' || std::strcmp(line, "0") == 0)
                        g_cfgStopAddr = 0;
                    else
                    {
                        bool ok = false;
                        duint evalVal = DbgEval(line, &ok);
                        g_cfgStopAddr = ok ? static_cast<uint64_t>(evalVal) : std::strtoull(line, nullptr, 16);
                    }
                    RefreshMenuLabels();
                }
                break;
            }
            case MENU_SET_IPT_BUF:
            {
                char line[GUI_MAX_LINE_SIZE]{};
                std::snprintf(line, sizeof(line), "%u", g_cfgIptBufMb);
                if (GuiGetLineWindow("Intel PT Buffer/Thread MB (0=Auto, 1..16; clamped <=768 MB total)", line))
                {
                    unsigned long mb = std::strtoul(line, nullptr, 0);
                    if (mb > 16) mb = 16;
                    g_cfgIptBufMb = static_cast<uint32_t>(mb);
                    SaveSettings();
                    RefreshMenuLabels();
                }
                break;
            }
            case MENU_TOGGLE_SKIP_SYS:
                g_cfgSkipSystemDlls = !g_cfgSkipSystemDlls;
                SaveSettings();
                RefreshMenuLabels();
                break;
            case MENU_TOGGLE_MAIN_ONLY:
                g_cfgSkipNonMain = !g_cfgSkipNonMain;
                SaveSettings();
                RefreshMenuLabels();
                break;
            case MENU_TOGGLE_STRINGS:
                g_cfgCaptureStrings = !g_cfgCaptureStrings;
                SaveSettings();
                RefreshMenuLabels();
                break;
            case MENU_TOGGLE_XMM:
                g_cfgCaptureXmm = !g_cfgCaptureXmm;
                SaveSettings();
                RefreshMenuLabels();
                break;
            case MENU_TRACE_TO_SELECTION:
            {
                SELECTIONDATA sel{};
                if (GuiSelectionGet(GUI_DISASSEMBLY, &sel) && sel.start != 0)
                {
                    StartSafeDebuggerTrace(
                        g_cfgSkipSystemDlls, g_cfgMaxSteps, sel.start,
                        g_cfgSkipNonMain, g_cfgCaptureXmm, g_cfgCaptureStrings);
                }
                break;
            }
            case MENU_SYNC_RIP:
                g_moduleCache.Refresh();
                SendDebugStatePacket();
                break;
            case MENU_RECONNECT:
                g_pipeClient.ForceReconnect();
                break;
            default:
                break;
        }
    }

    bool cmdTvTrace(int argc, char** argv)
    {
        uint32_t maxSteps = g_cfgMaxSteps;
        bool skipSys = g_cfgSkipSystemDlls;
        uint64_t stopAddr = g_cfgStopAddr;

        if (argc >= 2) maxSteps = static_cast<uint32_t>(std::strtoul(argv[1], nullptr, 0));
        if (argc >= 3) skipSys = std::atoi(argv[2]) != 0;
        if (argc >= 4)
        {
            bool ok = false;
            duint val = DbgEval(argv[3], &ok);
            stopAddr = ok ? static_cast<uint64_t>(val) : std::strtoull(argv[3], nullptr, 16);
        }

        StartSafeDebuggerTrace(skipSys, maxSteps, stopAddr, g_cfgSkipNonMain, g_cfgCaptureXmm, g_cfgCaptureStrings);
        return true;
    }

    bool cmdTvJit(int argc, char** argv)
    {
        uint32_t maxSteps = g_cfgMaxSteps;
        bool skipSys = g_cfgSkipSystemDlls;
        uint64_t stopAddr = g_cfgStopAddr;

        if (argc >= 2) maxSteps = static_cast<uint32_t>(std::strtoul(argv[1], nullptr, 0));
        if (argc >= 3) skipSys = std::atoi(argv[2]) != 0;
        if (argc >= 4)
        {
            bool ok = false;
            duint val = DbgEval(argv[3], &ok);
            stopAddr = ok ? static_cast<uint64_t>(val) : std::strtoull(argv[3], nullptr, 16);
        }

        StartUltraFastJitTrace(skipSys, maxSteps, stopAddr, g_cfgSkipNonMain, g_cfgCaptureXmm, g_cfgCaptureStrings);
        return true;
    }

    bool cmdTvIpt(int argc, char** argv)
    {
        uint64_t stopAddr = g_cfgStopAddr;
        uint8_t topaPow2 = g_cfgIptBufMb > 0 ? MbToTopaPow2(g_cfgIptBufMb) : 10;
        bool autoScale = (g_cfgIptBufMb == 0);

        if (argc >= 2 && argv[1][0] != '\0' && std::strcmp(argv[1], "0") != 0)
        {
            bool ok = false;
            duint val = DbgEval(argv[1], &ok);
            stopAddr = ok ? static_cast<uint64_t>(val) : std::strtoull(argv[1], nullptr, 16);
        }
        if (argc >= 3)
        {
            unsigned long mb = std::strtoul(argv[2], nullptr, 0);
            topaPow2 = MbToTopaPow2(static_cast<uint32_t>(mb));
            autoScale = (mb == 0);
        }

        StartIntelPtTrace(stopAddr, topaPow2, autoScale);
        return true;
    }

    bool cmdTvIptSet(int argc, char** argv)
    {
        uint32_t count = 10;
        if (argc >= 2)
            count = static_cast<uint32_t>(std::strtoul(argv[1], nullptr, 0));
        if (count == 0) count = 10;
        return g_ptSetRecorder && g_ptSetRecorder->StartSession(
            count,
            g_cfgIptBufMb > 0 ? MbToTopaPow2(g_cfgIptBufMb) : 10,
            g_cfgIptBufMb == 0,
            g_cfgSkipSystemDlls);
    }

    bool cmdTvFs(int argc, char** argv)
    {
        uint64_t stopAddr = g_cfgStopAddr;
        tvbridge::FridaStalkerMode mode = g_cfgFsMode;

        if (argc >= 2 && argv[1][0] != '\0' && std::strcmp(argv[1], "0") != 0)
        {
            bool ok = false;
            duint val = DbgEval(argv[1], &ok);
            stopAddr = ok ? static_cast<uint64_t>(val) : std::strtoull(argv[1], nullptr, 16);
        }
        if (argc >= 3)
        {
            if (!ParseFridaStalkerModeArg(argv[2], mode))
            {
                _plugin_logputs("[TraceViewerPlugin] Usage: tvfs [stopAddr] [block|compile]");
                return false;
            }
        }

        StartFridaStalkerTrace(stopAddr, mode);
        return true;
    }

    bool cmdTvFsSet(int argc, char** argv)
    {
        uint32_t count = 10;
        tvbridge::FridaStalkerMode mode = tvbridge::FridaStalkerMode::Block; // In-host hitcount aggregation detects early loop exits too
        if (argc >= 2)
            count = static_cast<uint32_t>(std::strtoul(argv[1], nullptr, 0));
        if (count == 0) count = 10;
        if (argc >= 3)
        {
            if (!ParseFridaStalkerModeArg(argv[2], mode))
            {
                _plugin_logputs("[TraceViewerPlugin] Usage: tvfsset [count] [block|compile]");
                return false;
            }
        }
        return g_ptSetRecorder && g_ptSetRecorder->StartStalkerSession(
            count, mode, g_cfgSkipSystemDlls);
    }

    bool cmdTvSafe(int argc, char** argv)
    {
        uint32_t maxSteps = g_cfgMaxSteps;
        bool skipSys = g_cfgSkipSystemDlls;
        uint64_t stopAddr = g_cfgStopAddr;
        if (argc >= 2) maxSteps = static_cast<uint32_t>(std::strtoul(argv[1], nullptr, 0));
        if (argc >= 3) skipSys = std::atoi(argv[2]) != 0;
        StartSafeDebuggerTrace(skipSys, maxSteps, stopAddr, g_cfgSkipNonMain, g_cfgCaptureXmm, g_cfgCaptureStrings);
        return true;
    }

    bool cmdTvTo(int argc, char** argv)
    {
        if (argc < 2)
        {
            _plugin_logputs("[TraceViewerPlugin] Usage: tvto <address_or_expr>");
            return false;
        }
        bool ok = false;
        duint target = DbgEval(argv[1], &ok);
        uint64_t stopAddr = ok ? static_cast<uint64_t>(target) : std::strtoull(argv[1], nullptr, 16);
        if (stopAddr == 0) return false;
        StartSafeDebuggerTrace(g_cfgSkipSystemDlls, g_cfgMaxSteps, stopAddr, g_cfgSkipNonMain, g_cfgCaptureXmm, g_cfgCaptureStrings);
        return true;
    }

    bool cmdTvStop(int, char**)
    {
        StopAllTraces();
        return true;
    }

    bool cmdTvStatus(int, char**)
    {
        const char* mode = "Idle";
        uint64_t count = 0;
        if (g_stalkerTracer && g_stalkerTracer->IsTracing())
        {
            mode = "FridaStalker";
            count = g_stalkerTracer->CurrentEdgeCount();
        }
        else if (g_stalkerTracer && g_stalkerTracer->IsFinalizing())
        {
            mode = "FridaStalker-Finalizing";
            count = g_stalkerTracer->CurrentEdgeCount();
        }
        else if (g_iptTracer && g_iptTracer->IsTracing())
        {
            mode = "IntelPT";
            count = g_iptTracer->CurrentEdgeCount();
        }
        else if (g_iptTracer && g_iptTracer->IsDecoding())
        {
            mode = "IntelPT-Decoding";
            count = g_iptTracer->CurrentEdgeCount();
        }
        else if (g_agentHost && g_agentHost->IsTracing())
        {
            mode = "LegacyJIT";
            count = g_agentHost->CurrentStepCount();
        }
        else if (g_fastTracer && g_fastTracer->IsTracing())
        {
            mode = "FastTracer";
            count = g_fastTracer->CurrentStepCount();
        }
        _plugin_logprintf("[TraceViewerPlugin] Connected=%s, Tracing=%s (%s), Count=%llu\n",
            g_pipeClient.IsConnected() ? "yes" : "no",
            IsAnyTraceActive() ? "yes" : "no",
            mode,
            static_cast<unsigned long long>(count));
        if (g_agentHost && g_agentHost->IsTracing())
            g_agentHost->LogDetailedStatus();
        return true;
    }

    bool cmdTvThreads(int, char**)
    {
        if (!DbgIsDebugging())
        {
            _plugin_logputs("[TraceViewerPlugin] Not debugging.");
            return false;
        }
        if (DbgIsRunning())
        {
            _plugin_logputs("[TraceViewerPlugin] Debuggee is running; pause first before running tvthreads.");
            return false;
        }
        if (g_agentHost)
            g_agentHost->DumpProcessThreadsSummary();
        return true;
    }
}

extern "C" __declspec(dllexport) bool pluginit(PLUG_INITSTRUCT* initStruct)
{
    initStruct->pluginVersion = PLUGIN_VERSION;
    initStruct->sdkVersion = PLUG_SDKVERSION;
    std::strncpy(initStruct->pluginName, PLUGIN_NAME, sizeof(initStruct->pluginName) - 1);
    initStruct->pluginName[sizeof(initStruct->pluginName) - 1] = '\0';
    g_pluginHandle = initStruct->pluginHandle;

    LoadSettings();
    g_fastTracer = std::make_unique<tvbridge::FastTracer>(g_moduleCache, g_pipeClient);
    g_iptTracer = std::make_unique<tvbridge::IptTracer>(g_moduleCache, g_pipeClient);
    g_stalkerTracer = std::make_unique<tvbridge::FridaStalkerTracer>(g_moduleCache, g_pipeClient);
    g_ptSetRecorder = std::make_unique<tvbridge::PtSetRecorder>(*g_iptTracer, *g_stalkerTracer, g_moduleCache, g_pipeClient);
    g_agentHost = std::make_unique<tvbridge::AgentHost>(g_moduleCache, g_pipeClient);

    _plugin_registercallback(g_pluginHandle, CB_TRACEEXECUTE, cbTraceExecute);
    _plugin_registercallback(g_pluginHandle, CB_INITDEBUG, cbInitDebug);
    _plugin_registercallback(g_pluginHandle, CB_STOPDEBUG, cbStopDebug);
    _plugin_registercallback(g_pluginHandle, CB_CREATEPROCESS, cbCreateProcess);
    _plugin_registercallback(g_pluginHandle, CB_ATTACH, cbAttach);
    _plugin_registercallback(g_pluginHandle, CB_DETACH, cbDetach);
    _plugin_registercallback(g_pluginHandle, CB_EXITPROCESS, cbExitProcess);
    _plugin_registercallback(g_pluginHandle, CB_PAUSEDEBUG, cbPauseDebug);
    _plugin_registercallback(g_pluginHandle, CB_BREAKPOINT, cbBreakpoint);
    _plugin_registercallback(g_pluginHandle, CB_SYSTEMBREAKPOINT, cbSystemBreakpoint);
    _plugin_registercallback(g_pluginHandle, CB_RESUMEDEBUG, cbResumeDebug);
    _plugin_registercallback(g_pluginHandle, CB_STEPPED, cbStepped);
    _plugin_registercallback(g_pluginHandle, CB_LOADDLL, cbLoadUnloadDll);
    _plugin_registercallback(g_pluginHandle, CB_UNLOADDLL, cbLoadUnloadDll);
    _plugin_registercallback(g_pluginHandle, CB_DEBUGEVENT, cbDebugEvent);
    _plugin_registercallback(g_pluginHandle, CB_MENUENTRY, cbMenuEntry);

    _plugin_registercommand(g_pluginHandle, "tvtrace", cmdTvTrace, true);
    _plugin_registercommand(g_pluginHandle, "tvipt", cmdTvIpt, true);
    _plugin_registercommand(g_pluginHandle, "tviptset", cmdTvIptSet, true);
    _plugin_registercommand(g_pluginHandle, "tvfs", cmdTvFs, true);
    _plugin_registercommand(g_pluginHandle, "tvfsset", cmdTvFsSet, true);
    _plugin_registercommand(g_pluginHandle, "tvsafe", cmdTvSafe, true);
    _plugin_registercommand(g_pluginHandle, "tvto", cmdTvTo, true);
    _plugin_registercommand(g_pluginHandle, "tvjit", cmdTvJit, true);
    _plugin_registercommand(g_pluginHandle, "tvstop", cmdTvStop, false);
    _plugin_registercommand(g_pluginHandle, "tvstatus", cmdTvStatus, false);
    _plugin_registercommand(g_pluginHandle, "tvthreads", cmdTvThreads, false);

    g_pipeClient.Start([]() {
        g_moduleCache.Refresh();
        SendDebugStatePacket(tvbridge::MsgType::Hello);
    });
    StartCmdPipe();

    _plugin_logputs("[TraceViewerPlugin] Initialized (FastTracer Default + Intel PT Realtime + Legacy JIT via tvjit).");
    return true;
}

extern "C" __declspec(dllexport) bool plugstop()
{
    StopCmdPipe();
    _plugin_unregistercommand(g_pluginHandle, "tvtrace");
    _plugin_unregistercommand(g_pluginHandle, "tvipt");
    _plugin_unregistercommand(g_pluginHandle, "tviptset");
    _plugin_unregistercommand(g_pluginHandle, "tvfs");
    _plugin_unregistercommand(g_pluginHandle, "tvfsset");
    _plugin_unregistercommand(g_pluginHandle, "tvsafe");
    _plugin_unregistercommand(g_pluginHandle, "tvto");
    _plugin_unregistercommand(g_pluginHandle, "tvjit");
    _plugin_unregistercommand(g_pluginHandle, "tvstop");
    _plugin_unregistercommand(g_pluginHandle, "tvstatus");
    _plugin_unregistercommand(g_pluginHandle, "tvthreads");

    StopAllTraces();
    g_ptSetRecorder.reset();
    g_stalkerTracer.reset();
    g_iptTracer.reset();
    g_agentHost.reset();
    g_fastTracer.reset();
    g_pipeClient.Stop();
    g_moduleCache.Clear();
    return true;
}

extern "C" __declspec(dllexport) void plugsetup(PLUG_SETUPSTRUCT* setupStruct)
{
    g_hMenu = setupStruct->hMenu;
    g_hMenuDisasm = setupStruct->hMenuDisasm;

    _plugin_menuaddentry(g_hMenu, MENU_TRACE_START_SAFE, "Start Fast Trace (Safe Debugger)");
    _plugin_menuaddentry(g_hMenu, MENU_TRACE_START_FS, "Start Frida Stalker Trace (Single-Thread)");
    _plugin_menuaddentry(g_hMenu, MENU_TRACE_START_FSSET, "Start Frida Stalker Set Diff (A/B Auto-Restart)...");
    _plugin_menuaddentry(g_hMenu, MENU_TRACE_START_IPT, "Start Intel PT Trace (Branch-Only, Realtime)");
    _plugin_menuaddentry(g_hMenu, MENU_TRACE_START_PTSET, "Start Intel PT Set Diff (A/B Auto-Restart)...");
    _plugin_menuaddentry(g_hMenu, MENU_TRACE_STOP, "Stop Live Trace");
    _plugin_menuaddseparator(g_hMenu);
    _plugin_menuaddentry(g_hMenu, MENU_SET_MAX_STEPS, "Set Max Steps (Current: Unlimited)...");
    _plugin_menuaddentry(g_hMenu, MENU_SET_STOP_ADDR, "Set Stop Address (Current: None)...");
    _plugin_menuaddentry(g_hMenu, MENU_SET_IPT_BUF, "Set Intel PT Buffer/Thread (Current: Auto)...");
    _plugin_menuaddentry(g_hMenu, MENU_TOGGLE_FS_MODE, "Frida Stalker Mode: Block (Full Order)");
    _plugin_menuaddseparator(g_hMenu);
    _plugin_menuaddentry(g_hMenu, MENU_TOGGLE_SKIP_SYS, "Skip System DLLs (log API + args)");
    _plugin_menuaddentry(g_hMenu, MENU_TOGGLE_MAIN_ONLY, "Trace Main Module Only");
    _plugin_menuaddentry(g_hMenu, MENU_TOGGLE_STRINGS, "Preview API String Arguments");
    _plugin_menuaddentry(g_hMenu, MENU_TOGGLE_XMM, "Capture XMM Registers");
    _plugin_menuaddseparator(g_hMenu);
    _plugin_menuaddentry(g_hMenu, MENU_TRACE_START_JIT, "Start Legacy In-Process JIT Trace (Experimental)");
    _plugin_menuaddseparator(g_hMenu);
    _plugin_menuaddentry(g_hMenu, MENU_RECONNECT, "Reconnect to TraceViewer");

    if (g_hMenuDisasm >= 0)
    {
        _plugin_menuaddentry(g_hMenuDisasm, MENU_TRACE_START_SAFE, "TraceViewer: Fast Trace (Safe Debugger)");
        _plugin_menuaddentry(g_hMenuDisasm, MENU_TRACE_START_FS, "TraceViewer: Frida Stalker Trace (Single-Thread)");
        _plugin_menuaddentry(g_hMenuDisasm, MENU_TRACE_START_IPT, "TraceViewer: Intel PT Trace (Realtime)");
        _plugin_menuaddentry(g_hMenuDisasm, MENU_TRACE_TO_SELECTION, "TraceViewer: Trace Until Here");
        _plugin_menuaddentry(g_hMenuDisasm, MENU_TRACE_STOP, "TraceViewer: Stop Live Trace");
    }

    RefreshMenuLabels();
}
