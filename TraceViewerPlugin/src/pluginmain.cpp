#include "_plugins.h"
#include "_scriptapi_debug.h"
#include "BridgeProtocol.h"
#include "FastTracer.h"
#include "ModuleCache.h"
#include "PipeClient.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>

#define PLUGIN_NAME "TraceViewer Bridge"
#define PLUGIN_VERSION 1
#define SETTING_SECTION "TraceViewerBridge"

namespace
{
    int g_pluginHandle = 0;
    int g_hMenu = 0;
    int g_hMenuDisasm = 0;

    enum MenuItemId : int
    {
        MENU_TRACE_START = 1,
        MENU_TRACE_STOP = 2,
        MENU_SET_MAX_STEPS = 3,
        MENU_SET_STOP_ADDR = 4,
        MENU_TOGGLE_SKIP_SYS = 5,
        MENU_TOGGLE_MAIN_ONLY = 6,
        MENU_TOGGLE_STRINGS = 7,
        MENU_TOGGLE_XMM = 8,
        MENU_TRACE_TO_SELECTION = 9,
        MENU_SYNC_RIP = 10,
        MENU_RECONNECT = 11,
    };

    // Persistent x64dbg-side tracer configuration (0 maxSteps = Unlimited!)
    uint32_t g_cfgMaxSteps = 0;
    uint64_t g_cfgStopAddr = 0;
    bool g_cfgSkipSystemDlls = true;
    bool g_cfgSkipNonMain = false;
    bool g_cfgCaptureStrings = true;
    bool g_cfgCaptureXmm = false;

    tvbridge::ModuleCache g_moduleCache;
    tvbridge::PipeClient g_pipeClient;
    std::unique_ptr<tvbridge::FastTracer> g_tracer;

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
    }

    void SaveSettings()
    {
        BridgeSettingSetUint(SETTING_SECTION, "MaxSteps", g_cfgMaxSteps);
        BridgeSettingSetUint(SETTING_SECTION, "SkipSystemDlls", g_cfgSkipSystemDlls ? 1 : 0);
        BridgeSettingSetUint(SETTING_SECTION, "SkipNonMain", g_cfgSkipNonMain ? 1 : 0);
        BridgeSettingSetUint(SETTING_SECTION, "CaptureStrings", g_cfgCaptureStrings ? 1 : 0);
        BridgeSettingSetUint(SETTING_SECTION, "CaptureXmm", g_cfgCaptureXmm ? 1 : 0);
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

        _plugin_menuentrysetchecked(g_pluginHandle, MENU_TOGGLE_SKIP_SYS, g_cfgSkipSystemDlls);
        _plugin_menuentrysetchecked(g_pluginHandle, MENU_TOGGLE_MAIN_ONLY, g_cfgSkipNonMain);
        _plugin_menuentrysetchecked(g_pluginHandle, MENU_TOGGLE_STRINGS, g_cfgCaptureStrings);
        _plugin_menuentrysetchecked(g_pluginHandle, MENU_TOGGLE_XMM, g_cfgCaptureXmm);
    }

    void SendDebugStatePacket(tvbridge::MsgType msgType = tvbridge::MsgType::DebugState)
    {
        if (!g_pipeClient.IsConnected()) return;

        bool debugging = DbgIsDebugging();
        bool running = debugging && DbgIsRunning();
        bool tracing = g_tracer && g_tracer->IsTracing();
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
            tvbridge::AppendU8(payload, 0);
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
            tvbridge::AppendU8(payload, 0);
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

    void StartFastTraceWithConfig(bool skipSystemDlls, uint32_t maxSteps, uint64_t stopAddr,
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
        if (!g_tracer) return;

        tvbridge::TraceStartConfig cfg{};
        cfg.maxSteps = maxSteps; // 0 = Unlimited!
        cfg.stopAddress = stopAddr;
        cfg.skipSystemDlls = skipSystemDlls;
        cfg.skipNonMainModule = skipNonMain;
        cfg.captureXmm = captureXmm;
        cfg.captureApiStrings = captureStrings;

        if (!g_tracer->StartTrace(cfg))
        {
            _plugin_logputs("[TraceViewerPlugin] A trace is already running.");
            SendStatusLog("A trace is already running.");
        }
        else
        {
            if (cfg.maxSteps == 0)
                _plugin_logprintf("[TraceViewerPlugin] Fast live trace started (max=Unlimited, stop=0x%llX, skipSys=%d, mainOnly=%d).\n",
                    static_cast<unsigned long long>(cfg.stopAddress), cfg.skipSystemDlls ? 1 : 0, cfg.skipNonMainModule ? 1 : 0);
            else
                _plugin_logprintf("[TraceViewerPlugin] Fast live trace started (max=%u, stop=0x%llX, skipSys=%d, mainOnly=%d).\n",
                    cfg.maxSteps, static_cast<unsigned long long>(cfg.stopAddress), cfg.skipSystemDlls ? 1 : 0, cfg.skipNonMainModule ? 1 : 0);
            SendDebugStatePacket();
        }
    }

    void HandleIncomingMessage(tvbridge::MsgType type, const uint8_t* payload, size_t len)
    {
        using tvbridge::MsgType;

        switch (type)
        {
            case MsgType::CmdStartTrace:
            {
                if (len < sizeof(tvbridge::CmdStartTracePayload)) break;
                tvbridge::CmdStartTracePayload req{};
                std::memcpy(&req, payload, sizeof(req));
                StartFastTraceWithConfig(
                    req.skipSystemDlls != 0,
                    req.maxSteps,
                    req.stopAddress,
                    req.skipNonMainModule != 0,
                    req.captureXmm != 0,
                    req.captureApiStrings != 0);
                break;
            }
            case MsgType::CmdStopTrace:
            {
                if (g_tracer)
                {
                    g_tracer->RequestStop();
                    _plugin_logputs("[TraceViewerPlugin] Stop requested from TraceViewer.");
                }
                break;
            }
            case MsgType::CmdJumpDisasm:
            {
                size_t off = 0;
                uint64_t addr = 0;
                if (tvbridge::ReadU64(payload, len, off, addr) && DbgIsDebugging())
                {
                    GuiExecuteOnGuiThreadEx([](void* ud) {
                        duint va = reinterpret_cast<duint>(ud);
                        GuiDisasmAt(va, DbgValFromString("cip"));
                        GuiShowCpu();
                    }, reinterpret_cast<void*>(static_cast<uintptr_t>(addr)));
                }
                break;
            }
            case MsgType::CmdToggleBp:
            {
                size_t off = 0;
                uint64_t addr = 0;
                if (tvbridge::ReadU64(payload, len, off, addr) && DbgIsDebugging())
                {
                    duint va = static_cast<duint>(addr);
                    if ((DbgGetBpxTypeAt(va) & bp_normal) != 0)
                        Script::Debug::DeleteBreakpoint(va);
                    else
                        Script::Debug::SetBreakpoint(va);

                    GuiUpdateBreakpointsView();
                    GuiUpdateDisassemblyView();
                }
                break;
            }
            case MsgType::CmdSetComment:
            {
                size_t off = 0;
                uint64_t addr = 0;
                std::string text;
                if (tvbridge::ReadU64(payload, len, off, addr) &&
                    tvbridge::ReadStr16(payload, len, off, text) &&
                    DbgIsDebugging())
                {
                    DbgSetCommentAt(static_cast<duint>(addr), text.c_str());
                    GuiUpdateDisassemblyView();
                }
                break;
            }
            case MsgType::CmdSyncRequest:
            {
                g_moduleCache.Refresh();
                SendDebugStatePacket(MsgType::DebugState);
                break;
            }
            case MsgType::CmdStepInto:
            {
                if (DbgIsDebugging() && !DbgIsRunning() && !(g_tracer && g_tracer->IsTracing()))
                    DbgCmdExec("sti");
                break;
            }
            case MsgType::CmdStepOver:
            {
                if (DbgIsDebugging() && !DbgIsRunning() && !(g_tracer && g_tracer->IsTracing()))
                    DbgCmdExec("sto");
                break;
            }
            case MsgType::CmdRun:
            {
                if (DbgIsDebugging() && !DbgIsRunning() && !(g_tracer && g_tracer->IsTracing()))
                    DbgCmdExec("run");
                break;
            }
            case MsgType::CmdPause:
            {
                if (DbgIsDebugging())
                {
                    if (g_tracer && g_tracer->IsTracing())
                        g_tracer->RequestStop();
                    else if (DbgIsRunning())
                        DbgCmdExec("pause");
                }
                break;
            }
            default:
                break;
        }
    }

    void cbTraceExecute(CBTYPE, void* callbackInfo)
    {
        if (g_tracer)
            g_tracer->OnTraceExecute(static_cast<PLUG_CB_TRACEEXECUTE*>(callbackInfo));
    }

    void cbInitDebug(CBTYPE, void*)
    {
        g_moduleCache.Refresh();
        SendDebugStatePacket();
    }

    void cbStopDebug(CBTYPE, void*)
    {
        if (g_tracer) g_tracer->RequestStop();
        g_moduleCache.Clear();
        SendDebugStatePacket();
    }

    void cbPauseDebug(CBTYPE, void*)
    {
        if (g_tracer && g_tracer->IsTracing()) return;
        SendDebugStatePacket();
    }

    void cbResumeDebug(CBTYPE, void*)
    {
        if (g_tracer && g_tracer->IsTracing()) return;
        SendDebugStatePacket();
    }

    void cbStepped(CBTYPE, void*)
    {
        if (g_tracer && g_tracer->IsTracing()) return;
        SendDebugStatePacket();
    }

    void cbLoadUnloadDll(CBTYPE, void*)
    {
        g_moduleCache.Refresh();
    }

    void cbMenuEntry(CBTYPE, void* callbackInfo)
    {
        auto* info = static_cast<PLUG_CB_MENUENTRY*>(callbackInfo);
        if (!info) return;

        switch (info->hEntry)
        {
            case MENU_TRACE_START:
                StartFastTraceWithConfig(
                    g_cfgSkipSystemDlls,
                    g_cfgMaxSteps,
                    g_cfgStopAddr,
                    g_cfgSkipNonMain,
                    g_cfgCaptureXmm,
                    g_cfgCaptureStrings);
                break;
            case MENU_TRACE_STOP:
                if (g_tracer) g_tracer->RequestStop();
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
                    _plugin_logprintf("[TraceViewerPlugin] MaxSteps set to %s\n",
                        g_cfgMaxSteps == 0 ? "Unlimited" : line);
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
                    {
                        g_cfgStopAddr = 0;
                    }
                    else
                    {
                        bool ok = false;
                        duint evalVal = DbgEval(line, &ok);
                        g_cfgStopAddr = ok ? static_cast<uint64_t>(evalVal) : std::strtoull(line, nullptr, 16);
                    }
                    RefreshMenuLabels();
                    _plugin_logprintf("[TraceViewerPlugin] StopAddress set to 0x%llX\n",
                        static_cast<unsigned long long>(g_cfgStopAddr));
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
                    StartFastTraceWithConfig(
                        g_cfgSkipSystemDlls,
                        g_cfgMaxSteps,
                        sel.start,
                        g_cfgSkipNonMain,
                        g_cfgCaptureXmm,
                        g_cfgCaptureStrings);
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

        if (argc >= 2)
            maxSteps = static_cast<uint32_t>(std::strtoul(argv[1], nullptr, 0));
        if (argc >= 3)
            skipSys = std::atoi(argv[2]) != 0;
        if (argc >= 4)
        {
            bool ok = false;
            duint val = DbgEval(argv[3], &ok);
            stopAddr = ok ? static_cast<uint64_t>(val) : std::strtoull(argv[3], nullptr, 16);
        }

        StartFastTraceWithConfig(skipSys, maxSteps, stopAddr, g_cfgSkipNonMain, g_cfgCaptureXmm, g_cfgCaptureStrings);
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
        if (stopAddr == 0)
        {
            _plugin_logputs("[TraceViewerPlugin] Invalid target address.");
            return false;
        }
        StartFastTraceWithConfig(g_cfgSkipSystemDlls, g_cfgMaxSteps, stopAddr, g_cfgSkipNonMain, g_cfgCaptureXmm, g_cfgCaptureStrings);
        return true;
    }

    bool cmdTvStop(int, char**)
    {
        if (g_tracer) g_tracer->RequestStop();
        return true;
    }

    bool cmdTvStatus(int, char**)
    {
        _plugin_logprintf("[TraceViewerPlugin] Connected=%s, Tracing=%s, Steps=%u, MaxSteps=%u (0=Unlimited), StopAddr=0x%llX, SkipSys=%d, MainOnly=%d\n",
            g_pipeClient.IsConnected() ? "yes" : "no",
            (g_tracer && g_tracer->IsTracing()) ? "yes" : "no",
            g_tracer ? g_tracer->CurrentStepCount() : 0u,
            g_cfgMaxSteps,
            static_cast<unsigned long long>(g_cfgStopAddr),
            g_cfgSkipSystemDlls ? 1 : 0,
            g_cfgSkipNonMain ? 1 : 0);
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
    g_tracer = std::make_unique<tvbridge::FastTracer>(g_moduleCache, g_pipeClient);

    _plugin_registercallback(g_pluginHandle, CB_TRACEEXECUTE, cbTraceExecute);
    _plugin_registercallback(g_pluginHandle, CB_INITDEBUG, cbInitDebug);
    _plugin_registercallback(g_pluginHandle, CB_STOPDEBUG, cbStopDebug);
    _plugin_registercallback(g_pluginHandle, CB_PAUSEDEBUG, cbPauseDebug);
    _plugin_registercallback(g_pluginHandle, CB_RESUMEDEBUG, cbResumeDebug);
    _plugin_registercallback(g_pluginHandle, CB_STEPPED, cbStepped);
    _plugin_registercallback(g_pluginHandle, CB_LOADDLL, cbLoadUnloadDll);
    _plugin_registercallback(g_pluginHandle, CB_UNLOADDLL, cbLoadUnloadDll);
    _plugin_registercallback(g_pluginHandle, CB_MENUENTRY, cbMenuEntry);

    _plugin_registercommand(g_pluginHandle, "tvtrace", cmdTvTrace, true);
    _plugin_registercommand(g_pluginHandle, "tvto", cmdTvTo, true);
    _plugin_registercommand(g_pluginHandle, "tvstop", cmdTvStop, false);
    _plugin_registercommand(g_pluginHandle, "tvstatus", cmdTvStatus, false);

    g_pipeClient.Start(HandleIncomingMessage, []() {
        g_moduleCache.Refresh();
        SendDebugStatePacket(tvbridge::MsgType::Hello);
    });

    _plugin_logputs("[TraceViewerPlugin] Initialized. Pipe client connecting to \\\\.\\pipe\\TraceViewerBridge");
    return true;
}

extern "C" __declspec(dllexport) bool plugstop()
{
    _plugin_unregistercommand(g_pluginHandle, "tvtrace");
    _plugin_unregistercommand(g_pluginHandle, "tvto");
    _plugin_unregistercommand(g_pluginHandle, "tvstop");
    _plugin_unregistercommand(g_pluginHandle, "tvstatus");

    if (g_tracer)
    {
        g_tracer->RequestStop();
        g_tracer.reset();
    }
    g_pipeClient.Stop();
    g_moduleCache.Clear();
    return true;
}

extern "C" __declspec(dllexport) void plugsetup(PLUG_SETUPSTRUCT* setupStruct)
{
    g_hMenu = setupStruct->hMenu;
    g_hMenuDisasm = setupStruct->hMenuDisasm;

    _plugin_menuaddentry(g_hMenu, MENU_TRACE_START, "Start Fast Live Trace");
    _plugin_menuaddentry(g_hMenu, MENU_TRACE_STOP, "Stop Live Trace");
    _plugin_menuaddseparator(g_hMenu);
    _plugin_menuaddentry(g_hMenu, MENU_SET_MAX_STEPS, "Set Max Steps (Current: Unlimited)...");
    _plugin_menuaddentry(g_hMenu, MENU_SET_STOP_ADDR, "Set Stop Address (Current: None)...");
    _plugin_menuaddentry(g_hMenu, MENU_TOGGLE_SKIP_SYS, "Skip System DLLs (log API + args)");
    _plugin_menuaddentry(g_hMenu, MENU_TOGGLE_MAIN_ONLY, "Trace Main Module Only");
    _plugin_menuaddentry(g_hMenu, MENU_TOGGLE_STRINGS, "Preview API String Arguments");
    _plugin_menuaddentry(g_hMenu, MENU_TOGGLE_XMM, "Capture XMM Registers");
    _plugin_menuaddseparator(g_hMenu);
    _plugin_menuaddentry(g_hMenu, MENU_SYNC_RIP, "Sync Current RIP to TraceViewer");
    _plugin_menuaddentry(g_hMenu, MENU_RECONNECT, "Reconnect to TraceViewer");

    if (g_hMenuDisasm >= 0)
    {
        _plugin_menuaddentry(g_hMenuDisasm, MENU_TRACE_START, "TraceViewer: Start Fast Live Trace");
        _plugin_menuaddentry(g_hMenuDisasm, MENU_TRACE_TO_SELECTION, "TraceViewer: Trace Until Here");
        _plugin_menuaddentry(g_hMenuDisasm, MENU_TRACE_STOP, "TraceViewer: Stop Live Trace");
        _plugin_menuaddentry(g_hMenuDisasm, MENU_SYNC_RIP, "TraceViewer: Sync State");
    }

    RefreshMenuLabels();
}
