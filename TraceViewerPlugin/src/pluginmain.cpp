#include "_plugins.h"
#include "_scriptapi_debug.h"
#include "AgentHost.h"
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
    };

    uint32_t g_cfgMaxSteps = 0; // 0 = Unlimited
    uint64_t g_cfgStopAddr = 0;
    bool g_cfgSkipSystemDlls = true;
    bool g_cfgSkipNonMain = false;
    bool g_cfgCaptureStrings = true;
    bool g_cfgCaptureXmm = false;

    tvbridge::ModuleCache g_moduleCache;
    tvbridge::PipeClient g_pipeClient;
    std::unique_ptr<tvbridge::FastTracer> g_fastTracer;
    std::unique_ptr<tvbridge::AgentHost> g_agentHost;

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

    bool IsAnyTraceActive()
    {
        return (g_agentHost && g_agentHost->IsTracing()) ||
               (g_fastTracer && g_fastTracer->IsTracing());
    }

    void SendDebugStatePacket(tvbridge::MsgType msgType = tvbridge::MsgType::DebugState)
    {
        if (!g_pipeClient.IsConnected()) return;

        bool debugging = DbgIsDebugging();
        bool running = debugging && DbgIsRunning();
        bool tracing = IsAnyTraceActive();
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
        if (!DbgIsDebugging() || DbgIsRunning() || IsAnyTraceActive())
            return;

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

    void StopAllTraces()
    {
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

    void cbExitProcess(CBTYPE, void*)
    {
        if (g_agentHost && g_agentHost->IsTracing())
            g_agentHost->ForceStopOnDebugEnd("Process exited");
        if (g_fastTracer && g_fastTracer->IsTracing())
        {
            g_fastTracer->RequestStop();
            g_fastTracer->OnExternalPauseOrStop("Process exited");
        }
    }

    void cbPauseDebug(CBTYPE, void*)
    {
        if (g_fastTracer && g_fastTracer->IsTitanActive())
        {
            g_fastTracer->RequestStop();
            g_fastTracer->OnExternalPauseOrStop("Paused by debugger/exception");
        }
        SendDebugStatePacket();
    }

    void cbBreakpoint(CBTYPE, void*)
    {
        if (g_fastTracer && g_fastTracer->IsTitanActive())
        {
            g_fastTracer->RequestStop();
            g_fastTracer->OnExternalPauseOrStop("Hit breakpoint");
        }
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
                    StartUltraFastJitTrace(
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

        StartUltraFastJitTrace(skipSys, maxSteps, stopAddr, g_cfgSkipNonMain, g_cfgCaptureXmm, g_cfgCaptureStrings);
        return true;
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
        StartUltraFastJitTrace(g_cfgSkipSystemDlls, g_cfgMaxSteps, stopAddr, g_cfgSkipNonMain, g_cfgCaptureXmm, g_cfgCaptureStrings);
        return true;
    }

    bool cmdTvStop(int, char**)
    {
        StopAllTraces();
        return true;
    }

    bool cmdTvStatus(int, char**)
    {
        uint32_t steps = (g_agentHost && g_agentHost->IsTracing())
            ? g_agentHost->CurrentStepCount()
            : (g_fastTracer ? g_fastTracer->CurrentStepCount() : 0u);
        _plugin_logprintf("[TraceViewerPlugin] Connected=%s, Tracing=%s (%s), Steps=%u\n",
            g_pipeClient.IsConnected() ? "yes" : "no",
            IsAnyTraceActive() ? "yes" : "no",
            (g_agentHost && g_agentHost->IsTracing()) ? "JIT" : "TitanEngine",
            steps);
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
    g_agentHost = std::make_unique<tvbridge::AgentHost>(g_moduleCache, g_pipeClient);

    _plugin_registercallback(g_pluginHandle, CB_TRACEEXECUTE, cbTraceExecute);
    _plugin_registercallback(g_pluginHandle, CB_INITDEBUG, cbInitDebug);
    _plugin_registercallback(g_pluginHandle, CB_STOPDEBUG, cbStopDebug);
    _plugin_registercallback(g_pluginHandle, CB_EXITPROCESS, cbExitProcess);
    _plugin_registercallback(g_pluginHandle, CB_PAUSEDEBUG, cbPauseDebug);
    _plugin_registercallback(g_pluginHandle, CB_BREAKPOINT, cbBreakpoint);
    _plugin_registercallback(g_pluginHandle, CB_RESUMEDEBUG, cbResumeDebug);
    _plugin_registercallback(g_pluginHandle, CB_STEPPED, cbStepped);
    _plugin_registercallback(g_pluginHandle, CB_LOADDLL, cbLoadUnloadDll);
    _plugin_registercallback(g_pluginHandle, CB_UNLOADDLL, cbLoadUnloadDll);
    _plugin_registercallback(g_pluginHandle, CB_DEBUGEVENT, cbDebugEvent);
    _plugin_registercallback(g_pluginHandle, CB_MENUENTRY, cbMenuEntry);

    _plugin_registercommand(g_pluginHandle, "tvtrace", cmdTvTrace, true);
    _plugin_registercommand(g_pluginHandle, "tvsafe", cmdTvSafe, true);
    _plugin_registercommand(g_pluginHandle, "tvto", cmdTvTo, true);
    _plugin_registercommand(g_pluginHandle, "tvstop", cmdTvStop, false);
    _plugin_registercommand(g_pluginHandle, "tvstatus", cmdTvStatus, false);
    _plugin_registercommand(g_pluginHandle, "tvthreads", cmdTvThreads, false);

    g_pipeClient.Start([]() {
        g_moduleCache.Refresh();
        SendDebugStatePacket(tvbridge::MsgType::Hello);
    });

    _plugin_logputs("[TraceViewerPlugin] Initialized (In-Process JIT Agent + Safe TitanEngine Fallback).");
    return true;
}

extern "C" __declspec(dllexport) bool plugstop()
{
    _plugin_unregistercommand(g_pluginHandle, "tvtrace");
    _plugin_unregistercommand(g_pluginHandle, "tvsafe");
    _plugin_unregistercommand(g_pluginHandle, "tvto");
    _plugin_unregistercommand(g_pluginHandle, "tvstop");
    _plugin_unregistercommand(g_pluginHandle, "tvstatus");
    _plugin_unregistercommand(g_pluginHandle, "tvthreads");

    StopAllTraces();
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

    _plugin_menuaddentry(g_hMenu, MENU_TRACE_START_JIT, "Start Ultra-Fast Trace (In-Process JIT)");
    _plugin_menuaddentry(g_hMenu, MENU_TRACE_START_SAFE, "Start Safe Debugger Trace (Fast Stepping)");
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
        _plugin_menuaddentry(g_hMenuDisasm, MENU_TRACE_START_JIT, "TraceViewer: Ultra-Fast JIT Trace");
        _plugin_menuaddentry(g_hMenuDisasm, MENU_TRACE_TO_SELECTION, "TraceViewer: Trace Until Here");
        _plugin_menuaddentry(g_hMenuDisasm, MENU_TRACE_STOP, "TraceViewer: Stop Live Trace");
    }

    RefreshMenuLabels();
}
