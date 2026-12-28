#include "IptTracer.h"

#include "_scriptapi_debug.h"
#include <intel-pt.h>

#include <Windows.h>
#include <TlHelp32.h>
#include <winioctl.h>
#include <intrin.h>
#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <cstring>

#pragma warning(push)
#pragma warning(disable: 4201 4214)

namespace
{
    enum IPT_INPUT_TYPE : ULONG
    {
        IptGetTraceVersion = 0,
        IptGetProcessTraceSize = 1,
        IptGetProcessTrace = 2,
        IptStartCoreTracing = 3,
        IptRegisterExtendedImageForTracing = 4,
        IptStartProcessTrace = 5,
        IptStopProcessTrace = 6,
        IptPauseThreadTrace = 7,
        IptResumeThreadTrace = 8,
        IptQueryProcessTrace = 9,
        IptQueryCoreTrace = 10,
        IptStopTraceOnEachCore = 12,
        IptConfigureThreadAddressFilterRange = 13,
        IptQueryThreadAddressFilterRange = 14,
        IptQueryThreadTraceStopRangeEntered = 15,
    };

    enum IPT_MODE_SETTINGS : ULONGLONG
    {
        IptCtlUserModeOnly = 0,
        IptCtlKernelModeOnly = 1,
        IptCtlUserAndKernelMode = 2,
    };

    enum IPT_TIMING_SETTINGS : ULONG
    {
        IptNoTimingPackets = 0,
        IptEnableMtcPackets = 1,
        IptEnableCycPackets = 2,
    };

    enum IPT_FILTER_RANGE_SETTINGS : ULONG
    {
        IptFilterRangeDisable = 0,
        IptFilterRangeIp = 1,
        IptFilterRangeTraceStop = 2,
    };

    union IPT_OPTIONS
    {
        struct
        {
            DWORDLONG OptionVersion : 4;
            DWORDLONG TimingSettings : 4;
            DWORDLONG MtcFrequency : 4;
            DWORDLONG CycThreshold : 4;
            DWORDLONG TopaPagesPow2 : 4;
            DWORDLONG MatchSettings : 3;
            DWORDLONG Inherit : 1;
            DWORDLONG ModeSettings : 4;
            DWORDLONG Reserved : 36;
        };
        DWORDLONG AsULonglong;
    };
    static_assert(sizeof(IPT_OPTIONS) == 8, "IPT_OPTIONS size mismatch");

    struct IPT_INPUT_BUFFER
    {
        ULONG BufferMajorVersion;
        ULONG BufferMinorVersion;
        IPT_INPUT_TYPE InputType;
        union
        {
            struct
            {
                USHORT TraceVersion;
                ULONG64 ProcessHandle;
            } GetProcessIptTraceSize;
            struct
            {
                USHORT TraceVersion;
                ULONG64 ProcessHandle;
            } GetProcessIptTrace;
            struct
            {
                ULONG64 ProcessHandle;
                IPT_OPTIONS Options;
            } StartProcessIptTrace;
            struct
            {
                ULONG64 ProcessHandle;
            } StopProcessIptTrace;
            struct
            {
                ULONG64 ThreadHandle;
            } PauseThreadIptTrace;
            struct
            {
                ULONG64 ThreadHandle;
            } ResumeThreadIptTrace;
            struct
            {
                ULONG64 ThreadHandle;
                ULONG RangeIndex;
                ULONG RangeConfig;
                ULONG64 StartAddress;
                ULONG64 EndAddress;
            } ConfigureThreadAddressFilterRange;
        };
    };
    static_assert(sizeof(IPT_INPUT_BUFFER) == 0x30, "IPT_INPUT_BUFFER size mismatch");

    struct IPT_TRACE_DATA
    {
        WORD TraceVersion;
        WORD ValidTrace;
        ULONG TraceSize;
        BYTE TraceData[1];
    };

    struct IPT_TRACE_HEADER
    {
        DWORD64 ThreadId;
        IPT_TIMING_SETTINGS TimingSettings;
        DWORD MtcFrequency;
        DWORD FrequencyToTscRatio;
        DWORD RingBufferOffset;
        DWORD TraceSize;
        BYTE Trace[1];
    };

    struct IPT_OUTPUT_BUFFER
    {
        union
        {
            struct { ULONG BufferMajorVersion; ULONG BufferMinorVersion; } GetBufferMajorVersion;
            struct { USHORT TraceVersion; } GetTraceVersion;
            struct { USHORT TraceVersion; ULONGLONG TraceSize; } GetTraceSize;
            IPT_TRACE_DATA GetTrace;
            struct { ULONG RangeConfig; ULONG64 StartAddress; ULONG64 EndAddress; } QueryThreadAddressFilterRange;
        };
    };
    static_assert(sizeof(IPT_OUTPUT_BUFFER) == 0x18, "IPT_OUTPUT_BUFFER size mismatch");

    constexpr DWORD kIoctlIptRequest = CTL_CODE(FILE_DEVICE_UNKNOWN, 1, METHOD_BUFFERED, FILE_ANY_ACCESS);
    constexpr DWORD kIoctlIptReadTrace = CTL_CODE(FILE_DEVICE_UNKNOWN, 1, METHOD_OUT_DIRECT, FILE_ANY_ACCESS);
    constexpr size_t kPageSize = 4096;

    void InitIptBuf(IPT_INPUT_BUFFER& buf, IPT_INPUT_TYPE type)
    {
        std::memset(&buf, 0, sizeof(buf));
        buf.BufferMajorVersion = 1;
        buf.BufferMinorVersion = 0;
        buf.InputType = type;
    }

    bool HasIntelPtSupport()
    {
        int regs[4]{};
        __cpuidex(regs, 0, 0);
        if (regs[0] < 7)
            return false;
        __cpuidex(regs, 7, 0);
        return (regs[1] & (1 << 25)) != 0;
    }

    uint32_t QueryMaxHwIpFilterRanges()
    {
        int maxLeaf[4]{};
        __cpuidex(maxLeaf, 0, 0);
        if (maxLeaf[0] < 0x14)
            return 0;

        int pt0[4]{};
        __cpuidex(pt0, 0x14, 0);
        // EBX[2] indicates IP filtering, TraceStop filtering, and MSR preservation
        if ((pt0[1] & (1 << 2)) == 0)
            return 0;
        if (pt0[0] < 1)
            return 0;

        int pt1[4]{};
        __cpuidex(pt1, 0x14, 1);
        uint32_t numRanges = static_cast<uint32_t>(pt1[0] & 0x7);
        return std::min<uint32_t>(numRanges, 4u);
    }

    bool IsRecoverableTopaStartError(DWORD err, uint8_t curPow2)
    {
        if (err == ERROR_INSUFFICIENT_BUFFER ||
            err == ERROR_NO_SYSTEM_RESOURCES ||
            err == ERROR_NOT_ENOUGH_MEMORY ||
            err == ERROR_COMMITMENT_LIMIT)
        {
            return curPow2 > 6; // step down to at least 256 KB/thread on memory pressure
        }
        if (err == ERROR_INVALID_PARAMETER)
        {
            return curPow2 > 10; // older ipt.sys builds may reject > 4 MB/thread
        }
        return false;
    }

    void DisableThreadIpFilterRanges(HANDLE hIpt, HANDLE hThread, uint32_t count)
    {
        if (!hIpt || hIpt == INVALID_HANDLE_VALUE || !hThread || count == 0)
            return;
        IPT_INPUT_BUFFER in{};
        IPT_OUTPUT_BUFFER out{};
        DWORD returned = 0;
        for (uint32_t i = 0; i < count; ++i)
        {
            InitIptBuf(in, IptConfigureThreadAddressFilterRange);
            in.ConfigureThreadAddressFilterRange.ThreadHandle = reinterpret_cast<ULONG64>(hThread);
            in.ConfigureThreadAddressFilterRange.RangeIndex = i;
            in.ConfigureThreadAddressFilterRange.RangeConfig = IptFilterRangeDisable;
            in.ConfigureThreadAddressFilterRange.StartAddress = 0;
            in.ConfigureThreadAddressFilterRange.EndAddress = 0;
            DeviceIoControl(hIpt, kIoctlIptRequest, &in, sizeof(in), &out, sizeof(out), &returned, nullptr);
        }
    }

    bool IsProcessElevated()
    {
        BOOL isAdmin = FALSE;
        SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
        PSID adminGroup = nullptr;
        if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
            0, 0, 0, 0, 0, 0, &adminGroup))
        {
            CheckTokenMembership(nullptr, adminGroup, &isAdmin);
            FreeSid(adminGroup);
        }
        return isAdmin != FALSE;
    }

    void TryEnsureIptServiceRunning()
    {
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!scm)
            return;
        SC_HANDLE svc = OpenServiceW(scm, L"IPT", SERVICE_START | SERVICE_QUERY_STATUS);
        if (svc)
        {
            SERVICE_STATUS st{};
            if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED)
            {
                StartServiceW(svc, 0, nullptr);
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }

    bool HasEnabledUserBpAt(duint addr)
    {
        if (addr == 0)
            return false;
        if (DbgFunctions() && DbgFunctions()->GetBridgeBp)
        {
            BRIDGEBP bp{};
            if (DbgFunctions()->GetBridgeBp(bp_normal, addr, &bp) && bp.enabled)
                return true;
            if (DbgFunctions()->GetBridgeBp(bp_hardware, addr, &bp) && bp.enabled)
                return true;
            return false;
        }
        return (DbgGetBpxTypeAt(addr) & (bp_normal | bp_hardware)) != 0;
    }

    uint32_t CountProcessThreads(uint32_t pid)
    {
        if (pid == 0)
            return 1;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE)
            return 1;
        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        uint32_t count = 0;
        if (Thread32First(snap, &te))
        {
            do
            {
                if (te.th32OwnerProcessID == pid)
                    ++count;
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);
        return (count > 0) ? count : 1;
    }

    bool IsExecutableProtect(DWORD protect)
    {
        if ((protect & PAGE_NOACCESS) != 0 || (protect & PAGE_GUARD) != 0)
            return false;
        DWORD p = protect & 0xFF;
        return p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ ||
               p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
    }

    bool IsSystemAddressInList(const std::vector<tvbridge::CachedModule>& mods, uint64_t addr)
    {
        if (mods.empty())
            return false;
        auto it = std::upper_bound(mods.begin(), mods.end(), static_cast<duint>(addr),
            [](duint a, const tvbridge::CachedModule& m) { return a < m.base; });
        if (it == mods.begin())
            return false;
        --it;
        return addr >= it->base && addr < it->end && it->isSystem;
    }
}

#pragma warning(pop)

namespace tvbridge
{
    IptTracer::IptTracer(ModuleCache& moduleCache, PipeClient& pipeClient)
        : m_moduleCache(moduleCache)
        , m_pipeClient(pipeClient)
    {
    }

    IptTracer::~IptTracer()
    {
        m_shutdown.store(true, std::memory_order_release);
        if (m_tracing.load(std::memory_order_acquire))
            StopAndCollect("Plugin unload");
        if (m_decodeThread.joinable())
            m_decodeThread.join();
        CleanupActiveHandles();
    }

    void IptTracer::SendStatusLog(const std::string& text)
    {
        if (!m_pipeClient.IsConnected())
            return;
        std::vector<uint8_t> payload;
        AppendStr16(payload, text);
        m_pipeClient.EnqueuePacket(MsgType::StatusLog, payload, false);
    }

    void IptTracer::CleanupActiveHandles()
    {
        if (m_hIpt != INVALID_HANDLE_VALUE)
        {
            CloseHandle(m_hIpt);
            m_hIpt = INVALID_HANDLE_VALUE;
        }
        if (m_ownsThreadHandle && m_hThread)
        {
            CloseHandle(m_hThread);
        }
        m_hThread = nullptr;
        m_ownsThreadHandle = false;

        if (m_ownsProcHandle && m_hProc)
        {
            CloseHandle(m_hProc);
        }
        m_hProc = nullptr;
        m_ownsProcHandle = false;
    }

    bool IptTracer::StartTrace(const IptTraceConfig& config)
    {
        std::unique_lock lock(m_mutex);

        if (m_tracing.load(std::memory_order_acquire))
        {
            _plugin_logputs("[TraceViewerPlugin] Intel PT trace is already running.");
            return false;
        }
        if (m_decoding.load(std::memory_order_acquire))
        {
            _plugin_logputs("[TraceViewerPlugin] Previous Intel PT trace is still decoding; please wait.");
            SendStatusLog("Intel PT trace is still decoding; please wait.");
            return false;
        }
        if (!DbgIsDebugging())
        {
            _plugin_logputs("[TraceViewerPlugin] Cannot start Intel PT trace: no active debuggee.");
            SendStatusLog("Cannot start Intel PT trace: no active debuggee.");
            return false;
        }
        if (DbgIsRunning())
        {
            _plugin_logputs("[TraceViewerPlugin] Cannot start Intel PT trace while debuggee is running. Pause first.");
            SendStatusLog("Cannot start Intel PT trace while debuggee is running. Pause first.");
            return false;
        }

        if (!HasIntelPtSupport())
        {
            _plugin_logputs("[TraceViewerPlugin] Intel PT is not supported by this CPU (CPUID 0x07.0 EBX[25] == 0).");
            SendStatusLog("Intel PT not supported by CPU.");
            return false;
        }

        if (!IsProcessElevated())
        {
            _plugin_logputs("[TraceViewerPlugin] Intel PT requires x64dbg to run as Administrator (access to \\\\.\\IPT). Use tvtrace (FastTracer) without elevation.");
            SendStatusLog("Intel PT requires Administrator privileges. Run x64dbg as Admin or use Fast Trace.");
            return false;
        }

        TryEnsureIptServiceRunning();

        HANDLE hIpt = CreateFileW(L"\\\\.\\IPT", GENERIC_READ | GENERIC_WRITE, 0, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hIpt == INVALID_HANDLE_VALUE)
        {
            DWORD err = GetLastError();
            char msg[256]{};
            std::snprintf(msg, sizeof(msg),
                "[TraceViewerPlugin] Failed to open \\\\.\\IPT (err=%lu). Ensure Administrator rights and Windows IPT driver (ipt.sys) is available.",
                err);
            _plugin_logputs(msg);
            SendStatusLog(msg);
            return false;
        }

        if (m_decodeThread.joinable())
            m_decodeThread.join();

        m_moduleCache.Refresh();

        uint32_t pid = DbgGetProcessId();
        uint32_t tid = DbgGetThreadId();
        uint64_t startRip = DbgValFromString("cip");
        uint64_t mainBase = m_moduleCache.MainBase();
        uint64_t mainSize = m_moduleCache.MainSize();
        std::string targetName = m_moduleCache.MainName();
        if (targetName.empty())
            targetName = "x64dbg_ipt";

        std::vector<CachedModule> allModules = m_moduleCache.GetAllModules();
        std::string ripModName = targetName;
        CachedModule ripMod{};
        if (m_moduleCache.FindModule(static_cast<duint>(startRip), ripMod) && !ripMod.name.empty())
            ripModName = ripMod.name;

        if (!m_pipeClient.IsConnected())
        {
            _plugin_logputs("[TraceViewerPlugin] [WARN] TraceViewer is not connected on pipe; PT trace will run locally without streaming.");
        }

        // Open dedicated handles so x64dbg cannot close/repurpose them across Run()/breakpoint callbacks
        HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_SET_INFORMATION, FALSE, pid);
        bool ownsProc = (hProc != nullptr);
        if (!hProc)
        {
            hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
            ownsProc = (hProc != nullptr);
        }
        if (!hProc)
        {
            hProc = DbgGetProcessHandle();
            ownsProc = false;
        }

        HANDLE hThread = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION | THREAD_SUSPEND_RESUME, FALSE, tid);
        bool ownsThread = (hThread != nullptr);
        if (!hThread)
        {
            hThread = OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, tid);
            ownsThread = (hThread != nullptr);
        }
        if (!hThread)
        {
            hThread = DbgGetThreadHandle();
            ownsThread = false;
        }

        if (!hProc || hProc == INVALID_HANDLE_VALUE || !hThread || hThread == INVALID_HANDLE_VALUE)
        {
            _plugin_logprintf("[TraceViewerPlugin] Intel PT: failed to acquire handles (hProc=%p, hThread=%p, err=%lu).\n",
                hProc, hThread, GetLastError());
            SendStatusLog("Intel PT: failed to acquire target process/thread handles.");
            if (ownsThread && hThread && hThread != INVALID_HANDLE_VALUE) CloseHandle(hThread);
            if (ownsProc && hProc && hProc != INVALID_HANDLE_VALUE) CloseHandle(hProc);
            CloseHandle(hIpt);
            return false;
        }

        DWORD handlePid = GetProcessId(hProc);
        DWORD handleTid = GetThreadId(hThread);
        if (handlePid != pid || handleTid != tid)
        {
            _plugin_logprintf("[TraceViewerPlugin] [WARN] Handle ID mismatch: expected pid=%u tid=%u, got pid=%lu tid=%lu\n",
                pid, tid, handlePid, handleTid);
        }

        // Snapshot executable pages of ALL user (non-system) modules so cross-DLL tracing works everywhere.
        // Prioritize the module containing startRip and the main module first.
        MemorySnapshot snap{};
        std::vector<const CachedModule*> snapOrder;
        snapOrder.reserve(allModules.size());
        for (const auto& m : allModules)
        {
            if (m.isSystem || m.end <= m.base)
                continue;
            if (startRip >= m.base && startRip < m.end)
                snapOrder.push_back(&m);
        }
        for (const auto& m : allModules)
        {
            if (m.isSystem || m.end <= m.base)
                continue;
            if (startRip >= m.base && startRip < m.end)
                continue;
            if (m.base == mainBase)
                snapOrder.push_back(&m);
        }
        for (const auto& m : allModules)
        {
            if (m.isSystem || m.end <= m.base)
                continue;
            if ((startRip >= m.base && startRip < m.end) || m.base == mainBase)
                continue;
            snapOrder.push_back(&m);
        }

        size_t userModSnapCount = 0;
        for (const CachedModule* mod : snapOrder)
        {
            if (snap.totalBytes >= kMaxTotalSnapshotBytes)
                break;

            bool modAddedAny = false;
            uint64_t cur = mod->base;
            uint64_t modEnd = mod->end;
            while (cur < modEnd && snap.totalBytes < kMaxTotalSnapshotBytes)
            {
                MEMORY_BASIC_INFORMATION mbi{};
                if (VirtualQueryEx(hProc, reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) == 0)
                {
                    cur += kPageSize;
                    continue;
                }
                uint64_t regionEnd = reinterpret_cast<uint64_t>(mbi.BaseAddress) + mbi.RegionSize;
                if (regionEnd <= cur)
                {
                    cur += kPageSize;
                    continue;
                }
                uint64_t readEnd = std::min(regionEnd, modEnd);
                if (mbi.State == MEM_COMMIT && IsExecutableProtect(mbi.Protect))
                {
                    size_t segSize = static_cast<size_t>(readEnd - cur);
                    size_t remaining = kMaxTotalSnapshotBytes - snap.totalBytes;
                    if (segSize > remaining)
                        segSize = remaining;

                    if (segSize > 0)
                    {
                        SnapshotSegment seg{};
                        seg.baseAddress = cur;
                        seg.bytes.resize(segSize, 0);

                        size_t copied = 0;
                        bool anyOk = false;
                        while (copied < segSize)
                        {
                            size_t chunk = std::min<size_t>(64 * 1024, segSize - copied);
                            SIZE_T bytesRead = 0;
                            if (ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(cur + copied),
                                    seg.bytes.data() + copied, chunk, &bytesRead) && bytesRead > 0)
                            {
                                anyOk = true;
                            }
                            copied += chunk;
                        }

                        if (anyOk)
                        {
                            snap.totalBytes += seg.bytes.size();
                            snap.segments.push_back(std::move(seg));
                            modAddedAny = true;
                        }
                    }
                }
                cur = readEnd;
            }
            if (modAddedAny)
                ++userModSnapCount;
        }

        std::sort(snap.segments.begin(), snap.segments.end(),
            [](const SnapshotSegment& a, const SnapshotSegment& b) {
                return a.baseAddress < b.baseAddress;
            });

        // Initialize ipt.sys trace
        IPT_INPUT_BUFFER in{};
        IPT_OUTPUT_BUFFER out{};
        DWORD returned = 0;

        InitIptBuf(in, IptGetTraceVersion);
        if (!DeviceIoControl(hIpt, kIoctlIptRequest, &in, sizeof(in), &out, sizeof(out), &returned, nullptr))
        {
            DWORD err = GetLastError();
            char msg[256]{};
            std::snprintf(msg, sizeof(msg), "[TraceViewerPlugin] IptGetTraceVersion failed (err=%lu).", err);
            _plugin_logputs(msg);
            SendStatusLog(msg);
            if (ownsThread && hThread) CloseHandle(hThread);
            if (ownsProc && hProc) CloseHandle(hProc);
            CloseHandle(hIpt);
            return false;
        }
        uint16_t traceVer = out.GetTraceVersion.TraceVersion;

        uint32_t threadCount = CountProcessThreads(pid);
        IptBufferPlan bufPlan = ComputeIptBufferPlan(config.topaPagesPow2, config.autoScaleBuffer, threadCount);
        uint8_t pow2 = bufPlan.effectivePow2;

        std::string reqBufLabel = config.autoScaleBuffer
            ? ("Auto(max " + FormatIptSize(TopaPow2ToBytes(bufPlan.requestedPow2)) + "/thr)")
            : (FormatIptSize(TopaPow2ToBytes(bufPlan.requestedPow2)) + "/thr");

        if (bufPlan.clampedByHardCap)
        {
            _plugin_logprintf("[TraceViewerPlugin] [WARN] Requested %s across %u threads exceeds %s ipt.sys hard safety cap (non-paged kernel pool BSOD protection). Clamped to %s/thr (est %s total).\n",
                reqBufLabel.c_str(),
                threadCount,
                FormatIptSize(kIptHardMaxTotalBudgetBytes).c_str(),
                FormatIptSize(bufPlan.bytesPerThread).c_str(),
                FormatIptSize(bufPlan.estimatedTotalBytes).c_str());
        }
        else if (config.autoScaleBuffer && bufPlan.scaledDown)
        {
            uint8_t stepDrop = bufPlan.requestedPow2 - bufPlan.effectivePow2;
            const char* level = (stepDrop >= 2) ? "[WARN]" : "[INFO]";
            _plugin_logprintf("[TraceViewerPlugin] %s Auto ToPA buffer scaled down for %u threads: %s -> %s/thr (est %s total, budget %s).\n",
                level,
                threadCount,
                FormatIptSize(TopaPow2ToBytes(bufPlan.requestedPow2)).c_str(),
                FormatIptSize(bufPlan.bytesPerThread).c_str(),
                FormatIptSize(bufPlan.estimatedTotalBytes).c_str(),
                FormatIptSize(bufPlan.budgetBytes).c_str());
        }

        bool started = false;
        DWORD lastStartErr = 0;
        while (true)
        {
            IPT_OPTIONS opts{};
            opts.OptionVersion = 1;
            opts.TimingSettings = IptNoTimingPackets;
            opts.TopaPagesPow2 = pow2;
            opts.ModeSettings = IptCtlUserModeOnly;

            InitIptBuf(in, IptStartProcessTrace);
            in.StartProcessIptTrace.ProcessHandle = reinterpret_cast<ULONG64>(hProc);
            in.StartProcessIptTrace.Options = opts;

            if (DeviceIoControl(hIpt, kIoctlIptRequest, &in, sizeof(in), &out, sizeof(out), &returned, nullptr))
            {
                started = true;
                break;
            }

            lastStartErr = GetLastError();
            if (IsRecoverableTopaStartError(lastStartErr, pow2))
            {
                uint8_t nextPow2 = pow2 - 1;
                _plugin_logprintf("[TraceViewerPlugin] [WARN] IptStartProcessTrace rejected %s/thr (err=%lu, 0x%lX); retrying with %s/thr.\n",
                    FormatIptSize(TopaPow2ToBytes(pow2)).c_str(),
                    lastStartErr, lastStartErr,
                    FormatIptSize(TopaPow2ToBytes(nextPow2)).c_str());
                pow2 = nextPow2;
                continue;
            }
            break;
        }

        if (!started)
        {
            char msg[256]{};
            std::snprintf(msg, sizeof(msg),
                "[TraceViewerPlugin] IptStartProcessTrace failed (err=%lu, 0x%lX). Check VBS/HVCI or existing PT session.",
                lastStartErr, lastStartErr);
            _plugin_logputs(msg);
            SendStatusLog(msg);
            if (ownsThread && hThread) CloseHandle(hThread);
            if (ownsProc && hProc) CloseHandle(hProc);
            CloseHandle(hIpt);
            return false;
        }

        uint64_t effBytesPerThread = TopaPow2ToBytes(pow2);
        uint64_t estTotalBytes = effBytesPerThread * threadCount;
        uint64_t estTotalMb = estTotalBytes / (1024ull * 1024ull);

        // Configure optional hardware IP address filter ranges on the target thread (m_hThread).
        // Failures (e.g., ERROR_NOT_SUPPORTED or range limits) fall back cleanly to unfiltered user-mode.
        uint32_t maxHwRanges = QueryMaxHwIpFilterRanges();
        std::vector<IptModuleSpan> modSpans;
        modSpans.reserve(allModules.size());
        for (const auto& m : allModules)
            modSpans.push_back(IptModuleSpan{ m.base, m.end, m.isSystem, m.name });

        IptFilterPlan filterPlan = BuildIptFilterPlan(modSpans, startRip, mainBase, config.ipFilterMode, maxHwRanges);
        bool hwFilterActive = false;
        std::vector<IptFilterRange> appliedRanges;
        std::vector<std::string> skippedModules = filterPlan.skippedUserModules;

        if (filterPlan.useHardwareFilter)
        {
            for (size_t i = 0; i < filterPlan.ranges.size(); ++i)
            {
                const auto& r = filterPlan.ranges[i];
                InitIptBuf(in, IptConfigureThreadAddressFilterRange);
                in.ConfigureThreadAddressFilterRange.ThreadHandle = reinterpret_cast<ULONG64>(hThread);
                in.ConfigureThreadAddressFilterRange.RangeIndex = static_cast<ULONG>(i);
                in.ConfigureThreadAddressFilterRange.RangeConfig = IptFilterRangeIp;
                in.ConfigureThreadAddressFilterRange.StartAddress = r.start;
                in.ConfigureThreadAddressFilterRange.EndAddress = r.end;

                if (DeviceIoControl(hIpt, kIoctlIptRequest, &in, sizeof(in), &out, sizeof(out), &returned, nullptr))
                {
                    appliedRanges.push_back(r);
                    continue;
                }

                DWORD ferr = GetLastError();
                if (config.ipFilterMode == IptIpFilterMode::AutoUserModules)
                {
                    // Never leave a partial filter active in AutoUserModules mode (would drop user DLLs).
                    if (!appliedRanges.empty())
                        DisableThreadIpFilterRanges(hIpt, hThread, static_cast<uint32_t>(appliedRanges.size()));
                    appliedRanges.clear();
                    _plugin_logprintf("[TraceViewerPlugin] [WARN] IptConfigureThreadAddressFilterRange[%zu] failed (err=%lu, 0x%lX); falling back to unfiltered user-mode so no user DLL is dropped.\n",
                        i, ferr, ferr);
                    break;
                }

                if (i == 0)
                {
                    _plugin_logprintf("[TraceViewerPlugin] [WARN] Hardware IP filter unsupported/failed on range 0 (err=%lu, 0x%lX); falling back to unfiltered user-mode.\n",
                        ferr, ferr);
                }
                else
                {
                    _plugin_logprintf("[TraceViewerPlugin] [WARN] Hardware IP filter range limit hit at index %zu (err=%lu, 0x%lX); keeping %zu active range(s).\n",
                        i, ferr, ferr, appliedRanges.size());
                    for (size_t k = i; k < filterPlan.ranges.size(); ++k)
                    {
                        for (const auto& name : filterPlan.ranges[k].moduleNames)
                            skippedModules.push_back(name);
                    }
                }
                break;
            }
            hwFilterActive = !appliedRanges.empty();
        }
        else if (filterPlan.fellBackUnfiltered)
        {
            _plugin_logprintf("[TraceViewerPlugin] [INFO] Hardware IP filter inactive (%s): %s.\n",
                IptIpFilterModeName(config.ipFilterMode), filterPlan.reason.c_str());
        }
        else
        {
            _plugin_logprintf("[TraceViewerPlugin] [INFO] Hardware IP filter disabled (%s).\n",
                IptIpFilterModeName(config.ipFilterMode));
        }

        if (hwFilterActive)
        {
            _plugin_logprintf("[TraceViewerPlugin] [INFO] Hardware IP filter ACTIVE (%s, %zu/%u range(s)): %s\n",
                IptIpFilterModeName(config.ipFilterMode),
                appliedRanges.size(),
                maxHwRanges,
                FormatIptFilterRanges(appliedRanges).c_str());
            if (!skippedModules.empty())
            {
                std::string skippedList;
                for (size_t i = 0; i < skippedModules.size(); ++i)
                {
                    if (i > 0) skippedList += ", ";
                    skippedList += skippedModules[i];
                }
                _plugin_logprintf("[TraceViewerPlugin] [WARN] Target module filter excluded %zu user module(s): %s\n",
                    skippedModules.size(), skippedList.c_str());
            }
        }

        uint32_t sessionId = m_sessionId.fetch_add(1, std::memory_order_acq_rel) + 1;

        m_hIpt = hIpt;
        m_hProc = hProc;
        m_ownsProcHandle = ownsProc;
        m_hThread = hThread;
        m_ownsThreadHandle = ownsThread;
        m_iptTraceVersion = traceVer;
        m_activeSessionId = sessionId;
        m_targetPid = pid;
        m_targetTid = tid;
        m_startRip = startRip;
        m_stopAddress = config.stopAddress;
        m_skipSystemDlls = config.skipSystemDlls;
        m_ipFilterMode = config.ipFilterMode;
        m_hwFilterActive = hwFilterActive;
        m_activeFilterRanges = std::move(appliedRanges);
        m_sampleMode = config.sampleMode;
        m_lastWrapped = false;
        m_onSampleDone = config.onSampleDone;
        m_tempStopBpAddr = 0;
        m_traceStartTick = GetTickCount64();
        m_activeSnapshot = std::move(snap);
        m_activeModules = std::move(allModules);
        m_userStopRequested.store(false, std::memory_order_release);
        m_edgeCount.store(0, std::memory_order_release);

        if (!m_sampleMode)
        {
            // Send TraceStart with BranchOnly | IntelPt flags
            std::vector<uint8_t> startPayload;
            AppendU32(startPayload, sessionId);
            AppendU32(startPayload, pid);
            AppendU32(startPayload, tid);
            AppendU64(startPayload, startRip);
            AppendU64(startPayload, mainBase);
            AppendU64(startPayload, mainSize);
            AppendU8(startPayload, config.skipSystemDlls ? 1 : 0);
            AppendU8(startPayload, 0); // all user modules
            AppendU16(startPayload, static_cast<uint16_t>(kTraceStartFlagBranchOnly | kTraceStartFlagIntelPt));
            AppendStr16(startPayload, targetName);
            m_pipeClient.EnqueuePacket(MsgType::TraceStart, startPayload, true);

            // Stream all user-module executable snapshots to TraceViewer for static basic-block reconstruction
            if (!m_activeSnapshot.segments.empty())
                StreamModuleSnapshot(sessionId, m_activeSnapshot);
        }

        // Set temporary stop breakpoint if requested and not already a user BP
        if (config.stopAddress != 0 && !HasEnabledUserBpAt(static_cast<duint>(config.stopAddress)))
        {
            if (Script::Debug::SetBreakpoint(static_cast<duint>(config.stopAddress)))
                m_tempStopBpAddr = static_cast<duint>(config.stopAddress);
        }

        m_tracing.store(true, std::memory_order_release);

        _plugin_logprintf("[TraceViewerPlugin] Intel PT trace started (pid=%u, tid=%u, threads=%u, startRip=0x%llX [%s], filterMode=%s, hwFilter=%s, skipSys=%d, snapMods=%zu, snapSegs=%zu, snapMB=%.1f, requested=%s, effective=%s/thr [est %llu MB / %llu MB cap], stop=0x%llX, ver=%u, pipe=%s). Target running in realtime...\n",
            pid,
            tid,
            threadCount,
            static_cast<unsigned long long>(startRip),
            ripModName.c_str(),
            IptIpFilterModeShort(config.ipFilterMode),
            hwFilterActive ? "ON" : "OFF",
            config.skipSystemDlls ? 1 : 0,
            userModSnapCount,
            m_activeSnapshot.segments.size(),
            static_cast<double>(m_activeSnapshot.totalBytes) / (1024.0 * 1024.0),
            reqBufLabel.c_str(),
            FormatIptSize(effBytesPerThread).c_str(),
            static_cast<unsigned long long>(estTotalMb),
            static_cast<unsigned long long>(bufPlan.budgetBytes / (1024ull * 1024ull)),
            static_cast<unsigned long long>(config.stopAddress),
            static_cast<unsigned>(traceVer),
            m_pipeClient.IsConnected() ? "connected" : "disconnected");

        lock.unlock();
        DbgCmdExec("run");
        return true;
    }

    void IptTracer::StreamModuleSnapshot(uint32_t sessionId, const MemorySnapshot& snap)
    {
        if (snap.segments.empty() || !m_pipeClient.IsConnected())
            return;

        for (const auto& seg : snap.segments)
        {
            size_t total = seg.bytes.size();
            size_t offset = 0;
            while (offset < total)
            {
                size_t chunkLen = std::min(kSnapshotChunkBytes, total - offset);
                std::vector<uint8_t> payload;
                payload.reserve(32 + chunkLen);
                AppendU32(payload, sessionId);
                AppendU64(payload, seg.baseAddress);
                AppendU64(payload, static_cast<uint64_t>(total));
                AppendU64(payload, static_cast<uint64_t>(offset));
                AppendU32(payload, static_cast<uint32_t>(chunkLen));
                AppendBytes(payload, seg.bytes.data() + offset, chunkLen);
                m_pipeClient.EnqueuePacket(MsgType::ModuleSnapshot, payload, true);
                offset += chunkLen;
            }
        }
    }

    void IptTracer::RequestStopFromUser()
    {
        if (!m_tracing.load(std::memory_order_acquire))
            return;

        m_userStopRequested.store(true, std::memory_order_release);
        if (DbgIsDebugging() && DbgIsRunning())
        {
            _plugin_logputs("[TraceViewerPlugin] Stopping Intel PT trace (pausing debuggee)...");
            Script::Debug::Pause();
        }
        else
        {
            StopAndCollect("Stopped by user");
        }
    }

    void IptTracer::OnBreakpoint(duint addr)
    {
        if (!m_tracing.load(std::memory_order_acquire))
            return;
        const char* reason = (m_stopAddress != 0 && addr == static_cast<duint>(m_stopAddress))
            ? "Hit stop address"
            : "Hit breakpoint";
        StopAndCollect(reason);
    }

    void IptTracer::OnExternalPauseOrStop(const char* reason)
    {
        if (!m_tracing.load(std::memory_order_acquire))
            return;
        const char* effectiveReason = m_userStopRequested.load(std::memory_order_acquire)
            ? "Stopped by user"
            : (reason ? reason : "Paused");
        StopAndCollect(effectiveReason);
    }

    void IptTracer::StopAndCollect(const char* reason)
    {
        bool expected = true;
        if (!m_tracing.compare_exchange_strong(expected, false, std::memory_order_acq_rel))
            return;

        std::lock_guard lock(m_mutex);

        if (m_tempStopBpAddr != 0)
        {
            Script::Debug::DeleteBreakpoint(m_tempStopBpAddr);
            m_tempStopBpAddr = 0;
        }

        std::vector<uint8_t> rawThreadPt;
        uint32_t curTid = DbgIsDebugging() ? DbgGetThreadId() : 0;
        uint64_t curRip = (DbgIsDebugging() && !DbgIsRunning()) ? DbgValFromString("cip") : 0;
        if (curTid != 0 && curTid != m_targetTid)
        {
            _plugin_logprintf("[TraceViewerPlugin] [INFO] PT stopped on tid=%u (rip=0x%llX) while targetTid=%u.\n",
                curTid, static_cast<unsigned long long>(curRip), m_targetTid);
        }

        if (m_hIpt != INVALID_HANDLE_VALUE && m_hProc)
        {
            IPT_INPUT_BUFFER in{};
            IPT_OUTPUT_BUFFER out{};
            DWORD returned = 0;

            // Best-effort pause thread trace
            if (m_hThread)
            {
                InitIptBuf(in, IptPauseThreadTrace);
                in.PauseThreadIptTrace.ThreadHandle = reinterpret_cast<ULONG64>(m_hThread);
                if (!DeviceIoControl(m_hIpt, kIoctlIptRequest, &in, sizeof(in), &out, sizeof(out), &returned, nullptr))
                {
                    _plugin_logprintf("[TraceViewerPlugin] [WARN] IptPauseThreadTrace failed (err=%lu).\n", GetLastError());
                }
            }

            // Query trace size and read trace buffer
            InitIptBuf(in, IptGetProcessTraceSize);
            in.GetProcessIptTraceSize.TraceVersion = m_iptTraceVersion;
            in.GetProcessIptTraceSize.ProcessHandle = reinterpret_cast<ULONG64>(m_hProc);

            if (DeviceIoControl(m_hIpt, kIoctlIptRequest, &in, sizeof(in), &out, sizeof(out), &returned, nullptr))
            {
                constexpr ULONGLONG kMaxProcessTraceBytes = 1024ull * 1024 * 1024;
                ULONGLONG traceSize = out.GetTraceSize.TraceSize;
                _plugin_logprintf("[TraceViewerPlugin] [PT-DIAG] GetProcessTraceSize=%llu bytes (ver=%u, targetTid=%u, stopRip=0x%llX).\n",
                    static_cast<unsigned long long>(traceSize),
                    static_cast<unsigned>(out.GetTraceSize.TraceVersion),
                    m_targetTid,
                    static_cast<unsigned long long>(curRip));

                if (traceSize < sizeof(IPT_TRACE_DATA))
                {
                    _plugin_logprintf("[TraceViewerPlugin] [WARN] ipt.sys returned too-small trace size (%llu bytes).\n",
                        static_cast<unsigned long long>(traceSize));
                }
                else if (traceSize > kMaxProcessTraceBytes)
                {
                    _plugin_logprintf("[TraceViewerPlugin] [WARN] ipt.sys trace size (%llu MB) exceeds 1024 MB safety cap.\n",
                        static_cast<unsigned long long>(traceSize / (1024ull * 1024ull)));
                }
                else
                {
                    std::vector<uint8_t> traceBuf(static_cast<size_t>(traceSize), 0);
                    InitIptBuf(in, IptGetProcessTrace);
                    in.GetProcessIptTrace.TraceVersion = m_iptTraceVersion;
                    in.GetProcessIptTrace.ProcessHandle = reinterpret_cast<ULONG64>(m_hProc);

                    returned = 0;
                    if (DeviceIoControl(m_hIpt, kIoctlIptReadTrace, &in, sizeof(in),
                            traceBuf.data(), static_cast<DWORD>(traceBuf.size()), &returned, nullptr))
                    {
                        auto* td = reinterpret_cast<const IPT_TRACE_DATA*>(traceBuf.data());
                        constexpr size_t kDataPrefix = offsetof(IPT_TRACE_DATA, TraceData);
                        size_t bufAvail = (traceBuf.size() > kDataPrefix) ? (traceBuf.size() - kDataPrefix) : 0;
                        // Some ipt.sys paths (METHOD_OUT_DIRECT) report returned==0; fall back to buffer size when so
                        size_t availBytes = (returned > kDataPrefix)
                            ? std::min<size_t>(static_cast<size_t>(returned) - kDataPrefix, bufAvail)
                            : bufAvail;
                        size_t totalTraceBytes = std::min<size_t>(td->TraceSize, availBytes);

                        _plugin_logprintf("[TraceViewerPlugin] [PT-DIAG] ReadTrace ok: returned=%lu, tdVer=%u, ValidTrace=%u, tdTraceSize=%u, totalTraceBytes=%zu.\n",
                            returned,
                            static_cast<unsigned>(td->TraceVersion),
                            static_cast<unsigned>(td->ValidTrace),
                            td->TraceSize,
                            totalTraceBytes);

                        if (td->ValidTrace && totalTraceBytes >= offsetof(IPT_TRACE_HEADER, Trace))
                        {
                            size_t off = 0;
                            size_t hdrIdx = 0;
                            bool matchedTargetTid = false;
                            constexpr size_t kHdrPrefix = offsetof(IPT_TRACE_HEADER, Trace);
                            while (off + kHdrPrefix <= totalTraceBytes)
                            {
                                auto* hdr = reinterpret_cast<const IPT_TRACE_HEADER*>(td->TraceData + off);
                                size_t chunkSize = hdr->TraceSize;
                                if (chunkSize > totalTraceBytes - (off + kHdrPrefix))
                                {
                                    _plugin_logprintf("[TraceViewerPlugin] [PT-DIAG] Header[%zu] truncated (tid=%llu, chunk=%zu, rem=%zu).\n",
                                        hdrIdx,
                                        static_cast<unsigned long long>(hdr->ThreadId),
                                        chunkSize,
                                        totalTraceBytes - (off + kHdrPrefix));
                                    break;
                                }

                                bool isMatch = (hdr->ThreadId == m_targetTid);
                                if (hdrIdx < 16 || isMatch)
                                {
                                    _plugin_logprintf("[TraceViewerPlugin] [PT-DIAG] Header[%zu]: tid=%llu%s, ringOff=%u, chunkSize=%zu.\n",
                                        hdrIdx,
                                        static_cast<unsigned long long>(hdr->ThreadId),
                                        isMatch ? " [MATCH]" : "",
                                        hdr->RingBufferOffset,
                                        chunkSize);
                                }

                                if (isMatch && chunkSize > 0)
                                {
                                    matchedTargetTid = true;
                                    uint32_t ringOff = hdr->RingBufferOffset;
                                    if (ringOff > 0 && ringOff < chunkSize)
                                    {
                                        // Check if tail [ringOff..chunkSize) contains non-zero PT bytes (buffer wrapped)
                                        const uint8_t* tail = hdr->Trace + ringOff;
                                        size_t tailLen = chunkSize - ringOff;
                                        bool wrapped = false;
                                        for (size_t i = 0; i < tailLen; ++i)
                                        {
                                            if (tail[i] != 0)
                                            {
                                                wrapped = true;
                                                break;
                                            }
                                        }
                                        if (wrapped)
                                        {
                                            m_lastWrapped = true;
                                            std::string wrapMsg = FormatIptWrapWarning(m_hwFilterActive, m_ipFilterMode, chunkSize, ringOff);
                                            _plugin_logprintf("[TraceViewerPlugin] %s\n", wrapMsg.c_str());
                                            SendStatusLog(wrapMsg);
                                            size_t prevSize = rawThreadPt.size();
                                            rawThreadPt.resize(prevSize + chunkSize);
                                            std::memcpy(rawThreadPt.data() + prevSize, tail, tailLen);
                                            std::memcpy(rawThreadPt.data() + prevSize + tailLen, hdr->Trace, ringOff);
                                        }
                                        else
                                        {
                                            size_t prevSize = rawThreadPt.size();
                                            rawThreadPt.resize(prevSize + ringOff);
                                            std::memcpy(rawThreadPt.data() + prevSize, hdr->Trace, ringOff);
                                        }
                                    }
                                    else
                                    {
                                        size_t prevSize = rawThreadPt.size();
                                        rawThreadPt.resize(prevSize + chunkSize);
                                        std::memcpy(rawThreadPt.data() + prevSize, hdr->Trace, chunkSize);
                                    }
                                }

                                off += kHdrPrefix + chunkSize;
                                ++hdrIdx;
                            }

                            if (!matchedTargetTid)
                            {
                                _plugin_logprintf("[TraceViewerPlugin] [WARN] No PT trace header matched targetTid=%u (saw %zu headers).\n",
                                    m_targetTid, hdrIdx);
                            }
                        }
                        else
                        {
                            _plugin_logprintf("[TraceViewerPlugin] [WARN] IPT trace buffer invalid or empty (ValidTrace=%u, totalTraceBytes=%zu).\n",
                                static_cast<unsigned>(td->ValidTrace), totalTraceBytes);
                        }
                    }
                    else
                    {
                        _plugin_logprintf("[TraceViewerPlugin] IOCTL_IPT_READ_TRACE failed (err=%lu, bufSize=%zu).\n",
                            GetLastError(), traceBuf.size());
                    }
                }
            }
            else
            {
                _plugin_logprintf("[TraceViewerPlugin] IptGetProcessTraceSize failed (err=%lu).\n", GetLastError());
            }

            // Clear any thread hardware IP filter ranges we configured
            if (m_hwFilterActive && m_hThread && !m_activeFilterRanges.empty())
            {
                DisableThreadIpFilterRanges(m_hIpt, m_hThread, static_cast<uint32_t>(m_activeFilterRanges.size()));
            }
            m_hwFilterActive = false;
            m_activeFilterRanges.clear();

            // Stop process trace
            InitIptBuf(in, IptStopProcessTrace);
            in.StopProcessIptTrace.ProcessHandle = reinterpret_cast<ULONG64>(m_hProc);
            if (!DeviceIoControl(m_hIpt, kIoctlIptRequest, &in, sizeof(in), &out, sizeof(out), &returned, nullptr))
            {
                _plugin_logprintf("[TraceViewerPlugin] [WARN] IptStopProcessTrace failed (err=%lu).\n", GetLastError());
            }
        }

        CleanupActiveHandles();

        auto job = std::make_unique<DecodeJob>();
        job->sessionId = m_activeSessionId;
        job->targetPid = m_targetPid;
        job->targetTid = m_targetTid;
        job->startRip = m_startRip;
        job->traceStartTick = m_traceStartTick;
        job->skipSystemDlls = m_skipSystemDlls;
        job->sampleMode = m_sampleMode;
        job->wrapped = m_lastWrapped;
        job->onSampleDone = std::move(m_onSampleDone);
        job->stopReason = reason ? reason : "Completed";
        job->ptBytes = std::move(rawThreadPt);
        job->snapshot = std::move(m_activeSnapshot);
        job->modules = std::move(m_activeModules);

        if (m_decodeThread.joinable())
            m_decodeThread.join();

        m_decoding.store(true, std::memory_order_release);
        m_decodeThread = std::thread(&IptTracer::DecodeWorkerProc, this, std::move(job));
    }

    int IptTracer::ReadImageMemoryCallback(uint8_t* buffer, size_t size,
        const ::pt_asid*, uint64_t ip, void* context)
    {
        auto* ctx = static_cast<ReadCallbackCtx*>(context);
        if (!ctx || !buffer || size == 0)
            return -pte_invalid;

        const MemorySnapshot* snap = ctx->snapshot;
        if (snap && !snap->segments.empty())
        {
            auto it = std::upper_bound(snap->segments.begin(), snap->segments.end(), ip,
                [](uint64_t a, const SnapshotSegment& s) { return a < s.baseAddress; });
            if (it != snap->segments.begin())
            {
                --it;
                uint64_t segEnd = it->baseAddress + it->bytes.size();
                if (ip >= it->baseAddress && ip < segEnd)
                {
                    size_t off = static_cast<size_t>(ip - it->baseAddress);
                    size_t avail = std::min(size, it->bytes.size() - off);
                    std::memcpy(buffer, it->bytes.data() + off, avail);
                    return static_cast<int>(avail);
                }
            }
        }

        // Cached 4 KB page fallback for system DLLs / JIT / unpacked regions so libipt keeps sync
        if (ctx->hProcFallback)
        {
            uint64_t pageBase = ip & ~(static_cast<uint64_t>(kPageSize) - 1);
            auto cachedIt = ctx->fallbackCache.find(pageBase);
            if (cachedIt == ctx->fallbackCache.end())
            {
                if (ctx->fallbackFailed.find(pageBase) != ctx->fallbackFailed.end())
                    return -pte_nomap;

                std::array<uint8_t, 4096> page{};
                SIZE_T bytesRead = 0;
                if (ReadProcessMemory(ctx->hProcFallback, reinterpret_cast<LPCVOID>(pageBase),
                        page.data(), page.size(), &bytesRead) && bytesRead > 0)
                {
                    auto [insIt, _] = ctx->fallbackCache.emplace(pageBase, page);
                    cachedIt = insIt;
                    if (!ctx->skipSystemDlls || !ctx->modules || !IsSystemAddressInList(*ctx->modules, pageBase))
                    {
                        ctx->pendingFallbackPages.push_back(pageBase);
                    }
                }
                else
                {
                    ctx->fallbackFailed.emplace(pageBase, true);
                    return -pte_nomap;
                }
            }

            size_t pageOff = static_cast<size_t>(ip - pageBase);
            size_t avail = std::min(size, kPageSize - pageOff);
            std::memcpy(buffer, cachedIt->second.data() + pageOff, avail);
            return static_cast<int>(avail);
        }

        return -pte_nomap;
    }

    void IptTracer::DecodeWorkerProc(std::unique_ptr<DecodeJob> job)
    {
        uint64_t decodeStartTick = GetTickCount64();
        uint64_t totalEdges = 0;
        uint32_t syncErrors = 0;

        HANDLE hProcFallback = nullptr;
        if (job->targetPid != 0 && DbgIsDebugging() && !DbgIsRunning())
            hProcFallback = OpenProcess(PROCESS_VM_READ, FALSE, job->targetPid);

        ReadCallbackCtx readCtx{};
        readCtx.snapshot = &job->snapshot;
        readCtx.modules = &job->modules;
        readCtx.skipSystemDlls = job->skipSystemDlls;
        readCtx.hProcFallback = hProcFallback;
        size_t streamedFallbackPages = 0;

        struct EdgeKeyHash
        {
            size_t operator()(const std::pair<uint64_t, uint64_t>& k) const noexcept
            {
                return std::hash<uint64_t>{}(k.first) ^ (std::hash<uint64_t>{}(k.second) * 0x9E3779B97F4A7C15ULL);
            }
        };
        std::unordered_map<std::pair<uint64_t, uint64_t>, uint32_t, EdgeKeyHash> sampleEdgeCounts;
        std::unordered_map<uint64_t, std::vector<uint8_t>> sampleOpcodes;

        auto flushPendingFallbackPages = [&]() {
            if (job->sampleMode || readCtx.pendingFallbackPages.empty() || !m_pipeClient.IsConnected())
            {
                readCtx.pendingFallbackPages.clear();
                return;
            }
            auto& pages = readCtx.pendingFallbackPages;
            std::sort(pages.begin(), pages.end());
            pages.erase(std::unique(pages.begin(), pages.end()), pages.end());

            size_t i = 0;
            while (i < pages.size())
            {
                uint64_t runStart = pages[i];
                size_t j = i + 1;
                while (j < pages.size() && pages[j] == pages[j - 1] + kPageSize && (j - i) < (kSnapshotChunkBytes / kPageSize))
                    ++j;

                size_t pageCount = j - i;
                size_t totalLen = pageCount * kPageSize;
                std::vector<uint8_t> payload;
                payload.reserve(32 + totalLen);
                AppendU32(payload, job->sessionId);
                AppendU64(payload, runStart);
                AppendU64(payload, static_cast<uint64_t>(totalLen));
                AppendU64(payload, 0);
                AppendU32(payload, static_cast<uint32_t>(totalLen));
                for (size_t k = i; k < j; ++k)
                {
                    auto it = readCtx.fallbackCache.find(pages[k]);
                    if (it != readCtx.fallbackCache.end())
                        AppendBytes(payload, it->second.data(), kPageSize);
                    else
                        payload.resize(payload.size() + kPageSize, 0);
                }
                m_pipeClient.EnqueuePacket(MsgType::ModuleSnapshot, payload, true);
                streamedFallbackPages += pageCount;
                i = j;
            }
            pages.clear();
        };

        // Flat BranchBatch wire buffer
        std::vector<uint8_t> batchBuf;
        uint32_t batchEdges = 0;

        auto beginBatch = [&]() {
            batchBuf.clear();
            batchBuf.reserve(sizeof(FrameHeader) + 8 + kBranchBatchMaxEdges * 16);
            batchBuf.resize(sizeof(FrameHeader) + 8, 0);
            batchEdges = 0;
        };

        auto flushBatch = [&]() {
            flushPendingFallbackPages();
            if (job->sampleMode || batchEdges == 0)
                return;
            FrameHeader hdr{};
            hdr.magic = kBridgeMagic;
            hdr.type = static_cast<uint16_t>(MsgType::BranchBatch);
            hdr.flags = 0;
            hdr.payloadLen = static_cast<uint32_t>(batchBuf.size() - sizeof(FrameHeader));
            std::memcpy(batchBuf.data(), &hdr, sizeof(hdr));
            std::memcpy(batchBuf.data() + sizeof(FrameHeader), &job->sessionId, 4);
            std::memcpy(batchBuf.data() + sizeof(FrameHeader) + 4, &batchEdges, 4);
            m_pipeClient.EnqueueRawFrame(std::move(batchBuf), true);
            beginBatch();
        };

        auto emitEdge = [&](uint64_t srcRip, uint64_t dstRip) {
            if (job->sampleMode)
            {
                if (srcRip != 0 && dstRip != 0)
                {
                    ++sampleEdgeCounts[{ srcRip, dstRip }];
                    if (sampleOpcodes.find(srcRip) == sampleOpcodes.end())
                    {
                        uint8_t tmp[15]{};
                        int got = ReadImageMemoryCallback(tmp, sizeof(tmp), nullptr, srcRip, &readCtx);
                        if (got > 0)
                            sampleOpcodes.emplace(srcRip, std::vector<uint8_t>(tmp, tmp + got));
                    }
                }
                ++totalEdges;
                m_edgeCount.store(totalEdges, std::memory_order_release);
                return;
            }
            AppendU64(batchBuf, srcRip);
            AppendU64(batchBuf, dstRip);
            ++batchEdges;
            ++totalEdges;
            m_edgeCount.store(totalEdges, std::memory_order_release);
            if (batchEdges >= kBranchBatchMaxEdges)
                flushBatch();
        };

        beginBatch();

        if (!job->ptBytes.empty())
        {
            pt_config cfg{};
            pt_config_init(&cfg);
            cfg.begin = job->ptBytes.data();
            cfg.end = job->ptBytes.data() + job->ptBytes.size();

            int regs[4]{};
            __cpuid(regs, 1);
            uint16_t family = static_cast<uint16_t>((regs[0] >> 8) & 0xF);
            uint8_t model = static_cast<uint8_t>((regs[0] >> 4) & 0xF);
            uint8_t stepping = static_cast<uint8_t>(regs[0] & 0xF);
            if (family == 0x6 || family == 0xF)
                model = static_cast<uint8_t>(model | (((regs[0] >> 16) & 0xF) << 4));
            if (family == 0xF)
                family = static_cast<uint16_t>(family + ((regs[0] >> 20) & 0xFF));
            cfg.cpu.vendor = pcv_intel;
            cfg.cpu.family = family;
            cfg.cpu.model = model;
            cfg.cpu.stepping = stepping;
            pt_cpu_errata(&cfg.errata, &cfg.cpu);

            pt_image* img = pt_image_alloc("target");
            if (img)
                pt_image_set_callback(img, &IptTracer::ReadImageMemoryCallback, &readCtx);

            pt_block_decoder* dec = pt_blk_alloc_decoder(&cfg);
            if (dec && img)
            {
                pt_blk_set_image(dec, img);

                bool hasPrevBlock = false;
                uint64_t prevEndIp = 0;

                int status = pt_blk_sync_forward(dec);
                while (status >= 0 && !m_shutdown.load(std::memory_order_acquire))
                {
                    while (status & pts_event_pending)
                    {
                        pt_event ev{};
                        status = pt_blk_event(dec, &ev, sizeof(ev));
                        if (status < 0)
                            break;
                        if (ev.type == ptev_disabled || ev.type == ptev_async_disabled || ev.type == ptev_overflow)
                        {
                            if (hasPrevBlock)
                            {
                                emitEdge(prevEndIp, 0);
                                hasPrevBlock = false;
                            }
                        }
                    }

                    if (status < 0)
                    {
                        if (status == -pte_eos)
                            break;
                        ++syncErrors;
                        if (hasPrevBlock)
                        {
                            emitEdge(prevEndIp, 0);
                            hasPrevBlock = false;
                        }
                        status = pt_blk_sync_forward(dec);
                        continue;
                    }

                    pt_block blk{};
                    status = pt_blk_next(dec, &blk, sizeof(blk));
                    if (status < 0)
                    {
                        if (status == -pte_eos)
                            break;
                        ++syncErrors;
                        if (hasPrevBlock)
                        {
                            emitEdge(prevEndIp, 0);
                            hasPrevBlock = false;
                        }
                        status = pt_blk_sync_forward(dec);
                        continue;
                    }

                    if (blk.ninsn > 0)
                    {
                        bool skipThis = job->skipSystemDlls && IsSystemAddressInList(job->modules, blk.ip);
                        if (skipThis)
                        {
                            if (hasPrevBlock)
                            {
                                emitEdge(prevEndIp, 0);
                                hasPrevBlock = false;
                            }
                            continue;
                        }

                        if (!hasPrevBlock)
                        {
                            emitEdge(0, blk.ip);
                        }
                        else
                        {
                            emitEdge(prevEndIp, blk.ip);
                        }
                        prevEndIp = blk.end_ip;
                        hasPrevBlock = true;
                    }
                }

                if (hasPrevBlock)
                    emitEdge(prevEndIp, 0);
            }
            else
            {
                ++syncErrors;
            }

            if (dec) pt_blk_free_decoder(dec);
            if (img) pt_image_free(img);
        }

        flushBatch();

        if (hProcFallback)
            CloseHandle(hProcFallback);

        uint64_t nowTick = GetTickCount64();
        uint32_t totalElapsedMs = static_cast<uint32_t>(nowTick - job->traceStartTick);
        uint32_t decodeMs = static_cast<uint32_t>(nowTick - decodeStartTick);

        if (!job->sampleMode)
        {
            std::vector<uint8_t> endPayload;
            AppendU32(endPayload, job->sessionId);
            AppendU32(endPayload, static_cast<uint32_t>(std::min<uint64_t>(totalEdges, 0xFFFFFFFFull)));
            AppendU32(endPayload, syncErrors);
            AppendU32(endPayload, totalElapsedMs);
            AppendStr16(endPayload, job->stopReason);
            m_pipeClient.EnqueuePacket(MsgType::TraceEnd, endPayload, true);
        }

        char summary[256]{};
        std::snprintf(summary, sizeof(summary),
            "[TraceViewerPlugin] Intel PT finished (%s): %llu edges, %zu raw PT bytes, decode=%u ms, syncErrors=%u, fallbackPages=%zu.",
            job->stopReason.c_str(),
            static_cast<unsigned long long>(totalEdges),
            job->ptBytes.size(),
            decodeMs,
            syncErrors,
            streamedFallbackPages);
        _plugin_logputs(summary);
        SendStatusLog(summary);

        m_decoding.store(false, std::memory_order_release);

        if (job->sampleMode && job->onSampleDone)
        {
            IptSampleResult res{};
            res.wrapped = job->wrapped;
            res.uniqueEdges.reserve(sampleEdgeCounts.size());
            res.hitCounts.reserve(sampleEdgeCounts.size());
            for (const auto& [edge, count] : sampleEdgeCounts)
            {
                res.uniqueEdges.push_back(edge);
                res.hitCounts.push_back(count);
            }
            res.branchOpcodes = std::move(sampleOpcodes);
            res.modules = std::move(job->modules);
            res.stopReason = job->stopReason;
            job->onSampleDone(std::move(res));
        }
    }
}
