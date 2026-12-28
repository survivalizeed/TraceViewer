#pragma once

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace tvbridge
{
    enum class IptIpFilterMode : uint8_t
    {
        AutoUserModules = 0, // HW-filter all user modules when they fit (gap-safe); otherwise fall back to unfiltered user-mode
        TargetModules = 1,   // Force HW-filter on priority modules (startRip -> main -> other user modules) up to HW limit
        Off = 2              // Always unfiltered user-mode (IptCtlUserModeOnly)
    };

    inline const char* IptIpFilterModeName(IptIpFilterMode mode)
    {
        switch (mode)
        {
            case IptIpFilterMode::AutoUserModules: return "Auto User Modules";
            case IptIpFilterMode::TargetModules:   return "Target Module(s)";
            case IptIpFilterMode::Off:             return "Off (Unfiltered)";
            default:                               return "Auto User Modules";
        }
    }

    inline const char* IptIpFilterModeShort(IptIpFilterMode mode)
    {
        switch (mode)
        {
            case IptIpFilterMode::AutoUserModules: return "AUTO-USER";
            case IptIpFilterMode::TargetModules:   return "TARGET";
            case IptIpFilterMode::Off:             return "OFF";
            default:                               return "AUTO-USER";
        }
    }

    inline bool ParseIptIpFilterMode(const char* raw, IptIpFilterMode& outMode)
    {
        if (!raw || raw[0] == '\0')
            return false;

        std::string s(raw);
        for (char& c : s)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

        if (s == "0" || s == "off" || s == "all" || s == "unfiltered" || s == "none")
        {
            outMode = IptIpFilterMode::Off;
            return true;
        }
        if (s == "1" || s == "target" || s == "main" || s == "on")
        {
            outMode = IptIpFilterMode::TargetModules;
            return true;
        }
        if (s == "2" || s == "auto" || s == "user")
        {
            outMode = IptIpFilterMode::AutoUserModules;
            return true;
        }
        return false;
    }

    struct IptModuleSpan
    {
        uint64_t base = 0;
        uint64_t end = 0;
        bool isSystem = false;
        std::string name;
    };

    struct IptFilterRange
    {
        uint64_t start = 0;
        uint64_t end = 0;
        std::vector<std::string> moduleNames;
    };

    struct IptFilterPlan
    {
        bool useHardwareFilter = false;
        bool fellBackUnfiltered = false;
        std::vector<IptFilterRange> ranges;
        std::vector<std::string> skippedUserModules;
        std::string reason;
    };

    inline bool OverlapsAnySystemModule(const std::vector<IptModuleSpan>& sysMods, uint64_t start, uint64_t end)
    {
        if (start >= end)
            return false;
        for (const auto& s : sysMods)
        {
            if (s.end <= start)
                continue;
            if (s.base >= end)
                break; // sysMods is sorted by base
            return true;
        }
        return false;
    }

    inline IptFilterPlan BuildIptFilterPlan(
        const std::vector<IptModuleSpan>& allModules,
        uint64_t startRip,
        uint64_t mainBase,
        IptIpFilterMode mode,
        uint32_t maxHwRanges)
    {
        IptFilterPlan plan{};

        if (mode == IptIpFilterMode::Off)
        {
            plan.reason = "disabled by user setting";
            return plan;
        }

        if (maxHwRanges == 0)
        {
            plan.fellBackUnfiltered = true;
            plan.reason = "CPU reports 0 hardware IP filter ranges";
            return plan;
        }

        std::vector<IptModuleSpan> userMods;
        std::vector<IptModuleSpan> sysMods;
        for (const auto& m : allModules)
        {
            if (m.end <= m.base)
                continue;
            if (m.isSystem)
                sysMods.push_back(m);
            else
                userMods.push_back(m);
        }

        if (userMods.empty())
        {
            plan.fellBackUnfiltered = true;
            plan.reason = "no user modules found";
            return plan;
        }

        auto byBase = [](const IptModuleSpan& a, const IptModuleSpan& b) {
            if (a.base != b.base) return a.base < b.base;
            return a.end < b.end;
        };
        std::sort(userMods.begin(), userMods.end(), byBase);
        std::sort(sysMods.begin(), sysMods.end(), byBase);

        if (mode == IptIpFilterMode::AutoUserModules)
        {
            // Build exact gap-safe coalesced ranges covering ALL user modules without swallowing any system module.
            std::vector<IptFilterRange> coalesced;
            for (const auto& u : userMods)
            {
                std::string label = u.name.empty() ? "module" : u.name;
                if (!coalesced.empty())
                {
                    auto& prev = coalesced.back();
                    uint64_t gapStart = prev.end;
                    uint64_t gapEnd = u.base;
                    if (u.base <= prev.end || !OverlapsAnySystemModule(sysMods, gapStart, gapEnd))
                    {
                        if (u.end > prev.end)
                            prev.end = u.end;
                        prev.moduleNames.push_back(std::move(label));
                        continue;
                    }
                }
                IptFilterRange r{};
                r.start = u.base;
                r.end = u.end;
                r.moduleNames.push_back(std::move(label));
                coalesced.push_back(std::move(r));
            }

            if (coalesced.size() <= maxHwRanges)
            {
                plan.useHardwareFilter = true;
                plan.ranges = std::move(coalesced);
                plan.reason = "all user modules fit within hardware ranges (system DLLs excluded)";
                return plan;
            }

            // Do not silently drop user modules in AutoUserModules mode.
            plan.fellBackUnfiltered = true;
            plan.reason = "user modules require " + std::to_string(coalesced.size()) +
                " non-contiguous ranges but CPU supports " + std::to_string(maxHwRanges) +
                "; falling back to unfiltered user-mode so no user DLL is dropped";
            return plan;
        }

        // TargetModules mode: prioritize startRip module -> main module -> remaining user modules.
        std::vector<const IptModuleSpan*> ordered;
        ordered.reserve(userMods.size());

        auto addIf = [&](const IptModuleSpan& m) {
            for (const auto* existing : ordered)
            {
                if (existing->base == m.base && existing->end == m.end)
                    return;
            }
            ordered.push_back(&m);
        };

        for (const auto& u : userMods)
        {
            if (startRip >= u.base && startRip < u.end)
                addIf(u);
        }
        for (const auto& u : userMods)
        {
            if (mainBase != 0 && u.base == mainBase)
                addIf(u);
        }
        for (const auto& u : userMods)
        {
            addIf(u);
        }

        // Pack priority modules into up to maxHwRanges ranges.
        // If priority modules alone fit individually, keep them as separate labeled ranges for clarity.
        for (size_t i = 0; i < ordered.size(); ++i)
        {
            const IptModuleSpan* u = ordered[i];
            std::string label = u->name.empty() ? "module" : u->name;
            if (plan.ranges.size() < maxHwRanges)
            {
                IptFilterRange r{};
                r.start = u->base;
                r.end = u->end;
                r.moduleNames.push_back(std::move(label));
                plan.ranges.push_back(std::move(r));
            }
            else
            {
                plan.skippedUserModules.push_back(std::move(label));
            }
        }

        plan.useHardwareFilter = !plan.ranges.empty();
        plan.reason = plan.skippedUserModules.empty()
            ? "target module filter covers all user modules"
            : "target module filter limited to top-priority user modules";
        return plan;
    }

    inline std::string FormatIptFilterRanges(const std::vector<IptFilterRange>& ranges)
    {
        std::string out;
        char buf[128]{};
        for (size_t i = 0; i < ranges.size(); ++i)
        {
            if (i > 0)
                out += ", ";
            std::snprintf(buf, sizeof(buf), "[0x%llX..0x%llX) (",
                static_cast<unsigned long long>(ranges[i].start),
                static_cast<unsigned long long>(ranges[i].end));
            out += buf;
            for (size_t j = 0; j < ranges[i].moduleNames.size(); ++j)
            {
                if (j > 0)
                    out += "+";
                out += ranges[i].moduleNames[j];
            }
            out += ")";
        }
        return out;
    }

    // -----------------------------------------------------------------------
    // ToPA Buffer Sizing & Safety Caps
    // Windows ipt.sys allocates per-thread ToPA buffers from non-paged kernel
    // pool. On high-thread-count processes (e.g., 170 threads), 4 MB/thread =
    // 680 MB caused kernel-pool exhaustion BSODs. Keep strict total budgets.
    // -----------------------------------------------------------------------
    constexpr uint64_t kIptAutoTotalBudgetBytes = 256ull * 1024 * 1024;    // 256 MB total across threads
    constexpr uint64_t kIptHardMaxTotalBudgetBytes = 512ull * 1024 * 1024; // 512 MB hard BSOD-safety cap
    constexpr uint8_t  kIptDefaultAutoMaxPow2 = 13;                        // 32 MB/thread ceiling for Auto
    constexpr uint8_t  kIptMaxManualTopaPow2 = 14;                         // 64 MB/thread manual ceiling
    constexpr uint32_t kIptMaxManualBufferMb = 64;

    inline uint64_t TopaPow2ToBytes(uint8_t pow2)
    {
        return 4096ull << std::min<uint8_t>(pow2, 15);
    }

    inline uint8_t MbToTopaPow2(uint32_t mb)
    {
        if (mb == 0)  return kIptDefaultAutoMaxPow2; // 32 MB ceiling for Auto
        if (mb >= 64) return 14;
        if (mb >= 32) return 13;
        if (mb >= 16) return 12;
        if (mb >= 8)  return 11;
        if (mb >= 4)  return 10;
        if (mb >= 2)  return 9;
        return 8; // 1 MB
    }

    struct IptBufferPlan
    {
        uint8_t requestedPow2 = kIptDefaultAutoMaxPow2;
        uint8_t effectivePow2 = kIptDefaultAutoMaxPow2;
        uint32_t threadCount = 1;
        uint64_t bytesPerThread = 0;
        uint64_t estimatedTotalBytes = 0;
        uint64_t budgetBytes = 0;
        bool autoScale = true;
        bool scaledDown = false;
        bool clampedByHardCap = false;
    };

    inline IptBufferPlan ComputeIptBufferPlan(uint8_t requestedPow2, bool autoScale, uint32_t threadCount)
    {
        IptBufferPlan plan{};
        plan.threadCount = (threadCount > 0) ? threadCount : 1;
        plan.autoScale = autoScale;
        plan.requestedPow2 = std::min<uint8_t>(requestedPow2, kIptMaxManualTopaPow2);
        plan.budgetBytes = autoScale ? kIptAutoTotalBudgetBytes : kIptHardMaxTotalBudgetBytes;

        uint8_t pow2 = plan.requestedPow2;
        while (pow2 > 0 && TopaPow2ToBytes(pow2) * plan.threadCount > plan.budgetBytes)
            --pow2;

        bool hitHardCap = false;
        while (pow2 > 0 && TopaPow2ToBytes(pow2) * plan.threadCount > kIptHardMaxTotalBudgetBytes)
        {
            --pow2;
            hitHardCap = true;
        }

        if (!autoScale && pow2 < plan.requestedPow2)
            hitHardCap = true;

        plan.effectivePow2 = pow2;
        plan.bytesPerThread = TopaPow2ToBytes(pow2);
        plan.estimatedTotalBytes = plan.bytesPerThread * plan.threadCount;
        plan.scaledDown = (pow2 < plan.requestedPow2);
        plan.clampedByHardCap = hitHardCap;
        return plan;
    }

    inline std::string FormatIptSize(uint64_t bytes)
    {
        char buf[64]{};
        if (bytes >= (1024ull * 1024ull))
        {
            uint64_t mb = bytes / (1024ull * 1024ull);
            if (bytes % (1024ull * 1024ull) == 0)
                std::snprintf(buf, sizeof(buf), "%llu MB", static_cast<unsigned long long>(mb));
            else
                std::snprintf(buf, sizeof(buf), "%.1f MB", static_cast<double>(bytes) / (1024.0 * 1024.0));
        }
        else
        {
            std::snprintf(buf, sizeof(buf), "%llu KB", static_cast<unsigned long long>(bytes / 1024ull));
        }
        return buf;
    }

    inline std::string FormatIptWrapWarning(bool hwFilterActive, IptIpFilterMode mode, size_t chunkSize, uint32_t ringOff)
    {
        std::string hint;
        if (!hwFilterActive)
        {
            hint = "Enable IP filter (Target Module(s)) and/or increase buffer via plugin menu or 'tvipt 0 <MB>'.";
        }
        else if (mode == IptIpFilterMode::AutoUserModules)
        {
            hint = "Switch IP filter to Target Module(s) and/or increase buffer via plugin menu or 'tvipt 0 <MB>'.";
        }
        else
        {
            hint = "Increase buffer via plugin menu or 'tvipt 0 <MB>', or narrow the traced region.";
        }

        char buf[384]{};
        std::snprintf(buf, sizeof(buf),
            "[WARN] Intel PT ring buffer WRAPPED (chunkSize=%zu, ringOff=%u): oldest start instructions were overwritten! %s",
            chunkSize, ringOff, hint.c_str());
        return buf;
    }
}
