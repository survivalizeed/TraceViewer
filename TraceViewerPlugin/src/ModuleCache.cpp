#include "ModuleCache.h"
#include "_scriptapi_module.h"
#include <algorithm>
#include <cctype>

namespace tvbridge
{
    namespace
    {
        bool EqualsIgnoreCaseAscii(const std::string& a, const std::string& b)
        {
            if (a.size() != b.size()) return false;
            for (size_t i = 0; i < a.size(); ++i)
            {
                if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i])))
                    return false;
            }
            return true;
        }

        bool EndsWithIgnoreCaseAscii(const std::string& s, const char* suffix)
        {
            size_t slen = std::strlen(suffix);
            if (s.size() < slen) return false;
            size_t off = s.size() - slen;
            for (size_t i = 0; i < slen; ++i)
            {
                if (std::tolower(static_cast<unsigned char>(s[off + i])) != std::tolower(static_cast<unsigned char>(suffix[i])))
                    return false;
            }
            return true;
        }

        bool IsKnownSystemPath(const char* path)
        {
            if (!path || !*path) return false;
            std::string p(path);
            for (char& c : p) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            return p.find("\\windows\\system32\\") != std::string::npos ||
                   p.find("\\windows\\syswow64\\") != std::string::npos ||
                   p.find("\\windows\\winsxs\\") != std::string::npos;
        }
    }

    void ModuleCache::Refresh()
    {
        BridgeList<Script::Module::ModuleInfo> modList;
        std::vector<CachedModule> updated;

        duint mainBase = 0;
        duint mainSize = 0;
        std::string mainName;

        if (DbgIsDebugging())
        {
            mainBase = Script::Module::GetMainModuleBase();
            mainSize = Script::Module::GetMainModuleSize();
            char mainNameBuf[MAX_MODULE_SIZE]{};
            if (Script::Module::GetMainModuleName(mainNameBuf))
                mainName = mainNameBuf;

            if (Script::Module::GetList(&modList))
            {
                int count = modList.Count();
                updated.reserve(static_cast<size_t>(count));
                const auto* funcs = DbgFunctions();

                for (int i = 0; i < count; ++i)
                {
                    const auto& m = modList[i];
                    CachedModule cm;
                    cm.base = m.base;
                    cm.end = m.base + m.size;
                    cm.name = m.name;

                    bool sys = false;
                    if (funcs && funcs->ModGetParty)
                    {
                        sys = (funcs->ModGetParty(m.base) == mod_system);
                    }
                    if (!sys && IsKnownSystemPath(m.path))
                    {
                        sys = true;
                    }
                    // Extra safety: never treat main module as system even if located unusually
                    if (m.base == mainBase || (!mainName.empty() && EqualsIgnoreCaseAscii(cm.name, mainName)))
                        sys = false;
                    if (EndsWithIgnoreCaseAscii(cm.name, "ntdll.dll") ||
                        EndsWithIgnoreCaseAscii(cm.name, "kernel32.dll") ||
                        EndsWithIgnoreCaseAscii(cm.name, "kernelbase.dll"))
                    {
                        sys = true;
                    }

                    cm.isSystem = sys;
                    updated.push_back(std::move(cm));
                }

                std::sort(updated.begin(), updated.end(), [](const CachedModule& a, const CachedModule& b) {
                    return a.base < b.base;
                });
            }
        }

        std::unique_lock lock(m_mutex);
        m_modules = std::move(updated);
        m_mainBase = mainBase;
        m_mainEnd = mainBase + mainSize;
        m_mainName = std::move(mainName);
    }

    void ModuleCache::Clear()
    {
        std::unique_lock lock(m_mutex);
        m_modules.clear();
        m_mainBase = 0;
        m_mainEnd = 0;
        m_mainName.clear();
    }

    bool ModuleCache::FindModule(duint addr, CachedModule& out) const
    {
        std::shared_lock lock(m_mutex);
        if (m_modules.empty()) return false;

        auto it = std::upper_bound(m_modules.begin(), m_modules.end(), addr,
            [](duint a, const CachedModule& m) { return a < m.base; });
        if (it == m_modules.begin()) return false;
        --it;
        if (addr >= it->base && addr < it->end)
        {
            out = *it;
            return true;
        }
        return false;
    }

    bool ModuleCache::IsSystemAddress(duint addr) const
    {
        CachedModule m;
        return FindModule(addr, m) && m.isSystem;
    }

    bool ModuleCache::ShouldSkipAddress(duint addr, bool skipSystem, bool skipNonMain) const
    {
        std::shared_lock lock(m_mutex);
        if (skipNonMain)
        {
            if (m_mainBase != 0 && (addr < m_mainBase || addr >= m_mainEnd))
                return true;
        }
        if (skipSystem)
        {
            auto it = std::upper_bound(m_modules.begin(), m_modules.end(), addr,
                [](duint a, const CachedModule& m) { return a < m.base; });
            if (it != m_modules.begin())
            {
                --it;
                if (addr >= it->base && addr < it->end && it->isSystem)
                    return true;
            }
        }
        return false;
    }

    duint ModuleCache::MainBase() const
    {
        std::shared_lock lock(m_mutex);
        return m_mainBase;
    }

    duint ModuleCache::MainSize() const
    {
        std::shared_lock lock(m_mutex);
        return m_mainEnd - m_mainBase;
    }

    std::string ModuleCache::MainName() const
    {
        std::shared_lock lock(m_mutex);
        return m_mainName;
    }

    std::vector<CachedModule> ModuleCache::GetAllModules() const
    {
        std::shared_lock lock(m_mutex);
        return m_modules;
    }
}
