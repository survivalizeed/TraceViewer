#pragma once

#include "_plugins.h"
#include <shared_mutex>
#include <string>
#include <vector>

namespace tvbridge
{
    struct CachedModule
    {
        duint base = 0;
        duint end = 0;
        bool isSystem = false;
        std::string name;
    };

    class ModuleCache
    {
    public:
        void Refresh();
        void Clear();

        bool ShouldSkipAddress(duint addr, bool skipSystem, bool skipNonMain) const;
        bool IsSystemAddress(duint addr) const;
        bool FindModule(duint addr, CachedModule& out) const;

        duint MainBase() const;
        duint MainSize() const;
        std::string MainName() const;
        std::vector<CachedModule> GetAllModules() const;

    private:
        mutable std::shared_mutex m_mutex;
        std::vector<CachedModule> m_modules;
        duint m_mainBase = 0;
        duint m_mainEnd = 0;
        std::string m_mainName;
    };
}
