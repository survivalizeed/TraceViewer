#pragma once

#include <Windows.h>
#include <array>
#include <cstdint>
#include <cstring>
#include <unordered_map>

namespace tvbridge
{
    class CodePageCache
    {
    public:
        static constexpr size_t kPageSize = 4096;
        static constexpr size_t kPageMask = kPageSize - 1;

        void Clear()
        {
            m_pages.clear();
        }

        bool ReadCode(HANDLE hProc, uint64_t addr, uint8_t* out, size_t len, size_t& outRead)
        {
            outRead = 0;
            if (!hProc || !out || len == 0) return false;

            while (outRead < len)
            {
                uint64_t curAddr = addr + outRead;
                uint64_t pageBase = curAddr & ~static_cast<uint64_t>(kPageMask);
                size_t pageOff = static_cast<size_t>(curAddr & kPageMask);
                size_t availInPage = std::min<size_t>(kPageSize - pageOff, len - outRead);

                auto it = m_pages.find(pageBase);
                if (it == m_pages.end())
                {
                    if (m_pages.size() >= 1024)
                        m_pages.clear();

                    std::array<uint8_t, kPageSize> pageBuf{};
                    SIZE_T bytesRead = 0;
                    if (!ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(pageBase), pageBuf.data(), kPageSize, &bytesRead) && bytesRead == 0)
                    {
                        // Fallback: partial read directly at curAddr
                        SIZE_T smallRead = 0;
                        if (ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(curAddr), out + outRead, availInPage, &smallRead) && smallRead > 0)
                        {
                            outRead += smallRead;
                            continue;
                        }
                        break;
                    }
                    it = m_pages.emplace(pageBase, pageBuf).first;
                }

                std::memcpy(out + outRead, it->second.data() + pageOff, availInPage);
                outRead += availInPage;
            }

            return outRead > 0;
        }

        void InvalidateAddress(uint64_t addr)
        {
            uint64_t pageBase = addr & ~static_cast<uint64_t>(kPageMask);
            m_pages.erase(pageBase);
        }

    private:
        std::unordered_map<uint64_t, std::array<uint8_t, kPageSize>> m_pages;
    };
}
