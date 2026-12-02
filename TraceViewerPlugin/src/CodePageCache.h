#pragma once

#include <Windows.h>
#include <algorithm>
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
        using DbgMemReadFn = bool(*)(uint64_t addr, void* buf, size_t len);

        void Clear()
        {
            m_pages.clear();
            m_lastPageBase = 0;
            m_lastPageData = nullptr;
        }

        bool ReadCode(HANDLE hProc, uint64_t addr, uint8_t* out, size_t len, size_t& outRead, DbgMemReadFn dbgReadFn = nullptr)
        {
            outRead = 0;
            if (!hProc || !out || len == 0) return false;

            uint64_t firstPage = addr & ~static_cast<uint64_t>(kPageMask);
            size_t firstOff = static_cast<size_t>(addr & kPageMask);
            if (m_lastPageData && firstPage == m_lastPageBase && firstOff + len <= kPageSize)
            {
                std::memcpy(out, m_lastPageData + firstOff, len);
                outRead = len;
                return true;
            }

            while (outRead < len)
            {
                uint64_t curAddr = addr + outRead;
                uint64_t pageBase = curAddr & ~static_cast<uint64_t>(kPageMask);
                size_t pageOff = static_cast<size_t>(curAddr & kPageMask);
                size_t availInPage = std::min<size_t>(kPageSize - pageOff, len - outRead);

                const uint8_t* pagePtr = nullptr;
                if (m_lastPageData && pageBase == m_lastPageBase)
                {
                    pagePtr = m_lastPageData;
                }
                else
                {
                    auto it = m_pages.find(pageBase);
                    if (it == m_pages.end())
                    {
                        if (m_pages.size() >= 2048)
                        {
                            m_pages.clear();
                            m_lastPageBase = 0;
                            m_lastPageData = nullptr;
                        }

                        std::array<uint8_t, kPageSize> pageBuf{};
                        SIZE_T bytesRead = 0;
                        bool loadedPage = (dbgReadFn && dbgReadFn(pageBase, pageBuf.data(), kPageSize));
                        if (!loadedPage)
                        {
                            loadedPage = ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(pageBase), pageBuf.data(), kPageSize, &bytesRead) ||
                                         (bytesRead > 0);
                        }
                        if (!loadedPage)
                        {
                            // Fallback: partial read directly at curAddr
                            SIZE_T smallRead = 0;
                            if (dbgReadFn && dbgReadFn(curAddr, out + outRead, availInPage))
                            {
                                outRead += availInPage;
                                continue;
                            }
                            if (ReadProcessMemory(hProc, reinterpret_cast<LPCVOID>(curAddr), out + outRead, availInPage, &smallRead) && smallRead > 0)
                            {
                                outRead += smallRead;
                                continue;
                            }
                            break;
                        }
                        it = m_pages.emplace(pageBase, pageBuf).first;
                    }
                    pagePtr = it->second.data();
                    m_lastPageBase = pageBase;
                    m_lastPageData = pagePtr;
                }

                std::memcpy(out + outRead, pagePtr + pageOff, availInPage);
                outRead += availInPage;
            }

            return outRead > 0;
        }

        void InvalidateAddress(uint64_t addr)
        {
            uint64_t pageBase = addr & ~static_cast<uint64_t>(kPageMask);
            if (m_lastPageBase == pageBase)
            {
                m_lastPageBase = 0;
                m_lastPageData = nullptr;
            }
            m_pages.erase(pageBase);
        }

    private:
        std::unordered_map<uint64_t, std::array<uint8_t, kPageSize>> m_pages;
        uint64_t m_lastPageBase = 0;
        const uint8_t* m_lastPageData = nullptr;
    };
}
