#include "PipeClient.h"

namespace tvbridge
{
    PipeClient::~PipeClient()
    {
        Stop();
    }

    void PipeClient::Start(ConnectCallback onConnected)
    {
        Stop();
        m_onConnected = std::move(onConnected);
        m_stop.store(false, std::memory_order_release);
        m_reconnectRequested.store(false, std::memory_order_release);
        m_hStopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);

        m_writerThread = std::thread(&PipeClient::WriterThreadProc, this);
    }

    void PipeClient::Stop()
    {
        m_stop.store(true, std::memory_order_release);
        if (m_hStopEvent)
            SetEvent(m_hStopEvent);

        ClosePipeHandle();
        m_queueCv.notify_all();

        if (m_writerThread.joinable())
            m_writerThread.join();

        if (m_hStopEvent)
        {
            CloseHandle(m_hStopEvent);
            m_hStopEvent = nullptr;
        }

        std::lock_guard lock(m_queueMutex);
        m_sendQueue.clear();
    }

    void PipeClient::ForceReconnect()
    {
        m_reconnectRequested.store(true, std::memory_order_release);
        ClosePipeHandle();
        m_queueCv.notify_all();
    }

    void PipeClient::ClosePipeHandle()
    {
        m_connected.store(false, std::memory_order_release);
        HANDLE h = INVALID_HANDLE_VALUE;
        {
            std::lock_guard lock(m_pipeMutex);
            h = m_hPipe;
            m_hPipe = INVALID_HANDLE_VALUE;
        }
        if (h != INVALID_HANDLE_VALUE)
        {
            CancelIoEx(h, nullptr);
            CloseHandle(h);
        }
    }

    bool PipeClient::EnqueuePacket(MsgType type, const std::vector<uint8_t>& payload, bool blockIfFull)
    {
        std::vector<uint8_t> framed(sizeof(FrameHeader) + payload.size());
        FrameHeader hdr{};
        hdr.magic = kBridgeMagic;
        hdr.type = static_cast<uint16_t>(type);
        hdr.flags = 0;
        hdr.payloadLen = static_cast<uint32_t>(payload.size());
        std::memcpy(framed.data(), &hdr, sizeof(hdr));
        if (!payload.empty())
            std::memcpy(framed.data() + sizeof(hdr), payload.data(), payload.size());

        return EnqueueRawFrame(std::move(framed), blockIfFull);
    }

    bool PipeClient::EnqueueRawFrame(std::vector<uint8_t>&& framedPacket, bool blockIfFull)
    {
        if (!IsConnected() || m_stop.load(std::memory_order_acquire))
            return false;

        std::unique_lock lock(m_queueMutex);
        if (m_sendQueue.size() >= kMaxQueuePackets)
        {
            if (!blockIfFull)
                return false;
            m_queueCv.wait(lock, [this]() {
                return m_stop.load(std::memory_order_acquire) ||
                       !m_connected.load(std::memory_order_acquire) ||
                       m_sendQueue.size() < kMaxQueuePackets;
            });
            if (m_stop.load(std::memory_order_acquire) || !m_connected.load(std::memory_order_acquire))
                return false;
        }

        m_sendQueue.push_back(std::move(framedPacket));
        lock.unlock();
        m_queueCv.notify_one();
        return true;
    }

    bool PipeClient::WriteAllOverlapped(HANDLE hPipe, const uint8_t* src, size_t len, HANDLE hEvent)
    {
        size_t total = 0;
        while (total < len && !m_stop.load(std::memory_order_acquire))
        {
            ResetEvent(hEvent);
            OVERLAPPED ov{};
            ov.hEvent = hEvent;

            DWORD toWrite = static_cast<DWORD>(len - total);
            DWORD written = 0;
            BOOL ok = WriteFile(hPipe, src + total, toWrite, &written, &ov);
            if (!ok)
            {
                DWORD err = GetLastError();
                if (err == ERROR_IO_PENDING)
                {
                    HANDLE handles[2] = { m_hStopEvent, hEvent };
                    DWORD waitRes = WaitForMultipleObjects(2, handles, FALSE, INFINITE);
                    if (waitRes != WAIT_OBJECT_0 + 1)
                    {
                        CancelIoEx(hPipe, &ov);
                        return false;
                    }
                    if (!GetOverlappedResult(hPipe, &ov, &written, FALSE))
                        return false;
                }
                else
                {
                    return false;
                }
            }
            if (written == 0)
                return false;
            total += written;
        }
        return total == len;
    }

    void PipeClient::WriterThreadProc()
    {
        HANDLE hWriteEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);

        while (!m_stop.load(std::memory_order_acquire))
        {
            m_reconnectRequested.store(false, std::memory_order_release);

            HANDLE hPipe = CreateFileW(
                kPipeName,
                GENERIC_WRITE,
                0,
                nullptr,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                nullptr);

            if (hPipe == INVALID_HANDLE_VALUE)
            {
                WaitForSingleObject(m_hStopEvent, 900);
                continue;
            }

            {
                std::lock_guard lock(m_pipeMutex);
                if (m_stop.load(std::memory_order_acquire))
                {
                    CloseHandle(hPipe);
                    break;
                }
                m_hPipe = hPipe;
            }

            {
                std::lock_guard qlock(m_queueMutex);
                m_sendQueue.clear();
            }

            m_connected.store(true, std::memory_order_release);

            if (m_onConnected)
                m_onConnected();

            while (!m_stop.load(std::memory_order_acquire) &&
                   !m_reconnectRequested.load(std::memory_order_acquire) &&
                   m_connected.load(std::memory_order_acquire))
            {
                std::vector<uint8_t> packet;
                {
                    std::unique_lock lock(m_queueMutex);
                    m_queueCv.wait_for(lock, std::chrono::milliseconds(500), [this]() {
                        return m_stop.load(std::memory_order_acquire) ||
                               m_reconnectRequested.load(std::memory_order_acquire) ||
                               !m_connected.load(std::memory_order_acquire) ||
                               !m_sendQueue.empty();
                    });

                    if (m_stop.load(std::memory_order_acquire) ||
                        m_reconnectRequested.load(std::memory_order_acquire) ||
                        !m_connected.load(std::memory_order_acquire))
                    {
                        break;
                    }
                    if (m_sendQueue.empty())
                        continue;

                    packet = std::move(m_sendQueue.front());
                    m_sendQueue.pop_front();
                }
                m_queueCv.notify_all();

                if (!WriteAllOverlapped(hPipe, packet.data(), packet.size(), hWriteEvent))
                {
                    ClosePipeHandle();
                    break;
                }
            }

            ClosePipeHandle();
            if (!m_stop.load(std::memory_order_acquire))
                WaitForSingleObject(m_hStopEvent, 400);
        }

        if (hWriteEvent)
            CloseHandle(hWriteEvent);
    }
}
