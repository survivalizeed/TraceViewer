#pragma once

#include "BridgeProtocol.h"
#include <Windows.h>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

namespace tvbridge
{
    class PipeClient
    {
    public:
        using MessageHandler = std::function<void(MsgType type, const uint8_t* payload, size_t len)>;
        using ConnectCallback = std::function<void()>;

        PipeClient() = default;
        ~PipeClient();

        PipeClient(const PipeClient&) = delete;
        PipeClient& operator=(const PipeClient&) = delete;

        void Start(MessageHandler onMessage, ConnectCallback onConnected = nullptr);
        void Stop();

        bool IsConnected() const { return m_connected.load(std::memory_order_acquire); }
        void ForceReconnect();

        bool EnqueuePacket(MsgType type, const std::vector<uint8_t>& payload, bool blockIfFull = false);
        bool EnqueueRawFrame(std::vector<uint8_t>&& framedPacket, bool blockIfFull = false);

    private:
        void ReaderThreadProc();
        void WriterThreadProc();
        void ClosePipeHandle();
        bool ReadExactOverlapped(HANDLE hPipe, uint8_t* dst, size_t len, HANDLE hEvent);
        bool WriteAllOverlapped(HANDLE hPipe, const uint8_t* src, size_t len, HANDLE hEvent);

        static constexpr size_t kMaxQueuePackets = 4096;

        MessageHandler m_onMessage;
        ConnectCallback m_onConnected;

        std::atomic<bool> m_stop{ false };
        std::atomic<bool> m_connected{ false };
        std::atomic<bool> m_reconnectRequested{ false };

        HANDLE m_hStopEvent = nullptr;
        HANDLE m_hPipe = INVALID_HANDLE_VALUE;
        std::mutex m_pipeMutex;

        std::mutex m_queueMutex;
        std::condition_variable m_queueCv;
        std::deque<std::vector<uint8_t>> m_sendQueue;

        std::thread m_readerThread;
        std::thread m_writerThread;
    };
}
