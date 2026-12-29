#include "StalkerProtocol.h"
#include "frida-core.h"

#include <Windows.h>
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

using namespace tvbridge;

namespace
{
    struct AggEdgeKey
    {
        uint64_t srcStart = 0;
        uint64_t srcEnd = 0;
        uint64_t dstStart = 0;

        bool operator==(const AggEdgeKey& o) const noexcept
        {
            return srcStart == o.srcStart && srcEnd == o.srcEnd && dstStart == o.dstStart;
        }
    };

    struct AggEdgeKeyHash
    {
        size_t operator()(const AggEdgeKey& k) const noexcept
        {
            size_t h = std::hash<uint64_t>{}(k.srcStart);
            h ^= std::hash<uint64_t>{}(k.srcEnd) * 0x9E3779B97F4A7C15ULL;
            h ^= std::hash<uint64_t>{}(k.dstStart) * 0xBF58476D1CE4E5B9ULL;
            return h;
        }
    };

    struct HostState
    {
        HANDLE hDataPipe = INVALID_HANDLE_VALUE; // Host -> Plugin (write-only)
        HANDLE hCtlPipe = INVALID_HANDLE_VALUE;  // Plugin -> Host (read-only)
        std::mutex pipeWriteMutex;

        GMainLoop* loop = nullptr;
        FridaScript* script = nullptr;
        std::atomic<bool> stopRequested{ false };
        std::atomic<bool> stoppedSent{ false };
        std::atomic<bool> agentAckedStop{ false };
        std::atomic<bool> aggregateEdges{ false };
        std::atomic<uint64_t> totalEvents{ 0 };
        uint64_t startTick = 0;
        std::string stopReason = "Stopped";
        std::mutex reasonMutex;

        std::mutex aggMutex;
        std::unordered_map<AggEdgeKey, uint64_t, AggEdgeKeyHash> aggMap;
        bool aggHasPrev = false;
        uint64_t aggPrevStart = 0;
        uint64_t aggPrevEnd = 0;

        void SetStopReason(const std::string& reason)
        {
            std::lock_guard lock(reasonMutex);
            if (stopReason == "Stopped" && !reason.empty())
                stopReason = reason;
        }

        std::string GetStopReason()
        {
            std::lock_guard lock(reasonMutex);
            return stopReason;
        }

        bool WriteFrame(StalkerMsgType type, uint16_t flags, const void* payload, uint32_t payloadLen)
        {
            std::lock_guard lock(pipeWriteMutex);
            if (hDataPipe == INVALID_HANDLE_VALUE)
                return false;

            StalkerFrameHeader hdr{};
            hdr.magic = kStalkerMagic;
            hdr.type = static_cast<uint16_t>(type);
            hdr.flags = flags;
            hdr.payloadLen = payloadLen;

            DWORD written = 0;
            if (!WriteFile(hDataPipe, &hdr, sizeof(hdr), &written, nullptr) || written != sizeof(hdr))
                return false;

            if (payloadLen > 0 && payload)
            {
                const auto* p = static_cast<const uint8_t*>(payload);
                uint32_t remaining = payloadLen;
                while (remaining > 0)
                {
                    DWORD toWrite = remaining;
                    if (!WriteFile(hDataPipe, p, toWrite, &written, nullptr) || written == 0)
                        return false;
                    p += written;
                    remaining -= written;
                }
            }
            return true;
        }

        void SendLog(const std::string& text)
        {
            uint16_t len = static_cast<uint16_t>((text.size() > 65535) ? 65535 : text.size());
            std::vector<uint8_t> buf(2 + len);
            std::memcpy(buf.data(), &len, 2);
            if (len > 0)
                std::memcpy(buf.data() + 2, text.data(), len);
            WriteFrame(StalkerMsgType::Log, 0, buf.data(), static_cast<uint32_t>(buf.size()));
        }

        void SendReady(uint64_t mainBase, uint64_t mainSize, uint32_t excludedCount, uint32_t userModCount)
        {
            uint8_t buf[24]{};
            std::memcpy(buf + 0, &mainBase, 8);
            std::memcpy(buf + 8, &mainSize, 8);
            std::memcpy(buf + 16, &excludedCount, 4);
            std::memcpy(buf + 20, &userModCount, 4);
            WriteFrame(StalkerMsgType::Ready, 0, buf, sizeof(buf));
        }

        void SendStoppedOnce(const std::string& reason)
        {
            bool expected = false;
            if (!stoppedSent.compare_exchange_strong(expected, true, std::memory_order_acq_rel))
                return;

            uint32_t total = static_cast<uint32_t>(
                (totalEvents.load(std::memory_order_acquire) > 0xFFFFFFFFull)
                    ? 0xFFFFFFFFull
                    : totalEvents.load(std::memory_order_acquire));
            uint32_t elapsed = (startTick > 0) ? static_cast<uint32_t>(GetTickCount64() - startTick) : 0;
            uint16_t rlen = static_cast<uint16_t>((reason.size() > 65535) ? 65535 : reason.size());

            std::vector<uint8_t> buf(10 + rlen);
            std::memcpy(buf.data() + 0, &total, 4);
            std::memcpy(buf.data() + 4, &elapsed, 4);
            std::memcpy(buf.data() + 8, &rlen, 2);
            if (rlen > 0)
                std::memcpy(buf.data() + 10, reason.data(), rlen);
            WriteFrame(StalkerMsgType::Stopped, 0, buf.data(), static_cast<uint32_t>(buf.size()));
        }
    };

    gboolean QuitLoopIdle(gpointer userData)
    {
        auto* st = static_cast<HostState*>(userData);
        if (st && st->loop && g_main_loop_is_running(st->loop))
            g_main_loop_quit(st->loop);
        return G_SOURCE_REMOVE;
    }

    gboolean RequestScriptStopIdle(gpointer userData)
    {
        auto* st = static_cast<HostState*>(userData);
        if (st && st->script)
        {
            frida_script_post(st->script, "{\"type\":\"stop\"}", nullptr);
        }
        return G_SOURCE_REMOVE;
    }

    void OnDetached(FridaSession*, FridaSessionDetachReason reason, FridaCrash* crash, gpointer userData)
    {
        auto* st = static_cast<HostState*>(userData);
        if (!st)
            return;

        gchar* reasonStr = g_enum_to_string(FRIDA_TYPE_SESSION_DETACH_REASON, reason);
        std::string msg = std::string("Frida detached: ") + (reasonStr ? reasonStr : "unknown");
        if (crash)
            msg += " (target crashed)";
        if (reasonStr)
            g_free(reasonStr);

        st->SetStopReason(msg);
        st->stopRequested.store(true, std::memory_order_release);
        g_idle_add(QuitLoopIdle, st);
    }

    uint64_t ParseJsonU64(const char* json, const char* key)
    {
        if (!json || !key)
            return 0;
        std::string needle = std::string("\"") + key + "\":";
        const char* p = std::strstr(json, needle.c_str());
        if (!p)
            return 0;
        p += needle.size();
        while (*p == ' ' || *p == '\t')
            ++p;
        if (*p == '"')
        {
            ++p;
            return std::strtoull(p, nullptr, 0);
        }
        return std::strtoull(p, nullptr, 10);
    }

    std::string ParseJsonString(const char* json, const char* key)
    {
        if (!json || !key)
            return {};
        std::string needle = std::string("\"") + key + "\":\"";
        const char* p = std::strstr(json, needle.c_str());
        if (!p)
            return {};
        p += needle.size();
        const char* end = std::strchr(p, '"');
        if (!end)
            return {};
        return std::string(p, end);
    }

    void FlushAggregatedEdges(HostState* st)
    {
        if (!st || !st->aggregateEdges.load(std::memory_order_acquire))
            return;

        std::unordered_map<AggEdgeKey, uint64_t, AggEdgeKeyHash> localMap;
        {
            std::lock_guard lock(st->aggMutex);
            if (st->aggMap.empty())
                return;
            localMap.swap(st->aggMap);
        }

        constexpr size_t kMaxAggBatch = 4096;
        std::vector<uint8_t> pkt;
        pkt.resize(4 + std::min(localMap.size(), kMaxAggBatch) * sizeof(StalkerAggEdge));
        uint32_t outCount = 0;

        auto flush = [&]() {
            if (outCount == 0)
                return;
            std::memcpy(pkt.data(), &outCount, 4);
            st->WriteFrame(StalkerMsgType::AggregatedEdges, 0, pkt.data(),
                static_cast<uint32_t>(4 + outCount * sizeof(StalkerAggEdge)));
            outCount = 0;
        };

        for (const auto& [k, cnt] : localMap)
        {
            StalkerAggEdge ae{};
            ae.srcStart = k.srcStart;
            ae.srcEnd = k.srcEnd;
            ae.dstStart = k.dstStart;
            ae.hitCount = static_cast<uint32_t>((cnt > 0xFFFFFFFFull) ? 0xFFFFFFFFull : cnt);
            ae.reserved = 0;
            std::memcpy(pkt.data() + 4 + outCount * sizeof(StalkerAggEdge), &ae, sizeof(ae));
            ++outCount;
            if (outCount >= kMaxAggBatch)
                flush();
        }
        flush();
    }

    void ProcessBinaryGumEvents(HostState* st, GBytes* data)
    {
        gsize byteLen = 0;
        const auto* raw = static_cast<const uint8_t*>(g_bytes_get_data(data, &byteLen));
        if (!raw || byteLen < 32)
            return;

        // GumEvent x64 union size is 32 bytes:
        //   offset 0:  uint32 type (GUM_BLOCK = 8)
        //   offset 4:  padding
        //   offset 8:  uint64 start
        //   offset 16: uint64 end
        //   offset 24: reserved
        constexpr size_t kGumEventSize = 32;
        constexpr uint32_t kGumBlockEvent = 8u;
        constexpr size_t kMaxBatchSpans = 8192;
        constexpr size_t kMaxAggEntries = 500000;

        const size_t eventCount = byteLen / kGumEventSize;
        const bool aggregate = st->aggregateEdges.load(std::memory_order_relaxed);

        if (aggregate)
        {
            bool needFlush = false;
            uint64_t addedRaw = 0;
            {
                std::lock_guard lock(st->aggMutex);
                for (size_t i = 0; i < eventCount; ++i)
                {
                    const uint8_t* ev = raw + i * kGumEventSize;
                    uint32_t evType = 0;
                    uint64_t startIp = 0;
                    uint64_t endIp = 0;
                    std::memcpy(&evType, ev, 4);
                    if (evType != kGumBlockEvent)
                        continue;
                    std::memcpy(&startIp, ev + 8, 8);
                    std::memcpy(&endIp, ev + 16, 8);
                    if (startIp == 0 || endIp <= startIp)
                        continue;

                    ++addedRaw;
                    if (st->aggHasPrev)
                        st->aggMap[AggEdgeKey{ st->aggPrevStart, st->aggPrevEnd, startIp }] += 1;
                    st->aggPrevStart = startIp;
                    st->aggPrevEnd = endIp;
                    st->aggHasPrev = true;
                }
                if (st->aggMap.size() >= kMaxAggEntries)
                    needFlush = true;
            }
            if (addedRaw > 0)
                st->totalEvents.fetch_add(addedRaw, std::memory_order_relaxed);
            if (needFlush)
                FlushAggregatedEdges(st);
            return;
        }

        std::vector<uint8_t> pkt;
        pkt.resize(4 + std::min(eventCount, kMaxBatchSpans) * sizeof(StalkerBlockSpan));
        uint32_t outCount = 0;

        auto flush = [&]() {
            if (outCount == 0)
                return;
            std::memcpy(pkt.data(), &outCount, 4);
            st->WriteFrame(StalkerMsgType::Events, 0, pkt.data(),
                static_cast<uint32_t>(4 + outCount * sizeof(StalkerBlockSpan)));
            st->totalEvents.fetch_add(outCount, std::memory_order_relaxed);
            outCount = 0;
        };

        for (size_t i = 0; i < eventCount; ++i)
        {
            const uint8_t* ev = raw + i * kGumEventSize;
            uint32_t evType = 0;
            uint64_t startIp = 0;
            uint64_t endIp = 0;
            std::memcpy(&evType, ev, 4);
            if (evType != kGumBlockEvent)
                continue;
            std::memcpy(&startIp, ev + 8, 8);
            std::memcpy(&endIp, ev + 16, 8);
            if (startIp == 0)
                continue;

            StalkerBlockSpan span{ startIp, endIp };
            std::memcpy(pkt.data() + 4 + outCount * sizeof(StalkerBlockSpan), &span, sizeof(span));
            ++outCount;
            if (outCount >= kMaxBatchSpans)
                flush();
        }
        flush();
    }

    void OnMessage(FridaScript*, const gchar* message, GBytes* data, gpointer userData)
    {
        auto* st = static_cast<HostState*>(userData);
        if (!st || !message)
            return;

        if (data != nullptr && std::strstr(message, "\"agg\"") != nullptr)
        {
            gsize byteLen = 0;
            const auto* raw = static_cast<const uint8_t*>(g_bytes_get_data(data, &byteLen));
            if (raw && byteLen >= sizeof(StalkerAggEdge))
            {
                uint32_t count = static_cast<uint32_t>(byteLen / sizeof(StalkerAggEdge));
                std::vector<uint8_t> pkt(4 + count * sizeof(StalkerAggEdge));
                std::memcpy(pkt.data(), &count, 4);
                std::memcpy(pkt.data() + 4, raw, count * sizeof(StalkerAggEdge));
                st->WriteFrame(StalkerMsgType::AggregatedEdges, 0, pkt.data(),
                    static_cast<uint32_t>(pkt.size()));
                st->totalEvents.fetch_add(count, std::memory_order_relaxed);
            }
            return;
        }

        if (data != nullptr && std::strstr(message, "\"ev\"") != nullptr)
        {
            ProcessBinaryGumEvents(st, data);
            return;
        }

        if (std::strstr(message, "\"ready\"") != nullptr)
        {
            uint64_t mainBase = ParseJsonU64(message, "mainBase");
            uint64_t mainSize = ParseJsonU64(message, "mainSize");
            uint32_t excl = static_cast<uint32_t>(ParseJsonU64(message, "excluded"));
            uint32_t umods = static_cast<uint32_t>(ParseJsonU64(message, "userMods"));
            st->startTick = GetTickCount64();
            st->SendReady(mainBase, mainSize, excl, umods);
            return;
        }

        if (std::strstr(message, "\"stopped\"") != nullptr)
        {
            FlushAggregatedEdges(st);
            std::string reason = ParseJsonString(message, "reason");
            st->SetStopReason(reason.empty() ? "Completed" : reason);
            st->agentAckedStop.store(true, std::memory_order_release);
            st->stopRequested.store(true, std::memory_order_release);
            // Send Stopped BEFORE g_main_loop_quit / frida_script_unload_sync so the host never deadlocks
            // when the plugin keeps targetTid suspended (e.g. DR0 stop fallback) until Stopped arrives.
            st->SendStoppedOnce(st->GetStopReason());
            g_idle_add(QuitLoopIdle, st);
            return;
        }

        if (std::strstr(message, "\"error\"") != nullptr || std::strstr(message, "\"log\"") != nullptr)
        {
            std::string msg = ParseJsonString(message, "msg");
            if (msg.empty())
                msg = message;
            st->SendLog(msg);
            return;
        }
    }

    std::string BuildAgentScript(uint32_t tid, bool skipSys, bool aggregate, const std::vector<uint64_t>& stopAddrs)
    {
        std::string stopListJs = "[";
        for (size_t i = 0; i < stopAddrs.size(); ++i)
        {
            if (stopAddrs[i] == 0)
                continue;
            if (stopListJs.size() > 1)
                stopListJs += ", ";
            char addrBuf[32]{};
            std::snprintf(addrBuf, sizeof(addrBuf), "'0x%llX'", static_cast<unsigned long long>(stopAddrs[i]));
            stopListJs += addrBuf;
        }
        stopListJs += "]";

        char hdr[160]{};
        std::snprintf(hdr, sizeof(hdr),
            "const CFG = { tid: %u, skipSys: %s, aggregate: %s, stopAddrs: ",
            tid,
            skipSys ? "true" : "false",
            aggregate ? "true" : "false");

        std::string prefix = std::string(hdr) + stopListJs + " };\n";

        static const char* kBody = R"JS(
'use strict';

let g_stopped = false;
let g_fastAgg = null;
let g_compiledBlocks = 0;
const g_stopPtrs = CFG.stopAddrs.map(a => ptr(a)).filter(p => !p.isNull());
const g_stopSet = new Set(g_stopPtrs.map(p => p.toString()));
const g_hasStop = g_stopSet.size > 0;

function isSystemPath(p) {
    if (!p) return false;
    const low = p.toLowerCase();
    return low.indexOf('\\windows\\system32\\') !== -1 ||
           low.indexOf('\\windows\\syswow64\\') !== -1 ||
           low.indexOf('\\windows\\winsxs\\') !== -1;
}

function isEhCriticalModule(name) {
    if (!name) return false;
    const low = name.toLowerCase();
    return low === 'ntdll.dll' ||
           low === 'kernelbase.dll' ||
           low === 'kernel32.dll' ||
           low.indexOf('vcruntime') === 0;
}

function containsAnyStop(mod) {
    if (!g_hasStop) return false;
    const modEnd = mod.base.add(mod.size);
    for (const p of g_stopPtrs) {
        if (p.compare(mod.base) >= 0 && p.compare(modEnd) < 0)
            return true;
    }
    return false;
}

function flushFastAgg() {
    if (!g_fastAgg) return;
    const agg = g_fastAgg;
    g_fastAgg = null;

    const usedCount = agg.state.add(24).readU32();
    const totalHits = agg.state.add(40).readU64().toNumber();
    const overflow = agg.state.add(16).readU64().toNumber();
    send({ t: 'log', msg: '[INFO] agg stats: compiledBlocks=' + g_compiledBlocks + ', uniqueEdges=' + usedCount + ', totalHits=' + totalHits });
    if (overflow > 0) {
        send({ t: 'log', msg: '[WARN] In-process edge table overflowed (' + overflow + ' hits dropped past 524k unique edges).' });
    }

    const CHUNK = 4096;
    let buf = new ArrayBuffer(CHUNK * 32);
    let dv = new DataView(buf);
    let outIdx = 0;

    function flushChunk() {
        if (outIdx === 0) return;
        send({ t: 'agg' }, outIdx === CHUNK ? buf : buf.slice(0, outIdx * 32));
        outIdx = 0;
    }

    for (let i = 0; i < usedCount; i++) {
        const slot = agg.used.add(i * 4).readU32();
        const entryPtr = agg.table.add(slot * 16);
        const keyU64 = entryPtr.readU64();
        if (keyU64.equals(0)) continue;

        const prevId = keyU64.shr(32).toNumber() >>> 0;
        const curId = keyU64.and(0xFFFFFFFF).toNumber() >>> 0;
        const prevBlk = agg.blocks[prevId];
        const curBlk = agg.blocks[curId];
        if (!prevBlk || !curBlk) continue;

        let cnt = entryPtr.add(8).readU64().toNumber();
        if (cnt > 0xFFFFFFFF) cnt = 0xFFFFFFFF;

        const off = outIdx * 32;
        dv.setBigUint64(off + 0, BigInt(prevBlk.start), true);
        dv.setBigUint64(off + 8, BigInt(prevBlk.end), true);
        dv.setBigUint64(off + 16, BigInt(curBlk.start), true);
        dv.setUint32(off + 24, cnt >>> 0, true);
        dv.setUint32(off + 28, 0, true);
        outIdx++;
        if (outIdx >= CHUNK)
            flushChunk();
    }
    flushChunk();
}

function finishTrace(reason) {
    if (g_stopped) return;
    g_stopped = true;
    try {
        Stalker.unfollow(CFG.tid);
        Stalker.flush();
    } catch (e) {
        send({ t: 'log', msg: '[WARN] Stalker cleanup error: ' + e.message });
    }
    try {
        flushFastAgg();
    } catch (e) {
        send({ t: 'log', msg: '[WARN] Fast aggregator flush error: ' + e.message });
    }
    send({ t: 'stopped', reason: reason || 'Stopped' });
}

function waitStopMessage() {
    recv('stop', () => {
        finishTrace('Stopped by user');
    });
}

function createFastInProcessAggregator() {
    const TABLE_CAP = 524288; // 16 bytes/entry = 8 MB
    const table = Memory.alloc(TABLE_CAP * 16);
    const used = Memory.alloc(TABLE_CAP * 4);
    const state = Memory.alloc(48);
    // [0]=prev_id(u32), [4]=has_prev(u32), [8]=table(ptr), [16]=overflow(u64),
    // [24]=used_count(u32), [28]=pad(u32), [32]=used(ptr), [40]=total(u64)
    state.writeU32(0);
    state.add(4).writeU32(0);
    state.add(8).writePointer(table);
    state.add(16).writeU64(0);
    state.add(24).writeU32(0);
    state.add(28).writeU32(0);
    state.add(32).writePointer(used);
    state.add(40).writeU64(0);

    const cm = new CModule(`
        #include <stdint.h>
        typedef struct { uint64_t key; uint64_t count; } Entry;
        typedef struct {
            uint32_t prev_id;
            uint32_t has_prev;
            Entry *table;
            uint64_t overflow;
            uint32_t used_count;
            uint32_t pad;
            uint32_t *used;
            uint64_t total;
        } State;

        void record_block(State *st, uint32_t cur_id) {
            st->total++;
            if (!st->has_prev) {
                st->prev_id = cur_id;
                st->has_prev = 1;
                return;
            }
            uint32_t prev = st->prev_id;
            st->prev_id = cur_id;
            uint64_t key = ((uint64_t)prev << 32) | (uint64_t)cur_id;
            uint32_t idx = ((prev * 2654435761u) ^ cur_id) & 524287u;
            Entry *tbl = st->table;
            for (int i = 0; i < 16; i++) {
                uint32_t slot = (idx + (uint32_t)i) & 524287u;
                Entry *e = &tbl[slot];
                if (e->key == key) {
                    e->count++;
                    return;
                }
                if (e->key == 0) {
                    e->key = key;
                    e->count = 1;
                    if (st->used_count < 524288u)
                        st->used[st->used_count++] = slot;
                    return;
                }
            }
            st->overflow++;
        }
    `);

    return {
        cm: cm,
        recordFn: cm.record_block,
        state: state,
        table: table,
        used: used,
        blocks: [null],
        blockMap: new Map(),
        nextId: 1
    };
}

(function init() {
    const mainMod = Process.mainModule;
    let excluded = 0;
    let userMods = 0;
    // System DLLs kept unexcluded so Windows x64 SEH/C++ EH unwinding sees real .pdata return addresses
    // instead of Stalker slab trampolines (which turn caught 0xE06D7363 throws into last-chance crashes).
    const skipRecordRanges = [];

    for (const m of Process.enumerateModules()) {
        const isMain = m.base.equals(mainMod.base);
        const keepForStop = g_hasStop && containsAnyStop(m);
        if (!isMain && !keepForStop && CFG.skipSys && isSystemPath(m.path)) {
            if (isEhCriticalModule(m.name)) {
                skipRecordRanges.push({ base: m.base, end: m.base.add(m.size) });
                userMods++;
            } else {
                try {
                    Stalker.exclude({ base: m.base, size: m.size });
                    excluded++;
                } catch (e) {
                }
            }
        } else {
            userMods++;
        }
    }

    function isSkipRecord(addr) {
        for (let i = 0; i < skipRecordRanges.length; i++) {
            const r = skipRecordRanges[i];
            if (addr.compare(r.base) >= 0 && addr.compare(r.end) < 0)
                return true;
        }
        return false;
    }

    Stalker.trustThreshold = 0;

    // Fast path for block + aggregate: CModule in-process hash table (no QuickJS/IPC event flood, ~20x faster).
    let useFastAgg = false;
    if (CFG.aggregate) {
        try {
            g_fastAgg = createFastInProcessAggregator();
            useFastAgg = true;
        } catch (e) {
            g_fastAgg = null;
            send({ t: 'log', msg: '[WARN] CModule fast aggregator unavailable (' + e.message + '); falling back to onReceive.' });
        }
    }

    const followOpts = {};
    if (useFastAgg) {
        const agg = g_fastAgg;
        followOpts.events = { call: false, ret: false, exec: false, block: false, compile: false };
        followOpts.transform = function (iterator) {
            let insn = iterator.next();
            if (insn === null) return;

            const startPtr = insn.address;
            if (isSkipRecord(startPtr)) {
                iterator.keep();
                while ((insn = iterator.next()) !== null)
                    iterator.keep();
                return;
            }
            const startStr = startPtr.toString();
            let id = agg.blockMap.get(startStr);
            if (id === undefined) {
                id = agg.nextId++;
                g_compiledBlocks++;
                agg.blockMap.set(startStr, id);
                agg.blocks.push({ start: startStr, end: startPtr.add(insn.size).toString() });
            }

            // Scalar-only Win64 ABI-safe call into CModule (never touches XMM/YMM/ZMM).
            iterator.putPushfx();
            iterator.putPushReg('rax');
            iterator.putPushReg('rcx');
            iterator.putPushReg('rdx');
            iterator.putPushReg('r8');
            iterator.putPushReg('r9');
            iterator.putPushReg('r10');
            iterator.putPushReg('r11');
            iterator.putPushReg('rbx');
            iterator.putMovRegReg('rbx', 'rsp');
            iterator.putBytes([0x48, 0x83, 0xE4, 0xF0]); // and rsp, -16
            iterator.putSubRegImm('rsp', 32);             // Win64 shadow space
            iterator.putMovRegAddress('rcx', agg.state);
            iterator.putMovRegU32('edx', id);
            iterator.putMovRegAddress('rax', agg.recordFn);
            iterator.putCallReg('rax');
            iterator.putMovRegReg('rsp', 'rbx');
            iterator.putPopReg('rbx');
            iterator.putPopReg('r11');
            iterator.putPopReg('r10');
            iterator.putPopReg('r9');
            iterator.putPopReg('r8');
            iterator.putPopReg('rdx');
            iterator.putPopReg('rcx');
            iterator.putPopReg('rax');
            iterator.putPopfx();

            let lastEnd = startPtr.add(insn.size);
            if (g_hasStop && !g_stopped) {
                const a0 = insn.address.toString();
                if (g_stopSet.has(a0)) {
                    iterator.putCallout(function () {
                        if (!g_stopped)
                            finishTrace('Hit stop address ' + a0);
                    });
                }
            }
            iterator.keep();

            while ((insn = iterator.next()) !== null) {
                lastEnd = insn.address.add(insn.size);
                if (g_hasStop && !g_stopped) {
                    const ai = insn.address.toString();
                    if (g_stopSet.has(ai)) {
                        iterator.putCallout(function () {
                            if (!g_stopped)
                                finishTrace('Hit stop address ' + ai);
                        });
                    }
                }
                iterator.keep();
            }
            agg.blocks[id].end = lastEnd.toString();
        };
    } else {
        Stalker.queueCapacity = 1048576;
        Stalker.queueDrainInterval = 66;
        followOpts.events = { call: false, ret: false, exec: false, block: true, compile: false };
        followOpts.onReceive = function (events) {
            if (events && events.byteLength > 0) {
                send({ t: 'ev' }, events);
            }
        };

        if (g_hasStop) {
            followOpts.transform = function (iterator) {
                let insn;
                while ((insn = iterator.next()) !== null) {
                    if (!g_stopped) {
                        const addrStr = insn.address.toString();
                        if (g_stopSet.has(addrStr)) {
                            iterator.putCallout(function () {
                                if (!g_stopped) {
                                    finishTrace('Hit stop address ' + addrStr);
                                }
                            });
                        }
                    }
                    iterator.keep();
                }
            };
        }
    }

    // Flush in-process agg table before process exit so we never lose recorded edges on Process exited.
    try {
        const ntdll = Process.findModuleByName('ntdll.dll');
        if (ntdll) {
            const ntTerm = ntdll.findExportByName('NtTerminateProcess');
            if (ntTerm) {
                Interceptor.attach(ntTerm, {
                    onEnter(args) {
                        if (g_stopped) return;
                        const h = args[0];
                        // Current process handle is NULL (first pass) or -1 (0xFFFFFFFFFFFFFFFF).
                        if (h.isNull() || h.toString() === '0xffffffffffffffff') {
                            finishTrace('Process exiting');
                            Thread.sleep(0.05);
                        }
                    }
                });
            }
        }
    } catch (e) {
    }

    waitStopMessage();

    try {
        Stalker.follow(CFG.tid, followOpts);
    } catch (e) {
        send({ t: 'log', msg: '[ERROR] Stalker.follow(' + CFG.tid + ') failed: ' + e.message });
        send({ t: 'stopped', reason: 'Stalker.follow failed' });
        return;
    }

    send({
        t: 'ready',
        mainBase: mainMod.base.toString(),
        mainSize: mainMod.size,
        excluded: excluded,
        userMods: userMods
    });
})();
)JS";
        return prefix + kBody;
    }

    void PipeReaderThreadProc(HostState* st)
    {
        while (!st->stopRequested.load(std::memory_order_acquire))
        {
            StalkerFrameHeader hdr{};
            DWORD got = 0;
            if (!ReadFile(st->hCtlPipe, &hdr, sizeof(hdr), &got, nullptr) || got != sizeof(hdr))
            {
                st->SetStopReason("Control pipe closed");
                st->stopRequested.store(true, std::memory_order_release);
                g_idle_add(RequestScriptStopIdle, st);
                g_idle_add(QuitLoopIdle, st);
                break;
            }
            if (hdr.magic != kStalkerMagic)
                continue;
            if (hdr.payloadLen > 0)
            {
                std::vector<uint8_t> discard(hdr.payloadLen);
                DWORD readTotal = 0;
                while (readTotal < hdr.payloadLen)
                {
                    DWORD chunk = 0;
                    if (!ReadFile(st->hCtlPipe, discard.data() + readTotal, hdr.payloadLen - readTotal, &chunk, nullptr) || chunk == 0)
                        break;
                    readTotal += chunk;
                }
            }
            if (hdr.type == static_cast<uint16_t>(StalkerMsgType::Stop))
            {
                st->SetStopReason("Stopped by user");
                st->stopRequested.store(true, std::memory_order_release);
                g_idle_add(RequestScriptStopIdle, st);
                // Give JS agent up to 1.5s on the GLib loop to flush remaining Stalker events before forcing quit.
                g_timeout_add(1500, QuitLoopIdle, st);
                break;
            }
        }
    }
}

int main(int argc, char** argv)
{
    std::string pipeName;
    uint32_t targetPid = 0;
    uint32_t targetTid = 0;
    bool skipSys = true;
    bool aggregate = false;
    std::vector<uint64_t> stopAddrs;

    auto addStopAddr = [&](uint64_t addr) {
        if (addr == 0)
            return;
        for (uint64_t existing : stopAddrs)
        {
            if (existing == addr)
                return;
        }
        stopAddrs.push_back(addr);
    };

    for (int i = 1; i < argc; ++i)
    {
        std::string arg = argv[i];
        if (arg == "--pipe" && i + 1 < argc)
            pipeName = argv[++i];
        else if (arg == "--pid" && i + 1 < argc)
            targetPid = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 0));
        else if (arg == "--tid" && i + 1 < argc)
            targetTid = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 0));
        else if (arg == "--skip-sys" && i + 1 < argc)
            skipSys = std::atoi(argv[++i]) != 0;
        else if (arg == "--aggregate" && i + 1 < argc)
            aggregate = std::atoi(argv[++i]) != 0;
        else if (arg == "--stop-addr" && i + 1 < argc)
            addStopAddr(std::strtoull(argv[++i], nullptr, 0));
        else if (arg == "--stop-addrs" && i + 1 < argc)
        {
            std::string csv = argv[++i];
            size_t pos = 0;
            while (pos < csv.size())
            {
                size_t comma = csv.find(',', pos);
                std::string tok = (comma == std::string::npos) ? csv.substr(pos) : csv.substr(pos, comma - pos);
                if (!tok.empty())
                    addStopAddr(std::strtoull(tok.c_str(), nullptr, 0));
                if (comma == std::string::npos)
                    break;
                pos = comma + 1;
            }
        }
    }

    if (pipeName.empty() || targetPid == 0 || targetTid == 0)
    {
        std::fprintf(stderr, "Usage: TraceStalkerHost --pipe <name> --pid <pid> --tid <tid> [--skip-sys 0|1] [--aggregate 0|1] [--stop-addr 0x...]\n");
        return 2;
    }

    // Separate unidirectional pipes prevent Win32 synchronous ReadFile/WriteFile serialization deadlocks
    std::string ctlPipeName = pipeName + "_ctl";
    HANDLE hDataPipe = CreateFileA(
        pipeName.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (hDataPipe == INVALID_HANDLE_VALUE)
    {
        std::fprintf(stderr, "Failed to open data pipe '%s' (err=%lu)\n", pipeName.c_str(), GetLastError());
        return 3;
    }

    HANDLE hCtlPipe = CreateFileA(
        ctlPipeName.c_str(),
        GENERIC_READ,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (hCtlPipe == INVALID_HANDLE_VALUE)
    {
        std::fprintf(stderr, "Failed to open control pipe '%s' (err=%lu)\n", ctlPipeName.c_str(), GetLastError());
        CloseHandle(hDataPipe);
        return 3;
    }

    frida_init();

    HostState st{};
    st.hDataPipe = hDataPipe;
    st.hCtlPipe = hCtlPipe;
    st.aggregateEdges.store(aggregate, std::memory_order_relaxed);
    st.loop = g_main_loop_new(nullptr, TRUE);

    std::thread readerThread(PipeReaderThreadProc, &st);

    FridaDeviceManager* manager = frida_device_manager_new();
    GError* error = nullptr;
    FridaDevice* localDevice = frida_device_manager_get_device_by_type_sync(
        manager, FRIDA_DEVICE_TYPE_LOCAL, 5000, nullptr, &error);

    if (error || !localDevice)
    {
        std::string msg = std::string("[ERROR] Frida local device unavailable: ") + (error ? error->message : "null");
        if (error) { g_error_free(error); error = nullptr; }
        st.SendLog(msg);
        st.SendStoppedOnce(msg);
    }
    else
    {
        FridaSession* session = frida_device_attach_sync(localDevice, targetPid, nullptr, nullptr, &error);
        if (error || !session)
        {
            std::string msg = std::string("[ERROR] Frida attach failed: ") + (error ? error->message : "null");
            if (error) { g_error_free(error); error = nullptr; }
            st.SendLog(msg);
            st.SendStoppedOnce(msg);
        }
        else
        {
            g_signal_connect(session, "detached", G_CALLBACK(OnDetached), &st);
            if (!frida_session_is_detached(session))
            {
                std::string scriptSrc = BuildAgentScript(targetTid, skipSys, aggregate, stopAddrs);
                FridaScriptOptions* opts = frida_script_options_new();
                frida_script_options_set_name(opts, "tv_stalker");
                frida_script_options_set_runtime(opts, FRIDA_SCRIPT_RUNTIME_QJS);

                FridaScript* script = frida_session_create_script_sync(session, scriptSrc.c_str(), opts, nullptr, &error);
                g_clear_object(&opts);

                if (error || !script)
                {
                    std::string msg = std::string("[ERROR] Frida create_script failed: ") + (error ? error->message : "null");
                    if (error) { g_error_free(error); error = nullptr; }
                    st.SendLog(msg);
                    st.SendStoppedOnce(msg);
                }
                else
                {
                    st.script = script;
                    g_signal_connect(script, "message", G_CALLBACK(OnMessage), &st);

                    frida_script_load_sync(script, nullptr, &error);
                    if (error)
                    {
                        std::string msg = std::string("[ERROR] Frida script load failed: ") + error->message;
                        g_error_free(error);
                        error = nullptr;
                        st.SendLog(msg);
                        st.SendStoppedOnce(msg);
                    }
                    else
                    {
                        if (g_main_loop_is_running(st.loop))
                            g_main_loop_run(st.loop);
                    }

                    st.script = nullptr;
                    // Guarantee Stopped is delivered before any blocking Frida teardown (unload/detach).
                    FlushAggregatedEdges(&st);
                    st.SendStoppedOnce(st.GetStopReason());

                    const bool skipSyncCleanup = st.stopRequested.load(std::memory_order_acquire) &&
                                                 !st.agentAckedStop.load(std::memory_order_acquire);
                    if (!skipSyncCleanup && !frida_session_is_detached(session))
                        frida_script_unload_sync(script, nullptr, nullptr);
                    frida_unref(script);
                }
            }
            FlushAggregatedEdges(&st);
            st.SendStoppedOnce(st.GetStopReason());

            const bool skipDetach = st.stopRequested.load(std::memory_order_acquire) &&
                                    !st.agentAckedStop.load(std::memory_order_acquire);
            if (!skipDetach && !frida_session_is_detached(session))
                frida_session_detach_sync(session, nullptr, nullptr);
            frida_unref(session);
        }
        frida_unref(localDevice);
    }

    FlushAggregatedEdges(&st);
    st.SendStoppedOnce(st.GetStopReason());
    st.stopRequested.store(true, std::memory_order_release);

    frida_device_manager_close_sync(manager, nullptr, nullptr);
    frida_unref(manager);

    // Unblock reader thread cleanly before joining
    CancelSynchronousIo(readerThread.native_handle());
    CloseHandle(hCtlPipe);
    st.hCtlPipe = INVALID_HANDLE_VALUE;
    if (readerThread.joinable())
        readerThread.join();

    {
        std::lock_guard lock(st.pipeWriteMutex);
        CloseHandle(hDataPipe);
        st.hDataPipe = INVALID_HANDLE_VALUE;
    }

    g_main_loop_unref(st.loop);
    return 0;
}
