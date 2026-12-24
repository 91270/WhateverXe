// TGL Reason 4 (eventTimeout returning NULL on empty active bank) classifier
// and safe R4-A (WaitReadyKick) recovery helper.
//
// Exact-donor proof (AppleIntelTGLGraphics 6c8ab6cc… + Tahoe 25G342 IOAF 3c5b7a15…):
//   - R4-A (WaitReadyKick): when active_bank and other_bank are empty while a
//     local waitQueue slot on the same engine holds a !hasDep or already-satisfied
//     dependency item, calling IGScheduler5::notify(scheduler, engine) (0x37EDC)
//     triggers dequeueExecList() and drains the waiter to idle without GPU reset
//     or pause leak.
//   - R4-B1 (CrossEngineProducerActive): deliberately NOT pivoted to a cross-engine
//     producer FIFO here. Joint TGL+IOAF replay proved that if the producer completes
//     before IOAccelFIFOChannel2::restart() runs prune(), IOAF skips
//     resetHardwareAndReplay() and leaves scheduler+0xa88 paused permanently
//     (Reason 6 prune-skip deadlock).
#ifndef kern_tgl_reason4_hpp
#define kern_tgl_reason4_hpp
#include <stdint.h>

namespace TGLReason4 {
constexpr uint64_t QueueSlots = 512;
constexpr uint64_t QueueMask = QueueSlots - 1;
constexpr unsigned MaxEngines = 5;
constexpr unsigned MaxWaitHops = 8;

enum class Kind : uint8_t {
    EmptyIdle = 0,
    WaitReadyKick,
    CrossEngineProducerActive,
    WaitCycle,
    OrphanedProducer,
    WorkQueueStalled,
    NotAdmitted
};

// Exact IG_STAMP_INDEX_TO_HWCS_LUT from AppleIntelTGLGraphics @ 0xa0290.
constexpr uint8_t StampToEngine[64] {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 2,
    3, 3, 3, 3, 3, 3, 3, 3,
    4, 4, 4, 4, 4, 4, 4, 4,
    5, 5, 5, 5, 5, 5, 5, 5,
    6, 6, 6, 6
};

struct Targets {
    uintptr_t schedNotify;            // 0x37EDC: IGScheduler5::notify(IGHwCsType)
    uintptr_t schedGetActiveContexts; // 0x380EC: IGScheduler5::getActiveContexts(...) vtable identity
    bool valid() const { return schedNotify && schedGetActiveContexts; }
};

struct Stats {
    uint64_t totalEmptyTimeouts;
    uint64_t counts[7];
    uint64_t kicksIssued;
    uint64_t kicksSkippedPaused;
};

struct Witness { unsigned offset, size; uint64_t fingerprint; };
constexpr unsigned MinimumSize = 0xa02d0;

// Exact relocation-free donor witnesses for AppleIntelTGLGraphics
// SHA256 6c8ab6cce50b9529679ee4fdf5b1c37d091677d945076f41cb4b7f8196c51449.
// Excludes eventTimeout entry 0x15f22..0x15f38 (Lilu route) and every external
// BRANCH relocation reported by otool -rv.
constexpr Witness witnesses[] {
    {0x825a,  0x6b,  0x21828b2c70451e2fULL}, // getStampAtIndex
    {0x10b60, 0x0a,  0xb86c254d6ae1ef4cULL}, // getVirtualAddress
    {0x15f39, 0x7f,  0x3f3edb0f2adfe946ULL}, // eventTimeout_pre_kprintf
    {0x15feb, 0x163, 0x1d207fea8011333bULL}, // eventTimeout_post_kprintf
    {0x37edc, 0x4e,  0x8aba2a6c20662285ULL}, // schedNotify_pre_kdebug
    {0x37f2e, 0x11,  0xfe7be8b2275f1753ULL}, // schedNotify_tail
    {0x3a316, 0x30,  0xdbf8cacaef81d211ULL}, // getActiveContexts_pre_time
    {0x3a367, 0x2f,  0x798831155740062fULL}, // getActiveContexts_tail
    {0xa0290, 0x40,  0xb930c50a38b5ab0dULL}  // stamp_to_hwcs_lut
};

template<typename T> inline T &field(void *p, unsigned offset) {
    return *reinterpret_cast<T *>(static_cast<uint8_t *>(p) + offset);
}

inline uint64_t fingerprint(const uint8_t *p, unsigned n) {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned i = 0; i < n; ++i)
        h = (h ^ p[i]) * 1099511628211ULL;
    return h;
}

inline bool known(const uint8_t *image, unsigned long size) {
    if (!image || size < MinimumSize) return false;
    for (const auto &w : witnesses)
        if (fingerprint(image + w.offset, w.size) != w.fingerprint)
            return false;
    return true;
}

inline bool stampReached(uint32_t actual, uint32_t target) {
    return static_cast<int32_t>(actual - target) >= 0;
}

inline const volatile uint8_t *stampTableBase(void *owner) {
    void *task = field<void *>(owner, 0x150);
    void *buf = task ? field<void *>(task, 0x288) : nullptr;
    void *va = buf ? field<void *>(buf, 0x38) : nullptr;
    return static_cast<const volatile uint8_t *>(va);
}

inline uint32_t readStamp(const volatile uint8_t *stampBase, uint32_t idx) {
    return *reinterpret_cast<const volatile uint32_t *>(stampBase + static_cast<uintptr_t>(idx) * 0x40);
}

inline bool streamerHasActive(void *st) {
    if (!st) return false;
    const uint32_t bank = field<uint32_t>(st, 0x50) & 1U;
    const uint32_t other = 1U - bank;
    return field<void *>(st, 0x30 + bank * 16) != nullptr ||
           field<void *>(st, 0x38 + bank * 16) != nullptr ||
           field<void *>(st, 0x30 + other * 16) != nullptr ||
           field<void *>(st, 0x38 + other * 16) != nullptr;
}

inline bool channelHasQueuedWork(void *scheduler, uint32_t idx) {
    if (!scheduler || idx >= 64) return false;
    void *q = field<void *>(scheduler, 0xaa0 + idx * 8);
    if (!q) return false;
    return (field<uint64_t>(q, 0x4048) & QueueMask) != (field<uint64_t>(q, 0x4000) & QueueMask);
}

inline bool channelHasUnevaluatedWork(void *scheduler, uint32_t idx) {
    if (!scheduler || idx >= 64) return false;
    void *q = field<void *>(scheduler, 0xaa0 + idx * 8);
    if (!q) return false;
    return (field<uint64_t>(q, 0x4048) & QueueMask) != (field<uint64_t>(q, 0x4040) & QueueMask);
}

inline bool findWaitSlot(void *st, uint32_t idx, uint16_t &outFlags, uint16_t &outProdIdx, uint32_t &outTarget) {
    if (!st || idx >= 64) return false;
    for (unsigned s = 0; s < 2; ++s) {
        auto *slotAddr = static_cast<uint8_t *>(st) + 0x1400 + idx * 0x20 + s * 0x10;
        if (*reinterpret_cast<void **>(slotAddr) != nullptr) {
            outFlags = *reinterpret_cast<uint16_t *>(slotAddr + 0xa);
            outProdIdx = *reinterpret_cast<uint16_t *>(slotAddr + 0x8);
            outTarget = *reinterpret_cast<uint32_t *>(slotAddr + 0xc);
            return true;
        }
    }
    return false;
}

inline Kind classify(void *owner,
                     void *scheduler,
                     uint32_t timedOutStampIdx,
                     uint32_t *outProducerStamp = nullptr,
                     uint32_t *outProducerEngine = nullptr) {
    if (outProducerStamp) *outProducerStamp = 0;
    if (outProducerEngine) *outProducerEngine = 0;
    if (!owner || !scheduler || timedOutStampIdx >= 64) return Kind::NotAdmitted;
    if (field<uint64_t>(owner, 0x1190) & 0x18000ULL) return Kind::NotAdmitted;

    const uint32_t engine = StampToEngine[timedOutStampIdx];
    const uint64_t enabledMask = field<uint64_t>(owner, 0x1300);
    if (engine >= MaxEngines || !((enabledMask >> engine) & 1ULL)) return Kind::NotAdmitted;
    void *streamer = field<void *>(scheduler, 0xca0 + engine * 8);
    if (!streamer) return Kind::NotAdmitted;

    const volatile uint8_t *stampBase = stampTableBase(owner);

    // 1. Check local waitQueue on `engine` (timedOutStampIdx first, then blockedMask).
    bool haveUnsatDep = false;
    uint32_t depStartIdx = 0;
    uint32_t depProdIdx = 0;

    auto inspectIdx = [&](uint32_t idx) -> int {
        // Returns: 1 = local WaitReadyKick, 0 = continue, -1 = unsatisfied dep recorded.
        for (unsigned s = 0; s < 2; ++s) {
            auto *slotAddr = static_cast<uint8_t *>(streamer) + 0x1400 + idx * 0x20 + s * 0x10;
            if (*reinterpret_cast<void **>(slotAddr) != nullptr) {
                const uint16_t flags = *reinterpret_cast<uint16_t *>(slotAddr + 0xa);
                const bool hasDep = (flags & 1U) != 0;
                if (!hasDep)
                    return 1;
                const uint16_t prodIdx = *reinterpret_cast<uint16_t *>(slotAddr + 0x8);
                const uint32_t target = *reinterpret_cast<uint32_t *>(slotAddr + 0xc);
                if (prodIdx < 64 && stampBase && stampReached(readStamp(stampBase, prodIdx), target))
                    return 1;
                if (!haveUnsatDep) {
                    haveUnsatDep = true;
                    depStartIdx = idx;
                    depProdIdx = prodIdx;
                }
            }
        }
        return 0;
    };

    if (inspectIdx(timedOutStampIdx) == 1)
        return Kind::WaitReadyKick;

    uint64_t blocked = field<uint64_t>(streamer, 0x3c0) & ~(1ULL << timedOutStampIdx);
    for (uint32_t idx = 0; idx < 64 && blocked; ++idx) {
        const uint64_t bit = 1ULL << idx;
        if (!(blocked & bit)) continue;
        blocked &= ~bit;
        if (inspectIdx(idx) == 1)
            return Kind::WaitReadyKick;
    }

    // 2. Follow unsatisfied dependency chain with cycle detection and bounded hops.
    if (haveUnsatDep) {
        uint64_t visited = 1ULL << depStartIdx;
        uint32_t prodIdx = depProdIdx;
        for (unsigned hop = 0; hop < MaxWaitHops; ++hop) {
            if (prodIdx >= 64)
                return Kind::OrphanedProducer;
            if ((visited >> prodIdx) & 1ULL)
                return Kind::WaitCycle;
            visited |= 1ULL << prodIdx;

            const uint32_t prodEng = StampToEngine[prodIdx];
            if (prodEng >= MaxEngines || !((enabledMask >> prodEng) & 1ULL))
                return Kind::OrphanedProducer;
            void *prodStreamer = field<void *>(scheduler, 0xca0 + prodEng * 8);
            if (!prodStreamer)
                return Kind::OrphanedProducer;

            uint16_t pFlags = 0, pNext = 0;
            uint32_t pTarget = 0;
            if (findWaitSlot(prodStreamer, prodIdx, pFlags, pNext, pTarget)) {
                const bool pHasDep = (pFlags & 1U) != 0;
                const bool pReady = !pHasDep || (pNext < 64 && stampBase && stampReached(readStamp(stampBase, pNext), pTarget));
                if (pReady) {
                    if (prodEng == engine)
                        return Kind::WaitReadyKick;
                    if (outProducerStamp) *outProducerStamp = prodIdx;
                    if (outProducerEngine) *outProducerEngine = prodEng;
                    return Kind::CrossEngineProducerActive;
                }
                prodIdx = pNext;
                continue;
            }

            if (streamerHasActive(prodStreamer) || channelHasQueuedWork(scheduler, prodIdx)) {
                if (outProducerStamp) *outProducerStamp = prodIdx;
                if (outProducerEngine) *outProducerEngine = prodEng;
                return Kind::CrossEngineProducerActive;
            }
            return Kind::OrphanedProducer;
        }
        return Kind::WaitCycle;
    }

    // 3. No waiter in waitQueue on `engine`.
    if (channelHasQueuedWork(scheduler, timedOutStampIdx))
        return Kind::WorkQueueStalled;
    uint64_t bound = field<uint64_t>(streamer, 0x240);
    for (uint32_t idx = 0; idx < 64 && bound; ++idx) {
        const uint64_t bit = 1ULL << idx;
        if (!(bound & bit)) continue;
        bound &= ~bit;
        if (channelHasUnevaluatedWork(scheduler, idx))
            return Kind::WorkQueueStalled;
    }
    return Kind::EmptyIdle;
}

inline Kind onEmptyTimeout(void *em, int stampIndex, const Targets &t, Stats *stats = nullptr) {
    if (!em || !t.valid() || stampIndex < 0 || stampIndex >= 64)
        return Kind::NotAdmitted;
    void *owner = field<void *>(em, 0x10);
    if (!owner) return Kind::NotAdmitted;

    // Reject display stamp range, simulation bit, and SCI/GuC modes.
    if (stampIndex >= field<int32_t>(owner, 0x11a0) && stampIndex <= field<int32_t>(owner, 0x11a4))
        return Kind::NotAdmitted;
    const uint64_t flags = field<uint64_t>(owner, 0x1190);
    if (flags & (0x20ULL | 0x18000ULL))
        return Kind::NotAdmitted;

    void *scheduler = field<void *>(owner, 0x1250);
    if (!scheduler) return Kind::NotAdmitted;
    void *schedVt = *reinterpret_cast<void **>(scheduler);
    if (!schedVt || field<uintptr_t>(schedVt, 0x198) != t.schedGetActiveContexts)
        return Kind::NotAdmitted;

    const uint32_t engine = StampToEngine[stampIndex];
    if (engine >= MaxEngines || !((field<uint64_t>(owner, 0x1300) >> engine) & 1ULL))
        return Kind::NotAdmitted;
    void *streamer = field<void *>(scheduler, 0xca0 + engine * 8);
    if (!streamer) return Kind::NotAdmitted;

    // Only classify genuine empty-active-bank Reason 4 (both banks empty).
    if (streamerHasActive(streamer))
        return Kind::NotAdmitted;

    const Kind kind = classify(owner, scheduler, static_cast<uint32_t>(stampIndex));
    if (stats) {
        __atomic_fetch_add(&stats->totalEmptyTimeouts, 1, __ATOMIC_RELAXED);
        __atomic_fetch_add(&stats->counts[static_cast<unsigned>(kind)], 1, __ATOMIC_RELAXED);
    }

    // Safe R4-A action ONLY: never return or pivot a cross-engine producer FIFO.
    if (kind == Kind::WaitReadyKick) {
        if (field<uint8_t>(scheduler, 0xa88) == 0 && field<uint8_t>(streamer, 0x1c00) == 0) {
            using NotifyFn = void (*)(void *, uint32_t);
            reinterpret_cast<NotifyFn>(t.schedNotify)(scheduler, engine);
            if (stats) __atomic_fetch_add(&stats->kicksIssued, 1, __ATOMIC_RELAXED);
        } else if (stats) {
            __atomic_fetch_add(&stats->kicksSkippedPaused, 1, __ATOMIC_RELAXED);
        }
    }

    return kind;
}
}
#endif
