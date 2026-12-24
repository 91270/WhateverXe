// Reconcile TGL Host Scheduler 5 accounting across processGPUReset().
// Fixes four exact-donor defects proven by native CPU replay:
//   A) processGPUReset (0x3a4c5) unconditionally adds +1 to context+0x62
//      even when the active work item already holds >= 1 in-HW refcount.
//      ActiveToIdleComplete then drops 2->1, skips updateIdleState(engine, 8),
//      leaves isContextIdle() false forever, and stalls NewQueueComplete
//      retirement at 0x3c289.
//   B) processGPUReset (0x3a475..0x3a488) sets SKIP (flags |= 8) on !(flags & 2)
//      queue entries without decrementing context+0x60 for unevaluated entries
//      in [evaluated..pushed). Both base (0x3bbf5) and render (0x3d2c6)
//      evalWorkQueues skip those entries without decrementing context+0x60.
//   C) processGPUReset (0x3a44b..0x3a4bb) replays stamps starting from
//      queue+0x4000 (retired) instead of w1->+0x10 (cursor after entries
//      already coalesced into w1), emitting older/duplicate stamps after
//      w1's ring tail.
//   D) processGPUReset (0x3a507..0x3a51a) leaves streamer+0x50 unflipped when
//      streamer+0x1c3c == 0, causing dual-bank stale refcounts/tails (D1 same
//      context Lite Restore), dropped/overwritten other_bank contexts (D2), or
//      submitExecList(0x80) null dereference on empty other_bank[0].
#ifndef kern_tgl_reset_accounting_hpp
#define kern_tgl_reset_accounting_hpp
#include <stdint.h>
#include <string.h>

namespace TGLResetAccounting {
constexpr uint64_t QueueSlots = 512;
constexpr uint64_t QueueMask = QueueSlots - 1;
constexpr uint32_t FlagStamp = 0x2;
constexpr uint32_t FlagSkip = 0x8;
constexpr uint32_t ExecListResetReason = 0x80;

template<typename T> inline T &field(void *p, unsigned offset) {
    return *reinterpret_cast<T *>(static_cast<uint8_t *>(p) + offset);
}

inline uint64_t modularDistance(uint64_t base, uint64_t cursor) {
    return (cursor - base) & QueueMask;
}

inline uint64_t selectReplayStart(uint64_t retired, uint64_t w1Next, uint64_t pushed, bool &usedW1Next) {
    if (retired < QueueSlots && pushed < QueueSlots && w1Next < QueueSlots) {
        const uint64_t total = modularDistance(retired, pushed);
        const uint64_t nextOffset = modularDistance(retired, w1Next);
        if (nextOffset > 0 && nextOffset <= total) {
            usedW1Next = true;
            return w1Next;
        }
    }
    usedW1Next = false;
    return retired & QueueMask;
}

inline bool isUnevaluatedSlot(uint64_t retired, uint64_t evaluated, uint64_t pushed, uint64_t slot) {
    if (retired >= QueueSlots || evaluated >= QueueSlots || pushed >= QueueSlots || slot >= QueueSlots)
        return false;
    const uint64_t total = modularDistance(retired, pushed);
    const uint64_t evalOffset = modularDistance(retired, evaluated);
    const uint64_t slotOffset = modularDistance(retired, slot);
    return evalOffset <= total && slotOffset >= evalOffset && slotOffset < total;
}

inline bool incIfNonPositive16(volatile int16_t *ptr) {
    int16_t expected = __atomic_load_n(ptr, __ATOMIC_RELAXED);
    while (expected <= 0) {
        const int16_t desired = static_cast<int16_t>(expected + 1);
        if (__atomic_compare_exchange_n(ptr, &expected, desired, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            return true;
    }
    return false;
}

inline bool decIfPositive16(volatile int16_t *ptr) {
    int16_t expected = __atomic_load_n(ptr, __ATOMIC_RELAXED);
    while (expected > 0) {
        const int16_t desired = static_cast<int16_t>(expected - 1);
        if (__atomic_compare_exchange_n(ptr, &expected, desired, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            return true;
    }
    return false;
}

inline bool decIfGreaterThanOne16(volatile int16_t *ptr) {
    int16_t expected = __atomic_load_n(ptr, __ATOMIC_RELAXED);
    while (expected > 1) {
        const int16_t desired = static_cast<int16_t>(expected - 1);
        if (__atomic_compare_exchange_n(ptr, &expected, desired, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            return true;
    }
    return false;
}

// Reserve before beginReset. The native preemption path (3c375..3c398)
// uses the second slot only as a companion. evalWaitQueue (3b8fc..3b954)
// consumes it only when the head is preempted, then clears both slots.
struct Deferred {
    void *item {};
    uint32_t index {};
    int slot {};
    bool alreadyWaiting {};
};

inline bool planWait(void *st, void *item, Deferred &out, const Deferred *first = nullptr) {
    if (!item || (first && first->item == item)) return false;
    void *ctx = field<void *>(item, 0);
    void *ch = ctx ? field<void *>(ctx, 0xb8) : nullptr;
    if (!ch) return false;
    const auto idx = field<uint32_t>(ch, 0x20);
    if (idx >= 64) return false;
    const unsigned base = 0x1400 + idx * 0x20;
    void *head = field<void *>(st, base);
    const bool blocked = (field<uint64_t>(st, 0x3c0) >> idx) & 1U;
    void *second = field<void *>(st, base + 0x10);
    const bool preempted = (field<uint16_t>(st, base + 0xa) & 2U) != 0;
    if (blocked != (head != nullptr) || (second && (!head || !preempted))) return false;
    if (head == item || second == item) {
        if (head == second || __atomic_load_n(&field<int16_t>(ctx, 0x64), __ATOMIC_ACQUIRE) <= 0)
            return false;
        out = {item, idx, second == item ? 1 : 0, true};
        return true; // the native wait reference and dependency already exist
    }
    if (second || (head && !preempted)) return false;
    if (first && first->index == idx) {
        if (head || first->slot != 0) return false;
        // The first reservation will be published as a preempted head.
        head = first->item;
    }
    if (head) {
        auto *headCtx = field<void *>(head, 0);
        if (!headCtx || headCtx == ctx || field<void *>(headCtx, 0xb8) != ch) return false;
    }
    const int slot = head ? 1 : 0;
    if (field<uint16_t>(st, base + static_cast<unsigned>(slot) * 16 + 0xa) & 3U) return false;
    out = {item, idx, slot, false};
    return true;
}

struct Targets {
    uintptr_t beginReset;          // 0x7c8ec
    uintptr_t resetRing;           // 0x4322e
    uintptr_t resubmitStampToRing; // 0x43280
    uintptr_t updateRingTail;      // 0x7c5b6
    uintptr_t endReset;            // 0x7c99e
    uintptr_t enableStampIRQ;      // 0x3a53a
    uintptr_t submitExecList;      // 0x3a65a
    uintptr_t moveItemToWaitQueue; // 0x3c444
    bool valid() const {
        return beginReset && resetRing && resubmitStampToRing &&
               updateRingTail && endReset && enableStampIRQ && submitExecList &&
               moveItemToWaitQueue;
    }
};

struct Stats {
    uint64_t calls;
    uint64_t emptyW1;
    uint64_t keptActiveRef;
    uint64_t addedActiveRef;
    uint64_t skippedUnevalDec;
    uint64_t skippedEvalNoDec;
    uint64_t replayedStamps;
    uint64_t startAtW1Next;
    uint64_t startFallbackRetired;
    uint64_t dualBankSameCtx;
    uint64_t dualBankDeferredOther;
    uint64_t dualBankEmptyOtherFlip;
    uint64_t dualBankFallback;
    uint64_t companionQueued;
};

// Exact relocation-free donor witnesses for AppleIntelTGLGraphics
// SHA256 6c8ab6cce50b9529679ee4fdf5b1c37d091677d945076f41cb4b7f8196c51449.
// Excludes 0x3a396..0x3a3af (Lilu route + CSB12 reset index 7->11 patch)
// and every external BRANCH relocation reported by otool -rv.
struct Witness { unsigned offset, size; uint64_t fingerprint; };
constexpr unsigned MinimumSize = 0x7ca00;
constexpr Witness witnesses[] {
    {0x3c362, 0x3b, 0x07fc7dd61491d8b7ULL}, // preempted companion placement
    {0x3b8f1, 0x88, 0x7830db58edd5e03aULL}, // companion admission and release
    {0x3c09d, 0x26, 0x98dc28157cfa0819ULL}, // idle-to-active bank retirement
    {0x3a695, 0x23, 0xe0f4ccf6d146c949ULL}, // submit consumes 1-bank
    {0x3a3af, 0x120, 0x26fd158c69853406ULL}, // processGPUReset_pre_atomic
    {0x3a4d3, 0x67,  0x1e2e66521ed207e5ULL}, // processGPUReset_post_atomic
    {0x3910a, 0x32,  0x60c289c6611a48caULL}, // isContextIdle_post_cas
    {0x3b9d2, 0x55,  0x9ec2a52918285daeULL}, // prepareExecList_pre_atomic1
    {0x3ba2b, 0x12,  0x70aeb9fb6c8881d1ULL}, // prepareExecList_mid_atomic
    {0x3ba58, 0x46,  0x58c658d87d1182e2ULL}, // prepareExecList_post_atomic
    {0x3bbf5, 0xc,   0xce6e30e46b41b643ULL}, // evalBase_skip
    {0x3d2c6, 0xc,   0x79447f83edb77d5fULL}, // evalRender_skip
    {0x3ca44, 0x1b,  0x42c048441adbfb2cULL}, // activeToIdle_post_atomic
    {0x3c283, 0x31,  0x497d8f0c8fb566a8ULL}, // preempted_post_atomic
    {0x38d28, 0xf,   0x9f1a6f32d0d227b2ULL}, // push_pre_atomic
    {0x3c444, 0x58,  0xb0a9d6b254d62eeaULL}, // moveItemToWaitQueue_pre_atomic
    {0x3c4a0, 0x10b, 0xdd3f3b5e3478489cULL}, // moveItemToWaitQueue_mid
    {0x3c5af, 0x29,  0x7c724539f9565555ULL}  // moveItemToWaitQueue_tail
};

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

inline bool processGPUReset(void *streamer, const Targets &t, uint32_t resetHead, Stats *stats = nullptr) {
    if (!streamer || !t.valid()) return false;

    const uint32_t bank = field<uint32_t>(streamer, 0x50);
    if (bank > 1) return false;
    void *w1 = field<void *>(streamer, 0x30 + bank * 16);
    if (!w1) {
        if (stats) __atomic_fetch_add(&stats->calls, 1, __ATOMIC_RELAXED);
        field<uint32_t>(streamer, 0x1c04) = resetHead;
        if (void *hwsp = field<void *>(streamer, 0x68))
            field<uint32_t>(hwsp, 0xbc) = resetHead;
        if (stats) __atomic_fetch_add(&stats->emptyW1, 1, __ATOMIC_RELAXED);
        return true;
    }

    void *ctx = field<void *>(w1, 0x0);
    if (!ctx) return false;
    void *channel = field<void *>(ctx, 0xb8);
    if (!channel) return false;
    void *ring = field<void *>(channel, 0x130);
    if (!ring) return false;
    void *owner = field<void *>(streamer, 0x10);
    void *scheduler = field<void *>(streamer, 0x20);
    if (!owner || !scheduler) return false;
    const int32_t ringIndex = field<int32_t>(ring, 0x38);
    if (ringIndex < 0 || ringIndex >= 64) return false;
    void *queue = field<void *>(scheduler, 0xaa0 + static_cast<unsigned>(ringIndex) * 8);
    if (!queue) return false;

    const uint32_t otherBank = 1U - bank;
    void *w2 = field<void *>(streamer, 0x38 + bank * 16);
    void *o1 = field<void *>(streamer, 0x30 + otherBank * 16);
    void *o2 = field<void *>(streamer, 0x38 + otherBank * 16);

    const bool pending = !field<uint8_t>(streamer, 0x1c3c);
    using IsEqual = bool (*)(void *, void *);
    Deferred deferred[2] {};
    bool sameCtx = false;
    auto decline = [&]() {
        if (stats) __atomic_fetch_add(&stats->dualBankFallback, 1, __ATOMIC_RELAXED);
        return false; // original owns the complete operation, no partial replay
    };
    if (pending && !o1 && o2) return decline();
    if (pending && o1) {
        void *other = field<void *>(o1, 0);
        if (!other || (o2 && !field<void *>(o2, 0))) return decline();
        void *otherVt = field<void *>(other, 0);
        if (!otherVt || !field<IsEqual>(otherVt, 0x40)) return decline();
        sameCtx = field<IsEqual>(otherVt, 0x40)(other, ctx);
        if (sameCtx) {
            if (w2 && w2 != o1 && w2 != o2 && !planWait(streamer, w2, deferred[0]))
                return decline();
        } else {
            if (o1 == w2 || !planWait(streamer, o1, deferred[0]) ||
                (o2 && (o2 == w1 || o2 == w2 || !planWait(streamer, o2, deferred[1], &deferred[0]))))
                return decline();
        }
        // IdleToActive (3c0cc..3c18e) clears BOTH wait slots for the
        // submitted head. A destination in that channel cannot survive.
        for (const auto &dest : deferred)
            if (dest.item && dest.index == field<uint32_t>(channel, 0x20)) return decline();
    }

    if (stats) __atomic_fetch_add(&stats->calls, 1, __ATOMIC_RELAXED);

    // Match native 0x3a3a4..0x3a3b3 (using CSB12 resetHead=11 instead of 7).
    field<uint32_t>(streamer, 0x1c04) = resetHead;
    if (void *hwsp = field<void *>(streamer, 0x68))
        field<uint32_t>(hwsp, 0xbc) = resetHead;

    // Preserve native MMIO posting read at 0x3a3f6..0x3a404.
    // Descriptor stride is 0x79 bytes and offset 0x25 is unaligned.
    if (void *desc = field<void *>(streamer, 0x28)) {
        uint32_t regOffset = 0;
        memcpy(&regOffset, static_cast<const uint8_t *>(desc) + 0x25, sizeof(regOffset));
        if (auto *bar = field<volatile uint8_t *>(owner, 0x1240))
            (void)*reinterpret_cast<volatile uint32_t *>(bar + regOffset);
    }

    field<uint32_t>(w1, 0xc) = 0;
    if (w2)
        field<uint32_t>(w2, 0xc) = 0;

    using BeginReset = void (*)(void *);
    using ResetRing = void (*)(void *);
    using ResubmitStamp = void (*)(void *, uint32_t, uint32_t *);
    using UpdateTail = void (*)(void *, uint32_t);
    using EndReset = void (*)(void *);
    using EnableIRQ = void (*)(void *, int);
    using SubmitEL = void (*)(void *, uint32_t);
    using MoveWait = void (*)(void *, void *, int, bool, bool);

    reinterpret_cast<BeginReset>(t.beginReset)(ctx);
    reinterpret_cast<ResetRing>(t.resetRing)(ring);
    uint32_t newTail = 0;
    reinterpret_cast<ResubmitStamp>(t.resubmitStampToRing)(ring, field<uint32_t>(w1, 0x18), &newTail);
    reinterpret_cast<UpdateTail>(t.updateRingTail)(ctx, newTail);

    const uint64_t retired = field<uint64_t>(queue, 0x4000);
    const uint64_t evaluated = field<uint64_t>(queue, 0x4040);
    const uint64_t pushed = field<uint64_t>(queue, 0x4048);
    const uint64_t w1Next = field<uint64_t>(w1, 0x10);

    bool usedW1Next = false;
    uint64_t cursor = selectReplayStart(retired, w1Next, pushed, usedW1Next);
    if (stats) {
        if (usedW1Next) __atomic_fetch_add(&stats->startAtW1Next, 1, __ATOMIC_RELAXED);
        else __atomic_fetch_add(&stats->startFallbackRetired, 1, __ATOMIC_RELAXED);
    }

    bool o1TailUpdated = false;
    uint32_t o1NewTail = 0;
    const uint64_t targetPushed = pushed & QueueMask;
    uint64_t guard = 0;
    while (cursor != targetPushed && guard < QueueSlots) {
        auto *entry = static_cast<uint8_t *>(queue) + (cursor * 32);
        void *entryCtx = *reinterpret_cast<void **>(entry + 0x0);
        if (entryCtx) {
            void *vt = *reinterpret_cast<void **>(entryCtx);
            if (field<IsEqual>(vt, 0x40)(entryCtx, ctx)) {
                auto &flags = *reinterpret_cast<uint32_t *>(entry + 0x1c);
                if (flags & FlagStamp) {
                    void *entryChannel = field<void *>(entryCtx, 0xb8);
                    void *entryRing = entryChannel ? field<void *>(entryChannel, 0x130) : nullptr;
                    if (entryRing) {
                        *reinterpret_cast<uint32_t *>(entry + 0xc) = 0;
                        const uint32_t stamp = *reinterpret_cast<uint32_t *>(entry + 0x18);
                        auto *tailOut = reinterpret_cast<uint32_t *>(entry + 0x8);
                        reinterpret_cast<ResubmitStamp>(t.resubmitStampToRing)(entryRing, stamp, tailOut);
                        if (o1 && o1 != w1 && entry == static_cast<uint8_t *>(o1)) {
                            o1TailUpdated = true;
                            o1NewTail = *tailOut;
                        }
                        if (stats) __atomic_fetch_add(&stats->replayedStamps, 1, __ATOMIC_RELAXED);
                    }
                } else if (!(flags & FlagSkip)) {
                    flags |= FlagSkip;
                    if (isUnevaluatedSlot(retired, evaluated, pushed, cursor)) {
                        if (decIfPositive16(reinterpret_cast<volatile int16_t *>(static_cast<uint8_t *>(entryCtx) + 0x60))) {
                            if (stats) __atomic_fetch_add(&stats->skippedUnevalDec, 1, __ATOMIC_RELAXED);
                        }
                    } else if (stats) {
                        __atomic_fetch_add(&stats->skippedEvalNoDec, 1, __ATOMIC_RELAXED);
                    }
                }
            }
        }
        cursor = (cursor + 1) & QueueMask;
        ++guard;
    }

    field<uint8_t>(ctx, 0xc9) = 1;
    // Fix A: preserve existing >=1 in-HW refcount instead of leaking +1 per reset.
    if (incIfNonPositive16(reinterpret_cast<volatile int16_t *>(static_cast<uint8_t *>(ctx) + 0x62))) {
        if (stats) __atomic_fetch_add(&stats->addedActiveRef, 1, __ATOMIC_RELAXED);
    } else if (stats) {
        __atomic_fetch_add(&stats->keptActiveRef, 1, __ATOMIC_RELAXED);
    }

    reinterpret_cast<EndReset>(t.endReset)(ctx);

    const uint32_t chIndex = field<uint32_t>(channel, 0x20);
    if (chIndex < 64) {
        const uint64_t irqMask = field<uint64_t>(streamer, 0xc0);
        if (!((irqMask >> chIndex) & 1ULL))
            reinterpret_cast<EnableIRQ>(t.enableStampIRQ)(streamer, static_cast<int>(chIndex));
    }

    // All destinations are fixed before mutation. Transfer the wait reference
    // first, so there is no interval where both ownership counts are zero.
    for (const auto &dest : deferred) {
        if (!dest.item) continue;
        auto *deferredCtx = field<uint8_t *>(dest.item, 0);
        if (!dest.alreadyWaiting)
            reinterpret_cast<MoveWait>(t.moveItemToWaitQueue)(streamer, dest.item, dest.slot, false, true);
        decIfPositive16(reinterpret_cast<volatile int16_t *>(deferredCtx + 0x62));
        if (stats && dest.slot && !dest.alreadyWaiting) __atomic_fetch_add(&stats->companionQueued, 1, __ATOMIC_RELAXED);
    }
    if (sameCtx) {
        field<uint32_t>(o1, 0xc) = 0;
        if (o2) field<uint32_t>(o2, 0xc) = 0;
        if (o1TailUpdated) reinterpret_cast<UpdateTail>(t.updateRingTail)(ctx, o1NewTail);
        decIfGreaterThanOne16(reinterpret_cast<volatile int16_t *>(static_cast<uint8_t *>(ctx) + 0x62));
        if (deferred[0].item) field<void *>(streamer, 0x38 + bank * 16) = nullptr;
        if (stats) __atomic_fetch_add(&stats->dualBankSameCtx, 1, __ATOMIC_RELAXED);
    } else {
        if (pending && o1) {
            field<void *>(streamer, 0x30 + otherBank * 16) = nullptr;
            field<void *>(streamer, 0x38 + otherBank * 16) = nullptr;
            if (stats) __atomic_fetch_add(&stats->dualBankDeferredOther, 1, __ATOMIC_RELAXED);
        } else if (pending && stats) {
            __atomic_fetch_add(&stats->dualBankEmptyOtherFlip, 1, __ATOMIC_RELAXED);
        }
        field<uint32_t>(streamer, 0x50) = otherBank;
    }

    reinterpret_cast<SubmitEL>(t.submitExecList)(streamer, ExecListResetReason);
    return true;
}
}
#endif
