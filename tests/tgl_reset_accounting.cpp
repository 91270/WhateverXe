#include <cassert>
#include <cstdint>
#include <cstring>
#include <vector>
#include "kern_tgl_reset_accounting.hpp"

using namespace TGLResetAccounting;

static void testModularHelpers() {
    bool used = false;
    // Normal monotonic range: retired=0, w1Next=2, evaluated=2, pushed=4
    assert(selectReplayStart(0, 2, 4, used) == 2 && used);
    // w1Next == retired: fallback to retired
    assert(selectReplayStart(0, 0, 4, used) == 0 && !used);
    // w1Next outside (retired, pushed]: fallback to retired
    assert(selectReplayStart(0, 5, 4, used) == 0 && !used);
    // w1Next == pushed: valid empty replay window
    assert(selectReplayStart(0, 3, 3, used) == 3 && used);
    // Out-of-range cursor >= 512
    assert(selectReplayStart(0, 512, 4, used) == 0 && !used);

    // Wrap across 511 -> 0: retired=510, w1Next=0, evaluated=1, pushed=3
    assert(selectReplayStart(510, 0, 3, used) == 0 && used);
    assert(selectReplayStart(510, 511, 3, used) == 511 && used);
    assert(selectReplayStart(510, 4, 3, used) == 510 && !used);

    // isUnevaluatedSlot: normal
    assert(!isUnevaluatedSlot(0, 2, 4, 0));
    assert(!isUnevaluatedSlot(0, 2, 4, 1));
    assert(isUnevaluatedSlot(0, 2, 4, 2));
    assert(isUnevaluatedSlot(0, 2, 4, 3));
    assert(!isUnevaluatedSlot(0, 2, 4, 4));
    // isUnevaluatedSlot: wrap 510 -> 2, evaluated=0
    assert(!isUnevaluatedSlot(510, 0, 2, 510));
    assert(!isUnevaluatedSlot(510, 0, 2, 511));
    assert(isUnevaluatedSlot(510, 0, 2, 0));
    assert(isUnevaluatedSlot(510, 0, 2, 1));
    assert(!isUnevaluatedSlot(510, 0, 2, 2));
    // Malformed evaluated > total returns false safely
    assert(!isUnevaluatedSlot(0, 5, 3, 2));
}

static void testAtomicHelpers() {
    volatile int16_t v = 1;
    assert(!incIfNonPositive16(&v) && v == 1);
    v = 2;
    assert(!incIfNonPositive16(&v) && v == 2);
    v = 0;
    assert(incIfNonPositive16(&v) && v == 1);
    assert(!incIfNonPositive16(&v) && v == 1);

    volatile int16_t q = 2;
    assert(decIfPositive16(&q) && q == 1);
    assert(decIfPositive16(&q) && q == 0);
    assert(!decIfPositive16(&q) && q == 0);

    volatile int16_t g = 3;
    assert(decIfGreaterThanOne16(&g) && g == 2);
    assert(decIfGreaterThanOne16(&g) && g == 1);
    assert(!decIfGreaterThanOne16(&g) && g == 1);
    g = 0;
    assert(!decIfGreaterThanOne16(&g) && g == 0);
}

struct FakeCtx {
    void *vt;
    uint8_t pad[0x58];
    int16_t q60;
    int16_t q62;
    int16_t q64;
    uint8_t pad2[0x52];
    void *channel;
    uint8_t pad3[0x09];
    uint8_t resetMarker;
};
static_assert(offsetof(FakeCtx, q60) == 0x60);
static_assert(offsetof(FakeCtx, q62) == 0x62);
static_assert(offsetof(FakeCtx, q64) == 0x64);
static_assert(offsetof(FakeCtx, channel) == 0xb8);
static_assert(offsetof(FakeCtx, resetMarker) == 0xc9);

static bool fakeEqual(void *a, void *b) { return a == b; }
static std::vector<uint32_t> gEmitted;
static std::vector<std::pair<void *, uint32_t>> gTailUpdates;
static std::vector<void *> gMoveWaitItems;
static int gSubmits = 0, gIRQ = 0, gBegin = 0, gEnd = 0, gResetRing = 0;
static uint32_t gLastSubmittedBank = 99;
static void *gLastSubmittedW0 = nullptr;
static void *gLastSubmittedW1 = nullptr;
static void fakeBegin(void *) { ++gBegin; }
static void fakeResetRing(void *) { ++gResetRing; }
static void fakeResubmit(void *, uint32_t stamp, uint32_t *out) {
    gEmitted.push_back(stamp);
    if (out) *out = static_cast<uint32_t>(gEmitted.size() * 8);
}
static void fakeTail(void *ctx, uint32_t tail) { gTailUpdates.push_back({ctx, tail}); }
static void fakeEnd(void *) { ++gEnd; }
static void fakeIRQ(void *, int) { ++gIRQ; }
static void fakeMoveWait(void *streamer, void *item, int slot, bool hasDep, bool isPreempted) {
    assert((slot == 0 || slot == 1) && !hasDep && isPreempted);
    void *ctx = field<void *>(item, 0x0);
    void *ch = field<void *>(ctx, 0xb8);
    uint32_t idx = field<uint32_t>(ch, 0x20);
    field<void *>(streamer, 0x1400 + idx * 0x20 + slot * 16) = item;
    field<uint16_t>(streamer, 0x140a + idx * 0x20 + slot * 16) |= 2U;
    field<uint64_t>(streamer, 0x3c0) |= (1ULL << idx);
    field<int16_t>(ctx, 0x64) = static_cast<int16_t>(field<int16_t>(ctx, 0x64) + 1);
    gMoveWaitItems.push_back(item);
}
static void fakeSubmit(void *streamer, uint32_t reason) {
    assert(reason == ExecListResetReason);
    uint32_t bank = field<uint32_t>(streamer, 0x50) & 1U;
    uint32_t sub = 1U - bank;
    gLastSubmittedBank = sub;
    gLastSubmittedW0 = field<void *>(streamer, 0x30 + sub * 16);
    gLastSubmittedW1 = field<void *>(streamer, 0x38 + sub * 16);
    ++gSubmits;
}

static Targets makeTargets() {
    return Targets {
        reinterpret_cast<uintptr_t>(fakeBegin),
        reinterpret_cast<uintptr_t>(fakeResetRing),
        reinterpret_cast<uintptr_t>(fakeResubmit),
        reinterpret_cast<uintptr_t>(fakeTail),
        reinterpret_cast<uintptr_t>(fakeEnd),
        reinterpret_cast<uintptr_t>(fakeIRQ),
        reinterpret_cast<uintptr_t>(fakeSubmit),
        reinterpret_cast<uintptr_t>(fakeMoveWait),
    };
}

static void testEmptyAndGuardPaths() {
    uint8_t streamer[0x1c80] {};
    uint8_t hwsp[0x200] {};
    Targets t = makeTargets();
    field<void *>(streamer, 0x68) = hwsp;
    Stats stats {};
    // Empty w1 returns true and updates CSB head/hwsp without calling leaves.
    assert(processGPUReset(streamer, t, 11, &stats));
    assert(field<uint32_t>(streamer, 0x1c04) == 11);
    assert(field<uint32_t>(hwsp, 0xbc) == 11);
    assert(stats.emptyW1 == 1 && gBegin == 0 && gSubmits == 0);

    // Invalid ringIndex returns false before mutating hwsp/streamer.
    uint8_t w1[0x20] {};
    uint8_t ch[0x200] {};
    uint8_t ring[0x200] {};
    uint8_t owner[0x1300] {};
    uint8_t sched[0xd00] {};
    FakeCtx ctx {};
    ctx.channel = ch;
    field<void *>(w1, 0x0) = &ctx;
    field<void *>(ch, 0x130) = ring;
    field<int32_t>(ring, 0x38) = 64; // out of bounds
    field<void *>(streamer, 0x10) = owner;
    field<void *>(streamer, 0x20) = sched;
    field<void *>(streamer, 0x30) = w1;
    assert(!processGPUReset(streamer, t, 11, &stats));

    // Invalid targets / null streamer return false.
    assert(!processGPUReset(nullptr, t, 11, &stats));
    Targets bad {};
    assert(!processGPUReset(streamer, bad, 11, &stats));
}

static void testBackToBackResetIdempotency() {
    uint8_t streamer[0x1c80] {};
    uint8_t hwsp[0x200] {};
    uint8_t owner[0x1300] {};
    uint8_t sched[0xd00] {};
    uint8_t queue[0x4080] {};
    uint8_t ch[0x200] {};
    uint8_t ring[0x200] {};
    uint8_t desc[0x80] {};
    uint8_t mmio[0x400] {};
    uint8_t w1[0x20] {};
    uint8_t cvt[0x80] {};
    field<void *>(cvt, 0x40) = reinterpret_cast<void *>(fakeEqual);
    FakeCtx ctx {};
    ctx.vt = cvt;
    ctx.q60 = 2;
    ctx.q62 = 1;
    ctx.channel = ch;
    field<void *>(ch, 0x130) = ring;
    field<uint32_t>(ch, 0x20) = 1;
    field<int32_t>(ring, 0x38) = 1;
    field<void *>(owner, 0x1240) = mmio;
    field<void *>(sched, 0xaa0 + 8) = queue;
    field<void *>(streamer, 0x10) = owner;
    field<void *>(streamer, 0x20) = sched;
    field<void *>(streamer, 0x28) = desc;
    field<void *>(streamer, 0x68) = hwsp;
    field<void *>(streamer, 0x30) = w1;
    field<uint8_t>(streamer, 0x1c3c) = 1;
    field<void *>(w1, 0x0) = &ctx;
    field<uint64_t>(w1, 0x10) = 511;
    field<uint32_t>(w1, 0x18) = 100;

    // Wrap queue: retired=510, w1Next=511, evaluated=511, pushed=1 (slots 511 and 0 unevaluated non-stamp)
    field<uint64_t>(queue, 0x4000) = 510;
    field<uint64_t>(queue, 0x4040) = 511;
    field<uint64_t>(queue, 0x4048) = 1;
    for (uint64_t slot : {510ULL, 511ULL, 0ULL}) {
        uint8_t *e = queue + slot * 32;
        field<void *>(e, 0x0) = &ctx;
        field<uint32_t>(e, 0x18) = static_cast<uint32_t>(99 + (slot == 510 ? 0 : 1));
        field<uint32_t>(e, 0x1c) = slot == 510 ? 3U : 1U;
    }

    Targets t = makeTargets();
    Stats stats {};
    gEmitted.clear();
    assert(processGPUReset(streamer, t, 11, &stats));
    assert(ctx.q62 == 1 && ctx.q60 == 0 && ctx.resetMarker == 1);
    assert(stats.keptActiveRef == 1 && stats.skippedUnevalDec == 2 && stats.startAtW1Next == 1);
    assert(gEmitted.size() == 1 && gEmitted[0] == 100);
    assert(field<uint32_t>(queue + 511 * 32, 0x1c) == 9U);
    assert(field<uint32_t>(queue + 0 * 32, 0x1c) == 9U);

    // Second reset on the exact same bank/queue must be completely idempotent.
    field<uint32_t>(streamer, 0x50) = 0;
    assert(processGPUReset(streamer, t, 11, &stats));
    assert(ctx.q62 == 1 && ctx.q60 == 0);
    assert(stats.keptActiveRef == 2 && stats.skippedUnevalDec == 2);
}

static void testKnownRejectsShortAndZero() {
    uint8_t empty[16] {};
    assert(!known(nullptr, MinimumSize));
    assert(!known(empty, sizeof(empty)));
    std::vector<uint8_t> zeros(MinimumSize, 0);
    assert(!known(zeros.data(), zeros.size()));
}

struct MiniRig {
    uint8_t streamer[0x1c80] {};
    uint8_t hwsp[0x200] {};
    uint8_t owner[0x1300] {};
    uint8_t sched[0xd00] {};
    uint8_t queue[0x4080] {};
    uint8_t desc[0x80] {};
    uint8_t mmio[0x400] {};
    uint8_t cvt[0x80] {};
    uint8_t chA[0x200] {}, chB[0x200] {}, chC[0x200] {};
    uint8_t ringA[0x200] {}, ringB[0x200] {}, ringC[0x200] {};
    FakeCtx ctxA {}, ctxB {}, ctxC {};
    MiniRig() {
        field<void *>(cvt, 0x40) = reinterpret_cast<void *>(fakeEqual);
        field<void *>(owner, 0x1240) = mmio;
        field<void *>(sched, 0xaa0 + 8) = queue;
        field<void *>(streamer, 0x10) = owner;
        field<void *>(streamer, 0x20) = sched;
        field<void *>(streamer, 0x28) = desc;
        field<void *>(streamer, 0x68) = hwsp;
        field<uint8_t>(streamer, 0x1c3c) = 0;
        auto initCtx = [&](FakeCtx &c, uint8_t *ch, uint8_t *ring, uint32_t idx) {
            c.vt = cvt; c.channel = ch;
            field<void *>(ch, 0x130) = ring;
            field<uint32_t>(ch, 0x20) = idx;
            field<int32_t>(ring, 0x38) = 1;
        };
        initCtx(ctxA, chA, ringA, 1);
        initCtx(ctxB, chB, ringB, 2);
        initCtx(ctxC, chC, ringC, 3);
    }
};

static void testDefectD() {
    Targets t = makeTargets();

    // D1a: active=[w1(ctxA), 0], other=[w1(ctxA), w3(ctxB)], 1c3c=0
    {
        MiniRig r;
        uint8_t *w1 = r.queue + 0 * 32;
        uint8_t w3[32] {};
        field<void *>(w1, 0x0) = &r.ctxA;
        field<uint64_t>(w1, 0x10) = 1;
        field<uint32_t>(w1, 0x18) = 100;
        field<uint32_t>(w1, 0xc) = 7;
        field<void *>(w3, 0x0) = &r.ctxB;
        field<uint32_t>(w3, 0xc) = 9;
        r.ctxA.q62 = 2;
        r.ctxB.q62 = 1;
        field<uint64_t>(r.queue, 0x4000) = 0;
        field<uint64_t>(r.queue, 0x4040) = 1;
        field<uint64_t>(r.queue, 0x4048) = 1;
        field<uint32_t>(r.streamer, 0x50) = 0;
        field<void *>(r.streamer, 0x30) = w1;
        field<void *>(r.streamer, 0x40) = w1;
        field<void *>(r.streamer, 0x48) = w3;

        Stats s {};
        gMoveWaitItems.clear();
        assert(processGPUReset(r.streamer, t, 11, &s));
        assert(field<uint32_t>(r.streamer, 0x50) == 0);
        assert(gLastSubmittedBank == 1 && gLastSubmittedW0 == w1 && gLastSubmittedW1 == w3);
        assert(field<uint32_t>(w1, 0xc) == 0 && field<uint32_t>(w3, 0xc) == 0);
        assert(r.ctxA.q62 == 1 && r.ctxB.q62 == 1);
        assert(s.dualBankSameCtx == 1 && gMoveWaitItems.empty());
    }

    // D1b: other[0] is a later stamp entry of ctxA in queue [cursor..pushed) -> updateRingTail(ctxA, o1NewTail)
    {
        MiniRig r;
        uint8_t *w1 = r.queue + 0 * 32;
        uint8_t *o1 = r.queue + 1 * 32;
        field<void *>(w1, 0x0) = &r.ctxA;
        field<uint64_t>(w1, 0x10) = 1;
        field<uint32_t>(w1, 0x18) = 100;
        field<uint32_t>(w1, 0x1c) = 3;
        field<void *>(o1, 0x0) = &r.ctxA;
        field<uint32_t>(o1, 0x18) = 101;
        field<uint32_t>(o1, 0x1c) = 3;
        field<uint32_t>(o1, 0xc) = 5;
        r.ctxA.q62 = 2;
        field<uint64_t>(r.queue, 0x4000) = 0;
        field<uint64_t>(r.queue, 0x4040) = 2;
        field<uint64_t>(r.queue, 0x4048) = 2;
        field<uint32_t>(r.streamer, 0x50) = 0;
        field<void *>(r.streamer, 0x30) = w1;
        field<void *>(r.streamer, 0x40) = o1;

        Stats s {};
        gEmitted.clear();
        gTailUpdates.clear();
        assert(processGPUReset(r.streamer, t, 11, &s));
        assert(s.dualBankSameCtx == 1);
        assert(r.ctxA.q62 == 1 && field<uint32_t>(o1, 0xc) == 0);
        assert(gTailUpdates.size() == 2);
        assert(gTailUpdates[1].first == &r.ctxA && gTailUpdates[1].second == 16);
    }

    // D2 dual: active=[w1(ctxA), 0], other=[w3(ctxB), w4(ctxC)], distinct indices, free waitQueue slot 0
    {
        MiniRig r;
        uint8_t w1[32] {}, w3[32] {}, w4[32] {};
        field<void *>(w1, 0x0) = &r.ctxA;
        field<uint64_t>(w1, 0x10) = 0;
        field<uint32_t>(w1, 0x18) = 200;
        field<void *>(w3, 0x0) = &r.ctxB;
        field<void *>(w4, 0x0) = &r.ctxC;
        r.ctxA.q62 = 1; r.ctxB.q62 = 1; r.ctxC.q62 = 1;
        field<uint32_t>(r.streamer, 0x50) = 0;
        field<void *>(r.streamer, 0x30) = w1;
        field<void *>(r.streamer, 0x40) = w3;
        field<void *>(r.streamer, 0x48) = w4;

        Stats s {};
        gMoveWaitItems.clear();
        assert(processGPUReset(r.streamer, t, 11, &s));
        assert(s.dualBankDeferredOther == 1);
        assert(field<uint32_t>(r.streamer, 0x50) == 1);
        assert(gLastSubmittedBank == 0 && gLastSubmittedW0 == w1);
        assert(field<void *>(r.streamer, 0x40) == nullptr && field<void *>(r.streamer, 0x48) == nullptr);
        assert(r.ctxB.q62 == 0 && r.ctxC.q62 == 0 && r.ctxB.q64 == 1 && r.ctxC.q64 == 1);
        assert(gMoveWaitItems.size() == 2 && gMoveWaitItems[0] == w3 && gMoveWaitItems[1] == w4);
    }

    // Inconsistent wait mask or two channel objects claiming one index: decline before reset.
    for (int mode = 0; mode < 2; ++mode) {
        MiniRig r;
        uint8_t w1[32] {}, w3[32] {}, w4[32] {}, sentinel[32] {};
        field<void *>(w1, 0x0) = &r.ctxA;
        field<void *>(w3, 0x0) = &r.ctxB;
        field<void *>(w4, 0x0) = &r.ctxC;
        r.ctxA.q62 = 1; r.ctxB.q62 = 1; r.ctxC.q62 = 1;
        if (mode == 0)
            field<void *>(r.streamer, 0x1400 + 2 * 0x20) = sentinel; // occupied slot 0
        else
            field<uint32_t>(r.chC, 0x20) = 2; // duplicate index with chB
        field<uint32_t>(r.streamer, 0x50) = 0;
        field<void *>(r.streamer, 0x30) = w1;
        field<void *>(r.streamer, 0x40) = w3;
        field<void *>(r.streamer, 0x48) = w4;

        Stats s {};
        gMoveWaitItems.clear();
        const auto beforeReset = gResetRing, beforeSubmit = gSubmits;
        assert(!processGPUReset(r.streamer, t, 11, &s));
        assert(gResetRing == beforeReset && gSubmits == beforeSubmit);
        assert(s.dualBankFallback == 1);
        assert(field<uint32_t>(r.streamer, 0x50) == 0);
        assert(field<void *>(r.streamer, 0x40) == w3 && field<void *>(r.streamer, 0x48) == w4);
        assert(r.ctxB.q62 == 1 && r.ctxC.q62 == 1 && gMoveWaitItems.empty());
        if (mode == 0)
            assert(field<void *>(r.streamer, 0x1400 + 2 * 0x20) == sentinel);
    }

    // Empty other_bank[0] guard: flips to submit active_bank instead of null deref
    {
        MiniRig r;
        uint8_t w1[32] {};
        field<void *>(w1, 0x0) = &r.ctxA;
        r.ctxA.q62 = 1;
        field<uint32_t>(r.streamer, 0x50) = 0;
        field<void *>(r.streamer, 0x30) = w1;
        Stats s {};
        assert(processGPUReset(r.streamer, t, 11, &s));
        assert(s.dualBankEmptyOtherFlip == 1);
        assert(field<uint32_t>(r.streamer, 0x50) == 1);
        assert(gLastSubmittedBank == 0 && gLastSubmittedW0 == w1);
    }
}

int main() {
    testModularHelpers();
    testAtomicHelpers();
    testEmptyAndGuardPaths();
    testBackToBackResetIdempotency();
    testDefectD();
    testKnownRejectsShortAndZero();
    return 0;
}
