#include <cassert>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>
#include "kern_tgl_reason4.hpp"

using namespace TGLReason4;

static int gNotifyCalls = 0;
static uint32_t gNotifyEngine = 99;
static void *gNotifySched = nullptr;
static void fakeNotify(void *sched, uint32_t eng) {
    ++gNotifyCalls;
    gNotifySched = sched;
    gNotifyEngine = eng;
}
static void fakeGetActiveContexts() {}

struct FakeEnv {
    uint8_t em[0x40] {};
    uint8_t owner[0x1400] {};
    uint8_t sched[0xd00] {};
    uint8_t schedVt[0x200] {};
    uint8_t st[5][0x1c80] {};
    uint8_t q[64][0x4080] {};
    uint8_t task[0x300] {};
    uint8_t stampMap[0x100] {};
    uint8_t stamps[64 * 64] {};
    uint8_t dummyItem[32] {};

    FakeEnv() {
        field<void *>(em, 0x10) = owner;
        field<int32_t>(owner, 0x11a0) = 0x7fffffff;
        field<int32_t>(owner, 0x11a4) = -1;
        field<uint64_t>(owner, 0x1190) = 0;
        field<uint64_t>(owner, 0x1250) = reinterpret_cast<uint64_t>(sched);
        field<uint64_t>(owner, 0x1300) = 0x1fULL; // engines 0..4 enabled
        field<void *>(owner, 0x150) = task;
        field<void *>(task, 0x288) = stampMap;
        field<void *>(stampMap, 0x38) = stamps;
        field<void *>(sched, 0x0) = schedVt;
        field<uintptr_t>(schedVt, 0x198) = reinterpret_cast<uintptr_t>(fakeGetActiveContexts);
        for (unsigned e = 0; e < 5; ++e)
            field<void *>(sched, 0xca0 + e * 8) = st[e];
        for (unsigned i = 0; i < 64; ++i)
            field<void *>(sched, 0xaa0 + i * 8) = q[i];
    }

    void setStamp(uint32_t idx, uint32_t val) {
        *reinterpret_cast<uint32_t *>(stamps + idx * 0x40) = val;
    }

    void addWait(uint32_t eng, uint32_t idx, unsigned slot, bool hasDep, bool preempted, uint16_t prodIdx, uint32_t target) {
        auto *addr = st[eng] + 0x1400 + idx * 0x20 + slot * 0x10;
        *reinterpret_cast<void **>(addr) = dummyItem;
        *reinterpret_cast<uint16_t *>(addr + 0x8) = prodIdx;
        uint16_t flags = (hasDep ? 1U : 0U) | (preempted ? 2U : 0U);
        *reinterpret_cast<uint16_t *>(addr + 0xa) = flags;
        *reinterpret_cast<uint32_t *>(addr + 0xc) = target;
        field<uint64_t>(st[eng], 0x3c0) |= (1ULL << idx);
    }

    Targets targets() const {
        return Targets {
            reinterpret_cast<uintptr_t>(fakeNotify),
            reinterpret_cast<uintptr_t>(fakeGetActiveContexts),
        };
    }
};

static void testStampWrap() {
    assert(stampReached(10, 10));
    assert(stampReached(11, 10));
    assert(!stampReached(9, 10));
    assert(stampReached(0x00000000U, 0xFFFFFFFFU));
    assert(!stampReached(0xFFFFFFFFU, 0x00000000U));
    assert(stampReached(0x80000000U, 0x00000001U));
    assert(!stampReached(0x80000000U, 0x00000000U));
}

static void testAllSevenKinds() {
    // 1. EmptyIdle
    {
        auto ep = std::make_unique<FakeEnv>(); auto &env = *ep;
        assert(classify(env.owner, env.sched, 32) == Kind::EmptyIdle);
    }
    // 2. WaitReadyKick (!hasDep) and WaitReadyKick (satisfied dep across wrap)
    {
        auto ep = std::make_unique<FakeEnv>(); auto &env = *ep;
        env.addWait(2, 32, 0, false, true, 0, 0);
        assert(classify(env.owner, env.sched, 32) == Kind::WaitReadyKick);
    }
    {
        auto ep = std::make_unique<FakeEnv>(); auto &env = *ep;
        env.setStamp(1, 0x00000002U);
        env.addWait(2, 32, 0, true, false, 1, 0xFFFFFFFFU);
        assert(classify(env.owner, env.sched, 32) == Kind::WaitReadyKick);
    }
    // 3. CrossEngineProducerActive (active bank on producer engine 0)
    {
        auto ep = std::make_unique<FakeEnv>(); auto &env = *ep;
        env.setStamp(1, 99);
        env.addWait(2, 32, 0, true, false, 1, 100);
        field<void *>(env.st[0], 0x30) = env.dummyItem;
        uint32_t ps = 0, pe = 99;
        assert(classify(env.owner, env.sched, 32, &ps, &pe) == Kind::CrossEngineProducerActive);
        assert(ps == 1 && pe == 0);
    }
    // 4. WaitCycle (2-node cycle and >MaxWaitHops chain)
    {
        auto ep = std::make_unique<FakeEnv>(); auto &env = *ep;
        env.setStamp(1, 0);
        env.setStamp(32, 0);
        env.addWait(2, 32, 0, true, false, 1, 50);
        env.addWait(0, 1, 0, true, false, 32, 60);
        assert(classify(env.owner, env.sched, 32) == Kind::WaitCycle);
    }
    {
        auto ep = std::make_unique<FakeEnv>(); auto &env = *ep;
        // 10-node chain on engine 0: 0->1->2->...->9->10
        for (uint32_t i = 0; i < 10; ++i) {
            env.setStamp(i + 1, 0);
            env.addWait(0, i, 0, true, false, static_cast<uint16_t>(i + 1), 10);
        }
        assert(classify(env.owner, env.sched, 0) == Kind::WaitCycle);
    }
    // 5. OrphanedProducer (producer idle, no active bank, no queued work)
    {
        auto ep = std::make_unique<FakeEnv>(); auto &env = *ep;
        env.setStamp(1, 99);
        env.addWait(2, 32, 0, true, false, 1, 100);
        assert(classify(env.owner, env.sched, 32) == Kind::OrphanedProducer);
    }
    // 6. WorkQueueStalled (no waitQueue, pushed != retired)
    {
        auto ep = std::make_unique<FakeEnv>(); auto &env = *ep;
        field<uint64_t>(env.q[32], 0x4048) = 3;
        field<uint64_t>(env.q[32], 0x4000) = 1;
        assert(classify(env.owner, env.sched, 32) == Kind::WorkQueueStalled);
    }
    // 7. NotAdmitted (invalid stampIdx or SCI mode)
    {
        auto ep = std::make_unique<FakeEnv>(); auto &env = *ep;
        assert(classify(env.owner, env.sched, 64) == Kind::NotAdmitted);
        field<uint64_t>(env.owner, 0x1190) = 0x8000ULL;
        assert(classify(env.owner, env.sched, 32) == Kind::NotAdmitted);
    }
}

static void testOnEmptyTimeoutGuardsAndActions() {
    // WaitReadyKick unpaused -> calls schedNotify once
    {
        auto ep = std::make_unique<FakeEnv>(); auto &env = *ep;
        env.addWait(2, 32, 0, false, true, 0, 0);
        Stats s {};
        gNotifyCalls = 0;
        assert(onEmptyTimeout(env.em, 32, env.targets(), &s) == Kind::WaitReadyKick);
        assert(gNotifyCalls == 1 && gNotifySched == env.sched && gNotifyEngine == 2);
        assert(s.totalEmptyTimeouts == 1 && s.kicksIssued == 1 && s.kicksSkippedPaused == 0);
        assert(s.counts[static_cast<unsigned>(Kind::WaitReadyKick)] == 1);
    }
    // Paused scheduler or streamer -> skips kick
    for (int which = 0; which < 2; ++which) {
        auto ep = std::make_unique<FakeEnv>(); auto &env = *ep;
        env.addWait(2, 32, 0, false, true, 0, 0);
        if (which == 0) field<uint8_t>(env.sched, 0xa88) = 1;
        else field<uint8_t>(env.st[2], 0x1c00) = 1;
        Stats s {};
        gNotifyCalls = 0;
        assert(onEmptyTimeout(env.em, 32, env.targets(), &s) == Kind::WaitReadyKick);
        assert(gNotifyCalls == 0 && s.kicksIssued == 0 && s.kicksSkippedPaused == 1);
    }
    // CrossEngineProducerActive -> classifies, NEVER kicks
    {
        auto ep = std::make_unique<FakeEnv>(); auto &env = *ep;
        env.setStamp(1, 99);
        env.addWait(2, 32, 0, true, false, 1, 100);
        field<void *>(env.st[0], 0x30) = env.dummyItem;
        Stats s {};
        gNotifyCalls = 0;
        assert(onEmptyTimeout(env.em, 32, env.targets(), &s) == Kind::CrossEngineProducerActive);
        assert(gNotifyCalls == 0 && s.kicksIssued == 0);
        assert(s.counts[static_cast<unsigned>(Kind::CrossEngineProducerActive)] == 1);
    }
    // Guard rejections: display, sim, SCI, wrong vtable, non-empty bank
    {
        auto ep = std::make_unique<FakeEnv>(); auto &env = *ep;
        env.addWait(2, 32, 0, false, true, 0, 0);
        field<int32_t>(env.owner, 0x11a0) = 30;
        field<int32_t>(env.owner, 0x11a4) = 35;
        gNotifyCalls = 0;
        assert(onEmptyTimeout(env.em, 32, env.targets(), nullptr) == Kind::NotAdmitted);
        assert(gNotifyCalls == 0);
    }
    {
        auto ep = std::make_unique<FakeEnv>(); auto &env = *ep;
        env.addWait(2, 32, 0, false, true, 0, 0);
        field<uint64_t>(env.owner, 0x1190) = 0x20ULL;
        assert(onEmptyTimeout(env.em, 32, env.targets(), nullptr) == Kind::NotAdmitted);
        field<uint64_t>(env.owner, 0x1190) = 0x10000ULL;
        assert(onEmptyTimeout(env.em, 32, env.targets(), nullptr) == Kind::NotAdmitted);
        field<uint64_t>(env.owner, 0x1190) = 0;
        field<uintptr_t>(env.schedVt, 0x198) = 0xdeadbeefULL;
        assert(onEmptyTimeout(env.em, 32, env.targets(), nullptr) == Kind::NotAdmitted);
    }
    {
        auto ep = std::make_unique<FakeEnv>(); auto &env = *ep;
        env.addWait(2, 32, 0, false, true, 0, 0);
        field<void *>(env.st[2], 0x40) = env.dummyItem; // other bank non-empty
        assert(onEmptyTimeout(env.em, 32, env.targets(), nullptr) == Kind::NotAdmitted);
    }
}

static void testKnownRejectsShortAndZero() {
    uint8_t empty[16] {};
    assert(!known(nullptr, MinimumSize));
    assert(!known(empty, sizeof(empty)));
    std::vector<uint8_t> zeros(MinimumSize, 0);
    assert(!known(zeros.data(), zeros.size()));
}

int main() {
    testStampWrap();
    testAllSevenKinds();
    testOnEmptyTimeoutGuardsAndActions();
    testKnownRejectsShortAndZero();
    return 0;
}
