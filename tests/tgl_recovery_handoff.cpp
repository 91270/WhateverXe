#include <cassert>
#include <cstdint>
#include <cstring>
#include <vector>
#include "kern_ioaf_recovery_contract.hpp"
#include "kern_tgl_recovery_handoff.hpp"

using namespace TGLRecoveryHandoff;

static int gForceWakeCalls = 0;
static int gForceWakeBalance = 0;
static int gResumeCalls = 0;
static int gNotifyCalls = 0;
static void fakeGetActiveContexts() {}
static void fakeSafeForceWake(void *, bool enable, uint32_t domains) {
    assert(domains == 7U);
    ++gForceWakeCalls;
    gForceWakeBalance += enable ? 1 : -1;
}
static void fakeSchedResume(void *sched) {
    ++gResumeCalls;
    field<uint8_t>(sched, 0xa88) = 0;
}
static void fakeSchedNotify(void *, uint32_t) {
    ++gNotifyCalls;
}

static Targets makeTargets() {
    return Targets {
        reinterpret_cast<uintptr_t>(fakeSchedResume),
        reinterpret_cast<uintptr_t>(fakeGetActiveContexts),
        reinterpret_cast<uintptr_t>(fakeSchedNotify),
        reinterpret_cast<uintptr_t>(fakeSafeForceWake),
    };
}

// Minimal x86-64 length decoder for synthetic IOAFRecoveryContract tests.
static size_t miniDecode(const uint8_t *p, size_t avail) {
    if (!avail) return 0;
    size_t i = 0;
    bool rexW = false;
    while (i < avail && (p[i] == 0x66 || p[i] == 0xF2 || p[i] == 0xF3)) ++i;
    if (i < avail && (p[i] & 0xF0) == 0x40) { rexW = (p[i] & 8) != 0; ++i; }
    if (i >= avail) return 0;
    const uint8_t op = p[i++];
    if (op == 0x55 || op == 0xC3 || op == 0x90 || op == 0xCC) return i;
    if (op == 0x0F) {
        if (i >= avail) return 0;
        const uint8_t op2 = p[i++];
        if (op2 == 0x0B) return i;
        return 0;
    }
    if (op == 0xE8) return (i + 4 <= avail) ? i + 4 : 0;
    if (op == 0x89 || op == 0x8B || op == 0x81 || op == 0xC7 || op == 0xFF) {
        if (i >= avail) return 0;
        const uint8_t modrm = p[i++];
        const uint8_t mod = modrm >> 6;
        const uint8_t rm = modrm & 7;
        if (mod != 3 && rm == 4) { if (i >= avail) return 0; ++i; }
        if (mod == 1) { if (i + 1 > avail) return 0; ++i; }
        else if (mod == 2) { if (i + 4 > avail) return 0; i += 4; }
        else if (mod == 0 && rm == 5) { if (i + 4 > avail) return 0; i += 4; }
        if (op == 0x81 || op == 0xC7) {
            (void)rexW;
            if (i + 4 > avail) return 0;
            i += 4;
        }
        return i;
    }
    return 0;
}

static void testIOAFContractSynthetic() {
    // handleFinishChannelRestart with an early retq BEFORE 0xe00002e9 and E8 call
    std::vector<uint8_t> hfc {
        0x55, 0x48, 0x89, 0xE5,             // prologue
        0xC3,                               // early retq (must NOT stop scan!)
        0x48, 0x8B, 0xBB, 0x88, 0x00, 0x00, 0x00, // mov 0x88(%rbx), %rdi
        0x41, 0x81, 0xFC, 0xE9, 0x02, 0x00, 0xE0, // cmp $0xe00002e9, %r12d
        0xC7, 0x83, 0x94, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, // movl $4, 0x94(%rbx)
        0xE8, 0x00, 0x00, 0x00, 0x00        // call rel32 (patched below)
    };
    while (hfc.size() < 0x50) hfc.push_back(0x90);
    const uintptr_t hfcAddr = 0x100000;
    const uintptr_t rcAddr = 0x100100;
    const int32_t rel = static_cast<int32_t>(static_cast<int64_t>(rcAddr) - static_cast<int64_t>(hfcAddr + 29 + 5));
    memcpy(hfc.data() + 30, &rel, 4);
    assert(IOAFRecoveryContract::verifyHandleFinishChannelRestart(hfc.data(), hfc.size(), hfcAddr, rcAddr, miniDecode));
    // Wrong target must reject
    assert(!IOAFRecoveryContract::verifyHandleFinishChannelRestart(hfc.data(), hfc.size(), hfcAddr, rcAddr + 1, miniDecode));

    // restart_channel with tail-call (no retq)
    std::vector<uint8_t> rc {
        0x55, 0x48, 0x89, 0xE5,
        0xFF, 0x90, 0x20, 0x02, 0x00, 0x00, // call *0x220(%rax)
        0xFF, 0x90, 0x60, 0x01, 0x00, 0x00, // call *0x160(%rax)
        0x8B, 0x83, 0x94, 0x00, 0x00, 0x00, // mov 0x94(%rbx), %eax
        0x48, 0x8B, 0x83, 0x98, 0x00, 0x00, 0x00, // mov 0x98(%rbx), %rax
        0x8B, 0x43, 0x30,                   // mov 0x30(%rbx), %eax
        0x89, 0x83, 0x90, 0x00, 0x00, 0x00  // mov %eax, 0x90(%rbx)
    };
    while (rc.size() < 0x110) rc.push_back(0x90);
    assert(IOAFRecoveryContract::verifyRestartChannel(rc.data(), rc.size(), miniDecode));
    // Break *0x220 -> must reject
    rc[6] = 0x24;
    assert(!IOAFRecoveryContract::verifyRestartChannel(rc.data(), rc.size(), miniDecode));

    // FIFO::restart
    std::vector<uint8_t> fr {
        0x55, 0x48, 0x89, 0xE5,
        0xFF, 0x90, 0xB8, 0x01, 0x00, 0x00, // call *0x1b8(%rax)
        0xFF, 0x90, 0x00, 0x02, 0x00, 0x00, // call *0x200(%rax)
        0x8B, 0x83, 0x90, 0x0C, 0x00, 0x00, // mov 0xc90(%rbx), %eax
        0x48, 0xC7, 0x43, 0x70, 0x00, 0x00, 0x00, 0x00 // movq $0, 0x70(%rbx)
    };
    while (fr.size() < 0x110) fr.push_back(0x90);
    assert(IOAFRecoveryContract::verifyFIFORestart(fr.data(), fr.size(), miniDecode));
    fr[25] = 0x78;
    assert(!IOAFRecoveryContract::verifyFIFORestart(fr.data(), fr.size(), miniDecode));
}

struct MiniRig {
    uint8_t em[0x100] {};
    uint8_t owner[0x1400] {};
    uint8_t sched[0xd00] {};
    uint8_t schedVt[0x200] {};
    uint8_t st[5][0x1c80] {};
    uint8_t desc[5][0x80] {};
    alignas(8) uint8_t mmio[0x23000] {};
    uint8_t fifo[0x100] {};
    State state {};
    Stats stats {};

    void *currentOwner = owner;
    explicit MiniRig(Targets &targets) {
        targets.liveOwner = &currentOwner;
        targets.owner = owner;
        targets.barSize = sizeof(mmio);
        field<void *>(owner, 0x380) = em;
        field<void *>(sched, 0x10) = owner;
        field<void *>(em, 0x10) = owner;
        field<int32_t>(em, 0x30) = 64;
        field<int32_t>(em, 0x90) = 32;
        field<uint32_t>(em, 0x94) = 2;
        field<uint64_t>(owner, 0x1190) = 0;
        field<void *>(owner, 0x1240) = mmio;
        field<void *>(owner, 0x1250) = sched;
        field<uint64_t>(owner, 0x1300) = 0x5ULL; // engines 0 & 2 enabled
        field<uint32_t>(owner, 0xc78) = 0;
        field<void *>(sched, 0x0) = schedVt;
        field<uintptr_t>(schedVt, 0x198) = reinterpret_cast<uintptr_t>(fakeGetActiveContexts);
        for (unsigned e = 0; e < 5; ++e) {
            field<void *>(sched, 0xca0 + e * 8) = st[e];
            field<void *>(st[e], 0x28) = desc[e];
            field<void *>(st[e], 0x10) = owner;
            field<void *>(st[e], 0x20) = sched;
            desc[e][0] = static_cast<uint8_t>(e);
            constexpr uint32_t registers[] {0x20d0,0x1a0d0,0x220d0,0x1c00d0,0x1d00d0};
            uint32_t off = registers[e];
            memcpy(desc[e] + 0x3d, &off, sizeof(off)); // unaligned offset!
        }
        field<void *>(fifo, 0x18) = owner;
    }
};

static void testSelectionGuard() {
    Targets t = makeTargets();
    MiniRig r(t);
    assert(classifySelection(r.em, t) == SelectionAction::ProceedNative);
    // Retired sentinel (type=0, index=count)
    field<uint32_t>(r.em, 0x94) = 0;
    field<int32_t>(r.em, 0x90) = 64;
    assert(classifySelection(r.em, t) == SelectionAction::SkipStaleSelection);
    // Out-of-bounds negative / >= count
    field<uint32_t>(r.em, 0x94) = 2;
    field<int32_t>(r.em, 0x90) = -1;
    assert(classifySelection(r.em, t) == SelectionAction::SkipStaleSelection);
    field<int32_t>(r.em, 0x90) = 65;
    assert(classifySelection(r.em, t) == SelectionAction::SkipStaleSelection);
    // Non-admitted: SCI, wrong vtable, bad count
    field<int32_t>(r.em, 0x90) = 4;
    field<uint64_t>(r.owner, 0x1190) = 0x8000ULL;
    assert(classifySelection(r.em, t) == SelectionAction::NotAdmitted);
    field<uint64_t>(r.owner, 0x1190) = 0;
    field<uintptr_t>(r.schedVt, 0x198) = 0x1234ULL;
    assert(classifySelection(r.em, t) == SelectionAction::NotAdmitted);
    field<uintptr_t>(r.schedVt, 0x198) = reinterpret_cast<uintptr_t>(fakeGetActiveContexts);
    field<int32_t>(r.em, 0x30) = 0;
    assert(classifySelection(r.em, t) == SelectionAction::NotAdmitted);
}

static void testPruneSkipCancelLifecycle() {
    Targets t = makeTargets();
    const uintptr_t tid = 0x777;

    // 1. Prune-skip with healthy readback (0x2) + blockedMask!=0 -> Resumed + notify + balanced ForceWake
    {
        MiniRig r(t);
        Transaction txn {};
        gForceWakeCalls = gForceWakeBalance = gResumeCalls = gNotifyCalls = 0;
        assert(beginRestartChannel(r.state, txn, tid, r.em, t, true, &r.stats));
        field<uint8_t>(r.sched, 0xa88) = 1; // eventTimeout paused scheduler
        field<uint64_t>(r.st[2], 0x3c0) = 1ULL << 32;
        field<uint32_t>(r.mmio, 0x220d0) = 0x2U; // bit1 ready, bit0 clear
        noteEventTimeoutResult(r.state, tid, r.em, 32, r.fifo, &r.stats);
        assert(r.stats.reason6Armed == 1);
        assert(onFIFORestartReturned(r.state, tid, r.fifo, t, &r.stats) == CancelResult::Resumed);
        assert(field<uint32_t>(r.mmio, 0x220d0) == 0x2U); // already clear
        assert(gForceWakeCalls == 2 && gForceWakeBalance == 0);
        assert(gResumeCalls == 1 && gNotifyCalls == 1);
        assert(field<uint8_t>(r.sched, 0xa88) == 0);
        endRestartChannel(r.state, txn);
    }

    // 2. Normal reset (noteResetEntered) -> NormalReset, zero cancel / zero ForceWake
    {
        MiniRig r(t);
        Transaction txn {};
        gForceWakeCalls = gResumeCalls = 0;
        assert(beginRestartChannel(r.state, txn, tid, r.em, t, true, &r.stats));
        field<uint8_t>(r.sched, 0xa88) = 1;
        noteEventTimeoutResult(r.state, tid, r.em, 32, r.fifo, &r.stats);
        noteResetEntered(r.state, tid, r.fifo);
        assert(onFIFORestartReturned(r.state, tid, r.fifo, t, &r.stats) == CancelResult::NormalReset);
        assert(gForceWakeCalls == 0 && gResumeCalls == 0);
        assert(r.stats.normalResetObserved == 1);
        endRestartChannel(r.state, txn);
    }

    // 3. Fail-closed readbacks: 0xFFFFFFFF, CAT_ERROR (0x6), stuck bit0 (0x1 / 0x3)
    struct MockMMIO {
        uint32_t nextRead;
        uint32_t writes;
        uint32_t lastWrite;
        uint32_t seq[4];
        unsigned seqLen;
        unsigned seqPos;
    };
    auto mockRead = [](volatile uint32_t *, void *ctx) -> uint32_t {
        auto *m = static_cast<MockMMIO *>(ctx);
        if (m->seqPos < m->seqLen) return m->seq[m->seqPos++];
        return m->nextRead;
    };
    auto mockWrite = [](volatile uint32_t *, uint32_t v, void *ctx) {
        auto *m = static_cast<MockMMIO *>(ctx);
        ++m->writes;
        m->lastWrite = v;
    };
    for (uint32_t badVal : {0xFFFFFFFFU, 0x6U, 0x1U, 0x3U}) {
        MiniRig r(t);
        Transaction txn {};
        MockMMIO mm {badVal, 0, 0, {}, 0, 0};
        MMIOOps ops {mockRead, mockWrite, &mm};
        gForceWakeCalls = gForceWakeBalance = gResumeCalls = 0;
        assert(beginRestartChannel(r.state, txn, tid, r.em, t, true, &r.stats));
        field<uint8_t>(r.sched, 0xa88) = 1;
        noteEventTimeoutResult(r.state, tid, r.em, 32, r.fifo, &r.stats);
        assert(onFIFORestartReturned(r.state, tid, r.fifo, t, &r.stats, &ops) == CancelResult::CancelFailed);
        if (badVal & 4U) assert(mm.writes == 0);
        else assert(mm.writes == 1 && mm.lastWrite == ResetCtlClearMask);
        assert(gForceWakeCalls == 2 && gForceWakeBalance == 0);
        assert(gResumeCalls == 0);
        assert(field<uint8_t>(r.sched, 0xa88) == 1);
        assert(r.stats.lastFailedReadback == badVal);
        endRestartChannel(r.state, txn);
    }
    // 3b. Transient 0x3 -> 0x2 on 2nd poll succeeds cleanly
    {
        MiniRig r(t);
        Transaction txn {};
        MockMMIO mm {0x2U, 0, 0, {0x3U, 0x3U, 0x2U, 0x2U}, 4, 0}; // posting read=0x3, poll1=0x3, poll2=0x2
        MMIOOps ops {mockRead, mockWrite, &mm};
        gForceWakeCalls = gForceWakeBalance = gResumeCalls = 0;
        assert(beginRestartChannel(r.state, txn, tid, r.em, t, true, &r.stats));
        field<uint8_t>(r.sched, 0xa88) = 1;
        noteEventTimeoutResult(r.state, tid, r.em, 32, r.fifo, &r.stats);
        assert(onFIFORestartReturned(r.state, tid, r.fifo, t, &r.stats, &ops) == CancelResult::Resumed);
        assert(mm.writes == 1 && gForceWakeCalls == 2 && gForceWakeBalance == 0 && gResumeCalls == 1);
        endRestartChannel(r.state, txn);
    }

    // 4. Pre-paused scheduler or streamer -> refuses to arm / lift foreign pause
    for (int which = 0; which < 2; ++which) {
        MiniRig r(t);
        if (which == 0) field<uint8_t>(r.sched, 0xa88) = 1;
        else field<uint8_t>(r.st[0], 0x1c00) = 1;
        Transaction txn {};
        gForceWakeCalls = gResumeCalls = 0;
        assert(beginRestartChannel(r.state, txn, tid, r.em, t, true, &r.stats));
        noteEventTimeoutResult(r.state, tid, r.em, 32, r.fifo, &r.stats);
        assert(r.stats.reason6Armed == 0 && r.stats.reason6SkippedPrePaused == 1);
        assert(onFIFORestartReturned(r.state, tid, r.fifo, t, &r.stats) == CancelResult::NotApplicable);
        assert(gForceWakeCalls == 0 && gResumeCalls == 0);
        endRestartChannel(r.state, txn);
    }

    // 5. allowPruneCancel == false -> never arms, stale selection guard still active
    {
        MiniRig r(t);
        Transaction txn {};
        assert(beginRestartChannel(r.state, txn, tid, r.em, t, false, &r.stats));
        field<uint8_t>(r.sched, 0xa88) = 1;
        noteEventTimeoutResult(r.state, tid, r.em, 32, r.fifo, &r.stats);
        assert(r.stats.reason6Armed == 0);
        endRestartChannel(r.state, txn);
        field<uint32_t>(r.em, 0x94) = 0;
        field<int32_t>(r.em, 0x90) = 64;
        assert(!beginRestartChannel(r.state, txn, tid, r.em, t, false, &r.stats));
        assert(r.stats.staleSelectionSkipped == 1);
    }

    // 6. State mutation (sleep bit or enabledMask change) before FIFO return -> StateChanged
    {
        MiniRig r(t);
        Transaction txn {};
        gForceWakeCalls = gResumeCalls = 0;
        assert(beginRestartChannel(r.state, txn, tid, r.em, t, true, &r.stats));
        field<uint8_t>(r.sched, 0xa88) = 1;
        noteEventTimeoutResult(r.state, tid, r.em, 32, r.fifo, &r.stats);
        field<uint32_t>(r.owner, 0xc78) = 1U; // entered sleep
        assert(onFIFORestartReturned(r.state, tid, r.fifo, t, &r.stats) == CancelResult::StateChanged);
        assert(gForceWakeCalls == 0 && gResumeCalls == 0 && r.stats.pruneSkipStateChanged == 1);
        endRestartChannel(r.state, txn);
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
    testIOAFContractSynthetic();
    testSelectionGuard();
    testPruneSkipCancelLifecycle();
    testKnownRejectsShortAndZero();
    return 0;
}
