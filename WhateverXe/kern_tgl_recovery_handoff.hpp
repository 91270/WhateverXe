// TGL <-> IOAcceleratorFamily2 recovery handoff coordinator.
// Closes two verified exact-donor handoff gaps with zero inline patches:
//   1. Sync 0xe00002e9 stale selection: when handleFinishChannelRestart holds
//      em+0x88 and invokes restart_channel with a retired sentinel
//      (activeType == 0 && activeIndex == count) or out-of-range activeIndex,
//      skip restart_channel so IOAF neither calls eventTimeout(64) nor zeroes
//      past the end of request[count].
//   2. Reason 6 prune-skip permanent pause leak: when restart_channel receives
//      a FIFO under Reason 6 (non-pre-paused, non-sleeping, with wrapTGLRecovery
//      active to mark resetEntered) and IOAccelFIFOChannel2::restart returns
//      without entering resetHardwareAndReplay(), issue a masked clear of
//      RING_RESET_CTL bit0 under paired SafeForceWake(true/false, 7). Resume
//      IGScheduler5 ONLY when readback confirms != 0xFFFFFFFF, !CAT_ERROR, and
//      REQUEST_RESET (bit0) == 0. Fail closed otherwise.
#ifndef kern_tgl_recovery_handoff_hpp
#define kern_tgl_recovery_handoff_hpp
#include <stdint.h>
#include <string.h>

namespace TGLRecoveryHandoff {
// kIGHwCsDesc, 0x79-byte stride, +0x3d. The native pause/resume loop
// visits ID 5 before testing for exit (39094..390a5).
constexpr uint32_t ResetRegisters[] {0x20d0,0x1a0d0,0x220d0,0x1c00d0,0x1d00d0,0x1c80d0};
constexpr unsigned DescriptorCount = sizeof(ResetRegisters)/sizeof(ResetRegisters[0]);
constexpr unsigned MaxEngines = 5; // retain the admitted timeout engines (IDs 0..4)
constexpr int32_t MaxStampSlots = 256;
constexpr uint64_t UnsupportedMode = 0x18000ULL | 0x20ULL; // SCI/GuC or simulation
constexpr uint64_t ForceWakeBypass = 0x1000ULL; // SafeForceWake 28c48..28c51
constexpr uint32_t ResetCtlClearMask = 0x10000U;
constexpr uint32_t ResetCtlRequestBit = 0x1U;
constexpr uint32_t ResetCtlCatErrorBit = 0x4U;
constexpr unsigned CancelPollLimit = 64;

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
    uintptr_t schedResume;            // 0x3906C: IGScheduler5::resume()
    uintptr_t schedGetActiveContexts; // 0x380EC: IGScheduler5::getActiveContexts(...) vtable identity
    uintptr_t schedNotify;            // 0x37EDC: IGScheduler5::notify(IGHwCsType)
    uintptr_t safeForceWake;          // 0x28C2A: IntelAccelerator::SafeForceWake(bool, unsigned int)
    void *owner {}; // acquire-loaded live TGL accelerator, never inferred from IOAF
    uint64_t barSize {};
    void *const *liveOwner {};
    bool valid() const {
        return schedResume && schedGetActiveContexts && schedNotify && safeForceWake;
    }
};

struct Witness { unsigned offset, size; uint64_t fingerprint; };
constexpr unsigned MinimumSize = 0x56ae4;

// Exact relocation-free donor witnesses for AppleIntelTGLGraphics
// SHA256 6c8ab6cce50b9529679ee4fdf5b1c37d091677d945076f41cb4b7f8196c51449.
// Excludes external BRANCH relocations at 0x569ec/0x569f3 and 0x56aa2/0x56aa9.
constexpr Witness witnesses[] {
    {0x39000, 0x6b, 0xc0f223e5ef12f94eULL}, // schedPause
    {0x3906c, 0x6b, 0x70d84a5a44b80ff8ULL}, // schedResume
    {0x390d8, 0x06, 0x83368e35ab0f258aULL}, // schedPrepareGPUReset (pure no-op)
    {0x56978, 0x74, 0x0c83d3784a2d4299ULL}, // haltCS_pre_wait
    {0x569f7, 0x36, 0x2b771346d49c5df1ULL}, // haltCS_post_block
    {0x56a2e, 0x74, 0xb9c68782e6f80d94ULL}, // resumeCS_pre_wait
    {0x56aad, 0x36, 0xe8a0998e662182f3ULL}  // resumeCS_post_block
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

struct Stats {
    uint64_t restartChannelCalls;
    uint64_t staleSelectionSkipped;
    uint64_t reason6Armed;
    uint64_t reason6SkippedPrePaused;
    uint64_t normalResetObserved;
    uint64_t pruneSkipDetected;
    uint64_t pruneSkipResumed;
    uint64_t pruneSkipCancelFailed;
    uint64_t pruneSkipStateChanged;
    uint64_t signalsIssued;
    uint64_t signalsDeclined;
    uint32_t lastFailedReadback;
};

enum class SelectionAction : uint8_t {
    NotAdmitted = 0,
    ProceedNative,
    SkipStaleSelection
};

enum class CancelResult : uint8_t {
    NotApplicable = 0,
    NormalReset,
    StateChanged,
    CancelFailed,
    Resumed
};

struct Transaction {
    Transaction *next;
    uintptr_t thread;
    void *em;
    void *owner;
    void *scheduler;
    uint64_t enabledMask;
    bool linked;
    bool prePausedAny;
    bool preSleeping;
    bool allowPruneCancel;
    bool reason6Armed;
    bool resetEntered;
    uint32_t reason6Engine;
    void *reason6Streamer;
    void *selectedFifo;
    volatile uint8_t *bar;
    int32_t stampIndex;
    CancelResult result;
};

struct State {
    volatile uint32_t lock;
    Transaction *head;
};

inline void lockState(State &st) {
    while (__atomic_test_and_set(reinterpret_cast<volatile bool *>(&st.lock), __ATOMIC_ACQUIRE)) {
#if defined(__x86_64__) || defined(_M_X64)
        __asm__ volatile("pause" ::: "memory");
#endif
    }
}

inline void unlockState(State &st) {
    __atomic_store_n(&st.lock, 0U, __ATOMIC_RELEASE);
}

// IOAF is shared by all vendors. Only the common event-machine owner
// field may be consulted until identity matches the live TGL instance.
inline bool ownsEvent(void *em, const Targets &t) {
    return em && t.owner && t.liveOwner &&
           __atomic_load_n(t.liveOwner, __ATOMIC_ACQUIRE) == t.owner &&
           field<void *>(em, 0x10) == t.owner &&
           field<void *>(t.owner, 0x380) == em;
}

inline SelectionAction classifySelection(void *em, const Targets &t) {
    if (!t.valid() || !ownsEvent(em, t)) return SelectionAction::NotAdmitted;
    void *owner = field<void *>(em, 0x10);
    if (!owner) return SelectionAction::NotAdmitted;
    if (field<uint64_t>(owner, 0x1190) & UnsupportedMode) return SelectionAction::NotAdmitted;
    void *scheduler = field<void *>(owner, 0x1250);
    if (!scheduler || field<void *>(scheduler, 0x10) != owner)
        return SelectionAction::NotAdmitted;
    void *schedVt = *reinterpret_cast<void **>(scheduler);
    if (!schedVt || field<uintptr_t>(schedVt, 0x198) != t.schedGetActiveContexts)
        return SelectionAction::NotAdmitted;

    const int32_t count = field<int32_t>(em, 0x30);
    if (count <= 0 || count > MaxStampSlots)
        return SelectionAction::NotAdmitted;
    const int32_t activeIndex = field<int32_t>(em, 0x90);
    const uint32_t activeType = field<uint32_t>(em, 0x94);
    if ((activeType == 0 && activeIndex == count) || activeIndex < 0 || activeIndex >= count)
        return SelectionAction::SkipStaleSelection;
    return SelectionAction::ProceedNative;
}

inline bool anyEnginePaused(void *owner, void *scheduler, uint64_t enabledMask) {
    if (!owner || !scheduler || (enabledMask >> DescriptorCount)) return true;
    if (field<uint8_t>(scheduler, 0xa88) != 0) return true;
    for (unsigned e = 0; e < DescriptorCount; ++e) {
        if (!((enabledMask >> e) & 1ULL)) continue;
        void *st = field<void *>(scheduler, 0xca0 + e * 8);
        if (!st || field<uint8_t>(st, 0x1c00) != 0)
            return true;
    }
    return false;
}

inline bool beginRestartChannel(State &state, Transaction &txn, uintptr_t thread, void *em,
                                const Targets &t, bool allowPruneCancel, Stats *stats = nullptr) {
    txn = {};
    const SelectionAction action = classifySelection(em, t);
    if (action == SelectionAction::SkipStaleSelection) {
        if (stats) __atomic_fetch_add(&stats->staleSelectionSkipped, 1, __ATOMIC_RELAXED);
        return false;
    }
    if (stats) __atomic_fetch_add(&stats->restartChannelCalls, 1, __ATOMIC_RELAXED);
    if (action != SelectionAction::ProceedNative)
        return true;

    void *owner = field<void *>(em, 0x10);
    void *scheduler = field<void *>(owner, 0x1250);
    const uint64_t enabledMask = field<uint64_t>(owner, 0x1300);
    txn.thread = thread;
    txn.em = em;
    txn.owner = owner;
    txn.scheduler = scheduler;
    txn.enabledMask = enabledMask;
    txn.bar = field<volatile uint8_t *>(owner, 0x1240);
    txn.stampIndex = field<int32_t>(em, 0x90);
    txn.preSleeping = (field<uint32_t>(owner, 0xc78) & 1U) != 0;
    txn.prePausedAny = anyEnginePaused(owner, scheduler, enabledMask);
    txn.allowPruneCancel = allowPruneCancel;
    txn.linked = true;

    lockState(state);
    txn.next = state.head;
    state.head = &txn;
    unlockState(state);
    return true;
}

inline void endRestartChannel(State &state, Transaction &txn) {
    if (!txn.linked) return;
    lockState(state);
    Transaction **link = &state.head;
    while (*link && *link != &txn)
        link = &(*link)->next;
    if (*link)
        *link = txn.next;
    txn.next = nullptr;
    txn.linked = false;
    unlockState(state);
}

inline void noteEventTimeoutResult(State &state, uintptr_t thread, void *em,
                                   int stampIndex, void *fifo, Stats *stats = nullptr) {
    if (!em || !fifo || stampIndex < 0 || stampIndex >= 64) return;
    const uint32_t engine = StampToEngine[stampIndex];
    if (engine >= MaxEngines) return;

    bool armed = false;
    bool skippedPre = false;
    lockState(state);
    for (Transaction *cur = state.head; cur; cur = cur->next) {
        if (cur->thread == thread && cur->em == em) {
            if (cur->allowPruneCancel && cur->stampIndex == stampIndex &&
                field<void *>(fifo, 0x18) == cur->owner && ((cur->enabledMask >> engine) & 1ULL)) {
                void *streamer = field<void *>(cur->scheduler, 0xca0 + engine * 8);
                if (streamer) {
                    if (cur->prePausedAny || cur->preSleeping) {
                        skippedPre = true;
                    } else if (field<uint8_t>(cur->scheduler, 0xa88) != 0 &&
                               (field<uint32_t>(cur->owner, 0xc78) & 1U) == 0) {
                        cur->reason6Armed = true;
                        cur->resetEntered = false;
                        cur->reason6Engine = engine;
                        cur->reason6Streamer = streamer;
                        cur->selectedFifo = fifo;
                        armed = true;
                    }
                }
            }
            break;
        }
    }
    unlockState(state);

    if (stats) {
        if (armed) __atomic_fetch_add(&stats->reason6Armed, 1, __ATOMIC_RELAXED);
        else if (skippedPre) __atomic_fetch_add(&stats->reason6SkippedPrePaused, 1, __ATOMIC_RELAXED);
    }
}

inline void noteResetEntered(State &state, uintptr_t thread, void *channel) {
    if (!channel) return;
    lockState(state);
    for (Transaction *cur = state.head; cur; cur = cur->next) {
        if (cur->thread == thread && cur->reason6Armed) {
            if (cur->selectedFifo == channel || field<void *>(channel, 0x18) == cur->owner)
                cur->resetEntered = true;
        }
    }
    unlockState(state);
}

struct MMIOOps {
    uint32_t (*read)(volatile uint32_t *reg, void *ctx);
    void (*write)(volatile uint32_t *reg, uint32_t value, void *ctx);
    void *ctx;
};

inline CancelResult onFIFORestartReturned(State &state, uintptr_t thread, void *fifo,
                                          const Targets &t, Stats *stats = nullptr,
                                          const MMIOOps *mmioOps = nullptr) {
    if (!fifo || !t.valid()) return CancelResult::NotApplicable;

    Transaction snap {};
    // This stack frame belongs to the same thread and remains linked until
    // the outer restart_channel returns. No dereference of FIFO after restart.
    Transaction *matched = nullptr;
    lockState(state);
    for (Transaction *cur = state.head; cur; cur = cur->next) {
        if (cur->thread == thread && cur->reason6Armed && cur->selectedFifo == fifo) {
            snap = *cur;
            cur->reason6Armed = false; // single-shot per armed FIFO restart
            matched = cur;
            break;
        }
    }
    unlockState(state);

    if (!matched) return CancelResult::NotApplicable;
    if (snap.resetEntered) {
        if (stats) __atomic_fetch_add(&stats->normalResetObserved, 1, __ATOMIC_RELAXED);
        return CancelResult::NormalReset;
    }
    auto changed = [&]() {
        if (stats) __atomic_fetch_add(&stats->pruneSkipStateChanged, 1, __ATOMIC_RELAXED);
        return matched->result = CancelResult::StateChanged;
    };
    auto validState = [&]() {
        return t.owner == snap.owner && ownsEvent(snap.em, t) &&
            field<void *>(snap.owner, 0x1250) == snap.scheduler &&
            field<void *>(snap.scheduler, 0x10) == snap.owner &&
            field<void *>(snap.scheduler, 0) &&
            field<uintptr_t>(field<void *>(snap.scheduler, 0), 0x198) == t.schedGetActiveContexts &&
            field<uint64_t>(snap.owner, 0x1300) == snap.enabledMask &&
            field<void *>(snap.scheduler, 0xca0 + snap.reason6Engine * 8) == snap.reason6Streamer &&
            field<void *>(snap.reason6Streamer, 0x10) == snap.owner &&
            field<void *>(snap.reason6Streamer, 0x20) == snap.scheduler &&
            !(field<uint32_t>(snap.owner, 0xc78) & 1U) &&
            !(field<uint64_t>(snap.owner, 0x1190) & (UnsupportedMode | ForceWakeBypass)) &&
            snap.bar && field<volatile uint8_t *>(snap.owner, 0x1240) == snap.bar;
    };
    if (snap.reason6Engine >= MaxEngines || !validState()) return changed();
    if (!field<uint8_t>(snap.scheduler, 0xa88)) return CancelResult::NotApplicable;
    if (stats) __atomic_fetch_add(&stats->pruneSkipDetected, 1, __ATOMIC_RELAXED);
    auto *desc = field<const uint8_t *>(snap.reason6Streamer, 0x28);
    if (!desc || desc[0] != snap.reason6Engine) return changed();
    uint32_t resetCtlReg = 0;
    memcpy(&resetCtlReg, desc + 0x3d, sizeof(resetCtlReg));
    if (resetCtlReg != ResetRegisters[snap.reason6Engine] ||
        t.barSize < sizeof(uint32_t) || resetCtlReg > t.barSize - sizeof(uint32_t) ||
        (reinterpret_cast<uintptr_t>(snap.bar) & 3U)) return changed();

    // Cancel pending RING_RESET_CTL request under paired SafeForceWake(true/false, 7).
    using ForceWakeFn = void (*)(void *, bool, uint32_t);
    auto *reg = reinterpret_cast<volatile uint32_t *>(snap.bar + resetCtlReg);
    uint32_t lastVal = 0xFFFFFFFFU;
    bool ok = false;

    auto readReg = [&]() -> uint32_t {
        return mmioOps && mmioOps->read ? mmioOps->read(reg, mmioOps->ctx) : *reg;
    };
    auto writeReg = [&](uint32_t v) {
        if (mmioOps && mmioOps->write) mmioOps->write(reg, v, mmioOps->ctx);
        else *reg = v;
    };

    reinterpret_cast<ForceWakeFn>(t.safeForceWake)(snap.owner, true, 7U);
    if (!validState() || !field<uint8_t>(snap.scheduler, 0xa88)) {
        reinterpret_cast<ForceWakeFn>(t.safeForceWake)(snap.owner, false, 7U);
        return changed();
    }
    lastVal = readReg();
    const bool readable = lastVal != UINT32_MAX && !(lastVal & ResetCtlCatErrorBit);
    if (readable && (lastVal & ResetCtlRequestBit)) writeReg(ResetCtlClearMask);
    for (unsigned poll = 0; readable && poll < CancelPollLimit; ++poll) {
        lastVal = readReg();
        if (lastVal == 0xFFFFFFFFU || (lastVal & ResetCtlCatErrorBit) != 0) {
            ok = false;
            break;
        }
        if ((lastVal & ResetCtlRequestBit) == 0) {
            ok = true;
            break;
        }
    }
    reinterpret_cast<ForceWakeFn>(t.safeForceWake)(snap.owner, false, 7U);

    if (!ok) {
        if (stats) {
            __atomic_store_n(&stats->lastFailedReadback, lastVal, __ATOMIC_RELAXED);
            __atomic_fetch_add(&stats->pruneSkipCancelFailed, 1, __ATOMIC_RELAXED);
        }
        return matched->result = CancelResult::CancelFailed;
    }

    if (!validState() || !field<uint8_t>(snap.scheduler, 0xa88)) return changed();
    using ResumeFn = void (*)(void *);
    using NotifyFn = void (*)(void *, uint32_t);
    reinterpret_cast<ResumeFn>(t.schedResume)(snap.scheduler);
    if (field<uint64_t>(snap.reason6Streamer, 0x3c0) != 0)
        reinterpret_cast<NotifyFn>(t.schedNotify)(snap.scheduler, snap.reason6Engine);
    if (stats) __atomic_fetch_add(&stats->pruneSkipResumed, 1, __ATOMIC_RELAXED);
    return matched->result = CancelResult::Resumed;
}

// IOAF clears request[activeIndex] before retiring the selection. The outer
// restart hook still holds the recovery mutex, but IOAF has released +0x50.
// Give the event source the original stamp only after that boundary. Native
// signalHardwareError owns locking, priority coalescing and asynchronous dispatch.
inline void reportFailure(Transaction &txn, const Targets &t, uintptr_t signal, Stats &stats) {
    if (txn.result != CancelResult::CancelFailed && txn.result != CancelResult::StateChanged) return;
    txn.result = CancelResult::NotApplicable;
    void *em = txn.em;
    if (signal && t.owner == txn.owner && ownsEvent(em, t) &&
        field<void *>(txn.owner, 0x1250) == txn.scheduler &&
        field<void *>(em, 0x98) && field<void *>(em, 0x80) && field<void *>(em, 0x50) &&
        field<int32_t>(em, 0x30) > txn.stampIndex && txn.stampIndex >= 0 &&
        field<int32_t>(em, 0x30) <= MaxStampSlots &&
        field<int32_t>(em, 0x90) == field<int32_t>(em, 0x30) && !field<uint32_t>(em, 0x94)) {
        using Signal = void (*)(void *, int, int);
        // Timeout request used by IOAccelEventMachineFast2::finishEventUnlocked.
        reinterpret_cast<Signal>(signal)(em, 3, txn.stampIndex);
        __atomic_fetch_add(&stats.signalsIssued, 1, __ATOMIC_RELAXED);
    } else {
        __atomic_fetch_add(&stats.signalsDeclined, 1, __ATOMIC_RELAXED);
    }
}
}
#endif
