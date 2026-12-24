"""Exact-donor BEFORE/AFTER comparison for TGLResetAccounting::processGPUReset.

Compiles the real WhateverXe/kern_tgl_reset_accounting.hpp into a host shared
library and executes BOTH the unpatched native AppleIntelTGLGraphics
processGPUReset (0x3a396) AND TGLResetAccounting::processGPUReset inside the
full native Scheduler5 lifecycle (push -> dequeueExecList -> processGPUReset
-> csbProcessIdleToActive -> csbProcessActiveToIdle -> isContextIdle ->
csbProcessPreempted -> evalWorkQueues).
"""
import ctypes as C
import hashlib
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from native_macho import Image, address, get, put

ROOT = Path(__file__).resolve().parents[1]
DONOR = Path(sys.argv[1])
EXPECTED_SHA = "6c8ab6cce50b9529679ee4fdf5b1c37d091677d945076f41cb4b7f8196c51449"
donor_bytes = DONOR.read_bytes()
assert hashlib.sha256(donor_bytes).hexdigest() == EXPECTED_SHA

signal.alarm(60)

P, U, B, Q = C.c_void_p, C.c_uint32, C.c_bool, C.c_uint64
guard = C.c_uint64(0x1122334455667788)

def addr_get(addr, offset, kind="Q"):
    if kind == "Q":
        return C.c_uint64.from_address(addr + offset).value
    if kind == "I":
        return C.c_uint32.from_address(addr + offset).value
    if kind == "B":
        return C.c_uint8.from_address(addr + offset).value
    raise ValueError(kind)

def addr_put(addr, offset, value, kind="Q"):
    if kind == "Q":
        C.c_uint64.from_address(addr + offset).value = value & 0xffffffffffffffff
    elif kind == "I":
        C.c_uint32.from_address(addr + offset).value = value & 0xffffffff
    elif kind == "B":
        C.c_uint8.from_address(addr + offset).value = value & 0xff
    else:
        raise ValueError(kind)

def build_shim(tmpdir):
    src = Path(tmpdir) / "shim.cpp"
    lib = Path(tmpdir) / "libresetacct.dylib"
    src.write_text(r'''
#include <cstdint>
#include "kern_tgl_reset_accounting.hpp"
using namespace TGLResetAccounting;
extern "C" bool wex_known(const uint8_t *image, unsigned long size) {
    return known(image, size);
}
extern "C" bool wex_process_reset(void *streamer,
                                  uintptr_t beginReset,
                                  uintptr_t resetRing,
                                  uintptr_t resubmitStamp,
                                  uintptr_t updateTail,
                                  uintptr_t endReset,
                                  uintptr_t enableIRQ,
                                  uintptr_t submitEL,
                                  uintptr_t moveWait,
                                  uint32_t resetHead,
                                  uint64_t *statsOut) {
    Targets t {beginReset, resetRing, resubmitStamp, updateTail, endReset, enableIRQ, submitEL, moveWait};
    Stats s {};
    const bool ok = processGPUReset(streamer, t, resetHead, &s);
    if (statsOut) {
        statsOut[0] = s.calls;
        statsOut[1] = s.emptyW1;
        statsOut[2] = s.keptActiveRef;
        statsOut[3] = s.addedActiveRef;
        statsOut[4] = s.skippedUnevalDec;
        statsOut[5] = s.skippedEvalNoDec;
        statsOut[6] = s.replayedStamps;
        statsOut[7] = s.startAtW1Next;
        statsOut[8] = s.startFallbackRetired;
        statsOut[9] = s.dualBankSameCtx;
        statsOut[10] = s.dualBankDeferredOther;
        statsOut[11] = s.dualBankEmptyOtherFlip;
        statsOut[12] = s.dualBankFallback;
    }
    return ok;
}
''')
    subprocess.check_call([
        "clang++", "-std=c++17", "-shared", "-fPIC", "-O2",
        "-Wall", "-Wextra", "-Werror",
        "-I", str(ROOT / "WhateverXe"),
        str(src), "-o", str(lib)
    ])
    return C.CDLL(str(lib))

def os_add_atomic16(delta, ptr):
    cell = C.c_int16.from_address(ptr)
    old = cell.value
    cell.value = C.c_int16(old + delta).value
    return old

def os_add_atomic64(delta, ptr):
    cell = C.c_int64.from_address(ptr)
    old = cell.value
    cell.value = C.c_int64(old + delta).value
    return old

def os_cas64(old_val, new_val, ptr):
    cell = C.c_uint64.from_address(ptr)
    if cell.value == (old_val & 0xffffffffffffffff):
        cell.value = new_val & 0xffffffffffffffff
        return True
    return False

def safe_memset(dst, val, n):
    assert 0 <= n <= 0x10000
    C.memset(dst, val, n)
    return dst

events = []
stamp_log = []
clock_ns = [1000000]

def get_uptime():
    clock_ns[0] += 1000
    return clock_ns[0]

def write_dword(ring, word):
    mapped = addr_get(ring, 0x80)
    cpu = addr_get(mapped, 0x38)
    tail = addr_get(ring, 0x64, "I")
    C.memmove(cpu + tail, C.byref(U(word)), 4)
    addr_put(ring, 0x64, tail + 4, "I")
    addr_put(ring, 0x88, addr_get(ring, 0x88, "I") - 4, "I")

def submit_exec_cb(s, reason):
    events.append(("submitExecList", reason, addr_get(s, 0x50, "I")))
    addr_put(s, 0x1c3c, 0, "B")

def emit_cb(r, stamp, flag):
    stamp_log.append(stamp)
    tail = addr_get(r, 0x64, "I")
    mapped = addr_get(r, 0x80)
    cpu = addr_get(mapped, 0x38)
    C.memmove(cpu + tail, C.byref(U(stamp)), 4)
    addr_put(r, 0x64, tail + 4, "I")
    addr_put(r, 0x88, addr_get(r, 0x88, "I") - 4, "I")

im = Image(DONOR)
im.link(bindings={
    "___stack_chk_guard": C.addressof(guard),
    "_OSAddAtomic16": im.callback(C.c_int16, (C.c_int16, P), os_add_atomic16),
    "_OSAddAtomic64": im.callback(C.c_int64, (C.c_int64, P), os_add_atomic64),
    "_OSCompareAndSwap64": im.callback(B, (Q, Q, P), os_cas64),
    "_memset": im.callback(P, (P, C.c_int, C.c_size_t), safe_memset),
    "_mach_absolute_time": im.callback(Q, (), get_uptime),
    "_snprintf": im.callback(C.c_int, (P, C.c_size_t, P), lambda *_: 0),
    "_panic": im.callback(None, (C.c_char_p,), lambda msg: (_ for _ in ()).throw(RuntimeError(f"native panic: {msg}"))),
    "__ZN16IOSimpleReporter14incrementValueEyx": im.callback(None, (P, Q, C.c_int64), lambda *_: None),
})
put(im.mem, im.symbols["_graphicsTracePointEnable"], 0, "I")

cb_begin = im.callback(None, (P,), lambda c: events.append(("beginReset", c)))
cb_end = im.callback(None, (P,), lambda c: events.append(("endReset", c)))
cb_tail = im.callback(None, (P, U), lambda c, t: events.append(("updateRingTail", c, t)))
cb_irq = im.callback(None, (P, U), lambda s, idx: events.append(("enableStampIRQ", idx)))
cb_submit = im.callback(None, (P, U), submit_exec_cb)
cb_emit = im.callback(None, (P, U, U), emit_cb)

im.override("__ZN17IGHardwareContext10beginResetEv", cb_begin)
im.override("__ZN17IGHardwareContext8endResetEv", cb_end)
im.override("__ZN17IGHardwareContext14updateRingTailEj", cb_tail)
im.override("__ZN12IGScheduler56notifyE10IGHwCsType", im.callback(None, (P, U), lambda *_: None))
im.override("__ZN12IGScheduler518notifyAsyncEnginesEi", im.callback(None, (P, U), lambda *_: None))
im.override("__ZN12IGScheduler515updateIdleStateE10IGHwCsTypej",
            im.callback(None, (P, U, U), lambda s, e, st: events.append(("updateIdleState", e, st))))
im.override("__ZN26IGHardwareCommandStreamer520enableStampInterruptEi", cb_irq)
im.override("__ZN26IGHardwareCommandStreamer514submitExecListEj", cb_submit)
im.override("__ZN18IGHwCsStatsTracker32updateWithContextUtilizationDataEP17IGHardwareContext",
            im.callback(None, (P, P), lambda *_: None))
im.override("__ZN20IGHardwareRingBuffer10writeDWordEj", im.callback(None, (P, U), write_dword))

fn_push = im.function("__ZN12IGScheduler54pushEP17IGHardwareContextjjbb", B, P, P, U, U, B, B)
fn_dequeue = im.function("__ZN26IGHardwareCommandStreamer515dequeueExecListEj", None, P, U)
fn_process_reset = im.function("__ZN26IGHardwareCommandStreamer515processGPUResetEv", None, P)
fn_idle_to_active = im.function("__ZN26IGHardwareCommandStreamer522csbProcessIdleToActiveEPK28SGfxContextStatusBufferEntry", None, P, P)
fn_active_to_idle = im.function("__ZN26IGHardwareCommandStreamer522csbProcessActiveToIdleEPK28SGfxContextStatusBufferEntry", None, P, P)
fn_preempted = im.function("__ZN26IGHardwareCommandStreamer519csbProcessPreemptedEPK28SGfxContextStatusBufferEntry", None, P, P)
fn_is_idle = im.function("__ZNK12IGScheduler513isContextIdleEPK17IGHardwareContext", B, P, P)

class Rig:
    def __init__(self, render=False, engine=2):
        self.render = render
        self.engine = engine
        self.owner = C.create_string_buffer(0x2000)
        self.scheduler = C.create_string_buffer(0xd00)
        self.streamer = C.create_string_buffer(0x1c80)
        self.svt = C.create_string_buffer(0x200)
        self.desc = C.create_string_buffer(0x80)
        self.mmio = C.create_string_buffer(0x1000)
        self.hwsp = C.create_string_buffer(0x200)
        self.stats = C.create_string_buffer(0x100)
        self.task = C.create_string_buffer(0x300)
        self.stamp_map = C.create_string_buffer(0x100)
        self.stamps = C.create_string_buffer(64 * 64)
        self.em = C.create_string_buffer(0x100)
        self.em_vt = C.create_string_buffer(0x200)
        self.owner_status = C.create_string_buffer(0x100)
        self.keep = []
        put(self.owner, 0x1190, (5 << 23), "I")
        put(self.owner, 0x1240, address(self.mmio))
        put(self.owner, 0x1250, address(self.scheduler))
        put(self.owner, 0x1300, 1 << engine)
        put(self.owner, 0x380, address(self.em))
        put(self.owner, 0x388, address(self.owner_status))
        put(self.owner, 0x150, address(self.task))
        put(self.task, 0x288, address(self.stamp_map))
        put(self.stamp_map, 0x38, address(self.stamps))
        put(self.em, 0, address(self.em_vt))
        put(self.em, 0x10, address(self.owner))
        put(self.em_vt, 0x190, im.callback(B, (P, P), lambda *_: True))
        put(self.scheduler, 0x10, address(self.owner))
        put(self.scheduler, 0xca0 + 8 * engine, address(self.streamer))
        if render:
            for g in range(4):
                put(self.scheduler, 0x5c8 + g * 0x180, 4 - g, "I")
                put(self.scheduler, 0x5cc + g * 0x180, 4 - g, "I")
        put(self.streamer, 0, address(self.svt))
        put(self.streamer, 0x10, address(self.owner))
        put(self.streamer, 0x20, address(self.scheduler))
        put(self.streamer, 0x28, address(self.desc))
        put(self.streamer, 0x68, address(self.hwsp))
        put(self.streamer, 0x70, address(self.stats))
        put(self.streamer, 0x1c18, address(self.em))
        put(self.streamer, 0x1c20, 1, "B")
        put(self.streamer, 0x1c3c, 1, "B")
        put(self.desc, 0, engine, "B")
        put(self.desc, 0x25, 0x200, "I")
        cls = "32IGHardwareRenderCommandStreamer5" if render else "26IGHardwareCommandStreamer5"
        put(self.svt, 0x118, im.ptr(f"__ZN{cls}14evalWorkQueuesEPjjPKb"))
        put(self.svt, 0x120, im.ptr("__ZN26IGHardwareCommandStreamer520prepareForQueuesEvalEv"))
        put(self.svt, 0x128, im.ptr("__ZNK26IGHardwareCommandStreamer519isPreemptionAllowedEv"))
        put(self.svt, 0x130, im.callback(None, (P,), lambda *_: None))
        put(self.svt, 0x140, im.callback(None, (P,), lambda *_: None))

    def make_context(self, idx, ctx_id, priority=0):
        qbuf = C.create_string_buffer(0x4080)
        ctx = C.create_string_buffer(0x200)
        cvt = C.create_string_buffer(0x100)
        ch = C.create_string_buffer(0x200)
        ring = C.create_string_buffer(0x200)
        rvt = C.create_string_buffer(0x200)
        mapped = C.create_string_buffer(0x100)
        cpu = C.create_string_buffer(4096)
        put(self.scheduler, 0xaa0 + 8 * idx, address(qbuf))
        put(self.streamer, 0x280 + 4 * idx, 1, "I")
        put(self.streamer, 0x240, get(self.streamer, 0x240, "Q") | (1 << idx), "Q")
        if self.render:
            pb = address(self.scheduler) + 0x480 + priority * 0x180
            addr_put(pb, 0, addr_get(pb, 0, "Q") | (1 << idx), "Q")
            addr_put(pb, 0x40 + 4 * idx, 1, "I")
        eq_cb = im.callback(B, (P, P), lambda a, b: a == b)
        put(cvt, 0x40, eq_cb)
        put(ctx, 0, address(cvt))
        put(ctx, 0xb8, address(ch))
        put(ctx, 0x6c, self.engine, "B")
        put(ctx, 0x78, priority, "B")
        put(ctx, 0x7c, ctx_id, "I")
        put(ch, 0x130, address(ring))
        put(ch, 0x20, idx, "I")
        put(ring, 0, address(rvt))
        put(ring, 0x10, address(self.owner))
        put(ring, 0x18, address(self.owner_status))
        put(ring, 0x20, address(ctx))
        put(ring, 0x38, idx, "I")
        put(ring, 0x40, self.engine, "B")
        put(ring, 0x80, address(mapped))
        put(mapped, 0x38, address(cpu))
        put(ring, 0x8c, 4096, "I")
        put(ring, 0x90, 4095, "I")
        put(ring, 0x88, 4088, "I")
        put(rvt, 0x140, cb_emit)
        put(rvt, 0x148, im.ptr("__ZN24IGHardwareRingBufferMain13getStampSpaceEv"))
        put(rvt, 0x150, im.base + 0x8507c)
        self.keep.extend([qbuf, ctx, cvt, ch, ring, rvt, mapped, cpu, eq_cb])
        return dict(idx=idx, ctx_id=ctx_id, ctx=ctx, ch=ch, ring=ring, queue=qbuf)

    def push(self, c, stamp, first=True):
        put(c["ring"], 0x44, stamp, "I")
        assert fn_push(address(self.scheduler), address(c["ctx"]), 0, 0, first, False)

    def dequeue(self):
        fn_dequeue(address(self.streamer), 0)

    def i2a(self):
        fn_idle_to_active(address(self.streamer), address(C.create_string_buffer(8)))

    def a2i(self, ctx_id):
        e = C.create_string_buffer(8)
        put(e, 0, 0x10, "I")
        put(e, 4, ctx_id << 5, "I")
        fn_active_to_idle(address(self.streamer), address(e))

    def preempt_complete(self, ctx_id):
        e = C.create_string_buffer(8)
        put(e, 0, 0x10, "I")
        put(e, 4, ctx_id << 5, "I")
        fn_preempted(address(self.streamer), address(e))

    def counts(self, c):
        return dict(
            q60=C.c_int16.from_address(address(c["ctx"]) + 0x60).value,
            q62=C.c_int16.from_address(address(c["ctx"]) + 0x62).value,
            q64=C.c_int16.from_address(address(c["ctx"]) + 0x64).value,
            retired=get(c["queue"], 0x4000, "Q"),
            evaluated=get(c["queue"], 0x4040, "Q"),
            pushed=get(c["queue"], 0x4048, "Q"),
            idle=bool(fn_is_idle(address(self.scheduler), address(c["ctx"]))),
        )

def main():
    with tempfile.TemporaryDirectory() as tmp:
        shim = build_shim(tmp)
        shim.wex_known.argtypes = [C.c_char_p, C.c_ulong]
        shim.wex_known.restype = C.c_bool
        shim.wex_process_reset.argtypes = [P, Q, Q, Q, Q, Q, Q, Q, Q, U, P]
        shim.wex_process_reset.restype = C.c_bool

        # 1. Exact donor fingerprint admission & single-byte mutation rejection
        assert shim.wex_known(donor_bytes, len(donor_bytes))
        mut_buf = bytearray(donor_bytes)
        for off in (0x3a3af, 0x3a4d3, 0x3910a, 0x3b9d2, 0x3ba2b, 0x3ba58, 0x3bbf5, 0x3d2c6, 0x3ca44, 0x3c283, 0x38d28,
                    0x3c444, 0x3c4a0, 0x3c5af, 0x3c362, 0x3b8f1, 0x3c09d, 0x3a695):
            mut_buf[off] ^= 0xff
            assert not shim.wex_known(bytes(mut_buf), len(mut_buf)), f"mutation not rejected at {hex(off)}"
            mut_buf[off] ^= 0xff

        targets = [
            im.ptr("__ZN17IGHardwareContext10beginResetEv"),
            im.ptr("__ZN20IGHardwareRingBuffer9resetRingEv"),
            im.ptr("__ZN20IGHardwareRingBuffer19resubmitStampToRingEjPj"),
            im.ptr("__ZN17IGHardwareContext14updateRingTailEj"),
            im.ptr("__ZN17IGHardwareContext8endResetEv"),
            im.ptr("__ZN26IGHardwareCommandStreamer520enableStampInterruptEi"),
            im.ptr("__ZN26IGHardwareCommandStreamer514submitExecListEj"),
            im.ptr("__ZN26IGHardwareCommandStreamer519moveItemToWaitQueueEP15IGHwCsWorkItem5ibb"),
        ]
        # Note: pass our mocked callback addresses where native code calls them.
        # For leaves overridden by im.override, im.ptr still points to the patched native trampoline.
        def run_reset(streamer, use_candidate, stats_arr=None):
            if use_candidate:
                ok = shim.wex_process_reset(streamer, *targets, 11, stats_arr)
                assert ok
            else:
                fn_process_reset(streamer)

        # 2. Defect A BEFORE vs AFTER (single reset + updateIdleState(8) + isContextIdle + Preempted)
        for use_cand in (False, True):
            rig = Rig(render=False, engine=2)
            c = rig.make_context(32, 77)
            rig.push(c, 54813, first=True)
            rig.dequeue()
            rig.i2a()
            events.clear(); stamp_log.clear()
            run_reset(address(rig.streamer), use_cand)
            assert rig.counts(c)["q62"] == (1 if use_cand else 2)
            rig.i2a()
            events.clear()
            rig.a2i(77)
            got_idle8 = ("updateIdleState", 2, 8) in events
            st = rig.counts(c)
            if use_cand:
                assert st["q62"] == 0 and st["idle"] is True and got_idle8
                assert get(rig.streamer, 0x1c04, "I") == 11 and get(rig.hwsp, 0xbc, "I") == 11
            else:
                assert st["q62"] == 1 and st["idle"] is False and not got_idle8

            # NewQueueComplete retirement check
            rig2 = Rig(render=False, engine=2)
            c2 = rig2.make_context(32, 78)
            rig2.push(c2, 55000, first=True)
            rig2.dequeue()
            rig2.i2a()
            run_reset(address(rig2.streamer), use_cand)
            rig2.i2a()
            rig2.preempt_complete(78)
            st2 = rig2.counts(c2)
            if use_cand:
                assert st2["q62"] == 0 and st2["retired"] == 1 and st2["idle"] is True
            else:
                assert st2["q62"] == 1 and st2["retired"] == 0 and st2["idle"] is False

        # 3. Defect B BEFORE vs AFTER on BOTH base and render evalWorkQueues
        for render in (False, True):
            eng = 0 if render else 2
            idx = 1 if render else 32
            for use_cand in (False, True):
                rig = Rig(render=render, engine=eng)
                c = rig.make_context(idx, 90)
                rig.push(c, 100, first=True)
                rig.dequeue()
                rig.i2a()
                rig.push(c, 100, first=False)
                rig.push(c, 100, first=False)
                stats = (Q * 13)()
                run_reset(address(rig.streamer), use_cand, stats)
                rig.i2a()
                rig.a2i(90)
                rig.dequeue()
                st = rig.counts(c)
                if use_cand:
                    assert st["q60"] == 0 and st["q62"] == 0 and st["idle"] is True, (render, st)
                    assert stats[4] == 2 # skippedUnevalDec == 2
                else:
                    assert st["q60"] == 2 and st["q62"] == 1 and st["idle"] is False, (render, st)

        # 4. Defect C BEFORE vs AFTER (monotonic stamps + mixed other-bank case)
        for use_cand in (False, True):
            rig = Rig(render=False, engine=2)
            c = rig.make_context(32, 92)
            rig.push(c, 100, first=True)
            rig.push(c, 101, first=True)
            rig.dequeue()
            rig.i2a()
            rig.push(c, 102, first=True)
            stamp_log.clear()
            run_reset(address(rig.streamer), use_cand)
            if use_cand:
                assert stamp_log == [101, 102], stamp_log
            else:
                assert stamp_log == [101, 100, 101, 102], stamp_log

            # Mixed other-bank slot 2 in [w1->+0x10..0x4040) MUST still be replayed!
            rig2 = Rig(render=False, engine=2)
            c2 = rig2.make_context(32, 93)
            rig2.push(c2, 100, first=True)
            rig2.push(c2, 101, first=True)
            rig2.dequeue()
            rig2.i2a()
            rig2.push(c2, 102, first=True)
            put(c2["queue"], 0x4040, 3, "Q")
            rig2.push(c2, 103, first=True)
            stamp_log.clear()
            run_reset(address(rig2.streamer), use_cand)
            if use_cand:
                assert stamp_log == [101, 102, 103], stamp_log
            else:
                assert stamp_log == [101, 100, 101, 102, 103], stamp_log

        # 5. Candidate: 2-context bank [ctxA, ctxB], back-to-back reset, wrap 510->1, empty w1
        rig4 = Rig(render=False, engine=2)
        put(rig4.owner, 0x1194, 0x80, "B")
        cA = rig4.make_context(32, 80)
        cB = rig4.make_context(33, 81)
        rig4.push(cA, 57000, first=True)
        rig4.dequeue()
        rig4.i2a()
        rig4.push(cB, 58000, first=True)
        rig4.dequeue()
        put(cA["ctx"], 0x62, 1, "h")
        rig4.i2a()
        b4 = get(rig4.streamer, 0x50, "I")
        w0_id = addr_get(addr_get(get(rig4.streamer, 0x30 + b4 * 16, "Q"), 0), 0x7c, "I")
        run_reset(address(rig4.streamer), True)
        rig4.i2a()
        rig4.a2i(w0_id)
        assert rig4.counts(cA)["q62"] == 0 and rig4.counts(cB)["q62"] == 0

        # Empty w1 returns true and preserves native no-op
        rig_e = Rig(render=False, engine=2)
        stats_e = (Q * 13)()
        events.clear()
        run_reset(address(rig_e.streamer), True, stats_e)
        assert stats_e[1] == 1 and events == []

        # Back-to-back reset on same bank is idempotent
        rig_r = Rig(render=False, engine=2)
        cr = rig_r.make_context(32, 99)
        rig_r.push(cr, 700, first=True)
        rig_r.dequeue()
        rig_r.i2a()
        rig_r.push(cr, 700, first=False)
        stats_r = (Q * 13)()
        run_reset(address(rig_r.streamer), True, stats_r)
        assert rig_r.counts(cr)["q62"] == 1 and rig_r.counts(cr)["q60"] == 0
        assert stats_r[2] == 1 and stats_r[4] == 1
        # Restore active bank to slot holding w1 and reset again
        b_r = get(rig_r.streamer, 0x50, "I")
        if get(rig_r.streamer, 0x30 + b_r * 16, "Q") == 0:
            put(rig_r.streamer, 0x50, 1 - b_r, "I")
        stats_r2 = (Q * 13)()
        run_reset(address(rig_r.streamer), True, stats_r2)
        assert rig_r.counts(cr)["q62"] == 1 and rig_r.counts(cr)["q60"] == 0
        assert stats_r2[2] == 1 and stats_r2[4] == 0

        # Wrap 510 -> 1
        rig_w = Rig(render=False, engine=2)
        cw = rig_w.make_context(32, 95)
        put(cw["queue"], 0x4000, 510, "Q")
        put(cw["queue"], 0x4040, 510, "Q")
        put(cw["queue"], 0x4048, 510, "Q")
        rig_w.push(cw, 900, first=True)
        rig_w.push(cw, 901, first=True)
        rig_w.dequeue()
        rig_w.i2a()
        rig_w.push(cw, 902, first=True)
        stamp_log.clear()
        run_reset(address(rig_w.streamer), True)
        assert stamp_log == [901, 902], stamp_log

        # 6. Defect D1a BEFORE vs AFTER (active=[w1(ctxA), 0], other=[w1(ctxA), w3(ctxB)], 1c3c=0)
        for use_cand in (False, True):
            rig = Rig(render=False, engine=2)
            put(rig.owner, 0x1194, 0x80, "B")
            cA = rig.make_context(32, 101)
            cB = rig.make_context(33, 102)
            rig.push(cA, 1000, first=True)
            rig.dequeue()
            rig.i2a()
            w1 = get(rig.streamer, 0x30 + get(rig.streamer, 0x50, "I") * 16, "Q")
            rig.push(cB, 1001, first=True)
            rig.dequeue()  # puts [w1(ctxA), w3(ctxB)] in other bank, sets 1c3c=0 via submitExecList
            w3 = get(rig.streamer, 0x38 + (1 - get(rig.streamer, 0x50, "I")) * 16, "Q")
            assert get(rig.streamer, 0x1c3c, "B") == 0
            assert addr_get(w1, 0) == address(cA["ctx"]) and addr_get(w3, 0) == address(cB["ctx"])
            stats_d = (Q * 13)()
            run_reset(address(rig.streamer), use_cand, stats_d)
            rig.i2a()
            rig.a2i(101)
            if use_cand:
                # Native ActiveToIdle(101) moves slot 1 (ctxB) into waitQueue for re-admission.
                rig.dequeue()
                rig.i2a()
                rig.a2i(102)
                stA, stB = rig.counts(cA), rig.counts(cB)
                assert stats_d[9] == 1  # dualBankSameCtx
                assert stA["q62"] == 0 and stA["q64"] == 0 and stA["idle"] is True, stA
                assert stB["q62"] == 0 and stB["q64"] == 0 and stB["idle"] is True, stB
            else:
                stA = rig.counts(cA)
                assert stA["q62"] == 2 and stA["idle"] is False, stA

        # 7. Defect D2 dual: defer other_bank=[w3(ctxB), w4(ctxC)] via real native moveItemToWaitQueue
        rig_d2 = Rig(render=True, engine=0)
        put(rig_d2.owner, 0x1194, 0x80, "B")
        cA = rig_d2.make_context(1, 201, priority=0)
        cB = rig_d2.make_context(2, 202, priority=1)
        cC = rig_d2.make_context(3, 203, priority=1)
        rig_d2.push(cA, 2000, first=True)
        rig_d2.dequeue()
        rig_d2.i2a()
        rig_d2.push(cB, 2001, first=True)
        rig_d2.push(cC, 2002, first=True)
        ab = get(rig_d2.streamer, 0x50, "I")
        ob = 1 - ab
        wB = address(cB["queue"])
        wC = address(cC["queue"])
        addr_put(wB, 0x10, 1, "Q"); addr_put(wC, 0x10, 1, "Q")
        put(cB["queue"], 0x4040, 1, "Q"); put(cC["queue"], 0x4040, 1, "Q")
        put(cB["ctx"], 0x60, 0, "h"); put(cC["ctx"], 0x60, 0, "h")
        put(cB["ctx"], 0x62, 1, "h"); put(cC["ctx"], 0x62, 1, "h")
        put(rig_d2.streamer, 0x30 + ob * 16, wB, "Q")
        put(rig_d2.streamer, 0x38 + ob * 16, wC, "Q")
        put(rig_d2.streamer, 0x1c3c, 0, "B")
        stats_d2 = (Q * 13)()
        run_reset(address(rig_d2.streamer), True, stats_d2)
        assert stats_d2[10] == 1  # dualBankDeferredOther
        assert get(rig_d2.streamer, 0x3c0, "Q") == ((1 << 2) | (1 << 3))
        assert rig_d2.counts(cB)["q64"] == 1 and rig_d2.counts(cC)["q64"] == 1
        assert rig_d2.counts(cB)["q62"] == 0 and rig_d2.counts(cC)["q62"] == 0
        # Complete cA and confirm next native dequeueExecList() re-admits both w3 and w4
        rig_d2.i2a()
        rig_d2.a2i(201)
        assert rig_d2.counts(cA)["idle"] is True
        rig_d2.dequeue()
        assert get(rig_d2.streamer, 0x3c0, "Q") == 0
        assert rig_d2.counts(cB)["q64"] == 0 and rig_d2.counts(cB)["q62"] == 1
        assert rig_d2.counts(cC)["q64"] == 0 and rig_d2.counts(cC)["q62"] == 1

        # 8. Defect D2 collision guard: occupied slot 0 refuses defer without overwriting waitQueue
        rig_col = Rig(render=True, engine=0)
        put(rig_col.owner, 0x1194, 0x80, "B")
        cA = rig_col.make_context(1, 211, priority=0)
        cB = rig_col.make_context(2, 212, priority=1)
        cC = rig_col.make_context(3, 213, priority=1)
        rig_col.push(cA, 3000, first=True)
        rig_col.dequeue()
        rig_col.i2a()
        rig_col.push(cB, 3001, first=True)
        rig_col.push(cC, 3002, first=True)
        ab_c = get(rig_col.streamer, 0x50, "I")
        ob_c = 1 - ab_c
        put(rig_col.streamer, 0x30 + ob_c * 16, address(cB["queue"]), "Q")
        put(rig_col.streamer, 0x38 + ob_c * 16, address(cC["queue"]), "Q")
        sentinel = C.create_string_buffer(32)
        put(rig_col.streamer, 0x1400 + 2 * 0x20, address(sentinel))
        put(rig_col.streamer, 0x1c3c, 0, "B")
        stats_col = (Q * 13)()
        before = bytes(rig_col.streamer)
        assert not shim.wex_process_reset(address(rig_col.streamer), *targets, 11, stats_col)
        assert bytes(rig_col.streamer) == before
        assert stats_col[12] == 1  # dualBankFallback
        assert get(rig_col.streamer, 0x1400 + 2 * 0x20, "Q") == address(sentinel)

    print("PASS: tgl_reset_accounting_native (unpatched defects reproduced; candidate fixes A/B/C/D + collision + wrap + idempotency + 2-ctx + empty-w1 + mutation guards all verified)")

if __name__ == "__main__":
    main()
