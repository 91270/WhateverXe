"""Exact-donor native replay for TGLReason4 classifier and safe R4-A WaitReadyKick.

Compiles WhateverXe/kern_tgl_reason4.hpp into a host shared library and executes
real native AppleIntelTGLGraphics eventTimeout (0x15f22), moveItemToWaitQueue (0x3c444),
dequeueExecList, csbProcessIdleToActive, csbProcessActiveToIdle, and isContextIdle.

Explicitly verifies:
  1. Exact donor fingerprint admission & single-byte mutation rejection on all 9 witnesses.
  2. R4-A (WaitReadyKick): native eventTimeout returns NULL, onEmptyTimeout kicks
     schedNotify -> real native dequeueExecList drains waiter to idle=True.
  3. R4-B1 (CrossEngineProducerActive): classified accurately, kicksIssued == 0,
     native NULL return is preserved (NO cross-engine FIFO pivot).
  4. R4-B2 (WaitCycle), R4-B3 (OrphanedProducer), R4-C (WorkQueueStalled), EmptyIdle.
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
    if kind == "Q": return C.c_uint64.from_address(addr + offset).value
    if kind == "I": return C.c_uint32.from_address(addr + offset).value
    if kind == "B": return C.c_uint8.from_address(addr + offset).value
    raise ValueError(kind)

def addr_put(addr, offset, value, kind="Q"):
    if kind == "Q": C.c_uint64.from_address(addr + offset).value = value & 0xffffffffffffffff
    elif kind == "I": C.c_uint32.from_address(addr + offset).value = value & 0xffffffff
    elif kind == "B": C.c_uint8.from_address(addr + offset).value = value & 0xff
    else: raise ValueError(kind)

def build_shim(tmpdir):
    src = Path(tmpdir) / "shim.cpp"
    lib = Path(tmpdir) / "libreason4.dylib"
    src.write_text(r'''
#include <cstdint>
#include "kern_tgl_reason4.hpp"
using namespace TGLReason4;
extern "C" bool wex_r4_known(const uint8_t *image, unsigned long size) {
    return known(image, size);
}
extern "C" unsigned wex_r4_on_empty_timeout(void *em,
                                            int stampIndex,
                                            uintptr_t schedNotify,
                                            uintptr_t schedGetActiveContexts,
                                            uint64_t *statsOut) {
    Targets t {schedNotify, schedGetActiveContexts};
    Stats s {};
    const Kind k = onEmptyTimeout(em, stampIndex, t, &s);
    if (statsOut) {
        statsOut[0] = s.totalEmptyTimeouts;
        for (int i = 0; i < 7; ++i) statsOut[1 + i] = s.counts[i];
        statsOut[8] = s.kicksIssued;
        statsOut[9] = s.kicksSkippedPaused;
    }
    return static_cast<unsigned>(k);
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
clock_ns = [10000000]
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

def emit_cb(r, stamp, flag):
    tail = addr_get(r, 0x64, "I")
    mapped = addr_get(r, 0x80)
    cpu = addr_get(mapped, 0x38)
    C.memmove(cpu + tail, C.byref(U(stamp)), 4)
    addr_put(r, 0x64, tail + 4, "I")
    addr_put(r, 0x88, addr_get(r, 0x88, "I") - 4, "I")

notify_hook = [None]
def sched_notify_cb(sched, eng):
    events.append(("schedNotify", eng))
    if notify_hook[0]:
        notify_hook[0](sched, eng)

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
    "_kernel_debug": im.callback(None, (U, Q, Q, Q, Q), lambda *_: None),
    "__ZN16IOSimpleReporter14incrementValueEyx": im.callback(None, (P, Q, C.c_int64), lambda *_: None),
})
put(im.mem, im.symbols["_graphicsTracePointEnable"], 0, "I")

cb_keep = []
def keep_cb(restype, argtypes, fn):
    cb = im.callback(restype, argtypes, fn)
    cb_keep.append(cb)
    return cb

cb_emit = keep_cb(None, (P, U, U), emit_cb)
cb_notify = keep_cb(None, (P, U), sched_notify_cb)
im.override("__ZN17IGHardwareContext14updateRingTailEj",
            keep_cb(None, (P, U), lambda c, t: events.append(("updateRingTail", c, t))))
im.override("__ZN12IGScheduler56notifyE10IGHwCsType", cb_notify)
im.override("__ZN12IGScheduler518notifyAsyncEnginesEi", keep_cb(None, (P, U), lambda *_: None))
im.override("__ZN12IGScheduler515updateIdleStateE10IGHwCsTypej",
            keep_cb(None, (P, U, U), lambda s, e, st: events.append(("updateIdleState", e, st))))
im.override("__ZN26IGHardwareCommandStreamer520enableStampInterruptEi",
            keep_cb(None, (P, U), lambda s, i: events.append(("enableStampIRQ", i))))
im.override("__ZN26IGHardwareCommandStreamer514submitExecListEj",
            keep_cb(None, (P, U), lambda s, r: (events.append(("submitExecList", r)), addr_put(s, 0x1c3c, 0, "B"))))
im.override("__ZN18IGHwCsStatsTracker32updateWithContextUtilizationDataEP17IGHardwareContext",
            keep_cb(None, (P, P), lambda *_: None))
im.override("__ZN20IGHardwareRingBuffer10writeDWordEj", keep_cb(None, (P, U), write_dword))
im.override("__ZN11IGScheduler19haltCommandStreamerE10IGHwCsType",
            keep_cb(None, (P, U), lambda s, e: events.append(("haltCS", e))))
im.override("__ZN11IGScheduler21resumeCommandStreamerE10IGHwCsType",
            keep_cb(None, (P, U), lambda s, e: events.append(("resumeCS", e))))
im.override("__ZN16IntelAccelerator15encodeDebugInfoE15IGTimeoutReason",
            keep_cb(None, (P, U), lambda o, r: events.append(("encodeDebugInfo", r))))

fn_push = im.function("__ZN12IGScheduler54pushEP17IGHardwareContextjjbb", B, P, P, U, U, B, B)
fn_dequeue = im.function("__ZN26IGHardwareCommandStreamer515dequeueExecListEj", None, P, U)
fn_i2a = im.function("__ZN26IGHardwareCommandStreamer522csbProcessIdleToActiveEPK28SGfxContextStatusBufferEntry", None, P, P)
fn_a2i = im.function("__ZN26IGHardwareCommandStreamer522csbProcessActiveToIdleEPK28SGfxContextStatusBufferEntry", None, P, P)
fn_is_idle = im.function("__ZNK12IGScheduler513isContextIdleEPK17IGHardwareContext", B, P, P)
fn_move_wait = im.function("__ZN26IGHardwareCommandStreamer519moveItemToWaitQueueEP15IGHwCsWorkItem5ibb", None, P, P, U, B, B)
fn_event_timeout = im.function("__ZN19IGAccelEventMachine12eventTimeoutEi", P, P, U)
fn_pause = im.function("__ZN12IGScheduler55pauseEv", None, P)
fn_resume = im.function("__ZN12IGScheduler56resumeEv", None, P)

class Rig:
    def __init__(self, engines=(2, 0)):
        self.owner = C.create_string_buffer(0x2000)
        self.mmio = C.create_string_buffer(0x1000)
        self.scheduler = C.create_string_buffer(0xd00)
        self.sched_vt = C.create_string_buffer(0x200)
        self.streamers = {}
        self.task = C.create_string_buffer(0x300)
        self.stamp_map = C.create_string_buffer(0x100)
        self.stamps = C.create_string_buffer(64 * 64)
        self.em = C.create_string_buffer(0x100)
        self.em_vt = C.create_string_buffer(0x200)
        self.owner_status = C.create_string_buffer(0x100)
        self.keep = []
        put(self.owner, 0x1190, (5 << 23), "I")
        put(self.owner, 0x1194, 0x80, "B")
        put(self.owner, 0x11a0, 0x7fffffff, "I")
        put(self.owner, 0x11a4, -1, "i")
        put(self.owner, 0x1240, address(self.mmio))
        put(self.owner, 0x1250, address(self.scheduler))
        put(self.owner, 0x380, address(self.em))
        put(self.owner, 0x388, address(self.owner_status))
        put(self.owner, 0x150, address(self.task))
        put(self.task, 0x288, address(self.stamp_map))
        put(self.stamp_map, 0x38, address(self.stamps))
        put(self.em, 0, address(self.em_vt))
        put(self.em, 0x10, address(self.owner))
        put(self.em_vt, 0x190, keep_cb(B, (P, P), lambda *_: True))
        put(self.scheduler, 0, address(self.sched_vt))
        put(self.scheduler, 0x10, address(self.owner))
        put(self.sched_vt, 0x150, keep_cb(B, (P, U), lambda *_: False))
        put(self.sched_vt, 0x178, im.ptr("__ZN12IGScheduler55pauseEv"))
        put(self.sched_vt, 0x180, im.ptr("__ZN12IGScheduler56resumeEv"))
        put(self.sched_vt, 0x198, im.ptr("__ZN12IGScheduler517getActiveContextsE10IGHwCsTypePP17IGHardwareContextPyS3_"))
        mask = 0
        for e in engines:
            mask |= (1 << e)
            st = C.create_string_buffer(0x1c80)
            svt = C.create_string_buffer(0x200)
            desc = C.create_string_buffer(0x80)
            hwsp = C.create_string_buffer(0x200)
            stats = C.create_string_buffer(0x100)
            put(self.scheduler, 0xca0 + 8 * e, address(st))
            put(st, 0, address(svt))
            put(st, 0x10, address(self.owner))
            put(st, 0x20, address(self.scheduler))
            put(st, 0x28, address(desc))
            put(st, 0x68, address(hwsp))
            put(st, 0x70, address(stats))
            put(st, 0x1c18, address(self.em))
            put(st, 0x1c20, 1, "B")
            put(st, 0x1c3c, 1, "B")
            put(desc, 0, e, "B")
            put(desc, 0x25, 0x200, "I")
            cls = "32IGHardwareRenderCommandStreamer5" if e == 0 else "26IGHardwareCommandStreamer5"
            put(svt, 0x118, im.ptr(f"__ZN{cls}14evalWorkQueuesEPjjPKb"))
            put(svt, 0x120, im.ptr("__ZN26IGHardwareCommandStreamer520prepareForQueuesEvalEv"))
            put(svt, 0x128, im.ptr("__ZNK26IGHardwareCommandStreamer519isPreemptionAllowedEv"))
            put(svt, 0x130, keep_cb(None, (P,), lambda *_: None))
            put(svt, 0x140, keep_cb(None, (P,), lambda *_: None))
            self.streamers[e] = st
            self.keep.extend([st, svt, desc, hwsp, stats])
        put(self.owner, 0x1300, mask)

    def make_context(self, engine, idx, ctx_id):
        qbuf = C.create_string_buffer(0x4080)
        ctx = C.create_string_buffer(0x200)
        cvt = C.create_string_buffer(0x100)
        ch = C.create_string_buffer(0x200)
        ring = C.create_string_buffer(0x200)
        rvt = C.create_string_buffer(0x200)
        mapped = C.create_string_buffer(0x100)
        cpu = C.create_string_buffer(4096)
        st = self.streamers[engine]
        put(self.scheduler, 0xaa0 + 8 * idx, address(qbuf))
        put(st, 0x280 + 4 * idx, 1, "I")
        put(st, 0x240, get(st, 0x240, "Q") | (1 << idx), "Q")
        eq_cb = im.callback(B, (P, P), lambda a, b: a == b)
        put(cvt, 0x40, eq_cb)
        put(ctx, 0, address(cvt))
        put(ctx, 0xb8, address(ch))
        put(ctx, 0x6c, engine, "B")
        put(ctx, 0x7c, ctx_id, "I")
        put(ch, 0x130, address(ring))
        put(ch, 0x20, idx, "I")
        put(ring, 0, address(rvt))
        put(ring, 0x10, address(self.owner))
        put(ring, 0x18, address(self.owner_status))
        put(ring, 0x20, address(ctx))
        put(ring, 0x38, idx, "I")
        put(ring, 0x40, engine, "B")
        put(ring, 0x80, address(mapped))
        put(mapped, 0x38, address(cpu))
        put(ring, 0x8c, 4096, "I")
        put(ring, 0x90, 4095, "I")
        put(ring, 0x88, 4088, "I")
        put(rvt, 0x140, cb_emit)
        put(rvt, 0x148, im.ptr("__ZN24IGHardwareRingBufferMain13getStampSpaceEv"))
        put(rvt, 0x150, im.base + 0x8507c)
        self.keep.extend([qbuf, ctx, cvt, ch, ring, rvt, mapped, cpu, eq_cb])
        return dict(engine=engine, idx=idx, ctx_id=ctx_id, ctx=ctx, ch=ch, ring=ring, queue=qbuf)

    def set_stamp(self, idx, val):
        put(self.stamps, idx * 0x40, val, "I")

    def counts(self, c):
        return dict(
            q60=C.c_int16.from_address(address(c["ctx"]) + 0x60).value,
            q62=C.c_int16.from_address(address(c["ctx"]) + 0x62).value,
            q64=C.c_int16.from_address(address(c["ctx"]) + 0x64).value,
            retired=get(c["queue"], 0x4000, "Q"),
            idle=bool(fn_is_idle(address(self.scheduler), address(c["ctx"]))),
        )

def main():
    with tempfile.TemporaryDirectory() as tmp:
        shim = build_shim(tmp)
        shim.wex_r4_known.argtypes = [C.c_char_p, C.c_ulong]
        shim.wex_r4_known.restype = C.c_bool
        shim.wex_r4_on_empty_timeout.argtypes = [P, C.c_int, Q, Q, P]
        shim.wex_r4_on_empty_timeout.restype = U

        # 1. Exact donor fingerprint admission & single-byte mutation rejection (all 9 ranges)
        assert shim.wex_r4_known(donor_bytes, len(donor_bytes))
        mut_buf = bytearray(donor_bytes)
        for off in (0x825a, 0x10b60, 0x15f39, 0x15feb, 0x37edc, 0x37f2e, 0x3a316, 0x3a367, 0xa0290):
            mut_buf[off] ^= 0xff
            assert not shim.wex_r4_known(bytes(mut_buf), len(mut_buf)), f"mutation not rejected at {hex(off)}"
            mut_buf[off] ^= 0xff

        p_notify = im.ptr("__ZN12IGScheduler56notifyE10IGHwCsType")
        p_active = im.ptr("__ZN12IGScheduler517getActiveContextsE10IGHwCsTypePP17IGHardwareContextPyS3_")

        # 2. R4-A (WaitReadyKick): native eventTimeout returns NULL -> safe kick drains to idle=True
        rig = Rig()
        c = rig.make_context(2, 32, 50)
        put(c["ring"], 0x44, 500, "I")
        assert fn_push(address(rig.scheduler), address(c["ctx"]), 0, 0, True, False)
        fn_dequeue(address(rig.streamers[2]), 0)
        fn_i2a(address(rig.streamers[2]), address(C.create_string_buffer(8)))
        b = get(rig.streamers[2], 0x50, "I")
        w = get(rig.streamers[2], 0x30 + b * 16, "Q")
        assert w != 0
        put(rig.streamers[2], 0x30 + b * 16, 0, "Q")
        put(c["ctx"], 0x62, 0, "h")
        fn_move_wait(address(rig.streamers[2]), w, 0, False, True)
        assert rig.counts(c)["q64"] == 1
        events.clear()
        fifo = fn_event_timeout(address(rig.em), 32)
        assert fifo is None and ("encodeDebugInfo", 4) in events
        notify_hook[0] = lambda sched, eng: fn_dequeue(address(rig.streamers[eng]), 0)
        stats = (Q * 10)()
        kind = shim.wex_r4_on_empty_timeout(address(rig.em), 32, p_notify, p_active, stats)
        notify_hook[0] = None
        assert kind == 1 and stats[8] == 1  # WaitReadyKick, kicksIssued == 1
        assert rig.counts(c)["q64"] == 0 and rig.counts(c)["q62"] == 1
        fn_i2a(address(rig.streamers[2]), address(C.create_string_buffer(8)))
        e = C.create_string_buffer(8)
        put(e, 0, 0x10, "I"); put(e, 4, 50 << 5, "I")
        fn_a2i(address(rig.streamers[2]), address(e))
        assert rig.counts(c)["idle"] is True and rig.counts(c)["retired"] == 1

        # 3. R4-B1 (CrossEngineProducerActive): classified, NO kick, NULL return preserved
        rig_b1 = Rig()
        c_bcs = rig_b1.make_context(2, 32, 60)
        c_rcs = rig_b1.make_context(0, 1, 61)
        rig_b1.set_stamp(1, 99)
        put(rig_b1.streamers[2], 0x1400 + 32 * 0x20, address(C.create_string_buffer(32)))
        put(rig_b1.streamers[2], 0x1400 + 32 * 0x20 + 0x8, 1, "H")
        put(rig_b1.streamers[2], 0x1400 + 32 * 0x20 + 0xa, 1, "H")
        put(rig_b1.streamers[2], 0x1400 + 32 * 0x20 + 0xc, 100, "I")
        put(rig_b1.streamers[2], 0x3c0, 1 << 32, "Q")
        # Producer engine 0 has active work
        put(rig_b1.streamers[0], 0x30, address(C.create_string_buffer(32)))
        fifo_b1 = fn_event_timeout(address(rig_b1.em), 32)
        assert fifo_b1 is None
        stats_b1 = (Q * 10)()
        kind_b1 = shim.wex_r4_on_empty_timeout(address(rig_b1.em), 32, p_notify, p_active, stats_b1)
        assert kind_b1 == 2 and stats_b1[8] == 0  # CrossEngineProducerActive, zero kicks

        # 4. R4-B2 (WaitCycle), R4-B3 (OrphanedProducer), R4-C (WorkQueueStalled), EmptyIdle
        # WaitCycle
        rig_cyc = Rig()
        rig_cyc.set_stamp(1, 0); rig_cyc.set_stamp(32, 0)
        d1 = C.create_string_buffer(32); d2 = C.create_string_buffer(32)
        put(rig_cyc.streamers[2], 0x1400 + 32 * 0x20, address(d1))
        put(rig_cyc.streamers[2], 0x1400 + 32 * 0x20 + 0x8, 1, "H")
        put(rig_cyc.streamers[2], 0x1400 + 32 * 0x20 + 0xa, 1, "H")
        put(rig_cyc.streamers[2], 0x1400 + 32 * 0x20 + 0xc, 10, "I")
        put(rig_cyc.streamers[2], 0x3c0, 1 << 32, "Q")
        put(rig_cyc.streamers[0], 0x1400 + 1 * 0x20, address(d2))
        put(rig_cyc.streamers[0], 0x1400 + 1 * 0x20 + 0x8, 32, "H")
        put(rig_cyc.streamers[0], 0x1400 + 1 * 0x20 + 0xa, 1, "H")
        put(rig_cyc.streamers[0], 0x1400 + 1 * 0x20 + 0xc, 20, "I")
        put(rig_cyc.streamers[0], 0x3c0, 1 << 1, "Q")
        assert shim.wex_r4_on_empty_timeout(address(rig_cyc.em), 32, p_notify, p_active, None) == 3

        # OrphanedProducer
        rig_orp = Rig()
        rig_orp.set_stamp(1, 99)
        put(rig_orp.streamers[2], 0x1400 + 32 * 0x20, address(C.create_string_buffer(32)))
        put(rig_orp.streamers[2], 0x1400 + 32 * 0x20 + 0x8, 1, "H")
        put(rig_orp.streamers[2], 0x1400 + 32 * 0x20 + 0xa, 1, "H")
        put(rig_orp.streamers[2], 0x1400 + 32 * 0x20 + 0xc, 100, "I")
        put(rig_orp.streamers[2], 0x3c0, 1 << 32, "Q")
        assert shim.wex_r4_on_empty_timeout(address(rig_orp.em), 32, p_notify, p_active, None) == 4

        # WorkQueueStalled
        rig_wq = Rig()
        c_wq = rig_wq.make_context(2, 32, 70)
        put(c_wq["queue"], 0x4048, 2, "Q")
        put(c_wq["queue"], 0x4000, 1, "Q")
        assert shim.wex_r4_on_empty_timeout(address(rig_wq.em), 32, p_notify, p_active, None) == 5

        # EmptyIdle
        rig_id = Rig()
        assert shim.wex_r4_on_empty_timeout(address(rig_id.em), 32, p_notify, p_active, None) == 0

    print("PASS: tgl_reason4_native (R4-A safe kick drains to idle; R4-B1/B2/B3/C/EmptyIdle classified with zero unsafe pivot; 9 witness mutation guards verified)")

if __name__ == "__main__":
    main()
