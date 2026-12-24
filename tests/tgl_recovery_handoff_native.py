"""Joint exact-donor native replay for TGL <-> IOAcceleratorFamily2 recovery handoff.

Requires BOTH:
  - AppleIntelTGLGraphics (SHA256 6c8ab6cc…)
  - Tahoe 25G342 IOAcceleratorFamily2 (SHA256 3c5b7a15…)

Verifies:
  1. TGLRecoveryHandoff::known() accepts exact TGL donor and rejects single-byte
     mutations in all 7 relocation-free witness ranges.
  2. Check the three IOAF instruction contracts and one changed operand per function.
  3. Start at restart_channel with an already retired selection and check the
     guard using a canary. The preceding waitForStamp path is not executed.
  4. BEFORE vs AFTER Reason 6 prune-skip deadlock on real native TGL eventTimeout
     + IGScheduler5::pause/resume + IOAF restart_channel + FIFO::restart + prune:
       - BEFORE: sched_paused=1, streamer[0/2]+0x1c00 = 1/1 (deadlock)
       - AFTER (readback 0x2): ForceWake paired +1/-1, sched_paused=0, streamers=0/0
       - AFTER (normal reset): zero cancel / zero duplicate ForceWake
       - AFTER (CAT_ERROR 0x6 / 0xFFFFFFFF / stuck 0x1): ForceWake paired, fail-closed pause=1
       - AFTER (pre-paused): never lifts foreign pause
"""
import ctypes as C
import hashlib
import mmap
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TGL_DONOR = Path(sys.argv[1])
IOAF_DONOR = Path(sys.argv[2])
EXPECTED_TGL_SHA = "6c8ab6cce50b9529679ee4fdf5b1c37d091677d945076f41cb4b7f8196c51449"
EXPECTED_IOAF_SHA = "3c5b7a158dbfb5cc8f2884463317bfb3d6225ae8d1982615a23ed94cc2bde5ee"

tgl_bytes = TGL_DONOR.read_bytes()
ioaf_bytes = IOAF_DONOR.read_bytes()
assert hashlib.sha256(tgl_bytes).hexdigest() == EXPECTED_TGL_SHA
assert hashlib.sha256(ioaf_bytes).hexdigest() == EXPECTED_IOAF_SHA

sys.path.insert(0, str(ROOT / "tests"))
from native_macho import Image, address, get, put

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
    lib = Path(tmpdir) / "libhandoff.dylib"
    src.write_text(r'''
#include <cstdint>
#include <cstddef>
#include "kern_tgl_recovery_handoff.hpp"
#include "kern_ioaf_recovery_contract.hpp"
using namespace TGLRecoveryHandoff;

static State gState {};
static Stats gStats {};

// Complete length decoder covering every x86-64 opcode present in the 3 Tahoe IOAF functions.
static size_t x64_len(const uint8_t *p, size_t avail) {
    if (!avail) return 0;
    size_t i = 0;
    bool op66 = false, rexW = false;
    while (i < avail) {
        uint8_t b = p[i];
        if (b == 0x66) { op66 = true; ++i; continue; }
        if (b == 0x67 || b == 0xF0 || b == 0xF2 || b == 0xF3 ||
            b == 0x2E || b == 0x3E || b == 0x26 || b == 0x36 || b == 0x64 || b == 0x65) { ++i; continue; }
        break;
    }
    if (i < avail && (p[i] & 0xF0) == 0x40) { rexW = (p[i] & 8) != 0; ++i; }
    if (i >= avail) return 0;
    uint8_t op = p[i++];
    auto modrm = [&](bool hasImm8, bool hasImm32, bool hasImmW) -> size_t {
        if (i >= avail) return 0;
        uint8_t m = p[i++];
        uint8_t mod = m >> 6, rm = m & 7;
        if (mod != 3 && rm == 4) {
            if (i >= avail) return 0;
            uint8_t sib = p[i++];
            if (mod == 0 && (sib & 7) == 5) { if (i + 4 > avail) return 0; i += 4; }
        }
        if (mod == 1) { if (i + 1 > avail) return 0; ++i; }
        else if (mod == 2) { if (i + 4 > avail) return 0; i += 4; }
        else if (mod == 0 && rm == 5) { if (i + 4 > avail) return 0; i += 4; }
        if (hasImm8) { if (i + 1 > avail) return 0; ++i; }
        if (hasImm32) { if (i + 4 > avail) return 0; i += 4; }
        if (hasImmW) { size_t k = rexW ? 4 : (op66 ? 2 : 4); if (i + k > avail) return 0; i += k; }
        return i;
    };
    if (op >= 0x50 && op <= 0x5F) return i;
    if (op == 0x90 || op == 0xC3 || op == 0xC9 || op == 0xCC || op == 0x98 || op == 0x99) return i;
    if (op == 0xEB || (op >= 0x70 && op <= 0x7F)) return (i + 1 <= avail) ? i + 1 : 0;
    if (op == 0xE8 || op == 0xE9 || op == 0x05 || op == 0x25 || op == 0x3D || op == 0x0D || op == 0x2D || op == 0x35)
        return (i + (op66 ? 2 : 4) <= avail) ? i + (op66 ? 2 : 4) : 0;
    if (op >= 0xB0 && op <= 0xB7) return (i + 1 <= avail) ? i + 1 : 0;
    if (op >= 0xB8 && op <= 0xBF) { size_t k = rexW ? 8 : (op66 ? 2 : 4); return (i + k <= avail) ? i + k : 0; }
    if (op == 0x04 || op == 0x0C || op == 0x24 || op == 0x2C || op == 0x34 || op == 0x3C || op == 0xA8)
        return (i + 1 <= avail) ? i + 1 : 0;
    if (op == 0x0F) {
        if (i >= avail) return 0;
        uint8_t op2 = p[i++];
        if (op2 == 0x0B || op2 == 0x05 || op2 == 0xA2) return i;
        if (op2 >= 0x80 && op2 <= 0x8F) return (i + 4 <= avail) ? i + 4 : 0;
        if (op2 == 0x1F || op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF ||
            (op2 >= 0x40 && op2 <= 0x4F) || op2 == 0xAF || op2 == 0xA3 || op2 == 0xAB ||
            op2 == 0xB3 || op2 == 0xBB || op2 == 0xBC || op2 == 0xBD)
            return modrm(false, false, false);
        if (op2 == 0xBA) return modrm(true, false, false);
        return 0;
    }
    if (op == 0x80 || op == 0x83 || op == 0xC0 || op == 0xC1 || op == 0xC6 || op == 0x6B)
        return modrm(true, false, false);
    if (op == 0x81 || op == 0x69) return modrm(false, false, true);
    if (op == 0xC7) return modrm(false, true, false);
    if (op == 0xF6) {
        if (i >= avail) return 0;
        uint8_t reg = (p[i] >> 3) & 7;
        return modrm(reg == 0 || reg == 1, false, false);
    }
    if (op == 0xF7) {
        if (i >= avail) return 0;
        uint8_t reg = (p[i] >> 3) & 7;
        return modrm(false, reg == 0 || reg == 1, false);
    }
    if (op == 0x84 || op == 0x85 || op == 0x86 || op == 0x87 ||
        op == 0x88 || op == 0x89 || op == 0x8A || op == 0x8B || op == 0x8D ||
        op == 0x00 || op == 0x01 || op == 0x02 || op == 0x03 ||
        op == 0x08 || op == 0x09 || op == 0x0A || op == 0x0B ||
        op == 0x20 || op == 0x21 || op == 0x22 || op == 0x23 ||
        op == 0x28 || op == 0x29 || op == 0x2A || op == 0x2B ||
        op == 0x30 || op == 0x31 || op == 0x32 || op == 0x33 ||
        op == 0x38 || op == 0x39 || op == 0x3A || op == 0x3B ||
        op == 0x63 || op == 0xFE || op == 0xFF || op == 0xD1 || op == 0xD3)
        return modrm(false, false, false);
    return 0;
}

extern "C" bool wex_th_known(const uint8_t *img, unsigned long sz) {
    return known(img, sz);
}
extern "C" bool wex_ioaf_verify_all(const uint8_t *hfc, size_t hfcLen, uintptr_t hfcAddr,
                                    const uint8_t *rc, size_t rcLen, uintptr_t rcAddr,
                                    const uint8_t *fr, size_t frLen) {
    return IOAFRecoveryContract::verifyAll(hfc, hfcLen, hfcAddr, rc, rcLen, rcAddr, fr, frLen, x64_len);
}
extern "C" void wex_th_reset_stats() { gStats = {}; }
extern "C" void wex_th_get_stats(uint64_t *out) {
    out[0] = gStats.restartChannelCalls;
    out[1] = gStats.staleSelectionSkipped;
    out[2] = gStats.reason6Armed;
    out[3] = gStats.reason6SkippedPrePaused;
    out[4] = gStats.normalResetObserved;
    out[5] = gStats.pruneSkipDetected;
    out[6] = gStats.pruneSkipResumed;
    out[7] = gStats.pruneSkipCancelFailed;
    out[8] = gStats.pruneSkipStateChanged;
    out[9] = gStats.lastFailedReadback;
}
static void *liveOwner;
extern "C" bool wex_th_begin(Transaction *txn, uintptr_t tid, void *em,
                             uintptr_t pRes, uintptr_t pAct, uintptr_t pNot, uintptr_t pWake,
                             bool allowCancel) {
    liveOwner = field<void *>(em, 0x10);
    Targets t {pRes, pAct, pNot, pWake, liveOwner, 0x23000, &liveOwner};
    return beginRestartChannel(gState, *txn, tid, em, t, allowCancel, &gStats);
}
extern "C" void wex_th_end(Transaction *txn) { endRestartChannel(gState, *txn); }
extern "C" void wex_th_note_timeout(uintptr_t tid, void *em, int idx, void *fifo) {
    noteEventTimeoutResult(gState, tid, em, idx, fifo, &gStats);
}
extern "C" void wex_th_note_reset(uintptr_t tid, void *ch) {
    noteResetEntered(gState, tid, ch);
}
static uint32_t gMockReadVal = 0x2;
static uint32_t mock_mmio_read(volatile uint32_t *, void *) { return gMockReadVal; }
static void mock_mmio_write(volatile uint32_t *, uint32_t, void *) {}
extern "C" void wex_th_set_mock_read(uint32_t v) { gMockReadVal = v; }
extern "C" unsigned wex_th_fifo_returned(uintptr_t tid, void *fifo,
                                         uintptr_t pRes, uintptr_t pAct, uintptr_t pNot, uintptr_t pWake) {
    Targets t {pRes, pAct, pNot, pWake, liveOwner, 0x23000, &liveOwner};
    MMIOOps ops {mock_mmio_read, mock_mmio_write, nullptr};
    return static_cast<unsigned>(onFIFORestartReturned(gState, tid, fifo, t, &gStats, &ops));
}
extern "C" unsigned wex_th_txn_size() { return sizeof(Transaction); }
''')
    subprocess.check_call([
        "clang++", "-std=c++17", "-shared", "-fPIC", "-O2",
        "-Wall", "-Wextra", "-Werror",
        "-I", str(ROOT / "WhateverXe"),
        str(src), "-o", str(lib)
    ])
    return C.CDLL(str(lib))

def main():
    with tempfile.TemporaryDirectory() as tmp:
        shim = build_shim(tmp)
        shim.wex_th_known.argtypes = [C.c_char_p, C.c_ulong]
        shim.wex_th_known.restype = C.c_bool
        shim.wex_ioaf_verify_all.argtypes = [C.c_char_p, C.c_size_t, Q, C.c_char_p, C.c_size_t, Q, C.c_char_p, C.c_size_t]
        shim.wex_ioaf_verify_all.restype = C.c_bool
        shim.wex_th_begin.argtypes = [P, Q, P, Q, Q, Q, Q, C.c_bool]
        shim.wex_th_begin.restype = C.c_bool
        shim.wex_th_end.argtypes = [P]
        shim.wex_th_note_timeout.argtypes = [Q, P, C.c_int, P]
        shim.wex_th_note_reset.argtypes = [Q, P]
        shim.wex_th_fifo_returned.argtypes = [Q, P, Q, Q, Q, Q]
        shim.wex_th_fifo_returned.restype = U
        shim.wex_th_set_mock_read.argtypes = [U]
        shim.wex_th_get_stats.argtypes = [P]
        shim.wex_th_txn_size.restype = U

        # 1. Exact TGL donor witnesses & single-byte mutation rejection (all 7 ranges)
        assert shim.wex_th_known(tgl_bytes, len(tgl_bytes))
        mut = bytearray(tgl_bytes)
        for off in (0x39000, 0x3906c, 0x390d8, 0x56978, 0x569f7, 0x56a2e, 0x56aad):
            mut[off] ^= 0xff
            assert not shim.wex_th_known(bytes(mut), len(mut)), f"mutation not rejected at {hex(off)}"
            mut[off] ^= 0xff

        # 2. Exact Tahoe 25G342 IOAF contract & mutation guards
        ioaf_base = 0x14b65000
        hfc_va, rc_va, fr_va = 0x14b77cb0, 0x14b77dbc, 0x14b699fe
        hfc_buf = ioaf_bytes[hfc_va - ioaf_base : hfc_va - ioaf_base + 512]
        rc_buf  = ioaf_bytes[rc_va  - ioaf_base : rc_va  - ioaf_base + 768]
        fr_buf  = ioaf_bytes[fr_va  - ioaf_base : fr_va  - ioaf_base + 1024]
        assert shim.wex_ioaf_verify_all(hfc_buf, len(hfc_buf), hfc_va, rc_buf, len(rc_buf), rc_va, fr_buf, len(fr_buf))
        # Mutate key operands inside each function -> MUST reject
        bad_hfc = bytearray(hfc_buf); bad_hfc[0x14b77cf5 - hfc_va] ^= 0x01 # 0xe00002e9
        assert not shim.wex_ioaf_verify_all(bytes(bad_hfc), len(bad_hfc), hfc_va, rc_buf, len(rc_buf), rc_va, fr_buf, len(fr_buf))
        bad_rc = bytearray(rc_buf); bad_rc[0x14b77e2a - rc_va] ^= 0x04 # *0x220
        assert not shim.wex_ioaf_verify_all(hfc_buf, len(hfc_buf), hfc_va, bytes(bad_rc), len(bad_rc), rc_va, fr_buf, len(fr_buf))
        bad_fr = bytearray(fr_buf); bad_fr[0x14b69d29 - fr_va] ^= 0x04 # *0x200
        assert not shim.wex_ioaf_verify_all(hfc_buf, len(hfc_buf), hfc_va, rc_buf, len(rc_buf), rc_va, bytes(bad_fr), len(bad_fr))

        # 3. Load exact TGL image (for real pause, resume, eventTimeout, getActiveContexts)
        im = Image(TGL_DONOR)
        tgl_keep = []
        def tkeep(restype, argtypes, fn):
            cb = im.callback(restype, argtypes, fn); tgl_keep.append(cb); return cb
        fw_events = []
        fw_mode = {"readback": 0x2}
        def safe_fw_cb(owner, enable, domains):
            fw_events.append((bool(enable), domains))
            if enable:
                # Simulate MMIO hardware reset-ctl response on bar+0x220d0 when cleared
                bar = addr_get(owner, 0x1240)
                if bar:
                    addr_put(bar, 0x220d0, fw_mode["readback"], "I")
        im.link(bindings={
            "___stack_chk_guard": C.addressof(guard),
            "_OSAddAtomic16": tkeep(C.c_int16, (C.c_int16, P), lambda d, p: 0),
            "_OSAddAtomic64": tkeep(C.c_int64, (C.c_int64, P), lambda d, p: 0),
            "_OSCompareAndSwap64": tkeep(B, (Q, Q, P), lambda o, n, p: False),
            "_memset": tkeep(P, (P, C.c_int, C.c_size_t), lambda d, v, n: C.memset(d, v, n) or d),
            "_mach_absolute_time": tkeep(Q, (), lambda: 10000000),
            "_snprintf": tkeep(C.c_int, (P, C.c_size_t, P), lambda *_: 0),
            "_panic": tkeep(None, (C.c_char_p,), lambda msg: (_ for _ in ()).throw(RuntimeError(f"panic: {msg}"))),
            "_kernel_debug": tkeep(None, (U, Q, Q, Q, Q), lambda *_: None),
            "__ZN16IOSimpleReporter14incrementValueEyx": tkeep(None, (P, Q, C.c_int64), lambda *_: None),
        })
        im.override("__ZN11IGScheduler19haltCommandStreamerE10IGHwCsType", tkeep(None, (P, U), lambda *_: None))
        im.override("__ZN11IGScheduler21resumeCommandStreamerE10IGHwCsType", tkeep(None, (P, U), lambda *_: None))
        im.override("__ZN16IntelAccelerator15encodeDebugInfoE15IGTimeoutReason", tkeep(None, (P, U), lambda *_: None))
        im.override("__ZN12IGScheduler518notifyAsyncEnginesEi", tkeep(None, (P, U), lambda *_: None))
        im.override("__ZN12IGScheduler56notifyE10IGHwCsType", tkeep(None, (P, U), lambda *_: None))
        im.override("__ZN12IGScheduler516checkForProgressE10IGHwCsType", tkeep(B, (P, U), lambda *_: False))

        p_resume = im.ptr("__ZN12IGScheduler56resumeEv")
        p_active = im.ptr("__ZN12IGScheduler517getActiveContextsE10IGHwCsTypePP17IGHardwareContextPyS3_")
        p_notify = im.ptr("__ZN12IGScheduler56notifyE10IGHwCsType")
        cb_safe_fw = tkeep(None, (P, B, U), safe_fw_cb)
        p_fw = C.cast(cb_safe_fw, P).value
        fn_event_timeout = im.function("__ZN19IGAccelEventMachine12eventTimeoutEi", P, P, U)
        fn_pause = im.function("__ZN12IGScheduler55pauseEv", None, P)
        fn_resume = im.function("__ZN12IGScheduler56resumeEv", None, P)

        # The pinned IOAF cache image is already linked. Keep __TEXT and data
        # at their relative addresses, excluding the linkedit segment.
        slots = {site: name for site, _, name in im.external}
        for cls, offset, name in [
            ("IGAccelFIFOChannel", 0x160, "__ZN19IOAccelFIFOChannel27restartEv"),
            ("IGAccelFIFOChannel", 0x1b8, "__ZN19IOAccelFIFOChannel215pruneRingBufferEv"),
            ("IGAccelEventMachine", 0x190, "__ZN24IOAccelEventMachineFast29testEventEP12IOAccelEvent"),
            ("IGAccelEventMachine", 0x180, "__ZN24IOAccelEventMachineFast217testEventUnlockedEP12IOAccelEvent"),
            ("IGAccelEventMachine", 0x148, "__ZN24IOAccelEventMachineFast210cleanEventEP12IOAccelEvent"),
        ]:
            assert slots[im.symbols[f"__ZTV{len(cls)}{cls}"] + 16 + offset] == name
        mbase = ioaf_base
        m = mmap.mmap(-1, 0x90000, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
        m[:0x81000] = ioaf_bytes[:0x81000]
        m[0x82000:0x85000] = ioaf_bytes[0x81000:0x84000]
        def entry(va):
            assert mbase <= va < mbase + 0x6a000
            return address(m) + va - mbase
        icalls, ioaf_keep, ioaf_events = [], [], []
        ikeep = im.callback
        noop_ioaf = ikeep(None, (), lambda: None)
        ioaf_trace = ikeep(None, (U,), lambda code: ioaf_events.append(("trace", hex(code))))
        skip = ikeep(None, (), lambda: icalls.append("skip_trace"))
        report = ikeep(None, (P, P, P, U, Q), lambda *_: icalls.append("report"))
        unexpected = ikeep(None, (), lambda: os._exit(98))
        # Only the selected restart paths have modeled kernel services.
        for k, (site, target, leaf) in enumerate([
            (0x14b69a46, 0x1030c, noop_ioaf), (0x14b69a79, 0x101ce, skip),
            (0x14b69aa5, 0x1030c, noop_ioaf), (0x14b69aea, 0x1030c, noop_ioaf),
            (0x14b69b19, 0x10120, unexpected), (0x14b69b3e, 0x1001e, unexpected),
            (0x14b69b85, 0x1001e, unexpected), (0x14b69bb3, 0x1001e, unexpected),
            (0x14b69bc1, 0x1001e, unexpected), (0x14b69bce, 0x1011a, unexpected),
            (0x14b69c0d, 0x1001e, noop_ioaf), (0x14b69c44, 0x14ba282e, report),
            (0x14b69c74, 0x14b83f74, unexpected), (0x14b69c86, 0x1007e, unexpected),
            (0x14b69cb3, 0x1007e, unexpected), (0x14b69cce, 0x14b83f0c, unexpected),
            (0x14b69d4a, 0x14bbc579, unexpected),
            (0x14b77e17, 0x14b9f722, noop_ioaf), (0x14b77e54, 0x101ce, ioaf_trace),
            (0x14b77e95, 0x1030c, noop_ioaf), (0x14b77ec0, 0x101ce, ioaf_trace),
            (0x14b77eec, 0x1030c, noop_ioaf), (0x14b77f00, 0x101ce, ioaf_trace),
            (0x14b77f41, 0x1030c, noop_ioaf), (0x14b77f6d, 0x1030c, noop_ioaf),
            (0x14b77f7b, 0x14b9f722, noop_ioaf), (0x14b77fa3, 0x10012, noop_ioaf),
            (0x14b77fce, 0x10018, noop_ioaf),
            (0x14b77ced, 0x10012, noop_ioaf), (0x14b77d2f, 0x1030c, noop_ioaf),
            (0x14b77d56, 0x101ce, ioaf_trace), (0x14b77d96, 0x1030c, noop_ioaf),
            (0x14b77db6, 0x10018, noop_ioaf),
        ]):
            j = site - mbase; stub = 0x86000 + 16 * k
            assert m[j] in (0xe8, 0xe9) and site + 5 + get(m, j + 1, "i") == target
            m[stub:stub+12] = b"\x48\xb8" + struct.pack("<Q", leaf) + b"\xff\xe0"
            put(m, j + 1, stub - j - 5, "i")
        ioaf_rc_fn = C.CFUNCTYPE(None, P)(address(m) + 0x14b77dbc - mbase)
        recheck_fn = entry(0x14b96908)

        # Helper to build full joint TGL + IOAF environment
        def make_joint(backing, pre_paused=False, allow_cancel=True, readback=0x2, normal_reset=False):
            owner = C.create_string_buffer(0x2000)
            mmio = C.create_string_buffer(0x23000)
            sched = C.create_string_buffer(0xd00)
            sched_vt = C.create_string_buffer(0x200)
            st0 = C.create_string_buffer(0x1c80)
            st2 = C.create_string_buffer(0x1c80)
            d0 = C.create_string_buffer(0x80)
            d2 = C.create_string_buffer(0x80)
            em = C.create_string_buffer(0x1000)
            em_vt = C.create_string_buffer(0x300)
            fifo = C.create_string_buffer(0x300)
            fifo_vt = C.create_string_buffer(0x300)
            ctx = C.create_string_buffer(0x200)
            w_item = C.create_string_buffer(0x20)
            records = C.create_string_buffer(0x120)
            stamps = C.create_string_buffer(4096)
            table = C.create_string_buffer(512)
            req_arr = C.create_string_buffer(64 * 4 + 4)  # +4B canary
            ev_src = C.create_string_buffer(0x30)
            ev_vt = C.create_string_buffer(0x200)
            lock = C.create_string_buffer(0x20)
            display = C.create_string_buffer(0x120)
            put(owner, 0x378, address(display))
            put(owner, 0x380, address(em))
            put(owner, 0xc78, 0, "I")
            put(owner, 0xc90, 0, "I")
            put(owner, 0x1190, (5 << 23), "I")
            put(owner, 0x11a0, 0x7fffffff, "I")
            put(owner, 0x11a4, -1, "i")
            put(owner, 0x1240, address(mmio))
            put(owner, 0x1250, address(sched))
            put(owner, 0x1300, (1 << 0) | (1 << 2))
            put(sched, 0, address(sched_vt))
            put(sched, 0x10, address(owner))
            put(sched, 0xca0 + 0, address(st0))
            put(sched, 0xca0 + 16, address(st2))
            put(sched_vt, 0x150, tkeep(B, (P, U), lambda *_: False))
            put(sched_vt, 0x178, im.ptr("__ZN12IGScheduler55pauseEv"))
            put(sched_vt, 0x180, p_resume)
            put(sched_vt, 0x188, im.ptr("__ZN12IGScheduler515prepareGPUResetE10IGHwCsType"))
            put(sched_vt, 0x198, p_active)
            for st, d, ctl in ((st0, d0, 0x20d0), (st2, d2, 0x220d0)):
                put(d, 0, 0 if st is st0 else 2, "B")
                put(st, 0x10, address(owner))
                put(st, 0x20, address(sched))
                put(st, 0x28, address(d))
                put(d, 0x3d, ctl, "I")
            # Active item on BCS (idx 32) matching fifo
            put(w_item, 0, address(ctx))
            put(ctx, 0xb8, address(fifo))
            put(st2, 0x30, address(w_item))
            if pre_paused:
                fn_pause(address(sched))
            put(em, 0, address(em_vt))
            put(em, 0x10, address(owner))
            put(em, 0x28, address(table))
            put(em, 0x30, 64, "I")
            put(em, 0x50, address(lock))
            put(em, 0x80, address(ev_src))
            put(em, 0x90, 32, "I")
            put(em, 0x94, 2, "I")
            put(em, 0x98, address(req_arr))
            put(req_arr, 32 * 4, 2, "I")
            put(req_arr, 64 * 4, 0xdeadbeef, "I")
            put(ev_src, 0, address(ev_vt))
            put(ev_vt, 0x1d8, ikeep(None, (P, U, U, U), lambda *_: None))
            for idx in range(64): put(table, idx * 8, address(stamps) + idx * 64)
            put(stamps, 32 * 64, backing, "I")
            put(em, 0xf8 + 32 * 24, 99, "I")
            put(em, 0x100 + 32 * 24, backing, "I")
            for off, f in [(0x148, entry(0x14b957f6)), (0x180, entry(0x14b95414)), (0x190, entry(0x14b959a2)), (0x218, recheck_fn)]:
                put(em_vt, off, f)
            put(fifo, 0, address(fifo_vt))
            put(fifo, 0x18, address(owner))
            put(fifo, 0x20, 32, "I")
            put(fifo, 0x70, 1)
            put(fifo, 0x78, address(records)); put(fifo, 0x80, address(records))
            put(fifo, 0x8c, 0x90, "I"); put(fifo, 0x98, address(records)); put(fifo, 0xa0, address(records) + 0x120)
            for k in range(2):
                for j in range(8): put(records, k * 0x90 + 0x30 + j * 8, 0xffffffff)
                put(records, k * 0x90 + 0x30, (100 << 32) | 32)
            put(fifo_vt, 0x1b8, entry(0x14b69974))
            put(fifo_vt, 0x208, ikeep(P, (P, P), lambda *_: 0))
            fw_mode["readback"] = readback
            shim.wex_th_set_mock_read(readback)
            # Wrap eventTimeout, fifo->restart, resetHardwareAndReplay
            tid = 0x1234
            def run_ioaf(wrapped):
                icalls.clear(); ioaf_events.clear(); fw_events.clear()
                shim.wex_th_reset_stats()
                def wrapped_to(e, idx):
                    ret = fn_event_timeout(e, idx)
                    if wrapped and ret:
                        shim.wex_th_note_timeout(tid, e, idx, ret)
                    return ret
                def wrapped_reset(f):
                    if wrapped:
                        shim.wex_th_note_reset(tid, f)
                    fn_resume(address(sched))
                def wrapped_fifo_restart(f):
                    C.CFUNCTYPE(None, P)(entry(fr_va))(f)
                    if wrapped:
                        shim.wex_th_fifo_returned(tid, f, p_resume, p_active, p_notify, p_fw)
                put(em_vt, 0x220, ikeep(P, (P, U), wrapped_to))
                put(fifo_vt, 0x200, ikeep(None, (P,), wrapped_reset))
                put(fifo_vt, 0x160, ikeep(None, (P,), wrapped_fifo_restart))
                if not wrapped:
                    ioaf_rc_fn(address(em))
                else:
                    txn = C.create_string_buffer(shim.wex_th_txn_size())
                    if shim.wex_th_begin(txn, tid, address(em), p_resume, p_active, p_notify, p_fw, allow_cancel):
                        ioaf_rc_fn(address(em))
                        shim.wex_th_end(txn)
                stats = (Q * 10)()
                shim.wex_th_get_stats(stats)
                return dict(
                    sched_paused=get(sched, 0xa88, "B"),
                    st0_paused=get(st0, 0x1c00, "B"),
                    st2_paused=get(st2, 0x1c00, "B"),
                    req32=get(req_arr, 32 * 4, "I"),
                    canary=get(req_arr, 64 * 4, "I"),
                    fw_events=list(fw_events),
                    icalls=list(icalls),
                    stats=list(stats),
                )
            keep = [owner, mmio, sched, sched_vt, st0, st2, d0, d2, em, em_vt, fifo, fifo_vt, ctx, w_item, records, stamps, table, req_arr, ev_src, ev_vt, lock, display]
            ioaf_keep.extend(keep)
            return em, req_arr, run_ioaf

        # 5. Joint Replay 1: Sync 0xe00002e9 Stale Selection (BEFORE vs AFTER)
        em1, req1, run1_unused = make_joint(100)
        put(em1, 0x90, 64, "I"); put(em1, 0x94, 0, "I")  # retired sentinel
        to_calls = []
        addr_put(addr_get(address(em1), 0), 0x220, ikeep(P, (P, U), lambda e, idx: (to_calls.append(idx), None)[1]))
        # BEFORE: native restart_channel zeroes out-of-bounds canary
        ioaf_rc_fn(address(em1))
        assert to_calls == [64] and get(req1, 64 * 4, "I") == 0
        # AFTER: wrapped restart_channel skips retired sentinel, canary preserved
        put(req1, 64 * 4, 0xdeadbeef, "I"); put(em1, 0x90, 64, "I"); put(em1, 0x94, 0, "I")
        to_calls.clear()
        txn = C.create_string_buffer(shim.wex_th_txn_size())
        assert not shim.wex_th_begin(txn, 0x999, address(em1), p_resume, p_active, p_notify, p_fw, True)
        assert to_calls == [] and get(req1, 64 * 4, "I") == 0xdeadbeef
        st_arr = (Q * 10)(); shim.wex_th_get_stats(st_arr)
        assert st_arr[1] >= 1  # staleSelectionSkipped

        # 6. Joint Replay 2: Reason 6 prune-skip deadlock (BEFORE vs AFTER)
        _, _, run_before = make_joint(100)
        rb = run_before(False)
        assert rb["icalls"] == ["skip_trace"]
        assert rb["sched_paused"] == 1 and rb["st0_paused"] == 1 and rb["st2_paused"] == 1

        # AFTER (healthy readback 0x2): resumed cleanly with balanced SafeForceWake
        _, _, run_after_ok = make_joint(100, readback=0x2)
        ra = run_after_ok(True)
        assert ra["icalls"] == ["skip_trace"]
        assert ra["stats"][6] == 1  # pruneSkipResumed
        assert ra["sched_paused"] == 0 and ra["st0_paused"] == 0 and ra["st2_paused"] == 0
        assert ra["fw_events"] == [(True, 7), (False, 7)] and ra["req32"] == 0

        # AFTER (normal reset): zero cancel, zero ForceWake
        _, _, run_after_norm = make_joint(99, readback=0x2)
        rn = run_after_norm(True)
        assert rn["icalls"] == ["report"] and rn["stats"][4] == 1  # normalResetObserved
        assert rn["fw_events"] == [] and rn["sched_paused"] == 0

        # AFTER (CAT_ERROR 0x6 / 0xFFFFFFFF / stuck 0x1): fail-closed, balanced ForceWake
        for bad in (0x6, 0xFFFFFFFF, 0x1):
            _, _, run_bad = make_joint(100, readback=bad)
            rx = run_bad(True)
            assert rx["stats"][7] == 1  # pruneSkipCancelFailed
            assert rx["stats"][9] == bad  # lastFailedReadback
            assert rx["sched_paused"] == 1 and rx["fw_events"] == [(True, 7), (False, 7)]

        # AFTER (pre-paused): never lifts foreign pause
        _, _, run_pre = make_joint(100, pre_paused=True, readback=0x2)
        rp = run_pre(True)
        assert rp["stats"][3] == 1 and rp["sched_paused"] == 1 and rp["fw_events"] == []

    print("PASS: tgl_recovery_handoff_native (stale 0xe00002e9 OOB canary prevented; Reason 6 prune-skip deadlock resumed under verified RING_RESET_CTL + paired ForceWake; normal reset, fail-closed readbacks, pre-paused, and donor/contract mutations all verified)")

if __name__ == "__main__":
    main()
