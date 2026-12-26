// Opt-in Tiger Lake host CSB12 continuity at the native resetOnWake boundary.
#ifndef kern_tgl_csb_wake_hpp
#define kern_tgl_csb_wake_hpp

#include "kern_tgl_csb.hpp"
#include <string.h>

namespace TGLCSBWake {
// Check before routing resetOnWake. These are intra-image rel32 calls, not
// external imports. The normal installer independently checks the symbols.
inline bool known(const uint8_t *image, size_t size) {
    if (!image || size < 0x3C879) return false;
    auto calls = [&](size_t at, size_t target) {
        int32_t displacement;
        memcpy(&displacement, image + at + 1, sizeof(displacement));
        return image[at] == 0xE8 && int64_t(at + 5) + displacement == int64_t(target);
    };
    // Scheduler5 streamer array, native head/HWSP tail, active Execlist.
    static constexpr uint8_t select[] {0x49,0x8B,0xBC,0xDE,0xA0,0x0C,0,0};
    static constexpr uint8_t reset[] {
        0x89,0x87,4,0x1C,0,0, 0x48,0x8B,0x4F,0x68, 0x89,0x81,0xBC,0,0,0,
        0x48,0x8B,0x7F,0x10, 0xBE,1,0,0,0, 0xBA,7,0,0,0
    };
    static constexpr uint8_t bank[] {0x8B,0x47,0x50,0x48,0xC1,0xE0,4,0x48,0x8D,0x7C,7,0x30};
    return !memcmp(image+0x38095,select,sizeof(select)) && calls(0x3809D,0x3A292) &&
           !memcmp(image+0x3A2A0,reset,sizeof(reset)) && calls(0x3A2BE,0x28C2A) &&
           !memcmp(image+0x3C868,bank,sizeof(bank)) && calls(0x3C874,0x3C3E6);
}

// kIGHwCsDesc and TGL PRM vol. 2c, EXECLIST_STATUS low dword.
// Do not compute a new MMIO address from an arbitrary native descriptor.
inline uint32_t statusRegister(unsigned engine, uint32_t pointer, uint32_t entries,
                               uint32_t mode, uint64_t barSize) {
    constexpr uint32_t bases[] {0x2000,0x1A000,0x22000,0x1C0000,0x1D0000,0x1C8000};
    if (engine >= sizeof(bases)/sizeof(bases[0])) return 0;
    const auto base = bases[engine];
    if (pointer != base+0x3A0 || entries != base+0x370 || mode != base+0x29C ||
        barSize < base+0x3F0) return 0;
    return base+0x234;
}

constexpr bool idle(uint32_t status) {
    // EQ invalid, no pending load/preemption, valid queue or active context.
    constexpr uint32_t busy = (1U<<30) | (1U<<7) | (3U<<3) | (1U<<2) | (1U<<1);
    return (status & (busy | 1U)) == 1U;
}
constexpr bool mode12(uint32_t mode) { return mode != UINT32_MAX && (mode & 8U); }

enum class Decision : uint8_t { Unseen, Storage, Software, Mode, Busy, Cursor, Payload, Changed, Retained };
}
#endif
