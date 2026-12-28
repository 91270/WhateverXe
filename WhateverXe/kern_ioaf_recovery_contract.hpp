// OS-version-independent instruction-operand contract checks for IOAcceleratorFamily2
// recovery entry points (handleFinishChannelRestart, restart_channel, FIFO::restart).
//
// Decode the common routes. Failure escalation additionally requires the
// timeout caller, event-lock and request retirement ABI.
#ifndef kern_ioaf_recovery_contract_hpp
#define kern_ioaf_recovery_contract_hpp
#include <stdint.h>
#include <stddef.h>
#include <string.h>

namespace IOAFRecoveryContract {
using Decode = size_t (*)(const uint8_t *, size_t);

inline uint32_t readU32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline bool isPrologue(const uint8_t *p, size_t avail) {
    return avail >= 4 && p[0] == 0x55 && p[1] == 0x48 && p[2] == 0x89 && p[3] == 0xE5;
}

// Scans a function body across early returns and tail-call jumps until the next
// function prologue, ud2, int3, decode error, or maxBytes bound.
// (HostPowerContract::extent stops at the first 0xC3, which would truncate
// handleFinishChannelRestart at +0x35 and overshoot restart_channel.)
inline size_t functionScanExtent(const uint8_t *p, size_t maxBytes, Decode decode) {
    if (!p || !decode || maxBytes == 0) return 0;
    size_t i = 0;
    while (i < maxBytes) {
        if (i > 0) {
            if (isPrologue(p + i, maxBytes - i)) break;
            if (p[i] == 0xCC) break;
            if (maxBytes - i >= 2 && p[i] == 0x0F && p[i + 1] == 0x0B) break;
        }
        const size_t n = decode(p + i, maxBytes - i);
        if (!n || n > maxBytes - i) return 0;
        i += n;
    }
    return i;
}

// Matches `callq *disp32(%reg)` (FF /2, mod=10), optional REX, optional SIB.
inline bool hasIndirectCallDisp32(const uint8_t *p, size_t len, uint32_t disp32, Decode decode) {
    for (size_t i = 0; i < len;) {
        const size_t n = decode(p + i, len - i);
        if (!n || n > len - i) return false;
        const uint8_t *ins = p + i;
        size_t pos = 0;
        if (pos < n && (ins[pos] & 0xF0) == 0x40) ++pos; // optional REX
        if (pos + 6 <= n && ins[pos] == 0xFF && (ins[pos + 1] & 0xF8) == 0x90) {
            const uint8_t rm = ins[pos + 1] & 0x07;
            const size_t dispOff = pos + 2 + (rm == 4 ? 1 : 0);
            if (dispOff + 4 == n && readU32(ins + dispOff) == disp32)
                return true;
        }
        i += n;
    }
    return false;
}

// Matches direct `callq rel32` (E8) resolving to exact targetAddr.
inline bool hasDirectCallTo(const uint8_t *p, size_t len, uintptr_t fnAddr, uintptr_t targetAddr, Decode decode) {
    for (size_t i = 0; i < len;) {
        const size_t n = decode(p + i, len - i);
        if (!n || n > len - i) return false;
        if (n == 5 && p[i] == 0xE8) {
            const int32_t rel = static_cast<int32_t>(readU32(p + i + 1));
            const uintptr_t dest = static_cast<uintptr_t>(static_cast<int64_t>(fnAddr + i + 5) + rel);
            if (dest == targetAddr)
                return true;
        }
        i += n;
    }
    return false;
}

// Checks whether any decoded instruction contains the exact 4-byte LE value.
inline bool hasImm32(const uint8_t *p, size_t len, uint32_t imm32, Decode decode) {
    for (size_t i = 0; i < len;) {
        const size_t n = decode(p + i, len - i);
        if (!n || n > len - i) return false;
        if (n >= 5) {
            for (size_t j = 1; j + 4 <= n; ++j) {
                if (readU32(p + i + j) == imm32)
                    return true;
            }
        }
        i += n;
    }
    return false;
}

inline bool hasDisp32Operand(const uint8_t *p, size_t len, uint32_t disp32, Decode decode) {
    for (size_t i = 0; i < len;) {
        const size_t n = decode(p + i, len - i);
        if (!n || n > len - i) return false;
        if (n >= 6) {
            for (size_t j = 2; j + 4 <= n; ++j) {
                if (readU32(p + i + j) == disp32)
                    return true;
            }
        }
        i += n;
    }
    return false;
}

// Matches `movq $0, 0x70(%reg)` (REX.W C7 /0 mod=01 disp8=0x70 imm32=0).
inline bool hasZeroQwordDisp8(const uint8_t *p, size_t len, uint8_t disp8, Decode decode) {
    for (size_t i = 0; i < len;) {
        const size_t n = decode(p + i, len - i);
        if (!n || n > len - i) return false;
        const uint8_t *ins = p + i;
        if (n == 8 && (ins[0] == 0x48 || ins[0] == 0x49) && ins[1] == 0xC7 &&
            (ins[2] & 0xF8) == 0x40 && (ins[2] & 0x07) != 4 &&
            ins[3] == disp8 && readU32(ins + 4) == 0)
            return true;
        i += n;
    }
    return false;
}

// Matches `movl 0x30(%reg), %eax` followed closely by `movl %eax, 0x90(%reg)`
// (retiring activeIndex = count at the end of restart_channel).
inline bool hasRetireIndexStore(const uint8_t *p, size_t len, Decode decode) {
    bool sawCountLoad = false;
    size_t sinceLoad = 0;
    for (size_t i = 0; i < len;) {
        const size_t n = decode(p + i, len - i);
        if (!n || n > len - i) return false;
        const uint8_t *ins = p + i;
        // movl 0x30(%reg), %eax (8B 40..47 30, optional REX 41)
        if ((n == 3 && ins[0] == 0x8B && (ins[1] & 0xF8) == 0x40 && (ins[1] & 7) != 4 && ins[2] == 0x30) ||
            (n == 4 && ins[0] == 0x41 && ins[1] == 0x8B && (ins[2] & 0xF8) == 0x40 && (ins[2] & 7) != 4 && ins[3] == 0x30)) {
            sawCountLoad = true;
            sinceLoad = 0;
        } else if (sawCountLoad && sinceLoad <= 12) {
            // movl %eax, 0x90(%reg) (89 80..87 90 00 00 00, optional REX 41)
            if ((n == 6 && ins[0] == 0x89 && (ins[1] & 0xF8) == 0x80 && (ins[1] & 7) != 4 && readU32(ins + 2) == 0x90) ||
                (n == 7 && ins[0] == 0x41 && ins[1] == 0x89 && (ins[2] & 0xF8) == 0x80 && (ins[2] & 7) != 4 && readU32(ins + 3) == 0x90))
                return true;
            sinceLoad += n;
        }
        i += n;
    }
    return false;
}

inline bool verifyHandleFinishChannelRestart(const uint8_t *p, size_t maxLen,
                                             uintptr_t hfcAddr, uintptr_t restartChannelAddr,
                                             Decode decode) {
    if (!isPrologue(p, maxLen)) return false;
    const size_t limit = maxLen < 512 ? maxLen : 512;
    const size_t len = functionScanExtent(p, limit, decode);
    if (len < 0x40) return false;
    return hasDisp32Operand(p, len, 0x88, decode) &&
           hasImm32(p, len, 0xE00002E9U, decode) &&
           hasDisp32Operand(p, len, 0x94, decode) &&
           hasDirectCallTo(p, len, hfcAddr, restartChannelAddr, decode);
}

inline bool verifyRestartChannel(const uint8_t *p, size_t maxLen, Decode decode) {
    if (!isPrologue(p, maxLen)) return false;
    const size_t limit = maxLen < 768 ? maxLen : 768;
    const size_t len = functionScanExtent(p, limit, decode);
    if (len < 0x100) return false;
    return hasIndirectCallDisp32(p, len, 0x220, decode) &&
           hasIndirectCallDisp32(p, len, 0x160, decode) &&
           hasDisp32Operand(p, len, 0x90, decode) &&
           hasDisp32Operand(p, len, 0x94, decode) &&
           hasDisp32Operand(p, len, 0x98, decode) &&
           hasRetireIndexStore(p, len, decode);
}

inline bool verifyFIFORestart(const uint8_t *p, size_t maxLen, Decode decode) {
    if (!isPrologue(p, maxLen)) return false;
    const size_t limit = maxLen < 1024 ? maxLen : 1024;
    const size_t len = functionScanExtent(p, limit, decode);
    if (len < 0x100) return false;
    return hasIndirectCallDisp32(p, len, 0x1B8, decode) &&
           hasIndirectCallDisp32(p, len, 0x200, decode) &&
           hasDisp32Operand(p, len, 0xC90, decode) &&
           hasZeroQwordDisp8(p, len, 0x70, decode);
}

// The compiler moves the timeout and retirement blocks independently.
// Search only at decoded boundaries inside each resolved method.
template<size_t N>
inline const uint8_t *uniqueBlock(const uint8_t *p, size_t length, const uint8_t (&bytes)[N],
                                  size_t trailing, Decode decode) {
    if (!p || !decode || !isPrologue(p,length)) return nullptr;
    const size_t extent = functionScanExtent(p,length < 768 ? length : 768,decode);
    const uint8_t *found = nullptr;
    for (size_t i=0; i<extent;) {
        if (extent-i >= N && extent-i-N >= trailing && !memcmp(p+i,bytes,N)) {
            if (found) return nullptr;
            found = p+i;
        }
        const size_t n = decode(p+i,extent-i);
        if (!n || n>extent-i) return nullptr;
        i += n;
    }
    return found;
}

inline uintptr_t relativeTarget(const uint8_t *operand) {
    const auto displacement = static_cast<int32_t>(readU32(operand));
    return reinterpret_cast<uintptr_t>(operand+4) + static_cast<uintptr_t>(static_cast<intptr_t>(displacement));
}

inline bool verifyFailureSignal(const uint8_t *finish, size_t finishLen,
                                const uint8_t *signal, size_t signalLen,
                                const uint8_t *restart, size_t restartLen, Decode decode) {
    // Native timeout branch, request type 3, event machine and stamp arguments.
    static const uint8_t timeout[] {0x3d,0xd6,2,0,0xe0,0x74,6,0x85,0xc0,0x75,0xe0,0xeb,0x12,
        0x4c,0x89,0xf7,0xbe,3,0,0,0,0x44,0x89,0xe2,0xe8};
    static const uint8_t entry[] {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x41,0x54,0x53,0x41,
        0x89,0xd7,0x41,0x89,0xf6,0x48,0x89,0xfb,0x48,0x8b,0x7f,0x50,0xe8};
    static const uint8_t dispatch[] {0x48,0x8b,0x83,0x98,0,0,0,0x46,0x39,0x34,0xb8,0x7d,0x67,
        0x46,0x89,0x34,0xb8,0x48,0x8b,0xbb,0x80,0,0,0,0x48,0x8b,7,0x31,0xf6,0x31,0xd2,0x31,
        0xc9,0xff,0x90,0xd8,1,0,0};
    static const uint8_t retire[] {0x48,0x8b,0x83,0x98,0,0,0,0x48,0x63,0x8b,0x90,0,0,0,0x31,0xd2,
        0x89,0x14,0x88,0x89,0x93,0x94,0,0,0,0x8b,0x43,0x30,0x89,0x83,0x90,0,0,0};
    static const uint8_t lockCall[] {0x48,0x8b,0x7b,0x50,0xe8};
    static const uint8_t unlock[] {0x48,0x8b,0x7b,0x50,0x5b,0x41,0x5c,0x41,0x5e,0x41,0x5f,0x5d,0xe9};
    // The signal method is identical in both donors, including the branch
    // from the priority comparison to the common unlock tail.
    if (!signal || signalLen < 0x101 + sizeof(unlock) + 4 ||
        memcmp(signal,entry,sizeof(entry)) || memcmp(signal+0x8d,dispatch,sizeof(dispatch)) ||
        memcmp(signal+0x101,unlock,sizeof(unlock))) return false;
    const auto *call = uniqueBlock(finish,finishLen,timeout,4,decode);
    if (!call || relativeTarget(call+sizeof(timeout)) != reinterpret_cast<uintptr_t>(signal)) return false;
    constexpr size_t lockSize = sizeof(lockCall)+4;
    const auto *clear = uniqueBlock(restart,restartLen,retire,lockSize,decode);
    if (!clear || size_t(clear-restart) < lockSize) return false;
    const auto *release = clear+sizeof(retire);
    return !memcmp(clear-lockSize,lockCall,sizeof(lockCall)) &&
           !memcmp(release,lockCall,sizeof(lockCall)) &&
           relativeTarget(clear-4) == relativeTarget(signal+sizeof(entry)) &&
           relativeTarget(release+sizeof(lockCall)) == relativeTarget(signal+0x101+sizeof(unlock));
}

inline bool verifyAll(const uint8_t *hfc, size_t hfcAvail, uintptr_t hfcAddr,
                      const uint8_t *rc, size_t rcAvail, uintptr_t rcAddr,
                      const uint8_t *fr, size_t frAvail,
                      Decode decode) {
    if (!hfc || !rc || !fr || !decode) return false;
    return verifyHandleFinishChannelRestart(hfc, hfcAvail, hfcAddr, rcAddr, decode) &&
           verifyRestartChannel(rc, rcAvail, decode) &&
           verifyFIFORestart(fr, frAvail, decode);
}
}
#endif
