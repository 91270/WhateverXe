// The fixed donor truncates GDRST to eight bits before testing the engine
// domain. VECS uses bit 13. Match the complete domain, and do not enter native
// context replay while that domain still reports reset in progress.
#ifndef KERN_TGL_RESET_POLL_HPP
#define KERN_TGL_RESET_POLL_HPP
#include <stdint.h>
namespace TGLResetPoll {
// Linux v6.12 gen6_hw_domain_reset waits 2000 us for the selected GDRST mask.
// The read cap also bounds a stalled clock. The caller owns native forcewake
// and the recovery context; this helper neither resumes nor retires any job.
// The qualified donor ring initializers use RCS/CCS=2, BCS=4,
// VCS=0x20/0x80, VECS=0x2000. No other reset domain is supported here.
inline bool validDomain(uint32_t mask) {
    return mask==2 || mask==4 || mask==0x20 || mask==0x80 || mask==0x2000;
}
template<class IO> bool wait(IO &io,uint32_t mask) {
    if(validDomain(mask)) {
        const auto start=io.now();
        for(unsigned n=0;n<201;++n) {
            const auto status=io.read(0x941c);
            const auto scratch=io.read(0xcec4);
            // An all-ones readback is not a usable reset or scratch receipt.
            // Do not acknowledge reset or propagate invalid scratch bits
            // into writes. Permit transient reads to recover within the
            // original bound, without changing the native success path.
            if(status!=UINT32_MAX && scratch!=UINT32_MAX) {
                if(scratch&1) {
                    io.write(0x4100,0xf0f0b1b1);
                    io.write(0x4104,0xf0f0b2b2);
                    io.write(0xcec4,scratch&~1U);
                }
                if(!(status&mask))return true;
            }
            if(n==200 || io.now()-start>=2000000)break;
            io.delay();
        }
    }
    // Native already asserted its domain and changed clock control before
    // this helper. Keep its existing cleanup and false/forcewake exit.
    // Never clear GDRST or manufacture completion on invalid input/timeout.
    io.write(0x4a08,0x40000);
    return false;
}
}
#endif
