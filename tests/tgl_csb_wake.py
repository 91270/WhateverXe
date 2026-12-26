"""Check the opt-in CSB wake contract against the original TGL image, read-only."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
donor = Path(sys.argv[1]).resolve()
expected = '6c8ab6cce50b9529679ee4fdf5b1c37d091677d945076f41cb4b7f8196c51449'
if hashlib.sha256(donor.read_bytes()).hexdigest() != expected:
    raise SystemExit('unsupported AppleIntelTGLGraphics image')
symbols = subprocess.check_output(['nm', '-n', str(donor)], text=True)
for address, name in [
    (0x38074, '__ZN12IGScheduler527resetCommandStreamersOnWakeEv'),
    (0x3A292, '__ZN26IGHardwareCommandStreamer511resetOnWakeEv'),
    (0x28C2A, '__ZN16IntelAccelerator13SafeForceWakeEbj'),
    (0x3C854, '__ZN26IGHardwareCommandStreamer522csbProcessActiveToIdleEPK28SGfxContextStatusBufferEntry'),
    (0x3C3E6, '__ZL27ContextStatusBufferValidateRK15IGHwCsExecList5PK28SGfxContextStatusBufferEntry'),
    (0xD7730, '__ZL11kIGHwCsDesc'),
]:
    if not any(row.startswith(f'{address:016x} ') and row.endswith(' '+name)
               for row in symbols.splitlines()):
        raise SystemExit(f'unexpected native symbol {name}')

# No native code execution, invented slots, or MMIO. Confirm each actual
# descriptor selects the corresponding TGL EXECLIST_STATUS from PRM vol. 2c.
source = r"""
#include "kern_tgl_csb_wake.hpp"
#include <fstream>
#include <iterator>
#include <vector>
int main(int argc, char **argv) {
    std::ifstream stream(argv[1], std::ios::binary);
    std::vector<uint8_t> image(std::istreambuf_iterator<char>(stream), {});
    if (image.size() < 0xD7730+6*0x79 || !TGLCSBWake::known(image.data(),image.size())) return 1;
    constexpr uint32_t status[] {0x2234,0x1A234,0x22234,0x1C0234,0x1D0234,0x1C8234};
    for (unsigned i=0;i<6;++i) {
        const auto d=image.data()+0xD7730+i*0x79;
        auto field=[&](unsigned at) {uint32_t v; memcpy(&v,d+at,4); return v;};
        if (d[0]!=i || TGLCSBWake::statusRegister(d[0],field(0x25),field(0x29),
                field(0x39),0x1000000)!=status[i]) return 2;
    }
}
"""
with tempfile.TemporaryDirectory() as tmp:
    binary = Path(tmp)/'check'
    subprocess.run(['clang++','-std=c++17','-I'+str(root/'WhateverXe'),'-x','c++','-',
                    '-o',str(binary)], input=source, text=True, check=True)
    subprocess.run([str(binary),str(donor)],check=True)
print('PASS TGL wake instruction sites, call targets and six engine descriptors')
