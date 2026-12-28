"""Check the actual recovery installer predicates on an extracted IOAF image."""
import hashlib
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
image, hde = map(Path, sys.argv[1:])
blob = image.read_bytes()
layouts = {
    'a44014a6b1a8f73dc1ff76be722e37e7e1654f2e917558403f383ff6e0672702': '24H232',
    '3c5b7a158dbfb5cc8f2884463317bfb3d6225ae8d1982615a23ed94cc2bde5ee': '25G342',
}
build = layouts[hashlib.sha256(blob).hexdigest()]
assert struct.unpack_from('<II', blob) == (0xfeedfacf, 0x1000007)
assert struct.unpack_from('<I', blob, 32)[0] == 0x19 and blob[40:47] == b'__TEXT\0'
base, _, off, size = struct.unpack_from('<4Q', blob, 56)
assert off == 0 and size <= len(blob)
symbols = subprocess.check_output(['nm', '-n', str(image)], text=True)
names = ['__ZN20IOAccelEventMachine226handleFinishChannelRestartEiij',
         '__ZN20IOAccelEventMachine215restart_channelEv',
         '__ZN19IOAccelFIFOChannel27restartEv',
         '__ZN24IOAccelEventMachineFast219finishEventUnlockedEP12IOAccelEvent',
         '__ZN20IOAccelEventMachine219signalHardwareErrorE15eRestartRequesti']
offsets = []
for name in names:
    address, = re.findall(r'^([0-9a-f]+) T ' + name + '$', symbols, re.M)
    offsets.append(int(address, 16) - base)
assert all(0 <= value < size for value in offsets)

source = (root/'WhateverXe/kern_xe.cpp').read_text()
decoder = re.search(r'static size_t xeInstructionSize\(.*?\n\}', source, re.S)[0]
decoder = decoder.replace('Disassembler::hde_t', 'hde64s').replace(
    'Disassembler::hdeDisasm(reinterpret_cast<uintptr_t>(code),', 'hde64_disasm(code,')
code = r'''
#include <cassert>
#include <cstdlib>
#include <cstdio>
#include <fstream>
#include <vector>
#include "hde64.h"
#include "kern_ioaf_recovery_contract.hpp"
DECODER
int main(int argc, char **argv) {
    assert(argc == 7);
    std::ifstream file(argv[1], std::ios::binary);
    std::vector<uint8_t> data(std::istreambuf_iterator<char>(file), {});
    const auto at = [&](int i) { return data.data() + strtoul(argv[i], nullptr, 10); };
    const auto end = data.data() + data.size();
    auto h = at(2), rc = at(3), fifo = at(4), finish = at(5), signal = at(6);
    using namespace IOAFRecoveryContract;
    bool routes = verifyAll(h,end-h,uintptr_t(h),rc,end-rc,uintptr_t(rc),
                            fifo,end-fifo,xeInstructionSize);
    bool handoff = verifyFailureSignal(finish,end-finish,signal,end-signal,rc,end-rc,xeInstructionSize);
    // A valid method in the wrong role and incomplete input must fail closed.
    assert(!verifyFailureSignal(finish,end-finish,signal,end-signal,fifo,end-fifo,xeInstructionSize));
    assert(!verifyFailureSignal(finish,end-finish,signal,end-signal,rc,0x100,xeInstructionSize));
    assert(!verifyFailureSignal(finish,0x80,signal,end-signal,rc,end-rc,xeInstructionSize));
    printf("IOAF routes=%d failureSignal=%d\n", routes, handoff);
    return !(routes && handoff);
}
'''
with tempfile.TemporaryDirectory() as folder:
    d = Path(folder)
    subprocess.run(['clang', '-c', str(hde), '-o', str(d/'hde.o')], check=True)
    subprocess.run(['clang++', '-std=c++17', '-I'+str(root/'WhateverXe'), '-I'+str(hde.parent),
                    str(d/'hde.o'), '-x', 'c++', '-', '-o', str(d/'check')],
                   input=code.replace('DECODER', decoder), text=True, check=True)
    subprocess.run([str(d/'check'), str(image), *map(str, offsets)], check=True)
print('PASS: IOAF recovery handoff', build)
