#!/usr/bin/env python3
"""Stop the Armada USFP from reclaiming TCP connections after 10 identical ACKs.

The retrans counter saturates at 255 instead.

Input: the output of ipv6_dscp.py. usfp_rh.ko is patched from the vendor file.
"""
import argparse
import hashlib
from pathlib import Path
import stat

import ipv6_dscp

TARGETS = {
    # worker_ordered; the first LOAD maps vaddr 0x400000 to file offset 0
    'usfp': (ipv6_dscp.PATCHED_SHA256,
             '6da45f7fd9a4811da428457f399fa69391115d816c693f70f08bc7b81fbdaab7', (
                 ('cmp w1,#9 -> cmp w1,#0xfe', 0x7cb54, '3f240071', '3ff80371'),
                 ('mov w0,#2 (reclaim) -> b 0x47a5dc (forward, no increment)',
                  0x7cb5c, '40008052', 'a0f6ff17'))),
    # conn_tcp_max_retrans, used by CONN_TRACK of x86 slow-path packets; .text at file 0x1cd0
    'usfp_rh.ko': ('44175cc0c74440f06ca820cb29c24637f62661bfd20d9b4cb31fb9c19332c753',
                   'ca337e3f14961ee51c5514d68340cb4761379b5ab86e0d0e8148e40270fd9700', (
                       ('.text 6744 cmp w1,#9 -> cmp w1,#0xfe', 0x8414, '3f240071', '3ff80371'),
                       ('.text 6748 b.hi 66fc (return 1) -> b.hi 6750 (return 0, no increment)',
                        0x8418, 'a8fdff54', '48000054'))),
}
PATCHED_SHA256 = TARGETS['usfp'][1]


def patch(name, data):
    want, out, patches = TARGETS[name]
    digest = hashlib.sha256(data).hexdigest()
    if digest != want:
        raise ValueError(f'{name}: unexpected input sha256={digest}')
    result = bytearray(data)
    for what, offset, before, after in patches:
        before, after = bytes.fromhex(before), bytes.fromhex(after)
        if data[offset:offset + len(before)] != before:
            raise ValueError(f'{name}: instruction mismatch at offset={offset:#x} ({what})')
        result[offset:offset + len(after)] = after
    if hashlib.sha256(result).hexdigest() != out:
        raise ValueError(f'{name}: patched sha256 mismatch')
    return bytes(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('target', choices=sorted(TARGETS))
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    out = TARGETS[args.target][1]
    try:
        result = patch(args.target, args.source.read_bytes())
        mode = stat.S_IMODE(args.source.stat().st_mode)
        args.output.write_bytes(result)
        args.output.chmod(mode)
        if hashlib.sha256(args.output.read_bytes()).hexdigest() != out:
            raise ValueError(f'{args.target}: output readback mismatch')
    except (OSError, ValueError) as error:
        parser.exit(1, f'{error}\n')
    print(f'{out}  {args.output}')


if __name__ == '__main__':
    main()
