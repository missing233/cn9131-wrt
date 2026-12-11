#!/usr/bin/env python3
"""Keep a local packet's own fwmark in sfos_hooks.ko (check_update_sfos_mark_localout).

The vendor LOCAL_OUT hook (priority -199, before mangle) replaces the low 16 bits of
skb->mark with the conntrack mark (original direction) or the ingress gateway mark (reply
direction), clearing SO_MARK, ping -m and raw-table marks. Patched, a non-zero low half is
kept unless the packet is xfrm-transformed; otherwise the vendor value is written as before.
In-place rewrite: file length, sections, relocations and the ORC table do not change.

mark_localout.py VENDOR_KO OUTPUT_KO    (source and output may be the same path; an already
patched input is written unchanged, anything else is refused)
"""
import argparse
import hashlib
from pathlib import Path
import stat

VENDOR_SHA256 = '334f9cb2da31f1909aebbb6c1d382338e4d928bba8ecb5d481de36e98f97a8fd'
PATCHED_SHA256 = '2c397e79dd6cd47844049e4e4425721686139aba0b83bc7bcdc965e1f3d75c42'
TEXT = 0x70     # .text file offset; addresses below are .text offsets
BLOCKS = (
    ('orig/reply decision and store', 0x17a4,
     '83fd0277358b83a0000000418b9424a800000089c181e100f0000081f9001000000f84b40000006631c00fb7d209d08983a0000000',
     '83fd028b83a0000000772f418b9424a80000006685c07416f6433c047510f6433801750a83fd02770ce9ad000000668993a0000000'),
    ('reply: inmark into edx, join the decision', 0x17de,
     '498b8424b00000000fb7809e000000668983a0000000',
     '498b9424b00000000fb7929e000000ebc80f1f440000'),
    ('DGD probe test moved after the xfrm test', 0x187f,
     'f6433c040f8542fffffff64338010f8538ffffff',
     '88e180e1f080f9100f854cffffff660f1f440000'),
)


def patch(data):
    digest = hashlib.sha256(data).hexdigest()
    if digest == PATCHED_SHA256:
        return bytes(data)
    if digest != VENDOR_SHA256:
        raise ValueError(f'unexpected input sha256={digest}')
    result = bytearray(data)
    for what, addr, before, after in BLOCKS:
        before, after = bytes.fromhex(before), bytes.fromhex(after)
        off = TEXT + addr
        if len(before) != len(after) or data[off:off + len(before)] != before:
            raise ValueError(f'byte mismatch at .text {addr:#x} ({what})')
        result[off:off + len(after)] = after
    if hashlib.sha256(result).hexdigest() != PATCHED_SHA256:
        raise ValueError('patched sha256 mismatch')
    return bytes(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    try:
        result = patch(args.source.read_bytes())
        mode = stat.S_IMODE(args.source.stat().st_mode)
        args.output.write_bytes(result)
        args.output.chmod(mode)
        if hashlib.sha256(args.output.read_bytes()).hexdigest() != PATCHED_SHA256:
            raise ValueError('output readback mismatch')
    except (OSError, ValueError) as error:
        parser.exit(1, f'{error}\n')
    print(f'{PATCHED_SHA256}  {args.output}')


if __name__ == '__main__':
    main()
