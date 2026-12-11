#!/usr/bin/env python3
"""Forward offloaded TCP segments below the window instead of punting them (pinned Armada USFP).

As tcp_in_window() does, a segment whose end or ACK is below the window is accepted without a
state update; one above it still goes to the host.

Input: the usfp output of rc1_retrans.py.
"""
import argparse
import hashlib
from pathlib import Path
import stat

import rc1_retrans

ORIGINAL_SHA256 = rc1_retrans.PATCHED_SHA256
PATCHED_SHA256 = 'e2c1c3cd7c42c2c7238a13f7411f9690a4245c879c5efec1e12c11502e652247'
# virtual address -> file offset: address - 0x400000 (first LOAD of the pinned ELF)
PATCHES = (
    ('worker_ordered', 0x47cbcc,
     bytes.fromhex('e903092acd02094b290080522d010d4bad01050bbf010071cd3aff54a9c340b90d3a8052'
                   '2d00a0723f010d6b29218d1aed03292aad01124bbf01032ba539ff544d02094b29008052'
                   '2d010d4bad01030bbf010071ed38ff54'),
     bytes.fromhex('a9c340b90d3a80522d00a0723f010d6b29218d1aed03292aad01124bbf01032b853aff54'
                   '4d02094b6d000d4bad050011bf010071ed000054a9cb40b9cd02094bad000d4bad050011'
                   'bf0100716c000054120080526ff6ff17')),
)


def patch(data, original=ORIGINAL_SHA256, patched=PATCHED_SHA256):
    digest = hashlib.sha256(data).hexdigest()
    if digest != original:
        raise ValueError(f'usfp: unexpected input sha256={digest}')
    result = bytearray(data)
    for name, address, before, after in PATCHES:
        offset = address - 0x400000
        if data[offset:offset + len(before)] != before:
            raise ValueError(f'usfp: instruction mismatch in {name} at offset={offset:#x}')
        result[offset:offset + len(before)] = after
    if hashlib.sha256(result).hexdigest() != patched:
        raise ValueError('usfp: patched sha256 mismatch')
    return bytes(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    try:
        result = patch(args.source.read_bytes())
        mode = stat.S_IMODE(args.source.stat().st_mode)
        args.output.write_bytes(result)
        args.output.chmod(mode)
        if hashlib.sha256(args.output.read_bytes()).hexdigest() != PATCHED_SHA256:
            raise ValueError('usfp: output readback mismatch')
    except (OSError, ValueError) as error:
        parser.exit(1, f'{error}\n')
    print(f'{PATCHED_SHA256}  {args.output}')


if __name__ == '__main__':
    main()
