#!/usr/bin/env python3
"""Add 8192 buffers to the MISC mbuf pool of the pinned Armada USFP.

The four out queues of giu-0 can hold 4 * 2047 sent MISC buffers; a smaller pool stalls the
worker that runs the host queues.

Input: the output of mflow_sa.py.
"""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import stat

_spec = importlib.util.spec_from_file_location('mflow_sa', Path(__file__).resolve().parent / 'mflow_sa.py')
mflow_sa = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mflow_sa)

ORIGINAL_SHA256 = mflow_sa.PATCHED_SHA256
PATCHED_SHA256 = 'd98fd781960397bb8774f1b76091ac16a8b97e8124de8bf2275a007037eacc66'
SITE = 0x415a78		# pmode_poll_init_ports: mov w1, w23, the count of the "MISC mpool" create
EXTRA = 8192
# (name, virtual address, before, after); file offset = address - 0x400000 (first LOAD)
PATCHES = (
    ('misc pool', SITE, bytes.fromhex('e103172a'), bytes.fromhex('e10a4011')),
)


def patch(data, original=ORIGINAL_SHA256, patched=PATCHED_SHA256):
    digest = hashlib.sha256(data).hexdigest()
    if digest != original:
        raise ValueError(f'usfp: unexpected input sha256={digest}')
    result = bytearray(data)
    for name, address, before, after in PATCHES:
        offset = address - 0x400000
        if data[offset:offset + len(before)] != before:
            raise ValueError(f'usfp: byte mismatch in {name} at offset={offset:#x}')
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
