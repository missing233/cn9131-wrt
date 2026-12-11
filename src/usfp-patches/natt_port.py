#!/usr/bin/env python3
"""Accept inbound ESP-in-UDP on any UDP port in the pinned Armada USFP.

The vendor code asks the SPI table only for destination port 4500; patched, any port goes to the
lookup while the host sets FP_FW_CFG_NATT_PORTS.

Input: the output of misc_pool.py.
"""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import stat

_spec = importlib.util.spec_from_file_location('misc_pool', Path(__file__).resolve().parent / 'misc_pool.py')
misc_pool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(misc_pool)

ORIGINAL_SHA256 = misc_pool.PATCHED_SHA256
PATCHED_SHA256 = '8db4ce15e0a1f60bb37ed1b281c80e7829a174bb0eac6656d62b60817ef37cb6'
GATE_SITE = 0x477a20	# worker_ordered: cmp w3, w13, the destination port against 4500
GATE = 0x587e60
NATT_PORTS = 0x4000	# FP_FW_CFG_NATT_PORTS (usfp_firewall 0111)
GATE_CODE = bytes.fromhex('7f000d6b80000054430f40b963007037c3044079ecbefb17ecbefb17')
# (name, virtual address, before, after); file offset = address - 0x400000 (first LOAD)
PATCHES = (
    ('gate site', GATE_SITE, bytes.fromhex('7f000d6b'), bytes.fromhex('10410414')),
    ('gate', GATE, bytes(len(GATE_CODE)), GATE_CODE),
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
