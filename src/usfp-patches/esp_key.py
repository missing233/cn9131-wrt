#!/usr/bin/env python3
"""Look inbound SAs up by a shared port for bond slaves and bridge ports (pinned Armada USFP).

The lookup port comes from a map that agent.so fills (esp_key.S); the packet keeps its own LIF.

Input: the output of ttl_set.py.
"""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import stat

_spec = importlib.util.spec_from_file_location('ttl_set', Path(__file__).resolve().parent / 'ttl_set.py')
ttl_set = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ttl_set)

ORIGINAL_SHA256 = ttl_set.PATCHED_SHA256
PATCHED_SHA256 = '6bee86d5e023e2d58cd01a26e8e2cd79da848718dc4d31395a10e58a086ab9f1'
SITE = 0x477a58
BLOCK = 0x587f00
MAP = 0x724900		# agent.so's table, past the end of .bss (0x7248d8)
MAP_SIZE = 0x184	# byte[128], u32 slots in use, u32 slot[64]
MAP_SLOTS = MAP + 0x84
SLOTS = 64
BLOCK_CODE = bytes.fromhex(
    '0e6c4cd3df010271e20000540f2089d24f0ea0f2e3696e3883003837430000346e040051cebefb17'
    '00484092601860b3e38140b9ef1102916304007103010054ee5963b8ce01004a8effff36df49007241ffff54'
    'ce651353f3ffff17039860d30e484cd303feff346e040051eeffff17')
# (name, virtual address, before, after); file offset = address - 0x400000 (first LOAD)
PATCHES = (
    ('lookup port', SITE, bytes.fromhex('0e6c4cd3'), bytes.fromhex('2a410414')),
    ('block', BLOCK, bytes(len(BLOCK_CODE)), BLOCK_CODE),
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
