#!/usr/bin/env python3
"""Skip the MAC filter replay after rte_eth_dev_start in the pinned Armada USFP.

The mrvl PMD keeps its filters across dev_stop, and MUSDK counts every replayed multicast address
against a limit of 21 with no duplicate check, so repeated speed changes exhaust it.

Input: the output of esp_key.py.
"""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import stat

_spec = importlib.util.spec_from_file_location('esp_key', Path(__file__).resolve().parent / 'esp_key.py')
esp_key = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(esp_key)

ORIGINAL_SHA256 = esp_key.PATCHED_SHA256
PATCHED_SHA256 = '25161329ba6731b673cf59dda17ed4861f5ed1e3c129189cfdd6ad5e7b41a306'
SITE = 0x4d0ce8			# rte_eth_dev_start after dev_start: bl rte_eth_dev_mac_restore.isra.5 (0x4cda88)
RESTORE = 0x4cda88
# (name, virtual address, before, after); file offset = address - 0x400000 (first LOAD)
PATCHES = (
    ('mac restore call', SITE, bytes.fromhex('68f3ff97'), bytes.fromhex('1f2003d5')),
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
