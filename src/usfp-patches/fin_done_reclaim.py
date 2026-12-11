#!/usr/bin/env python3
"""Hand a TCP connection back to the host on the ACK that completes its close (pinned Armada USFP).

The vendor keeps the connection offloaded until its microflow timer expires, about a second later.

Input: the output of natt_port.py.
"""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import stat

_spec = importlib.util.spec_from_file_location('natt_port', Path(__file__).resolve().parent / 'natt_port.py')
natt_port = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(natt_port)

ORIGINAL_SHA256 = natt_port.PATCHED_SHA256
PATCHED_SHA256 = '6cd26cc1a19e9d68ba22e4ad47fa58d4ffec10e9378620e35d14d4d6de1977e0'
SITE = 0x47c78c		# worker_ordered: b 0x47a648 after fin_state = 4 and FIN_DONE++
HAND_BACK = 0x47c080	# worker_ordered: connection state = reclaim pending, packet to the host
# (name, virtual address, before, after); file offset = address - 0x400000 (first LOAD)
PATCHES = (
    ('close complete', SITE, bytes.fromhex('aff7ff17'), bytes.fromhex('3dfeff17')),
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
