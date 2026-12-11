#!/usr/bin/env python3
"""Key the microflow of a decrypted frame by its SA in the pinned Armada USFP.

The SA handle and revision go into the eight unused key bytes, so a clear frame with the inner
tuple of a tunnel flow does not hit that flow's microflow.

Input: the output of svc_in_worker.py.
"""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import stat

_spec = importlib.util.spec_from_file_location('svc_in_worker', Path(__file__).resolve().parent / 'svc_in_worker.py')
svc_in_worker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(svc_in_worker)

ORIGINAL_SHA256 = svc_in_worker.PATCHED_SHA256
PATCHED_SHA256 = 'bc22bc5c34802e9e6d09b782ca8d63b9ef42f3794f11385b3023930e76ca3883'
SITE = 0x4762d4		# worker_ordered: str w0, [x29, #0x168], the key LIF
BLOCK = 0x587fc0
BLOCK_CODE = bytes.fromhex('a06b01b938010034405f45f900b040f9020700510fa580524000af9b007441790043002aa0a301b9bcb8fb17')
# (name, virtual address, before, after); file offset = address - 0x400000 (first LOAD)
PATCHES = (
    ('key lif', SITE, bytes.fromhex('a06b01b9'), bytes.fromhex('3b470414')),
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
