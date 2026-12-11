#!/usr/bin/env python3
"""Apply the TTL / hop limit action of a microflow in the pinned Armada USFP.

The action word is described in ttl_set.S; it replaces the plain decrement of routed microflows.

Input: the output of tcp_window_ignore.py.
"""
import argparse
import hashlib
from pathlib import Path
import stat

import tcp_window_ignore

ORIGINAL_SHA256 = tcp_window_ignore.PATCHED_SHA256
PATCHED_SHA256 = 'ab0ff463d837e660023aac036f9abc1c7a0e24502885ceeb00ba697040cd735e'
BLOCK = 0x587d40
BLOCK_CODE = bytes.fromhex(
    '610740b97b2f4079217c19535b00683621001932bb0058365b00603621001832210017320200001401008052a1'
    'c700797b2b0012bbc30079a1674739410418363b040034a1bf41b9210c1c123f40007161000054012140390200'
    '0014011d40395b005037210400517b004837611f00120b000014fb0040377b1f001221001b0bfb1f80523f001b'
    '6b21909b1a040000147b1f001221001b6b21a09f1abbc34079bb0050363f0400714800005493c0fb1721040051'
    '21001832a1c30079b3bf41b932bafb17bfc30079b3bf41b92fbafb17001d4039a1c34079000400513f00187220'
    '10801a001d003968bafb1700214039a1c34079000400513f0018722010801a00210039a1c7407981004836800e'
    '40f9202462b3800e00f953c5fb17')
# (name, virtual address, before, after); file offset = address - 0x400000 (first LOAD)
PATCHES = (
    ('prepare', 0x4766c4, bytes.fromhex('b3bf41b9'), bytes.fromhex('9f450414')),
    ('ipv6 decrement', 0x4767bc, bytes.fromhex('001d4039'), bytes.fromhex('95450414')),
    ('ipv4 decrement', 0x479398, bytes.fromhex('00214039'), bytes.fromhex('a53a0414')),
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
