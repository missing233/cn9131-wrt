#!/usr/bin/env python3
"""Fix the IPv6 DSCP byte order in the pinned Armada USFP binary."""
import argparse
import hashlib
from pathlib import Path
import stat

ORIGINAL_SHA256 = 'bbe194cc184736275f7249a860aceee2c7b6e02c4485fa905ca6486d1efcd8f9'
PATCHED_SHA256 = 'e622c5913cb9847dd72cfac5ddd9274dcb7a9a47a347b229362be4044206bdfe'
# Each virtual address maps to file offset address - 0x400000 in the pinned ELF.
PATCHES = (
    ('worker_ordered', 0x4767d0,
     bytes.fromhex('a36f40f9001c0a53416963b8216404120000012a406923b8'),
     bytes.fromhex('a36f40f9416963b82108c05a01140a332108c05a416923b8')),
    ('proc_from_ips', 0x473628,
     bytes.fromhex('816b7ab8001c0a53216404120000012a806b3ab8'),
     bytes.fromhex('816b7ab82108c05a01140a332108c05a816b3ab8')),
)


def patch(data):
    digest = hashlib.sha256(data).hexdigest()
    if digest != ORIGINAL_SHA256:
        raise ValueError(f'usfp: unexpected input sha256={digest}')
    result = bytearray(data)
    for name, address, before, after in PATCHES:
        offset = address - 0x400000
        if data[offset:offset + len(before)] != before:
            raise ValueError(f'usfp: instruction mismatch in {name} at offset={offset:#x}')
        result[offset:offset + len(before)] = after
    if hashlib.sha256(result).hexdigest() != PATCHED_SHA256:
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
