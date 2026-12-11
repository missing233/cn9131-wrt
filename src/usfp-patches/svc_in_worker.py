#!/usr/bin/env python3
"""Run three forwarding workers in the pinned Armada USFP, the service function in the last one.

The vendor start line (-s 0x8 -w 0x6) is kept. The patch also widens the PP2 RSS table to 32 rows,
grows the WIRE pool by 16384 buffers and lets a third worker run without a crypto lane; see
svc_in_worker.S for the sites.

Input: the output of mac_restore.py.
"""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import stat

_spec = importlib.util.spec_from_file_location('mac_restore', Path(__file__).resolve().parent / 'mac_restore.py')
mac_restore = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mac_restore)

ORIGINAL_SHA256 = mac_restore.PATCHED_SHA256
PATCHED_SHA256 = 'f1416d027917e444aa2776a66cfe5f69a3c901e934e0487b7b126087efdd7521'
EAL_S = 0x4bd0e0		# eal_parse_common_option, case 's'
OPT_W = 0x406164		# main, -w: str x0, [x29, #0x90]
SVC_CHECK = 0x407110		# main: bl rte_service_lcore_count
LOOP_TOP = 0x49f858		# pmode_poll_worker_loop: ldrb w1, [x25]
RSS_WIDTH = 0x41a2b4		# pp2_port_open: mov w1, #0; b.eq
WIRE_POOL = 0x415a30		# pmode_poll_init_ports: mov w1, w20
CRYPTO_MAX = 0x4165cc		# pmode_poll_init: cmp w1, #2
PRIV_SIZE = 0x4166b0		# pmode_poll_init: mov x23, #0xa88
LANE_TEST = 0x49fde4		# pmode_poll_worker_loop: ldr x2, [x0, #0x340]
NO_LANE = 0x49fdf4		# pmode_poll_worker_loop, past the dequeue test
BLOCK = 0x587e84		# after the old esp_key block (0x587e60-0x587e83 stays zero)
SVC_FUNC = 0x48bc88		# app_service_func
WIRE_EXTRA = 0x4000
BLOCK_CODE = bytes.fromhex(
    'a15645b9a1ba08b9bf4a09b933fbf917'								# service identity of lcore 0
    '00007db2a04b00f995f8f917'									# worker mask | 8
    '225745b9a30240b9420400517f00026ba1010054202740f9001c038b000002910100809201fc9fc8'	# last worker: slot offline
    '43d03bd57f1000b9e00319aa6d0ffc9743d03bd5a48a74b9641000b9'					# service as lcore 0
    '202740f9210340395c5efc17'									# back to the loop
    '3f04007108f88b5402a041f9bb5ffc17')								# lane test: index > 1 has no lane
BLOCK_MASK = BLOCK + 0x10
BLOCK_SERVICE = BLOCK + 0x1c
BLOCK_LANE = BLOCK + 0x6c
# (name, virtual address, before, after); file offset = address - 0x400000 (first LOAD)
PATCHES = (
    ('eal -s', EAL_S, bytes.fromhex('b51300f94b9bff97f50300aa'), bytes.fromhex('17008052b35341a9fdfcff17')),
    ('worker mask', OPT_W, bytes.fromhex('a04b00f9'), bytes.fromhex('4c070614')),
    ('service lcore check', SVC_CHECK, bytes.fromhex('56130394'), bytes.fromhex('5d030614')),
    ('worker loop top', LOOP_TOP, bytes.fromhex('21034039'), bytes.fromhex('92a10314')),
    ('rss width', RSS_WIDTH, bytes.fromhex('0100805200010054'), bytes.fromhex('a100805208000014')),
    ('wire pool', WIRE_POOL, bytes.fromhex('e103142a'), bytes.fromhex('81124011')),
    ('crypto max', CRYPTO_MAX, bytes.fromhex('3f080071'), bytes.fromhex('3f0c0071')),
    ('private block size', PRIV_SIZE, bytes.fromhex('175181d2'), bytes.fromhex('175281d2')),
    ('lane test', LANE_TEST, bytes.fromhex('02a041f9'), bytes.fromhex('43a00314')),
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
