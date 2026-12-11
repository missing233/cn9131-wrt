#!/usr/bin/env python3
"""Check that every rdinit= in grub.cfg names an executable entry of initrd.cpio.

Usage: check-rdinit.py grub.cfg initrd.cpio
"""
import re
import sys


def entries(blob):
    pos, out = 0, {}
    while pos + 110 <= len(blob):
        if blob[pos:pos + 6] != b'070701':
            raise SystemExit('bad cpio magic at %d' % pos)
        f = [int(blob[pos + 6 + 8 * i:pos + 14 + 8 * i], 16) for i in range(13)]
        mode, size, nlen = f[1], f[6], f[11]
        name = blob[pos + 110:pos + 110 + nlen - 1].decode()
        pos = (pos + 110 + nlen + 3) & ~3
        data = blob[pos:pos + size]
        pos = (pos + size + 3) & ~3
        if name == 'TRAILER!!!':
            break
        out[name.lstrip('/')] = (mode, data)
    return out


def main(cfg, cpio):
    ents = entries(open(cpio, 'rb').read())
    targets = set(re.findall(r'\brdinit=(\S+)', open(cfg).read()))
    if not targets:
        raise SystemExit('no rdinit= in %s' % cfg)
    bad = 0
    for t in sorted(targets):
        name, hops = t.lstrip('/'), 0
        while name in ents and ents[name][0] & 0o170000 == 0o120000 and hops < 8:
            tgt = ents[name][1].decode()
            name, hops = (tgt if tgt.startswith('/') else 'bin/' + tgt).lstrip('/'), hops + 1
        ok = name in ents and ents[name][0] & 0o170000 == 0o100000 and ents[name][0] & 0o111
        print('rdinit=%s -> %s' % (t, 'ok' if ok else 'MISSING or not executable'))
        bad += not ok
    sys.exit(1 if bad else 0)


main(*sys.argv[1:3])
