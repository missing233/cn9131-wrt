#!/usr/bin/env python3
"""Build the external initrd: python3 mkcpio.py init-script busybox applets out.cpio

The initrd is self-contained (static busybox, /bin/sh, /dev/console, /init, mount
points), so it boots with a kernel whose built-in initramfs is empty. applets is
the output of `busybox --list-full`; every applet gets a link for the rescue shell.
"""
import sys

def ent(name, data, mode, ino, rmaj=0, rmin=0):
    nb = name.encode() + b'\0'
    h = '070701' + ''.join('%08X' % v for v in
                           (ino, mode, 0, 0, 1, 0, len(data), 0, 0, rmaj, rmin, len(nb), 0))
    out = h.encode() + nb
    out += b'\0' * ((4 - len(out) % 4) % 4)
    out += data
    out += b'\0' * ((4 - len(out) % 4) % 4)
    return out

init, busybox, applets, dst = sys.argv[1:5]
files = [
    ('bin', b'', 0o040755, 0, 0),
    ('dev', b'', 0o040755, 0, 0),
    ('proc', b'', 0o040755, 0, 0),
    ('sys', b'', 0o040755, 0, 0),
    ('sbin', b'', 0o040755, 0, 0),
    ('usr', b'', 0o040755, 0, 0),
    ('usr/bin', b'', 0o040755, 0, 0),
    ('usr/sbin', b'', 0o040755, 0, 0),
    ('dev/console', b'', 0o020600, 5, 1),
    ('bin/busybox', open(busybox, 'rb').read(), 0o100755, 0, 0),
    ('bin/sh', b'busybox', 0o120777, 0, 0),
    ('rootinit', open(init, 'rb').read(), 0o100755, 0, 0),
    # busybox switch_root refuses to run unless /init is a regular file
    ('init', open(init, 'rb').read(), 0o100755, 0, 0),
]
have = {f[0] for f in files}
files += [(a, b'/bin/busybox', 0o120777, 0, 0)
          for a in open(applets).read().split() if a not in have]
blob = b''.join(ent(n, d, m, i + 1, a, b) for i, (n, d, m, a, b) in enumerate(files))
blob += ent('TRAILER!!!', b'', 0, 0)
blob += b'\0' * ((512 - len(blob) % 512) % 512)
open(dst, 'wb').write(blob)
