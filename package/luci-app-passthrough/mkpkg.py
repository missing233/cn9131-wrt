#!/usr/bin/env python3
"""Build luci-app-passthrough as an ipk.

  mkpkg.py <outdir>      -> luci-app-passthrough_<VERSION>_all.ipk from files/

Translations are in the project catalog (src/platform/po, platform.<lang>.lmo).
Reuses the deterministic tar/ipk writer of scripts/build/pkg/mkipk.py.
"""
import gzip
import importlib.util
import io
import sys
import tarfile
from pathlib import Path

PKG = Path(__file__).resolve().parent
VERSION = '3.2.0-r1'
DEPENDS = 'libc, luci-base, rpcd, jshn, ip-full, dnsmasq, firewall4'
EXECUTABLE = ('etc/init.d/', 'etc/uci-defaults/', 'usr/bin/', 'usr/libexec/rpcd/')
# fw4 auto-includes these on every start, reload and restart; it skips a link
# whose target the service has not written (init.d/passthrough load_rules).
FW4_INCLUDES = {'usr/share/nftables.d/%s/50-passthrough.nft' % pos: '/var/run/passthrough/fw4-%s.nft' % part
                for pos, part in [('chain-pre/forward', 'forward'), ('chain-pre/input', 'input'),
                                  ('chain-pre/dstnat', 'dstnat'), ('chain-pre/srcnat', 'srcnat'),
                                  ('chain-pre/mangle_forward', 'mangle_forward'), ('table-post', 'table')]}

spec = importlib.util.spec_from_file_location('mkipk', PKG.parents[1] / 'scripts/build/pkg/mkipk.py')
mkipk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mkipk)

POSTINST = b'''#!/bin/sh
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_postinst $0 $@
'''
POSTINST_PKG = b'''[ -n "${IPKG_INSTROOT}" ] || { rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/rpcd reload
}
'''
# An upgrade only replaces the files; postinst starts the service again, which
# re-applies without giving the addresses back.
PRERM = b'''#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
[ "${PKG_UPGRADE}" = "1" ] && exit 0
/etc/init.d/passthrough stop
/etc/init.d/passthrough disable
exit 0
'''


def data_tar(entries, links):
    """entries: {path: (bytes, mode)}, links: {path: target}; with every parent directory, sorted, root-owned, fixed mtime."""
    def info(name, kind, mode, size=0, target=''):
        ti = tarfile.TarInfo(name)
        ti.type, ti.mode, ti.mtime, ti.size, ti.linkname = kind, mode, mkipk.EPOCH, size, target
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = 'root'
        return ti
    dirs = sorted({str(p) for path in [*entries, *links] for p in Path(path).parents if str(p) != '.'})
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=tarfile.GNU_FORMAT) as t:
        for d in ['.'] + dirs:
            t.addfile(info('./%s/' % d if d != '.' else './', tarfile.DIRTYPE, 0o755))
        for path, (data, mode) in sorted(entries.items()):
            t.addfile(info('./' + path, tarfile.REGTYPE, mode, len(data)), io.BytesIO(data))
        for path, target in sorted(links.items()):
            t.addfile(info('./' + path, tarfile.SYMTYPE, 0o777, target=target))
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode='wb', mtime=0, filename='') as g:
        g.write(raw.getvalue())
    return gz.getvalue()


def build(outdir):
    files = PKG / 'files'
    entries = {}
    for f in sorted(files.rglob('*')):
        if f.is_file() and not f.name.startswith('.'):
            rel = f.relative_to(files).as_posix()
            entries[rel] = (f.read_bytes(), 0o755 if rel.startswith(EXECUTABLE) else 0o644)
    control = '\n'.join([
        'Package: luci-app-passthrough',
        'Version: ' + VERSION,
        'Depends: ' + DEPENDS,
        'Source: luci-app-passthrough',
        'SourceName: luci-app-passthrough',
        'Section: luci',
        'Maintainer: missing233',
        'Architecture: all',
        'Installed-Size: %d' % sum(len(d) for d, _ in entries.values()),
        'Description:  Hands the IPv4 address of an IPv4-over-IPv6 tunnel (fixed-IP IPIP6, MAP-E or DS-Lite)',
        ' to the router on one port, and the PPPoE passthrough settings of npud. Includes a LuCI page.',
        ''
    ]).encode()
    parts = {
        'debian-binary': b'2.0\n',
        'control.tar.gz': mkipk.tar_gz([('./control', control, 0o644), ('./conffiles', b'/etc/config/passthrough\n', 0o644),
                                        ('./postinst', POSTINST, 0o755), ('./postinst-pkg', POSTINST_PKG, 0o755),
                                        ('./prerm', PRERM, 0o755)]),
        'data.tar.gz': data_tar(entries, FW4_INCLUDES),
    }
    dst = Path(outdir) / ('luci-app-passthrough_%s_all.ipk' % VERSION)
    mkipk.write_ipk(dst, parts)
    return dst


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    Path(sys.argv[1]).mkdir(parents=True, exist_ok=True)
    print(build(sys.argv[1]))
