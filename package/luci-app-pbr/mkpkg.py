#!/usr/bin/env python3
"""Build luci-app-pbr as an ipk.

  mkpkg.py <outdir>      -> luci-app-pbr_<APP_VERSION>_all.ipk from files/

Translations come from the official luci-i18n-pbr-* packages plus the project catalog (src/platform/po).
Reuses the deterministic tar/ipk writer of scripts/build/pkg/mkipk.py.
"""
import gzip
import importlib.util
import io
import sys
import tarfile
from pathlib import Path

PKG = Path(__file__).resolve().parent
APP_VERSION = '1.1.6+xgs2'
DEPENDS = 'libc, luci-base, rpcd-mod-ucode, pbr'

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
	killall -HUP rpcd 2>/dev/null
	exit 0
}
'''
PRERM = b'''#!/bin/sh
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_prerm $0 $@
'''


def data_tar(entries, modes=None):
    """entries: {path: bytes}; adds every parent directory, sorted, root-owned, fixed mtime."""
    dirs = sorted({str(p) for path in entries for p in Path(path).parents if str(p) not in ('.', '/')})
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=tarfile.GNU_FORMAT) as t:
        t.addfile(_info('./', tarfile.DIRTYPE, 0o755))
        for d in dirs:
            t.addfile(_info('./%s/' % d, tarfile.DIRTYPE, 0o755))
        for path in sorted(entries):
            data = entries[path]
            ti = _info('./' + path, tarfile.REGTYPE, (modes or {}).get(path, 0o644))
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode='wb', mtime=0, filename='') as g:
        g.write(raw.getvalue())
    return gz.getvalue()


def _info(name, kind, mode):
    ti = tarfile.TarInfo(name)
    ti.type, ti.mode, ti.mtime = kind, mode, mkipk.EPOCH
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = 'root'
    return ti


def build(outdir, name, version, depends, description, entries, scripts, extra=(), modes=None):
    control = '\n'.join([
        'Package: ' + name,
        'Version: ' + version,
        'Depends: ' + depends,
        *extra,
        'Source: luci-app-pbr',
        'SourceName: ' + name,
        'License: AGPL-3.0-or-later',
        'Section: luci',
        'Maintainer: missing233',
        'Architecture: all',
        'Installed-Size: %d' % sum(len(v) for v in entries.values()),
        'Description:  ' + description,
        ''
    ]).encode()
    members = [('./control', control, 0o644)] + [('./' + n, d, 0o755) for n, d in scripts]
    parts = {
        'debian-binary': b'2.0\n',
        'control.tar.gz': mkipk.tar_gz(members),
        'data.tar.gz': data_tar(entries, modes),
    }
    dst = Path(outdir) / ('%s_%s_all.ipk' % (name, version))
    mkipk.write_ipk(dst, parts)
    return dst


def main(outdir):
    Path(outdir).mkdir(parents=True, exist_ok=True)
    files = PKG / 'files'
    entries = {f.relative_to(files).as_posix(): f.read_bytes() for f in sorted(files.rglob('*')) if f.is_file()}
    scripts = [('postinst', POSTINST), ('postinst-pkg', POSTINST_PKG), ('prerm', PRERM)]
    out = [build(outdir, 'luci-app-pbr', APP_VERSION, DEPENDS,
                 'Provides Web UI for Policy Based Routing Service.', entries, scripts)]
    for p in out:
        print(p)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
