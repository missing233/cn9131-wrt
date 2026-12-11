#!/usr/bin/env python3
"""Build sqm-scripts-npu as an ipk.

  mkpkg.py <outdir>      -> sqm-scripts-npu_<VERSION>_all.ipk from files/

Only /usr/lib/sqm/npu.qos and its help text. No dependency: the script is
listed by luci-app-sqm and run by sqm-scripts once the user installs them.
Reuses the deterministic tar/ipk writer of scripts/build/pkg/mkipk.py.
"""
import gzip
import importlib.util
import io
import sys
import tarfile
from pathlib import Path

PKG = Path(__file__).resolve().parent
VERSION = '1.0.0-r3'

spec = importlib.util.spec_from_file_location('mkipk', PKG.parents[2] / 'scripts/build/pkg/mkipk.py')
mkipk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mkipk)


def data_tar(entries):
    """entries: {path: bytes}; parent directories included, root-owned, fixed mtime, 0644 like the sqm-scripts .qos files."""
    def info(name, kind, mode, size=0):
        ti = tarfile.TarInfo(name)
        ti.type, ti.mode, ti.mtime, ti.size = kind, mode, mkipk.EPOCH, size
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = 'root'
        return ti
    dirs = sorted({str(p) for path in entries for p in Path(path).parents if str(p) != '.'})
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=tarfile.GNU_FORMAT) as t:
        for d in ['.'] + dirs:
            t.addfile(info('./%s/' % d if d != '.' else './', tarfile.DIRTYPE, 0o755))
        for path, data in sorted(entries.items()):
            t.addfile(info('./' + path, tarfile.REGTYPE, 0o644, len(data)), io.BytesIO(data))
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode='wb', mtime=0, filename='') as g:
        g.write(raw.getvalue())
    return gz.getvalue()


def build(outdir):
    files = PKG / 'files'
    entries = {f.relative_to(files).as_posix(): f.read_bytes()
               for f in sorted(files.rglob('*')) if f.is_file() and not f.name.startswith('.')}
    control = '\n'.join([
        'Package: sqm-scripts-npu',
        'Version: ' + VERSION,
        'Source: sqm-scripts-npu',
        'SourceName: sqm-scripts-npu',
        'Section: net',
        'Maintainer: missing233',
        'Architecture: all',
        'Installed-Size: %d' % sum(len(d) for d in entries.values()),
        'Description:  Queue setup script npu.qos for sqm-scripts: the NPU shapes the interface',
        ' through npud, no qdisc on the Linux device, flows stay accelerated.',
        ''
    ]).encode()
    parts = {
        'debian-binary': b'2.0\n',
        'control.tar.gz': mkipk.tar_gz([('./control', control, 0o644)]),
        'data.tar.gz': data_tar(entries),
    }
    dst = Path(outdir) / ('sqm-scripts-npu_%s_all.ipk' % VERSION)
    mkipk.write_ipk(dst, parts)
    return dst


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    Path(sys.argv[1]).mkdir(parents=True, exist_ok=True)
    print(build(sys.argv[1]))
