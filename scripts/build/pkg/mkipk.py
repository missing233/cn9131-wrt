#!/usr/bin/env python3
"""opkg package tool for the XGS13x image (python3 standard library only).

  mkipk.py netifd <netifd ipk built by the SDK> <output dir> [--sha256 <expected /sbin/netifd hash>]
      Repack the netifd ipk the SDK built with the patches of package/patched/netifd as an ipk with the same name and
      dependencies and a +xgs1 version suffix: data.tar.gz is copied unchanged (not repacked, same hash), only the Version
      of the control file gains the suffix; Description stays the upstream text, the patch list is in
      package/patched/netifd/README.md. With the suffix, the official netifd of the same upstream version sorts older, so
      opkg never offers it as an upgrade.
  mkipk.py hold <rootfs> <package>...
      Mark these packages hold in /usr/lib/opkg/status of the image rootfs (offline opkg flag hold)
      and check that the Status line changed; fails if a package is not installed.
  mkipk.py patch <official ipk> <patch dir> <output dir> [--suffix +xgsN]
      Apply every *.patch in the directory (patch -p1, paths relative to the package root) to the files of an
      official arch-independent package (LuCI views) and repack it with the +xgs1 suffix; a patch to /dev/null
      removes the file from the package; other members are kept byte for byte; --suffix (default +xgs1) is bumped
      when the patch set changes. Used for luci-mod-status and luci-proto-ipv6 (package/patched/<package>/README.md).
  mkipk.py info <ipk>      print the control file and the /sbin/netifd hash.

Fixed parameters:
  version suffix XGS_SUFFIX (bump to xgs2... when the patches or the build change; it must stay > the official version)
  package names unchanged, no Provides/Replaces/Conflicts (original names, kept by the version suffix + hold).
"""
import argparse, gzip, hashlib, io, re, sys, tarfile
from pathlib import Path

XGS_SUFFIX = '+xgs1'  # suffix when mkipk repacks netifd (release numbering starts at +xgs1)
EPOCH = 1761600000  # fixed timestamp, reproducible output


def read_ipk(path):
    """Return {name: bytes} (debian-binary, control.tar.gz, data.tar.gz)."""
    out = {}
    with tarfile.open(path, 'r:gz') as t:
        for m in t.getmembers():
            if m.isfile():
                out[m.name.lstrip('./')] = t.extractfile(m).read()
    for k in ('debian-binary', 'control.tar.gz', 'data.tar.gz'):
        if k not in out:
            sys.exit(f'{path}: not an ipk (missing {k})')
    return out


def tar_gz(files, order=None):
    """files: [(name, bytes, mode)] -> tar.gz (no time or file name in the gzip header, reproducible)."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=tarfile.GNU_FORMAT) as t:
        for name, data, mode in files:
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode, ti.mtime = len(data), mode, EPOCH
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = 'root'
            t.addfile(ti, io.BytesIO(data))
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode='wb', mtime=0, filename='') as g:
        g.write(raw.getvalue())
    return gz.getvalue()


def write_ipk(path, parts):
    Path(path).write_bytes(tar_gz([
        ('./debian-binary', parts['debian-binary'], 0o644),
        ('./data.tar.gz', parts['data.tar.gz'], 0o644),
        ('./control.tar.gz', parts['control.tar.gz'], 0o644)]))


def control_members(blob):
    with tarfile.open(fileobj=io.BytesIO(blob), mode='r:gz') as t:
        return [(m.name, t.extractfile(m).read() if m.isfile() else None, m.mode) for m in t.getmembers()]


def data_file(parts, name):
    with tarfile.open(fileobj=io.BytesIO(parts['data.tar.gz']), mode='r:gz') as t:
        for m in t.getmembers():
            if m.name.lstrip('./') == name.lstrip('./'):
                return t.extractfile(m).read()
    return None


def rewrite_control(text, suffix=XGS_SUFFIX):
    m = re.search(r'^Version: (\S+)$', text, re.M)
    if not m:
        sys.exit('control file has no Version')
    ver = m.group(1)
    if '+xgs' in ver:
        sys.exit(f'{ver} already has the suffix')
    text = text.replace(f'Version: {ver}', f'Version: {ver}{suffix}', 1)
    return text, ver


def cmd_netifd(a):
    parts = read_ipk(a.ipk)
    nb = data_file(parts, './sbin/netifd')
    if nb is None:
        sys.exit('no /sbin/netifd in the ipk')
    sha = hashlib.sha256(nb).hexdigest()
    if a.sha256 and sha != a.sha256:
        sys.exit(f'/sbin/netifd hash {sha} differs from the expected {a.sha256}')
    members = control_members(parts['control.tar.gz'])
    out = []
    for name, data, mode in members:
        if name.lstrip('./') == 'control':
            text, base = rewrite_control(data.decode())
            data = text.encode()
        if data is not None:
            out.append((name, data, mode))
    if not any(n.lstrip('./') == 'control' for n, _, _ in out):
        sys.exit('no control')
    parts['control.tar.gz'] = tar_gz(out)
    dst = Path(a.outdir) / f'netifd_{base}{XGS_SUFFIX}_x86_64.ipk'
    dst.parent.mkdir(parents=True, exist_ok=True)
    write_ipk(dst, parts)
    print(dst)
    print('netifd-sbin-sha256', sha)
    print('version', base + XGS_SUFFIX)


def cmd_patch(a):
    import subprocess, tempfile
    parts = read_ipk(a.ipk)
    patches = sorted(Path(a.patchdir).glob('*.patch'))
    if not patches:
        sys.exit(f'{a.patchdir}: no *.patch')
    touched, deleted = set(), set()
    for p in patches:
        text = p.read_text()
        touched |= {m.group(1) for m in re.finditer(r'^\+\+\+ b/(\S+)', text, re.M)}
        deleted |= {m.group(1) for m in re.finditer(r'^--- a/(\S+)\n\+\+\+ /dev/null', text, re.M)}
    touched |= deleted
    with tempfile.TemporaryDirectory() as tmp:
        for name in touched:
            data = data_file(parts, './' + name)
            if data is None:
                sys.exit(f'{name} not in package')
            (Path(tmp) / name).parent.mkdir(parents=True, exist_ok=True)
            (Path(tmp) / name).write_bytes(data)
        for p in patches:
            subprocess.run(['patch', '-s', '-p1', '--no-backup-if-mismatch', '-d', tmp, '-i', str(p.resolve())], check=True)
        for name in deleted:
            f = Path(tmp) / name
            if f.exists() and f.stat().st_size:
                sys.exit(f'{name}: deletion did not apply')
        new = {name: (Path(tmp) / name).read_bytes() for name in touched - deleted}
    raw = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(parts['data.tar.gz']), mode='r:gz') as src, \
         tarfile.open(fileobj=raw, mode='w', format=tarfile.GNU_FORMAT) as dst:
        for m in src.getmembers():
            f = src.extractfile(m) if m.isfile() else None
            name = m.name.lstrip('./')
            if name in deleted:
                continue
            if name in new:
                f = io.BytesIO(new[name]); m.size = len(new[name])
            dst.addfile(m, f)
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode='wb', mtime=0, filename='') as g:
        g.write(raw.getvalue())
    parts['data.tar.gz'] = gz.getvalue()
    out, pkg = [], None
    for name, data, mode in control_members(parts['control.tar.gz']):
        if name.lstrip('./') == 'control':
            text, base = rewrite_control(data.decode(), a.suffix)
            pkg = re.search(r'^Package: (\S+)$', text, re.M).group(1)
            arch = re.search(r'^Architecture: (\S+)$', text, re.M).group(1)
            data = text.encode()
        if data is not None:
            out.append((name, data, mode))
    parts['control.tar.gz'] = tar_gz(out)
    dst = Path(a.outdir) / f'{pkg}_{base}{a.suffix}_{arch}.ipk'
    dst.parent.mkdir(parents=True, exist_ok=True)
    write_ipk(dst, parts)
    print(dst)
    print('version', base + a.suffix)


def cmd_hold(a):
    status = Path(a.rootfs) / 'usr/lib/opkg/status'
    txt = status.read_text()
    stanzas = txt.split('\n\n')
    for pkg in a.pkgs:
        hit = False
        for i, s in enumerate(stanzas):
            if re.search(rf'^Package: {re.escape(pkg)}$', s, re.M):
                n = re.sub(r'^Status: install (\S+) installed$', r'Status: install hold installed', s, flags=re.M)
                if 'Status: install hold installed' not in n:
                    sys.exit(f'{pkg}: Status line is not install ... installed: {s[:200]}')
                stanzas[i] = n
                hit = True
        if not hit:
            sys.exit(f'{pkg}: not installed in the image')
        print('hold', pkg)
    status.write_text('\n\n'.join(stanzas))


def cmd_info(a):
    parts = read_ipk(a.ipk)
    for n, d, _ in control_members(parts['control.tar.gz']):
        if n.lstrip('./') == 'control':
            print(d.decode())
    nb = data_file(parts, './sbin/netifd')
    if nb:
        print('netifd-sbin-sha256', hashlib.sha256(nb).hexdigest())


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest='cmd', required=True)
    p = sp.add_parser('netifd'); p.add_argument('ipk'); p.add_argument('outdir'); p.add_argument('--sha256'); p.set_defaults(f=cmd_netifd)
    p = sp.add_parser('hold'); p.add_argument('rootfs'); p.add_argument('pkgs', nargs='+'); p.set_defaults(f=cmd_hold)
    p = sp.add_parser('patch'); p.add_argument('ipk'); p.add_argument('patchdir'); p.add_argument('outdir'); p.add_argument('--suffix', default=XGS_SUFFIX); p.set_defaults(f=cmd_patch)
    p = sp.add_parser('info'); p.add_argument('ipk'); p.set_defaults(f=cmd_info)
    a = ap.parse_args()
    a.f(a)
