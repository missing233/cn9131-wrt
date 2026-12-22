#!/usr/bin/env python3
"""Build the kernel and kmod-* packages of the XGS136 kernel.

  mkkmods.py feed <kmods.spec> <.ko dir> <kernel .config> <out dir>
      kernel_<ver>_x86_64.ipk + one ipk per spec stanza + Packages/Packages.gz (unsigned).
  mkkmods.py check <kmods.spec> <.ko dir>
      every shipped module exists, carries the kernel vermagic and finds its depends= in the package's
      own dependency closure (shipped modules or Base names).
  mkkmods.py kernel-version <kernel .config>

Versions follow OpenWrt: kernel is <kver>~<md5 of the sorted =y/=m lines of .config>-r1 and every kmod
depends on exactly that, so a kmod built for another kernel configuration cannot be installed.
"""
import gzip, hashlib, io, os, re, sys, tarfile
from pathlib import Path

KVER = '6.6.116'
VERMAGIC = KVER + ' SMP mod_unload '
EPOCH = 1761600000
POSTINST = ('#!/bin/sh\n[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0\n[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0\n'
            '. ${IPKG_INSTROOT}/lib/functions.sh\ndefault_postinst $0 $@\n')
PRERM = ('#!/bin/sh\n[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0\n. ${IPKG_INSTROOT}/lib/functions.sh\n'
         'default_prerm $0 $@\n')
# modules of the image's module tree that OpenWrt builds in and so no kmod package names; kmodloader
# resolves them through depends= like any other module
IMPLICIT = {'ipv6', 'bridge', 'stp', 'llc', '8021q', 'libarc4'}
# the full kmod feed (kmodall.sh) passes the whole image module tree: every module in it is on every device
if os.environ.get('KMODS_IMAGE_MODULES'):
    IMPLICIT |= {f[:-3].replace('-', '_') for _, _, fn in os.walk(os.environ['KMODS_IMAGE_MODULES']) for f in fn if f.endswith('.ko')}
FIELDS = ('Provides', 'Source', 'SourceName', 'License', 'LicenseFiles', 'Section', 'CPE-ID')


def parse_spec(path):
    pkgs, cur, key = [], None, None
    for line in Path(path).read_text().splitlines():
        if line.startswith('#'):
            continue
        if not line:
            cur = key = None
            continue
        if line.startswith(' '):
            body = line[1:]
            if key == 'File':
                cur['files'][-1][1].append('' if body == '.' else body)
            else:
                cur[key] += '\n' + line
            continue
        k, v = line.split(':', 1)
        v = v.strip()
        if k == 'Package':
            cur = {'Package': v, 'files': [], 'links': [], 'Modules': '', 'Base': ''}
            pkgs.append(cur)
        elif k == 'File':
            cur['files'].append((v, []))
        elif k == 'Link':
            cur['links'].append(tuple(v.split()))
        elif k == 'Missing':
            cur.setdefault('missing', []).append(v)
        else:
            cur[k] = v
        key = k
    return {p['Package']: p for p in pkgs}


def kernel_version(config):
    lines = sorted(l for l in Path(config).read_text().splitlines() if re.search(r'=[ym]$', l))
    return '%s~%s-r1' % (KVER, hashlib.md5(('\n'.join(lines) + '\n').encode()).hexdigest())


def modinfo(ko):
    data = Path(ko).read_bytes()
    out = {}
    for k in (b'vermagic', b'depends', b'name'):
        m = re.search(rb'(?:^|\0)' + k + rb'=([^\0]*)\0', data)
        out[k.decode()] = m.group(1).decode() if m else None
    return out


def closure(pkgs, name, seen=None):
    seen = set() if seen is None else seen
    if name in seen or name not in pkgs:
        return seen
    seen.add(name)
    for d in pkgs[name].get('Depends', '').split(','):
        d = d.strip().split(' ')[0]
        if d.startswith('kmod-'):
            closure(pkgs, d, seen)
    return seen


def check(spec, kodir):
    pkgs, err = parse_spec(spec), []
    for name, p in pkgs.items():
        for d in p.get('Depends', '').split(','):
            d = d.strip().split(' ')[0]
            if d.startswith('kmod-') and d not in pkgs:
                err.append('%s: depends on %s, not in the spec' % (name, d))
        have = set(IMPLICIT)
        for q in closure(pkgs, name):
            have.update(m.replace('-', '_') for m in (pkgs[q]['Modules'] + ' ' + pkgs[q]['Base']).split())
        for m in p['Modules'].split():
            ko = Path(kodir) / (m + '.ko')
            if not ko.is_file():
                err.append('%s: %s.ko missing' % (name, m))
                continue
            info = modinfo(ko)
            if info['vermagic'] != VERMAGIC:
                err.append('%s: %s vermagic %r' % (name, m, info['vermagic']))
            for dep in filter(None, (info['depends'] or '').split(',')):
                if dep.replace('-', '_') not in have:
                    err.append('%s: %s needs %s, not in its dependency closure' % (name, m, dep))
    return pkgs, err


def tar_gz(entries):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=tarfile.GNU_FORMAT) as t:
        dirs = sorted({'/'.join(n.split('/')[:i]) for n, _, _ in entries for i in range(2, n.count('/') + 1)})
        for d in ['.'] + dirs:
            ti = tarfile.TarInfo(d + '/')
            ti.type, ti.mode, ti.mtime = tarfile.DIRTYPE, 0o755, EPOCH
            t.addfile(ti)
        for name, data, mode in entries:
            ti = tarfile.TarInfo(name)
            ti.mtime, ti.uname, ti.gname = EPOCH, 'root', 'root'
            if isinstance(data, str):
                ti.type, ti.linkname, ti.mode = tarfile.SYMTYPE, data, 0o777
                t.addfile(ti)
            else:
                ti.size, ti.mode = len(data), mode
                t.addfile(ti, io.BytesIO(data))
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode='wb', mtime=0, filename='') as g:
        g.write(raw.getvalue())
    return gz.getvalue()


def ipk(path, control, data, scripts):
    ctl = [('./control', control.encode(), 0o644)] + [('./' + n, s.encode(), 0o755) for n, s in scripts]
    outer = tar_gz([('./debian-binary', b'2.0\n', 0o644), ('./data.tar.gz', tar_gz(data), 0o644),
                    ('./control.tar.gz', tar_gz(ctl), 0o644)])
    Path(path).write_bytes(outer)


def feed(spec, kodir, config, out):
    pkgs, err = check(spec, kodir)
    if err:
        sys.exit('\n'.join(err))
    kv = kernel_version(config)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    for f in out.glob('*.ipk'):
        f.unlink()
    controls = []
    ctl = ('Package: kernel\nVersion: %s\nDepends: libc\nSource: feeds/base/kernel/linux\nSourceName: kernel\n'
           'License: GPL-2.0-only\nLicenseFiles: COPYING\nSection: sys\nCPE-ID: cpe:/o:linux:linux_kernel\n'
           'Architecture: x86_64\nInstalled-Size: 0\nDescription:  Virtual kernel package\n') % kv
    ipk(out / ('kernel_%s_x86_64.ipk' % kv), ctl, [], [])
    controls.append(('kernel', ctl, 'kernel_%s_x86_64.ipk' % kv))
    for name in sorted(pkgs):
        p = pkgs[name]
        data = [('./lib/modules/%s/%s.ko' % (KVER, m), (Path(kodir) / (m + '.ko')).read_bytes(), 0o644)
                for m in p['Modules'].split()]
        data += [('.' + f, ''.join(l + '\n' for l in lines).encode(), 0o644) for f, lines in p['files']]
        data += [('.' + f, target, 0) for f, target in p['links']]
        ver = p['Version'].replace('%K', KVER)
        deps = ', '.join(['kernel (=%s)' % kv] + ([p['Depends']] if p.get('Depends') else []))
        size = sum(len(d) for _, d, _ in data if isinstance(d, bytes))
        lines = ['Package: ' + name, 'Version: ' + ver, 'Depends: ' + deps]
        lines += ['%s: %s' % (k, p[k]) for k in FIELDS if p.get(k)]
        lines += ['Architecture: x86_64', 'Installed-Size: %d' % size, 'Description: ' + p['Description']]
        ctl = '\n'.join(lines) + '\n'
        fn = '%s_%s_x86_64.ipk' % (name, ver)
        ipk(out / fn, ctl, data, [('postinst', POSTINST), ('prerm', PRERM)])
        controls.append((name, ctl, fn))
    index = []
    for name, ctl, fn in controls:
        blob = (out / fn).read_bytes()
        # as ipkg-make-index: Description last, a continuation line holding only a space ends opkg's stanza parse
        head, desc = ctl.split('Description:', 1)
        index.append('%sFilename: %s\nSize: %d\nSHA256sum: %s\nDescription:%s' % (head, fn, len(blob), hashlib.sha256(blob).hexdigest(), desc))
    text = '\n'.join(index)
    (out / 'Packages').write_text(text)
    with gzip.GzipFile(out / 'Packages.gz', 'wb', mtime=0) as g:
        g.write(text.encode())
    print('%s: kernel %s, %d kmod packages' % (out, kv, len(pkgs)))


if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else ''
    if cmd == 'feed' and len(sys.argv) == 6:
        feed(*sys.argv[2:6])
    elif cmd == 'check' and len(sys.argv) == 4:
        _, e = check(*sys.argv[2:4])
        print('\n'.join(e) or 'ok')
        sys.exit(1 if e else 0)
    elif cmd == 'kernel-version' and len(sys.argv) == 3:
        print(kernel_version(sys.argv[2]))
    else:
        sys.exit(__doc__)
