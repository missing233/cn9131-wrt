#!/usr/bin/env python3
"""Candidates for the full kmod feed: every kmod-* of the official 24.10.8 x86/64 kmods feed.

  kmodall-analyze.py <work> <ktree> <vendor module tree> <base .ko dir> <opkg .ko dir> <sdk> <base .config>

<work>/idx/kmods.Packages is the usign-verified official index, <work>/official/ its ipks (sha256 checked here).
Each module of each package is classified against the project kernel: builtin (vendor modules.builtin), base (vendor
tree or the image's own module directory), built (already in the opkg .ko dir), intree (source in <ktree>,
with the Makefile symbol that builds it), pkgsrc (a same-named driver is in <ktree>, but OpenWrt builds the package
from a source package of its own: mac80211 backports, batman-adv, ...) or external (not in the kernel source).
Writes <work>/analysis.json and prints the options a build of every intree module needs:
  <work>/opts-want.txt   one "SYMBOL VALUE" per line (VALUE m or y), symbols the base .config has unset; KCONFIG
                         entries OpenWrt sets =n (and no package wants) as "SYMBOL n"
"""
import hashlib, io, json, os, re, sys, tarfile

work, ktree, vendor, based, opkgd, sdk, basecfg = sys.argv[1:8]


def stanzas(path):
    for blk in open(path).read().split('\n\n'):
        d, last = {}, None
        for line in blk.splitlines():
            if line.startswith(' ') and last:
                d[last] += '\n' + line
            elif ':' in line:
                k, v = line.split(':', 1)
                d[k], last = v.strip(), k
        if 'Package' in d:
            yield d


def norm(m):
    return m.replace('-', '_')


pk = {d['Package']: d for d in stanzas(os.path.join(work, 'idx/kmods.Packages'))}

builtin = {norm(os.path.basename(l.strip())[:-3]) for l in open(os.path.join(vendor, 'modules.builtin'))}
base = set()
for dp, _, fn in os.walk(vendor):
    base.update(norm(f[:-3]) for f in fn if f.endswith('.ko'))
base.update(norm(f[:-3]) for f in os.listdir(based) if f.endswith('.ko'))
built = {norm(f[:-3]) for f in os.listdir(opkgd) if f.endswith('.ko')}

# Makefile map: module -> [(dir, symbol)] from obj-$(CONFIG_X) += name.o
objcfg = {}
for dp, dn, fn in os.walk(ktree):
    dn[:] = [d for d in dn if not d.startswith('.') and d not in ('Documentation', 'tools', 'scripts', 'samples')]
    rel = os.path.relpath(dp, ktree)
    if rel.startswith('arch/') and not rel.startswith('arch/x86'):
        continue
    for mf in ('Makefile', 'Kbuild'):
        if mf not in fn:
            continue
        txt = open(os.path.join(dp, mf), errors='replace').read().replace('\\\n', ' ')
        for m in re.finditer(r'^\s*obj-\$\(CONFIG_([A-Z0-9_]+)\)\s*[+:]?=\s*([^\n#]*)', txt, re.M):
            for o in m.group(2).split():
                if o.endswith('.o'):
                    objcfg.setdefault(norm(os.path.basename(o)[:-2]), []).append((rel, m.group(1)))

# Kconfig types
ktype = {}
for dp, dn, fn in os.walk(ktree):
    dn[:] = [d for d in dn if not d.startswith('.') and d not in ('Documentation', 'tools', 'scripts', 'samples')]
    rel = os.path.relpath(dp, ktree)
    if rel.startswith('arch/') and not rel.startswith('arch/x86'):
        continue
    for f in fn:
        if not f.startswith('Kconfig'):
            continue
        txt = open(os.path.join(dp, f), errors='replace').read()
        for m in re.finditer(r'^\s*(?:menu)?config\s+(\w+)\s*\n((?:[ \t]+.*\n|\s*\n)*)', txt, re.M):
            t = re.search(r'^\s*(?:def_)?(tristate|bool)\b', m.group(2), re.M)
            if t:
                ktype.setdefault(m.group(1), t.group(1))

cfg = dict(re.findall(r'^CONFIG_(\w+)=(\S+)$', open(basecfg).read(), re.M))

# KernelPackage KCONFIG and FILES (in-tree packages are the ones defined in package/kernel/linux/modules)
kp = {}
mdir = os.path.join(sdk, 'package/kernel/linux/modules')
mks = [os.path.join(mdir, f) for f in sorted(os.listdir(mdir))] + [os.path.join(sdk, 'feeds/base/target/linux/x86/modules.mk')]
for f in mks:
    txt = open(f).read().replace('\\\n', ' ')
    for m in re.finditer(r'define KernelPackage/([\w.+-]+)\n(.*?)\nendef', txt, re.S):
        body = m.group(2)
        kc = []
        for k in re.finditer(r'^\s*KCONFIG\s*[+:]?=(.*)$', body, re.M):
            kc += re.findall(r'(CONFIG_\w+)(?:=(\S+))?', k.group(1))
        files = []
        for k in re.finditer(r'^\s*FILES\s*[+:]?=(.*)$', body, re.M):
            files += re.findall(r'\$\(LINUX_DIR\)/([\w./+-]+)\.ko', k.group(1))
        auto = bool(re.search(r'^\s*AUTOLOAD\s*:?=', body, re.M))
        kp['kmod-' + m.group(1)] = {'kconfig': kc, 'files': files, 'mk': os.path.basename(f), 'auto': auto}


def ipk_files(d):
    p = os.path.join(work, 'official', d['Filename'])
    blob = open(p, 'rb').read()
    if hashlib.sha256(blob).hexdigest() != d['SHA256sum']:
        sys.exit('sha256 mismatch: ' + p)
    with tarfile.open(fileobj=io.BytesIO(blob)) as outer:
        data = tarfile.open(fileobj=outer.extractfile('./data.tar.gz'))
        return [m.name.lstrip('.') for m in data.getmembers() if not m.isdir()]


res = {}
want = {}
nots = set()
for name in sorted(pk):
    files = ipk_files(pk[name])
    mods = [os.path.basename(f)[:-3] for f in files if f.endswith('.ko')]
    info = kp.get(name)
    if not mods and info and info['auto']:
        # empty official ipk (built in on OpenWrt x86): its FILES modules, as kmods-spec.py ships them when they are modules here
        mods = [os.path.basename(p) for p in info['files']]
    paths = {norm(os.path.basename(p)): p for p in (info['files'] if info else [])}
    r = {'mods': {}, 'intree_pkg': bool(info), 'kconfig': info['kconfig'] if info else []}
    for m in mods:
        k = norm(m)
        if k in builtin:
            r['mods'][m] = ['builtin']
        elif k in base:
            r['mods'][m] = ['base']
        elif k in built:
            r['mods'][m] = ['built']
        else:
            cands = objcfg.get(k, [])
            if k in paths:
                d = os.path.dirname(paths[k])
                cands = [c for c in cands if c[0] == d] or cands
            if cands and info:
                r['mods'][m] = ['intree', cands[0][0], cands[0][1]]
                want.setdefault(cands[0][1], 'm')
            elif cands:     # OpenWrt builds it from a package source of its own (mac80211 backports, batman-adv, ...)
                r['mods'][m] = ['pkgsrc', cands[0][0], cands[0][1]]
            else:
                r['mods'][m] = ['external']
    # package KCONFIG of packages that need a build: bare symbol = m (tristate) or y (bool); explicit values kept
    if info and any(v[0] == 'intree' for v in r['mods'].values()):
        for sym, val in info['kconfig']:
            s = sym[7:]
            if val in ('', None):
                val = 'm' if ktype.get(s) == 'tristate' else 'y'
            if val in ('m', 'y'):
                want.setdefault(s, val)
            elif val == 'n':
                nots.add(s)     # OpenWrt turns it off explicitly (BT_HCIBTUSB_BCM ...): off here too unless a package wants it
    res[name] = r

json.dump({'pkgs': res, 'ktype': {s: ktype.get(s) for s in want}}, open(os.path.join(work, 'analysis.json'), 'w'), indent=1)
with open(os.path.join(work, 'opts-want.txt'), 'w') as f:
    for s in sorted(want):
        if s in cfg:      # already y or m in the base config: never changed
            continue
        if s not in ktype:
            continue      # not a symbol of this kernel (other version / architecture)
        v = 'm' if ktype[s] == 'tristate' else 'y'   # a tristate OpenWrt builds in (=y) is only ever a module here
        f.write('%s %s\n' % (s, v))
    for s in sorted(nots - set(want)):
        if s not in cfg and s in ktype:
            f.write('%s n\n' % s)
cnt = {}
for r in res.values():
    st = {v[0] for v in r['mods'].values()}
    key = 'empty' if not st else ('external' if st & {'external', 'pkgsrc'} else 'intree' if 'intree' in st
                                  else 'ready')
    cnt[key] = cnt.get(key, 0) + 1
print('packages %d: %s' % (len(res), cnt))
