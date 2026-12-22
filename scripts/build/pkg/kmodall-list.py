#!/usr/bin/env python3
"""Per-package list of the full kmod feed with the reason for every package not provided.

  kmodall-list.py <work>

Reads <work>/analysis.json (kmodall-analyze.py), <work>/kmodall.spec (kmods-spec.py over every official kmod-*),
<work>/ko-dropped.txt (modules dropped by kmodall.sh build),
<work>/ktree-m/.config (module tree of the feed), <work>/log/deps-final.err (what each unset symbol waits for),
src/pkg/kmodall-excluded.txt and the 1.0.5 spec (<work>/src/pkg/kmods.spec). Prints a summary by category and one
line per package: name, status, detail.
"""
import json, os, re, sys
from collections import Counter, defaultdict

w = sys.argv[1]
a = json.load(open(os.path.join(w, 'analysis.json')))['pkgs']
spec = open(os.path.join(w, 'kmodall.spec')).read()
provided = set(re.findall(r'^Package: (\S+)$', spec, re.M))
notp = dict(re.findall(r'^# not provided: (\S+): (.*)$', spec, re.M))
old = set(re.findall(r'^Package: (\S+)$', open(os.path.join(w, 'src/pkg/kmods.spec')).read(), re.M))
cfg = dict(re.findall(r'^CONFIG_(\w+)=(\S+)$', open(os.path.join(w, 'ktree-m/.config')).read(), re.M))
excl, banned = [], []
for l in open(os.path.join(w, 'src/pkg/kmodall-excluded.txt')):
    if l.strip() and not l.startswith('#'):
        p, r = l.split(None, 1)
        if p.startswith('select:'):
            banned.append((p[7:], r.strip()))
        else:
            excl.append((re.compile('^(%s)$' % p), r.strip()))
# Kconfig select graph of the experiment tree, for the "select:" lines
sel = defaultdict(set)
for dp, dn, fn in os.walk(os.path.join(w, 'xtree')):
    dn[:] = [d for d in dn if not d.startswith('.') and d not in ('Documentation', 'tools', 'scripts', 'samples')]
    for f in fn:
        if f.startswith('Kconfig'):
            cur = None
            for line in open(os.path.join(dp, f), errors='replace'):
                m = re.match(r'^\s*(?:menu)?config\s+(\w+)', line)
                if m:
                    cur = m.group(1)
                m = re.match(r'^\s*select\s+(\w+)', line)
                if m and cur:
                    sel[cur].add(m.group(1))


def reaches(x, target):
    todo, seen = [x], set()
    while todo:
        y = todo.pop()
        if y == target:
            return True
        if y not in seen:
            seen.add(y)
            todo.extend(sel.get(y, ()))
    return False
waits = {}
df = os.path.join(w, 'log/deps-final.err')
if os.path.exists(df):
    for l in open(df):
        m = re.match(r'^(\w+) waits for: (.*)$', l.strip())
        if m:
            waits[m.group(1)] = m.group(2)
kofiles = {f[:-3].replace('-', '_') for f in os.listdir(os.path.join(w, 'ko')) if f.endswith('.ko')}
# modules built but dropped: their symbols or depends= need a module no package carries (kmodall.sh build)
dropped = {}
for l in open(os.path.join(w, 'ko-dropped.txt')):
    if l.strip():
        k, r = l.split(None, 1)
        dropped.setdefault(k[:-3].replace('-', '_'), r.strip())


def why_symbol(s):
    for p, r in excl:
        if p.match(s):
            return 'CONFIG_%s: %s' % (s, r)
    for b, r in banned:
        if reaches(s, b):
            return 'CONFIG_%s selects %s: %s' % (s, b, r)
    if s not in cfg:
        wt = waits.get(s, '')
        for x in wt.split():
            for p, r in excl:
                if p.match(x):
                    return 'CONFIG_%s needs %s: %s' % (s, x, r)
            for b, r in banned:
                if reaches(x, b):
                    return 'CONFIG_%s needs %s, which selects %s: %s' % (s, x, b, r)
        return 'CONFIG_%s cannot be set on this kernel (depends on: %s)' % (s, wt or 'unknown')
    return 'CONFIG_%s=%s but the module did not build' % (s, cfg[s])


rows, cat = [], Counter()
for name in sorted(a):
    r = a[name]
    if name in provided:
        st = '1.0.5' if name in old else 'new'
        mods = r['mods']
        kinds = Counter(v[0] for v in mods.values())
        det = ', '.join('%s %d' % k for k in sorted(kinds.items())) or 'no module (built in)'
        cat['provided: ' + ('in the 1.0.5 feed' if st == '1.0.5' else 'new')] += 1
        rows.append((name, 'provided-' + st, det))
        continue
    reasons = []
    for m, v in sorted(r['mods'].items()):
        if m.replace('-', '_') in kofiles or v[0] in ('builtin', 'base', 'built'):
            continue
        if v[0] == 'external':
            reasons.append(('external', '%s: not in the kernel source (separate OpenWrt package source)' % m))
        elif m.replace('-', '_') in dropped:
            reasons.append(('dropped', '%s: %s' % (m, dropped[m.replace('-', '_')])))
        elif v[0] == 'pkgsrc':
            reasons.append(('pkgsrc', '%s: OpenWrt builds it from its own package source (backports, batman-adv, ...)' % m))
        else:
            reasons.append(('config', '%s: %s' % (m, why_symbol(v[2]))))
    if not reasons:
        t = notp.get(name, 'depends on a package not provided')
        reasons = [('binary' if t.startswith('binary file') else 'deps', t)]
    k = reasons[0][0]
    for kind, _ in reasons:
        if kind in ('external', 'pkgsrc'):
            k = kind
    label = {'external': 'not provided: out-of-tree source', 'pkgsrc': 'not provided: OpenWrt package source (backports etc.)',
             'config': 'not provided: kernel configuration', 'deps': 'not provided: needs a package not provided',
             'dropped': 'not provided: needs a core OpenWrt builds in (no package here)',
             'binary': 'not provided: firmware blob in the package'}[k]
    if k == 'config':
        # the most specific reason of the package first: an excluded option over an unmet dependency
        reasons.sort(key=lambda x: 'cannot be set' in x[1])
        t = reasons[0][1]
        if 'cannot be set' in t:
            label = 'not provided: configuration dependency unavailable'
        elif 'did not build' in t:
            label = 'not provided: build failure'
    cat[label] += 1
    rows.append((name, label, '; '.join(x for _, x in reasons)))

print('packages %d' % len(a))
for k, n in sorted(cat.items()):
    print('  %-58s %d' % (k, n))
print()
for name, st, det in rows:
    print('%-36s %-52s %s' % (name, st, det))
