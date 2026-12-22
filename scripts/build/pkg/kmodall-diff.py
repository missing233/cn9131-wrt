#!/usr/bin/env python3
"""Compare one option set against the base build of the experiment tree and attribute every change (kmodall.sh exp).

  kmodall-diff.py <tree> <base.snap> <new.snap> <base .config> <new .config> <requested opts>

A snap is "sha256  path" for vmlinux, every .o and every .ko (kmodall.sh snap). The option set is acceptable only when
vmlinux and every module of the base build are byte-identical. Each changed object of vmlinux (members of vmlinux.a
and the objects linked beside it) or of a base module is attributed through its .cmd file (fixdep records every
include/config/<SYMBOL> the object depends on) to the changed config symbols, and each such symbol to the requested
options that set or select it (Kconfig select/imply, transitively). Prints the verdict, the culprits and the
requested options that did not take (unmet dependencies).
"""
import os, re, subprocess, sys
from collections import defaultdict

tree, bsnap, nsnap, bcfg, ncfg, req = sys.argv[1:7]


def snap(p):
    d = {}
    for l in open(p):
        h, f = l.split(None, 1)
        d[f.strip().lstrip('./') if f.strip() != 'vmlinux' else 'vmlinux'] = h
    return d


def config(p):
    d = {}
    for l in open(p):
        m = re.match(r'^CONFIG_(\w+)=(.*)$', l)
        if m:
            d[m.group(1)] = m.group(2)
    return d


b, n = snap(bsnap), snap(nsnap)
cb, cn = config(bcfg), config(ncfg)
changed_cfg = {s for s in set(cb) | set(cn) if cb.get(s) != cn.get(s)}
requested = {}
for l in open(req):
    p = l.split()
    if p:
        requested[p[0]] = p[1]

# objects of vmlinux: members of the thin archive plus the objects linked next to it
out = subprocess.run(['ar', 't', 'vmlinux.a'], cwd=tree, capture_output=True, text=True).stdout.split()
vmobjs = {o.lstrip('./') for o in out}
base_kos = {f for f in b if f.endswith('.ko')}
# objects of each base module (<dir>/<mod>.mod lists them)
modobjs = {}
for ko in base_kos:
    mf = os.path.join(tree, ko[:-3] + '.mod')
    if os.path.exists(mf):
        for o in open(mf).read().split():
            modobjs[o.lstrip('./')] = ko

vm_same = b.get('vmlinux') == n.get('vmlinux')
ko_changed = sorted(k for k in base_kos if n.get(k) != b[k])
obj_changed = sorted(o for o in b if o.endswith('.o') and o in n and b[o] != n[o] and (o in vmobjs or o in modobjs))
obj_gone = sorted(o for o in b if o.endswith('.o') and o not in n and (o in vmobjs or o in modobjs))
# objects linked into vmlinux that the base build did not have (a new =y)
obj_added = sorted(o for o in vmobjs if o not in b)


def cmd_syms(o):
    p = os.path.join(tree, os.path.dirname(o), '.' + os.path.basename(o) + '.cmd')
    if not os.path.exists(p):
        return set()
    return {s.upper().replace('/', '_') for s in re.findall(r'include/config/([A-Za-z0-9_/]+)', open(p).read())}


# Kconfig select/imply graph (x86 and generic)
sel = defaultdict(set)
for dp, dn, fn in os.walk(tree):
    dn[:] = [d for d in dn if not d.startswith('.') and d not in ('Documentation', 'tools', 'scripts', 'samples')]
    rel = os.path.relpath(dp, tree)
    if rel.startswith('arch/') and not rel.startswith('arch/x86'):
        continue
    for f in fn:
        if f.startswith('Kconfig'):
            cur = None
            for line in open(os.path.join(dp, f), errors='replace'):
                m = re.match(r'^\s*(?:menu)?config\s+(\w+)', line)
                if m:
                    cur = m.group(1)
                    continue
                m = re.match(r'^\s*(?:select|imply)\s+(\w+)', line)
                if m and cur:
                    sel[cur].add(m.group(1))


def selectors(sym):
    """requested options that reach sym through select/imply (or are sym)"""
    out, todo, seen = set(), [sym], set()
    rev = defaultdict(set)
    for a, bs in sel.items():
        for x in bs:
            rev[x].add(a)
    while todo:
        s = todo.pop()
        if s in seen:
            continue
        seen.add(s)
        if s in requested:
            out.add(s)
        todo.extend(rev.get(s, ()))
    return out


culprit = defaultdict(list)
for o in obj_changed + obj_gone + obj_added:
    syms = cmd_syms(o) & changed_cfg
    if o in obj_added:   # the symbol that builds it in: obj-$(CONFIG_X) of its directory, set to y now
        syms = {s for s in changed_cfg if cn.get(s) == 'y' and re.search(r'obj-\$\(CONFIG_%s\)\s*[+:]?=[^\n]*\b%s\b' % (s, re.escape(os.path.basename(o))),
                open(os.path.join(tree, os.path.dirname(o), 'Makefile'), errors='replace').read() if os.path.exists(os.path.join(tree, os.path.dirname(o), 'Makefile')) else '')} or syms
    for s in syms or {'?'}:
        culprit[s].append(o)

print('VMLINUX', 'IDENTICAL' if vm_same else 'DIFFERS')
print('base modules changed: %d %s' % (len(ko_changed), ' '.join(ko_changed[:40])))
print('objects changed (vmlinux or base modules): %d, added to vmlinux: %d %s' % (len(obj_changed + obj_gone), len(obj_added), ' '.join(obj_added[:30])))
for s, objs in sorted(culprit.items(), key=lambda x: -len(x[1])):
    by = sorted(selectors(s)) if s != '?' else []
    print('CULPRIT %s %s->%s objs=%d by=%s e.g. %s' % (s, cb.get(s, 'n'), cn.get(s, 'n'), len(objs), ','.join(by) or '-',
                                                     ' '.join(objs[:6])))
unmet = sorted(s for s, v in requested.items() if ((cn.get(s) is not None) if v == 'n' else cn.get(s) not in (v, 'y')))
print('REQUESTED %d, did not take %d: %s' % (len(requested), len(unmet), ' '.join(unmet)))
print('VERDICT', 'IDENTICAL' if vm_same and not ko_changed and not obj_changed and not obj_gone and not obj_added else 'DIFFERS')
