#!/usr/bin/env python3
"""Option set of one experiment round of the full kmod feed (kmodall.sh opts-round).

  kmodall-opts.py <tree> <excluded> <kbuild.sh> <off> <opts-want> [deps-*.txt ...]

Every "SYMBOL VALUE" of opts-want and of the dependency files (first value wins), minus
  - the symbols kbuild.sh CONFIG_OPTS turns off (-d),
  - the symbols matching a regex line of <excluded>,
  - every symbol whose Kconfig select chain reaches a "select:<SYMBOL>" line of <excluded>,
plus every symbol of <off> as "n". Prints "SYMBOL m|y|n" sorted.
"""
import os, re, sys
from collections import defaultdict

tree, excl, kb, offf = sys.argv[1:5]
pats, banned = [], []
for l in open(excl):
    if l.strip() and not l.startswith('#'):
        p = l.split()[0]
        if p.startswith('select:'):
            banned.append(p[7:])
        else:
            pats.append(re.compile('^(%s)$' % p))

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
                m = re.match(r'^\s*select\s+(\w+)', line)
                if m and cur:
                    sel[cur].add(m.group(1))


def reaches(s, target):
    todo, seen = [s], set()
    while todo:
        x = todo.pop()
        if x == target:
            return True
        if x not in seen:
            seen.add(x)
            todo.extend(sel.get(x, ()))
    return False


opts = re.search(r'^CONFIG_OPTS="(.*?)"', open(kb).read(), re.M | re.S).group(1).split()
off = {opts[i + 1] for i in range(len(opts) - 1) if opts[i] == '-d'}
out = {}
for f in sys.argv[5:]:
    for l in open(f):
        s, v = l.split()
        if s in off or any(p.match(s) for p in pats) or any(reaches(s, b) for b in banned):
            continue
        out.setdefault(s, v)
for l in open(offf):
    if l.strip() and not l.startswith('#'):
        out[l.split()[0]] = 'n'
for s, v in sorted(out.items()):
    print(s, v)
