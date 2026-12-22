#!/usr/bin/env python3
"""Dependencies an option set still lacks (kmodall.sh): Kconfig of the x86 tree, read from the top-level Kconfig with
every source, if/endif, menu/endmenu "depends on" and the symbol's own "depends on" lines.

  kmodall-deps.py <tree> <.config after olddefconfig> <requested opts> <excluded regex file> [never file]

For every requested symbol that did not take, prints the symbols its dependency expressions name positively
(not under '!', not COMPILE_TEST or an architecture other than x86) that the .config leaves unset, as "SYMBOL m|y"
(tristate -> m, bool -> y), minus the excluded ones and those in the optional never file ("SYMBOL ..." lines).
On stderr: each requested symbol that did not take and what it waits for.
"""
import os, re, sys

tree, cfgf, reqf, exclf = sys.argv[1:5]
never = set()
if len(sys.argv) > 5 and os.path.exists(sys.argv[5]):
    never = {l.split()[0] for l in open(sys.argv[5]) if l.strip() and not l.startswith('#')}
cfg = dict(re.findall(r'^CONFIG_(\w+)=(\S+)$', open(cfgf).read(), re.M))
req = dict(l.split()[:2] for l in open(reqf) if l.strip())
pats = [re.compile('^(%s)$' % l.split()[0]) for l in open(exclf) if l.strip() and not l.startswith('#')]

ktype, deps = {}, {}


def parse(path, cond):
    try:
        lines = open(os.path.join(tree, path), errors='replace').read().replace('\\\n', ' ').splitlines()
    except FileNotFoundError:
        return
    stack = list(cond)
    menu_pending = False
    cur = None
    for line in lines:
        s = line.strip()
        m = re.match(r'^(?:o?source|rsource)\s+"([^"]+)"', s)
        if m:
            p = m.group(1).replace('$(SRCARCH)', 'x86').replace('$SRCARCH', 'x86')
            if s.startswith('rsource'):
                p = os.path.join(os.path.dirname(path), p)
            parse(p, stack)
            cur = None
            continue
        m = re.match(r'^if\s+(.*)$', s)
        if m:
            stack.append(m.group(1)); cur = None; continue
        if s == 'endif':
            stack.pop(); cur = None; continue
        if re.match(r'^(menu\s|choice\b)', s):
            stack.append(''); menu_pending = True; cur = None; continue
        if s in ('endmenu', 'endchoice'):
            stack.pop(); cur = None; continue
        m = re.match(r'^(?:menu)?config\s+(\w+)', s)
        if m:
            cur = m.group(1); menu_pending = False
            deps.setdefault(cur, []).extend(c for c in stack if c)
            continue
        m = re.match(r'^depends\s+on\s+(.*)$', s)
        if m:
            if cur:
                deps.setdefault(cur, []).append(m.group(1))
            elif menu_pending and stack:
                stack[-1] = (stack[-1] + ' && ' if stack[-1] else '') + '(' + m.group(1) + ')'
            continue
        m = re.match(r'^(?:def_)?(tristate|bool)\b', s)
        if m and cur:
            ktype.setdefault(cur, m.group(1))
        if re.match(r'^(comment|mainmenu)\b', s):
            cur = None


parse('Kconfig', [])


def positives(expr):
    expr = re.sub(r'"[^"]*"', '', expr)
    out = set()
    for m in re.finditer(r'(!\s*)?\(?\s*([A-Z0-9_]+)\b(\s*!?=\s*\w+)?', expr):
        if m.group(1) or m.group(3):
            continue
        out.add(m.group(2))
    return out - {'COMPILE_TEST', 'm', 'y', 'n', 'MODULES'}


add = {}
for s, v in sorted(req.items()):
    if v == 'n' or cfg.get(s) in (v, 'y'):
        continue
    need = set()
    for e in deps.get(s, []):
        need |= positives(e)
    miss = sorted(x for x in need if x not in cfg and x in ktype)
    print('%s waits for: %s' % (s, ' '.join(miss) or '(nothing unset; negated or other condition)'), file=sys.stderr)
    for x in miss:
        if x in never or any(p.match(x) for p in pats) or x.startswith('X86_32') or x.endswith('_32'):
            continue
        add[x] = 'm' if ktype[x] == 'tristate' else 'y'
for x, v in sorted(add.items()):
    print(x, v)
