#!/usr/bin/env python3
"""Per-module check of the full kmod feed against the running kernel (kmodall.sh verify).

  kmodall-verify.py <shipped .ko dir> <kernel System.map> <vendor module tree> <base .ko dir> [failed list]

For every shipped module: vermagic "6.6.116 SMP mod_unload ", struct module size 0x4c0 (.gnu.linkonce.this_module),
every depends= name is a module that exists (vendor tree, image module directory or shipped), and every undefined
symbol is exported by vmlinux (__ksymtab_ entries of System.map) or by one of the modules its depends= names
(modpost writes depends= from the symbols' owners, so a symbol from anywhere else would load only by chance).
Prints one line per failing module and a summary; exit 1 on any failure. With [failed list], also writes
"<module>.ko <reason>" per failing module there (kmodall.sh build drops them).
"""
import os, re, subprocess, sys

kodir, sysmap, vendor, based = sys.argv[1:5]
failed = open(sys.argv[5], 'w') if len(sys.argv) > 5 else None
VERMAGIC = '6.6.116 SMP mod_unload '


def norm(m):
    return m.replace('-', '_')


vmexp = {l.split()[2][10:] for l in open(sysmap) if len(l.split()) == 3 and l.split()[2].startswith('__ksymtab_')}
path = {}
for d in (vendor, based, kodir):
    for dp, _, fn in os.walk(d):
        for f in fn:
            if f.endswith('.ko'):
                path[norm(f[:-3])] = os.path.join(dp, f)
_exp = {}


def exports(m):
    if m not in _exp:
        p = path.get(m)
        out = subprocess.run(['nm', p], capture_output=True, text=True).stdout if p and os.path.getsize(p) else ''
        _exp[m] = {l.split()[2][10:] for l in out.splitlines() if len(l.split()) == 3 and l.split()[2].startswith('__ksymtab_')}
    return _exp[m]


def modinfo(p, k):
    m = re.search(rb'(?:^|\0)' + k.encode() + rb'=([^\0]*)\0', open(p, 'rb').read())
    return m.group(1).decode() if m else None


bad = 0
kos = sorted(f for f in os.listdir(kodir) if f.endswith('.ko'))
for f in kos:
    p = os.path.join(kodir, f)
    err = []
    if modinfo(p, 'vermagic') != VERMAGIC:
        err.append('vermagic %r' % modinfo(p, 'vermagic'))
    h = subprocess.run(['objdump', '-h', p], capture_output=True, text=True).stdout
    if not re.search(r'\.gnu\.linkonce\.this_module\s+000004c0', h):
        err.append('struct module size')
    deps = [norm(d) for d in (modinfo(p, 'depends') or '').split(',') if d]
    for d in deps:
        if d not in path:
            err.append('depends %s: no such module' % d)
    have = set(vmexp)
    for d in deps:
        have |= exports(d)
    have |= exports(norm(f[:-3]))
    und = [l.split()[1] for l in subprocess.run(['nm', '-u', p], capture_output=True, text=True).stdout.splitlines()
           if len(l.split()) == 2]
    miss = sorted(s for s in und if s not in have)
    if miss:
        err.append('unresolved %s' % ' '.join(miss[:10]))
    if err:
        bad += 1
        print('FAIL %s: %s' % (f, '; '.join(err)))
        if failed:
            failed.write('%s %s\n' % (f, '; '.join(err)))
print('modules %d, failed %d' % (len(kos), bad))
print('KMODALL_VERIFY', 'PASS' if not bad else 'FAIL')
sys.exit(1 if bad else 0)
