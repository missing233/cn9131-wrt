#!/usr/bin/env python3
"""xtabi.py: x_tables ABI of kernel modules against iptables user space.

  xtabi.py kernel <dir|.ko>...            list xt_match/xt_target registrations: name family revision size module
  xtabi.py user <.so>...                  list xtables_match/xtables_target of iptables extension libraries
  xtabi.py check --kernel <dir|.ko>... --user <.so>...
                                          every user extension revision the kernel also registers must have
                                          XT_ALIGN(kernel size) == user size; exit 1 on a mismatch

Kernel side: struct xt_match/xt_target are found by their .me = THIS_MODULE relocation; field offsets are those
of the 6.6.116 tree (x_tables.h is the same in vanilla and SFOS sources).
User side: struct xtables_match/xtables_target of iptables 1.8.x start with a pointer to XTABLES_VERSION ("libxtables.so.N")
string; name, revision, family and size follow at fixed offsets.
"""
import os, re, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from elf64 import Elf, Dso

K_NAME, K_REV, K_FAMILY, K_SIZE, K_ME = 16, 45, 122, 104, 88   # probe: offsetof(struct xt_match/xt_target, ...)
FAMILY = {0: 'unspec', 2: 'ipv4', 3: 'arp', 7: 'bridge', 10: 'ipv6'}
NAME_RE = re.compile(r'^[A-Za-z0-9_.-]{1,28}$')


def xt_align(n):
    return (n + 7) & ~7


def kernel(path):
    e = Elf(path)
    out = []
    for sec, off, sym, rtype, add in e.relas():
        if not sym or sym['name'] != '__this_module' or off < K_ME:
            continue
        start = off - K_ME
        raw = e.data(sec, start, 128)
        if len(raw) < 128:
            continue
        name = raw[K_NAME:K_NAME + 29].split(b'\0')[0].decode(errors='replace')
        rev, fam = raw[K_REV], raw[K_FAMILY]
        size, = struct.unpack_from('<I', raw, K_SIZE)
        if NAME_RE.match(name) and fam in FAMILY and rev < 32 and (size < 65536 or size == 0xffffffff):
            out.append((name, fam, rev, size, os.path.basename(path)))
    return out


def user(path):
    d = Dso(path)
    vers = {v + m.start(1) for v, o, n in d.load for m in re.finditer(rb'\x00(libxtables\.so\.\d+)\x00', d.b[o:o + n])}
    rel = {off: add for off, info, add in d.rela if info & 0xffffffff == 8}   # R_X86_64_RELATIVE
    out = []
    for off, add in rel.items():
        if add in vers and off + 16 in rel:
            name = d.cstr(rel[off + 16])
            raw = d.read(off, 48)
            rev, fam = raw[32], struct.unpack_from('<H', raw, 34)[0]
            size, = struct.unpack_from('<Q', raw, 40)
            if name and NAME_RE.match(name):
                out.append((name, fam, rev, size, os.path.basename(path)))
    return out


def files(args, suffix):
    for a in args:
        if os.path.isdir(a):
            for dp, _, fn in os.walk(a):
                yield from (os.path.join(dp, f) for f in sorted(fn) if f.endswith(suffix) and not os.path.islink(os.path.join(dp, f)) or (f.endswith(suffix) and os.path.islink(os.path.join(dp, f)) and os.path.exists(os.path.join(dp, f))))
        else:
            yield a


def main():
    a = sys.argv[1:]
    if a and a[0] in ('kernel', 'user'):
        fn = kernel if a[0] == 'kernel' else user
        for p in files(a[1:], '.ko' if a[0] == 'kernel' else '.so'):
            for r in fn(p):
                print('%-24s %-6s rev %-2d size %-5d %s' % (r[0], FAMILY.get(r[1], r[1]), r[2], r[3], r[4]))
        return 0
    if not a or a[0] != 'check':
        sys.exit(__doc__)
    ki, ui = a.index('--kernel'), a.index('--user')
    kpaths = a[ki + 1:ui] if ki < ui else a[ki + 1:]
    upaths = a[ui + 1:] if ui > ki else a[ui + 1:ki]
    K = [r for p in files(kpaths, '.ko') for r in kernel(p)]
    U = [r for p in files(upaths, '.so') for r in user(p)]
    bad = 0
    # iptables/ip6tables extensions only: ebtables/arptables legacy carry their own extension code
    U = [u for u in U if u[1] in (0, 2, 10)]
    K = [k for k in K if k[1] in (0, 2, 10)]
    for name, fam, rev, usize, lib in sorted(set(U)):
        ks = [k for k in K if k[0] == name and k[2] == rev and (fam == 0 or k[1] in (0, fam))]
        for k in ks:
            if k[3] != 0xffffffff and xt_align(k[3]) != usize:
                bad += 1
                print('MISMATCH %s %s rev %d: kernel %d (%s, %s) != user %d (%s)'
                      % (name, FAMILY.get(fam, fam), rev, xt_align(k[3]), k[4], FAMILY.get(k[1]), usize, lib))
    print('%d kernel registrations, %d user extensions, %d mismatches' % (len(K), len(set(U)), bad))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
