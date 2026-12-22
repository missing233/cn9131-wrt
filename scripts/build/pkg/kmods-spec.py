#!/usr/bin/env python3
"""Derive pkg/kmods.spec from OpenWrt 24.10.8 x86/64.

  kmods-spec.py <work> <vendor module tree> <sdk> <base .ko dir> <opkg .ko dir> > kmods.spec

<work>/idx/<feed>.Packages are the usign-verified official indexes, <work>/official/ the kmod ipks named
in them (sha256 checked against the index here); pkg/kmods-seeds.txt lists the packages users install.
The full kmod feed (kmodall.sh) passes KMODS_SEEDS=<file> listing every official kmod-* instead.
Every kmod-* in the dependency closure of the seeds is classified module by module against the project kernel:
builtin (vendor modules.builtin), base (vendor tree or the image's own module directory) or opkg
(built by kbuild.sh kmods and shipped in the package). A package is provided when all of its modules
are, or when PARTIAL names the ones that cannot be built without changing vmlinux.
"""
import hashlib, io, json, os, re, sys, tarfile

work, vendor, sdk, based, opkgd = sys.argv[1:6]
OFFICIAL_KERNEL = '6.6.144'

# modules whose config would change vmlinux or the vendor module ABI
PARTIAL = {
    'kmod-sched-core': {'cls_route': 'NET_CLS_ROUTE4 selects IP_ROUTE_CLASSID (struct rtable, fib)',
                        'em_u32': 'NET_EMATCH builds net/sched/ematch.o into vmlinux'},
    'kmod-sched': {m: 'NET_EMATCH builds net/sched/ematch.o into vmlinux' for m in ('em_cmp', 'em_meta', 'em_nbyte', 'em_text')},
    'kmod-ipt-extra': {'xt_cgroup': 'selects CGROUP_NET_CLASSID (net_cls controller, struct sock_cgroup_data)'},
    'kmod-crypto-user': {'crypto_user': 'CRYPTO_USER adds crypto_nlsk to struct net'},
    'kmod-usb2': {'ehci-fsl': 'Freescale SoC controller, USB_EHCI_FSL not selectable on this kernel',
                  'fsl-mph-dr-of': 'Freescale SoC controller, USB_FSL_USB2 not selectable on this kernel'},
    'kmod-nft-bridge': {'nf_conntrack_bridge': 'NF_CONNTRACK_BRIDGE cannot run next to br_netfilter, which this system uses'},
}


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


pk, prov = {}, {}
for feed in ('kmods', 'core', 'base', 'packages', 'luci', 'routing'):
    for d in stanzas(os.path.join(work, 'idx', feed + '.Packages')):
        pk.setdefault(d['Package'], d)
        for p in d.get('Provides', '').split(','):
            if p.strip():
                prov.setdefault(p.strip().split()[0], d['Package'])


def depnames(d):
    return [alt.split('|')[0].strip().split()[0] for alt in d.get('Depends', '').split(',') if alt.strip()]


seeds = os.environ.get('KMODS_SEEDS') or os.path.join(os.path.dirname(os.path.abspath(__file__)), 'kmods-seeds.txt')
todo, seen = open(seeds).read().split(), set()
while todo:
    n = todo.pop()
    if n in seen or n in ('kernel', 'libc'):
        continue
    seen.add(n)
    d = pk.get(n) or pk.get(prov.get(n, ''))
    if d:
        todo.extend(depnames(d))
closure = sorted(n for n in seen if n.startswith('kmod-') and n in pk)

builtin = {os.path.basename(l.strip())[:-3].replace('-', '_') for l in open(os.path.join(vendor, 'modules.builtin'))}
base = set()
for dp, _, fn in os.walk(vendor):
    base.update(f[:-3].replace('-', '_') for f in fn if f.endswith('.ko'))
base.update(f[:-3].replace('-', '_') for f in os.listdir(based) if f.endswith('.ko'))
built = {f[:-3].replace('-', '_'): f for f in os.listdir(opkgd) if f.endswith('.ko')}
kofile = {}
for d in (vendor, based, opkgd):
    for dp, _, fn in os.walk(d):
        kofile.update({f[:-3].replace('-', '_'): os.path.join(dp, f) for f in fn if f.endswith('.ko')})


def moddeps(m):
    p = kofile.get(m.replace('-', '_'))
    if not p or not os.path.getsize(p):
        return set()
    mm = re.search(rb'(?:^|\0)depends=([^\0]*)\0', open(p, 'rb').read())
    return {x.replace('-', '_') for x in mm.group(1).decode().split(',') if x} if mm else set()

# KernelPackage AUTOLOAD for packages whose official ipk is empty (module built in on OpenWrt x86)
autoload = {}
mkdir = os.path.join(sdk, 'package/kernel/linux/modules')
for f in os.listdir(mkdir):
    txt = open(os.path.join(mkdir, f)).read().replace('\\\n', ' ')
    for m in re.finditer(r'define KernelPackage/([\w.+-]+)\n(.*?)\nendef', txt, re.S):
        a = re.search(r'^\s*AUTOLOAD\s*:?=\s*\$\(call (AutoLoad|AutoProbe),([^)]*)\)', m.group(2), re.M)
        fl = re.search(r'^\s*FILES\s*:?=(.*)$', m.group(2), re.M)
        # module lists built from make variables (nft-arp: $(NFT_ARP-m), empty on x86) cannot be expanded here
        if a and '$(' not in a.group(2):
            args = [x.strip() for x in a.group(2).split(',')]
            if a.group(1) == 'AutoProbe':
                args = [''] + args
            prio, mods, boot = (args + ['', '', ''])[:3]
            files = re.findall(r'/([\w.+-]+)\.ko', fl.group(1)) if fl else []
            autoload['kmod-' + m.group(1)] = (prio, mods.split(), boot == '1', files)


def ipk(d):
    p = os.path.join(work, 'official', d['Filename'])
    blob = open(p, 'rb').read()
    if hashlib.sha256(blob).hexdigest() != d['SHA256sum']:
        sys.exit('sha256 mismatch: ' + p)
    files = {}
    with tarfile.open(fileobj=io.BytesIO(blob)) as outer:
        data = tarfile.open(fileobj=outer.extractfile('./data.tar.gz'))
        for m in data.getmembers():
            if m.isfile():
                blob = b'' if m.name.endswith('.ko') else data.extractfile(m).read()
                try:
                    files['/' + m.name.lstrip('./')] = blob.decode()
                except UnicodeDecodeError:      # firmware blob: the spec carries text files only
                    files['/' + m.name.lstrip('./')] = None
            elif m.issym():
                files['/' + m.name.lstrip('./')] = '-> ' + m.linkname
    return files


res, why, allmods = {}, {}, {}
for name in closure:
    d = pk[name]
    files = ipk(d)
    blobs = sorted(f for f, c in files.items() if c is None)
    if blobs:
        why[name] = 'binary file %s (firmware; the spec carries text files only)' % blobs[0]
        continue
    mods = [os.path.basename(f)[:-3] for f in files if f.endswith('.ko')]
    allmods[name] = mods
    extra = {f: c for f, c in files.items() if not f.endswith('.ko')}
    if not mods and name in autoload:
        prio, amods, boot, fmods = autoload[name]
        mods = allmods[name] = fmods
        live = [m for m in amods if m.replace('-', '_') not in builtin]
        if live and not extra:
            fname = (prio + '-' if prio else '') + name[5:]
            extra['/etc/modules.d/' + fname] = ''.join(m + '\n' for m in amods)
            if boot:
                extra['/etc/modules-boot.d/' + fname] = '-> ../modules.d/' + fname
    ship, need, missing = [], [], []
    for m in mods:
        k = m.replace('-', '_')
        if k in builtin or k in base:
            need.append(m)
        elif k in built:
            ship.append(built[k][:-3])
        elif m in PARTIAL.get(name, {}):
            continue
        else:
            missing.append(m)
    if missing:
        why[name] = 'missing ' + ' '.join(missing)
        continue
    res[name] = dict(d=d, ship=sorted(ship), need=sorted(need), files=extra)

# Depends must describe this kernel: an official dependency on a package not provided here is dropped when no
# module of the package needs one of its modules (bonding: kmod-tls only serves TLS offload, absent here);
# otherwise the package is not provided either.
changed = True
while changed:
    changed = False
    for name in list(res):
        bad = [x for x in depnames(res[name]['d']) if x.startswith('kmod-') and x not in res]
        mine = res[name]['ship'] + res[name]['need']
        used = set().union(*(moddeps(m) for m in mine)) if mine else set()
        real = [x for x in bad if used & {m.replace('-', '_') for m in allmods.get(x, [])}]
        if real:
            why[name] = 'needs ' + ' '.join(real)
            del res[name]
            changed = True
        elif bad:
            res[name]['dropped'] = sorted(set(res[name].get('dropped', [])) | set(bad))

print('# kmod packages for the XGS136 kernel (6.6.116). Names, Depends, Provides and files follow')
print('# OpenWrt 24.10.8 x86/64; generated by pkg/kmods-spec.py.')
print('# Modules: shipped in the package (kmods-opkg/). Base: in the image module tree or built in.')
for name in sorted(res):
    r, d = res[name], res[name]['d']
    print()
    print('Package: ' + name)
    print('Version: ' + d['Version'].replace(OFFICIAL_KERNEL, '%K', 1))
    deps = [x.strip() for x in d.get('Depends', '').split(',') if x.strip() and not x.strip().startswith('kernel ')
            and x.strip().split()[0] not in r.get('dropped', [])]
    if deps:
        print('Depends: ' + ', '.join(deps))
    for k in ('Provides', 'Source', 'SourceName', 'License', 'LicenseFiles', 'Section', 'CPE-ID'):
        if d.get(k):
            print('%s: %s' % (k, d[k]))
    print('Description: ' + d['Description'])
    if r['ship']:
        print('Modules: ' + ' '.join(r['ship']))
    if r['need']:
        print('Base: ' + ' '.join(r['need']))
    for x in r.get('dropped', []):
        print('Dropped: %s (official dependency; no module of this kernel uses it)' % x)
    for m, reason in sorted(PARTIAL.get(name, {}).items()):
        print('Missing: %s (%s)' % (m, reason))
    for f in sorted(r['files']):
        c = r['files'][f]
        if c.startswith('-> '):
            print('Link: %s %s' % (f, c[3:]))
        else:
            print('File: ' + f)
            for line in c.rstrip('\n').split('\n'):
                print(' ' + (line if line else '.'))
print()
extra = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'kmods-extra.spec')).read().rstrip('\n')
print(extra)
print()
# a package the extra spec defines (placeholders) is not listed as not provided
for name in sorted(set(why) - set(re.findall(r'^Package: (\S+)$', extra, re.M))):
    print('# not provided: %s: %s' % (name, why[name]))
