#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Install the platform files of this tree into an image root.

  stage-components.py <root> --kernel-dir DIR --pkg-dir DIR --runlimit FILE

<root>          rootfs that ImageBuilder produced, with npud, switchd and npucmd already installed
--kernel-dir    kbuild.sh output: kmods/ledtrig-*.ko and kmods-npu/npu.ko
--pkg-dir       the patched packages; each package listed in scripts/build/pkg/components.lst is
                copied to /usr/share/component-check/pkgs/ so component-check can restore it. A listed
                file that is not in --pkg-dir matches the one package file with the same name and +xgsN
                suffix (the LuCI packages follow the official feed version); the installed list names
                the file actually copied
--runlimit      static x86-64 build of src/switch/src/runlimit.c

PLATFORM_I18N_ZH=0 / PLATFORM_I18N_JA=0 leave the Chinese / Japanese WebUI catalogs out.
Files are written as root:root when run as root. Services listed in SERVICES get the same
/etc/rc.d links that "/etc/init.d/<name> enable" would create.
"""
import argparse, os, re, shutil, sys
from pathlib import Path

TOP = Path(__file__).resolve().parents[2]
PLATFORM = TOP / 'src/platform/files'
OVERLAY = TOP / 'target/overlay'
KVER = '6.6.116'

# (source, mode, destination); a source without a prefix is relative to src/platform/files and lands
# at the same path in the image
FILES = [
    ('usr/lib/lua/platform/board.lua', '644'),
    *[('usr/share/platform/boards/' + b.name, '644') for b in sorted((PLATFORM / 'usr/share/platform/boards').glob('*.lua'))],
    ('usr/share/platform/boards/README.txt', '644'),
    ('usr/sbin/boardctl', '755'),
    ('lib/preinit/03_sysinfo_board', '644'),
    ('lib/preinit/35_failsafe_npu', '644'),
    ('etc/board.d/00_model', '755'),
    ('usr/lib/lua/platform/paths.lua', '644'),
    ('usr/sbin/pathstatus', '755'),
    ('usr/lib/lua/platform/webui.lua', '644'),
    ('usr/libexec/rpcd/platform', '755'),
    ('usr/share/rpcd/acl.d/luci-app-platform.json', '644'),
    ('usr/share/luci/menu.d/luci-app-platform.json', '644'),
    ('www/luci-static/resources/platform/common.js', '644'),
    ('www/luci-static/resources/platform/vlan.js', '644'),
    ('www/luci-static/resources/view/network/switchctl.js', '644'),
    ('www/luci-static/resources/view/network/turboacc.js', '644'),
    ('www/luci-static/resources/view/system/poe.js', '644'),
    ('www/luci-static/resources/preload/switch-conflicts.js', '644'),
    ('www/cgi-bin/client-address', '755'),
    ('usr/lib/npu/settings.sh', '644'),
    ('usr/sbin/module-settings', '755'),
    ('etc/init.d/module-settings', '755'),
    ('usr/lib/lua/platform/poe.lua', '644'),
    ('usr/sbin/poectl', '755'),
    ('etc/init.d/poe', '755'),
    ('usr/sbin/sfpctl', '755'),
    ('usr/sbin/ledctl', '755'),
    *[(f'kernel:kmods/ledtrig-{t}.ko', '644', f'/lib/modules/{KVER}/addon/ledtrig-{t}.ko')
      for t in ('timer', 'default-on', 'heartbeat', 'netdev', 'oneshot')],
    ('overlay:etc/board.d/01_leds', '644', '/etc/board.d/01_leds'),
    ('overlay:etc/diag.sh', '755', '/etc/diag.sh'),
    ('overlay:etc/board.d/02_network', '755', '/etc/board.d/02_network'),
    ('usr/lib/lua/platform/sensors.lua', '644'),
    ('usr/sbin/hwsensors', '755'),
    ('usr/sbin/fancontrol', '755'),
    ('etc/init.d/fancontrol', '755'),
    ('usr/share/rpcd/acl.d/luci-app-fancontrol.json', '644'),
    ('usr/share/luci/menu.d/luci-app-fancontrol.json', '644'),
    ('www/luci-static/resources/view/system/fancontrol.js', '644'),
    ('www/luci-static/resources/view/status/include/12_sensors.js', '644'),
    ('usr/lib/lua/luci/i18n/platform.zh-cn.lmo', '644'),
    ('usr/lib/lua/luci/i18n/platform.ja.lmo', '644'),
    ('usr/lib/lua/platform/logkeep.lua', '644'),
    ('usr/sbin/logkeep', '755'),
    ('etc/init.d/logkeep', '755'),
    ('usr/lib/lua/platform/storage.lua', '644'),
    ('usr/sbin/datapart', '755'),
    ('etc/init.d/datapart', '755'),
    ('usr/libexec/rpcd/logkeep', '755'),
    ('usr/share/rpcd/acl.d/luci-app-logkeep.json', '644'),
    ('usr/share/luci/menu.d/luci-app-logkeep.json', '644'),
    ('www/luci-static/resources/view/status/syslog_persistent.js', '644'),
    ('usr/sbin/policy-transaction', '755'),
    ('usr/sbin/component-check', '755'),
    ('etc/init.d/component-check', '755'),
    ('kernel:kmods-npu/npu.ko', '644', f'/lib/modules/{KVER}/addon/npu.ko'),
    ('usr/lib/npu/netns.sh', '755'),
    ('overlay:opt/sophos/bin/sysinit', '755', '/opt/sophos/bin/sysinit'),
    ('overlay:lib/upgrade/npu-firmware.sh', '644', '/lib/upgrade/npu-firmware.sh'),
    ('usr/sbin/npu-flash', '755'),
    ('overlay:opt/sophos/bin/xgs-ssh.sh', '755', '/opt/sophos/bin/xgs-ssh.sh'),
    ('usr/sbin/prsctl', '755'),
    ('usr/sbin/rssctl', '755'),
    ('etc/ppp/ip-up.d/50-pppoe-session', '755'),
    ('usr/lib/lua/platform/switch_info.lua', '644'),
    ('usr/sbin/switchinfo', '755'),
    ('usr/lib/lua/platform/portclose.lua', '644'),
    ('usr/sbin/portclose', '755'),
    ('runlimit:', '755', '/usr/libexec/runlimit'),
]
OPTIONAL = {'usr/lib/lua/luci/i18n/platform.zh-cn.lmo': 'PLATFORM_I18N_ZH',
            'usr/lib/lua/luci/i18n/platform.ja.lmo': 'PLATFORM_I18N_JA'}
SERVICES = ['component-check', 'module-settings', 'poe', 'fancontrol', 'datapart', 'logkeep', 'npud', 'switchd']
PACKAGED = {'npud': '/usr/sbin/npud', 'switchd': '/usr/sbin/switchd', 'npucmd': '/usr/lib/npu/npucmd'}


def source(spec, a):
    kind, _, rel = spec.rpartition(':')
    return {'': PLATFORM / rel, 'overlay': OVERLAY / rel, 'top': TOP / rel,
            'kernel': Path(a.kernel_dir) / rel, 'runlimit': Path(a.runlimit)}[kind]


def entries(a):
    out = []
    for ent in FILES:
        spec, mode = ent[0], ent[1]
        if spec in OPTIONAL and os.environ.get(OPTIONAL[spec], '1') == '0':
            continue
        out.append((source(spec, a), ent[2] if len(ent) > 2 else '/' + spec, int(mode, 8)))
    return out


CC_LIST = '/usr/share/component-check/components.lst'


def components(pkg_dir):
    """(list text with resolved file names, [(package file, path on the device)], [missing])."""
    text, files, missing = [], [], []
    for line in (TOP / 'scripts/build/pkg/components.lst').read_text().splitlines():
        if not line.strip() or line.startswith('#'):
            text.append(line)
            continue
        f = line.split('|')
        want = Path(f[6])
        src = Path(pkg_dir) / want.name
        if not src.is_file():
            m = re.match(r'([^_]+)_.*?(\+xgs\d+)_.+\.ipk$', want.name)
            cand = sorted(Path(pkg_dir).glob(f'{m[1]}_*{m[2]}_*.ipk')) if m else []
            if len(cand) != 1:
                missing.append(str(src))
                continue
            src = cand[0]
        f[6] = str(want.parent / src.name)
        text.append('|'.join(f))
        files.append((src, f[6]))
    return '\n'.join(text) + '\n', files, missing


def rc_links(init_dir):
    """[(service, link)] that "/etc/init.d/<service> enable" creates, for each of SERVICES."""
    out = []
    for s in SERVICES:
        txt = (Path(init_dir) / s).read_text()
        for key, pre in (('START', 'S'), ('STOP', 'K')):
            m = re.search(rf'^{key}=(\d+)', txt, re.M)
            if m:
                out.append((s, f'{pre}{m.group(1)}{s}'))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('root')
    ap.add_argument('--kernel-dir', required=True)
    ap.add_argument('--pkg-dir', required=True)
    ap.add_argument('--runlimit', required=True)
    a = ap.parse_args()
    root = Path(a.root)
    asroot = os.geteuid() == 0

    missing = [str(s) for s, _, _ in entries(a) if not s.is_file()]
    cc_text, cc_files, cc_missing = components(a.pkg_dir)
    missing += cc_missing
    missing += [f'{p} in the root (package {n})' for n, p in PACKAGED.items() if not (root / p.lstrip('/')).is_file()]
    if missing:
        sys.exit('stage-components: missing\n  ' + '\n  '.join(missing))

    def put(src, dst, mode):
        p = root / dst.lstrip('/')
        p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, p)
        os.chmod(p, mode)
        if asroot:
            os.chown(p, 0, 0)

    for src, dst in cc_files:
        put(src, dst, 0o644)
    p = root / CC_LIST.lstrip('/')
    p.write_text(cc_text)
    os.chmod(p, 0o644)
    if asroot:
        os.chown(p, 0, 0)
    for src, dst, mode in entries(a):
        put(src, dst, mode)

    rcd = root / 'etc/rc.d'
    rcd.mkdir(parents=True, exist_ok=True)
    links = rc_links(root / 'etc/init.d')
    for s in SERVICES:
        for old in rcd.glob(f'[SK][0-9]*{s}'):
            if re.fullmatch(rf'[SK]\d+{re.escape(s)}', old.name):
                old.unlink()
    for s, link in links:
        os.symlink(f'../init.d/{s}', rcd / link)
    print(f'stage-components: {len(entries(a))} files, rc.d {" ".join(l for _, l in links)}')


if __name__ == '__main__':
    main()
