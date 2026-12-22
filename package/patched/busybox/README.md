# busybox

Upstream: OpenWrt 24.10.8 `busybox` 1.36.1, `PKG_RELEASE` 3, with OpenWrt's own patches (lock,
netmsg, udhcpc, nslookup, ip link and others the system scripts depend on).
Shipped as `busybox_1.36.1-r3+xgs1`: a different configuration, no source patches.

One static binary serves two places: `/bin/busybox` in the root filesystem, and the external
initrd (`target/initrd/`), which mounts the root filesystem and provides the rescue shell. Static
linking means the initrd needs no libc.

## Configuration

`busybox.config` holds every `BUSYBOX_*` line of the final configuration. The configuration is based on the following rules:

1. Applets and their sub-features: upstream 1.36.1 `make defconfig` (everything on).
2. Global and libbb settings: OpenWrt defaults (no SUID, no utmp, no PAM/SELinux), except
   `STATIC=y`, `BUSYBOX=y` (the initrd builds its applet links from `--list-full`),
   `FEATURE_DATE_NANO` (`date +%N`) and `FLOAT_DURATION` (`sleep 0.1`). `DESKTOP` stays off as in
   the official build: it changes the output of `ps`, `ls -l`, `free`, `du` and others.
3. Applets that another package in the image installs at the same path are off (procd, netifd,
   kmod, ip-full, tc-full, ubox logread, pciutils, coreutils timeout, uclient-fetch, util-linux,
   e2fsprogs).
4. Applets not applicable to the hardware are off: account management (only root logs in), VT/keyboard/
   framebuffer (serial console only), floppy/MINIX/NAND/UBI tools, package tools of other
   distributions, mail and print, runit, daemons that duplicate OpenWrt services, and obsolete
   tools.
5. Every applet the official build has (118, `ip` excepted) behaves as in the official build: for a
   call that works there, stdout, stderr and exit code are identical. Only options the official
   build rejects may be added. Options from the upstream defconfig that change official output
   (for example `top` decimal and SMP columns, which empty the LuCI process list; `passwd`
   defaulting to DES; the `crontab` directory; `sort -k`, `tr` classes, `tar` user names, `nc`
   implementation) are set back to the official values.

Result: 247 applets, the official 118 plus 129 more (fdisk, blkid, diff/patch, lsof, i2c tools,
devmem, hdparm, microcom for the NPU serial console, ether-wake, tftp, telnet, xxd, unzip, and
`ipaddr`/`iplink`/`iproute` for the initrd rescue shell).

## Build

In an OpenWrt 24.10.8 SDK: `./scripts/feeds install busybox`, apply `Makefile-xgs.diff`
(`PKG_RELEASE:=3+xgs1`; increase N when the configuration changes), append `busybox.config` to
`.config`, disable `busybox-selinux`, `make defconfig`, `make package/busybox/{clean,compile}`.
Dependencies are the official ones.

## Installation

The image build installs it from its local source (`r3+xgs1` sorts above `r3`) and verifies the
version and the `/bin/busybox` hash; `target/overlay/etc/uci-defaults/95-opkg-hold` holds every
`+xgs<N>` package at first boot. To restore the official package:
`opkg flag user busybox; opkg install --force-downgrade busybox` (the initrd is not affected).

Licence: GPL-2.0-only (upstream busybox).
