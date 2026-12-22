#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Build the disk image for Sophos XGS 136/138 hardware (one image for both boards):
# OpenWrt 24.10.8 userspace (musl) on the 6.6.116 kernel built from the vendor's GPL source,
# the vendor's glibc programs under /opt/sophos, and the NPU firmware package.
#
# Run as root on Linux (loop mounts, depmod, mksquashfs from the ImageBuilder):
#   IMAGEBUILDER=... VENDOR_DIR=... KERNEL_DIR=... PKG_DIR=... NPU_DIR=... DL_DIR=... sh scripts/build/build-image.sh
#
# Inputs (docs/building.md describes how each one is produced):
#   IMAGEBUILDER extracted openwrt-imagebuilder-24.10.8-x86-64; this script writes into it (packages/, tmp/)
#               (not IB: the ImageBuilder Makefile reads IB from the environment)
#   VENDOR_DIR  files from the user's own unit (docs/vendor-files.md): root/ boot/ npu/ npu-base/ old-root/
#   KERNEL_DIR  scripts/build/kbuild.sh output: bzImage, kmods/ (with config-6.6.116-xgs.txt), kmods-npu/npu.ko,
#               kmods-oss/, kmods-oss-npu/, kmods-upstream/, kmods-ipv6sub/ipv6-sub-dsa.ko, kmods-opkg/
#   PKG_DIR     the .ipk files of package/*, each built as its README.md describes: the patched OpenWrt
#               packages (+xgsN), npud, switchd, npucmd, pbr, luci-app-pbr, luci-app-passthrough
#   NPU_DIR     agent.so (src/offload/build.sh), npucmdd and umsd-tcam.so (src/switch/ml2/build-arm64.sh)
#   DL_DIR      official 24.10.8 packages fetched by dl-feed.sh / dl-ipsec.sh, one directory per set with
#               SHA256SUMS: luci-i18n/ acpid/ ttyd/ upnp-nft/ wireguard/ pbr/ (mwan3/ ipsec/ when enabled)
# Options: OUT (default ./out), VERSION (banner, default dev), NPU_FW=1, TTYD=1, UPNP=1, WIREGUARD=1,
#   I18N_OFFICIAL=1, MWAN3=0, IPSEC=0, SQM=0.
# Product: $OUT/xgs13x-owrt2410-sfos22-6.6.116-sqfs.img (dd) and .img.gz (sysupgrade).
#
# Disk layout: p1 boot 16 MiB vfat; p2 system 8 GiB = read-only squashfs followed by an ext4 overlay that
# /lib/preinit/79_overlay_init creates on first boot; p3 data is created at first boot up to the end of the
# disk. The image file ends 128 KiB after the squashfs.
set -eu
TOP=$(cd "$(dirname "$0")/../.." && pwd)
B=$TOP/scripts/build
: "${IMAGEBUILDER:?IMAGEBUILDER: extracted ImageBuilder}" "${VENDOR_DIR:?VENDOR_DIR: vendor bundle}" "${KERNEL_DIR:?KERNEL_DIR: kbuild.sh output}"
: "${PKG_DIR:?PKG_DIR: built packages}" "${DL_DIR:?DL_DIR: official feed packages}"
NPU_FW=${NPU_FW:-1}; TTYD=${TTYD:-1}; UPNP=${UPNP:-1}; WIREGUARD=${WIREGUARD:-1}; I18N_OFFICIAL=${I18N_OFFICIAL:-1}
MWAN3=${MWAN3:-0}; IPSEC=${IPSEC:-0}; SQM=${SQM:-0}
[ "$NPU_FW" = 0 ] || : "${NPU_DIR:?NPU_DIR: agent.so, npucmdd, umsd-tcam.so}"
OUT=$(mkdir -p "${OUT:-$PWD/out}" && cd "${OUT:-$PWD/out}" && pwd)
OV=$OUT/overlay
KVER=6.6.116
S=$VENDOR_DIR/root; SB=$VENDOR_DIR/boot; O=$VENDOR_DIR/old-root
die() { echo "build-image: $*" >&2; exit 1; }
sums() { ( cd "$1" && sha256sum -c --quiet SHA256SUMS ) || die "$1: missing files or SHA256SUMS mismatch"; }
installed() { awk -v n="$1" '$0=="Package: "n{p=1;next} p&&/^Version:/{print $2; exit}' "$R/usr/lib/opkg/status"; }

# Project packages, each exactly once in PKG_DIR; the image must end up with these versions.
OURS="netifd ustp busybox luci-mod-status luci-proto-ipv6 firewall4 nftables-json libnftnl11 dnsmasq-full map odhcp6c
 uhttpd uhttpd-mod-ubus luci-app-passthrough npud switchd npucmd"
OURS_LATE="pbr luci-app-pbr"   # installed after the kmod step, from the opkg command line
pkgfile() {
  set -- $(ls "$PKG_DIR/$1"_*.ipk 2>/dev/null)
  [ $# = 1 ] || die "need exactly one $PKG_DIR/${1##*/}_*.ipk"
  echo "$1"
}
pkgver() { v=${1##*/}; v=${v#*_}; v=${v%_x86_64.ipk}; echo "${v%_all.ipk}"; }
for p in $OURS $OURS_LATE; do pkgfile "$p" > /dev/null; done
for d in acpid luci-i18n pbr; do sums "$DL_DIR/$d"; done
[ "$TTYD" = 1 ] && sums "$DL_DIR/ttyd"
[ "$UPNP" = 1 ] && sums "$DL_DIR/upnp-nft"
[ "$WIREGUARD" = 1 ] && sums "$DL_DIR/wireguard"
[ "$MWAN3" = 1 ] && sums "$DL_DIR/mwan3"
[ "$IPSEC" = 1 ] && sums "$DL_DIR/ipsec"
[ -f "$KERNEL_DIR/bzImage" ] && [ -f "$KERNEL_DIR/kmods-npu/npu.ko" ] && [ -f "$KERNEL_DIR/kmods/config-$KVER-xgs.txt" ] \
  || die "$KERNEL_DIR lacks bzImage, kmods-npu/npu.ko or kmods/config-$KVER-xgs.txt"
[ -d "$O/opt/sophos" ] && [ -d "$S/lib/modules/$KVER" ] || die "$VENDOR_DIR is not a vendor bundle (docs/vendor-files.md)"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 6))' || die "python3 >= 3.6 required"

# Package set: firewall4/nftables; iptables-nft only for plugins that call iptables.
PKGS="firewall4 nftables-json iptables-nft ip6tables-nft iptables-mod-extra iptables-mod-conntrack-extra
 ipset conntrack tc-full kmod
 ppp ppp-mod-pppoe map ds-lite 6in4 odhcp6c odhcpd-ipv6only -dnsmasq dnsmasq-full
 luci luci-proto-ppp luci-proto-ipv6 luci-compat
 openssh-client pciutils ethtool-full ip-full ip-bridge lua jq bash coreutils-timeout
 acpid tcpdump-mini iperf3 iputils-ping ustp rpcd-mod-ucode sqm-scripts-npu luci-app-passthrough
 sfdisk resize2fs losetup -mkf2fs
 -kmod-amazon-ena -kmod-amd-xgbe -kmod-bnx2 -kmod-button-hotplug -kmod-drm-i915 -kmod-dwmac-intel -kmod-forcedeth
 npud switchd npucmd"
# kmod packages installed from this kernel's feed in step 3 (kmod-nf-ipvs, kmod-fs-btrfs: empty placeholders).
KMODS_IMAGE="kmod-acpi-button kmod-input-evdev kmod-tun kmod-wireguard kmod-nft-fullcone kmod-nft-portset kmod-veth kmod-ipt-nat6
 kmod-ipt-physdev kmod-br-netfilter kmod-nf-ipvs kmod-fs-btrfs kmod-ipt-nfqueue kmod-nfnetlink-queue kmod-ipt-tproxy kmod-ipt-socket
 kmod-ipt-filter kmod-ipt-hashlimit kmod-ipt-iprange kmod-macvlan kmod-nft-queue kmod-nft-tproxy kmod-nft-socket
 kmod-usb-storage kmod-fs-exfat kmod-fs-ntfs3"
[ "$SQM" = 1 ] && PKGS="$PKGS sqm-scripts luci-app-sqm luci-i18n-sqm-zh-cn luci-i18n-sqm-ja"
[ "$MWAN3" = 1 ] && PKGS="$PKGS mwan3 luci-app-mwan3 luci-i18n-mwan3-zh-cn luci-i18n-mwan3-ja"
[ "$TTYD" = 1 ] && PKGS="$PKGS ttyd luci-app-ttyd luci-i18n-ttyd-zh-cn luci-i18n-ttyd-ja"
[ "$UPNP" = 1 ] && PKGS="$PKGS miniupnpd-nftables luci-app-upnp luci-i18n-upnp-zh-cn luci-i18n-upnp-ja"
[ "$WIREGUARD" = 1 ] && PKGS="$PKGS wireguard-tools luci-proto-wireguard"
[ "$I18N_OFFICIAL" = 1 ] && PKGS="$PKGS luci-i18n-base-zh-cn luci-i18n-firewall-zh-cn luci-i18n-package-manager-zh-cn
 luci-i18n-base-ja luci-i18n-firewall-ja luci-i18n-package-manager-ja"
[ "$IPSEC" = 1 ] && PKGS="$PKGS $(awk '{sub(/_.*/, "", $2); print $2}' "$DL_DIR/ipsec/SHA256SUMS" | tr '\n' ' ')"

echo "== 0. tree-built parts"
# WebUI catalogs from src/platform/po; runlimit is a static helper for rpcd and the switch tools
python3 "$TOP/src/platform/po/i18n.py" lmo
mkdir -p "$OUT/bin"
gcc -std=c11 -O2 -Wall -Wextra -Werror -static -s "$TOP/src/switch/src/runlimit.c" -o "$OUT/bin/runlimit"

echo "== 1. overlay"
rm -rf "$OV"; mkdir -p "$OV/opt"
cp -a "$TOP/target/overlay/." "$OV/"
# vendor /opt/sophos as adapted for this platform, with the 22.0.2 x86 programs it needs
cp -a "$O/opt/sophos" "$OV/opt/"
# vendor sysctl tuning, IPS slow path and masquerade helper are not used
rm -r "$OV/opt/sophos/etc"
rm "$OV/opt/sophos/bin/manage_slowpath.sh" "$OV/opt/sophos/bin/netmap_config.sh"
rm -f "$OV/opt/sophos/bin/xgs-set-masquerade.sh"
cp "$TOP/target/overlay/opt/sophos/bin/sysinit" "$TOP/target/overlay/opt/sophos/bin/xgs-ssh.sh" "$OV/opt/sophos/bin/"
cp -L "$S/bin/xgs-ports" "$S/bin/xgs-platform" "$OV/opt/sophos/bin/"
cp -L "$S/sbin/ip" "$OV/opt/sophos/bin/ip"
cp -L "$S/opt/sophos/keys/mvmgt.x86" "$OV/opt/sophos/keys/mvmgt.x86"
for l in libsbsp.so.1 libgpiod.so.2 libmnl.so.0 libdl.so.2; do
  # 64-bit only: $S/lib also has 32-bit libraries of the same name
  f=$(find "$S/lib/x86_64-linux-gnu" "$S/lib64" "$S/usr/lib/x86_64-linux-gnu" "$S/usr/lib" "$S/lib" -name "$l" 2>/dev/null \
      | while read -r c; do file -L "$c" | grep -q "ELF 64-bit" && { echo "$c"; break; }; done)
  [ -n "$f" ] || die "vendor library $l not found"
  cp -L "$f" "$OV/opt/sophos/lib/$l"
done
# NPU firmware package: the vendor 22.0.2.546 NPU root with agent.so, NPU-side drivers and two start-script
# edits. sysupgrade flashes it before the disk; a dd install flashes it once on first boot.
NPUFW=$OV/opt/sophos/npu-fw
rm -rf "$NPUFW"; mkdir -p "$NPUFW"
NPU_VER=$(cat "$TOP/target/overlay/opt/sophos/npu-fw/version")
echo "$NPU_VER" > "$NPUFW/version"
if [ "$NPU_FW" = 1 ]; then
  NPUVEND=$VENDOR_DIR/npu; NPU138=$VENDOR_DIR/npu-base/xgsdt2-138
  for f in agent.so npucmdd umsd-tcam.so; do [ -f "$NPU_DIR/$f" ] || die "$NPU_DIR/$f missing"; done
  T=$OUT/npu-root; rm -rf "$T"; mkdir -p "$T"
  tar -xpf "$VENDOR_DIR/npu-base/rootfs-22.0.2.546.tar" --numeric-owner -C "$T"
  [ "$(cat "$T/etc/sfversion")" = 22.0.2.546 ] || die "NPU base is not 22.0.2.546"
  # target side of mvmgmt0: rebuilt from the same patched source as the x86 mv_pcinet_drv; vermagic and depends unchanged
  PT=$T/usr/lib/modules/4.14.207-10.22.03/extra/mv_pcinet_trgt.ko
  echo "fcf615b50d31b4f41d5b7f8bb5cca50ed11ee1298cabcc63d738b9bb3a18cd53  $PT" | sha256sum -c --quiet -
  install -m 644 "$KERNEL_DIR/kmods-oss-npu/mv_pcinet_trgt.ko" "$PT"
  U=opt/sophos/usfp/armada
  for f in usfp usfp_rh.ko; do cmp "$T/$U/$f" "$NPUVEND/$U/$f" || die "NPU base $f differs from the vendor file"; done
  # usfp and usfp_rh.ko stay the vendor files; agent.so patches usfp in memory before its main(), usfp_fix.ko
  # patches usfp_rh before it initialises (src/usfp-patches/README.md)
  cp -p "$NPUVEND/$U/usfp_startup_armada.sh" "$T/$U/usfp_startup_armada.sh"; rm -f "$T/$U/usfp_startup_armada.sh.orig"
  rm -rf "$T/opt/sophos/xgs" "$T/opt/sophos/agent"; mkdir -p "$T/opt/sophos/agent"
  install -m 755 "$NPU_DIR/agent.so" "$T/opt/sophos/agent/agent.so"
  install -m 644 "$KERNEL_DIR/kmods-oss-npu/usfp_fix.ko" "$T/opt/sophos/agent/usfp_fix.ko"
  sed -i 's#^insmod \$BASE_DIR/usfp_rh.ko$#insmod /opt/sophos/agent/usfp_fix.ko\n&#' "$T/$U/usfp_startup_armada.sh"
  [ "$(grep -A1 -x 'insmod /opt/sophos/agent/usfp_fix.ko' "$T/$U/usfp_startup_armada.sh" | tail -1)" = 'insmod $BASE_DIR/usfp_rh.ko' ] \
    || die "usfp_fix load line not inserted"
  install -m 755 "$NPU_DIR/npucmdd" "$T/opt/sophos/agent/npucmdd"
  install -m 755 "$TOP/src/switch/ml2/start-npucmdd.sh" "$T/opt/sophos/agent/start-npucmdd.sh"
  sed -i '/^\$usfp_binary -c \$eal_mask /i /opt/sophos/agent/start-npucmdd.sh >>/tmp/npucmdd.log 2>\&1 \&' "$T/$U/usfp_startup_armada.sh"
  [ "$(grep -c '^/opt/sophos/agent/start-npucmdd.sh ' "$T/$U/usfp_startup_armada.sh")" = 1 ] || die "npucmdd start line not inserted"
  sed -i 's#^\$usfp_binary -c \$eal_mask #LD_PRELOAD=/opt/sophos/agent/agent.so $usfp_binary -c $eal_mask #' "$T/$U/usfp_startup_armada.sh"
  [ "$(grep -c '^LD_PRELOAD=/opt/sophos/agent/agent.so \$usfp_binary -c ' "$T/$U/usfp_startup_armada.sh")" = 1 ] || die "usfp start line not rewritten"
  # TCAM guard: umsd-tcam.so is preloaded into UMSD_NPU at both of its start lines, nothing else changes
  cmp "$T/$U/armada_target_setup_usfp.sh" "$NPUVEND/$U/armada_target_setup_usfp.sh" || die "NPU base armada_target_setup_usfp.sh differs from the vendor file"
  install -m 755 "$NPU_DIR/umsd-tcam.so" "$T/opt/sophos/agent/umsd-tcam.so"
  sed -i -E 's#^([[:space:]]*)stdbuf -oL UMSD_NPU #\1LD_PRELOAD=/opt/sophos/agent/umsd-tcam.so stdbuf -oL UMSD_NPU #' "$T/$U/armada_target_setup_usfp.sh"
  [ "$(grep -c 'LD_PRELOAD=/opt/sophos/agent/umsd-tcam.so stdbuf -oL UMSD_NPU ' "$T/$U/armada_target_setup_usfp.sh")" = 2 ] \
    && [ "$(diff "$NPUVEND/$U/armada_target_setup_usfp.sh" "$T/$U/armada_target_setup_usfp.sh" | grep -c '^>')" = 2 ] || die "UMSD start lines not rewritten"
  # one NPU root for both boards: the XGS138 DTB, U-Boot and env come from the vendor bundle; each env loads its own DTB
  for f in cn9131-Sophos-XGS138.dtb:d48bb10bea4c71708deb1b2fcf2230b072f9fc7b1a8551b92f7088bc2cfda95d \
           xgsdt2-138-boot.img:49997a5791d503c8d31d18029f3d243d1828f571dfc599a1bbb636b9fef15635 \
           xgsdt2-138-boot-env.bin:2c0d4423542c0ed7a400e829cf6b68b7ffb40a336c0ae3080bfd8e596e83d913; do
    echo "${f##*:}  $NPU138/${f%%:*}" | sha256sum -c --quiet - || die "XGS138 NPU boot file ${f%%:*} missing or not the vendor's"
    install -m 644 "$NPU138/${f%%:*}" "$T/boot/${f%%:*}"
  done
  for f in Image:d10e64a460db02a8825b6de3ac3fed08cfeafaf8d234498a5b2429744f7f41a9 \
           cn9131-Sophos-XGS136.dtb:c882ceef3654eb7015893d8a46d94c577f3af863039bf10a17053e0de449e7bf \
           cn9131-Sophos-XGS138.dtb:d48bb10bea4c71708deb1b2fcf2230b072f9fc7b1a8551b92f7088bc2cfda95d; do
    echo "${f##*:}  $T/boot/${f%%:*}" | sha256sum -c --quiet - || die "NPU root /boot lacks the vendor ${f%%:*}"
  done
  echo "$NPU_VER" > "$T/etc/sfversion"
  ( cd "$T" && find . -type f ! -path ./etc/sfversion -print0 | LC_ALL=C sort -z | xargs -0 sha256sum ) > "$NPUFW/rootfs.sha256"
  echo "NPU firmware $NPU_VER content digest $(sha256sum < "$NPUFW/rootfs.sha256" | cut -c1-64)"
  tar -czf "$NPUFW/rootfs.tar.gz" --numeric-owner -C "$T" .
  sha256sum "$NPUFW/rootfs.tar.gz" | cut -c1-64 > "$NPUFW/rootfs.tar.gz.sha256"
  # U-Boot images and default environments of both boards; flash-npu-22.sh picks the pair by NPU part number
  mkdir -p "$NPUFW/boot"
  for f in xgsdt2-126136-boot.img:f9ee063c0396086ff59e55b86ba5426fb3e8435ed3b7916df1dd88da5b50806e \
           xgsdt2-126136-boot-env.bin:0f283b1cb6dcee3e9976efa9c6043b06c0102451a5cf2bd1e4aa61325505d2c5 \
           xgsdt2-138-boot.img:49997a5791d503c8d31d18029f3d243d1828f571dfc599a1bbb636b9fef15635 \
           xgsdt2-138-boot-env.bin:2c0d4423542c0ed7a400e829cf6b68b7ffb40a336c0ae3080bfd8e596e83d913; do
    echo "${f##*:}  $T/boot/${f%%:*}" | sha256sum -c --quiet -
    install -m 644 "$T/boot/${f%%:*}" "$NPUFW/boot/${f%%:*}"
  done
  ( cd "$NPUFW/boot" && sha256sum xgsdt2-126136-boot.img xgsdt2-126136-boot-env.bin xgsdt2-138-boot.img xgsdt2-138-boot-env.bin > boot.sha256 )
  rm -rf "$T"
  F=$TOP/target/overlay/opt/sophos/npu-fw
  cp -p "$F/flash-npu-22.sh" "$F/npu-set-boot.sh" "$F/npu-uboot-recover" "$F/README.txt" "$NPUFW/"
  # NPU U-Boot recovery over the x86 MCP2210 USB-SPI bridge uses the vendor tool (glibc, libc only)
  echo "eae8db6186234e5eaf01cc35aeddfbf0ea7a80a51a642972e7b36bf2fd95b3d5  $S/bin/xgs-usb-spi-flash" | sha256sum -c --quiet -
  install -m 755 "$S/bin/xgs-usb-spi-flash" "$OV/opt/sophos/bin/xgs-usb-spi-flash"
  [ -f "$OV/opt/sophos/lib/libc.so.6" ] || die "xgs-usb-spi-flash needs /opt/sophos/lib/libc.so.6"
fi
# loader and default library path of the glibc programs; OpenWrt itself stays musl
mkdir -p "$OV/lib" "$OV/etc/init.d" "$OV/etc/rc.d"
ln -sfn ../opt/sophos/lib "$OV/lib/x86_64-linux-gnu"
ln -sfn ../opt/sophos/lib/ld-linux-x86-64.so.2 "$OV/lib/ld-linux-x86-64.so.2"
cp "$O/etc/init.d/sophos" "$OV/etc/init.d/platform"
ln -sfn ../init.d/platform "$OV/etc/rc.d/S15platform"
ln -sfn ../init.d/platform "$OV/etc/rc.d/K90platform"

echo "== 2. imagebuilder"
cd "$IMAGEBUILDER"
mkdir -p packages
[ "$I18N_OFFICIAL" = 1 ] && cp -p "$DL_DIR"/luci-i18n/luci-i18n-*.ipk packages/
[ "$MWAN3" = 1 ] && cp -p "$DL_DIR"/mwan3/*.ipk packages/
[ "$IPSEC" = 1 ] && cp -p "$DL_DIR"/ipsec/*.ipk packages/
[ "$TTYD" = 1 ] && cp -p "$DL_DIR"/ttyd/*.ipk packages/
cp -p "$DL_DIR"/acpid/*.ipk packages/
[ "$UPNP" = 1 ] && { rm -f packages/miniupnpd-*.ipk; cp -p "$DL_DIR"/upnp-nft/*.ipk packages/; }
[ "$WIREGUARD" = 1 ] && cp -p "$DL_DIR"/wireguard/*.ipk packages/
# +xgsN packages outrank the feed packages of the same name in the local feed
for p in $OURS; do rm -f "packages/${p}_"*.ipk; cp -p "$(pkgfile "$p")" packages/; done
rm -f packages/sqm-scripts-npu_*.ipk; SQMNPU_IPK=$(python3 "$TOP/src/platform/sqm-npu/mkpkg.py" packages)
SQMNPU_VER=$(pkgver "$SQMNPU_IPK")
rm -f packages/pbr_*.ipk packages/luci-app-pbr_*.ipk packages/luci-i18n-pbr-*.ipk packages/dnsmasq_*.ipk
# ImageBuilder only resolves the package set (rootfs.tar.gz) and provides the GPT/BIOS boot/p1 of its EFI image;
# the system partition is made below
make image PROFILE=generic PACKAGES="$(echo $PKGS)" FILES="$OV" ROOTFS_PARTSIZE=1024 \
  BIN_DIR="$OUT/ib" > "$OUT/ib.log" 2>&1 || { tail -40 "$OUT/ib.log"; exit 1; }
IB_EFI=$(ls "$OUT"/ib/*generic-squashfs-combined-efi.img.gz)
IB_TAR=$(ls "$OUT"/ib/*generic-rootfs.tar.gz)

echo "== 3. kernel and modules"
IMG="$OUT/xgs13x-owrt2410-sfos22-$KVER-sqfs.img"
R="$OUT/root"; P1="$OUT/p1.img"
rm -rf "$R" "$P1" "$OUT/root.squashfs"; mkdir -p "$R" "$OUT/p1"
tar -xzf "$IB_TAR" --numeric-owner -C "$R"
# sysupgrade: refuse a kept-config backup that does not fit the new p1; flash the NPU before the disk
patch -d "$R" -p1 -F0 -N --no-backup-if-mismatch < "$TOP/patches/base-files/900-backup-fits.patch"
patch -d "$R" -p1 -F0 -N --no-backup-if-mismatch < "$TOP/patches/base-files/901-npu-firstboot.patch"
grep -q 'platform_pre_upgrade "$IMAGE"' "$R/lib/upgrade/stage2" && ! grep -q 'platform_pre_upgrade' "$R/lib/upgrade/platform.sh" \
  || die "base-files stage2/platform.sh changed: platform_pre_upgrade hook not usable"
gunzip -c "$IB_EFI" 2>/dev/null | dd of="$P1" bs=512 skip=512 count=32768 2>/dev/null || true
[ "$(stat -c %s "$P1")" = $((32768*512)) ] || die "could not extract the boot partition"
trap 'umount "$OUT/p1" 2>/dev/null || true' EXIT
mount -o loop "$P1" "$OUT/p1"
cp "$KERNEL_DIR/bzImage" "$OUT/p1/boot/vmlinuz"
# first-boot NPU check marker: a dd install did not pass the sysupgrade hook; sysinit removes it once the NPU answers
[ "$NPU_FW" = 1 ] && printf 'NPU firmware check on the first boot (removed by sysinit)\n' > "$OUT/p1/boot/npu-firstboot"
# modules: the vendor 6.6.116 tree replaces OpenWrt's; of the vendor-only modules keep the fast-path chain
rm -rf "$R"/lib/modules/*
cp -a "$S/lib/modules/$KVER" "$R/lib/modules/"
( cd "$R/lib/modules/$KVER"
  for f in $(find external extra -name '*.ko'); do
    case "$f" in
      external/kmod-sp2fp/sp2fp.ko|external/kmod-ust/ust.ko|external/kmod-misc/sfos_hooks.ko|external/kmod-prophandler/prophandler.ko|\
      external/usfp-firewall/usfp_firewall.ko|extra/mv_pport.ko|extra/mv_armada_drv.ko|extra/mv_giu_drv.ko|extra/mv_pcinet_drv.ko|extra/mv_nwa_host.ko) ;;
      *) rm "$f" ;;
    esac
  done
  rm -r net/netfilter/sfos
  find external -type d -empty -delete
  find . -maxdepth 1 -name '*.ko' -print -delete )
# vendor modules that kernel patches 0013, 0015 and 0016 fix while they load: the exact vendor files are required
for m in external/kmod-misc/sfos_hooks:334f9cb2da31f1909aebbb6c1d382338e4d928bba8ecb5d481de36e98f97a8fd \
         external/kmod-sp2fp/sp2fp:a72a29f30f1e4f1ee0bbaac506dc0791fa5b2a52334633a6be90cfd92cf327db \
         external/kmod-prophandler/prophandler:42d799ff481c85f673b067967d8357f07a0dd42ddff0a6f5bc1b94f9bc242ae7; do
  echo "${m##*:}  $R/lib/modules/$KVER/${m%%:*}.ko" | sha256sum -c --quiet - || die "vendor ${m%%:*}.ko is not the supported version"
done
# project modules (npu.ko and the LED triggers are placed by stage-components.py)
mkdir -p "$R/lib/modules/$KVER/addon"
find "$KERNEL_DIR/kmods" -maxdepth 1 -name '*.ko' -exec cp {} "$R/lib/modules/$KVER/addon/" \;
python3 "$B/stage-components.py" "$R" --kernel-dir "$KERNEL_DIR" --pkg-dir "$PKG_DIR" --runlimit "$OUT/bin/runlimit"
# firewall4 + nftables only: nothing may pull fw3, iptables-legacy, ebtables/arptables or the iptables-based
# FullCone/PORTSET/pbr/UPnP builds in
! grep -qE '^Package: (firewall|iptables-zz-legacy|ip6tables-zz-legacy|xtables-legacy|ebtables.*|arptables.*|miniupnpd-iptables|pbr-iptables|iptables-mod-fullconenat|iptables-mod-portset)$' \
  "$R/usr/lib/opkg/status" || die "fw3 or iptables-legacy components in the root"
for p in iptables-nft ip6tables-nft; do grep -q "^Package: $p\$" "$R/usr/lib/opkg/status" || die "$p missing"; done
! grep -q '^Package: dnsmasq$' "$R/usr/lib/opkg/status" || die "both dnsmasq and dnsmasq-full installed"
[ "$UPNP" != 1 ] || grep -q '^Package: miniupnpd-nftables$' "$R/usr/lib/opkg/status" || die "miniupnpd-nftables missing"
[ "$WIREGUARD" != 1 ] || { grep -q '^Package: luci-proto-wireguard$' "$R/usr/lib/opkg/status" && [ -x "$R/usr/bin/wg" ]; } \
  || die "WireGuard not installed"
if [ "$MWAN3" = 1 ]; then
  # installed but disabled; the factory config keeps only the globals section
  rm -f "$R"/etc/rc.d/[SK][0-9][0-9]mwan3
  mkdir -p "$R/lib/upgrade/keep.d" && echo '/etc/rc.d/S??mwan3' > "$R/lib/upgrade/keep.d/mwan3-enable"
  awk '/^config /{keep=($2=="globals")} !/^config / && !keep && /^[ \t]/{next} /^config / && !keep{next} {print}' \
    "$R/etc/config/mwan3" | cat -s > "$OUT/mwan3.conf" && mv "$OUT/mwan3.conf" "$R/etc/config/mwan3"
fi
for p in $OURS; do
  [ "$(installed "$p")" = "$(pkgver "$(pkgfile "$p")")" ] || die "$p in the root is $(installed "$p"), not $(pkgver "$(pkgfile "$p")")"
done
[ "$(installed sqm-scripts-npu)" = "$SQMNPU_VER" ] || die "sqm-scripts-npu is not $SQMNPU_VER"
python3 "$B/pkg/mkipk.py" hold "$R" netifd luci-mod-status luci-proto-ipv6 firewall4 nftables-json libnftnl11 dnsmasq-full map \
  odhcp6c uhttpd uhttpd-mod-ubus busybox ustp
# rebuilt vendor host drivers and same-tree kernel modules replace the checked vendor files
for m in extra/mv_pport:14c6adf20e19f737afc42de258bde9b5bab8a36c89cea0d036338dd8cb7f0d3e \
         extra/mv_giu_drv:1d791ec4a2e6129573e84003dc6fc265f5c6be3b7a9f3108b1714004eaf108b7 \
         extra/mv_nwa_host:07d7c89132a276c3ebed828979872b341c14282e758ad4547958abf710863a04 \
         extra/mv_pcinet_drv:bd9c359068be2bd714de1bca5a5f19c077768e0e394a535bbfe17e51955f13ce \
         external/usfp-firewall/usfp_firewall:d2ba81d0225a674361040a863390ce6115b1b403e29ad1ae709f9e089ddeaea9 \
         kernel/net/netfilter/nf_conntrack:726c1d413a9bd683f8126a00b8303707ef6e842887b566929be04e950e1df255 \
         kernel/net/ipv4/esp4_offload:ef18103f6eabf1fdd97be9910e2fb607e0daefc26f9d072888113846fd79b7e2 \
         kernel/net/ipv6/esp6_offload:d73af5a5308351e14a8469da8a36b0c8b91cef3c8222312967ed66a2da7ab264; do
  K=$R/lib/modules/$KVER/${m%%:*}.ko
  echo "${m##*:}  $K" | sha256sum -c --quiet - || die "vendor ${m%%:*}.ko is not the supported version"
  install -m 644 "$KERNEL_DIR/kmods-oss/$(basename "${m%%:*}").ko" "$K"
done
# modules rebuilt from the same tree with upstream semantics (ipset family, nf_log_syslog, ppp_generic, ...):
# same paths as the vendor files they replace
( cd "$KERNEL_DIR/kmods-upstream" && find . -name '*.ko' | sed 's#^\./##' ) | while read -r f; do
  [ -f "$R/lib/modules/$KVER/$f" ] || die "vendor tree lacks $f"
  install -m 644 "$KERNEL_DIR/kmods-upstream/$f" "$R/lib/modules/$KVER/$f"
done
# ipv6.ko with IPV6_SUBTREES and the vendor ABI: netifd's source-specific default routes need it
V6=$R/lib/modules/$KVER/net/ipv6
echo "02f34a6c5b422b4dd971544de27fd122144de31b70fa16ac3c146dadd65fed66  $V6/ipv6.ko" | sha256sum -c --quiet -
install -m 644 "$KERNEL_DIR/kmods-ipv6sub/ipv6-sub-dsa.ko" "$V6/ipv6.ko"
# replace the official kernel/kmod-* packages with this kernel's, from a local feed signed with a throwaway key
KCFG=$KERNEL_DIR/kmods/config-$KVER-xgs.txt
KV=$(python3 "$B/pkg/mkkmods.py" kernel-version "$KCFG")
KFEED=$OUT/kmods-${KV%%~*}
rm -rf "$KFEED"
python3 "$B/pkg/mkkmods.py" feed "$B/pkg/kmods.spec" "$KERNEL_DIR/kmods-opkg" "$KCFG" "$KFEED"
U=$IMAGEBUILDER/staging_dir/host/bin/usign
rm -f "$OUT/kmods.sec" "$OUT/kmods.pub"
"$U" -G -s "$OUT/kmods.sec" -p "$OUT/kmods.pub" -c "kmods $KV"
"$U" -S -m "$KFEED/Packages" -s "$OUT/kmods.sec"; rm -f "$OUT/kmods.sec"
cp "$OUT/kmods.pub" "$KFEED/$("$U" -F -p "$OUT/kmods.pub")"
cp "$B/pkg/kmods.spec" "$KFEED/"
# opkg also reads <root>/etc/opkg/*.conf: park the root's feeds so only this feed is seen
printf 'src kmods file:%s\ndest root /\nlists_dir ext /tmp/kmods-lists\n' "$KFEED" > "$OUT/kmods-opkg.conf"
OPKG="env IPKG_NO_SCRIPT=1 IPKG_INSTROOT=$R TMPDIR=$R/tmp $IMAGEBUILDER/staging_dir/host/bin/opkg --offline-root $R -f $OUT/kmods-opkg.conf --add-arch all:100 --add-arch x86_64:200"
OLDK=$(awk '/^Package: (kernel|kmod-.*)$/{print $2}' "$R/usr/lib/opkg/status")
awk '/^Package: /{print $2}' "$R/usr/lib/opkg/status" | sort > "$OUT/pkgs-before-kmods"
rm -rf "$OUT/opkg-conf"; mkdir "$OUT/opkg-conf" && mv "$R"/etc/opkg/*.conf "$OUT/opkg-conf/"
$OPKG update > /dev/null
$OPKG remove --force-depends $OLDK > /dev/null
$OPKG install $OLDK $KMODS_IMAGE > "$OUT/kmods-install.log" 2>&1 || { tail -20 "$OUT/kmods-install.log"; exit 1; }
$OPKG install "$(pkgfile pbr)" "$(pkgfile luci-app-pbr)" $(ls "$DL_DIR"/pbr/luci-i18n-pbr-zh-cn_*.ipk "$DL_DIR"/pbr/luci-i18n-pbr-ja_*.ipk) \
  > "$OUT/pbr-install.log" 2>&1 || { tail -20 "$OUT/pbr-install.log"; exit 1; }
mv "$OUT"/opkg-conf/*.conf "$R/etc/opkg/"; rmdir "$OUT/opkg-conf"; rm -rf "$R/tmp/kmods-lists"
awk '/^Package: /{p=$2} /^Version: /&&(p=="kernel"||p~/^kmod-/){print p, $2}' "$R/usr/lib/opkg/status" | grep -v " ${KV%%~*}" \
  && die "kernel/kmod packages above are not this kernel's"
[ "$(installed kernel)" = "$KV" ] || die "kernel package is not $KV"
# this step may add only kmod-* packages and pbr with its LuCI app and translations
awk '/^Package: /{print $2}' "$R/usr/lib/opkg/status" | sort | comm -13 "$OUT/pkgs-before-kmods" - \
  | grep -v -e '^kmod-' -e '^pbr$' -e '^luci-app-pbr$' -e '^luci-i18n-pbr-zh-cn$' -e '^luci-i18n-pbr-ja$' \
  && die "the kmod step installed the non-kmod packages above"
for p in $OURS_LATE; do
  [ "$(installed "$p")" = "$(pkgver "$(pkgfile "$p")")" ] || die "$p is not $(pkgver "$(pkgfile "$p")")"
done
python3 "$B/pkg/mkipk.py" hold "$R" pbr luci-app-pbr
echo "kmods: $(grep -c '^Package: kmod-' "$R/usr/lib/opkg/status") installed; feed $KFEED ($(ls "$KFEED"/*.ipk | wc -l) packages, not in the image)"
# the vendor tree has a kernel -> . link: drop it around depmod, which would otherwise recurse
rm -f "$R/lib/modules/$KVER/kernel"
depmod -b "$R" "$KVER"
ln -s . "$R/lib/modules/$KVER/kernel"
# OpenWrt's kmodloader only scans the top of the module directory: a flat link per module in modules.dep
( cd "$R/lib/modules/$KVER" && for p in $(sed -n 's#^\([^:]*\.ko\):.*#\1#p' modules.dep); do b=${p##*/}; [ -e "$b" ] || [ -L "$b" ] || ln -s "$p" "$b"; done )
# device firmware from the vendor tree, without its sources and build files; files of OpenWrt packages win
[ -d "$S/lib/firmware" ] && tar -C "$S/lib/firmware" --exclude=Makefile --exclude='*.S' --exclude='*.asm' --exclude='*.pl' -cf - . \
  | tar -C "$R/lib/firmware" --skip-old-files -xf -
[ -e "$R/lib64" ] || ln -s lib "$R/lib64"
# GRUB: serial console at 38400; boot through the external initrd (rootinit + the root's static busybox)
G="$OUT/p1/boot/grub/grub.cfg"
sed -i -e 's/--speed=115200/--speed=38400/' -e 's/console=ttyS0,115200n8/console=ttyS0,38400n8/g' \
  -e 's#\(linux /boot/vmlinuz .*\)$#\1 rdinit=/no-initramfs pcie_aspm.policy=performance iommu=pt amd_iommu=on libata.force=noncq#' "$G"
sed -i -e 's/^set timeout="5"/set timeout="3"/' "$G"
"$R/bin/busybox" --list-full > "$OUT/applets.txt"
python3 "$TOP/target/initrd/mkcpio.py" "$TOP/target/initrd/rootinit" "$R/bin/busybox" "$OUT/applets.txt" "$OUT/p1/boot/initrd.cpio"
sed -i -e 's# noinitrd rdinit=/no-initramfs# rdinit=/rootinit rootdev=/dev/sda2#' -e '/rdinit=.rootinit/a initrd /boot/initrd.cpio' "$G"
cat >> "$G" <<'GRUBEOF'
menuentry "Rescue shell (serial, initramfs busybox)" {
	linux /boot/vmlinuz console=ttyS0,38400n8 rdinit=/bin/sh pcie_aspm.policy=performance iommu=pt amd_iommu=on libata.force=noncq
	initrd /boot/initrd.cpio
}
GRUBEOF
python3 "$TOP/target/initrd/check-rdinit.py" "$G" "$OUT/p1/boot/initrd.cpio" || die "initrd lacks an rdinit= target of grub.cfg"
[ -f "$R/etc/banner" ] || die "root has no /etc/banner"
printf ' Sophos CN9131 Project %s by missing233\n -----------------------------------------------------\n' "${VERSION:-dev}" >> "$R/etc/banner"
sync; umount "$OUT/p1"; trap - EXIT
# system squashfs with OpenWrt's parameters (xz, 256 KiB blocks, root-owned)
mkdir -p "$R/data"
"$IMAGEBUILDER/staging_dir/host/bin/mksquashfs4" "$R" "$OUT/root.squashfs" -nopad -noappend -root-owned \
  -comp xz -Xpreset 9 -Xe -Xlc 0 -Xlp 2 -Xpb 2 -b 256k \
  -p '/dev d 755 0 0' -p '/dev/console c 600 0 0 5 1' -processors "$(nproc)" -quiet
python3 "$B/mkimage.py" --ib "$IB_EFI" --boot "$P1" --rootfs "$OUT/root.squashfs" --out "$IMG" --root-mib 8192
gzip -n -9 -c "$IMG" > "$IMG.gz"
rm -rf "$R" "$P1"
echo "== done: $IMG (dd) and $IMG.gz (sysupgrade)"
ls -la "$IMG" "$IMG.gz"
