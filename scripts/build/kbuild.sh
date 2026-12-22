#!/bin/bash
# kbuild.sh: x86 kernel and external modules against the vendor 6.6.116 kernel (SFOS 22.0.2 GPL source).
#
# Usage: bash kbuild.sh [all|prepare|build|npu|oss|fullcone|portset|ipv6sub|kernel|verify-kernel|verify-module]
#   prepare  unpack $SRC_TGZ into $KTREE, apply patches/kernel, config-HARDWARE + CONFIG_OPTS, Module.symvers
#   build    in-tree modules, rebuilt vendor modules, nat46, nft_fullcone, nft_portset, npu.ko
#   npu      npu.ko only
#   oss      mv_pport, mv_giu_drv, mv_nwa_host, mv_pcinet_drv, usfp_firewall from the vendor OSS source
#   kernel   bzImage, nf_conntrack.ko, esp4/esp6_offload.ko
#   all      prepare + build (default)
#
# Outputs: $KB/out, $KB/out-opkg, $KB/out-vendor, $KB/out-kernel.
#
# Environment:
#   KB           work directory (default ./kbuild)
#   SRC_TGZ      linux-6.6.116-sfos.tar.gz from Firewall/linux/ of SFOS_OSS-22.0.2_MR-2-546.iso
#   VENDOR_MODS  vendor lib/modules/6.6.116 with System.map (default $KB/vendor-modules)
#   $KB/tools/prefix  libelf-dev and zlib1g-dev headers (dpkg -x)
#   VERBOSE=1    debug build (-DXGS_VERBOSE): success-path and internal-device log lines
#   KTREE, KTREE_K, KOUT, KNAME, KPATCHDIR, NPU_SRC, OSS_SRC, OSS_DL, USFP_DL, OUT, LOGD, J
# Host tools: gcc 14, make, flex, bison, bc, python3, binutils.
set -euo pipefail
KB=${KB:-$PWD/kbuild}
KTREE=${KTREE:-$KB/build-2202}
KTREE_K=${KTREE_K:-$KB/build-2202-kernel}   # kernel tree, separate from $KTREE
KOUT=${KOUT:-$KB/out-kernel}
KNAME=${KNAME:-cve98432}                    # suffix of the kernel outputs
SRC_TGZ=${SRC_TGZ:-$KB/dl/sfos-oss-22.0.2/linux-6.6.116-sfos.tar.gz}
SRC_SHA=d0763ddf29de2832ab46d0c1d7a13573655d8d9c0ada3c9262eec81f60ea74ab
VENDOR_MODS=${VENDOR_MODS:-$KB/vendor-modules}
export HOSTCFLAGS="-I$KB/tools/prefix/usr/include"
export HOSTLDFLAGS="-L$KB/tools/prefix/usr/lib/x86_64-linux-gnu"
export KBUILD_BUILD_USER=ms KBUILD_BUILD_HOST=missing233.com
J=${J:-$(nproc)}
SELF_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
KPATCHDIR=${KPATCHDIR:-$SELF_DIR/../../patches/kernel}
# kmod_src <default dir> <override>: the override, else a fresh copy of kmod/ (make M= writes objects next to the sources)
kmod_src() { [ -n "$2" ] && { echo "$2"; return; }; rm -rf "$1"; cp -a "$SELF_DIR/../../kmod" "$1"; echo "$1"; }
# keep the build directory out of __FILE__ in external modules
XGS_KCFLAGS=$([ "${VERBOSE:-0}" = 1 ] && echo -DXGS_VERBOSE || true)
pmap() { printf -- '-ffile-prefix-map=%s/=%s' "$1" "${XGS_KCFLAGS:+ $XGS_KCFLAGS}"; }
# kernel tree only: /proc/net/nf_conntrack (changes nf_conntrack.ko only, rebuilt with the kernel)
KCONFIG_OPTS="-e NF_CONNTRACK_PROCFS"

# In-tree modules (make M=<dir> in a hardlinked copy of $KTREE), STD_DIRS in dependency order.
# STD_BASE -> $KB/out (image), STD_OPKG -> $KOPKG (kmod-* packages, pkg/kmods.spec).
# All =m: no vmlinux code, no structure change.
STD_DIRS="net/netfilter net/ipv4 net/ipv6 net/bridge net/psample net/sched net/l2tp lib crypto
  drivers/net/wireguard drivers/net/ppp drivers/net/usb drivers/usb/class drivers/usb/serial drivers/usb/host
  drivers/block drivers/leds/trigger fs/exfat fs/ntfs3 fs/f2fs fs/xfs fs/autofs fs/nls
  net/netlink fs/smb/server drivers/usb/usbip drivers/scsi drivers/usb/core"
STD_BASE="net/netfilter/xt_comment net/netfilter/nf_conncount net/netfilter/xt_connlimit net/netfilter/xt_owner net/netfilter/xt_time
  net/netfilter/xt_statistic net/netfilter/xt_length net/netfilter/xt_helper net/netfilter/xt_quota net/netfilter/xt_ecn
  net/netfilter/xt_esp net/netfilter/xt_u32 net/netfilter/xt_tcpmss net/netfilter/xt_connbytes net/netfilter/xt_DSCP
  net/netfilter/xt_CLASSIFY
  drivers/leds/trigger/ledtrig-timer drivers/leds/trigger/ledtrig-default-on drivers/leds/trigger/ledtrig-heartbeat
  drivers/leds/trigger/ledtrig-netdev drivers/leds/trigger/ledtrig-oneshot"
STD_OPKG="net/sched/act_gact net/sched/sch_prio drivers/net/wireguard/wireguard net/l2tp/l2tp_core net/l2tp/l2tp_netlink net/l2tp/l2tp_ip net/l2tp/l2tp_ip6
  net/l2tp/l2tp_eth net/l2tp/l2tp_ppp drivers/net/ppp/pptp net/ipv6/ip6_gre net/ipv6/ip6_vti net/ipv4/ip_vti
  net/ipv4/tcp_bbr net/ipv4/tcp_hybla net/ipv4/tcp_scalable net/ipv4/raw_diag net/ipv4/udp_diag
  net/netfilter/xt_socket net/netfilter/xt_CHECKSUM net/netfilter/xt_cluster net/netfilter/xt_bpf net/netfilter/xt_string
  net/netfilter/xt_LED net/netfilter/xt_NFLOG net/netfilter/nfnetlink_log net/netfilter/xt_TEE
  net/netfilter/nf_conntrack_broadcast net/netfilter/nf_conntrack_netbios_ns net/netfilter/nf_conntrack_snmp
  net/netfilter/nf_conntrack_sane net/ipv4/netfilter/nf_nat_snmp_basic net/ipv4/netfilter/ipt_ECN net/ipv4/netfilter/ipt_ah
  net/ipv6/netfilter/ip6t_ah net/ipv6/netfilter/ip6t_eui64 net/ipv6/netfilter/ip6t_frag net/ipv6/netfilter/ip6t_hbh
  net/ipv6/netfilter/ip6t_ipv6header net/ipv6/netfilter/ip6t_mh net/ipv6/netfilter/ip6t_rt lib/ts_bm lib/ts_fsm
  net/bridge/netfilter/ebt_802_3 net/bridge/netfilter/ebt_among net/bridge/netfilter/ebt_limit net/bridge/netfilter/ebt_stp
  net/bridge/netfilter/ebt_arpreply
  net/sched/sch_tbf net/sched/sch_gred net/sched/sch_multiq net/sched/sch_teql net/sched/sch_fq net/sched/sch_ets
  net/sched/sch_drr net/sched/sch_pie net/sched/sch_fq_pie net/sched/sch_red net/sched/sch_mqprio net/sched/sch_mqprio_lib
  net/sched/cls_basic net/sched/cls_flow net/sched/cls_matchall net/sched/cls_flower net/sched/cls_bpf net/sched/act_skbedit
  net/sched/act_pedit net/sched/act_simple net/sched/act_skbmod net/sched/act_csum net/sched/act_police net/sched/act_sample
  net/sched/act_bpf net/sched/act_connmark net/sched/act_ctinfo net/psample/psample
  drivers/usb/class/cdc-acm drivers/usb/class/usblp drivers/usb/serial/ch341 drivers/usb/serial/cp210x
  drivers/usb/serial/ftdi_sio drivers/usb/serial/pl2303 drivers/usb/host/ehci-platform drivers/usb/host/ohci-platform
  drivers/net/usb/ipheth drivers/net/usb/r8152 drivers/net/usb/cdc_eem drivers/net/usb/cdc_subset
  fs/exfat/exfat fs/ntfs3/ntfs3 fs/f2fs/f2fs fs/xfs/xfs fs/autofs/autofs4 fs/nls/nls_cp850 fs/nls/nls_cp932 fs/nls/nls_euc-jp
  fs/nls/nls_cp936 fs/nls/nls_cp950 fs/nls/nls_cp1250 fs/nls/nls_cp1251 fs/nls/nls_iso8859-2 fs/nls/nls_iso8859-15
  fs/nls/nls_koi8-r drivers/block/nbd
  crypto/af_alg crypto/algif_hash crypto/algif_skcipher crypto/algif_rng crypto/algif_aead crypto/arc4
  net/netlink/netlink_diag fs/smb/server/ksmbd net/sched/act_vlan drivers/usb/usbip/usbip-core drivers/usb/usbip/vhci-hcd
  drivers/usb/usbip/usbip-host drivers/scsi/scsi_transport_iscsi drivers/scsi/libiscsi drivers/scsi/libiscsi_tcp
  drivers/scsi/iscsi_tcp drivers/usb/core/ledtrig-usbport"
# nf_tables modules (layout kept by patches/kernel/0026). nft_fib_inet/netdev need nft_fib_ipv4/6
# from later directories: net/netfilter is linked twice.
STD_NFT="net/netfilter/nf_tables net/netfilter/nft_ct net/netfilter/nft_hash net/netfilter/nft_limit net/netfilter/nft_log
  net/netfilter/nft_numgen net/netfilter/nft_quota net/netfilter/nft_redir net/netfilter/nft_reject net/netfilter/nft_reject_inet
  net/ipv4/netfilter/nft_reject_ipv4 net/ipv6/netfilter/nft_reject_ipv6 net/netfilter/nft_chain_nat net/netfilter/nft_masq
  net/netfilter/nft_nat net/netfilter/nft_fib net/netfilter/nft_fib_inet net/ipv4/netfilter/nft_fib_ipv4 net/ipv6/netfilter/nft_fib_ipv6
  net/netfilter/nft_compat net/netfilter/nft_socket net/netfilter/nft_tproxy net/netfilter/nft_queue net/netfilter/nft_xfrm
  net/netfilter/nft_connlimit net/ipv4/netfilter/nft_dup_ipv4 net/ipv6/netfilter/nft_dup_ipv6 net/netfilter/nf_dup_netdev
  net/netfilter/nft_dup_netdev net/netfilter/nft_fwd_netdev net/bridge/netfilter/nft_meta_bridge net/bridge/netfilter/nft_reject_bridge"
KOPKG=${KOPKG:-$KB/out-opkg}
# Vendor modules rebuilt from the same tree and installed over the vendor files: ipset/xt_set
# (SFOS_IP_SET off, upstream layout), xt_connmark (0008/0009), mangle tables (0011), bridge (0012),
# nf_log_syslog (0017), ppp_generic (0018), and the modules inlining nf_ct_zone() (NF_CONNTRACK_ZONES).
STD_VENDOR="net/netfilter/nf_nat net/netfilter/nf_conntrack_netlink net/netfilter/xt_CT net/netfilter/nf_conntrack_h323
  net/netfilter/nf_conntrack_pptp net/netfilter/nf_conntrack_sip net/ipv4/netfilter/nf_defrag_ipv4 net/ipv4/netfilter/nf_nat_pptp
  net/netfilter/nf_log_syslog drivers/net/ppp/ppp_generic
  net/ipv6/netfilter/nf_defrag_ipv6 net/bridge/bridge net/ipv4/netfilter/iptable_mangle net/ipv6/netfilter/ip6table_mangle net/netfilter/xt_connmark net/netfilter/xt_set net/netfilter/ipset/ip_set net/netfilter/ipset/ip_set_bitmap_ip net/netfilter/ipset/ip_set_bitmap_ipmac
  net/netfilter/ipset/ip_set_bitmap_port net/netfilter/ipset/ip_set_hash_ip net/netfilter/ipset/ip_set_hash_ipmac
  net/netfilter/ipset/ip_set_hash_ipmark net/netfilter/ipset/ip_set_hash_ipport net/netfilter/ipset/ip_set_hash_ipportip
  net/netfilter/ipset/ip_set_hash_ipportnet net/netfilter/ipset/ip_set_hash_mac net/netfilter/ipset/ip_set_hash_net
  net/netfilter/ipset/ip_set_hash_netiface net/netfilter/ipset/ip_set_hash_netnet net/netfilter/ipset/ip_set_hash_netport
  net/netfilter/ipset/ip_set_hash_netportnet net/netfilter/ipset/ip_set_list_set"
KVEND=${KVEND:-$KB/out-vendor}
# OpenWrt package source of kmod-nat46 (24.10.8 feeds/base/package/kernel/nat46; sha256 = its PKG_MIRROR_HASH)
NAT46_TGZ=${NAT46_TGZ:-$KB/dl/nat46-2022.09.19~4c5beee2.tar.zst}
NAT46_SHA=09b93f31d10030d3b4f326066b544b70b1f60236d0482f27c384ed93b298c0a6
# kmod-nft-fullcone: nft_fullcone as ImmortalWrt 24.10 ships it (fullcone-nat-nftables/nft-fullcone 07d93b62; codeload
# tarball) + kmod/nft_fullcone/*.patch
FULLCONE_TGZ=${FULLCONE_TGZ:-$KB/dl/nft-fullcone-07d93b6.tar.gz}
FULLCONE_SHA=1d1c5d1d6fe32e38057ddf8127df7bba5269a1dcf982b109dfa21a23d57b03a5
# Changes to config-HARDWARE; run prepare after changing them (check_tree).
# NF_CONNTRACK_ZONES, NF_CONNTRACK_CHAIN_EVENTS (0014) and NF_TABLES (0026) keep the layouts binary
# modules use. Flow tables stay off: they bypass the NPU offload and change struct net.
CONFIG_OPTS="-d DEBUG_INFO_BTF -d DEBUG_INFO -e DEBUG_INFO_NONE -d DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT
  -m NETFILTER_CONNCOUNT -m NETFILTER_XT_MATCH_COMMENT -m NETFILTER_XT_MATCH_CONNLIMIT -m NETFILTER_XT_MATCH_OWNER
  -m NETFILTER_XT_MATCH_TIME -m NETFILTER_XT_MATCH_STATISTIC -m NETFILTER_XT_MATCH_LENGTH -m NETFILTER_XT_MATCH_HELPER
  -m NETFILTER_XT_MATCH_QUOTA -m NETFILTER_XT_MATCH_ECN -m NETFILTER_XT_MATCH_ESP -m NETFILTER_XT_MATCH_U32
  -m NETFILTER_XT_MATCH_TCPMSS -m NETFILTER_XT_MATCH_CONNBYTES -m NETFILTER_XT_TARGET_DSCP -m NETFILTER_XT_TARGET_CLASSIFY
  -m LEDS_TRIGGER_TIMER -m LEDS_TRIGGER_DEFAULT_ON -m LEDS_TRIGGER_HEARTBEAT -m LEDS_TRIGGER_NETDEV -m LEDS_TRIGGER_ONESHOT
  -m NET_ACT_GACT -m NET_SCH_PRIO
  -m WIREGUARD -m L2TP -e L2TP_V3 -m L2TP_IP -m L2TP_ETH -m PPPOL2TP -d L2TP_DEBUGFS -m PPTP -m IPV6_GRE -m NET_IPVTI -m IPV6_VTI
  -e TCP_CONG_ADVANCED -e TCP_CONG_CUBIC -e DEFAULT_CUBIC -m TCP_CONG_BBR -m TCP_CONG_HYBLA -m TCP_CONG_SCALABLE
  -d TCP_CONG_BIC -d TCP_CONG_WESTWOOD -d TCP_CONG_HTCP -d TCP_CONG_HSTCP -d TCP_CONG_VEGAS -d TCP_CONG_NV -d TCP_CONG_VENO
  -d TCP_CONG_LP -d TCP_CONG_YEAH -d TCP_CONG_ILLINOIS -d TCP_CONG_DCTCP -d TCP_CONG_CDG
  -m INET_UDP_DIAG -m INET_RAW_DIAG
  -m NETFILTER_XT_MATCH_SOCKET -m NETFILTER_XT_TARGET_CHECKSUM -m NETFILTER_XT_MATCH_CLUSTER -m NETFILTER_XT_MATCH_BPF
  -m NETFILTER_XT_MATCH_STRING -m TEXTSEARCH_BM -m TEXTSEARCH_FSM -m NETFILTER_XT_TARGET_LED -m NETFILTER_XT_TARGET_NFLOG
  -m NETFILTER_NETLINK_LOG -m NETFILTER_XT_TARGET_TEE -m IP_NF_TARGET_ECN -m IP_NF_MATCH_AH -m IP6_NF_MATCH_AH
  -m IP6_NF_MATCH_EUI64 -m IP6_NF_MATCH_FRAG -m IP6_NF_MATCH_OPTS -m IP6_NF_MATCH_IPV6HEADER -m IP6_NF_MATCH_MH -m IP6_NF_MATCH_RT
  -m NF_CONNTRACK_NETBIOS_NS -m NF_CONNTRACK_SNMP -m NF_CONNTRACK_SANE -m NF_NAT_SNMP_BASIC
  -m BRIDGE_EBT_802_3 -m BRIDGE_EBT_AMONG -m BRIDGE_EBT_LIMIT -m BRIDGE_EBT_STP -m BRIDGE_EBT_ARPREPLY
  -m NET_SCH_TBF -m NET_SCH_GRED -m NET_SCH_MULTIQ -m NET_SCH_TEQL -m NET_SCH_FQ -m NET_SCH_ETS -m NET_SCH_DRR -m NET_SCH_PIE
  -m NET_SCH_FQ_PIE -m NET_SCH_RED -m NET_SCH_MQPRIO -m NET_CLS_BASIC -m NET_CLS_FLOW -m NET_CLS_MATCHALL -m NET_CLS_FLOWER
  -m NET_CLS_BPF -m NET_ACT_SKBEDIT -m NET_ACT_PEDIT -m NET_ACT_SIMP -m NET_ACT_SKBMOD -m NET_ACT_CSUM -m NET_ACT_POLICE
  -m NET_ACT_SAMPLE -m PSAMPLE -m NET_ACT_BPF -m NET_ACT_CONNMARK -m NET_ACT_CTINFO
  -m USB_ACM -m USB_PRINTER -m USB_SERIAL_CH341 -m USB_SERIAL_CP210X -m USB_SERIAL_FTDI_SIO -m USB_SERIAL_PL2303
  -m USB_IPHETH -m USB_RTL8152 -m USB_NET_CDC_EEM -m USB_NET_CDC_SUBSET -e USB_ARMLINUX -m USB_EHCI_HCD_PLATFORM -m USB_OHCI_HCD_PLATFORM
  -m EXFAT_FS -m NTFS3_FS -e NTFS3_FS_POSIX_ACL -m F2FS_FS -m XFS_FS -m AUTOFS_FS
  -m NLS_CODEPAGE_850 -m NLS_CODEPAGE_932 -m NLS_CODEPAGE_936 -m NLS_CODEPAGE_950 -m NLS_CODEPAGE_1250 -m NLS_CODEPAGE_1251
  -m NLS_ISO8859_2 -m NLS_ISO8859_15 -m NLS_KOI8_R -m BLK_DEV_NBD
  -m CRYPTO_USER_API_HASH -m CRYPTO_USER_API_SKCIPHER -m CRYPTO_USER_API_RNG -m CRYPTO_USER_API_AEAD -m CRYPTO_ARC4
  -m NETLINK_DIAG -m SMB_SERVER -m NET_ACT_VLAN -m USBIP_CORE -m USBIP_VHCI_HCD -m USBIP_HOST -m SCSI_ISCSI_ATTRS -m ISCSI_TCP
  -m USB_LEDS_TRIGGER_USBPORT -d SFOS_IP_SET -e NF_CONNTRACK_ZONES -e NF_CONNTRACK_CHAIN_EVENTS
  -m NF_TABLES -e NF_TABLES_INET -e NF_TABLES_NETDEV -e NF_TABLES_IPV4 -e NF_TABLES_IPV6 -e NF_TABLES_ARP -m NF_TABLES_BRIDGE
  -m NFT_NUMGEN -m NFT_CT -m NFT_CONNLIMIT -m NFT_LOG -m NFT_LIMIT -m NFT_MASQ -m NFT_REDIR -m NFT_NAT -m NFT_TUNNEL
  -m NFT_QUEUE -m NFT_QUOTA -m NFT_REJECT -m NFT_REJECT_INET -m NFT_COMPAT -m NFT_HASH -m NFT_FIB -m NFT_FIB_INET -m NFT_XFRM
  -m NFT_SOCKET -m NFT_TPROXY -m NFT_SYNPROXY -m NF_DUP_NETDEV -m NFT_DUP_NETDEV -m NFT_FWD_NETDEV -m NFT_FIB_NETDEV
  -m NFT_REJECT_NETDEV -m NFT_REJECT_IPV4 -m NFT_DUP_IPV4 -m NFT_FIB_IPV4 -m NFT_REJECT_IPV6 -m NFT_DUP_IPV6 -m NFT_FIB_IPV6
  -m NFT_BRIDGE_META -m NFT_BRIDGE_REJECT -d NF_FLOW_TABLE -d NFT_FLOW_OFFLOAD -d NF_FLOW_TABLE_INET -d NF_CONNTRACK_BRIDGE"

# Tree stamp: source hash, CONFIG_OPTS, .config hash and the patch series. A stale tree builds
# modules against the wrong layout.
tree_stamp() {
  printf '%s\n%s\n%s\n%s\n' "$SRC_SHA" "$CONFIG_OPTS" "$(sha256sum < "$KTREE/.config" | cut -d' ' -f1)" \
    "$(cd "$KPATCHDIR" && sha256sum ./*.patch | sha256sum | cut -d' ' -f1)"
}
check_tree() {
  [ -f "$KTREE/.xgs-prepared" ] && [ "$(cat "$KTREE/.xgs-prepared")" = "$(tree_stamp)" ] ||
    { echo "kernel tree $KTREE was not prepared with the current CONFIG_OPTS (or .config changed): run bash kbuild.sh prepare first"; exit 1; }
}

# gen_symvers <output> [regex of modules to leave out]: Module.symvers from the vendor binaries (CRC 0).
# Sorted walk, first export wins (other platform variants export the same names).
gen_symvers() {
  python3 - "$VENDOR_MODS" "$1" "${2:-^$}" <<'EOF'
import os, re, subprocess, sys
root, out, skip = sys.argv[1], open(sys.argv[2], "w"), re.compile(sys.argv[3])
seen = set()
def add(sym, mod):
    if sym not in seen:
        seen.add(sym); out.write("0x00000000\t%s\t%s\tEXPORT_SYMBOL\t\n" % (sym, mod))
for line in open(os.path.join(root, "System.map")):
    a, t, name = line.split()
    if name.startswith("__ksymtab_") and t in "rRdD":
        add(name[10:], "vmlinux")
for dp, dn, fn in os.walk(root):
    dn.sort()
    for f in sorted(fn):
        if not f.endswith(".ko") or skip.search(f[:-3]): continue
        p = os.path.join(dp, f); mod = re.sub(r"^kernel/", "", os.path.relpath(p, root))[:-3]
        for l in subprocess.run(["nm", p], capture_output=True, text=True).stdout.splitlines():
            q = l.split()
            if len(q) == 3 and q[2].startswith("__ksymtab_"):
                add(q[2][10:], mod)
EOF
  tree_stamp > "$KTREE/.xgs-prepared"
}

# Exports added by patches/kernel go into Module.symvers too, owned by the module the file is linked into, else vmlinux.
patch_exports() {
  python3 - "$1" "$KTREE" "$KPATCHDIR"/*.patch <<'EOF'
import os, re, sys
symvers, tree, patches = sys.argv[1], sys.argv[2], sys.argv[3:]
cfg = dict(re.findall(r"^(CONFIG_\w+)=(\S+)$", open(os.path.join(tree, ".config")).read(), re.M))
listed = {l.split("\t")[1] for l in open(symvers) if "\t" in l}
def owner(path):
    d, obj = os.path.dirname(path), os.path.basename(path)[:-2] + ".o"
    mk = open(os.path.join(tree, d, "Makefile")).read().replace("\\\n", " ")
    comp = obj
    for var, cv, objs in re.findall(r"^([\w-]+)-(y|objs|\$\(CONFIG_\w+\))\s*[:+]?=(.*)$", mk, re.M):
        if var != "obj" and obj in objs.split():
            comp = var + ".o"
    for cv, objs in re.findall(r"^obj-\$\((CONFIG_\w+)\)\s*[:+]?=(.*)$", mk, re.M):
        if comp in objs.split():
            return os.path.join(d, comp[:-2]) if cfg.get(cv) == "m" else "vmlinux"
    return "vmlinux"
out = open(symvers, "a")
for p in patches:
    cur = None
    for l in open(p):
        if l.startswith("+++ b/"):
            cur = l[6:].split()[0]
        m = re.match(r"^\+EXPORT_SYMBOL(?:_GPL)?\((\w+)\);", l)
        if m and m.group(1) not in listed:
            listed.add(m.group(1))
            out.write("0x00000000\t%s\t%s\tEXPORT_SYMBOL\t\n" % (m.group(1), owner(cur)))
EOF
}

prepare() {
  echo "$SRC_SHA  $SRC_TGZ" | sha256sum -c --quiet -
  rm -rf "$KTREE"; mkdir -p "$KTREE"
  tar xzf "$SRC_TGZ" -C "$KTREE" --strip-components=1    # top-level directory linux-kernel/
  cd "$KTREE"
  # the module ABI depends on patched headers: apply the same patches
  local p
  for p in "$KPATCHDIR"/*.patch; do [ -e "$p" ] && patch -p1 -N --no-backup-if-mismatch < "$p" > /dev/null; done
  cp sfos/config/x86/config-HARDWARE .config
  scripts/config $CONFIG_OPTS
  { make olddefconfig && make -j"$J" modules_prepare; } > xgs-prepare.log 2>&1
  gen_symvers "$KTREE/Module.symvers"
  patch_exports "$KTREE/Module.symvers"
  tree_stamp > "$KTREE/.xgs-prepared"
}

# check_replaced <module> <depends> <exports added> <imports dropped>: a rebuilt vendor module against
# the vendor file: exports only grow, no new imports, no new vendor or build-path strings.
check_replaced() {
  local ko=$KVEND/$1.ko v=$VENDOR_MODS/$1.ko
  ksyms() { nm "$1" | sed -n 's/.* __ksymtab_\(.*\)/\1/p' | sort; }
  undef() { nm "$1" | awk '$1=="U"{print $2}' | sort; }
  [ "$(modinfo -F depends "$ko")" = "$2" ] || { echo "$1: depends '$(modinfo -F depends "$ko")'"; exit 1; }
  [ -z "$(comm -23 <(ksyms "$v") <(ksyms "$ko"))" ] && [ "$(comm -13 <(ksyms "$v") <(ksyms "$ko") | xargs)" = "$3" ] \
    || { echo "$1: exports differ from the vendor file beyond '$3'"; exit 1; }
  [ -z "$(comm -13 <(undef "$v") <(undef "$ko"))" ] && [ "$(comm -23 <(undef "$v") <(undef "$ko") | xargs)" = "$4" ] \
    || { echo "$1: imports differ from the vendor file beyond dropping '$4'"; exit 1; }
  [ -z "$(comm -13 <(strings "$v" | grep -iE 'sfos|/tmp/|xgs' | sort -u) <(strings "$ko" | grep -iE 'sfos|/tmp/|xgs' | sort -u))" ] \
    || { echo "$1: vendor or build-path strings"; exit 1; }
  echo "$(basename "$ko"): $(sha256sum "$ko" | cut -c1-16)  srcversion=$(modinfo -F srcversion "$ko")  depends=$2"
}

# build_std: STD_DIRS in a hardlinked copy of $KTREE (target dirs cleaned first); nat46 from its
# OpenWrt package source.
build_std() {
  local t=${STD_TREE:-$KB/std-tree} log=${LOGD:-$KB}/build-std.log d m
  rm -rf "$t"; cp -al "$KTREE" "$t"
  for d in $STD_DIRS; do
    find "$t/$d" \( -name '*.o' -o -name '*.ko' -o -name '.*.cmd' -o -name '*.mod' -o -name '*.mod.c' -o -name modules.order \
      -o -name Module.symvers \) -delete
  done
  : > "$log"
  # exports of project modules from earlier directories; rebuilt vendor modules stay out
  local syms=$t/std.symvers want warn
  want=$(printf '%s\n' $STD_BASE $STD_OPKG $STD_NFT)
  : > "$syms"
  for d in $STD_DIRS; do
    # first link of net/netfilter: the nft_fib_ipv4/6 exports come later, so its log is not checked
    warn=; [ "$d" = net/netfilter ] && warn=1
    make -C "$t" -j"$J" M="$d" KCFLAGS="$(pmap "$t")" KBUILD_EXTRA_SYMBOLS="$syms" KBUILD_MODPOST_WARN=$warn modules \
      >> "$log${warn:+.pass1}" 2>&1 || { tail -30 "$log${warn:+.pass1}"; echo "build_std: $d failed"; exit 1; }
    awk -F'\t' 'NR==FNR{w[$0]; next} ($3 in w)' <(echo "$want") "$t/$d/Module.symvers" >> "$syms"
  done
  # second link of net/netfilter with the exports of the other directories (its own would be exported twice)
  grep -v $'\tnet/netfilter/' "$syms" > "$t/std-nf.symvers"
  make -C "$t" -j"$J" M=net/netfilter KCFLAGS="$(pmap "$t")" KBUILD_EXTRA_SYMBOLS="$t/std-nf.symvers" modules >> "$log" 2>&1 \
    || { tail -30 "$log"; echo "build_std: net/netfilter relink failed"; exit 1; }
  rm -rf "$KOPKG"; mkdir -p "$KB/out" "$KOPKG"; rm -f "$KB"/out/*
  for m in $STD_BASE; do strip --strip-debug -o "$KB/out/${m##*/}.ko" "$t/$m.ko"; done
  for m in $STD_OPKG $STD_NFT; do strip --strip-debug -o "$KOPKG/${m##*/}.ko" "$t/$m.ko"; done
  rm -rf "$KVEND"
  for m in $STD_VENDOR; do mkdir -p "$KVEND/${m%/*}"; strip --strip-debug -o "$KVEND/$m.ko" "$t/$m.ko"; done
  (cd "$KVEND" && find . -name '*.ko' | sort | sed 's#^\./##' | xargs sha256sum > SHA256SUMS)
  check_replaced net/netfilter/nf_log_syslog "" "" "memset sfos_print_ct"
  check_replaced drivers/net/ppp/ppp_generic slhc ppp_offload_stats_add ""
  check_replaced net/netfilter/nf_nat nf_conntrack "nf_nat_inet_register_fn nf_nat_inet_unregister_fn" nf_ct_zone_dflt
  echo "$NAT46_SHA  $NAT46_TGZ" | sha256sum -c --quiet -
  rm -rf "$KB/nat46"; mkdir "$KB/nat46"; tar --zstd -xf "$NAT46_TGZ" -C "$KB/nat46" --strip-components=1
  make -C "$t" M="$KB/nat46/nat46/modules" KCFLAGS="$(pmap "$KB/nat46/nat46/modules")" EXTRA_CFLAGS='-DNAT46_VERSION=\"4c5beee236841724219598fabb1edc93d4f08ce5\"' modules >> "$log" 2>&1 \
    || { tail -30 "$log"; echo "build_std: nat46 failed"; exit 1; }
  strip --strip-debug -o "$KOPKG/nat46.ko" "$KB/nat46/nat46/modules/nat46.ko"
  build_fullcone "$KOPKG" "$syms"
  build_portset "$KOPKG" "$syms"
  ! grep -E "^WARNING:" "$log" || { echo "build_std: modpost warnings"; exit 1; }
  for m in "$KOPKG"/*.ko $(find "$KVEND" -name '*.ko'); do
    [ "$(modinfo -F vermagic "$m")" = "6.6.116 SMP mod_unload " ] || { echo "$m: vermagic"; exit 1; }
    objdump -h "$m" | grep -q "this_module *000004c0" || { echo "$m: struct module size"; exit 1; }
  done
  check_nft
  (cd "$KOPKG" && sha256sum *.ko > SHA256SUMS)
}

# check_nft: every STD_NFT module resolves all symbols and its depends= names exactly the providers.
check_nft() {
  python3 - "$KTREE/Module.symvers" "$KVEND" "$KB/out" "$KOPKG" $STD_NFT <<'EOF'
import os, subprocess, sys
symvers, kvend, base, opkg, nft = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5:]
def nm(p, *a): return subprocess.run(["nm", *a, p], capture_output=True, text=True, check=True).stdout.splitlines()
def exports(p): return {q[2][10:] for q in map(str.split, nm(p)) if len(q) == 3 and q[2].startswith("__ksymtab_")}
def mi(p, f): return subprocess.run(["modinfo", "-F", f, p], capture_output=True, text=True, check=True).stdout.strip()
prov = {}
for l in open(symvers):
    q = l.split("\t")
    prov[q[1]] = os.path.basename(q[2])
for d in (kvend, base, opkg):
    for dp, _, fn in os.walk(d):
        for f in fn:
            if f.endswith(".ko"):
                prov.update(dict.fromkeys(exports(os.path.join(dp, f)), f[:-3]))
bad = 0
for m in nft:
    p = os.path.join(opkg, os.path.basename(m) + ".ko")
    und = {q[1] for q in map(str.split, nm(p, "-u")) if len(q) == 2}
    miss = sorted(und - prov.keys())
    want = sorted({prov[s] for s in und if s in prov and prov[s] != "vmlinux"})
    dep = sorted(filter(None, mi(p, "depends").split(",")))
    if miss or dep != want or mi(p, "vermagic") != "6.6.116 SMP mod_unload":
        bad += 1
        print("%s: missing=%s depends=%s expected=%s" % (os.path.basename(p), miss, dep, want))
print("check_nft: %d modules, %d bad" % (len(nft), bad))
sys.exit(bad != 0)
EOF
}

# build_fullcone <out dir> [symvers]: nft_fullcone.ko; patches from $OSS_SRC/nft_fullcone (a copy of kmod/). The
# upstream src/Makefile is the Kbuild file (-Werror). [symvers]: exports of modules built outside the tree (nf_tables).
build_fullcone() {
  local src=${FULLCONE_SRC:-$KB/nft-fullcone} out=$1 log=${LOGD:-$KB}/build-fullcone.log p
  echo "$FULLCONE_SHA  $FULLCONE_TGZ" | sha256sum -c --quiet -
  rm -rf "$src"; mkdir -p "$src" "$out"; tar xzf "$FULLCONE_TGZ" -C "$src" --strip-components=1
  for p in "$(kmod_src "$KB/oss-src" "${OSS_SRC:-}")"/nft_fullcone/*.patch; do patch -d "$src" -p1 -s -F0 < "$p" || exit 1; done
  build_ext "$src/src" nft_fullcone "$out" "$log" "${2:-}"
}

# build_portset <out dir> [symvers]: nft_portset.ko from $OSS_SRC/nft_portset (kmod/nft_portset/README.md)
build_portset() {
  local src=${PORTSET_SRC:-$KB/nft-portset} o=$(kmod_src "$KB/oss-src" "${OSS_SRC:-}")/nft_portset
  rm -rf "$src"; mkdir -p "$src" "$1"
  cp "$o/nft_portset.c" "$o/nft_portset.h" "$o/portset_scan.h" "$o/portset_resv.h" "$src/"
  echo 'obj-m := nft_portset.o' > "$src/Kbuild"
  build_ext "$src" nft_portset "$1" "${LOGD:-$KB}/build-portset.log" "${2:-}"
}

# build_ext <dir> <module> <out dir> <log> [symvers]: external module, no warnings, no unresolved symbols, ABI of the tree
build_ext() {
  local ko=$3/$2.ko
  make -C "$KTREE" M="$1" KCFLAGS="$(pmap "$1")" ${5:+KBUILD_EXTRA_SYMBOLS="$5"} modules > "$4" 2>&1 || { tail -30 "$4"; echo "$2 failed"; exit 1; }
  ! grep -E "warning:|WARNING:|undefined" "$4" || { echo "$2: warnings"; exit 1; }
  strip --strip-debug -o "$ko" "$1/$2.ko"
  [ "$(modinfo -F vermagic "$ko")" = "6.6.116 SMP mod_unload " ] || { echo "$2: vermagic"; exit 1; }
  objdump -h "$ko" | grep -q "this_module *000004c0" || { echo "$2: struct module size"; exit 1; }
  ! strings "$ko" | grep -qE "$1|/root/|/srv/" || { echo "$2: build-path strings"; exit 1; }
}

build() {
  build_std
  build_npu
  cp "$KTREE/.config" "$KB/out/config-6.6.116-xgs.txt"
  (cd "$KB/out" && sha256sum *.ko > SHA256SUMS && cat SHA256SUMS)
  # ABI self-check: struct module size, init/exit offsets, vermagic and .orc_header must match the vendor modules
  objdump -h "$KB/out/xt_comment.ko" | grep -q "this_module *000004c0" || { echo "struct module size mismatch"; exit 1; }
  objdump -r "$KB/out/xt_comment.ko" | grep -qE "^0+138 .*init_module" || { echo "module.init offset mismatch"; exit 1; }
  objdump -r "$KB/out/xt_comment.ko" | grep -qE "^0+488 .*cleanup_module" || { echo "module.exit offset mismatch"; exit 1; }
  [ "$(modinfo -F vermagic "$KB/out/xt_comment.ko")" = "6.6.116 SMP mod_unload " ] || { echo "vermagic mismatch"; exit 1; }
  echo "ABI self-check passed"
}

# npu.ko (kmod/npu/README.md). $NPU_SRC is a copy of kmod/ (sub_*.c include ../xgs_*/xgs_*.c).
# Separate directory: NPU_SRC=<copy> OUT=<dir> LOGD=<dir> bash kbuild.sh npu
build_npu() {
  local src out=${OUT:-$KB/out} log=${LOGD:-$KB}/build-npu.log ko
  src=$(kmod_src "$KB/npu-src" "${NPU_SRC:-}")
  [ -f "$src/npu/npu_core.c" ] || { echo "npu: $src/npu does not exist"; exit 1; }
  mkdir -p "$out"
  make -C "$KTREE" M="$src/npu" clean > /dev/null 2>&1 || true
  make -C "$KTREE" M="$src/npu" KCFLAGS="$(pmap "$src")" modules > "$log" 2>&1 || { tail -40 "$log"; echo "npu.ko build failed"; exit 1; }
  ! grep -E "warning:|WARNING:" "$log" || { echo "npu.ko has warnings"; exit 1; }
  ko="$out/npu.ko"
  strip --strip-debug -o "$ko" "$src/npu/npu.ko"
  # strong references only to vmlinux, bridge, ipv6, nf_conntrack, led-class
  python3 - "$ko" "$KTREE/Module.symvers" <<'EOF'
import subprocess, sys
ko, symvers = sys.argv[1], sys.argv[2]
owner = {}
for l in open(symvers):
    f = l.rstrip("\n").split("\t")
    if len(f) >= 3: owner[f[1]] = f[2]
allowed = {"vmlinux", "net/bridge/bridge", "net/ipv6/ipv6", "net/netfilter/nf_conntrack", "drivers/leds/led-class"}
bad, weak = [], []
for l in subprocess.run(["nm", ko], capture_output=True, text=True).stdout.splitlines():
    q = l.split()
    if len(q) != 2: continue
    t, s = q
    if t == "U" and owner.get(s, "?") not in allowed: bad.append("%s(%s)" % (s, owner.get(s, "?")))
    if t == "w": weak.append(s)
if bad: sys.exit("npu.ko has disallowed strong dependencies: " + " ".join(bad))
if sorted(weak) != ["xfrm_steer_hook_register", "xfrm_steer_hook_unregister", "xfrm_steer_linked"]: sys.exit("npu.ko weak references differ: %s" % weak)
print("npu.ko dependency check passed; weak references:", " ".join(weak))
EOF
  # vermagic, struct module size, init/exit offsets
  [ "$(modinfo -F vermagic "$ko")" = "6.6.116 SMP mod_unload " ] || { echo "npu.ko vermagic mismatch"; exit 1; }
  objdump -h "$ko" | grep -q "this_module *000004c0" || { echo "npu.ko struct module size mismatch"; exit 1; }
  objdump -r -j .gnu.linkonce.this_module "$ko" | grep -qE "^0+138 .*init_module" || { echo "npu.ko module.init offset mismatch"; exit 1; }
  objdump -r -j .gnu.linkonce.this_module "$ko" | grep -qE "^0+488 .*cleanup_module" || { echo "npu.ko module.exit offset mismatch"; exit 1; }
  echo "npu.ko: $(modinfo -F version "$ko")  depends=$(modinfo -F depends "$ko")"
}

# Vendor host modules from the SFOS 22.0.0 OSS source (Sophos series) + kmod/<module>/*.patch:
#   mv_pport, mv_giu_drv, mv_nwa_host, mv_pcinet_drv (see the README in each kmod/ directory).
# mv_pcinet_drv and the NPU-side mv_pcinet_trgt (kbuild-npu.sh oss) must come from the same build.
# Inputs: $OSS_DL/{pcie_ep_armada,pport,netagent}.tar.bz2, $OSS_DL/patches/{pcie_ep_armada,pport}/*.patch;
#   $OSS_SRC = a copy of kmod/. Outputs: $OUT/{mv_pport,mv_giu_drv,mv_nwa_host,mv_pcinet_drv}.ko
build_oss() {
  local src dl=${OSS_DL:-$KB/dl/sfos-npu} w=${OSS_WORK:-$KB/oss-build} out=${OUT:-$KB/out} log=${LOGD:-$KB}/build-oss.log p d m ko
  src=$(kmod_src "$KB/oss-src" "${OSS_SRC:-}")
  bash "$src/oss-expand.sh" "$dl" "$w"; mkdir -p "$out"
  # host-only patches (x86 mv_pcinet_drv)
  for p in "$src"/mv_pcinet/host/*.patch; do [ -e "$p" ] && patch -d "$w/pcie_ep_armada" -p1 -s -N < "$p" > /dev/null; done
  cat "$src/mv_giu_drv/Kbuild" "$src/mv_pcinet/Kbuild" > "$w/pcie_ep_armada/Kbuild"   # only mv_giu_drv and mv_pcinet_drv
  # mv_pport: Kbuild from kmod/mv_pport
  for p in "$src"/mv_pport/*.patch; do patch -d "$w/pport" -p1 -s -N < "$p" > /dev/null; done
  cp "$src/mv_pport/Kbuild" "$w/pport/Kbuild"
  { make -C "$KTREE" M="$w/pport" KCFLAGS="$(pmap "$w")" MODULE_TOPDIR="$w/pport" modules &&
    make -C "$KTREE" M="$w/pcie_ep_armada" KCFLAGS="$(pmap "$w")" PPORT_INC_DIR="$w/pport" modules &&
    make -C "$KTREE" M="$w/netagent/module-host" KCFLAGS="$(pmap "$w")" PPORT_INC_DIR="$w/pport" FACILITY_INC_DIR="$w/pcie_ep_armada/include" modules
  } > "$log" 2>&1 || { tail -40 "$log"; echo "OSS module build failed"; exit 1; }
  ! grep -E "warning:|WARNING:" "$log" || { echo "OSS modules have warnings"; exit 1; }
  # mv_nwa_host imports from mv_armada_drv (loaded with insmod, depends not read)
  for m in "pport/mv_pport:" "pcie_ep_armada/mv_giu_drv:mv_pport,mv_armada_drv" "netagent/module-host/mv_nwa_host:mv_pport,mv_armada_drv" \
           "pcie_ep_armada/mv_pcinet_drv:mv_armada_drv"; do
    ko=$out/$(basename "${m%%:*}").ko
    strip --strip-debug -o "$ko" "$w/${m%%:*}.ko"
    [ "$(modinfo -F vermagic "$ko")" = "6.6.116 SMP mod_unload " ] || { echo "$ko vermagic mismatch"; exit 1; }
    [ "$(modinfo -F depends "$ko")" = "${m##*:}" ] || { echo "$ko depends mismatch: $(modinfo -F depends "$ko")"; exit 1; }
    objdump -h "$ko" | grep -q "this_module *000004c0" || { echo "$ko struct module size mismatch"; exit 1; }
    echo "$(basename "$ko"): $(sha256sum "$ko" | cut -c1-16)  srcversion=$(modinfo -F srcversion "$ko")"
  done
  build_oss_usfp "$w"
}

# usfp_firewall.ko: WARHOL_usfp of the SFOS 22.0.2 OSS + kmod/usfp_firewall/*.patch (README there).
# Inputs: $USFP_DL/*.tar.gz listed in kmod/usfp_firewall/SOURCES.sha256. Built with the vendor Makefile;
# __FILE__ mapped to the vendor build path. Module.symvers without mv_armada_drv/octeon_drv*/ust, as in
# the vendor build (depends mv_pport,prophandler,nf_conntrack). USFP_NOPATCH=1: unpatched build, must
# match the vendor srcversion and imports; patched builds may add only USFP_IMPORTS_ADDED.
USFP_IMPORTS_ADDED='down_read up_read net_rwsem netdev_update_features vlan_dev_vlan_proto __symbol_get __symbol_put netdev_upper_get_next_dev_rcu mutex_lock mutex_unlock flush_work __xfrm_state_destroy'
usfp_imports() { nm "$1" | awk '$1=="U"{print $2}' | sort; }
build_oss_usfp() {
  local w=$1 src dl=${USFP_DL:-$KB/dl/usfp-2202} out=${OUT:-$KB/out} log=${LOGD:-$KB}/build-oss-usfp.log
  src=$(kmod_src "$KB/oss-src" "${OSS_SRC:-}")
  local u=$w/usfp-build x=$w/usfp-build/usfp/src/kernel/x86 ko name=usfp_firewall p extra
  local kt=$w/usfp-build/ktree vendor=$VENDOR_MODS/external/usfp-firewall/usfp_firewall.ko
  ( cd "$dl" && sha256sum -c --quiet "$src/usfp_firewall/SOURCES.sha256" ) || { echo "usfp source tarballs missing or hash mismatch: $dl"; exit 1; }
  rm -rf "$u"; mkdir -p "$u/usfp" "$u/deps/prophandler" "$u/deps/ust" "$u/deps/mvhost/rpc_provider" "$u/deps/mvhost/eth_port_host" "$u/stub"
  cp -al "$KTREE" "$kt"; rm "$kt/Module.symvers"; gen_symvers "$kt/Module.symvers" '^(mv_armada_drv|octeon_drv.*|ust)$'
  tar xzf "$dl/WARHOL_usfp.tar.gz" -C "$u/usfp"
  tar xzf "$dl/fp-common_0.0.1_27b68d0_27b68d0.tar.gz" -C "$u/deps"
  tar xzf "$dl/kmod-prophandler.tar.gz" -C "$u/deps/prophandler"
  tar xzf "$dl/kmod-ust.tar.gz" -C "$u/deps/ust"
  cp "$w"/pport/*.h "$u/deps/mvhost/"
  cp "$src/usfp_firewall/device_access.h" "$u/deps/mvhost/rpc_provider/"; cp "$src/usfp_firewall/usfp_kunit.h" "$u/stub/"
  : > "$u/deps/prophandler/Module.symvers"; : > "$u/deps/mvhost/eth_port_host/Module.symvers"
  if [ "${USFP_NOPATCH:-0}" = 1 ]; then name=usfp_firewall-base
  else for p in "$src"/usfp_firewall/*.patch; do patch -d "$u/usfp" -p1 -s -N < "$p" > /dev/null; done; fi
  make -C "$x" build KDIR="$kt" SFOSKDIR="$kt" SOC=marvell USFP_DEPENDS="$u/deps" CC=gcc KCFLAGS="$XGS_KCFLAGS" \
    PROPHANDLER_DIR="$u/deps/prophandler" KMOD_UST_DIR="$u/deps/ust" MRVL_DRV_PATH="$u/deps/mvhost" \
    MRVL_PCIE_HOST_DIR="$w/pcie_ep_armada/include" \
    CFLAGS_EXTRA="-I$u/stub -fmacro-prefix-map=$(cd "$u/usfp" && pwd -P)/=/__w/usfp-firewall/usfp-firewall/" > "$log" 2>&1 \
    || { tail -40 "$log"; echo "usfp_firewall build failed"; exit 1; }
  # "undefined!" lines are the left-out exports
  ! grep -E "warning:|WARNING:" "$log" | grep -v '^WARNING: modpost: "[^"]*" \[.*\] undefined!$' || { echo "usfp_firewall has warnings"; exit 1; }
  ko=$out/$name.ko; strip --strip-debug -o "$ko" "$x/build_marvell/usfp_firewall.ko"
  [ "$(modinfo -F vermagic "$ko")" = "6.6.116 SMP mod_unload " ] || { echo "$ko vermagic mismatch"; exit 1; }
  objdump -h "$ko" | grep -q "this_module *000004c0" || { echo "$ko struct module size mismatch"; exit 1; }
  # depends: compare the set, not the order
  [ "$(modinfo -F depends "$ko" | tr , '\n' | sort | paste -sd,)" = "$(modinfo -F depends "$vendor" | tr , '\n' | sort | paste -sd,)" ] ||
    { echo "$ko depends differs from the vendor file: $(modinfo -F depends "$ko")"; exit 1; }
  # imports: base build equal to the vendor; patched build may add only USFP_IMPORTS_ADDED
  if [ "${USFP_NOPATCH:-0}" = 1 ]; then extra=$(comm -3 <(usfp_imports "$vendor") <(usfp_imports "$ko"))
  else extra=$(comm -13 <(usfp_imports "$vendor") <(usfp_imports "$ko") | grep -vxF -f <(printf '%s\n' $USFP_IMPORTS_ADDED) || true); fi
  [ -z "$extra" ] || { echo "$ko imports differ from the vendor file: $(echo $extra)"; exit 1; }
  [ "${USFP_NOPATCH:-0}" != 1 ] || [ "$(modinfo -F srcversion "$ko")" = "B271CCDA811FDE3D788E23D" ] || { echo "$ko srcversion differs from the vendor file: $(modinfo -F srcversion "$ko")"; exit 1; }
  echo "$name.ko: $(sha256sum "$ko" | cut -c1-16)  srcversion=$(modinfo -F srcversion "$ko")  depends=$(modinfo -F depends "$ko")"
}

# kernel: bzImage with patches/kernel, built in $KTREE_K (prepared first if needed).
# Outputs: $KOUT/bzImage-$KNAME, System.map-$KNAME, kernel-verify.txt, nf_conntrack/esp4/esp6_offload .ko.
build_kernel() {
  local out=$KOUT rep="$KOUT/kernel-verify.txt" pfx="$KB/tools/prefix"
  KTREE=$KTREE_K
  [ -f "$KTREE/.xgs-prepared" ] && [ "$(cat "$KTREE/.xgs-prepared")" = "$(tree_stamp)" ] || prepare
  ( cd "$KTREE" && scripts/config $KCONFIG_OPTS && make olddefconfig > /dev/null 2>&1 ) && tree_stamp > "$KTREE/.xgs-prepared"
  # extract-cert needs openssl headers in the host prefix
  if [ ! -f /usr/include/openssl/bio.h ] && [ ! -f "$pfx/usr/include/openssl/bio.h" ]; then
    local d; d=$(mktemp -d); mkdir -p "$pfx/usr/include" "$pfx/usr/lib/x86_64-linux-gnu"
    ( cd "$d" && apt-get download libssl-dev && dpkg -x libssl-dev_*.deb x \
      && cp -a x/usr/include/openssl "$pfx/usr/include/" \
      && { [ -d x/usr/include/x86_64-linux-gnu/openssl ] && cp -a x/usr/include/x86_64-linux-gnu/openssl/* "$pfx/usr/include/openssl/" || true; } )
    ln -sf /usr/lib/x86_64-linux-gnu/libcrypto.so.3 "$pfx/usr/lib/x86_64-linux-gnu/libcrypto.so"
  fi
  # built-in initramfs is replaced by the external initrd
  [ -s "$KTREE/initrd.cpio" ] || ( cd "$KTREE" && : | cpio -o -H newc > initrd.cpio 2>/dev/null )
  export HOSTCFLAGS="-I$pfx/usr/include"
  export HOSTLDFLAGS="-L$pfx/usr/lib/x86_64-linux-gnu -Wl,-rpath,$pfx/usr/lib/x86_64-linux-gnu -Wl,-rpath,/usr/lib/x86_64-linux-gnu"
  local log=${LOGD:-$KB}/build-kernel.log
  make -C "$KTREE" -j"$J" KCFLAGS="$XGS_KCFLAGS" bzImage > "$log" 2>&1 || { tail -40 "$log"; echo "bzImage build failed"; exit 1; }
  mkdir -p "$out"
  cp "$KTREE/arch/x86/boot/bzImage" "$out/bzImage-$KNAME"
  cp "$KTREE/System.map" "$out/System.map-$KNAME"
  gen_symvers "$KTREE/Module.symvers"
  make -C "$KTREE" -j"$J" M=net/netfilter nf_conntrack.ko > "${LOGD:-$KB}/build-nf_conntrack.log" 2>&1 || { tail -20 "${LOGD:-$KB}/build-nf_conntrack.log"; echo "nf_conntrack.ko build failed"; exit 1; }
  strip --strip-debug -o "$out/nf_conntrack-$KNAME.ko" "$KTREE/net/netfilter/nf_conntrack.ko"
  # esp4/esp6_offload.ko (patches 0007, 0020), each built alone
  local e v
  for v in 4 6; do
    e=$KB/esp${v}o; rm -rf "$e"; mkdir "$e"; ln -s "$KTREE/net/ipv$v/esp${v}_offload.c" "$e/"; echo "obj-m += esp${v}_offload.o" > "$e/Kbuild"
    make -C "$KTREE" M="$e" KCFLAGS="$(pmap "$e")" modules > "${LOGD:-$KB}/build-esp${v}_offload.log" 2>&1 || { tail -20 "${LOGD:-$KB}/build-esp${v}_offload.log"; echo "esp${v}_offload.ko build failed"; exit 1; }
    strip --strip-debug -o "$out/esp${v}_offload-$KNAME.ko" "$e/esp${v}_offload.ko"
  done
  { verify_kernel "$out/System.map-$KNAME"; verify_module "$out/nf_conntrack-$KNAME.ko" "$VENDOR_MODS/kernel/net/netfilter/nf_conntrack.ko"
    verify_module "$out/esp4_offload-$KNAME.ko" "$VENDOR_MODS/kernel/net/ipv4/esp4_offload.ko"
    verify_module "$out/esp6_offload-$KNAME.ko" "$VENDOR_MODS/kernel/net/ipv6/esp6_offload.ko"; } | tee "$rep"
}

# verify_module <ours.ko> <vendor.ko>: vermagic, struct module size and depends equal, no vendor export
# missing, every new undefined symbol provided by vmlinux or a vendor module.
verify_module() {
  local ours=$1 vend=$2 vmap="$VENDOR_MODS/System.map"
  python3 - "$ours" "$vend" "$vmap" "$VENDOR_MODS" <<'PYEOF'
import os, subprocess, sys
ours, vend, vmap, vmods = sys.argv[1:5]
def nm(path, flag):
    return subprocess.run(["nm", flag, path], capture_output=True, text=True).stdout.splitlines()
def exports(path):
    return {l.split()[2][10:] for l in nm(path, "--defined-only") if len(l.split()) == 3 and l.split()[2].startswith("__ksymtab_")}
def undefined(path):
    return {l.split()[1] for l in nm(path, "-u") if len(l.split()) == 2}
def modinfo(path, f):
    return subprocess.run(["modinfo", "-F", f, path], capture_output=True, text=True).stdout.strip()
def this_module(path):
    for l in subprocess.run(["objdump", "-h", path], capture_output=True, text=True).stdout.splitlines():
        p = l.split()
        if len(p) > 2 and p[1] == ".gnu.linkonce.this_module": return p[2]
    return "?"
rc = 0
name = os.path.basename(vend)
print("(4) module %s vs vendor %s:" % (os.path.basename(ours), vend))
for f in ("vermagic", "depends"):
    a, b = modinfo(ours, f), modinfo(vend, f)
    print("  %s: ours=%r vendor=%r %s" % (f, a, b, "OK" if a == b else "MISMATCH")); rc |= a != b
a, b = this_module(ours), this_module(vend)
print("  struct module size: ours=%s vendor=%s %s" % (a, b, "OK" if a == b else "MISMATCH")); rc |= a != b
eo, ev = exports(ours), exports(vend)
print("  exports: ours=%d vendor=%d vendor-only=%s ours-only=%s" % (len(eo), len(ev), sorted(ev - eo), sorted(eo - ev))); rc |= bool(ev - eo)
providers = set()
for l in open(vmap):
    p = l.split()
    if len(p) == 3 and p[2].startswith("__ksymtab_"): providers.add(p[2][10:])
for dp, dn, fn in os.walk(vmods):
    for f in fn:
        if f.endswith(".ko") and f != name: providers |= exports(os.path.join(dp, f))
uo, uv = undefined(ours), undefined(vend)
missing = sorted(s for s in uo if s not in providers)
print("  undefined: ours-only=%s vendor-only=%s" % (sorted(uo - uv), sorted(uv - uo)))
print("  unresolvable: %s" % (missing or "none")); rc |= bool(missing)
print("VERIFY_MODULE", "PASS" if rc == 0 else "FAIL")
sys.exit(rc)
PYEOF
}

# verify_kernel <built System.map>: against $VENDOR_MODS: (1) every vendor module symbol is provided,
# (2) function sets compared, (3) vermagic "6.6.116 SMP mod_unload ".
verify_kernel() {
  local ours=$1 vmap="$VENDOR_MODS/System.map" vmods=$VENDOR_MODS
  [ -f "$ours" ] && [ -f "$vmap" ] || { echo "verify: missing System.map"; exit 1; }
  python3 - "$ours" "$vmap" "$vmods" "$KTREE/vmlinux" <<'EOF'
import os, re, subprocess, sys
ours_map, vend_map, vmods, vmlinux = sys.argv[1:5]
def ksyms(path):
    s=set()
    for l in open(path):
        p=l.split()
        if len(p)==3 and p[2].startswith("__ksymtab_"): s.add(p[2][10:])
    return s
def funcs(path):
    s=set()
    for l in open(path):
        p=l.split()
        if len(p)==3 and p[1] in "tT": s.add(p[2])
    return s
our_exp, ven_exp = ksyms(ours_map), ksyms(vend_map)
our_fn,  ven_fn  = funcs(ours_map), funcs(vend_map)
rc=0
# (1) provider set = built vmlinux exports + every vendor module's exports
providers=set(our_exp)
for dp,dn,fn in os.walk(vmods):
    for f in fn:
        if f.endswith(".ko"):
            for l in subprocess.run(["nm", os.path.join(dp,f)],capture_output=True,text=True).stdout.splitlines():
                q=l.split()
                if len(q)==3 and q[2].startswith("__ksymtab_"): providers.add(q[2][10:])
missing_by_mod={}
for dp,dn,fn in os.walk(vmods):
    for f in fn:
        if not f.endswith(".ko"): continue
        ko=os.path.join(dp,f); miss=[]
        for l in subprocess.run(["nm","-u",ko],capture_output=True,text=True).stdout.splitlines():
            q=l.split()
            if len(q)==2 and q[0]=="U" and q[1] not in providers: miss.append(q[1])
        if miss: missing_by_mod[os.path.relpath(ko,vmods)]=miss
print("(1) vendor .ko undefined-symbol coverage:")
if missing_by_mod:
    rc=1
    for m,ss in sorted(missing_by_mod.items()): print("  MISSING %s: %s"%(m," ".join(sorted(ss))))
else:
    print("  OK: every vendor module symbol is provided by the built vmlinux or a vendor module")
# also compare exported-symbol sets directly
exp_only_vendor=sorted(ven_exp-our_exp); exp_only_ours=sorted(our_exp-ven_exp)
print("(1b) exported symbols: vendor=%d ours=%d; vendor-only=%d ours-only=%d"%(len(ven_exp),len(our_exp),len(exp_only_vendor),len(exp_only_ours)))
if exp_only_vendor:
    rc=1; print("  vendor-only exports (modules may need these): "+" ".join(exp_only_vendor[:40])+(" ..." if len(exp_only_vendor)>40 else ""))
# (2) function set
fn_only_vendor=sorted(ven_fn-our_fn); fn_only_ours=sorted(our_fn-ven_fn)
print("(2) function symbols: vendor=%d ours=%d; vendor-only=%d ours-only=%d"%(len(ven_fn),len(our_fn),len(fn_only_vendor),len(fn_only_ours)))
if fn_only_vendor: print("  vendor-only funcs (possible missing SFOS patch): "+" ".join(fn_only_vendor[:60])+(" ..." if len(fn_only_vendor)>60 else ""))
if fn_only_ours:   print("  ours-only funcs: "+" ".join(fn_only_ours[:60])+(" ..." if len(fn_only_ours)>60 else ""))
# (3) vermagic embedded in the built vmlinux
vm=""
for l in subprocess.run(["strings",vmlinux],capture_output=True,text=True).stdout.splitlines():
    if l.startswith("6.6.116 SMP") and "mod_unload" in l: vm=l; break
print("(3) built vmlinux vermagic: %r (vendor modules expect '6.6.116 SMP mod_unload ')"%vm)
if vm.strip()!="6.6.116 SMP mod_unload": rc=1; print("  vermagic MISMATCH")
print("VERIFY_RESULT", "PASS" if rc==0 else "FAIL")
sys.exit(rc)
EOF
}

# ipv6-sub-dsa.ko: ipv6.ko with IPV6_SUBTREES that keeps the vendor struct layout
# (the diff moves the SUBTREES fields, the flags switch the code on; NET_DSA_MODULE matches the vendor dev_addr layout).
# The image build always installs it (netifd's source-specific default routes need SUBTREES).
# IPV6SUB_DIFF: the layout diff, default patches/kernel/ipv6-subtrees-abi.diff.
build_ipv6sub() {
  local t=$KB/ipv6sub-tree out=${OUT:-$KB/out} log=${LOGD:-$KB}/build-ipv6sub.log
  rm -rf "$t"; cp -al "$KTREE" "$t"
  ( cd "$t" && patch -p1 -s --no-backup-if-mismatch < "${IPV6SUB_DIFF:-$SELF_DIR/../../patches/kernel/ipv6-subtrees-abi.diff}" )
  # ipv6.ko alone (net/ipv6/netfilter needs the nf_tables exports)
  make -C "$t" M=net/ipv6 -j"$J" KCFLAGS="-DCONFIG_IPV6_SUBTREES=1 -DCONFIG_NET_DSA_MODULE=1 $(pmap "$t")" ipv6.ko > "$log" 2>&1 || { tail -30 "$log"; echo "ipv6-sub-dsa.ko build failed"; exit 1; }
  mkdir -p "$out"; strip --strip-debug -o "$out/ipv6-sub-dsa.ko" "$t/net/ipv6/ipv6.ko"
}

case "${1:-all}" in
  prepare) prepare ;;
  build) check_tree; build ;;
  npu) check_tree; build_npu ;;
  oss) check_tree; build_oss ;;
  fullcone) check_tree; build_fullcone "${OUT:-$KOPKG}" "${NFT_SYMVERS:-}" ;;
  portset) check_tree; build_portset "${OUT:-$KOPKG}" "${NFT_SYMVERS:-}" ;;
  ipv6sub) check_tree; build_ipv6sub ;;
  kernel) build_kernel ;;
  verify-kernel) KTREE=$KTREE_K; verify_kernel "${2:-$KOUT/System.map-$KNAME}" ;;
  verify-module) verify_module "${2:-$KOUT/nf_conntrack-$KNAME.ko}" "${3:-$VENDOR_MODS/kernel/net/netfilter/nf_conntrack.ko}" ;;
  all) prepare; build ;;
esac
