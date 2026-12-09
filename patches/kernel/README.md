# Kernel patches

Patches against the vendor's published GPL kernel source (SFOS 22.0.2, Linux 6.6.116) for the
cn9131-wrt kernel and the modules rebuilt from the same tree.

## Applying the patches

`scripts/build/kbuild.sh prepare` unpacks a fresh tree, applies every `*.patch` in this directory
in file-name order with `patch -p1`, then runs `olddefconfig` and `modules_prepare`. The same
series goes into the module tree and the kernel tree, so vmlinux and every module built here see
the same headers and structure layout.

- The series is applied as a whole, in order: a later patch may depend on the context of an
  earlier one.
- The tree stamp covers the hash of all patches. When the series changes, `build`, `npu` and
  `oss` refuse to run until `prepare` has been run again, and everything built from the tree
  (kernel, modules, `npu.ko`, rebuilt vendor-OSS modules) must be rebuilt.
- Changes in files built as modules (`=m`) reach the image as rebuilt modules: `nf_conntrack`,
  `esp4_offload`/`esp6_offload` with `kbuild.sh kernel`; `nf_log_syslog`, `ppp_generic`,
  `bridge`, the mangle tables and the ipset family with `kbuild.sh build`; `ipv6.ko` with
  `kbuild.sh ipv6sub`. The image build replaces the vendor files with them.
- `ipv6-subtrees-abi.diff` is not part of the series. `kbuild.sh ipv6sub` applies it to a copy
  of the tree to build `ipv6.ko` with `IPV6_SUBTREES` while keeping the vendor layout of
  `struct fib6_node`, `struct netns_ipv6` and `struct ipv6_pinfo` (new fields at the end,
  per-netns state made global), so the vendor `vmlinux` and modules keep working with it.
- Exports added by a patch (`+EXPORT_SYMBOL*`) are added to `Module.symvers`, so modules that
  reference them weakly link without modpost errors.

## Adding patches

- Four-digit number plus a short English name. The number is the application order; a new patch
  takes the highest number plus one. Numbers are never reused or renumbered.
- One change per patch, explained in the patch header in commit-message style.
- A patch that changes a header or a structure layout states its effect on the vendor binary
  modules in the header. The vendor modules were built
  against the unpatched layout; no existing member may change offset or size.

## Series

| Patch | Description |
|---|---|
| 0001 | CVE-2026-98432 backport: free `inet_opt`/`ireq_opt` after an RCU grace period; the destructors freed blocks still read under RCU on the TCP output path. |
| 0002 | xfrm: an ESP-in-UDP state the device cannot offload (IPv6 NAT-T) is installed as a software state instead of failing the add. The NPU builds IPv6 ESP without a UDP header. |
| 0003 | xfrm: `IFF_XFRM_STEER` and one steer hook, so ESP offload works on devices that encapsulate (PPP, ip6_tunnel) and on bonds; the hook returns the lower device that carries the SA, or NULL for software crypto. Used by `npu.ko` l3dev; must ship with matching `npu.ko` and `usfp_firewall.ko`. |
| 0004 | netfilter: flush conntrack by writing to `/proc/net/nf_conntrack` (OpenWrt pending patch, verbatim); fw3 and mwan3 rely on it. |
| 0005 | nf_conntrack: default table size and `nf_conntrack_max` of the vendor product when loaded without parameters; kmodloader loads it without any. |
| 0006 | xfrm: keep the receive device for decrypted packets when no `ipsec0` device exists, instead of a NULL `skb->dev`. |
| 0007 | esp4_offload: write the NAT-T UDP header before netfilter, so rules see the same outer header on the offload path as on the software path. |
| 0008 | netfilter: CONNMARK `set-dscpmark` (OpenWrt patch); iptables 1.8.10 asks for CONNMARK revision 3. |
| 0009 | netfilter: keep the revision 2 shift fields when revision 2 is routed through the revision 3 code of 0008. |
| 0010 | net: run netfilter and tc egress hooks for every skb; the vendor code ran them only for skbs marked by its QoS modules. |
| 0011 | netfilter: run the mangle table for every packet, not only the first packets of a connection. |
| 0012 | bridge: VLAN filtering classifies every frame (PVID, tag, egress untag/drop) as upstream 6.6 does; the vendor code skipped the lookup. Only `bridge.ko` changes. |
| 0013 | sfos_hooks: built-in load-time fix for the vendor `sfos_hooks` module so a local packet keeps its own fwmark (SO_MARK, WireGuard fwmark). Vendor bytes are checked before and read back after writing. |
| 0014 | conntrack: an event notifier chain beside the single per-netns notifier, so ctnetlink and `nft_fullcone` both get destroy events. `struct netns_ct` and `struct net` keep their layout. |
| 0015 | conntrack zones: `nf_conntrack_find_get_any_zone()` and a load-time fix that points the vendor sp2fp lookup at it, so IPsec offload works for connections outside the default zone. |
| 0016 | sp2fp: load-time filter that drops IPv6 route replaces that change nothing; netifd rewrites the LAN prefix route on every RA, which sent every offloaded connection back through the host. |
| 0017 | nf_log_syslog: log lines without the vendor's ~800-byte conntrack dump. |
| 0018 | ppp: `ppp_offload_stats_add()` so traffic the NPU forwards for a PPP unit appears in its counters (called by `npu.ko` devstats). |
| 0019 | inet: keep the socket TPROXY assigned when br_netfilter runs the IP hooks from the bridge; otherwise every TPROXY connection on a bridge fails once bridge-nf-call is enabled. |
| 0020 | esp4/esp6_offload: decrypt in GRO only on the device the frame arrived on; VLAN, tunnel and rx_handler frames take the normal path, so the decrypted packet enters on the right device. |
| 0021 | CVE-2026-99288 backport: reject unhashed sockets during established lookups (upstream 4e2b3ef19e0e, from 6.12.y), with the `reqsk_timer_handler()` prerequisite. |
| 0022 | net: a release build does not log rename, promiscuous or allmulticast lines for the NPU drivers' internal devices; vendor prophandler and 8021q log calls naming them are redirected at load time. `-DXGS_VERBOSE` changes nothing. |
| 0023 | ipv4: do not blackhole in-use routes when retiring fnhe routes (upstream ae89f2724db1); fixes MTU-68 ICMP and drops while the FIB changes. |
| 0024 | x86/reboot: use the CF9 full reset on the XGS 138, matched by BIOS version; the BIOS warm reset leaves the NPU unreset when an SFP ONU stick is plugged in. |
| 0025 | fs: export `emergency_sync()` (GPL) for `mv_giu_drv`, which restarts the system after an NPU reset. |
| 0026 | nf_tables: place `sk_buff.nf_trace` and `net.nft` in existing padding so enabling nf_tables keeps the vendor structure layout; sizeof and all existing offsets are unchanged. |
| 0027 | conntrack/tcp: do not copy the NPU microflow id into the connection in PRE_ROUTING, before the policy check; `npu.ko` fwdct copies it in FORWARD. Must ship with the matching `npu.ko` and the NPU agent patch `src/usfp-patches/mflow_sa.S`. |

The header of each patch states which binaries change (vmlinux, a rebuilt module, or both) and
whether the module ABI is affected.

Licence: GPL-2.0-only.
