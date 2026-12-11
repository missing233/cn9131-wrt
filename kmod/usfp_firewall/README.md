# usfp_firewall.ko

The vendor's host-side offload control module (conntrack, microflows, IPsec SAs and LIFs pushed
to the NPU), rebuilt from the vendor's published GPL source with additional patches.

## Base

- Source: `WARHOL_usfp.tar.gz` from the vendor's SFOS 22.0.2 OSS release, plus the headers of
  `fp-common`, `kmod-prophandler` and `kmod-ust` from the same release. Archive hashes are in
  `SOURCES.sha256`; the build refuses archives that do not match.
- The pport and `pcie_ep_armada/include` headers come from the tree `oss-expand.sh` unpacks for
  the other `mv_*` modules (identical to the files in the 22.0.2 package).
- Two headers missing from the OSS release are provided here: `device_access.h` (RPC facility
  name) and `usfp_kunit.h` (empty KUnit hooks).

## Build

`bash scripts/build/kbuild.sh oss` (function `build_oss_usfp`):

1. Checks the archives in `$USFP_DL` against `SOURCES.sha256` and unpacks them.
2. Applies `01*.patch` here in order (`patch -p1`), unless `USFP_NOPATCH=1`.
3. Builds with the vendor Makefile/Kbuild (`SOC=marvell`, `-Werror`) against the prepared
   kernel tree. `-fmacro-prefix-map` maps the source path to the vendor's build path so
   `__FILE__` strings match. modpost runs against a `Module.symvers` without the
   `mv_armada_drv`, `octeon_drv*` and `ust` exports, as in the vendor build, so `depends` stays
   `mv_pport,prophandler,nf_conntrack`.
4. Checks vermagic, `struct module` size 0x4c0, the `depends` set, and the imported symbols.

The image build replaces the vendor binary with the result; the vendor binary is not distributed.

## Equivalence with the vendor binary

`USFP_NOPATCH=1` builds `usfp_firewall-base.ko` from the unpatched source. The build requires:

- srcversion equal to the vendor module's (`B271CCDA811FDE3D788E23D`);
- the same imported-symbol set, the same `depends` set, the same vermagic.


With patches, srcversion follows the source. The only imports allowed beyond the vendor's are
the vmlinux symbols in `USFP_IMPORTS_ADDED` in `kbuild.sh`; any other new import fails the build.

## Patches

| Patch | Change |
|---|---|
| 0100 | IPsec offload for SAs on a pport, on a single 802.1Q device on a pport, and on the slaves of bonds and l3dev devices that `npu.ko` stacks. VLAN devices get `NETIF_F_HW_ESP` in their features and encapsulation features; on VLAN unregister, live SAs are moved back to software instead of blocking unregister. A stale offload handle falls back to software crypto. Packet mode is refused. |
| 0101 | Every GSO segment of an offloaded ESP superframe takes its sequence number from the NPU. In the vendor code only the first segment does; the others number themselves and collide with the NPU's. |
| 0102 | TCP sequence checking on the NPU follows conntrack's `BE_LIBERAL` flags and the `nf_conntrack_tcp_be_liberal` sysctl, as the kernel's software path does. Otherwise connections picked up mid-stream are punted packet by packet. |
| 0103 | `usfp_ipsec_offload_gate()`: the acceleration master switch also closes IPsec crypto offload for new SAs. `usfp_fw_cfg_resync()`: pushes the global configuration word again after an NPU restart. Both GPL exports, used by `npu.ko`. |
| 0104 | ESN SA offload: an empty `xdo_dev_state_advance_esn`, and the 2^32 sequence limit only for non-ESN SAs. The NPU already handles ESN. |
| 0105 | No RPC for updates of LIF 127 (the placeholder LIF `npu.ko` gives bridges and bound l3 devices); the NPU rejects every one and each is logged as an error. |
| 0106 | Microflows keep a host DSCP rewrite: asks `npu.ko` dscpkeep through an optional GPL symbol. No module dependency; without it the vendor behaviour is unchanged. |
| 0107 | Offloaded TCP connections get conntrack's retransmission timeout from the NPU's retransmission count. Requests are batched into a bitmap and run in process context, not in the statistics receive path. |
| 0108 | When the NPU rejects a segment as out of window, the NPU's live TCP window is copied into conntrack before the kernel judges the segment, so it is not wrongly marked INVALID and loses NAT. |
| 0109 | Microflows carry the host TTL/Hop Limit action from `npu.ko` ttlkeep (optional GPL symbol, 32-bit action word). |
| 0110 | A release build does not log lines naming the NPU's internal devices; `-DXGS_VERBOSE` keeps them. |
| 0111 | Inbound NAT-T SAs on a UDP port other than 4500: sets a configuration bit that tells the patched NPU classifier to look such packets up (pairs with `src/usfp-patches/natt_port.S`). The bit is reference-counted per SA. |
| 0112 | LIFs are created and deleted only for single 802.1Q devices directly on a port. Stacked and 802.1ad devices map onto the same (port, VID) key and would overwrite or delete the 802.1Q device's LIF. |
| 0113 | When an inbound SA's replay window flips to the host, the packet that caused the flip is kept, the host window is seeded from the highest sequence the NPU delivered, and SAs installed directly on a port are reinstalled once on the NPU. Pairs with `../usfp_fix/`. |
| 0114 | Segments accepted locally during the offload handover advance conntrack's `td_end`, and the NPU window written back keeps the later end; otherwise a server FIN after offload is INVALID and loses reverse NAT. |
| 0115 | `MODULE_VERSION` with the release version; always the last patch. |

0111 and 0113 must ship together with the matching NPU firmware and `usfp_fix.ko`.

Licence: vendor source GPL-2.0; patches and the two added headers GPL-2.0-only.
