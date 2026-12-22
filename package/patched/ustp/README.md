# ustp

Upstream: OpenWrt 24.10.8 `ustp` 2023.05.29~a85a5bc8 (RSTP daemon), `PKG_RELEASE` 1.
Source `ustp-2023.05.29~a85a5bc8.tar.zst` from the OpenWrt source mirror, checked against the
package's `PKG_MIRROR_HASH` (git `project/ustp.git` a85a5bc83bde5b485319ca12b6e32c4b7f0b120f).
Shipped as `ustp_2023.05.29~a85a5bc8-r1+xgs2`.

netifd hands a bridge with `stp 1` to ustp (kernel `stp_state` 2) unless `stp_kernel 1` is set.

## Patches

| Patch | Change |
|---|---|
| 900-xgs-bpdu-filter-missing | `get_bpdu_filter()` returns 0 when `brport/bpdu_filter` does not exist. That attribute comes from an OpenWrt kernel patch the vendor kernel lacks; without the patch the read error is stored as `true`, every port becomes a BPDU-filter port, and RSTP manages nothing. Kernels with the attribute behave as before. |
| 910-xgs-hand-ports-back-on-exit | On exit, ports of up bridges are left in `blocking` (as `br_init_port` does) instead of `disabled`, and the worker thread is stopped before the hand-over. A disabled port with carrier is never re-enabled by the kernel, so without the patch stopping or restarting ustpd cuts every RSTP bridge off. |
| 920-xgs-drop-released-bridge | On netifd's `stp_release {name}` (`../netifd/960`), drop the cached bridge config, so a bridge switched to `stp_kernel 1` falls back to kernel 802.1D on a plain network reload. An ustp without this patch ignores the message; with a netifd without 960 nothing changes. |
| 930-xgs-ubus-status | Read-only ubus method `ustp status [{"name": bridge}]`: bridge id, root id, root path cost and per-port role, state and edge. The kernel's sysfs STP fields are not maintained in user-space STP mode; switchd uses this for port roles. The worker holds its state lock while it changes state and the method reads under the same lock. |

## Build

In an OpenWrt 24.10.8 SDK: copy the patches into `feeds/base/package/network/services/ustp/patches/`,
apply `Makefile-xgs.diff` (`PKG_RELEASE:=1+xgs2`), `./scripts/feeds install ustp;
make package/ustp/{clean,compile}`. Dependencies are the official ones.

## Installation

The image build installs it from its local source (`r1+xgs2` sorts above `r1`) and verifies the
version; `target/overlay/etc/uci-defaults/95-opkg-hold` holds every `+xgs<N>` package at first
boot. The official package does not work on the vendor kernel (see 900). Without RSTP: set
`option stp_kernel 1` on the bridge device, or remove ustp.

Licence: GPL-2.0 (upstream ustp); patches under the same licence.
