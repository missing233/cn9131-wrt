# netifd

Upstream: OpenWrt 24.10.8 `netifd` 2025.05.23~7901e66c, `PKG_RELEASE` 1.
Shipped as `netifd_2025.05.23~7901e66c-r1+xgs6` with the patches below.

## Patches

| Patch | Change |
|---|---|
| 910-xgs-policy-rules-record | The per-interface policy rules (`iif lo lookup <table>`, IPv6 `iif <dev> failed_policy`) are removed exactly as they were installed: ifindex, ifname, tables and whether the IPv6 rules exist are recorded at install. Deciding from the device's current state leaked one rule per bridge join/leave or table change, and the kernel does not de-duplicate them. |
| 920-xgs-proto-option-not-device | An option the protocol handler declares (pppoe `ipv6`, `mtu`) belongs to the protocol only and is not also applied to the interface's main device. Otherwise `option mtu 1454` on a PPPoE interface sets the port MTU and `option ipv6 0` disables IPv6 on the underlying VLAN device. Protocols that do not declare such an option keep upstream behaviour. |
| 930-xgs-no-reentrant-free | An interface being removed by a reload is not brought up again by device events during its teardown, and `interface_do_free` is not re-entered. Fixes NULL dereference and use-after-free crashes when one reload deletes several interfaces sharing a device. |
| 940-xgs-stp-kernel-option | `option stp_kernel 1` sets `stp_kernel`, not `stp` (upstream typo). |
| 960-xgs-stp-release-notify | For a bridge with `stp_kernel 1`, send ubus notification `stp_release {name}` so ustp drops its cached config and the kernel runs 802.1D. Pairs with `../ustp/920`. |
| 970-xgs-defer-dynamic-remove | A dynamic interface that goes down inside a device callback is removed from the main loop (0 ms timer), as ubus `remove` does, instead of being freed while the caller still uses it. |
| 980-xgs-force-link-carrier-notify | A `force_link` interface that is up sends `interface.update` on carrier loss and recovery, so services using procd interface triggers (pbr) see a static WAN lose its link. Up/down semantics and hotplug are unchanged. |
| 990-xgs-moved-prefix-leftover | When a delegated subprefix is reassigned to another local interface, the deprecated address and kernel prefix route upstream leaves on the old interface are removed when the new assignment is added. A prefix that is really withdrawn keeps upstream's deprecate-and-expire behaviour. |

Upstream (`git.openwrt.org/project/netifd`) has none of these fixes.

## Build

In an OpenWrt 24.10.8 SDK:

1. Copy `9*.patch` into `feeds/base/package/network/config/netifd/patches/`.
2. Apply `Makefile-xgs.diff` to that package's `Makefile` (`PKG_RELEASE:=1+xgs6`). Increase N
   whenever the patch set changes.
3. `./scripts/feeds install netifd; make package/netifd/{clean,compile}`.

## Installation

opkg compares versions Debian-style: `r1+xgsN` sorts above `r1`, so the image build
(`scripts/build/build-image.sh`) picks the package from its local source and verifies the
installed version. An official `-r2` would sort above it; `target/overlay/etc/uci-defaults/95-opkg-hold`
runs `opkg flag hold` at first boot for every installed package whose version ends in `+xgs<N>`.
It is idempotent and can be run again after installing a package by hand.

To restore the official package: `opkg flag user netifd; opkg install --force-downgrade netifd`.

Licence: GPL-2.0 (upstream netifd); patches under the same licence.
