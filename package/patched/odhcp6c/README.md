# odhcp6c

Upstream: OpenWrt 24.10.8 `odhcp6c` 2024.09.25~b6ae9ffa, `PKG_RELEASE` 2.
Shipped as `odhcp6c_2024.09.25~b6ae9ffa-r2+xgs1`.

## Patch

| Patch | Change |
|---|---|
| 100-odhcp6c-clear-the-socket-buffer-after-initialising-it | Backport of upstream odhcp6c commit 5212a10 ("odhcp6c: clear the socket buffer after initialising it"): `ra_init` drains the raw ICMPv6 socket with non-blocking `recvmsg` after `SO_BINDTODEVICE`, before sending the RS. RAs queued before the bind may belong to another interface: with several WANs starting together, one instance takes the other line's RA and netifd installs the other line's prefix and source route on it. Only the alignment macro is renamed to this version's name. |

Everything else, including OpenWrt's 13 patches and the scripts, is the official r2.

## Build

In an OpenWrt 24.10.8 SDK: `./scripts/feeds install odhcp6c`; apply `Makefile-xgs.diff`
(`PKG_RELEASE:=2+xgs1`) to `feeds/base/package/network/ipv6/odhcp6c/Makefile`; copy the patch into
that package's `patches/`; `make package/odhcp6c/{clean,compile}`.

## Installation

The image build installs it from its local source (`2+xgs1` sorts above `2`) and verifies the
version and the `/usr/sbin/odhcp6c` hash; `target/overlay/etc/uci-defaults/95-opkg-hold` holds every
`+xgs<N>` package at first boot. Drop the patch once the official feed ships 5212a10.

Licence: GPL-2.0 (upstream odhcp6c).
