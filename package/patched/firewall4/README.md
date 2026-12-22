# firewall4

Upstream: OpenWrt 24.10.8 `firewall4` 2024.12.18~18fc0ead, `PKG_RELEASE` 1 (source checked
against `PKG_MIRROR_HASH`). Shipped as `firewall4_2024.12.18~18fc0ead-r1+xgs1`.

Each patch is a `git format-patch` against the firewall4 source root (`-p1`), applied in
file-name order, and carries its own test cases for the firewall4 test framework. When full-cone
is off, no NAT section has `connlimit_ports`, no SNAT comes from ubus, and the kernel has a
flowtable, the rendered ruleset is identical to the official one.

## Patches

| Patch | Change |
|---|---|
| 900-fullcone | `defaults.fullcone` (global, default 0) and `zone.fullcone` (per zone, default 1): IPv4 masquerade becomes the `fullcone` statement; one inbound `fullcone` rule per zone match at the end of `dstnat`, after port forwards and UPnP. Zones get the dnat flag so `ct status dnat accept` is rendered. If `nft -c` rejects a test rule, the render warns, falls back to masquerade and records `"defaults": {"fullcone_missing": "nft"|"kernel"}` in `/var/run/fw4.state`. IPv4 only. |
| 905-snat-icmp-range | Backport of upstream 2b55562: `snat_port` accepted for `icmp`/`ipv6-icmp` (ICMP id mapping), so the ICMP section of each MAP-E port set is not dropped. |
| 910-snat-portset | NAT sections with `connlimit_ports 1`, target SNAT, IPv4, `snat_ip` and `snat_port`, and otherwise identical matches are grouped in order, and the group renders as one `portset ip to <addr> ports { ... }` rule (`kmod/nft_portset/`). A group of one renders as plain SNAT. If `nft -c` rejects portset, those groups are skipped with a warning. |
| 920-atomic-restart | `restart` renders `table inet fw4; delete table inet fw4; table inet fw4 { ... }` and loads it in one `nft -f` transaction. The official restart deletes the table and loads the new one in two calls; connections opened in between get no NAT binding. On failure the old ruleset stays. |
| 930-snat-ubus-ipsec-bypass | SNAT rules from ubus (interface and service data) get `rt ipsec missing`, so packets entering an IPsec policy are not translated by them. UCI NAT sections, zone masquerade and ubus ACCEPT/MASQUERADE are unchanged. |
| 940-flow-offloading-probe | With `flow_offloading 1`, probe a flowtable with `nft -c`; the kernel here has no `NF_FLOW_TABLE`, and without the probe the whole ruleset would fail to load. On failure, warn and treat the option as off. |

## Tests

The patches add cases to firewall4's own test framework (`tests/`). New cases must fail on the
official tree; the "identical to official" cases use expected output rendered by the official
18fc0ead.

## Build

In an OpenWrt 24.10.8 SDK: copy `9*.patch` into `feeds/base/package/network/config/firewall4/patches/`,
apply `Makefile.diff` (`PKG_RELEASE:=1+xgs1`; increase N when the patch set changes),
`./scripts/feeds install firewall4; make package/firewall4/{clean,compile}`. Depends are the
official ones; `kmod-nft-fullcone` and `kmod-nft-portset` are preinstalled in the image, not
dependencies. `fullcone` and `portset` syntax require `../nftables/` and `../libnftnl/`.

When upstream releases a new firewall4, rebase the six patches and rerun the test framework.

## Installation

The image build installs it from its local source (`r1+xgs1` sorts above `r1`) and verifies the
version; `target/overlay/etc/uci-defaults/95-opkg-hold` holds every `+xgs<N>` package at first boot.

Licence: ISC (upstream firewall4); patches under the same licence.
