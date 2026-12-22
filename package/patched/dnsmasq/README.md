# dnsmasq-full

Upstream: OpenWrt 24.10.8 `dnsmasq` 2.93, `PKG_RELEASE` 1 (source `dnsmasq-2.93.tar.xz`, checked
against `PKG_HASH`). Shipped as `dnsmasq-full_2.93-r1+xgs2` in place of the base `dnsmasq`.

## Differences from the official package

No source patches. The full variant is built with both `ipset` and `nftset` enabled (the official
`dnsmasq-full` has `nftset` only):

- pbr's domain policies write resolver results into nftables sets (`nftset`).
- firewall4's `config ipset` in dhcp uses nftables sets; configurations and plugins that still use
  `ipset` directives (iptables-nft `-m set` rules, mwan3) keep working.
- Plugins such as OpenClash depend on `dnsmasq-full` by name.

`Makefile-xgs.diff` only sets `PKG_RELEASE:=1+xgs2`. SDK menu options (not in the diff):
`CONFIG_PACKAGE_dnsmasq-full=m`, ipset=y, nftset=y; everything else at the official defaults
(dhcp, dhcpv6, dnssec, auth, conntrack, noid, tftp on; broken_rtc off). dnsmasq 2.93 talks to ipset
over `NETLINK_NETFILTER` directly and needs no libipset.

## Build

In an OpenWrt 24.10.8 SDK: apply `Makefile-xgs.diff` to `feeds/base/package/network/services/dnsmasq/Makefile`,
set the menu options above, `make defconfig`, `make package/dnsmasq/compile`. Only `dnsmasq-full`
is used. Depends: libc, libubus, libnettle8, kmod-ipt-ipset, libnetfilter-conntrack3,
nftables-json; provides `dnsmasq`.

## Installation

The image build lists `-dnsmasq dnsmasq-full`, installs this package from its local source
(`r1+xgs2` sorts above `r1`), checks the version and that base `dnsmasq` is not installed.
`target/overlay/etc/uci-defaults/95-opkg-hold` holds every `+xgs<N>` package at first boot. The init
script is the base one; with odhcpd enabled dnsmasq still serves DHCPv4 only.

Licence: GPL-2.0 (upstream dnsmasq).
