# libnftnl

Upstream: OpenWrt 24.10.8 `libnftnl` 1.2.8, `PKG_RELEASE` 1 (source `libnftnl-1.2.8.tar.xz` from
netfilter.org, checked against `PKG_HASH`). Shipped as `libnftnl11_1.2.8-r1+xgs1`.

## Patches

| Patch | Change |
|---|---|
| 001-libnftnl-add-fullcone-expression-support | ImmortalWrt's patch of the same name (openwrt-24.10 branch, `package/libs/libnftnl/patches/`), unchanged: the `fullcone` expression. |
| 010-libnftnl-add-portset-expression | `src/expr/portset.c`: the `portset` expression. Attributes `NFTNL_EXPR_PORTSET_ADDR` (IPv4, network order) and `NFTNL_EXPR_PORTSET_GROUPS` (1-32 groups of `uint16_t first, last, step, count`). On netlink, `NFTA_PORTSET_PORTS` is a list of groups with four be16 attributes. Parsing rejects missing fields, invalid groups (same rule as the kernel) and more than 32 groups with `-1`/`EINVAL`. Debug output prints each group as `first[-last][+step x count]`. `include/linux/netfilter/nft_portset.h` is a verbatim copy of `kmod/nft_portset/nft_portset.h`. |

`Makefile-xgs.diff`: `PKG_RELEASE:=1+xgs1` and `PKG_FIXUP:=autoreconf` (both patches change
`src/Makefile.am`). soname (`libnftnl.so.11`) and dependencies (libc, libmnl0) are unchanged; other
users (xtables-nft, miniupnpd-nftables) are not affected.

To regenerate 010: unpack the release, `git init` and commit, apply 001 and commit, make the
change, `git add -A && git diff --cached HEAD`, drop the `diff --git`/`index`/`new file mode`
lines, keep the description at the top.

## Build

In an OpenWrt 24.10.8 SDK: apply `Makefile-xgs.diff`, copy 001 and 010 into the package's
`patches/`, `./scripts/feeds install libnftnl; make package/libnftnl/compile`.

## Installation

The image build installs it from its local source (`r1+xgs1` sorts above `r1`);
`target/overlay/etc/uci-defaults/95-opkg-hold` holds every `+xgs<N>` package at first boot.

Licence: GPL-2.0-or-later (upstream libnftnl); patches under the same licence.
