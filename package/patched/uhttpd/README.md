# uhttpd

Upstream: OpenWrt `uhttpd` 2025.07.06~7e64e8ba as packaged on the openwrt-24.10 branch at
commit 2d037a0d657e (`PKG_RELEASE` 6, patches 0001-0022). The v24.10.8 tag is r5 with the same
`files/`. Shipped as `uhttpd` and `uhttpd-mod-ubus` `2025.07.06~7e64e8ba-r6+xgs1`; replace both
together.

## Security advisories

The patches fix the following advisories, which affect r5 and r6:

| Advisory | Severity | Issue | Patches |
|---|---|---|---|
| GHSA-788h-w5m4-j5xv | critical | unauthenticated heap corruption via `/ubus` list | 0034 (needs 0031) |
| GHSA-3xm4-mpqv-q3wr | high | out-of-bounds read in chunked request-body parsing, process exit | 0023, 0032 |
| GHSA-p2hf-3hpj-hfpc | high | a client that disconnects mid-body holds a script slot for 60 s | 0033 |
| GHSA-8m22-f4hp-hpp4 | low | out-of-bounds read with non-string list parameters | 0031 |

## Patches

Twelve upstream uhttpd commits, cherry-picked in upstream order without conflicts or manual
edits, numbered after the package's own 0001-0022. After them `ubus.c` is identical to upstream
93b05e0.

| Patch | Upstream change |
|---|---|
| 0023 | client: verify chunk data is followed by CRLF |
| 0024 | client: reject empty chunk-size lines |
| 0025 | client: strict chunk-size parsing |
| 0026 | client: `parse_chunksize` return type |
| 0027 | client: reject invalid header names |
| 0028 | http: use the chartypes table consistently |
| 0029 | http: consolidate character classification |
| 0030 | client: parse and discard chunked trailers |
| 0031 | ubus: reject list requests with non-string params |
| 0032 | client: keep request parsing inside the bytes received |
| 0033 | client: release the script slot when the peer closes |
| 0034 | ubus: keep the list response encoding within bounds |

0024-0030 are prerequisites of 0032 and 0033. Upstream 8791d39 (per-source script slot limit) is
not carried: it adds a limit and an option, fixes none of the above, and conflicts with 24.10.

## Build

In an OpenWrt 24.10.8 SDK: replace `feeds/base/package/network/services/uhttpd` with the
openwrt-24.10 branch version at 2d037a0d657e, copy `*.patch` here into its `patches/`, apply
`Makefile-xgs.diff` (`PKG_RELEASE:=6+xgs1`), `./scripts/feeds install uhttpd; make defconfig;
make package/uhttpd/compile`. Dependencies and file lists are those of the official r6.

## Installation

The image build installs both packages from its local source and checks the version;
`target/overlay/etc/uci-defaults/95-opkg-hold` holds every `+xgs<N>` package at first boot. When the
official 24.10 feed ships 93b05e0, b0aaa81 and 8e0d492 (r7 sorts above r6+xgs1), check and return to
the official packages.

Licence: ISC (upstream uhttpd); the patches are upstream commits under the same licence.
