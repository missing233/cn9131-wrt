# map

Upstream: OpenWrt 24.10.8 `map` package (MAP-E, MAP-T, LW4over6), `PKG_RELEASE` 7.
Shipped as `map_7+xgs4`.

## Patches to mapcalc (`src/`)

| Patch | Change |
|---|---|
| 100-mapcalc-offset-psidlen | Reject a rule with offset + PSID length > 16 (RFC 7597 section 5.1). The port-set length is `1 << (16 - offset - psidlen)`; a negative shift is undefined and produces port ranges above 65535 or an empty set while upstream `mapcalc` exits 0. With the patch such a rule is skipped with "Skipping invalid or incomplete rule" and exit code 1, like other invalid rules. Valid input gives byte-identical output. |
| 110-mapcalc-skip-expired-prefix | `match_prefix` skips prefixes and addresses whose `valid` lifetime is <= 0. A DHCPv6 server returns a withdrawn prefix with lifetime 0 and netifd keeps listing it briefly; without this the withdrawn prefix keeps winning the match. Prefixes without a `valid` field are unaffected. |
| 120-mapcalc-dump-attr-array-size | `handle_dump` sizes its attribute table with `DUMP_ATTR_MAX` (upstream typo: a zero-length array that `blobmsg_parse` writes past). |

## Changes to `files/` (`files-xgs.diff`, applied with `patch -p1` in `feeds/base`)

Upstream `map.sh` computes the rule once at setup. When no delegated prefix matches yet, it calls
`proto_block_restart`, which clears autostart; the host dependency on the tunlink interface only
reacts to up/down, not to a prefix arriving or changing. A MAP interface whose tunlink receives
its prefix delegation after coming up therefore stays down until a manual `ifup`, and an
interface that is up keeps the old CE address after a prefix change.

- `map.sh`: rule string and `mapcalc` call are split into `map_rule`/`map_calc`. With no matching
  prefix, after `proto_notify_error` the script starts a waiting protocol task (`sleep`) instead of
  `proto_block_restart`: the interface stays pending with its error, autostart unchanged, and a
  user `ifdown` ends the wait. `/tmp/map-<if>.rules` keeps its format (npud reads it).
- New `/etc/hotplug.d/iface/50-map` (installed by `Makefile-xgs.diff`): on `ifup` of the tunlink,
  or `ifupdate` with changed prefixes or addresses, it recomputes each MAP interface on that tunlink
  with the same functions. An up interface whose result changed is restarted; a pending interface
  with a map error that now has a BMR is brought up; an interface the user took down is left alone.
  Restarts use ubus `network.interface.<if> down/up` and log one syslog line. No polling.

Known window: an update that arrives between `mapcalc` and `proto_notify_error` during setup is
missed until the next tunlink update.

## Build

In an OpenWrt 24.10.8 SDK: `./scripts/feeds install map`; apply `Makefile-xgs.diff`
(`PKG_RELEASE:=7+xgs4`, installs `50-map`) and `files-xgs.diff` in `feeds/base`; create the package's
`patches/` with `1*.patch` (applied `-p1` relative to `src/`); `make package/map/{clean,compile}`.
Dependencies are the official ones.

## Installation

The image build installs it from its local source (`7+xgs4` sorts above `7`) and verifies the
version and the `/usr/sbin/mapcalc` hash; `target/overlay/etc/uci-defaults/95-opkg-hold` holds every
`+xgs<N>` package at first boot. When upstream merges equivalent fixes, drop the patches and
return to the official package.

Licence: GPL-2.0 (upstream map package); patches under the same licence.
