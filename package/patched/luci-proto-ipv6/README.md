# luci-proto-ipv6

Upstream: OpenWrt 24.10 LuCI `luci-proto-ipv6` 26.342.72844~3e7785d (the package the
ImageBuilder takes from the official feed). Shipped as
`luci-proto-ipv6_26.342.72844~3e7785d+xgs1`.

## Patch

`900-xgs-tunnel-status.patch` adds read methods to the protocol classes for the Status > Overview
upstream boxes (`../luci-mod-status/910`). Form behaviour and the netifd protocol scripts are
unchanged; everything is read from data netifd already publishes.

- `protocol/map.js`
  - `getGatewayAddr()`: configured `peeraddr` (BR for MAP-E/LW4over6, DMR for MAP-T).
  - `getTunnelIP6Addr()`: first IPv6 address (`address/length`) of the dynamic interface
    `<name>_` that `map.sh` creates for the CE address; null when it does not exist (MAP-T, not
    set up yet).
  - `getPortSets()`: the `snat_port` ranges of the SNAT rules `map.sh` hands to the firewall in
    the interface's ubus data, de-duplicated and sorted; empty when PSID length is 0.
  - `ip6prefixlen` accepts 0-64 or 128.
- `protocol/dslite.js`, `protocol/ipip6.js` (both run by `dslite.sh`)
  - `getGatewayAddr()`: configured `peeraddr` (AFTR or peer; may be a host name).
  - `getTunnelIP6Addr(wan6)`: the local address in the order `dslite.sh` picks it: configured
    `ip6addr`, else the first IPv6 address of the tunlink interface, else of the IPv6 upstream.
    A configured address is shown with the prefix length of the matching address on that
    interface (compared after expanding to eight groups), else `/128`.

The status page selects the display by `ifc.getProtocol()`, not by package name. No new UI strings.

## Build

The package is rebuilt from the official ipk, not from source:

    python3 scripts/build/pkg/mkipk.py patch <official ipk> package/patched/luci-proto-ipv6 <out dir>

Only `map.js`, `dslite.js` and `ipip6.js` in `data.tar.gz` are replaced; the patch inserts readable
method blocks into the minified source. Every other member is copied unchanged; the result is
reproducible.

## Installation

The image build installs it from its local source and checks the version and the `map.js` hash;
`target/overlay/etc/uci-defaults/95-opkg-hold` holds every `+xgs<N>` package at first boot. When the
official feed publishes a newer version, the version check fails the build: rerun
`mkipk.py patch` on the new ipk and update the recorded version and hash.

Licence: Apache-2.0 (upstream LuCI); patches under the same licence.
