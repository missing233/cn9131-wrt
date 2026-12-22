# luci-mod-status

Upstream: OpenWrt 24.10 LuCI `luci-mod-status` 26.342.72844~3e7785d (the package the
ImageBuilder takes from the official feed). Shipped as
`luci-mod-status_26.342.72844~3e7785d+xgs4`.

## Patches

| Patch | File | Change |
|---|---|---|
| 900-xgs-router-ports | `view/status/include/29_ports.js` | Status > Overview port list. The official code reads only the lan/wan ports of `/etc/board.json`, so only the factory LAN port appears. The patch asks ubus `platform paths` (the same call as the switch page) and lists the front ports that are bridge members or used by a netifd interface (bond members and parents of `PortN.VID` included; hardware-only and unassigned ports are not), in front-panel order. Interface and zone badges still come from the official `port_map`. If the call fails, the official logic is used. |
| 910-xgs-tunnel-status | `view/status/include/30_network.js` | IPv4 upstream boxes for `map`, `dslite` and `ipip6` show IPv4 address(es), the tunnel's local IPv6 address and the gateway (BR/AFTR/peer); `map` also shows the number of usable ports and a dialog listing the port sets (standard LuCI table classes, no fixed colours). Data comes from `luci-proto-ipv6` 900. Rows without a value are omitted. Other protocols render as upstream, except that an empty device does not throw (upstream throws and hides the whole Network section). |
| 920-xgs-policy-upstreams | `view/status/include/30_network.js` | After the IPv4 upstream boxes, one more box (same layout and title) for each interface in a masquerading zone that is up with an IPv4 address but has no default route, for example a PPPoE WAN used only by policy routing. Without a default route the gateway is the point-to-point peer. |

No new UI strings: all labels use msgids the official base translations already have.
`board.json` and `config_generate` are not changed.

## Build

The package is rebuilt from the official ipk, not from source:

    python3 scripts/build/pkg/mkipk.py patch <official ipk> package/patched/luci-mod-status <out dir> --suffix +xgs4

Only `29_ports.js` and `30_network.js` in `data.tar.gz` are replaced; every other member is copied
unchanged. The result is reproducible. Increase the suffix when the patch set changes.

## Installation

The image build installs it from its local source and checks the version;
`target/overlay/etc/uci-defaults/95-opkg-hold` holds every `+xgs<N>` package at first boot, and the
component check verifies the hash of `29_ports.js` at boot. When the official feed publishes a
newer version, the version check fails the build: rerun `mkipk.py patch` on the new ipk (redo the
patches if they no longer apply) and update the recorded version and hashes.

Licence: Apache-2.0 (upstream LuCI); patches under the same licence.
