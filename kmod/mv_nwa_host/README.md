# mv_nwa_host.ko

The vendor's NetAgent host driver: the mailbox `mv_pport` uses for port requests to the NPU, and
the 1 s port-information poll that supplies link state, speed and counters. Rebuilt from the
vendor's published GPL source with additional patches.

## Base and build

- Source: `npu/sources/netagent.tar.bz2` (`module-host`) from the vendor's SFOS 22.0.0 OSS
  release; headers from the patched `pport` and `pcie_ep_armada/include` trees. The vendor has no
  patches for netagent.
- `../oss-expand.sh` unpacks it and applies `mv_nwa_host/*.patch` in order.
- `bash scripts/build/kbuild.sh oss`. The image build replaces the vendor binary; the vendor binary
  is not shipped. It can only be replaced with a reboot.

## Equivalence with the vendor binary

0001 restores three differences between the OSS source and the vendor binary (found in the
binary): `state_set` takes an `int`, the wait for the previous reply to clear is 1000 ms, the
status attribute uses `snprintf(PAGE_SIZE-1)`. With only 0001: same function set, imported
symbols, section sizes, strings and `this_module`; per-function call targets and constants differ
only by compiler output. `nwa_dev_port` stride 0x218 matches. `depends` is
`mv_pport,mv_armada_drv` (the vendor binary was linked against another platform's symbols and
records `octeon_drv`; the symbols resolve the same way on this board).

## Patches

| Patch | Change |
|---|---|
| 0001 | Match the vendor binary (see above). |
| 0100 | ethtool reads (`get_link_ksettings`, link-partner advertising, `get_pauseparam`, `ethtool -S`) are served from a per-port cache instead of a synchronous mailbox round trip under RTNL, which held RTNL for up to seconds and delayed STP port-state changes. The cache is refreshed in the driver's workqueue, without RTNL, on link up, speed change or after any set, before the new link state is published, so carrier and speed never disagree. Sets stay synchronous. Mailbox timeouts are unchanged: commands carry no sequence number, so a shorter timeout would mismatch late replies. |
| 0102 | Bond members are polled for link state every 100 ms (single-port STATE query) and carrier is dropped here directly on link loss, bypassing the vendor's 1 s poll plus the 500 ms pport link work. Each port has one link source: for members only the 100 ms query writes the state. A failed read keeps the previous state. Ports that are not bond members are unchanged. |

Licence: vendor source GPL-2.0; patches GPL-2.0-only.
