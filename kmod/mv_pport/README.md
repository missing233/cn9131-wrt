# mv_pport.ko

The vendor's pport driver: one netdev per front port (`PortN`), requests to the NPU go through
the NetAgent mailbox of `mv_nwa_host`. Rebuilt from the vendor's published GPL source with additional
patches.

## Base and build

- Source: `npu/sources/pport.tar.bz2` from the vendor's SFOS 22.0.0 OSS release, plus the
  vendor's ten pport patches (`sdk-ext-sophos/patches/custom/common/pport/`).
- `../oss-expand.sh <dl> <dst>` unpacks `pport`, `pcie_ep_armada` and `netagent` from `<dl>`,
  applies the vendor series, then the patches in `kmod/`. The same unpacked tree provides the headers for
  `mv_giu_drv`, `mv_nwa_host` and `usfp_firewall`.
- `bash scripts/build/kbuild.sh oss` builds it with this directory's `Kbuild` against the prepared
  kernel tree. The image build replaces the vendor binary; the vendor binary is not distributed.

With only the vendor patches applied the module matches the vendor binary in exported and
imported symbols, data section sizes and `struct module` layout, so vendor modules linked against
it (`mv_armada_drv`) are unaffected.

## Patches

| Patch | Change |
|---|---|
| 0100 | `ndo_get_iflink` returns the port itself and `get_link_net` is removed. Display only; the data path still uses `real_dev`. |
| 0101 | Requests netifd triggers no longer block on the NPU mailbox: unchanged link settings and pause parameters return at once; `ndo_open`, `ndo_stop`, `set_link_ksettings`, `set_pauseparam` and RX-mode sync run on the driver's ordered workqueue. Fixes the copy direction of the cached advertising mask in `get_link_ksettings`. Any remaining synchronous NPU request must call `pport_state_sync()` first. |
| 0102 | Switch-chip ports get `mtu + VLAN_HLEN` as the hardware MTU, so the chip's frame-size mode admits a full-size frame with an 802.1ad outer tag (QinQ). The netdev MTU is unchanged. |
| 0103 | A forced speed with an unknown duplex (link down) is taken as full duplex instead of `-EINVAL`, so netifd and `ethtool -s ... autoneg off` reach the NPU. |

Licence: vendor source GPL-2.0; patches GPL-2.0-only.
