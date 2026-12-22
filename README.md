# cn9131-wrt

OpenWrt 24.10.8 for the Sophos XGS 136 and XGS 138 security appliances. A single
image supports both models.

## Hardware

| Component | Description |
|---|---|
| Host | x86-64, runs OpenWrt with a 6.6.116 kernel |
| Network processor | Marvell CN9131, runs the vendor Linux 4.14 and the USFP fast path |
| Switch | Marvell 88E6193X, connected to the CN9131 |

## Features

- All front ports are available as standard OpenWrt network devices and can be
  assigned to any bridge, VLAN or WAN interface through LuCI or UCI.
- Routing and NAT offload to the NPU for Ethernet, PPPoE, IPIP6, DS-Lite and
  MAP-E WAN interfaces.
- IPsec ESP crypto offload.
- Hardware bridging and VLAN filtering in the switch ASIC.
- Configuration through the standard OpenWrt files. Connection tracking,
  nftables and tunnel devices remain native Linux.

## Status

Source code only; binary images are not provided. An image contains proprietary
vendor files which have to be extracted from the target device before building.
See [docs/vendor-files.md](docs/vendor-files.md).

Supported vendor firmware: SFOS 22.0.2 MR-2 build 546 (x86 and NPU).

## Documentation

| Document | Content |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Hardware, software components, boot process, NPU firmware, image layout |
| [docs/port-model.md](docs/port-model.md) | Port mapping, board definitions, differences between models |
| [docs/acceleration.md](docs/acceleration.md) | Hardware offload |
| [docs/vendor-files.md](docs/vendor-files.md) | Required vendor files and their extraction |
| [docs/building.md](docs/building.md) | Build instructions |

Component documentation is located in the README of each directory under `src/`,
`kmod/`, `package/` and `patches/`.

## Source tree

```
src/            user space programs: npud, switchd, switch/ (ASIC library, NPU management link),
                offload/ (agent.so), platform/ (board tables, LuCI views, rpcd), usfp-patches/
kmod/           npu.ko and its subsystems; vendor GPL drivers rebuilt with patches; nft_fullcone, nft_portset
patches/        kernel/ (6.6.116 series and config), base-files/, sfos_hooks/
package/        OpenWrt packages; patched/ = patches to upstream OpenWrt packages
target/         overlay/ (root file system additions), initrd/
scripts/build/  kernel and module builds, feed downloads, image assembly
docs/           design and build documentation
```

## NPU components

The NPU runs the vendor Linux system and the vendor fast-path program `usfp`.
Vendor binaries are not modified on disk. The following components are added to
the NPU root file system during the image build and installed by `sysupgrade`:

| Component | Source | Description |
|---|---|---|
| `agent.so` | `src/offload`, `src/usfp-patches` | Preloaded into `usfp`. Provides the offload tables controlled by the host and applies in-memory fixes to `usfp` |
| `npucmdd` | `src/switch/ml2` | Management link server |
| `umsd-tcam.so` | `src/switch/src` | Preloaded into the vendor switch daemon. Arbitrates access to the switch TCAM |
| `mv_pcinet_trgt.ko`, `usfp_fix.ko` | `kmod/` | Kernel modules |

## Licences

| Part | Licence |
|---|---|
| kernel patches, `kmod/`, x86 programs (`src/npud`, `src/switchd`, `src/switch`, `src/platform`), build scripts | GPL-2.0-only |
| NPU-side code: `src/offload`, `src/usfp-patches`, the NPU parts of `src/switch/ml2` | MIT |
| LuCI views (`package/luci-app-passthrough`, the `www/` files of `src/platform`) | Apache-2.0 |
| `package/pbr`, `package/luci-app-pbr` (derived from upstream pbr 1.1.6) | AGPL-3.0-or-later |
| `package/patched/*` | the licence of the upstream package (GPL-2.0, ISC, Apache-2.0) |
| rebuilt vendor drivers in `kmod/mv_*`, `kmod/usfp_firewall` | GPL-2.0, as their source |

Licence texts are in [LICENSES/](LICENSES). Files with an SPDX header follow
that header.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Disclaimer

Sophos and XGS are trademarks of their respective owner. This project is not
affiliated with or endorsed by Sophos.
