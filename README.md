# cn9131-wrt

OpenWrt 24.10.8 for the Sophos XGS 136 and XGS 138 security appliances. A single
image supports both models.

## Hardware

| | XGS 136 (older revision) | XGS 136 (newer revision) | XGS 138 |
|---|---|---|---|
| CPU | AMD Ryzen Embedded R1606G | AMD Ryzen Embedded R1600 | AMD Ryzen Embedded R1600 |
| Cores / threads | 2 / 4 | 2 / 4 | 2 / 4 |
| Fan controller, sensors | Nuvoton NCT6779D | Nuvoton NCT6797D | Nuvoton NCT6797D |
| Switch ASIC ports | 8 x 1G RJ45, 2 x SFP | 8 x 1G RJ45, 2 x SFP | 4 x 1G RJ45 |
| NPU ports | 2 x 1G RJ45, 2 x 2.5G RJ45 (PoE) | 2 x 1G RJ45, 2 x 2.5G RJ45 (PoE) | 2 x 2.5G RJ45 (PoE), 2 x 10G SFP+ |

Common to all models:

| Component | Description |
|---|---|
| Memory | 8 GB, 2 x 4 GB DDR4-2667 SO-DIMM |
| Storage | 64 GB M.2 2242 SATA SSD |
| Network processor (NPU) | Marvell CN9131, 4 Arm cores, connected to the CPU through PCIe |
| NPU storage | 8 GB eMMC, SPI flash for U-Boot |
| Switch ASIC | Marvell 88E6193X, connected to the CN9131 |
| Ethernet PHY of the NPU RJ45 ports | Marvell AQR412C |
| Serial console | 38400 baud |

The host runs OpenWrt with a 6.6.116 kernel. The NPU runs the vendor Linux 4.14
and the USFP fast path.

## Features

- All front ports are available as standard OpenWrt network devices and can be
  assigned to any bridge, VLAN or WAN interface through LuCI or UCI.
- Routing and NAT offload to the NPU for Ethernet, PPPoE, IPIP6, DS-Lite and
  MAP-E WAN interfaces.
- IPsec ESP crypto offload.
- Hardware bridging and VLAN filtering in the switch ASIC.
- Configuration through the standard OpenWrt files. Connection tracking,
  nftables and tunnel devices remain native Linux.

## Screenshots

![Switch](docs/images/switch.png)

![Status](docs/images/status-network.png)

![TurboACC](docs/images/turboacc.png)

## Performance

TCP throughput measured with iperf3 against a host with a 10 Gbit/s network
adapter. Values are TCP payload; about 9.4 Gbit/s is the limit of a 10 Gbit/s
link with an MTU of 1500.

XGS 138, firmware 1.0.9 series:

| Path | Ports | Throughput |
|---|---|---|
| IPv4 NAT | 10G SFP+ | 9.41 Gbit/s |
| IPv4 NAT, VLAN interface | 10G SFP+ | 9.36 Gbit/s |
| IPv6 routing | 10G SFP+ | 9.28 Gbit/s |
| PPPoE | 10G SFP+ | 9.2 Gbit/s up, 7.3 Gbit/s down (limited by the PPPoE server of the test setup) |
| MAP-E | 10G SFP+ | 9.15 Gbit/s |
| Bridge, F1 to F2 | 10G SFP+ | 9.32 Gbit/s |
| DS-Lite | 2.5G | 2.28 Gbit/s |
| Bridge, same VLAN | 2.5G | 2.35 Gbit/s |
| IPv4 NAT | 1G switch port | 941 Mbit/s |

In the routing tests, at most 0.022 % of the packets were processed by the host.

Small packets, XGS 138, 64-byte frames, 1024 flows:

| Path | Packet rate |
|---|---|
| Routing | 5.1 Mpps |
| IPv4 NAT | 5.1 Mpps |

Effect of the offload, XGS 138, 10G SFP+:

| Path | NPU | Host only |
|---|---|---|
| Bridge | 9.4 Gbit/s | 6.1 Gbit/s |
| MAP-E | 9.15 Gbit/s | 1.6 Gbit/s |

XGS 136, 2.5G ports, development builds before 1.0.9:

| Path | Throughput | Host CPU load |
|---|---|---|
| IPv4 NAT | 2.32–2.36 Gbit/s | below 1 % |
| IPsec AES-128-GCM over PPPoE, one tunnel, one direction | 2.11–2.24 Gbit/s | below 0.3 % |

## Status

Source code only; binary images are not provided. An image contains proprietary
vendor files which have to be extracted from the target device before building.
See [docs/vendor-files.md](docs/vendor-files.md).

Supported vendor firmware: SFOS 22.0.2 MR-2 build 546 (x86 and NPU).

## Building an image

The following is a summary. [docs/building.md](docs/building.md) contains the
complete instructions, including the layout of the input directories.

### Requirements

- An XGS 136 or XGS 138 with SFOS 22.0.2 MR-2 build 546, from which the vendor
  files are extracted
- Debian 13 on x86-64 with gcc 14 and root access
- LLVM (`clang`, `ld.lld`, `llvm-nm`) for the NPU components
- OpenWrt 24.10.8 x86/64 SDK and ImageBuilder
- Vendor GPL source release for SFOS 22.0.2 MR-2 build 546

### Steps

The commands are run from the top directory of the repository. `/work` is an
example path.

1. Extract the vendor files to `/work/bundle` as described in
   [docs/vendor-files.md](docs/vendor-files.md).

2. Build the kernel and the host modules:

   ```sh
   export KB=/work/kbuild
   export SRC_TGZ=/work/linux-6.6.116-sfos.tar.gz
   export VENDOR_MODS=/work/bundle/root/lib/modules/6.6.116
   for step in all oss kernel ipv6sub; do
       bash scripts/build/kbuild.sh "$step" || break
   done
   ```

   Copy the results to `/work/kernel` using the
   [`KERNEL_DIR` layout](docs/building.md#1-kernel-and-modules).

3. Build the NPU components:

   ```sh
   sh src/offload/build.sh
   SYSROOT=/work/sysroot-arm64 NPU_LIBDIR=/work/npu-lib sh src/switch/ml2/build-arm64.sh
   mkdir -p /work/kernel/kmods-oss-npu
   export VENDOR_DIR=/work/npu-src NPU_WORK=/work/npu-build OUT=/work/kernel/kmods-oss-npu
   bash scripts/build/kbuild-npu.sh prepare
   bash scripts/build/kbuild-npu.sh oss
   unset VENDOR_DIR NPU_WORK OUT
   ```

   Copy `agent.so`, `npucmdd-arm64` (as `npucmdd`) and `umsd-tcam.so` to
   `/work/npu`.

4. Build the packages in `package/` with the OpenWrt SDK and collect the `.ipk`
   files in `/work/packages`. See
   [Packages](docs/building.md#3-packages).

5. Download the additional official packages with `scripts/build/dl-feed.sh`. The
   header of the script lists the required sets. See
   [Official packages](docs/building.md#4-official-packages).

6. Assemble the image as root:

   ```sh
   IMAGEBUILDER=/work/openwrt-imagebuilder-24.10.8-x86-64.Linux-x86_64 \
   VENDOR_DIR=/work/bundle KERNEL_DIR=/work/kernel NPU_DIR=/work/npu \
   PKG_DIR=/work/packages DL_DIR=/work/dl OUT=/work/out VERSION=1.0.9 \
   sh scripts/build/build-image.sh
   ```

### Result

| File in `/work/out` | Use |
|---|---|
| `xgs13x-owrt2410-sfos22-6.6.116-sqfs.img` | First installation: write to the x86 disk with `dd` |
| `xgs13x-owrt2410-sfos22-6.6.116-sqfs.img.gz` | Upgrade with `sysupgrade` |

Writing the image erases the x86 disk, including the vendor system and its
licence data. Create a backup of the complete disk first. The first boot after an
installation and each `sysupgrade` also write the NPU firmware; do not
disconnect the power during this process. The serial console uses 38400 baud.

The image contains proprietary vendor files and must not be redistributed.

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
