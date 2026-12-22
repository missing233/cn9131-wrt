# Vendor files

This document lists the vendor files required to build an image and describes how
to extract them. The files are proprietary and not part of this repository: kernel
modules of the fast-path chain, x86 platform programs, the NPU operating system
and its boot files, and the key the x86 uses to log in to the NPU. The repository
contains only project code, patches against GPL sources, build scripts,
and SHA-256 values that identify the supported vendor files.

The files are copied from the device into a *vendor bundle* directory, which is
passed to `scripts/build/build-image.sh`. Extraction only copies files from a
running system. Nothing is decrypted,
no signature, licence or protection check is bypassed, and no vendor file is
modified on disk: the vendor `usfp` and `usfp_rh.ko` binaries go into the
image unchanged, and the project's corrections are applied in memory at load
time, gated on the original's hash.

An image built from a bundle contains vendor files. Neither the bundle nor the
image may be redistributed.

## Supported vendor version

Only one vendor release is supported: SFOS 22.0.2 MR-2, build 546, on
both the x86 and the NPU (`/etc/sfversion` on the NPU reads `22.0.2.546`). The
x86 kernel is 6.6.116; the NPU kernel is 4.14.207 with modules in
`/usr/lib/modules/4.14.207-10.22.03`. The build refuses files whose hashes do
not match the values recorded in the build scripts, and `agent.so` refuses to
start in any `usfp` other than the build it was made for.

Update the device to this release with the vendor update mechanism before
extracting the files. The update also installs the matching NPU root.

## Required files

### x86 kernel modules (vendor module tree)

The kernel is built from the vendor's published GPL source for 6.6.116
(`patches/kernel`), so modules built by the vendor for that kernel load
unchanged. The build starts from the vendor module tree
`/lib/modules/6.6.116` and:

- keeps as vendor binaries the fast-path chain that has no replacement yet:
  `ust`, `sp2fp`, `sfos_hooks`, `prophandler` and `mv_armada_drv`
  (`sfos_hooks` and `sp2fp` receive small load-time fixes from kernel patches,
  `prophandler` from `npu.ko`; the files stay as shipped);
- replaces, after checking the vendor original's hash, the modules this
  project rebuilds from the vendor GPL source: `mv_pport`, `mv_giu_drv`,
  `mv_nwa_host`, `mv_pcinet_drv`, `usfp_firewall` (`kmod/`), and a set of
  in-tree modules rebuilt from the same kernel tree (`nf_conntrack`,
  `esp4_offload`, `esp6_offload`, `ipv6`, the ipset family, `nf_log_syslog`,
  `ppp_generic` and others);
- drops every other vendor-specific module (firewall features of the vendor
  OS, drivers for other models);
- keeps the remaining in-tree modules, which back the `kmod-*` packages
  regenerated for this kernel.

`/lib/firmware` is copied from the vendor root for device firmware (network
controllers and similar); only compiled firmware files are taken.

### x86 platform programs and glibc runtime

OpenWrt is musl based; the vendor platform programs are glibc programs. They
are installed under `/opt/sophos` with their own glibc runtime;
`/lib/x86_64-linux-gnu` and the glibc loader are symlinks into
`/opt/sophos/lib`.

| File | Used for |
|---|---|
| vendor host startup scripts (`/opt/sophos/bin`) | load the NPU host drivers, wait for the NPU to create its ports, name them `PortN`, set PF queue affinity (called from `sysinit`) |
| `/etc/init.d/sophos` (installed as `/etc/init.d/platform`) | vendor platform init that runs `sysinit` |
| `xgs-ports` | per-port LIF list written into `usfp_firewall` at boot |
| `xgs-platform` | board EEPROM data (NPU assembly part number for board detection) |
| `statusled_I2C`, `xgs-poe` | status LED fallback when `npu.ko` does not drive it; PoE init |
| `ip` (glibc iproute2) | used by the vendor scripts as `/opt/sophos/bin/ip` |
| `xgs-usb-spi-flash` | NPU U-Boot recovery over the board's USB-SPI bridge (`npu-uboot-recover`) |
| `libsbsp.so.1`, `libgpiod.so.2`, `libmnl.so.0`, `libdl.so.2` (64-bit) and the glibc runtime | libraries of the programs above |

### x86 -> NPU key

`/opt/sophos/keys/mvmgt.x86` is the key the vendor x86 uses to log in to the
NPU over the internal management link. The NPU root is kept as the vendor
ships it, so its authorized key matches. The image uses it for maintenance
(`/opt/sophos/bin/xgs-ssh.sh`) and for NPU firmware flashing. The product
control path (npud, switchd) does not use SSH; see
[architecture.md](architecture.md).

### NPU root file system

The NPU runs the vendor root partition. The image carries an NPU firmware
package (`/opt/sophos/npu-fw/rootfs.tar.gz`) that the build makes from the
captured vendor root:

- the vendor root unchanged, except: this project's files in
  `/opt/sophos/agent/` (`agent.so`, `npucmdd` and its start script,
  `umsd-tcam.so`, `usfp_fix.ko`); `mv_pcinet_trgt.ko` replaced by the rebuild
  from GPL source (after checking the original's hash); two vendor start
  scripts edited by exactly the lines that start `npucmdd`, load `usfp_fix.ko`
  and preload `agent.so` / `umsd-tcam.so`; `/etc/sfversion` set to the
  firmware package version;
- the vendor `usfp`, `usfp_rh.ko` and start scripts must be byte-identical to
  the separately extracted originals (`npu/`), so a previously modified NPU
  root is rejected;
- a manifest of every file's SHA-256 is generated; the package content must
  match the version table in the build scripts.

### NPU boot files

One NPU root serves both models: both boot the same NPU kernel `Image`, each
with its own DTB, U-Boot image and U-Boot environment. The captured root's
`/boot` provides `Image`, the XGS136 DTB and U-Boot files; the XGS138 DTB,
U-Boot image and environment are taken from the NPU firmware set the vendor
x86 system carries for its own NPU updates. The firmware package includes the
U-Boot images and default environments of both boards; the flash script picks
the pair by NPU part number and writes U-Boot only when the version string
differs.

### Vendor x86 kernel image

`boot/22_0_2_546` is the vendor's x86 kernel from the vendor `/boot`. The
released images boot the kernel built from source; the vendor image is the
fallback the build uses when no kernel built from source is given, and the
reference the self-built kernel's module ABI must match.

## Bundle layout

```
<bundle>/
  root/                              subset of the vendor x86 root (running SFOS 22.0.2.546)
    lib/modules/6.6.116/             vendor module tree (with modules.dep)
    lib/firmware/                    device firmware
    bin/xgs-ports
    bin/xgs-platform
    bin/xgs-usb-spi-flash
    sbin/ip
    opt/sophos/keys/mvmgt.x86
    lib/..., lib64/..., usr/lib/...  libsbsp.so.1, libgpiod.so.2, libmnl.so.0, libdl.so.2
                                     (64-bit copies; 32-bit files of the same name are ignored)
  boot/
    22_0_2_546                       vendor x86 kernel image
  npu/                               original vendor files from the NPU root
    opt/sophos/usfp/armada/usfp
    opt/sophos/usfp/armada/usfp_rh.ko
    opt/sophos/usfp/armada/usfp_startup_armada.sh
    opt/sophos/usfp/armada/armada_target_setup_usfp.sh
  npu-base/
    rootfs-22.0.2.546.tar            the NPU root partition, numeric owners and modes
    xgsdt2-138/
      cn9131-Sophos-XGS138.dtb
      xgsdt2-138-boot.img
      xgsdt2-138-boot-env.bin
  old-root/
    opt/sophos/                      vendor platform tree: bin/ (host startup and port scripts,
                                     statusled_I2C, xgs-poe, ...), lib/ (glibc runtime incl.
                                     libc.so.6 and ld-linux-x86-64.so.2), keys/
    etc/init.d/sophos                vendor platform init script
```

Notes on `old-root/`:

- The build copies `opt/sophos` and then removes `opt/sophos/etc` (vendor
  sysctl tuning; OpenWrt defaults are used), the IPS slow-path helpers and a
  development-time masquerade script, discards any old `npu-fw/` content, and
  replaces `bin/sysinit` and `bin/xgs-ssh.sh` with the versions in
  `target/overlay`.
- This tree is not hash-checked. Its scripts must be the ones that match the
  board's NPU host drivers; a mismatch shows up at boot as missing `PortN`
  devices (see `/tmp/xgs-host.log`).

## Extraction

Extract the files while the device runs the supported vendor release, before installing
this firmware. The installation overwrites the x86 disk; the NPU's own storage
is only written later by this firmware's flash step.

1. **x86 files.** From the root shell of the vendor system, copy the files listed under `root/` and `boot/`, dereferencing
   symlinks (`cp -L`, or `tar -h`), and the module tree with `modules.dep`
   intact. Copy `/opt/sophos` and `/etc/init.d/sophos` for `old-root/`. Use
   removable storage or a host on the local network as the destination.
2. **NPU root.** From the x86 shell, reach the NPU over the internal
   management link the same way the vendor scripts do, and archive the
   NPU root file system as a tar with numeric owners, staying on the root file
   system (no `/proc`, `/sys`, `/dev`, `/tmp`). Check `etc/sfversion` inside
   the archive reads `22.0.2.546`.
3. **NPU originals.** Copy the four files under
   `/opt/sophos/usfp/armada/` from the NPU into `npu/`. They are also inside
   the tar; the separate copies let the build prove the tar is unmodified and
   restore the vendor start script before applying its own two edits.
4. **XGS138 NPU boot files.** Copy the XGS138 DTB, U-Boot image and U-Boot
   environment from the vendor x86 system's NPU firmware set into
   `npu-base/xgsdt2-138/`.
5. **Verify before building.** The build checks the hashes and fails with the
   name of the first file that does not match. A mismatch indicates a different vendor
   build; do not modify the bundle files.

The bundle must be kept private. It contains vendor programs and the x86 -> NPU
key, which grants access to any NPU using the vendor key.

## After installation

- The NPU keeps the vendor key and root layout, so the vendor OS can still
  manage and reflash the NPU if the unit is returned to it.
- The x86 SSH host keys are generated on the device at first boot; they are not
  part of the bundle or the image.
- `npud status` reports the NPU firmware version found on the NPU and whether
  it matches the image; `sysupgrade` reflashes the NPU when the image carries
  a different version (see [architecture.md](architecture.md), NPU firmware).
