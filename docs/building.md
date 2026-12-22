# Building

This document describes how to build an image. The build consists of four stages.
Each stage creates a directory used by the final stage,
`scripts/build/build-image.sh`. Vendor files are not downloaded and have to be
extracted from the device first, see [vendor-files.md](vendor-files.md).

| Stage | Produces | Where it runs |
|---|---|---|
| 1. Kernel and modules | `KERNEL_DIR` | Linux x86_64, gcc 14 |
| 2. NPU-side parts | `NPU_DIR`, `KERNEL_DIR/kmods-oss-npu` | Linux or macOS with LLVM clang + ld.lld |
| 3. Packages | `PKG_DIR` | OpenWrt 24.10.8 SDK (x86/64) |
| 4. Image | `.img`, `.img.gz` | Linux x86_64, as root (loop mounts) |

In addition, the following downloads are required: the OpenWrt 24.10.8 x86/64
ImageBuilder (`IMAGEBUILDER`) and the official packages the image adds to it (`DL_DIR`).

## Versions

The following versions are required:

- OpenWrt 24.10.8, x86/64 target, ImageBuilder and SDK of that release.
- Kernel 6.6.116 from the vendor GPL source `linux-6.6.116-sfos.tar.gz`
  (`Firewall/linux/` of the SFOS 22.0.2 MR-2 build 546 OSS image).
- Vendor OSS sources of the same release for the NPU host drivers
  (`kmod/*/README.md` names each archive).
- Vendor bundle of SFOS 22.0.2.546.

The official feeds of a release keep moving (LuCI in particular). The patched
LuCI packages in `package/patched/` are rebased on one LuCI version, named in
their README; when the feed has moved past it, rebase them before building, or
build against the matching feed snapshot.

## 1. Kernel and modules

```sh
SRC_TGZ=/path/to/linux-6.6.116-sfos.tar.gz VENDOR_MODS=/path/to/bundle/root/lib/modules/6.6.116 \
  bash scripts/build/kbuild.sh all       # module tree, npu.ko, nft_fullcone, nft_portset, rebuilt vendor modules
bash scripts/build/kbuild.sh oss         # mv_pport, mv_giu_drv, mv_nwa_host, mv_pcinet_drv, usfp_firewall
bash scripts/build/kbuild.sh kernel      # bzImage + nf_conntrack/esp offload from the same tree
bash scripts/build/kbuild.sh ipv6sub     # ipv6.ko with IPV6_SUBTREES, vendor ABI
```

Run them as root in a Debian 13 (trixie) system or chroot: the vendor kernel was
built with its gcc 14.2.0, and a different compiler changes the configuration.
The header of `kbuild.sh` lists every variable; besides `SRC_TGZ` and
`VENDOR_MODS` the steps need, under `$KB/dl/` (default `./kbuild/dl`):
`nat46-2022.09.19~4c5beee2.tar.zst`, `nft-fullcone-07d93b6.tar.gz`
(`kmod/nft_fullcone/README.md`), `sfos-npu/` and `usfp-2202/` (`kmod/*/README.md`).

Outputs and where `build-image.sh` expects them:

```
KERNEL_DIR/
  bzImage           $KB/out-kernel/bzImage-<KNAME>
  kmods/            the other *.ko of $KB/out (LED triggers, nf_conncount, xt_*)
                    and config-6.6.116-xgs.txt
  kmods-npu/        npu.ko from $KB/out
  kmods-oss/        mv_pport.ko mv_giu_drv.ko mv_nwa_host.ko mv_pcinet_drv.ko usfp_firewall.ko from $KB/out;
                    nf_conntrack.ko esp4_offload.ko esp6_offload.ko: $KB/out-kernel/*-<KNAME>.ko,
                    without the suffix
  kmods-oss-npu/    mv_pcinet_trgt.ko usfp_fix.ko                     (stage 2)
  kmods-upstream/   $KB/out-vendor as it is (paths of the module tree)
  kmods-ipv6sub/    ipv6-sub-dsa.ko from $KB/out
  kmods-opkg/       $KB/out-opkg (.ko files, nft_fullcone and nft_portset among them;
                    build-image.sh packs them with pkg/kmods.spec)
```

`scripts/build/kmodall.sh` builds the separate full `kmod-*` feed (every
official 24.10.8 kmod that builds without changing the vendor kernel). The
image does not need it.

## 2. NPU-side parts

The NPU runs the vendor arm64 Linux 4.14 and glibc 2.27. Three user-space
pieces and two modules are built for it:

| Output | Source | Build |
|---|---|---|
| `agent.so` | `src/offload` | `src/offload/build.sh` (clang, `-nostdlib`, no libc dependency) |
| `npucmdd` | `src/switch/ml2` | `src/switch/ml2/build-arm64.sh` (needs a glibc 2.27 aarch64 sysroot) |
| `umsd-tcam.so` | `src/switch/ml2` | same script |
| `mv_pcinet_trgt.ko`, `usfp_fix.ko` | `kmod/mv_pcinet`, `kmod/usfp_fix` | `scripts/build/kbuild-npu.sh prepare; kbuild-npu.sh oss` |

`agent.so` checks the build of the `usfp` it is loaded into and does nothing
in any other; see [src/offload/README.md](../src/offload/README.md) and
[src/usfp-patches/README.md](../src/usfp-patches/README.md).

Use LLVM clang, `ld.lld` and `llvm-nm` (on macOS the Homebrew `llvm`
package, first in `PATH`; Apple's `/usr/bin/clang` does not work). Inputs from the
device:

- `build-arm64.sh`: `SYSROOT=<aarch64-linux-gnu sysroot>` and
  `NPU_LIBDIR=<dir with the NPU's libc-2.27.so, libdl-2.27.so, libpthread-2.27.so>`.
- `kbuild-npu.sh`: `VENDOR_DIR` as listed in its header; set `NPU_WORK` and
  `OUT` to keep the work tree out of `/tmp`.

Put `agent.so`, `npucmdd` and `umsd-tcam.so` in `NPU_DIR`.

## 3. Packages

Build instructions for each package are located in its README:

- `package/npud`, `package/switchd`, `package/npucmd`, `package/pbr`:
  OpenWrt package Makefiles. Symlink the directory into the SDK's `package/`
  (a copy does not work: the Makefiles find their sources in `src/` of this
  repository relative to their own location) and run
  `make package/<name>/compile`. The released npud is built with
  `NPUD_SQM_TIERS="plain vlan pppoe tunnel bond diffserv"`; without it every
  NPU shaping tier is off.
- `package/patched/<name>`: patches and a `Makefile-xgs.diff` for an upstream
  OpenWrt package. They are applied to the SDK's copy of that package, which
  is then built as usual; the result is versioned `<upstream>+xgsN`.
- `package/luci-app-passthrough`, `package/luci-app-pbr`: `mkpkg.py <outdir>`
  packs the files into an ipk with no compilation.

The SDK's default configuration selects every installed package
(`CONFIG_ALL`, `CONFIG_ALL_KMODS`, `CONFIG_ALL_NONSHARED`). Install only the
packages built here with `./scripts/feeds install <name>` (not `-a`), or turn
those options off, or the SDK builds the whole kmod set and linux-firmware.

Collect every resulting `.ipk` in `PKG_DIR`, one file per package.

## 4. Official packages

```sh
IB=/path/to/imagebuilder W=/path/to/work sh scripts/build/dl-feed.sh acpid acpid
IB=... W=... sh scripts/build/dl-feed.sh luci-i18n luci-i18n-base-zh-cn luci-i18n-base-ja ...
```

The header of `dl-feed.sh` lists the sets the image uses (`acpid`,
`luci-i18n`, `pbr`, `ttyd`, `upnp-nft`, `wireguard`; `mwan3` and, with
`dl-ipsec.sh`, `ipsec` when enabled). Indexes are verified with the
ImageBuilder's signing keys and every package against the index. `DL_DIR` is
`$W/dl`.

## 5. Image

```sh
IMAGEBUILDER=/path/to/openwrt-imagebuilder-24.10.8-x86-64.Linux-x86_64 \
VENDOR_DIR=/path/to/bundle KERNEL_DIR=... PKG_DIR=... NPU_DIR=... DL_DIR=... \
OUT=./out VERSION=1.0.9 sh scripts/build/build-image.sh
```

Host requirements: root (loop mount of the boot partition), `python3`,
`gcc` with static libc (`runlimit`), `depmod`, `patch`, `file`, GNU `tar`
with zstd, and what the ImageBuilder itself checks for (GNU `awk`, `unzip`,
`perl`, ...). The ImageBuilder supplies `opkg`, `usign` and `mksquashfs4`.

The script stops at the first check that fails and names it: a vendor file
with an unexpected hash, a package missing from `PKG_DIR` or installed at a
different version, an unwanted firewall component, a kmod package that does
not belong to this kernel. A failed check indicates an unsupported input. The checks
must not be modified.

Products in `OUT`:

- `xgs13x-owrt2410-sfos22-6.6.116-sqfs.img`: write it with `dd` to the x86
  disk for a first installation.
- `xgs13x-owrt2410-sfos22-6.6.116-sqfs.img.gz`: the `sysupgrade` file.

Optional parts of the package set are switched with environment variables
(header of `build-image.sh`): `TTYD`, `UPNP`, `WIREGUARD`, `I18N_OFFICIAL`
(default on), `MWAN3`, `IPSEC`, `SQM` (default off), `NPU_FW=0` builds an
image without the NPU firmware package.

The image contains vendor files and must not be redistributed.
