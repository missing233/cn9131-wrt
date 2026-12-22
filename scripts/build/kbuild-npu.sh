#!/bin/bash
# kbuild-npu.sh: NPU-side modules (Linux 4.14.207-10.22.03, arm64) from the vendor OSS source:
# mv_pcinet_trgt.ko and usfp_fix.ko. Host: macOS with LLVM clang + ld.lld.
#
# Usage:
#   kbuild-npu.sh prepare  unpack the SDK kernel into $NPU_KTREE with kmod/mv_pcinet/npu-4.14.207.config (once)
#   kbuild-npu.sh oss      build and check the modules, write them to $OUT (default ./kmods-oss-npu)
# Environment:
#   VENDOR_DIR  vendor inputs (default ./vendor):
#                 sfos-oss-22.0.0-20261026/npu/sources/    NPU OSS sources
#                 toolchain-arm64-runner/usr/aarch64-linux-gnu/include/elf.h
#                 sfos22-npu-root/usr/lib/modules/...      reference mv_pcinet_trgt.ko
#                 sfos-npu/kernel/xgsdt2-126136/Image      NPU kernel Image
#   NPU_WORK (default /tmp/xgs-npu-pcinet), NPU_KTREE, OUT, LLVM, LLD, VERBOSE=1
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
A=${VENDOR_DIR:-$PWD/vendor}
SRCS=$A/sfos-oss-22.0.0-20261026/npu/sources
WK=${NPU_WORK:-/tmp/xgs-npu-pcinet}
K=${NPU_KTREE:-$WK/linux-4.14.76-SDK10.22.03}
OUT=${OUT:-$PWD/kmods-oss-npu}
L=${LLVM:-/opt/homebrew/opt/llvm/bin}
LLD=${LLD:-$(command -v ld.lld || echo /opt/homebrew/bin/ld.lld)}
VERMAGIC="4.14.207-10.22.03 SMP preempt mod_unload aarch64"
VENDOR_KO=fcf615b50d31b4f41d5b7f8bb5cca50ed11ee1298cabcc63d738b9bb3a18cd53   # 22.0.2.546 extra/mv_pcinet_trgt.ko

mkdir -p "$WK"
# clang needs the integrated assembler (the 4.14 Makefile adds -no-integrated-as)
cat > "$WK/kcc" <<EOF
#!/bin/bash
a=(); for x in "\$@"; do case "\$x" in -no-integrated-as|-fno-integrated-as) ;; *) a+=("\$x") ;; esac; done
exec $L/clang --target=aarch64-linux-gnu -fintegrated-as -Wno-unknown-warning-option -Wno-error "\${a[@]}"
EOF
chmod +x "$WK/kcc"
# VERBOSE=1 adds -DXGS_VERBOSE
XGS_KCFLAGS=$([ "${VERBOSE:-0}" = 1 ] && echo -DXGS_VERBOSE || true)
KMAKE=(make -C "$K" ARCH=arm64 HOSTCC=clang CC="$WK/kcc" LD="$LLD" AR="$L/llvm-ar" NM="$L/llvm-nm" OBJCOPY="$L/llvm-objcopy")

prepare() {
  local h=$WK/hostinc
  rm -rf "$K"; tar xjf "$SRCS/marvell-base-sdk-sources/linux/sources-linux-4.14.76-SDK10.22.03.tar.bz2" -C "$(dirname "$K")"
  cp "$here/../../kmod/mv_pcinet/npu-4.14.207.config" "$K/.config"
  # host modpost: elf.h from an arm64 Debian sysroot (macOS has none)
  mkdir -p "$h"; cp "$A/toolchain-arm64-runner/usr/aarch64-linux-gnu/include/elf.h" "$h/"; : > "$h/features.h"
  "${KMAKE[@]}" silentoldconfig < /dev/null > "$WK/prepare.log" 2>&1
  # -k: vdso fails with the clang assembler; modules do not need it
  "${KMAKE[@]}" -k HOSTCFLAGS="-I$h" prepare scripts >> "$WK/prepare.log" 2>&1 || true
  [ "$(sed -n 's/.*"\(.*\)"/\1/p' "$K/include/generated/utsrelease.h")" = 4.14.207-10.22.03 ] || { echo "utsrelease mismatch"; exit 1; }
  [ -s "$K/include/generated/asm-offsets.h" ] && [ -x "$K/scripts/mod/modpost" ] || { echo "kernel tree prepare failed, see $WK/prepare.log"; exit 1; }
  echo "npu ktree ready: $K"
}

build() {
  local w=$WK/src o=$WK/oss ko und
  rm -rf "$o"; mkdir -p "$o/patches"
  ln -s "$SRCS/pcie_ep_armada.tar.bz2" "$SRCS/pport.tar.bz2" "$SRCS/netagent.tar.bz2" "$o/"
  ln -s "$SRCS/sdk-ext-sophos/patches/custom/common/pcie_ep_armada" "$SRCS/sdk-ext-sophos/patches/custom/common/pport" "$o/patches/"
  bash "$here/../../kmod/oss-expand.sh" "$o" "$w"
  # mv_armada_ep / mv_facility_trgt_dma built only for modpost depends
  "${KMAKE[@]}" M="$w/pcie_ep_armada" KCFLAGS="-ffile-prefix-map=$w/= $XGS_KCFLAGS" MODULE_TOPDIR="$w/pcie_ep_armada" MV_PCIE_EP_TARGET=m modules > "$WK/build.log" 2>&1 \
    || { tail -40 "$WK/build.log"; echo "mv_pcinet_trgt.ko build failed"; exit 1; }
  # warnings count in the shipped pcinet sources only
  ! grep -E "src/pcinet[a-z_]*\.[ch]:.*warning:|WARNING:.*mv_pcinet_trgt" "$WK/build.log" || { echo "mv_pcinet_trgt.ko has warnings"; exit 1; }
  ko=$OUT/mv_pcinet_trgt.ko
  "$L/llvm-objcopy" --strip-debug "$w/pcie_ep_armada/mv_pcinet_trgt.ko" "$ko"
  "$L/llvm-objcopy" -O binary --only-section=.modinfo "$ko" "$WK/modinfo"
  modinfo() { tr '\0' '\n' < "$WK/modinfo" | sed -n "s/^$1=//p"; }
  [ "$(modinfo vermagic)" = "$VERMAGIC" ] || { echo "vermagic mismatch: $(modinfo vermagic)"; exit 1; }
  [ "$(modinfo depends)" = mv_armada_ep ] || { echo "depends mismatch"; exit 1; }
  [[ "$("$L/llvm-readelf" -S "$ko")" =~ this_module\ +PROGBITS\ +[0-9a-f]+\ +[0-9a-f]+\ +000300\  ]] || { echo "struct module size is not 0x300"; exit 1; }
  # no FP/SIMD registers in kernel code
  ! "$L/llvm-objdump" -d --no-show-raw-insn "$ko" | grep -E "[[:space:]](v|q|d|s|b|h)[0-9]+[,.[:space:]]|[[:space:]]fpcr|[[:space:]]fpsr" || { echo "FP/SIMD registers used"; exit 1; }
  # new undefined symbols must be exported by the NPU Image
  v=$A/sfos22-npu-root/usr/lib/modules/4.14.207-10.22.03.ARMADA/extra/mv_pcinet_trgt.ko
  [ "$(shasum -a 256 "$v" | cut -c1-64)" = $VENDOR_KO ] || { echo "vendor reference file hash mismatch: $v"; exit 1; }
  und=$("$L/llvm-nm" -u "$ko" | awk '{print $2}' | sort)
  "$L/llvm-nm" -u "$v" | awk '{print $2}' | sort > "$WK/und.vendor"
  echo "$und" > "$WK/und.new"
  for s in $(comm -23 "$WK/und.new" "$WK/und.vendor"); do grep -qx "$s" "$WK/ksyms" || { echo "NPU kernel does not export $s"; exit 1; }; done
  echo "und +[$(comm -23 "$WK/und.new" "$WK/und.vendor" | tr '\n' ' ')] -[$(comm -13 "$WK/und.new" "$WK/und.vendor" | tr '\n' ' ')]"
  echo "mv_pcinet_trgt.ko: $(shasum -a 256 "$ko" | cut -c1-16)  srcversion=$(modinfo srcversion)  und=$(echo "$und" | wc -l | tr -d ' ')"
}

# usfp_fix.ko (kmod/usfp_fix): load-time code fix of usfp_rh; loaded before usfp_rh
build_fix() {
  local w=$WK/usfp_fix ko=$OUT/usfp_fix.ko s
  rm -rf "$w"; cp -R "$here/../../kmod/usfp_fix" "$w"
  "${KMAKE[@]}" M="$w" KCFLAGS="-ffile-prefix-map=$w/= $XGS_KCFLAGS" modules > "$WK/build-fix.log" 2>&1 || { tail -40 "$WK/build-fix.log"; echo "usfp_fix.ko build failed"; exit 1; }
  ! grep -E "usfp_fix\.[ch]:.*warning:|WARNING:.*usfp_fix" "$WK/build-fix.log" || { echo "usfp_fix.ko has warnings"; exit 1; }
  "$L/llvm-objcopy" --strip-debug "$w/usfp_fix.ko" "$ko"
  "$L/llvm-objcopy" -O binary --only-section=.modinfo "$ko" "$WK/modinfo-fix"
  [ "$(tr '\0' '\n' < "$WK/modinfo-fix" | sed -n 's/^vermagic=//p')" = "$VERMAGIC" ] || { echo "usfp_fix.ko vermagic mismatch"; exit 1; }
  [[ "$("$L/llvm-readelf" -S "$ko")" =~ this_module\ +PROGBITS\ +[0-9a-f]+\ +[0-9a-f]+\ +000300\  ]] || { echo "usfp_fix.ko struct module size is not 0x300"; exit 1; }
  ! "$L/llvm-objdump" -d --no-show-raw-insn "$ko" | grep -E "[[:space:]](v|q|d|s|b|h)[0-9]+[,.[:space:]]|[[:space:]]fpcr|[[:space:]]fpsr" || { echo "usfp_fix.ko uses FP/SIMD registers"; exit 1; }
  for s in $("$L/llvm-nm" -u "$ko" | awk '{print $2}'); do grep -qx "$s" "$WK/ksyms" || { echo "NPU kernel does not export $s"; exit 1; }; done
  echo "usfp_fix.ko: $(shasum -a 256 "$ko" | cut -c1-16)"
}

# exported symbol names of the NPU Image (uncompressed)
ksyms() {
  strings -n 2 "$A/sfos-npu/kernel/xgsdt2-126136/Image" | sort -u > "$WK/ksyms"
}

case "${1:-oss}" in
  prepare) prepare ;;
  oss) ksyms; build; build_fix; ( cd "$OUT" && shasum -a 256 mv_pcinet_trgt.ko usfp_fix.ko > SHA256SUMS ) ;;
esac
