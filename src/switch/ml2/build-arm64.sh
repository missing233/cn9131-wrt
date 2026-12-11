#!/bin/sh
set -eu
cd "$(dirname "$0")"
# Cross build for the NPU (aarch64, glibc 2.27) with clang and ld.lld.
#   SYSROOT     aarch64-linux-gnu sysroot (headers) to compile against
#   NPU_LIBDIR  directory with the NPU's libc-2.27.so, libdl-2.27.so and libpthread-2.27.so to link against
#   CLANG, LD   compiler and linker (default clang, ld.lld)
task_sysroot=${SYSROOT:?aarch64 glibc 2.27 sysroot}
task_lib=${NPU_LIBDIR:?directory with the NPU glibc 2.27 libraries}
CC=${CLANG:-clang}
LD=${LD:-ld.lld}
OUT=build
DIAG=
if [ "${XGS_U1_DIAGNOSTIC:-0}" = 1 ]; then OUT=build/diag; DIAG=-DXGS_U1_DIAGNOSTIC; fi
mkdir -p "$OUT"
for f in npucmdd hardware jobs agent ml2io ml2proto typed crypto npuns arm64_compat; do
 "$CC" --target=aarch64-linux-gnu --sysroot="$task_sysroot" $DIAG -O2 -g -std=gnu11 -Wall -Wextra -Werror -fno-stack-protector -c "$f.c" -o "$OUT/$f.o"
done
"$CC" --target=aarch64-linux-gnu -c arm64_start.S -o "$OUT"/arm64_start.o
"$LD" -s -o "$OUT"/npucmdd-arm64 -e _start --dynamic-linker /lib/ld-linux-aarch64.so.1 \
 "$OUT"/arm64_start.o "$OUT"/npucmdd.o "$OUT"/hardware.o "$OUT"/jobs.o "$OUT"/agent.o "$OUT"/typed.o "$OUT"/ml2io.o "$OUT"/ml2proto.o "$OUT"/crypto.o "$OUT"/npuns.o "$OUT"/arm64_compat.o \
 "$task_lib/libc-2.27.so" "$task_lib/libdl-2.27.so" "$task_lib/libpthread-2.27.so"
shasum -a 256 "$OUT"/npucmdd-arm64
# umsd-tcam.so: LD_PRELOAD of the vendor UMSD_NPU (../src/umsd_tcam_shim.c); only glibc 2.27 symbols
"$CC" --target=aarch64-linux-gnu --sysroot="$task_sysroot" -O2 -fPIC -std=gnu11 -Wall -Wextra -Werror -fno-stack-protector -c ../src/umsd_tcam_shim.c -o "$OUT"/umsd_tcam_shim.o
"$LD" -shared -s -z lazy -soname umsd-tcam.so "$OUT"/umsd_tcam_shim.o "$task_lib/libc-2.27.so" "$task_lib/libdl-2.27.so" -o "$OUT"/umsd-tcam.so
shasum -a 256 "$OUT"/umsd-tcam.so
