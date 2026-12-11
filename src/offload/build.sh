#!/bin/sh
# Build agent.so, the NPU library: LD_PRELOADed into USFP and dlopened by npucmdd for the ASIC entries.
# No DT_NEEDED (USFP has no libsbsp/libgpiod/librt); exports only agent.map. The NPU firmware version
# file is built in. Output build/agent.so, installed as /opt/sophos/agent/agent.so on the NPU.
set -eu
cd "$(dirname "$0")"
OUT=build
DIAG=
if [ "${XGS_U1_DIAGNOSTIC:-0}" = 1 ]; then OUT=build/diag; DIAG=-DXGS_U1_DIAGNOSTIC; fi
mkdir -p "$OUT"
CLANG=${CLANG:-clang}
LD=${LD:-ld.lld}
NM=${NM:-llvm-nm}
command -v "$NM" > /dev/null || { echo "build.sh: $NM not found (LLVM binutils)"; exit 1; }
CFLAGS="--target=aarch64-linux-gnu -O2 -g -gdwarf-4 -fPIC -ffreestanding -fno-stack-protector -Wall -Wextra -Werror"
VER=$(cat ../../target/overlay/opt/sophos/npu-fw/version)
case $VER in ''|*[!A-Za-z0-9._-]*) echo "bad NPU firmware version '$VER'"; exit 1;; esac
$CLANG $CFLAGS -fvisibility=hidden -DXGS_SFP_LAZY -I../switch/src -c ../switch/src/sfp.c -o "$OUT"/sfp.o
$CLANG $CFLAGS $DIAG -DXGS_AGENT_SFP -DXGS_AGENT_MGMT -DXGS_AGENT_VERSION="\"$VER\"" -c src/adapter.c -o "$OUT"/adapter.o
$CLANG $CFLAGS -c ../platform/src/tx_retry.c -o "$OUT"/tx_retry.o
for f in rss steer prs; do $CLANG $CFLAGS $DIAG -c ../platform/src/$f.c -o "$OUT"/$f.o; done
for f in asic lag qos asic_led asic_cmd asic_tcam asic_tools asic_hw asic_hw2 asic_sha256 asic_stp smi; do
 $CLANG $CFLAGS -fno-builtin -Wno-unused-parameter -Wno-sign-compare -DXGS_FREESTANDING -c ../switch/src/$f.c -o "$OUT"/a_$f.o
done
# -s: no symbol table or debug info in the shipped library (exports stay in .dynsym)
$LD -shared -s -Bsymbolic -z lazy --version-script src/agent.map -soname agent.so "$OUT"/*.o -o "$OUT/agent.so"
rm -f "$OUT"/*.o
# npucmdd dlopens agent.so RTLD_NOW without libgcc_s: no compiler runtime helper may be needed
U=$($NM -D -u "$OUT/agent.so" | awk '$1=="U" && $2 ~ /^__/ && $2 != "__errno_location" {print $2}')
[ -z "$U" ] || { echo "agent.so needs runtime helpers: $U"; exit 1; }
# hw_* are the agent's own hardware entries: never left undefined
U=$($NM -D -u "$OUT/agent.so" | awk '$1=="U" && $2 ~ /^hw_/ {print $2}')
[ -z "$U" ] || { echo "agent.so leaves its own entries undefined: $U"; exit 1; }
echo "agent.so $VER"
