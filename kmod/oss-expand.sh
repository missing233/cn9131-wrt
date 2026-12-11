#!/bin/bash
# Unpack the SFOS 22.0.0 OSS sources and patch them: the Sophos series, then kmod/<module>/*.patch.
# Shared by x86 (kbuild.sh oss) and the NPU (kbuild-npu.sh oss): pcinet on both sides comes from the same patched pcie_ep_armada tree.
# Usage: oss-expand.sh <dl> <dst>
#   <dl>/{pcie_ep_armada,pport,netagent}.tar.bz2, <dl>/patches/{pcie_ep_armada,pport}/*.patch (netagent has no Sophos patches)
#   result in <dst>/{pcie_ep_armada,pport,netagent} (<dst> is emptied first)
set -euo pipefail
dl=$1 w=$2 src=$(cd "$(dirname "$0")" && pwd)
rm -rf "$w"
for d in pcie_ep_armada pport netagent; do mkdir -p "$w/$d"; tar xjf "$dl/$d.tar.bz2" -C "$w/$d"; done
for p in "$dl"/patches/pport/*.patch; do patch -d "$w/pport" -p1 -s -N < "$p" > /dev/null; done
for p in "$dl"/patches/pcie_ep_armada/*.patch "$src"/mv_giu_drv/*.patch "$src"/mv_pcinet/*.patch; do patch -d "$w/pcie_ep_armada" -p1 -s -N < "$p" > /dev/null; done
for p in "$src"/mv_nwa_host/*.patch; do patch -d "$w/netagent" -p1 -s -N < "$p" > /dev/null; done
