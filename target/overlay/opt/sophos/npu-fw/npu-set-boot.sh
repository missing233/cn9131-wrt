#!/bin/sh
# npu-set-boot.sh <2|3|running> - choose the NPU root partition for the next reset (as the vendor
# xgs-npu-rootfs-set-boot.sh: bootcmd/bootargs = bootcmd_emmcN/bootargs_emmcN). uboot env only, no reboot.
# Rollback after a flash: npu-set-boot.sh <previous partition>; reboot.
set -u
SSH=/opt/sophos/bin/xgs-ssh.sh
p=${1:-}
if [ "$p" = running ]; then
	p=$("$SSH" "lsblk -ln -o NAME,MOUNTPOINT" | awk '$2=="/"{print $1}' | sed -n 's/^mmcblk0p\([23]\)$/\1/p')
fi
case "$p" in 2|3) ;; *) echo "usage: $0 2|3|running" >&2; exit 2;; esac
"$SSH" "fw_printenv -n bootargs_emmc$p | grep -q mmcblk0p$p && fw_setenv bootcmd \"\$(fw_printenv -n bootcmd_emmc$p)\" && fw_setenv bootargs \"\$(fw_printenv -n bootargs_emmc$p)\" && fw_printenv bootcmd bootargs" || { echo "failed" >&2; exit 1; }
