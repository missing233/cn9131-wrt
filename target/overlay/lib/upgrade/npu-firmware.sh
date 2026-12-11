# NPU firmware as part of sysupgrade, run from platform_pre_upgrade before the disk is written.
# The new image's NPU bundle is flashed onto the NPU's standby root with flash-npu-22.sh. Any
# failure aborts the upgrade: the NPU boot env is put back, the reason goes to
# /etc/npu/npu-flash-failed and the box reboots into the old system. Same version: nothing to flash.
XGS_NPU_FAILED=/etc/npu/npu-flash-failed
XGS_NPU_FLASH=/opt/sophos/npu-fw/flash-npu-22.sh
XGS_NPU_OLD=/opt/sophos/npu-fw/version
XGS_NPU_SQFS=/tmp/npu-p2.sqfs
XGS_NPU_ROOT=/tmp/npu-image
# the board has an NPU (board table); the x86 side it needs for the flash is there
xgs_npu_board() { /usr/sbin/boardctl check npu >/dev/null 2>&1; }
xgs_npu_x86_ready() { [ -d /sys/module/npu ] && [ -e /proc/npu/ctl ]; }
xgs_npu_mount() { # <image>: the new image's partition 2 squashfs, read-only at XGS_NPU_ROOT
	get_image_dd "$1" of=/tmp/npu.bs count=63 bs=512b && get_partitions /tmp/npu.bs npu || return 1
	set -- "$1" $(awk '$1 == 2 { print $2, $3 }' /tmp/partmap.npu)
	[ -n "${2:-}" ] || return 1
	get_image_dd "$1" of="$XGS_NPU_SQFS" ibs=512 obs=1M skip="$2" count="$3" 2>/dev/null
	mkdir -p "$XGS_NPU_ROOT" && mount -t squashfs -o loop,ro "$XGS_NPU_SQFS" "$XGS_NPU_ROOT"
}
xgs_npu_unmount() { umount "$XGS_NPU_ROOT" 2>/dev/null; rm -rf "$XGS_NPU_SQFS" "$XGS_NPU_ROOT" /tmp/npu.bs /tmp/partmap.npu; }
xgs_npu_flash() { . "$XGS_NPU_FLASH"; npu_flash_fw "$1"; }
xgs_npu_abort() { # <reason> [<target version>]: keep the old system, report at its next boot
	. "$XGS_NPU_FLASH"; npu_failed_record "$1" "${2:-}"
	v "NPU firmware: $1. Upgrade ABORTED, the disk was not written; rebooting into the current system."
	v "From the x86 serial console (38400 8N1): read /tmp/npu-fw.log before rebooting, or after it run npu-flash"
	xgs_npu_unmount
	umount -a 2>/dev/null
	reboot -f
	sleep 5
	echo b > /proc/sysrq-trigger
}
platform_pre_upgrade() { # <image>
	local new old rc
	xgs_npu_board || return 0
	xgs_npu_x86_ready || { xgs_npu_abort "npu.ko or its NPU channel missing, the NPU cannot be flashed"; return 1; }
	xgs_npu_mount "$1" || { xgs_npu_unmount; xgs_npu_abort "cannot read the NPU firmware of the new image"; return 1; }
	new=$(cat "$XGS_NPU_ROOT/opt/sophos/npu-fw/version" 2>/dev/null)
	old=$(cat "$XGS_NPU_OLD" 2>/dev/null)
	if [ -z "$new" ]; then xgs_npu_unmount; xgs_npu_abort "the new image carries no NPU firmware"; return 1; fi
	if [ "$new" = "$old" ]; then
		v "NPU firmware $new unchanged by this upgrade: not flashed"
		xgs_npu_unmount
		return 0
	fi
	v "NPU firmware $old -> $new: flashing the NPU before the disk (~5 min, do not power off)"
	xgs_npu_flash "$XGS_NPU_ROOT/opt/sophos/npu-fw"; rc=$?
	xgs_npu_unmount
	[ $rc = 0 ] || { xgs_npu_abort "flash of $new failed ($([ $rc = 2 ] && echo precheck || echo verify/switch), see /tmp/npu-fw.log)" "$new"; return 1; }
	rm -f "$XGS_NPU_FAILED"
	v "NPU firmware $new flashed and verified; writing the disk"
	return 0
}
# do_stage2, once the disk is written (base-files 901-npu-firstboot.patch): this upgrade has flashed or
# matched the NPU, so the new boot partition must not ask its first boot to check the NPU again.
xgs_npu_written() {
	local partdev
	export_partdevice partdev 1 || return 0
	if mount -t vfat -o rw,noatime "/dev/$partdev" /mnt; then
		rm -f /mnt/boot/npu-firstboot
		umount /mnt
	else
		v "NPU firmware: cannot mount /dev/$partdev, the first boot checks the NPU version again"
	fi
}
