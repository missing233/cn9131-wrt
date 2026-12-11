#!/bin/sh
# flash-npu-22.sh [<npu-fw dir>]: write an NPU firmware bundle (default /opt/sophos/npu-fw) to the
# NPU's standby root, update the NPU U-Boot when the bundle's version differs, and switch the NPU boot
# to the standby root. Sourced, it only defines functions.
# npu_flash_fw returns 0 flashed and verified, 2 precheck failed (nothing written), 1 failed (boot env
# back on the running root). Every file and the boot env are read back. Before a U-Boot write mtd0 and
# mtd1 are saved to FLASH_UBOOT_BACKUP on the data partition (none: no U-Boot write); npu-uboot-recover
# writes them back over USB-SPI. DRY_RUN=1: prechecks only. The caller reboots.
FLASH_SSH=/opt/sophos/bin/xgs-ssh.sh
FLASH_LOG=/tmp/npu-fw.log
FLASH_MNT=/tmp/npu-flash
FLASH_ADDR=fe80::7e5a:1cff:febc:48b%mvmgmt0   # as xgs-ssh.sh
FLASH_PLATFORM=/opt/sophos/bin/xgs-platform
NPU_FIRSTBOOT=/boot/npu-firstboot        # put on the boot partition by scripts/build/build-image.sh
NPU_FAILED=/etc/npu/npu-flash-failed   # npud reports it (status lamp red)
NPU_PCI=/proc/bus/pci/devices
FLASH_DATA=/data                       # sda3, untouched by sysupgrade; mounted by datapart (S12)
FLASH_UBOOT_BACKUP=$FLASH_DATA/npu-uboot
flash_say() { echo "[$(date -u +%FT%TZ)] $*" | tee -a "$FLASH_LOG"; }
npu() { "$FLASH_SSH" "$1"; }
# mvmgmt0 lives in the private NPU network namespace once npud created it
flash_ping() {
	local ns=
	[ -x /usr/sbin/npud ] && /usr/sbin/npud ns-exec true 2>/dev/null && ns="/usr/sbin/npud ns-exec"
	$ns ping6 -c 1 -W 3 "$FLASH_ADDR" >/dev/null 2>&1
}
flash_netagent() { # 0 ready, or a platform without a muxed MDIO switch (vendor xgs-npu-fw.sh: XGS136 and XGS138 have none)
	/opt/sophos/bin/xgs-platform npu0.device1.mdio_offset 2>/dev/null | grep -q "not found" && return 0
	npu "xgs-mdio -q" >/dev/null 2>&1
}
flash_platform() { "$FLASH_PLATFORM" "$1" 2>/dev/null | cut -d= -f2; }
flash_uboot_name() { # <partno>: vendor platform name of the U-Boot image and env (xgs-npu-uboot-update.sh)
	case $1 in
	AMDA0201-000[1-4]) echo xgsdt2-126136 ;;
	AMDA0224-0001) echo xgsdt2-138 ;;
	esac
}
flash_data_ready() { grep -q " $FLASH_DATA " /proc/mounts; }
flash_uboot_backup() { # <dir>: the NPU's mtd0 (U-Boot) and mtd1 (env), each equal to the NPU's own sha256
	local m
	mkdir -p "$1" || return 1
	for m in mtd0 mtd1; do
		npu "cat /dev/$m" > "$1/$m.bin" &&
		[ "$(npu "sha256sum /dev/$m" | cut -c1-64)" = "$(sha256sum < "$1/$m.bin" | cut -c1-64)" ] || return 1
	done
	sync
}
flash_uboot_ver() { strings "$1" | grep "U-Boot 20" | head -n1; }
flash_standby_env() { # <partition>: the env can boot it
	npu "fw_printenv -n bootargs_emmc$1" 2>/dev/null | grep -q "mmcblk0p$1" && npu "fw_printenv -n bootcmd_emmc$1" >/dev/null 2>&1
}
flash_env() { # <partition>: boot env of a partition, read back
	npu "fw_setenv bootcmd \"\$(fw_printenv -n bootcmd_emmc$1)\" && fw_setenv bootargs \"\$(fw_printenv -n bootargs_emmc$1)\"" &&
	[ "$(npu "fw_printenv -n bootcmd")" = "$(npu "fw_printenv -n bootcmd_emmc$1")" ] &&
	[ "$(npu "fw_printenv -n bootargs")" = "$(npu "fw_printenv -n bootargs_emmc$1")" ]
}
npu_flash_fw() { # <npu-fw dir>
	local fw=$1 want have running standby dev pkg good n t0 i=0 switched=0
	local ub=$1/boot uboot img uenv ub_new ub_have ub_write=0 ub_bak partno mac sz
	pre() { echo "[$(date -u +%FT%TZ)] FATAL (precheck, nothing written): $*" | tee -a "$FLASH_LOG" >&2; return 2; }
	fail() {
		echo "[$(date -u +%FT%TZ)] FATAL: $*" | tee -a "$FLASH_LOG" >&2
		npu "cd /; umount $FLASH_MNT" >/dev/null 2>&1
		if [ $switched = 1 ]; then
			if flash_env "$running"; then flash_say "NPU boot env back on the running p$running (read back)"
			else echo "[$(date -u +%FT%TZ)] FATAL: NPU boot env NOT restored: run npu-set-boot.sh $running from the serial console" | tee -a "$FLASH_LOG" >&2; fi
		fi
		return 1
	}
	[ "$(id -u)" = 0 ] || { pre "must run as root"; return; }
	want=$(cat "$fw/version" 2>/dev/null)
	pkg=$fw/rootfs.tar.gz
	[ -n "$want" ] && [ -f "$pkg" ] && [ -f "$fw/rootfs.sha256" ] && [ -f "$pkg.sha256" ] || { pre "NPU firmware bundle incomplete in $fw"; return; }
	flash_say "checking package $pkg ..."
	[ "$(sha256sum "$pkg" | cut -d' ' -f1)" = "$(cut -c1-64 "$pkg.sha256")" ] || { pre "package sha256 mismatch (corrupted image?)"; return; }
	partno=$(flash_platform npu0.assembly.partno)
	uboot=$(flash_uboot_name "$partno")
	[ -n "$uboot" ] || { pre "NPU part number '$partno' has no U-Boot in this bundle"; return; }
	img=$ub/$uboot-boot.img uenv=$ub/$uboot-boot-env.bin
	[ -f "$img" ] && [ -f "$uenv" ] && (cd "$ub" && sha256sum -c boot.sha256 >/dev/null 2>&1) || { pre "U-Boot images missing or corrupted in $ub"; return; }
	ub_new=$(flash_uboot_ver "$img")
	[ -n "$ub_new" ] || { pre "no U-Boot version string in $img"; return; }
	until flash_ping; do
		i=$((i+1)); [ $i -lt 5 ] || { pre "NPU management interface $FLASH_ADDR does not answer ping6 (5 tries)"; return; }
		sleep 1
	done
	flash_netagent || { pre "NetAgent not ready on the NPU (xgs-mdio -q failed)"; return; }
	have=$(npu "cat /etc/sfversion" 2>/dev/null | tr -d '\r\n ')
	running=$(npu "lsblk -ln -o NAME,MOUNTPOINT" 2>/dev/null | awk '$2=="/"{print $1}' | sed -n 's/^mmcblk0p\([23]\)$/\1/p')
	case "$running" in 2|3) ;; *) pre "cannot determine NPU running root partition (got '$running')"; return ;; esac
	standby=$((5 - running))
	dev=/dev/mmcblk0p$standby
	npu "grep -q '^$dev ' /proc/mounts" && { pre "$dev is mounted on the NPU"; return; }
	flash_standby_env "$standby" || { pre "bootargs_emmc$standby/bootcmd_emmc$standby missing or not pointing at p$standby"; return; }
	ub_have=$(npu "strings /dev/mtd0 | grep 'U-Boot 20' | head -n1" 2>/dev/null)
	if [ "$ub_have" = "$ub_new" ]; then
		flash_say "NPU U-Boot unchanged ($ub_have)"
	else
		ub_write=1
		mac=$(flash_platform npu0.bp0.port0.mac)
		[ -n "$mac" ] || { pre "no NPU MAC address (xgs-platform npu0.bp0.port0.mac)"; return; }
		flash_data_ready || { pre "NPU U-Boot differs but $FLASH_DATA is not mounted: no place for its backup"; return; }
		flash_say "NPU U-Boot '${ub_have:-unreadable}' differs from the bundle's '$ub_new': it is written before the boot switch"
	fi
	flash_say "NPU running p$running (${have:-unknown}) -> write standby p$standby with $want"
	if [ "${DRY_RUN:-0}" = 1 ]; then flash_say "DRY_RUN=1: prechecks passed, nothing written"; return 0; fi
	if [ $ub_write = 1 ]; then
		ub_bak=$FLASH_UBOOT_BACKUP/$partno-$(date -u +%Y%m%dT%H%M%SZ)
		flash_uboot_backup "$ub_bak" || { pre "backup of the NPU mtd0/mtd1 to $ub_bak failed or reads back wrong"; return; }
		printf '%s\n' "${ub_have:-unreadable}" > "$ub_bak/uboot-version"
		flash_say "NPU U-Boot and env saved to $ub_bak (/opt/sophos/npu-fw/npu-uboot-recover restore $ub_bak)"
	fi

	t0=$(date +%s)
	# a standby root fsck -fp cannot repair (an unclean shutdown's orphan list) is recreated;
	# its contents are replaced below anyway
	if ! npu "fsck.ext4 -fp $dev >/dev/null 2>&1; [ \$? -le 1 ]"; then
		flash_say "fsck -fp of $dev failed: recreating it (mke2fs -t ext4)"
		npu "yes | mke2fs -t ext4 $dev >/dev/null 2>&1" || { fail "mke2fs of $dev failed"; return; }
	fi
	npu "mkdir -p $FLASH_MNT && mount -t ext4 $dev $FLASH_MNT" || { fail "mount $dev failed"; return; }
	flash_say "clearing p$standby ..."
	# -L too: a link like lib64 -> lib dangles once its target is removed, and -e is false for it
	npu "cd $FLASH_MNT && for f in * .[!.]*; do [ -e \"\$f\" ] || [ -L \"\$f\" ] || continue; [ \"\$f\" = lost+found ] && continue; rm -rf \"\$f\"; done; cd /; [ -z \"\$(ls -A $FLASH_MNT | grep -v '^lost+found\$')\" ]" ||
		{ fail "clearing $dev failed"; return; }
	flash_say "writing rootfs ($(du -k "$pkg" | cut -f1) KiB compressed) ..."
	gzip -dc "$pkg" | "$FLASH_SSH" "tar -xpf - -C $FLASH_MNT --numeric-owner" || { fail "extract to $dev failed"; return; }
	npu "printf '%s\n' '$want' > $FLASH_MNT/etc/sfversion" || { fail "write sfversion failed"; return; }
	flash_say "verifying all files on p$standby ..."
	# count OK lines, not failures: if sha256sum never ran, the failure count is 0 too
	good=$("$FLASH_SSH" "cd $FLASH_MNT && sha256sum -c - 2>/dev/null | grep -c ': OK\$'" < "$fw/rootfs.sha256")
	n=$(grep -c . "$fw/rootfs.sha256")
	[ -n "$n" ] && [ "$n" -gt 0 ] && [ "$good" = "$n" ] || { fail "verification failed: only $good of $n files OK on $dev (boot NOT switched)"; return; }
	[ "$(npu "cat $FLASH_MNT/etc/sfversion" | tr -d '\r\n ')" = "$want" ] || { fail "sfversion on $dev wrong (boot NOT switched)"; return; }
	npu "sync; umount $FLASH_MNT" || { fail "umount $dev failed"; return; }
	flash_say "verified $n files on p$standby"
	if [ $ub_write = 1 ]; then
		# vendor order: boot.img to mtd0, env.bin to mtd1, then partno and ethaddr; the env.bin
		# default boots p1, so from there on a failure puts the env back on the running root
		for f in "$img" "$uenv"; do
			"$FLASH_SSH" "cat > /tmp/${f##*/}" < "$f" &&
			[ "$(npu "sha256sum /tmp/${f##*/}" | cut -c1-64)" = "$(sha256sum "$f" | cut -c1-64)" ] ||
				{ fail "copy of ${f##*/} to the NPU failed (U-Boot not written, boot NOT switched)"; return; }
		done
		flash_say "writing NPU U-Boot $ub_new to /dev/mtd0 (do not power off)"
		sz=$(($(wc -c < "$img")))
		npu "flashcp -v /tmp/${img##*/} /dev/mtd0" >> "$FLASH_LOG" 2>&1 &&
		[ "$(npu "head -c $sz /dev/mtd0 | sha256sum" | cut -c1-64)" = "$(sha256sum < "$img" | cut -c1-64)" ] ||
			{ fail "NPU U-Boot write to /dev/mtd0 failed or reads back wrong: the NPU may not start; recovery: /opt/sophos/npu-fw/npu-uboot-recover restore $ub_bak"; return; }
		switched=1
		sz=$(($(wc -c < "$uenv")))
		npu "flashcp -v /tmp/${uenv##*/} /dev/mtd1" >> "$FLASH_LOG" 2>&1 &&
		[ "$(npu "head -c $sz /dev/mtd1 | sha256sum" | cut -c1-64)" = "$(sha256sum < "$uenv" | cut -c1-64)" ] ||
			{ fail "NPU U-Boot environment write to /dev/mtd1 failed or reads back wrong"; return; }
		npu "fw_setenv partno $partno && fw_setenv ethaddr $mac" &&
		[ "$(npu "fw_printenv -n partno")" = "$partno" ] && [ "$(npu "fw_printenv -n ethaddr")" = "$mac" ] ||
			{ fail "partno/ethaddr not set in the new NPU U-Boot environment (read back differs)"; return; }
		flash_standby_env "$standby" && flash_standby_env "$running" ||
			{ fail "the new NPU U-Boot environment cannot boot p$standby/p$running"; return; }
		npu "rm -f /tmp/${img##*/} /tmp/${uenv##*/}"
		flash_say "NPU U-Boot $ub_new written and read back (mtd0, mtd1, partno $partno, ethaddr $mac)"
	fi
	flash_say "switching NPU boot to p$standby"
	switched=1
	flash_env "$standby" || { fail "boot env not switched to p$standby (read back differs)"; return; }
	flash_say "DONE in $(( $(date +%s) - t0 )) s: NPU boots p$standby ($want) on next reset. Rollback: npu-set-boot.sh $running"
	return 0
}
# Failed-flash record for npud (status lamp red until npu-flash or a successful flash clears it). The
# target line lets npud drop the record once the NPU runs that version.
npu_failed_record() { # <reason> [<target version>]
	mkdir -p "${NPU_FAILED%/*}"
	{ printf '%s\n' "$1"; [ -z "${2:-}" ] || printf 'target=%s\n' "$2"; } > "$NPU_FAILED"
	sync
}
# First boot of a disk install: the NPU may still run the vendor firmware. The marker stays while the
# NPU does not answer and is removed before anything else once it does, so the flash is tried once.
# Returns 0 nothing to do this boot, 10 flashed (the caller reboots), else the npu_flash_fw failure;
# only a failed write (1) is recorded in NPU_FAILED.
npu_firstboot() { # <npu-fw dir>
	local fw=$1 want have rc i=0
	[ -e "$NPU_FIRSTBOOT" ] || return 0
	# after a warm reset the NPU can miss the BIOS PCIe scan: nothing to wait for then
	grep -q '11ab7080' "$NPU_PCI" 2>/dev/null ||
		{ flash_say "first boot: NPU not on PCIe, firmware check left for the next boot"; return 0; }
	# the NPU management side comes up a little after its ports
	until flash_ping && flash_netagent; do
		i=$((i+1)); [ $i -lt 60 ] || break
		sleep 2
	done
	have=$(npu "cat /etc/sfversion" 2>/dev/null | tr -d '\r\n ')
	[ -n "$have" ] || { flash_say "first boot: NPU does not answer, firmware check left for the next boot"; return 0; }
	rm -f "$NPU_FIRSTBOOT"; sync
	[ -e "$NPU_FIRSTBOOT" ] && { flash_say "first boot: cannot remove $NPU_FIRSTBOOT, NPU firmware not checked"; return 0; }
	want=$(cat "$fw/version" 2>/dev/null)
	if [ "$have" = "$want" ]; then
		flash_say "first boot: NPU runs $want, nothing to flash"
		return 0
	fi
	flash_say "first boot: NPU runs $have, this image needs ${want:-?}: flashing (2-5 min)"
	rc=0; npu_flash_fw "$fw" || rc=$?
	case $rc in
	0) rm -f "$NPU_FAILED"; return 10 ;;
	1) npu_failed_record "first boot: flash of $want failed (verify/switch, see $FLASH_LOG)" "$want" ;;
	esac
	return $rc
}
case ${0##*/} in flash-npu-22.sh) npu_flash_fw "${1:-/opt/sophos/npu-fw}"; exit $? ;; esac
