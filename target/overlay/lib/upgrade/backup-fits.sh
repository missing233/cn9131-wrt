# Stage 2 copies the config backup onto the new boot partition without checking cp, so an
# oversized backup is restored truncated. Dry-run that copy on the image's partition 1.
# Caller: platform_check_image (patches/base-files/900-backup-fits.patch).
xgs_backup_fits() { # <image> <partmap>
	local backup=/tmp/sysupgrade.tgz p1=/tmp/p1.img mnt=/tmp/p1 free rc=1

	[ -f "$backup" ] || return 0
	set -- "$1" $(awk '$1 == 1 { print $2, $3 }' "$2")
	get_image_dd "$1" of="$p1" ibs=512 obs=1M skip="$2" count="$3"
	mkdir -p "$mnt"
	if mount -o loop "$p1" "$mnt"; then
		free=$(df -k "$mnt" | awk 'NR == 2 { print $4 }')
		cp -af "$backup" "$mnt/$BACKUP_FILE" 2>/dev/null && rc=0
		umount "$mnt"
		[ $rc = 0 ] || v "Config backup $backup ($(wc -c < "$backup") bytes) does not fit the boot partition of the new image (${free} KiB free): keep large files out of the backup (sysupgrade -l lists it) or upgrade with -n"
	else
		v "Cannot mount the boot partition of the new image to check the config backup"
	fi
	rm -rf "$p1" "$mnt"
	return $rc
}
