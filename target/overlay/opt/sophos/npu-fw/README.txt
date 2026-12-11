/opt/sophos/npu-fw - NPU firmware bundle for sysupgrade and first installation.

In git: flash-npu-22.sh, npu-set-boot.sh, npu-uboot-recover, version, README. scripts/build/build-image.sh adds the rest:
  version              22.0.2.546-xgsN; the suffix makes even a stock 22.0.2.546 NPU count as different. agent.so
                       is built with it; npud, switchd and npucmd accept the agent only when its hello reports it.
  rootfs.tar.gz        the vendor 22.0.2.546 NPU root partition as it runs on the NPU, with:
                         usfp and usfp_rh.ko are the vendor files; their code fixes are written into memory at load
                         time and read back (src/usfp-patches/README.md):
                           usfp       agent.so, before usfp's main: network-order IPv6 DSCP; identical ACKs saturate
                                      the retrans counter instead of reclaiming the connection to x86;
                                      segments below the window are forwarded, not punted;
                           usfp_rh.ko /opt/sophos/agent/usfp_fix.ko, loaded before it: the same retrans
                                      saturation; /sys/module/usfp_fix/parameters/fix_state 1 = applied;
                         usfp_startup_armada.sh restored to the vendor original, usfp started with
                         LD_PRELOAD=/opt/sophos/agent/agent.so, usfp_fix.ko loaded before usfp_rh.ko;
                         /opt/sophos/agent/agent.so         the NPU library: in-USFP agent (offload, control channel,
                                                          RSS/PRS/steering, SFP, TX retry) and the 88E6193X
                                                          entries npucmdd loads
                         /opt/sophos/agent/npucmdd, start-npucmdd.sh  management channel daemon
                         /opt/sophos/agent/umsd-tcam.so     preloaded into the vendor UMSD_NPU (both start lines of
                                                          armada_target_setup_usfp.sh): lends the switch's ingress
                                                          TCAM to npucmdd and replays UMSD's entries afterwards
                         /usr/lib/modules/4.14.207-10.22.03/extra/mv_pcinet_trgt.ko
                                                          mvmgmt0 target driver rebuilt with a 1 ms rx poll
                                                          (vendor original checked by hash, not kept); it pairs with
                                                          x86 extra/mv_pcinet_drv.ko of the same image
                         /boot: Image and cn9131-Sophos-XGS136.dtb of the base, plus the vendor
                                cn9131-Sophos-XGS138.dtb and both boards' U-Boot image and env, so one
                                root boots an XGS136 and an XGS138 (each env loads its own DTB);
                         etc/sfversion = version.
  rootfs.sha256        sha256 of every regular file, verified on the NPU after writing.
  rootfs.tar.gz.sha256 sha256 of the bundle, verified on x86 before writing.
  boot/                xgsdt2-126136-* (XGS126/136, NPU AMDA0201-0001..0004) and xgsdt2-138-* (XGS138, NPU
                       AMDA0224-0001): boot.img (NPU SPI U-Boot) and boot-env.bin (its default environment),
                       the vendor files of the 22.0.2.546 bundle, with boot.sha256.
                       flash-npu-22.sh writes a differing U-Boot on every listed part number (vendor rule).

agent.so starts only if the NPU runs a 22.0.2.546 base (etc/sfversion; its usfp is the build the agent's
addresses are for), it was loaded from /opt/sophos/agent/agent.so, and the code fixes read back.

Ordinary boots do not flash the NPU. sysupgrade flashes the new image's bundle
before it writes the disk (/lib/upgrade/npu-firmware.sh, stage2 platform_pre_upgrade) when its version
differs from this one; any failure aborts the upgrade (disk untouched, reboot into the current
system, /etc/npu/npu-flash-failed for npud). By hand: npu-flash [--dry-run], then reboot.
A plain boot only checks: npud reports a version other than this one, or no ML2 (status lamp red).
The image's one-time /boot/npu-firstboot marker allows the first-installation flash of a disk
install through the same verified path; sysupgrade removes it from the boot partition it writes.
It stays while the NPU is not on PCIe or does not answer, and goes once the NPU answers, before any
flash. Only a failed write is recorded; a precheck failure writes nothing and npud reports the
version mismatch. npud drops a failure record once the NPU runs the version it was for.
flash-npu-22.sh: vendor prechecks (ping6 x5, NetAgent, not the running partition), standby root
only (fsck -fp, else mke2fs), every file and sfversion verified, bootcmd/bootargs switched and read
back; a failure after the switch puts them back on the running partition. DRY_RUN=1 checks only.
U-Boot, as the vendor's xgs-npu-uboot-update.sh: the "U-Boot 20" string of /dev/mtd0 is compared
with that of the boot.img of the NPU's part number (xgs-platform npu0.assembly.partno; any other part
number: nothing is written, precheck failure). Equal: nothing is written. Different (an older SFOS): after the root is verified and before the boot
switch, boot.img goes to /dev/mtd0 and env.bin to /dev/mtd1, each read back, then partno and ethaddr
(xgs-platform) are set and read back. Nothing is written unless every check before it passed, and
first the NPU's mtd0 and mtd1 are saved to /data/npu-uboot/<partno>-<UTC>/ (mtd0.bin, mtd1.bin,
uboot-version), each equal to the NPU's own sha256. /data (sda3) is not written by sysupgrade and is
mounted at both flash points (first boot after datapart S12; stage2 before switch_to_ramfs). Without
/data mounted a differing U-Boot is a precheck failure: no backup, no write.
U-Boot recovery, when the NPU no longer starts: /opt/sophos/npu-fw/npu-uboot-recover (x86, MCP2210 USB-SPI bridge
04d8:00de, vendor /opt/sophos/bin/xgs-usb-spi-flash). The bridge takes the SPI bus by holding the NPU in
reset (the same GPIOs as xgs-usb-spi-flash -t); the NPU restarts when it is released. So only "check"
works with the Marvell host drivers loaded; "read <file>", "restore /data/npu-uboot/<dir>" (the saved
U-Boot) and "bundle" (this bundle's U-Boot and default env, as the vendor xgs-npu-uboot-recover.sh) refuse
while mv_armada_drv is loaded. Writes put U-Boot at 0 and the env at 0x3f0000 and read both back.
Normal boots always load the Marvell host drivers, so run it from the GRUB entry "Rescue shell" (serial
38400, no modules loaded):
  mount -t devtmpfs dev /dev
  mkdir /r && mount -t squashfs -o ro /dev/sda2 /r
  mount -t devtmpfs dev /r/dev; mount -t sysfs sys /r/sys; mount -t proc proc /r/proc; mount -t tmpfs tmp /r/tmp
  mount -t ext4 /dev/sda3 /r/data                      (restore only)
  chroot /r /opt/sophos/npu-fw/npu-uboot-recover check
  chroot /r /opt/sophos/npu-fw/npu-uboot-recover restore /data/npu-uboot/<dir>     (or: bundle)
  umount /r/data; sync; reboot -f
The rescue root is the image's squashfs: hot-swapped overlay files are not seen. After "bundle" the
default env boots p1: on the NPU run npu-set-boot.sh <2|3> and fw_setenv partno/ethaddr.
Rollback: npu-set-boot.sh <previous partition>; reboot. If NPU Linux does not come up, the NPU
console is x86 /dev/ttyS2: stop uboot and run bootcmd_emmc<previous partition>.
