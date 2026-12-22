#!/usr/bin/env python3
"""System image for XGS13x (one image for XGS136 and XGS138): the GPT describes sda2 = 8 GiB, the file ends a little after the squashfs.

  python3 mkimage.py --ib IB.img[.gz] --boot p1.img --rootfs root.squashfs --out OUT.img [--root-mib 8192]

- IB.img: the ImageBuilder *-combined-efi.img(.gz). Taken from it: the protective MBR (with GRUB boot.img), the GPT entries (type,
  UUID and attributes of p1/p2/p128, disk GUID) and the BIOS boot partition (p128, GRUB core.img); only the end LBA of p2 changes.
- p1.img: the prepared boot partition (vfat: kernel, initrd.cpio, grub.cfg), at most the size of p1.
- root.squashfs: the system squashfs, followed by zeros up to 64 KiB alignment (the fstools rootdisk overlay start) plus 128 KiB:
  this clears the ext4 superblock/deadc0de mark of an old overlay; on first boot /lib/preinit/79_overlay_init creates the ext4 overlay there.
- Only the primary GPT (LBA 1-33) is written. The header places the backup GPT at the end of an 8 GiB disk, but the file does not
  contain it: the kernel uses the primary table (warns "Alternate GPT invalid"); on first boot datapart moves the backup to the real disk end with sfdisk --relocate and adds sda3.
- sysupgrade (x86 platform.sh) writes partition by partition and keeps the others (sda3) only when the p1/p2 start and size of image and disk match;
  so the p1/p2 layout must not change between releases (this script takes the p2 start from IB and fixes its size at 8 GiB).
"""
import argparse, gzip, struct, sys, zlib

SECTOR = 512
ALIGN = 64 * 1024
PAD = 128 * 1024


def read_head(path, nbytes):
    op = gzip.open if path.endswith('.gz') else open
    with op(path, 'rb') as f:
        data = f.read(nbytes)
    if len(data) < nbytes:
        sys.exit('IB image too short')
    return data


def guid_str(b):
    a, b2, c = struct.unpack('<IHH', b[:8])
    return '%08X-%04X-%04X-%s-%s' % (a, b2, c, b[8:10].hex().upper(), b[10:16].hex().upper())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--ib', required=True)
    ap.add_argument('--boot', required=True)
    ap.add_argument('--rootfs', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--root-mib', type=int, default=8192)
    a = ap.parse_args()

    head = read_head(a.ib, 34 * SECTOR)
    mbr, hdr, ents = bytearray(head[:512]), head[512:1024], bytearray(head[1024:34 * SECTOR])
    if hdr[:8] != b'EFI PART':
        sys.exit('IB image is not GPT')
    hsize, = struct.unpack_from('<I', hdr, 12)
    first_usable, = struct.unpack_from('<Q', hdr, 40)
    disk_guid = hdr[56:72]
    elba, nent, esz = struct.unpack_from('<QII', hdr, 72)
    if elba != 2 or esz != 128 or nent * esz != 32 * SECTOR:
        sys.exit('unexpected GPT entry format (elba=%d n=%d size=%d)' % (elba, nent, esz))
    if zlib.crc32(bytes(ents)) & 0xffffffff != struct.unpack_from('<I', hdr, 88)[0]:
        sys.exit('IB image GPT entry CRC mismatch')

    def ent(i):
        o = i * esz
        first, last = struct.unpack_from('<QQ', ents, o + 32)
        return o, first, last
    used = [i for i in range(nent) if ents[i * esz:i * esz + 16] != b'\0' * 16]
    if sorted(used) != [0, 1, 127]:
        sys.exit('IB image partitions are not p1/p2/p128: %s' % [i + 1 for i in used])
    _, p1s, p1e = ent(0)
    o2, p2s, _ = ent(1)
    _, pbs, pbe = ent(127)
    root_sectors = a.root_mib * 1024 * 1024 // SECTOR
    p2e = p2s + root_sectors - 1
    struct.pack_into('<Q', ents, o2 + 40, p2e)
    last_usable = p2e
    alt = last_usable + 33

    h = bytearray(hdr[:hsize])
    struct.pack_into('<QQ', h, 24, 1, alt)
    struct.pack_into('<QQ', h, 40, first_usable, last_usable)
    struct.pack_into('<I', h, 88, zlib.crc32(bytes(ents)) & 0xffffffff)
    struct.pack_into('<I', h, 16, 0)
    struct.pack_into('<I', h, 16, zlib.crc32(bytes(h)) & 0xffffffff)
    hdr_sector = bytes(h) + b'\0' * (SECTOR - hsize)

    # protective MBR: sector count of entry 1 (0xEE) = whole disk - 1 (0xFFFFFFFF beyond 32 bits)
    if mbr[510:512] != b'\x55\xaa' or mbr[446 + 4] != 0xEE:
        sys.exit('IB image has no protective MBR')
    struct.pack_into('<I', mbr, 446 + 12, min(alt, 0xFFFFFFFF))

    boot = open(a.boot, 'rb').read()
    if len(boot) > (p1e - p1s + 1) * SECTOR:
        sys.exit('boot partition content is larger than p1')
    sq = open(a.rootfs, 'rb').read()
    if sq[:4] != b'hsqs':
        sys.exit('rootfs is not squashfs')
    bytes_used, = struct.unpack_from('<Q', sq, 40)
    overlay_off = (bytes_used + ALIGN - 1) // ALIGN * ALIGN
    if overlay_off + PAD > root_sectors * SECTOR:
        sys.exit('squashfs is larger than the root partition')
    bios = read_head(a.ib, (pbe + 1) * SECTOR)[pbs * SECTOR:]

    total = p2s * SECTOR + overlay_off + PAD
    with open(a.out, 'wb') as f:
        f.truncate(total)
        f.write(bytes(mbr)); f.write(hdr_sector); f.write(bytes(ents))
        f.seek(pbs * SECTOR); f.write(bios)
        f.seek(p1s * SECTOR); f.write(boot)
        # the rest of p1 (boot files shorter than the partition) and the gap before p2 stay zero
        f.seek(p2s * SECTOR); f.write(sq)
    print('disk-guid %s  p1 %d+%d  p2 %d+%d (%d MiB)  squashfs %d B  overlay@%d  image %d B (%.1f MiB)  backup-GPT@%d (not in file)' % (
        guid_str(disk_guid), p1s, p1e - p1s + 1, p2s, root_sectors, a.root_mib, bytes_used, overlay_off, total, total / 1048576, alt))


if __name__ == '__main__':
    main()
