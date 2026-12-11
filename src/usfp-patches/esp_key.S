// Inbound SA lookup port for bond slaves and bridge ports (llvm-mc -triple=aarch64).
//
// Map kept by agent.so past the end of .bss:
//   MAP + 0x00  u8  byte[128] per interface id: bits 0-6 = 0 key by own port, else 1 + lookup
//               port; bit 7 = the interface has exact entries
//   MAP + 0x80  u32 slots in use
//   MAP + 0x84  u32 slot[64]: 0 free, else bit 31 | lookup port << 19 | LIF (iface << 12 | VID)
// An exact (iface, VID) entry wins over the byte.
//
// Entry: x0 = LIF, x13 = IPsec context, w12 = SPI. x0, x3, x15 and the flags are free.

.set SITE,   0x477a58
.set RESUME, 0x477a5c
.set BLOCK,  0x587f00	// after the svc_in_worker block, in the last page of the first LOAD
.set MAP,    0x724900	// .bss ends at 0x7248d8; the map ends at 0x724a84

.section .text.site, "ax"
site:
    b site + (BLOCK - SITE)

.section .text.block, "ax"
block:
    ubfx x14, x0, #12, #16	// vendor: the port
    cmp w14, #0x80		// 16 bits of a 64-bit slot; interface ids are 7 bits
    b.hs 1f
    mov x15, #(MAP & 0xffff)
    movk x15, #(MAP >> 16), lsl #16
    ldrb w3, [x15, x14]
    tbnz w3, #7, 2f
    cbz w3, 1f
    sub w14, w3, #1
1:  b block + (RESUME - BLOCK)
2:  and x0, x0, #0x7ffff	// LIF: the port is below 0x80
    bfi x0, x3, #32, #7		// keep the byte's lookup port for a miss
    ldr w3, [x15, #0x80]
    add x15, x15, #0x84
3:  subs w3, w3, #1
    b.lo 4f
    ldr w14, [x15, w3, uxtw #2]
    eor w14, w14, w0
    tbz w14, #31, 3b		// free slot
    tst w14, #0x7ffff
    b.ne 3b
    ubfx w14, w14, #19, #7
    b 1b
4:  ubfx x3, x0, #32, #7
    ubfx x14, x0, #12, #7
    cbz w3, 1b
    sub w14, w3, #1
    b 1b
