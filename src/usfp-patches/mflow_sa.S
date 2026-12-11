// Put the SA of a decrypted frame into its microflow key (llvm-mc -triple=aarch64).
//
// The pad (usfp_mflow_key.rsvd_pad, frame slot 0x1a0) is hashed and compared with the rest of the
// key; it gets handle | revision << 16. w24 = inbound SA handle (index + 1), 0 for a clear frame.
// Entry: w0 = LIF, x26 = worker config (+0xab8 IPsec context; its +0x160 SA table, 0x528 bytes
// per SA, revision at +0xba). x0, w2 and x15 are free.

.set SITE,   0x4762d4
.set RESUME, 0x4762d8
.set BLOCK,  0x587fc0	// tail of the last page of the first LOAD

.section .text.site, "ax"
site:
    b site + (BLOCK - SITE)

.section .text.block, "ax"
block:
    str w0, [x29, #0x168]	// vendor: key LIF
    cbz w24, 1f
    ldr x0, [x26, #0xab8]
    ldr x0, [x0, #0x160]
    sub w2, w24, #1
    mov w15, #0x528
    umaddl x0, w2, w15, x0
    ldrh w0, [x0, #0xba]
    orr w0, w24, w0, lsl #16
    str w0, [x29, #0x1a0]
1:  b block + (RESUME - BLOCK)
