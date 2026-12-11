// IPv4 TTL / IPv6 hop limit action on forwarded microflows (llvm-mc -triple=aarch64).
//
// Action word: usfp_mflow_entry_opr.rsvd (opr + 0x16).
//   bits 0-7 value, bits 8-9 op (1 set, 2 add saturating at 255, 3 subtract saturating at 0),
//   bit 10 pre: apply before the forwarding decrement and punt when the result is <= 1.
//   bits 0-10 zero: no action.
//   bit 11 outer: hop limit of the IPv4-in-IPv6 header agent.so adds (default 64); bit 12 take it
//   from the inner TTL, else bit 13 and opr_bf.rsvd (opr + 4, bits 25-31) are its bits 7 and 0-6.
// The outer hop limit goes to agent.so in mbuf ol_flags bits 30-39 (unregistered DPDK dynamic
// flag bits): bit 39 set, bit 38 inner TTL, else bits 30-37.
// Branch targets outside a section are written as section start + distance.

.set PREPARE,   0x587d40	// past .eh_frame, in the last page of the first LOAD
.set RESUME_A,  0x4766c8
.set PUNT,      0x478038	// vendor "to kernel" exit used for MTU at this point
.set SITE_A,    0x4766c4
.set SITE_V6,   0x4767bc
.set SITE_V4,   0x479398
.set RESUME_V6, 0x4767c8
.set RESUME_V4, 0x4793a4
.set WRITE_V6,  PREPARE + 0xd0
.set WRITE_V4,  PREPARE + 0xec

.section .text.site_a, "ax"
site_a:
    b site_a + (PREPARE - SITE_A)

.section .text.site_v6, "ax"
site_v6:
    b site_v6 + (WRITE_V6 - SITE_V6)

.section .text.site_v4, "ax"
site_v4:
    b site_v4 + (WRITE_V4 - SITE_V4)

// x8 L3 header, x27 microflow opr, [x29, #0x1d8] forward metadata (bridge_control bits 8-11),
// [x29, #0x1bc] packet type (bits 4-7: 1 = IPv4). w1 and w27 are dead on both exits; x19 (the
// flow entry) is still read on the punt path. [x29, #0x60..0x67] is unused in the worker frame:
// 0x60 bit 8 set = write bits 0-7 at the decrement site; 0x62 = outer word for agent.so
// (bit 9 valid, bit 8 inner TTL, bits 0-7 hop limit: ol_flags bits 39, 38, 30-37).
.section .text.prepare, "ax"
prepare:
    ldr w1, [x27, #4]
    ldrh w27, [x27, #0x16]
    lsr w1, w1, #25
    tbz w27, #13, 10f
    orr w1, w1, #0x80
10: tbz w27, #11, 12f
    tbz w27, #12, 11f
    orr w1, w1, #0x100
11: orr w1, w1, #0x200
    b 13f
12: mov w1, #0
13: strh w1, [x29, #0x62]
    and w27, w27, #0x7ff
    strh w27, [x29, #0x60]
    ldrb w1, [x29, #0x1d9]
    tbz w1, #3, 9f			// no UPDATE_TTL: the decrement sites are not reached
    cbz w27, 9f
    ldr w1, [x29, #0x1bc]
    and w1, w1, #0xf0
    cmp w1, #0x10
    b.ne 1f
    ldrb w1, [x8, #8]
    b 2f
1:  ldrb w1, [x8, #7]
2:  tbnz w27, #10, 3f
    sub w1, w1, #1
3:  tbnz w27, #9, 4f
    and w1, w27, #0xff			// set
    b 6f
4:  tbnz w27, #8, 5f
    and w27, w27, #0xff			// add
    add w1, w1, w27
    mov w27, #0xff
    cmp w1, w27
    csel w1, w1, w27, ls
    b 6f
5:  and w27, w27, #0xff			// subtract
    subs w1, w1, w27
    csel w1, w1, wzr, ge
6:  ldrh w27, [x29, #0x60]
    tbz w27, #10, 7f
    cmp w1, #1
    b.hi 8f
    b prepare + (PUNT - PREPARE)	// Linux drops it after PREROUTING: let x86 do that
8:  sub w1, w1, #1
7:  orr w1, w1, #0x100
    strh w1, [x29, #0x60]
    ldr w19, [x29, #0x1bc]
    b prepare + (RESUME_A - PREPARE)
9:  strh wzr, [x29, #0x60]
    ldr w19, [x29, #0x1bc]
    b prepare + (RESUME_A - PREPARE)

// replaces ldrb w0, [x8, #7]; sub w0, w0, #1; strb w0, [x8, #7]
write_v6:
    ldrb w0, [x8, #7]
    ldrh w1, [x29, #0x60]
    sub w0, w0, #1
    tst w1, #0x100
    csel w0, w1, w0, ne
    strb w0, [x8, #7]
    b prepare + (RESUME_V6 - PREPARE)

// replaces ldrb w0, [x8, #8]; sub w0, w0, #1; strb w0, [x8, #8]; x20 mbuf
write_v4:
    ldrb w0, [x8, #8]
    ldrh w1, [x29, #0x60]
    sub w0, w0, #1
    tst w1, #0x100
    csel w0, w1, w0, ne
    strb w0, [x8, #8]
    ldrh w1, [x29, #0x62]
    tbz w1, #9, 1f
    ldr x0, [x20, #0x18]
    bfi x0, x1, #30, #10
    str x0, [x20, #0x18]
1:  b prepare + (RESUME_V4 - PREPARE)

.if write_v6 - prepare != WRITE_V6 - PREPARE || write_v4 - prepare != WRITE_V4 - PREPARE
.error "WRITE_V6/WRITE_V4 do not match the block layout"
.endif
