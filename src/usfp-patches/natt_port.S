// Inbound NAT-T on the UDP port of the SA (llvm-mc -triple=aarch64).
//
// The vendor takes IPv4 UDP as ESP-in-UDP only on destination port 4500. Any port goes on to the
// SPI lookup while the config word (x26 + 0xc, copy of usfp_fw_state.fw_cfg) has NATT_PORTS.
// The hit checks stay the vendor's. The destination port is not compared with the SA's nat_dport:
// with source NAT on the host the peer sends to the mapped port.

.set GATE_SITE,   0x477a20
.set GATE_NE,     0x477a24	// vendor b.ne 0x476298
.set GATE_TAKE,   0x477a28
.set GATE,        0x587e60
.set NATT_PORTS,  14		// FP_FW_CFG_NATT_PORTS 0x4000

.section .text.gate_site, "ax"
gate_site:
    b gate_site + (GATE - GATE_SITE)

.section .text.gate, "ax"
gate:
    cmp w3, w13			// vendor: destination port against 4500
    b.eq 1f
    ldr w3, [x26, #0xc]
    tbnz w3, #NATT_PORTS, 2f
    ldrh w3, [x6, #2]
1:  b gate + (GATE_NE - GATE)
2:  b gate + (GATE_TAKE - GATE)
