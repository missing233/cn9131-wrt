.section .text.worker_ordered, "ax"
.global ipv6_dscp_worker
ipv6_dscp_worker:
    // The IPv6 word is in network order; DSCP occupies bits 27:22 after REV.
    ldr x3, [x29, #0xd8]
    ldr w1, [x10, x3]
    rev w1, w1
    bfi w1, w0, #22, #6
    rev w1, w1
    str w1, [x10, x3]

.section .text.proc_from_ips, "ax"
.global ipv6_dscp_ips
ipv6_dscp_ips:
    ldr w1, [x28, x26]
    rev w1, w1
    bfi w1, w0, #22, #6
    rev w1, w1
    str w1, [x28, x26]
