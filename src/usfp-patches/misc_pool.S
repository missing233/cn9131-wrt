// Add 8192 buffers to the MISC mbuf pool (llvm-mc -triple=aarch64).
//
// w23 = vendor count from the options block (+0x40).

.section .text.misc_pool, "ax"
    add w1, w23, #2, lsl #12
