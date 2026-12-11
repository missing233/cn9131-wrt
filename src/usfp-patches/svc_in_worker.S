// Three forwarding workers, service function in the last one (llvm-mc -triple=aarch64).
//
// The vendor start line (-s 0x8 -w 0x6) is kept; the options are rewritten where they are parsed.
//   eal_parse_common_option 's': accept and ignore the service coremask.
//   main -w: the worker mask gains lcore 3.
//   main, service lcore check: register lcore 0 as the service identity (cfg+0x8b8[0] = W,
//     cfg+0x948 = 0) and continue on the path without a service component.
//   worker loop top: the last worker takes its QSBR slot offline and calls the service function
//     as lcore 0. Only x0 and w1 are live here.
//   pp2_port_open: RSS table width 5, so three queues share the 32 rows 11:11:10.
//   pmode_poll_init_ports: WIRE pool = -m + 16384.
//   pmode_poll_init: accept three workers; private block 0x50a90 to hold peer[2].
//   pmode_poll_worker_loop: a worker without a crypto lane (index > 1) skips the dequeue test.
// USFP keeps two crypto lanes whatever the worker count: lane = (SA handle >> 1) & 1.

.set EAL_S,     0x4bd0e0
.set EAL_EXIT,  0x4bc4dc	// mov w0, w23; restore; ret
.set OPT_W,     0x406164
.set OPT_NEXT,  0x4060f0	// main, next getopt_long round
.set SVC_CHECK, 0x407110
.set NO_SVC,    0x406b5c	// main, path without a service component
.set LOOP_TOP,  0x49f858
.set SVC_FUNC,  0x48bc88	// app_service_func(cfg)
.set RSS_WIDTH, 0x41a2b4
.set RSS_ROWS,  0x41a2d8	// pp2_port_open, RSS row loop setup
.set BLOCK,     0x587e84	// after the esp_key block, in the last page of the first LOAD
.set LCORE_TP,  0x10		// per_lcore__lcore_id: TLS offset 0, aarch64 TCB 16
.set CFG_W,     0x554		// number of workers
.set CFG_TIDX,  0x8b8		// thread index by lcore
.set CFG_SVC,   0x948		// service lcore
.set CFG_QSBR,  0x48
.set WK_LCORE,  0x3488
.set CRYPTO_MAX, 0x4165cc	// pmode_poll_init: cmp w1, #2
.set PRIV_SIZE, 0x4166b0	// pmode_poll_init: mov x23, #0xa88 (movk #5, lsl #16 follows)
.set LANE_TEST, 0x49fde4	// pmode_poll_worker_loop: ldr x2, [x0, #0x340]
.set NO_LANE,   0x49fdf4	// past the dequeue test

.section .text.eal_s, "ax"
eal_s:
    mov w23, #0
    ldp x19, x20, [x29, #0x10]
    b eal_s + (EAL_EXIT - EAL_S)

.section .text.opt_w, "ax"
opt_w:
    b opt_w + (BLOCK + (mask - block) - OPT_W)

.section .text.svc_check, "ax"
svc_check:
    b svc_check + (BLOCK - SVC_CHECK)

.section .text.loop_top, "ax"
loop_top:
    b loop_top + (BLOCK + (service - block) - LOOP_TOP)

.section .text.rss_width, "ax"
rss_width:
    mov w1, #5
    b rss_width + (RSS_ROWS - RSS_WIDTH)

.section .text.wire_pool, "ax"
    add w1, w20, #4, lsl #12

.section .text.crypto_max, "ax"
    cmp w1, #3

.section .text.priv_size, "ax"
    mov x23, #0xa90

.section .text.lane_test, "ax"
lane_test:
    b lane_test + (BLOCK + (lane - block) - LANE_TEST)

.section .text.block, "ax"
block:
    ldr w1, [x21, #CFG_W]
    str w1, [x21, #CFG_TIDX]	// lcore 0 has the service's thread index W
    str wzr, [x21, #CFG_SVC]	// service lcore = 0
1:  b 1b + (NO_SVC - (BLOCK + (1b - block)))
mask:
    orr x0, x0, #0x8
    str x0, [x29, #0x90]
2:  b 2b + (OPT_NEXT - (BLOCK + (2b - block)))
service:
    ldr w2, [x25, #CFG_W]
    ldr w3, [x21]		// worker index
    sub w2, w2, #1
    cmp w3, w2
    b.ne 3f			// only the last worker runs the service
    ldr x0, [x25, #CFG_QSBR]
    add x0, x0, x3, lsl #7
    add x0, x0, #0x80
    mov x1, #-1
    stlr x1, [x0]		// own QSBR slot offline
    mrs x3, tpidr_el0
    str wzr, [x3, #LCORE_TP]
    mov x0, x25
4:  bl 4b + (SVC_FUNC - (BLOCK + (4b - block)))
    mrs x3, tpidr_el0
    ldr w4, [x21, #WK_LCORE]
    str w4, [x3, #LCORE_TP]
3:  ldr x0, [x25, #CFG_QSBR]
    ldrb w1, [x25]		// the instruction the branch replaced
5:  b 5b + (LOOP_TOP + 4 - (BLOCK + (5b - block)))
lane:
    cmp w1, #1
6:  b.hi 6b + (NO_LANE - (BLOCK + (6b - block)))
    ldr x2, [x0, #0x340]	// the instruction the branch replaced
7:  b 7b + (LANE_TEST + 4 - (BLOCK + (7b - block)))
