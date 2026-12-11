// worker_ordered 0x47cbcc-0x47cc23, reached when the segment passed check I (seq <= maxend).
// III (ack above the window) still punts to 0x47b33c; II and IV (end/ack below the window) skip
// the state update and forward, like tcp_in_window's IGNORE. Registers: w3 ack, w5 end,
// w22 sender td_end, w18 receiver td_end, [x29,#0xc0] sender td_maxwin, [x29,#0xc8] receiver
// td_maxwin. 0x47cc24 = window update, 0x47a5dc = forward (w18 = 0: no state write).
.text
.global tcp_window_ignore
tcp_window_ignore:              // 0x47cbcc
    ldr w9, [x29, #0xc0]
    mov w13, #0x1d0
    movk w13, #0x1, lsl #16
    cmp w9, w13
    csel w9, w9, w13, hs        // MAXACKWINDOW(sender)
    mvn w13, w9
    sub w13, w13, w18
    cmn w13, w3
    b.pl . - 0x18b0             // III: 0x47b33c
    sub w13, w18, w9
    sub w13, w3, w13
    add w13, w13, #1
    cmp w13, #0
    b.le . + 0x1c               // IV: 0x47cc1c
    ldr w9, [x29, #0xc8]
    sub w13, w22, w9
    sub w13, w5, w13
    add w13, w13, #1
    cmp w13, #0
    b.gt . + 0xc                // in window: 0x47cc24
    mov w18, #0
    b . - 0x2644                // 0x47a5dc
