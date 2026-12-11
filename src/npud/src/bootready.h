#ifndef NPUD_BOOTREADY_H
#define NPUD_BOOTREADY_H
#include "lt.h"
/* state of rss/steer/usfp and phase of accel on an NPU board without npu.ko (npumod.c) */
#define NPUMOD_STATE "npu-module-unavailable"
/* {ready=bool, pending=[...]}: board, channel, npu-firmware, rss, accel, usfp; a ":failed" suffix marks a definite
 * failure (accel: error/backoff with ACCEL_FAILED_AFTER consecutive failures), "accel:wan" every WAN refused
 * (software forwarding, not a fault of the box), a bare name a state still settling */
lt *npud_boot_ready(const lt *board, const lt *chan, const lt *rss, const lt *accel, const lt *usfp);
#endif
