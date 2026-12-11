/* SPDX-License-Identifier: GPL-2.0 */
/*
 * /proc/npu/netns: the private network namespace of the NPU side devices (mvmgmt0,
 * mv-pcimux0, pport_l254). Shared between npu.ko and user space; kmod/npu/npu_netns.h and
 * src/switch/ml2/npu_netns.h must be identical.
 *
 *   NPU_NETNS_SET  argument: an fd of a network namespace (/proc/<pid>/ns/net of a process
 *                  that unshared one). npu.ko takes a reference and keeps the namespace alive
 *                  until it is unloaded; accepted once.
 *   NPU_NETNS_GET  returns an nsfs fd of that namespace for setns(2); -ENOENT before SET.
 */
#ifndef NPU_NETNS_H
#define NPU_NETNS_H
#ifdef __KERNEL__
#include <linux/ioctl.h>
#else
#include <sys/ioctl.h>
#endif

#define NPU_NETNS_PATH "/proc/npu/netns"
#define NPU_NETNS_SET _IOW('N', 0x71, int)
#define NPU_NETNS_GET _IO('N', 0x72)

#endif
