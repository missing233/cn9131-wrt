// SPDX-License-Identifier: GPL-2.0
/* npu.ko subsystem l2fwd = l2fwd (NPU forwarding of same-bridge unicast IP flows). */
#define NPU_SUB l2fwd
#include "npu_sub.h"
#include "../xgs_l2fwd/xgs_l2fwd.c"

static int npu_l2fwd_status(char *buf, size_t len)
{
	return scnprintf(buf, len, "marked=%lu judged=%lu refreshed=%lu", marked, judged, refreshed);
}

/* the policy state number lives in sfos_hooks (npu_sfos.c) */
static int npu_l2fwd_precheck(char *why, size_t len)
{
	return npu_sfos_init(why, len);
}

NPU_SUBSYS_DEFINE(.precheck = npu_l2fwd_precheck, .status = npu_l2fwd_status);
