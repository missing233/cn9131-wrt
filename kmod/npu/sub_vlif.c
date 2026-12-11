// SPDX-License-Identifier: GPL-2.0
/* npu.ko subsystem vlif: NPU LIFs for bridged (port, VLAN) pairs. */
#define NPU_SUB vlif
#include "npu_sub.h"
#include "../vlif/vlif.c"

static int npu_vlif_status(char *buf, size_t len)
{
	return scnprintf(buf, len, "entries=%u on_demand=%u", count, dyn_count);
}

/* fw_fp_delete_lif is resolved through kallsyms and usfp_firewall is held (npu_sfos.c) */
static int npu_vlif_precheck(char *why, size_t len)
{
	return npu_sfos_init(why, len);
}

NPU_SUBSYS_DEFINE(.precheck = npu_vlif_precheck, .status = npu_vlif_status);
