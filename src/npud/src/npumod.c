/* npu.ko presence. The offload subsystems, the NPU channel device and the RSS, steering and SFP
 * paths all live in it; a board with an NPU but no npu.ko loaded is a device fault: npud reports
 * it and sends nothing to the kernel modules or the NPU. Boards without an NPU never get here. */
#include "daemon.h"
#include "npud.h"
#include <stdio.h>
#include <syslog.h>

#define NPU_MODULE_DIR "/sys/module/npu"

static void mark(lt **slot, const char *state)
{
	if (!*slot) *slot = lt_tab();
	lt_sets(*slot, "state", state);
}

int npumod_check(npud_ctx *x)
{
	int missing = lt_truthy(lt_get(board_active(), "npu_present")) && !x->io->access(x->io, NPU_MODULE_DIR);
	if (missing && !x->npu_missing) {
		x->syslog(x, LOG_ERR, "npu.ko not loaded (" NPU_MODULE_DIR " missing): offload, NPU channel, RSS, steering and SFP service stay off");
		mark(&x->rss, NPUMOD_STATE);
		mark(&x->steer, NPUMOD_STATE);
		lt_unref(x->sfp);
		x->sfp = lt_tab(); lt_set(x->sfp, "ok", LT_FALSE); lt_sets(x->sfp, "error", NPUMOD_STATE);
	} else if (!missing && x->npu_missing) {
		x->syslog(x, LOG_NOTICE, "npu.ko loaded: resuming offload, NPU channel, RSS, steering and SFP service");
		mark(&x->rss, "pending");
		mark(&x->steer, "pending");
		lt_unref(x->sfp); x->sfp = NULL;
	}
	x->npu_missing = missing;
	return !missing;
}

lt *npumod_accel_status(void)
{
	lt *s = lt_tab();
	lt_sets(s, "phase", NPUMOD_STATE);
	lt_sets(s, "reason", "npu.ko not loaded");
	return s;
}
