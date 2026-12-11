/* Boot readiness summary for the switchd status lamp; npud only reports. */
#include "bootready.h"
#include "npuchan.h"
#include "acio.h"
#include <string.h>

static int one_of(const char *s, const char *const *set)
{
	for (; *set; set++) if (s && !strcmp(s, *set)) return 1;
	return 0;
}

lt *npud_boot_ready(const lt *board, const lt *chan, const lt *rss, const lt *accel, const lt *usfp)
{
	static const char *const rss_ok[] = { "active", "disabled", "board-unsupported", NULL };
	static const char *const accel_ok[] = { "active", "off", "off-by-user", "disabled", "board-unsupported", "policy-blocked", NULL };
	static const char *const usfp_bad[] = { "crashed", "npu-unreachable", "usfp-never-started", NULL };
	lt *pending = lt_tab();

	/* no board table matched the NPU part number or DMI: there is no manual override */
	if (!lt_truthy(lt_get(board, "known"))) lt_pushs(pending, "board:failed");
	/* down past the grace: the NPU or ML2 is broken, not still starting */
	if (!lt_truthy(lt_get(chan, "up"))) lt_pushs(pending, lt_getn(chan, "down_s", 0) >= NPUCHAN_DOWN_FAILED_S ? "channel:failed" : "channel");
	/* the NPU runs another firmware than this image's, or the last sysupgrade's NPU flash failed;
	 * nothing flashes it at boot */
	const char *run = lt_gets(chan, "running_firmware"), *want = lt_gets(chan, "expected_firmware");
	if (lt_gets(chan, "firmware_flash") || (run && want && strcmp(run, want))) lt_pushs(pending, "npu-firmware:failed");
	const char *r = lt_gets(rss, "state");
	const char *a = lt_gets(lt_get(accel, "status"), "phase");
	/* npu.ko missing on an NPU board is a device fault, not a step still to come */
	if ((r && !strcmp(r, NPUMOD_STATE)) || (a && !strcmp(a, NPUMOD_STATE))) lt_pushs(pending, "npu-module:failed");
	else {
		if (r && !strcmp(r, "error")) lt_pushs(pending, "rss:failed");
		else if (!one_of(r, rss_ok)) lt_pushs(pending, "rss");
		/* a reload or policy recompute passes through waiting/error/backoff: only a failure that
		 * outlasted the backoff ramp is one */
		const lt *st = lt_get(accel, "status");
		if (a && (!strcmp(a, "error") || !strcmp(a, "backoff")) && lt_getn(st, "failures", 0) >= ACCEL_FAILED_AFTER) lt_pushs(pending, "accel:failed");
		/* every WAN refused (gateway not answering, link down, unsupported underlay...): it forwards in software */
		else if (a && !strcmp(a, "waiting") && !lt_empty(lt_get(st, "refused"))) lt_pushs(pending, "accel:wan");
		else if (!one_of(a, accel_ok)) lt_pushs(pending, "accel");
	}
	/* the watchdog's transient states (grace, suspect, cooldown) are not failures */
	const char *u = lt_gets(usfp, "state");
	if (one_of(u, usfp_bad)) lt_pushs(pending, "usfp:failed");

	lt *t = lt_tab();
	lt_set(t, "ready", lt_bool(lt_len(pending) == 0));
	lt_set(t, "pending", pending);
	/* the offload gate also stops npu.ko l2fwd: switchd redraws its port paths when it changes */
	lt_set(t, "offload", lt_copy(lt_get(lt_get(accel, "status"), "offload_live")));
	return t;
}
