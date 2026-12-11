/* TCAM guards: when npu.ko's bridge verdict is "filter" only because of rules with an address
 * prefix (facts ip_filter.<family>.guards), the switch chip traps the frames of those prefixes to
 * the CPU and may forward the rest of the bridge directly. A guard exists only for a bridge the
 * plan would otherwise forward in hardware, in the chip (asic tcam ...) and as a kernel exemption
 * (npu.ko hwdom_guards: trapped frames are not marked as already forwarded). Any step that fails
 * leaves no guard, and the bridge keeps its host-ip-firewall reason. */
#ifndef SWITCHD_L2_TCAM_GUARD_H
#define SWITCHD_L2_TCAM_GUARD_H
#include "l2.h"
#include "chip.h"

typedef struct tguard {
	chip *chip;
	const char *root;            /* sysfs prefix (tests) */
	sv *(*local4)(void);         /* local IPv4 prefixes "a.b.c.d/len" (route type local); NULL = unknown */
	char *applied;               /* JSON of the installed set, "" = none, NULL = not known yet (malloc) */
	char error[200];
	int addr_watch;              /* a guard follows the local addresses: address events recompile */
	long installs, failures;
} tguard;

/* bridges with a guard line in their verdict (string array) */
sv *tguard_candidates(sv *facts);
/* marks every candidate as guarded: the trial compile that tells which bridges would use one */
void tguard_assume(sv *facts);
/* {bridges = {br = {entries, kernel, mask}}, entries = ["spv kind vid plen a0..a7"], kernel = text, mask};
 * bridges that cannot be guarded are left out, with the reason in skipped */
sv *tguard_want(sv *facts, sv *bridges, sv *local4, sv *skipped);
/* installs the guards of these bridges (removes the rest) and marks the guarded families in facts */
void tguard_sync(tguard *g, sv *facts, sv *bridges);
/* marks the families whose guard is installed as it stands in these facts (dry runs) */
void tguard_mark(tguard *g, sv *facts);
void tguard_clear(tguard *g);
sv *tguard_status(tguard *g);
#endif
