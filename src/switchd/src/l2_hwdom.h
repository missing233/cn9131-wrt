/* hwdom (CPU copy suppression) and the asic-hardware+cpu enable/withdraw transaction. ops come from
 * the daemon: members parameter, chip download with before/after hooks.
 * Invariant: every pair the chip forwards directly is marked in the kernel at every instant. Marks
 * grow before the chip write and shrink after it; a port changing domain is staged. */
#ifndef SWITCHD_L2_HWDOM_H
#define SWITCHD_L2_HWDOM_H
#include "l2.h"
#include <ctype.h>
#include <stdlib.h>

/* size of the err buffer ops callbacks write (l2-control chip errors run to about 620 bytes) */
#define HWDOM_ERR 2048
#define HOOK_BEFORE 1
#define HOOK_AFTER 2
typedef struct hwdom_ops {
	const char *(*read_members)(void *ud);                         /* NULL = module not loaded */
	int (*write_members)(void *ud, const char *s, char *err);       /* non-zero = failure */
	int (*bridge_port)(void *ud, const char *dev, const char *br); /* dev is a port of bridge br right now */
	/* returns the groups the chip forwards now; NULL on failure with err set, *rolled = 1 rolled back
	 * / 0 unknown / -1 not given */
	sv *(*chip)(void *ud, const char *kind, sv *force, int hooks, void *hctx, char *err, int *rolled);
	void (*save_chip)(void *ud, sv *groups);
	int (*fdb)(void *ud, sv *groups, char *err);
	void (*prefdb)(void *ud, sv *groups);                           /* may be NULL */
	int (*chip_restore)(void *ud, char *err);
	int armed;
	void *ud;
} hwdom_ops;
int hwdom_hook_before(void *hctx);                 /* 0 = abort the download */
int hwdom_hook_after(void *hctx, sv *groups);

char *svc_hwdom_members(sv *groups);
sv *svc_hwdom_parse(const char *text);
int svc_hwdom_same_set(sv *groups, sv *parsed);
int svc_hwdom_verify(sv *groups, sv *parsed, const hwdom_ops *ops, sv **bad);
char *svc_hwdom_group_key(sv *g);
char *svc_hwdom_key(sv *groups);
sv *svc_hwdom_transition(sv *cur, sv *target);
sv *svc_hwdom_premarks(sv *cur, sv *target);          /* NULL = a port changes domain */
int svc_hwdom_subset(sv *a, sv *b);
int svc_hwdom_set(const hwdom_ops *ops, sv *groups, sv **bad, const char **why);
sv *svc_hwdom_txn(const hwdom_ops *ops, sv *cur, sv *target, int need_chip);
int svc_hwdom_withdraw(const hwdom_ops *ops, const char **why);
#endif
