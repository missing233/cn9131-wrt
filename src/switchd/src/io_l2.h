/* Device implementation of l2io (io_l2.c). */
#ifndef SWITCHD_IO_L2_H
#define SWITCHD_IO_L2_H
#include "l2_tx.h"
#include "chip.h"
#include "stpcut.h"
#include <stdio.h>
#include <sys/types.h>

#define L2DEV_TXN "/usr/sbin/policy-transaction"
#define L2DEV_STAGED 16
typedef struct l2dev l2dev;
struct l2dev {
	l2io io;
	chip *chip;
	cut_xport *cut;                   /* STP blocking cut transport; NULL = none */
	const char *root;                 /* path prefix (tests); "" / NULL = real / */
	const char *plan_json;            /* this round's plan result (set by the engine) */
	const char *plan_err;             /* or the compile error text (set by the engine) */
	/* neither set (fdb-sync reconciling on an STP/topology change): compile now from live facts, like l2-plan;
	 * returns the JSON, or NULL with *err */
	char *(*plan_live)(l2dev *d, char **err);
	char *staged_path[L2DEV_STAGED], *staged_text[L2DEV_STAGED];
	int staged_next;
	char *lag_path, *lag_text;        /* LAG watcher (ticked by the daemon) */
	char *armed; int armed_on, armed_rc;
	pid_t txn_pid; int txn_in, txn_out;
	char *last_out;                   /* output of the status action */
	FILE *logf;
	const char *logpath;              /* logf reopened here after rotation (256 KiB, one .1), like l2-watch */
	int no_syslog;
	/* test hooks: subprocess commands, policy transaction (begin=1 -> 0/-1; begin=0 -> exit code) */
	int (*run)(l2dev *d, const char *cmd, int timeout_ms, char **out);
	/* in-process netlink/ioctl for the ip/bridge commands it recognises (nl_l2.c): rc, or -2 = not handled */
	int (*native)(const char *cmd, char **out);
	int (*txn_hook)(l2dev *d, int begin, int rc, char **err);
	const char *(*members_read)(l2dev *d);              /* NULL = module missing */
	int (*members_write)(l2dev *d, const char *text);   /* non-zero = rejected */
	const char *(*l2port_read)(l2dev *d, const char *param);              /* NULL = module missing */
	int (*l2port_write)(l2dev *d, const char *param, const char *value);  /* non-zero = rejected */
	void *ud;
};
void l2dev_init(l2dev *d, chip *c, const char *root);
int l2dev_lag_tick(l2dev *d);
#endif
