/*
 * npud daemon context: one per process, used only by the worker thread (all control
 * code runs there; the uloop thread only collects events and answers ubus from the
 * published snapshots, see main.c).
 */
#ifndef NPUD_DAEMON_H
#define NPUD_DAEMON_H
#include "acio.h"
#include "bootready.h"
#include "conf.h"
#include "npuchan.h"
#include "sfp_speed.h"

typedef struct npud_ctx {
	conf *cf;
	npuchan chan;
	acio *io;                    /* device I/O (io_sys.c) or a test acio */
	struct accel_paths ap;
	char state_dir[256];         /* npud's own state (rss.json, sfp cache, …) */
	char usfp_log[256];          /* persistent watchdog records (/etc/npu/usfp-crash.log) */
	char usfp_run[256];          /* watchdog run state dir (/var/run/usfp-watch) */
	char led_fault[256];         /* /sys/module/npu/parameters/leds_fault */
	char sfp_proc[128];          /* /proc/npu/sfp (ethtool -m provider) */
	lt *rss;                     /* {active=, last=, error=} */
	int rss_reconcile;
	lt *steer;                   /* {state=, active=, tunnels=, rules=, error=} */
	int steer_reconcile;
	lt *uw;
	int fault_restored;          /* the fault latch of the records was re-applied (first tick) */
	lt *sfp;
	spd_cage spd[4];             /* NPU SFP+ cages, board order */
	struct { char module[96]; unsigned char a0[128]; } spd_ee[4];   /* A0 of the module in each NPU cage */
	lt *spd_view;                /* port -> speed status, merged into the SFP status */
	char na2500[40];             /* NetAgent 2500 fix as the agent last reported it */
	int npu_missing;             /* NPU board without npu.ko loaded (npumod.c) */
	double (*uptime)(struct npud_ctx *);
	lt *(*kmsg)(struct npud_ctx *);       /* kernel log text ("[ts] line") */
	int (*npu_link)(struct npud_ctx *);   /* NPU management link alive (no ssh) */
	void (*reboot)(struct npud_ctx *);
	void (*syslog)(struct npud_ctx *, int prio, const char *msg);
	lt *(*xfrm_policies)(struct npud_ctx *);   /* NETLINK_XFRM policy dump (xfrm_nl.c), NULL when it failed */
	int (*link_get)(struct npud_ctx *, const char *dev, spd_mode *m);   /* ETHTOOL_GLINKSETTINGS, 0 ok */
	int (*link_set)(struct npud_ctx *, const char *dev, spd_mode m);    /* ETHTOOL_SLINKSETTINGS, full duplex */
} npud_ctx;

/* rss.c — RSS single-queue / parser inner-hash fix over guarded ML2 */
int rss_reconcile(npud_ctx *x, const char *identity);
int rss_restore_all(npud_ctx *x);
lt *rss_status_text(npud_ctx *x, const char *tool, int *ok);     /* "XGS_RSS_RESULT=0 STATUS=n CHANNEL=ctl" */
lt *rss_status(npud_ctx *x);

/* rss.c helpers shared with steer.c: a channel batch (reply lines without the header or NULL + *err),
 * "OK n" parsing, the PP2 gate check, the x86 transaction lock */
lt *rss_batch(npud_ctx *x, const char *text, lt **err);
int rss_okval(const lt *line, double *v);
int rss_guard_ready(npud_ctx *x, lt **err);
int rss_lock(npud_ctx *x);
void rss_unlock(npud_ctx *x);

/* xfrm.c / steer.c — IPsec per-tunnel RX queue steering through xgssteer_* of the agent */
int xfrm_parse_policies(const void *buf, size_t len, lt *out);   /* NEWPOLICY messages → tables appended to out */
lt *steer_plan(const lt *policies);                               /* {tunnels=[{peer,sels=[{dst,plen}]}], skipped=n} */
lt *steer_batch_text(const lt *plan);
int steer_reconcile(npud_ctx *x, const char *identity);          /* 0 done (state recorded), -1 retry later */
int steer_restore(npud_ctx *x);
int steer_switch_off(npud_ctx *x);                                /* acceleration master switch off: restore and record state */
int steer_hits(npud_ctx *x);                                      /* read rule hit counters into the status */
lt *steer_status(npud_ctx *x);

/* usfpd.c — USFP watchdog runner (xgs-usfp-watch) */
lt *usfpd_config(npud_ctx *x);
int usfpd_tick(npud_ctx *x);                 /* one observe+step+act; returns interval s */
lt *usfpd_status(npud_ctx *x);
void usfpd_ack(npud_ctx *x);

/* sfpd.c — SFP F1/F2 service (sfpctl) */
lt *sfpd_status(npud_ctx *x, int fresh);
int sfpd_apply(npud_ctx *x);
int sfp_manual(npud_ctx *x, const lt *cage, const char *port, int *speed, int *an, lt *warn);
double sfpd_speed(npud_ctx *x);              /* NPU cage speed step; seconds until the next one is due, 0 none */

/* npumod.c — npu.ko presence on an NPU board */
int npumod_check(npud_ctx *x);               /* 1 loaded (or no NPU on the board); logs each change once */
lt *npumod_accel_status(void);               /* accel "status" while npu.ko is missing */

lt *npud_read(npud_ctx *x, const char *path);
int npud_write(npud_ctx *x, const char *path, const char *data);
#endif
