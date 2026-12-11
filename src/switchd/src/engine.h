/* switchd service core, independent of ubus/uloop/netlink: read config, collect facts, compile the
 * plan, compare with the applied one, run the chip transaction. */
#ifndef SWITCHD_ENGINE_H
#define SWITCHD_ENGINE_H
#include "l2.h"
#include "config.h"
#include "chip.h"
#include "l2_tcam_guard.h"

enum { EV_LINK, EV_FDB, EV_MDB, EV_STP, EV_NETIFD, EV_CONFIG, EV_DRIFT, EV_OVERRUN, EV_N };
extern const char *EV_NAMES[EV_N];

typedef struct engine {
	cfg_loader loader;
	chip *chip;
	int shadow;                 /* 1 = compile and compare only, never write the chip */
	int chip_wait;              /* 1 = no NPU answer yet: a reconcile does its kernel side only */
	const char *sysroot;        /* sysfs prefix (tests) */
	sv *(*brvlans)(void);       /* kernel bridge VLAN table (nl_l2.c l2nl_brvlans) */
	sv *(*passthrough)(void);   /* {front port = passthrough kind} from npud in_use; NULL: none */
	sv *(*npu_shaped)(void);    /* npud's shaping on switch ports: {known, entries} once it answered, {wanted} before (qos.c); NULL: none */
	tguard *tguard;             /* TCAM guards (active mode on the device); NULL: none */
	const char *lua_state;      /* /var/run/l2ctl (shadow comparison, l2_status) */
	/* last result (own arena) */
	arena *ar;
	sv *result, *warnings;
	char *error;                /* last config/compile error (malloc) */
	char plan_sha[65], applied_sha[65];
	char stp_key[1024];
	sv *stp_watch;              /* [{vid,bridge,devices}] (in ar) */
	sv *hw_bridges;             /* bridges relevant to hwdom/mdb (in ar) */
	double last_at, last_ms;
	char last_reason[64];
	long reconciles, applies, apply_errors, config_errors, unchanged;
	long apply_deferred;         /* chip writes deferred because Linux STP moved a port meanwhile (not errors) */
	long events[EV_N];
	/* active mode (l2_control.c + io_l2.c): device I/O, last exit code and action */
	struct l2dev *l2;
	int l2_code;
	char l2_action[16];
	char run_error[512];        /* reason of the last failed l2-control run or chip plan apply */
	long l2_runs, l2_failures, l2_skipped, stp_cuts;
	const char *l2_lock;        /* default /var/lock/l2ctl.lock */
	int lua_match;              /* -1 unknown / 0 differ / 1 same */
	char lua_sha[65];
	double lua_at;
} engine;

void engine_init(engine *e);
/* netifd_status = ubus network.device status reply (NULL = empty). Every reconcile reads all facts;
 * full (configuration, npu.ko or brnf events) is the caller's own bookkeeping (LED reload). */
int engine_reconcile(engine *e, sv *netifd_status, int full, const char *reason);
/* Live facts (l2-plan --facts), in the caller's arena. */
sv *engine_facts(engine *e, sv *netifd_status);
/* Dry-run plan (l2-plan [--stdin]). req may be NULL or
 *   {config={switchd=reply?, network=reply?}, changes={switchd={...}?, network={...}?}, facts=facts?}
 * where missing parts are the committed config / live facts. In the caller's arena. */
sv *engine_plan(engine *e, sv *netifd_status, sv *req);
sv *engine_status(engine *e);           /* daemon status (caller's arena) */
sv *engine_l2_status(engine *e);        /* l2ctl status output plus the switchd block */
/* events: 1 = full recompile needed */
int engine_stp_event(engine *e, const char *bridge, const char *dev, int state);
int engine_watches_bridge(engine *e, const char *bridge);
double now_mono(void);
/* active mode: run one l2-control action (reconcile|fdb-sync|restore|mc-failsafe|status); returns
 * the exit code, -1 = lock busy (fdb-sync skipped) */
int engine_l2_run(engine *e, const char *action, sv *result, const char *plan_err);
#endif
