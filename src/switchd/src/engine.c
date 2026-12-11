/* switchd service core (engine.h). */
#include "engine.h"
#include "facts_live.h"
#include "swd_sha256.h"
#include "io_l2.h"
#include "l2_tx.h"
#include <fcntl.h>
#include <unistd.h>
#include <sys/file.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <math.h>

const char *EV_NAMES[EV_N] = { "link", "fdb", "mdb", "stp", "netifd", "config", "drift", "overrun" };

double now_mono(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static double now_wall(void) { return (double)time(NULL); }

void engine_init(engine *e)
{
	memset(e, 0, sizeof *e);
	e->lua_state = "/var/run/l2ctl";
	e->shadow = 1;
	e->lua_match = -1;
}

static sv *empty_status(void) { return sv_obj(); }

/* STP observation key: "bridge|dev=state;..." sorted */
static void stp_key_of(sv *watch, sv *facts, char *out, size_t n)
{
	sv *keys = sv_arr();
	for (int i = 0; i < sv_len(watch); i++) {
		sv *w = sv_at(watch, i), *devs = sv_get(w, "devices");
		const char *br = sv_gets(w, "bridge");
		sv *b = br ? sv_get(sv_get(facts, "bridges"), br) : NULL;
		for (int k = 0; k < sv_len(devs); k++) {
			const char *d = sv_s(sv_at(devs, k));
			sv *st = b ? sv_get(sv_get(b, "stp_ports"), d) : NULL;
			sv_push(keys, sv_strf("%s|%s=%s", br ? br : "nil", d, st ? NUMTXT(st->u.n) : "nil"));
		}
	}
	int m = sv_len(keys);
	const char **k = ar_alloc(sizeof(char *) * (size_t)(m + 1));
	for (int i = 0; i < m; i++) k[i] = sv_s(sv_at(keys, i));
	sort_strings(k, m);
	sbuf b = { 0 };
	for (int i = 0; i < m; i++) { if (i) sb_puts(&b, ";"); sb_puts(&b, k[i]); }
	snprintf(out, n, "%s", sb_done(&b));
}

static void shadow_compare(engine *e, const char *plan)
{
	size_t n;
	char *s = read_file(ar_printf("%s/lastplan.json", e->lua_state), 8 << 20, &n);
	if (!s) { e->lua_match = -1; e->lua_sha[0] = 0; return; }
	sv *lp = sv_parse(s, n, NULL, 0);
	const char *lt = sv_gets(lp, "plan");
	if (!lt) { e->lua_match = -1; e->lua_sha[0] = 0; return; }
	sha256_hex(lt, strlen(lt), e->lua_sha);
	e->lua_match = plan && !strcmp(plan, lt);
	e->lua_at = now_wall();
}

static sv *live_facts(engine *e, sv *status)
{
	sv *f = facts_collect_live(status, e->sysroot, e->brvlans);
	if (e->passthrough) sv_set(f, "passthrough", e->passthrough());
	sv *ns = e->npu_shaped ? e->npu_shaped() : NULL;
	if (ns) sv_set(f, "npu_shaped", ns);
	return f;
}

int engine_reconcile(engine *e, sv *netifd_status, int full, const char *reason)
{
	double t0 = now_mono();
	arena *ar = arena_new(), *old = arena_use(ar);
	e->reconciles++;
	snprintf(e->last_reason, sizeof e->last_reason, "%s", reason ? reason : "");
	sv *warnings = sv_arr();
	sv *result = NULL;
	char *err = NULL;
	swd_try t;
	SWD_TRY(t) {
		sv *hw = cfg_switchd(&e->loader, warnings);
		int miss;
		sv *net = e->loader.load(&e->loader, "network", &miss);
		sv *status = netifd_status ? sv_copy(netifd_status) : empty_status();
		sv *facts = live_facts(e, status);
		if (e->tguard && !e->shadow && e->l2) {
			/* a guard is installed only for a bridge the plan forwards in hardware once it is guarded */
			sv *use = sv_arr();
			if (sv_len(tguard_candidates(facts))) {
				sv *trial = sv_copy(facts);
				tguard_assume(trial);
				plan_input ti = { hw, net, trial };
				sv *hd = sv_get(plan_build(&ti), "hwdom");
				for (int i = 0; i < sv_len(hd); i++) if (sv_gets(sv_at(hd, i), "bridge")) sv_push(use, sv_str(sv_gets(sv_at(hd, i), "bridge")));
			}
			tguard_sync(e->tguard, facts, use);
		}
		plan_input in = { hw, net, facts };
		result = plan_build(&in);
		SWD_END(t);
	} else {
		SWD_END(t);
		err = strdup(t.msg);
	}
	int rc = 0;
	if (err) {
		e->config_errors++;
		free(e->error);
		e->error = err;
		/* keep the applied state (fail-safe isolation, no fallback to CPU forwarding); active mode takes the
		 * l2-control config-error path (guards kept, STP fail-safe) */
		if (!e->shadow && e->l2) engine_l2_run(e, "reconcile", NULL, ar_printf("command failed: l2-plan\n%s", err));
		arena_use(old);
		arena_free(ar);
		rc = -1;
	} else {
		free(e->error);
		e->error = NULL;
		const char *plan = sv_gets(result, "plan");
		char sha[65] = "";
		if (plan) sha256_hex(plan, strlen(plan), sha);
		if (e->shadow) shadow_compare(e, plan);
		/* switch to the new result first: the active-mode transaction compiles variant plans from it */
		arena_use(old);
		if (e->ar) arena_free(e->ar);
		e->ar = ar;
		e->result = result;
		arena *tmp = arena_new();
		arena_use(tmp);
		int changed = strcmp(sha, e->applied_sha) != 0;
		if (!e->shadow && e->l2) {
			int code = engine_l2_run(e, "reconcile", result, NULL);
			if (code == 0 && e->chip_wait) ;   /* nothing applied yet */
			else if (code == 0) { if (changed) e->applies++; else e->unchanged++; memcpy(e->applied_sha, sha, 65); }
			else { if (strstr(e->run_error, L2_STP_ABORT)) e->apply_deferred++; else e->apply_errors++; rc = -2; }
		} else if (plan && changed) {
			sv *rep = sv_obj();
			int r = e->chip->apply_plan(e->chip, plan, sha, rep);
			if (r == 0) { e->applies++; memcpy(e->applied_sha, sha, 65); }
			else { e->apply_errors++; rc = -2; snprintf(e->run_error, sizeof e->run_error, "%s", e->chip->last_error); }
		} else if (plan) e->unchanged++;
		arena_use(ar);
		arena_free(tmp);
		memcpy(e->plan_sha, sha, 65);
		sv *watch = sv_get(sv_get(result, "stp"), "watch");
		stp_key_of(watch, sv_get(result, "facts"), e->stp_key, sizeof e->stp_key);
		sv *hb = sv_obj();
		sv *hd = sv_get(result, "hwdom");
		for (int i = 0; i < sv_len(hd); i++) if (sv_gets(sv_at(hd, i), "bridge")) sv_set(hb, sv_gets(sv_at(hd, i), "bridge"), sv_bool(1));
		sv *mdb = sv_get(sv_get(result, "multicast"), "mdb");
		for (int i = 0; i < sv_len(mdb); i++) if (sv_gets(sv_at(mdb, i), "bridge")) sv_set(hb, sv_gets(sv_at(mdb, i), "bridge"), sv_bool(1));
		arena_use(old);
		e->warnings = warnings;
		e->stp_watch = watch;
		e->hw_bridges = hb;
	}
	e->last_at = now_wall();
	e->last_ms = (now_mono() - t0) * 1000;
	return rc;
}

sv *engine_facts(engine *e, sv *netifd_status)
{
	sv *status = netifd_status ? sv_copy(netifd_status) : sv_obj();
	sv *f = live_facts(e, status);
	if (e->tguard) tguard_mark(e->tguard, f);
	return f;
}
/* Facts that crossed ubus may carry empty objects as empty arrays. */
static sv *obj_of(sv *v) { return sv_is(v, SV_ARR) && sv_len(v) == 0 ? sv_obj() : v; }
static sv *facts_arg(sv *f)
{
	f = obj_of(f);
	if (!sv_is(f, SV_OBJ)) swd_fail("plan: facts must be a table");
	f = sv_copy(f);
	sv_set(f, "devices", obj_of(sv_get(f, "devices")) ? obj_of(sv_get(f, "devices")) : sv_obj());
	sv *b = obj_of(sv_get(f, "bridges"));
	if (!b) b = sv_obj();
	for (int i = 0; i < sv_nkeys(b); i++) {
		sv *x = sv_val(b, i);
		if (sv_is(x, SV_OBJ) && sv_get(x, "stp_ports")) sv_set(x, "stp_ports", obj_of(sv_get(x, "stp_ports")));
	}
	sv_set(f, "bridges", b);
	return f;
}
sv *engine_plan(engine *e, sv *netifd_status, sv *req)
{
	sv *cfg = req ? obj_of(sv_get(req, "config")) : NULL, *chg = req ? obj_of(sv_get(req, "changes")) : NULL;
	if (cfg && !sv_is(cfg, SV_OBJ)) swd_fail("plan: config must be a table");
	if (chg && !sv_is(chg, SV_OBJ)) swd_fail("plan: changes must be a table");
	int miss;
	sv *hw = cfg && sv_get(cfg, "switchd") ? cfg_reply(sv_get(cfg, "switchd"), "config.switchd") : cfg_switchd(&e->loader, NULL);
	sv *net = cfg && sv_get(cfg, "network") ? cfg_reply(sv_get(cfg, "network"), "config.network") : e->loader.load(&e->loader, "network", &miss);
	if (chg) {
		hw = cfg_overlay(hw, sv_get(chg, "switchd"), "switchd");
		net = cfg_overlay(net, sv_get(chg, "network"), "network");
	}
	sv *facts = req && sv_get(req, "facts") ? facts_arg(sv_get(req, "facts")) : engine_facts(e, netifd_status);
	plan_input in = { hw, net, facts };
	return plan_build(&in);
}

int engine_stp_event(engine *e, const char *bridge, const char *dev, int state)
{
	if (state < 0 || state > 4 || !e->stp_watch) return 0;
	for (int i = 0; i < sv_len(e->stp_watch); i++) {
		sv *w = sv_at(e->stp_watch, i);
		if (!streq(sv_gets(w, "bridge"), bridge)) continue;
		if (!sv_arr_has(sv_get(w, "devices"), dev)) continue;
		char want[128];
		snprintf(want, sizeof want, "%s|%s=%d", bridge, dev, state);
		/* the key already holds the same bridge|dev=state: unchanged */
		const char *k = e->stp_key;
		size_t wl = strlen(want);
		while ((k = strstr(k, want))) { if (k[wl] == ';' || k[wl] == 0) return 0; k += wl; }
		return 1;
	}
	return 0;
}
int engine_watches_bridge(engine *e, const char *bridge) { return e->hw_bridges && sv_has(e->hw_bridges, bridge); }

sv *engine_status(engine *e)
{
	sv *o = sv_obj(), *d = sv_obj(), *ev = sv_obj();
	sv_set(o, "daemon", d);
	char ct[256],cl[256];
	sv_set(d, "stp_fast_ready", sv_bool(e->l2 && e->l2->cut && e->l2->cut->names(e->l2->cut,ct,sizeof ct,cl,sizeof cl)));
	sv_set(d, "mode", sv_str(e->shadow ? "shadow" : "active"));
	sv_set(d, "chip_backend", sv_str(e->chip ? e->chip->name : "none"));
	if (e->chip) {
		if (e->tguard && e->tguard->applied && (*e->tguard->applied || e->tguard->error[0])) sv_set(d, "tcam_guard", tguard_status(e->tguard));
		sv_set(d, "npu_identity", sv_str(e->chip->identity));
		sv_set(d, "asic_command", sv_bool(e->chip->asic_cmd));
		sv_set(d, "channel_batches", sv_num((double)e->chip->tx_batches));
		sv_set(d, "channel_errors", sv_num((double)e->chip->tx_errors));
		if (e->chip->seen && e->chip->last_error[0]) sv_set(d, "channel_last_error", sv_str(e->chip->last_error));
	}
	sv_set(d, "board", sv_str(BD ? BD->model : "unknown"));
	sv_set(d, "board_known", sv_bool(BD && BD->known));
	if (BD && BD->reason) sv_set(d, "board_reason", sv_str(BD->reason));
	sv_set(d, "reconciles", sv_num(e->reconciles));
	sv_set(d, "applies", sv_num(e->applies));
	sv_set(d, "apply_errors", sv_num(e->apply_errors));
	sv_set(d, "apply_deferred", sv_num(e->apply_deferred));
	sv_set(d, "config_errors", sv_num(e->config_errors));
	sv_set(d, "unchanged", sv_num(e->unchanged));
	sv_set(d, "last_at", sv_num(e->last_at));
	sv_set(d, "last_ms", sv_num(floor(e->last_ms * 10) / 10));
	sv_set(d, "last_reason", sv_str(e->last_reason));
	sv_set(d, "plan_sha", sv_str(e->plan_sha));
	sv_set(d, "applied_sha", sv_str(e->applied_sha));
	if (e->error) sv_set(d, "error", sv_str(e->error));
	for (int i = 0; i < EV_N; i++) sv_set(ev, EV_NAMES[i], sv_num(e->events[i]));
	sv_set(d, "events", ev);
	sv *w = e->warnings ? sv_copy(e->warnings) : sv_arr();
	if (BD && !BD->known) sv_push(w, sv_strf("board: identification failed (%s)", BD->reason ? BD->reason : "unknown"));
	if (sv_len(w)) sv_set(d, "warnings", w);
	if (!e->shadow && e->l2) {
		sv *a = sv_obj();
		sv_set(a, "runs", sv_num(e->l2_runs)); sv_set(a, "failures", sv_num(e->l2_failures)); sv_set(a, "lock_busy", sv_num(e->l2_skipped)); sv_set(a, "stp_cuts", sv_num(__atomic_load_n(&e->stp_cuts,__ATOMIC_RELAXED)));
		sv_set(a, "last_action", sv_str(e->l2_action)); sv_set(a, "last_exit", sv_num(e->l2_code));
		if (e->l2->lag_path) sv_set(a, "lag_follow", sv_str(e->l2->lag_path));
		sv_set(d, "l2_control", a);
	}
	if (e->shadow) {
		sv *s = sv_obj();
		sv_set(s, "lua_plan_sha", sv_str(e->lua_sha));
		sv_set(s, "match", e->lua_match < 0 ? sv_str("unknown") : sv_bool(e->lua_match));
		sv_set(d, "shadow", s);
	}
	sv_set(o, "mode", e->result ? sv_copy(sv_get(e->result, "mode")) : NULL);
	sv_set(o, "enabled", e->result ? sv_copy(sv_get(e->result, "enabled")) : NULL);
	return o;
}

/* /var/lock/l2ctl.lock: fdb-sync does not wait, the rest waits at most 300 s */
static int l2_lock(engine *e, int wait_s)
{
	int fd = open(e->l2_lock ? e->l2_lock : "/var/lock/l2ctl.lock", O_RDWR | O_CREAT | O_CLOEXEC, 0600);
	if (fd < 0) return -2;
	for (int n = 0;; n++) {
		if (flock(fd, LOCK_EX | LOCK_NB) == 0) return fd;
		if (n >= wait_s) { close(fd); return -1; }
		sleep(1);
	}
}
int engine_l2_run(engine *e, const char *action, sv *result, const char *plan_err)
{
	if (!e->l2) return 1;
	if (e->tguard && !strncmp(action, "restore", 7)) tguard_clear(e->tguard);   /* the baseline has no guards */
	int fd = l2_lock(e, strcmp(action, "fdb-sync") ? 300 : 0);
	if (fd == -1) { e->l2_skipped++; snprintf(e->run_error, sizeof e->run_error, "l2ctl lock held by another run"); return -1; }
	arena *ar = arena_new(), *old = arena_use(ar);
	e->l2->plan_json = result ? sv_json(result, 0) : NULL;
	e->l2->plan_err = plan_err ? ar_strdup(plan_err) : (result || e->l2->plan_live ? NULL : "command failed: l2-plan\nno plan");
	e->l2->io.chip_wait = e->chip_wait;
	int code = l2c_main(&e->l2->io, action);
	e->l2->plan_json = e->l2->plan_err = NULL;
	arena_use(old);
	arena_free(ar);
	if (fd >= 0) close(fd);
	e->l2_code = code;
	snprintf(e->l2_action, sizeof e->l2_action, "%s", action);
	e->l2_runs++;
	if (code) {
		e->l2_failures++;
		/* one syslog line: the l2-control text carries NPU output lines */
		snprintf(e->run_error, sizeof e->run_error, "%s", e->l2->io.error);
		for (char *p = e->run_error; *p; p++) if (*p == '\n') *p = ' ';
	}
	return code;
}
sv *engine_l2_status(engine *e)
{
	if (!e->shadow && e->l2) {
		/* active mode: switchd writes the status file itself (same directory and format as l2ctl status) */
		free(e->l2->last_out); e->l2->last_out = NULL;
		arena *ar = arena_new(), *old = arena_use(ar);
		l2c_main(&e->l2->io, "status");
		arena_use(old); arena_free(ar);
		const char *t = e->l2->last_out;
		sv *o = t ? sv_parse(t, strlen(t), NULL, 0) : NULL;
		if (!o) o = sv_obj();
		sv_set(o, "switchd", sv_get(engine_status(e), "daemon"));
		return o;
	}
	/* shadow mode: the chip owner is still l2-control; forward its status with a switchd block */
	sv *o = sv_obj();
	size_t n;
	char *s = read_file(ar_printf("%s/status.json", e->lua_state), 8 << 20, &n);
	sv *st = s ? sv_parse(s, n, NULL, 0) : NULL;
	if (st) sv_set(o, "status", st);
	s = read_file(ar_printf("%s/applied.json", e->lua_state), 8 << 20, &n);
	sv *a = s ? sv_parse(s, n, NULL, 0) : NULL;
	if (a) {
		sv *x = sv_obj();
		sv_set(x, "isolated", sv_get(a, "isolated")); sv_set(x, "vlans", sv_get(a, "vlans"));
		sv_set(x, "reason", sv_get(a, "reason")); sv_set(x, "at", sv_get(a, "at"));
		sv_set(o, "applied", x);
	}
	sv_set(o, "baseline", sv_bool(read_file("/etc/switchd/asic-baseline.txt", 1, NULL) != NULL));
	sv_set(o, "switchd", sv_get(engine_status(e), "daemon"));
	return o;
}
