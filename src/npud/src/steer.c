/* IPsec per-tunnel RX queue steering, control plane half (the PP2 half is xgssteer_* in the agent).
 * Steering only picks the queue of traffic forwarded anyway: a failure costs throughput, never
 * correctness. */
#include "daemon.h"
#include "xfrm_abi.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#define RETRY_MIN_S 3      /* the worker's own retry period */
#define RETRY_MAX_S 300

static void logx(npud_ctx *x, int prio, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void logx(npud_ctx *x, int prio, const char *fmt, ...)
{
	char b[1024]; va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof(b), fmt, ap); va_end(ap);
	if (x->syslog) x->syslog(x, prio, b);
}

static int ip4_value(const char *s, unsigned *v)
{
	unsigned a, b, c, d; char tail;
	if (!s || sscanf(s, "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail) != 4 || (a | b | c | d) > 255) return -1;
	*v = a << 24 | b << 16 | c << 8 | d;
	return 0;
}
static int cmp_num(const lt *a, const lt *b, void *ud) { return lt_getn(a, (const char *)ud, 0) < lt_getn(b, (const char *)ud, 0) ? -1 : lt_getn(a, (const char *)ud, 0) > lt_getn(b, (const char *)ud, 0); }

/* Outbound tunnel-mode IPv4 policies grouped by peer, peers and selectors in address order
 * (a stable order keeps the batch and the status identical for the same policy set). */
lt *steer_plan(const lt *policies)
{
	lt *plan = lt_tab(), *tunnels = lt_tab(), *by_peer = lt_tab();
	int skipped = 0;
	size_t n = policies ? lt_len(policies) : 0;
	for (size_t i = 1; i <= n; i++) {
		lt *p = lt_geti(policies, (double)i);
		if (lt_getn(p, "dir", -1) != XFRM_POLICY_OUT || lt_getn(p, "action", -1) != XFRM_POLICY_ALLOW || lt_getn(p, "mode", -1) != XFRM_MODE_TUNNEL) continue;
		unsigned peer, dst;
		if (lt_getn(p, "family", 0) != 2 || lt_getn(p, "peer_family", 0) != 2 || ip4_value(lt_gets(p, "peer"), &peer) || ip4_value(lt_gets(p, "dst"), &dst)) { skipped++; continue; }
		unsigned plen = (unsigned)lt_getn(p, "dplen", 0);
		if (plen > 32) { skipped++; continue; }
		dst &= plen ? 0xffffffffU << (32 - plen) : 0;
		lt *t = lt_get(by_peer, lt_gets(p, "peer"));
		if (!t) {
			t = lt_tab();
			lt_sets(t, "peer", lt_gets(p, "peer")); lt_setn(t, "peer_value", peer); lt_set(t, "sels", lt_tab());
			lt_set(by_peer, lt_gets(p, "peer"), t);
			lt_push(tunnels, lt_ref(t));
		}
		lt *sels = lt_get(t, "sels");
		double key = (double)dst * 64 + plen;
		int dup = 0;
		for (size_t k = 1; k <= lt_len(sels) && !dup; k++) dup = lt_getn(lt_geti(sels, (double)k), "key", -1) == key;
		if (dup) continue;
		lt *s = lt_tab();
		lt_set(s, "dst", lt_strf("%u.%u.%u.%u", dst >> 24, (dst >> 16) & 255, (dst >> 8) & 255, dst & 255));
		lt_setn(s, "plen", plen); lt_setn(s, "key", key);
		lt_push(sels, s);
	}
	lt_unref(by_peer);
	lt_sort(tunnels, cmp_num, "peer_value");
	for (size_t i = 1; i <= lt_len(tunnels); i++) lt_sort(lt_get(lt_geti(tunnels, (double)i), "sels"), cmp_num, "key");
	lt_set(plan, "tunnels", tunnels);
	lt_setn(plan, "skipped", skipped);
	return plan;
}

static void plan_key(const lt *plan, lbuf *b)
{
	lt *tunnels = lt_get(plan, "tunnels");
	for (size_t i = 1; i <= lt_len(tunnels); i++) {
		lt *t = lt_geti(tunnels, (double)i), *sels = lt_get(t, "sels");
		lb_addf(b, "%s%s:", i > 1 ? ";" : "", lt_gets(t, "peer"));
		for (size_t k = 1; k <= lt_len(sels); k++) lb_addf(b, "%s%s/%.0f", k > 1 ? "," : "", lt_gets(lt_geti(sels, (double)k), "dst"), lt_getn(lt_geti(sels, (double)k), "plen", 0));
	}
}

/* One batch: load, begin, per tunnel "steer-peer addr q" then "steer-sel addr plen 1-q", commit. */
lt *steer_batch_text(const lt *plan)
{
	lbuf b; lb_init(&b);
	lb_adds(&b, "steer-begin\n");
	lt *tunnels = lt_get(plan, "tunnels");
	for (size_t i = 1; i <= lt_len(tunnels); i++) {
		lt *t = lt_geti(tunnels, (double)i), *sels = lt_get(t, "sels");
		double q = lt_getn(t, "dec_queue", 0);
		lb_addf(&b, "steer-peer %.0f %.0f\n", lt_getn(t, "peer_value", 0), q);
		for (size_t k = 1; k <= lt_len(sels); k++) {
			unsigned dst; ip4_value(lt_gets(lt_geti(sels, (double)k), "dst"), &dst);
			lb_addf(&b, "steer-sel %u %.0f %.0f\n", dst, lt_getn(lt_geti(sels, (double)k), "plen", 0), 1 - q);
		}
	}
	lb_adds(&b, "steer-commit\n");
	return lb_lt(&b);
}

/* Decrypt queue per peer: kept from the previous plan, a new peer takes the queue with
 * fewer peers (tie → 0). queues = {peer → q} of the current plan. */
static void assign_queues(lt *queues, lt *plan)
{
	lt *tunnels = lt_get(plan, "tunnels"), *next = lt_tab();
	int load[2] = { 0, 0 };
	for (size_t i = 1; i <= lt_len(tunnels); i++) {
		lt *t = lt_geti(tunnels, (double)i), *q = lt_get(queues, lt_gets(t, "peer"));
		if (lt_isnum(q)) { lt_setn(t, "dec_queue", lt_n(q)); load[(int)lt_n(q)]++; }
	}
	for (size_t i = 1; i <= lt_len(tunnels); i++) {
		lt *t = lt_geti(tunnels, (double)i);
		if (!lt_hasn(t, "dec_queue")) { int q = load[1] < load[0]; lt_setn(t, "dec_queue", q); load[q]++; }
		lt_setn(t, "enc_queue", 1 - lt_getn(t, "dec_queue", 0));
		lt_setn(next, lt_gets(t, "peer"), lt_getn(t, "dec_queue", 0));
	}
	size_t it = 0; lt *k, *v;
	while (lt_next(queues, &it, &k, &v)) {}
	lt *old = lt_shallow(queues);
	it = 0;
	while (lt_next(old, &it, &k, &v)) lt_setk(queues, lt_copy(k), NULL);
	lt_unref(old);
	it = 0;
	while (lt_next(next, &it, &k, &v)) lt_setk(queues, lt_copy(k), lt_copy(v));
	lt_unref(next);
}

/* Rules in place as "steer-rule i" lines: [{kind, addr, plen, queue, hits=[i0,i1]}] or NULL + *err. */
static lt *rule_rows(npud_ctx *x, lt **err)
{
	lt *l = rss_batch(x, "steer-status\n", err);
	if (!l) return NULL;
	double n = 0;
	int ok = rss_okval(lt_geti(l, 1), &n) && n >= 0;
	lt_unref(l);
	lt *rows = lt_tab();
	if (!ok) return rows;   /* -30/-31: the next plan rewrites every rule anyway */
	lbuf q; lb_init(&q);
	for (int i = 0; i < (int)n && i < 256; i++) lb_addf(&q, "steer-rule %d\n", i);
	lt *r = n > 0 ? rss_batch(x, lb_cstr(&q), err) : lt_tab();
	lb_free(&q);
	if (!r) { lt_unref(rows); return NULL; }
	for (size_t i = 1; i <= lt_len(r); i++) {
		unsigned kind, a, plen, qd, h0, h1;
		if (!lt_s(lt_geti(r, (double)i)) || sscanf(lt_s(lt_geti(r, (double)i)), "OK %u %u %u %u %u %u", &kind, &a, &plen, &qd, &h0, &h1) != 6) continue;
		lt *row = lt_tab();
		lt_set(row, "addr", lt_strf("%u.%u.%u.%u", a >> 24, (a >> 16) & 255, (a >> 8) & 255, a & 255));
		lt_sets(row, "kind", kind == 1 ? "peer" : "selector"); lt_setn(row, "plen", plen); lt_setn(row, "queue", qd);
		lt *hits = lt_tab(); lt_push(hits, lt_num(h0)); lt_push(hits, lt_num(h1)); lt_set(row, "hits", hits);
		lt_push(rows, row);
	}
	lt_unref(r);
	return rows;
}

static const char *err_text(const lt *line) { return lt_s(line) ? lt_s(line) : "missing reply"; }

/* Fill the plan's tunnels from the reply lines (1 = load, 2 = begin, then one per call). */
static int apply_reply(npud_ctx *x, lt *plan, const lt *lines, lt **err)
{
	double v;
	if (!rss_okval(lt_geti(lines, 1), &v) || v < 0) { *err = lt_strf("steer: begin failed: %s", err_text(lt_geti(lines, 1))); return -1; }
	lt *tunnels = lt_get(plan, "tunnels");
	size_t at = 2;
	int on_rss = 0;
	for (size_t i = 1; i <= lt_len(tunnels); i++) {
		lt *t = lt_geti(tunnels, (double)i), *sels = lt_get(t, "sels");
		lt *pl = lt_geti(lines, (double)at++);
		if (rss_okval(pl, &v) && v == 0) lt_sets(t, "state", "steered");
		else {
			lt_set(t, "dec_queue", NULL); lt_set(t, "enc_queue", NULL);
			lt_sets(t, "state", "rss");
			lt_sets(t, "reason", lt_s(pl) && strstr(lt_s(pl), "ERR -7") ? "capacity" : err_text(pl));
			on_rss++;
		}
		for (size_t k = 1; k <= lt_len(sels); k++) {
			lt *sl = lt_geti(lines, (double)at++);
			if (!(rss_okval(sl, &v) && v == 0) && !strcmp(lt_gets(t, "state"), "steered")) {
				lt_sets(t, "state", "partial");
				lt_sets(t, "reason", lt_s(sl) && strstr(lt_s(sl), "ERR -7") ? "capacity" : err_text(sl));
			}
		}
	}
	lt *cl = lt_geti(lines, (double)at);
	if (!rss_okval(cl, &v) || v < 0) { *err = lt_strf("steer: commit failed: %s", err_text(cl)); return -1; }
	lt_setn(plan, "rules", v);
	lt_setn(plan, "on_rss", on_rss);
	return 0;
}

/* The NPU holds (or may hold) npud rules or chains; survives an npud restart. */
static void mark(npud_ctx *x, int on)
{
	char p[300]; snprintf(p, sizeof(p), "%s/steer-hw", x->state_dir);
	if (on) npud_write(x, p, "1\n"); else x->io->remove(x->io, p);
}
static int marked(npud_ctx *x)
{
	char p[300]; snprintf(p, sizeof(p), "%s/steer-hw", x->state_dir);
	return x->io->access(x->io, p);
}

static void set_state(npud_ctx *x, const char *state, lt *err)
{
	lt_sets(x->steer, "state", state);
	lt_set(x->steer, "error", err);
}

/* A hardware refusal does not change by itself: retry with growing spacing and say it once;
 * the worker calls back every few seconds and sees -1 until retry_at. */
static int fail_backoff(npud_ctx *x, const char *identity, lt *err)
{
	lt_sets(x->steer, "refused_on", identity);
	double now = x->io->now(x->io), wait = lt_getn(x->steer, "backoff", 0) * 2;
	wait = wait < RETRY_MIN_S ? RETRY_MIN_S : wait > RETRY_MAX_S ? RETRY_MAX_S : wait;
	lt_setn(x->steer, "backoff", wait); lt_setn(x->steer, "retry_at", now + wait);
	lt_setn(x->steer, "failures", lt_getn(x->steer, "failures", 0) + 1);
	const char *was = lt_gets(x->steer, "error"), *st = lt_gets(x->steer, "state");
	int same = st && !strcmp(st, "error") && was && !strcmp(was, lt_s(err));
	set_state(x, "error", err);
	if (!same) logx(x, LOG_ERR, "steer: %s (retry in %.0f s)", lt_s(err), wait);
	return -1;
}
static double fail_clear(npud_ctx *x)
{
	double failures = lt_getn(x->steer, "failures", 0);
	lt_set(x->steer, "backoff", NULL); lt_set(x->steer, "retry_at", NULL); lt_set(x->steer, "failures", NULL); lt_set(x->steer, "refused_on", NULL);
	return failures;
}
/* a new USFP process is new hardware state: a refusal recorded on another identity is over */
static int backing_off(npud_ctx *x, const char *identity)
{
	const char *on = lt_gets(x->steer, "refused_on");
	return on && !strcmp(on, identity) && x->io->now(x->io) < lt_getn(x->steer, "retry_at", 0);
}

static int restore_hw(npud_ctx *x, lt **err)
{
	if (rss_guard_ready(x, err)) return -1;
	lt *l = rss_batch(x, "steer-restore\n", err);
	if (!l) return -1;
	double v;
	int ok = rss_okval(lt_geti(l, 1), &v) && v == 0;
	if (!ok) *err = lt_strf("steer: restore failed: %s", err_text(lt_geti(l, 1)));
	lt_unref(l);
	return ok ? 0 : -1;
}


static int reconcile(npud_ctx *x, const char *identity)
{
	if (!x->steer) x->steer = lt_tab();
	if (!lt_truthy(lt_get(board_active(), "npu_present"))) { set_state(x, "board-unsupported", NULL); return 0; }
	int enabled = strcmp(conf_gets(x->cf, "rss", "steer", "1"), "0") != 0;
	lt *policies = enabled && x->xfrm_policies ? x->xfrm_policies(x) : NULL;
	if (enabled && !policies) { set_state(x, "error", lt_str("steer: xfrm policy dump failed")); return 0; }
	lt *plan = steer_plan(policies);
	lt_unref(policies);
	lt_setn(x->steer, "skipped", lt_getn(plan, "skipped", 0));
	const char *active = lt_gets(x->steer, "active");
	if (!enabled || !lt_len(lt_get(plan, "tunnels"))) {
		lt_unref(plan);
		lt_set(x->steer, "tunnels", lt_tab());
		lt_setn(x->steer, "rules", 0);
		if (active || marked(x)) {
			if (!identity) { set_state(x, "waiting-npu", NULL); return -1; }
			if (backing_off(x, identity)) return -1;
			lt *err = NULL;
			if (restore_hw(x, &err)) return fail_backoff(x, identity, err);
			double failures = fail_clear(x);
			lt_sets(x->steer, "active", NULL);
			mark(x, 0);
			if (active) logx(x, LOG_NOTICE, "steer: rules withdrawn (%s)", enabled ? "no tunnel policies" : "disabled");
			else if (failures) logx(x, LOG_NOTICE, "steer: hardware restored after %.0f failed attempts", failures);
		}
		x->steer_reconcile = 0;
		set_state(x, enabled ? "idle" : "disabled", NULL);
		return 0;
	}
	if (!identity) { lt_unref(plan); set_state(x, "waiting-npu", NULL); return -1; }
	lbuf kb; lb_init(&kb); lb_adds(&kb, identity); lb_addc(&kb, ' '); plan_key(plan, &kb);
	lt *key = lb_lt(&kb);
	/* the same plan on the same USFP is in place: nothing to send; a refused plan waits out its backoff */
	if (active && !strcmp(active, lt_s(key)) && !x->steer_reconcile) { lt_unref(plan); lt_unref(key); set_state(x, "active", NULL); return 0; }
	if (backing_off(x, identity)) { lt_unref(plan); lt_unref(key); return -1; }
	lt *err = NULL, *lines = NULL;
	if (!rss_guard_ready(x, &err)) {
		lt *queues = lt_get(x->steer, "queues");
		if (!queues) {
			/* first plan of this npud: keep the queues the rules in place already use */
			queues = lt_tab();
			lt *rows = rule_rows(x, &err);
			for (size_t i = 1; rows && i <= lt_len(rows); i++) {
				lt *row = lt_geti(rows, (double)i);
				if (!strcmp(lt_gets(row, "kind"), "peer")) lt_setn(queues, lt_gets(row, "addr"), lt_getn(row, "queue", 0));
			}
			lt_unref(rows);
			lt_set(x->steer, "queues", queues);
		}
		assign_queues(queues, plan);
		lt *text = steer_batch_text(plan);
		mark(x, 1);
		lines = rss_batch(x, lt_s(text), &err);
		lt_unref(text);
	}
	if (!lines) {
		lt_unref(plan); lt_unref(key);
		set_state(x, "error", err);
		logx(x, LOG_ERR, "steer: %s", lt_gets(x->steer, "error") ? lt_gets(x->steer, "error") : "?");
		return -1;
	}
	if (apply_reply(x, plan, lines, &err)) {
		/* A refused begin leaves the hardware as the library found it. */
		double bv;
		if (!(rss_okval(lt_geti(lines, 2), &bv) && bv >= 0)) mark(x, 0);
		lt_unref(lines);
		lt_set(x->steer, "tunnels", lt_ref(lt_get(plan, "tunnels")));
		lt_setn(x->steer, "rules", 0);
		lt_sets(x->steer, "active", NULL);
		lt_unref(plan); lt_unref(key);
		x->steer_reconcile = 0;
		lt *msg = lt_strf("%s; traffic stays on RSS", lt_s(err));
		lt_unref(err);
		return fail_backoff(x, identity, msg);
	}
	lt_unref(lines);
	lt_set(x->steer, "tunnels", lt_ref(lt_get(plan, "tunnels")));
	lt_setn(x->steer, "rules", lt_getn(plan, "rules", 0));
	lt_set(x->steer, "active", key);
	double failures = fail_clear(x);
	set_state(x, "active", NULL);
	x->steer_reconcile = 0;
	logx(x, LOG_NOTICE, "steer: %.0f rules for %zu tunnels (%.0f on rss) USFP=%s%s", lt_getn(plan, "rules", 0), lt_len(lt_get(plan, "tunnels")), lt_getn(plan, "on_rss", 0), identity, failures ? " after refusals" : "");
	lt_unref(plan);
	return 0;
}

int steer_reconcile(npud_ctx *x, const char *identity)
{
	/* the acceleration master switch covers steering: off = rules withdrawn, state says why */
	if (!strcmp(conf_gets(x->cf, "accel", "offload", "1"), "0")) return steer_switch_off(x);
	if (rss_lock(x)) return -1;
	int rc = reconcile(x, identity);
	rss_unlock(x);
	return rc;
}

int steer_restore(npud_ctx *x)
{
	if (!x->steer || (!lt_get(x->steer, "active") && !marked(x))) return 0;
	if (rss_lock(x)) return -1;
	lt *err = NULL;
	int rc = restore_hw(x, &err);
	if (rc) { set_state(x, "error", err); logx(x, LOG_ERR, "steer: %s", lt_gets(x->steer, "error")); }
	else { lt_sets(x->steer, "active", NULL); mark(x, 0); set_state(x, "idle", NULL); }
	rss_unlock(x);
	return rc;
}

int steer_switch_off(npud_ctx *x)
{
	int rc = steer_restore(x);
	if (!x->steer) x->steer = lt_tab();
	if (!rc) set_state(x, "off-by-accel-switch", NULL);
	return rc;
}

/* Rule table with C2 hit counters of both PP2 instances (steer-rule i). */
int steer_hits(npud_ctx *x)
{
	if (!x->steer) x->steer = lt_tab();
	lt *err = NULL, *rows = NULL;
	if (!rss_lock(x)) { rows = rule_rows(x, &err); rss_unlock(x); }
	lt_set(x->steer, "hits", rows);
	lt_set(x->steer, "hits_error", err);
	return rows ? 0 : -1;
}

lt *steer_status(npud_ctx *x)
{
	lt *t = x->steer ? lt_copy(x->steer) : lt_tab();
	if (!lt_get(t, "state")) lt_sets(t, "state", "pending");
	lt_sets(t, "enabled", conf_gets(x->cf, "rss", "steer", "1"));
	return t;
}
