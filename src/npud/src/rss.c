/* The agent gate serializes RSS/PRS register accesses with NMP and SOCA. */
#include "daemon.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <errno.h>

typedef struct { const char *tool, *sym, *result; } libdef;
static const libdef LIBS[2] = { { "rssctl", "xgsrss", "XGS_RSS_RESULT" }, { "prsctl", "xgsprs", "XGS_PRS_RESULT" } };

static void logx(npud_ctx *x, int prio, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void logx(npud_ctx *x, int prio, const char *fmt, ...)
{
	char b[1024]; va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof(b), fmt, ap); va_end(ap);
	if (x->syslog) x->syslog(x, prio, b);
}

lt *npud_read(npud_ctx *x, const char *path) { return x->io->read(x->io, path); }
int npud_write(npud_ctx *x, const char *path, const char *data) { lt *d = lt_str(data); int r = x->io->write(x->io, path, d); lt_unref(d); return r; }

/* run a batch; returns the reply lines (header dropped) or NULL + *err */
lt *rss_batch(npud_ctx *x, const char *text, lt **err)
{
	lt *out = NULL;
	int rc = npuchan_run(&x->chan, "run", text, &out);
	if (rc != 0 && rc != 1) { *err = out; return NULL; }
	lt *lines = lt_tab();
	lp_gm g; lp_gmatch_init(&g, lt_s(out), lt_slen(out), "[^\n]+");
	lt *ln[1]; int first = 1;
	while (lp_gmatch_next(&g, ln, 1)) { if (first) { first = 0; lt_unref(ln[0]); continue; } lt_push(lines, ln[0]); }
	lt_unref(out);
	return lines;
}
int rss_okval(const lt *line, double *v)
{
	lt *m = lt_isstr(line) ? lp_match1(lt_s(line), lt_slen(line), "^OK (%-?%d+)$") : NULL;
	int r = m && lt_str2num(lt_s(m), lt_slen(m), v);
	lt_unref(m);
	return r;
}

int rss_guard_ready(npud_ctx *x, lt **err)
{
	lt *lines = rss_batch(x, "mgmt-ready\n", err);
	if (!lines) return -1;
	double ready = 0;
	int ok = lt_len(lines) == 1 && rss_okval(lt_geti(lines, 1), &ready) && ready == 1;
	lt_unref(lines);
	if (!ok) { *err = lt_str("rss: agent pp2 guard not ready"); return -1; }
	return 0;
}

lt *rss_status_text(npud_ctx *x, const char *tool, int *ok)
{
	*ok = 0;
	const libdef *d = !strcmp(tool, "prsctl") ? &LIBS[1] : &LIBS[0];
	char b[512];
	lt *err = NULL;
	snprintf(b, sizeof(b), "call %s_status_soft\n", d->sym);
	lt *l = rss_batch(x, b, &err);
	if (!l) return err;
	double s;
	lt *r;
	if (lt_len(l) >= 1 && rss_okval(lt_geti(l, 1), &s) && s >= 0 && s <= 31) { r = lt_strf("%s=0 STATUS=%.0f CHANNEL=ctl\n", d->result, s); *ok = 1; }
	else { lt *c = lt_concat(l, " | "); r = lt_strf("%s status unavailable: %s", d->tool, lt_s(c)); lt_unref(c); }
	lt_unref(l);
	return r;
}

static int apply_one(npud_ctx *x, const libdef *d, double mask, lt **err)
{
	char b[512];
	if (rss_guard_ready(x, err)) return -1;
	snprintf(b, sizeof(b), "call %s_status\n", d->sym);
	lt *l = rss_batch(x, b, err);
	if (!l) return -1;
	double s = -1, p = 0, r = 0;
	int have = lt_len(l) >= 1 && rss_okval(lt_geti(l, 1), &s);
	lt_unref(l);
	if (!have) { *err = lt_strf("%s: status unreadable", d->tool); return -1; }
	if (s == 0) {
		snprintf(b, sizeof(b), "call %s_prepare %.0f\n", d->sym, mask);
		l = rss_batch(x, b, err); if (!l) return -1;
		if (!rss_okval(lt_geti(l, 1), &p)) p = 0;
		lt_unref(l);
		if (p > 0) {
			snprintf(b, sizeof(b), "call %s_apply\n", d->sym);
			l = rss_batch(x, b, err); if (!l) return -1;
			if (!rss_okval(lt_geti(l, 1), &r)) r = -999;
			lt_unref(l);
		} else r = p;
	}
	snprintf(b, sizeof(b), "call %s_status\n", d->sym);
	l = rss_batch(x, b, err); if (!l) return -1;
	if (!rss_okval(lt_geti(l, 1), &s)) s = -1;
	lt_unref(l);
	if (!(r == 0 && s == mask)) { *err = lt_strf("%s apply: %s=%.0f STATUS=%.0f (want 0 %.0f)", d->tool, d->result, r, s, mask); return -1; }
	return 0;
}

static int restore_one(npud_ctx *x, const libdef *d, lt **err)
{
	char b[512];
	if (rss_guard_ready(x, err)) return -1;
	snprintf(b, sizeof(b), "call %s_restore\ncall %s_status\n", d->sym, d->sym);
	lt *l = rss_batch(x, b, err);
	if (!l) return -1;
	double r = -1, s = -1;
	rss_okval(lt_geti(l, 1), &r); rss_okval(lt_geti(l, 2), &s);
	lt_unref(l);
	if (!(r == 0 && s == 0)) { *err = lt_strf("%s restore: %s=%.0f STATUS=%.0f", d->tool, d->result, r, s); return -1; }
	return 0;
}

static int restore_all(npud_ctx *x)
{
	lt *err = NULL;
	int r = restore_one(x, &LIBS[0], &err);
	if (!r) r = restore_one(x, &LIBS[1], &err);
	if (!x->rss) x->rss = lt_tab();
	if (r) { lt_set(x->rss, "error", err); logx(x, LOG_ERR, "RSS restore failed: %s", lt_gets(x->rss, "error")); }
	else lt_set(x->rss, "error", NULL);
	return r;
}

/* npu.rss.mask, else the board's default mask */
static const char *conf_mask(npud_ctx *x, char *b, size_t n)
{
	snprintf(b, n, "%.0f", lt_getn(board_active(), "rss_default_mask", 0));
	return conf_gets(x->cf, "rss", "mask", b);
}

/* Identity includes the NPU boot and USFP pid:start, or is NULL when unknown. */
static int reconcile(npud_ctx *x, const char *identity)
{
	if (!x->rss) x->rss = lt_tab();
	lt *BD = board_active();
	if (!lt_truthy(lt_get(BD, "npu_present"))) { lt_sets(x->rss, "state", "board-unsupported"); return 0; }
	const char *en = conf_gets(x->cf, "rss", "enabled", "1");
	char db[24];
	const char *ms = conf_mask(x, db, sizeof db);
	double mask = 0;
	if (lp_tests(ms, "^%d+$")) lt_str2num(ms, strlen(ms), &mask);
	const char *mode = conf_gets(x->cf, "rss", "mode", "parser");
	const libdef *d = !strcmp(mode, "parser") ? &LIBS[1] : &LIBS[0];
	if (strcmp(mode, "parser")) mode = "queue";
	double max = lt_getn(BD, "rss_max_mask", 0);
	const char *active = lt_gets(x->rss, "active");
	if (strcmp(en, "1") || mask < 1 || mask > max) {
		if (active || x->rss_reconcile) {
			if (restore_all(x)) return -1;
			lt_set(x->rss, "active", NULL);
			x->rss_reconcile = 0;
		}
		lt_sets(x->rss, "state", "disabled");
		return 0;
	}
	if (!identity) { lt_sets(x->rss, "state", "waiting-npu"); return -1; }
	char want[160];
	snprintf(want, sizeof(want), "%s %s %.0f", identity, mode, mask);
	/* the same USFP still runs the workaround (e.g. the channel came back without an NPU restart) */
	if (active && !strcmp(active, want) && !x->rss_reconcile) { lt_sets(x->rss, "state", "active"); return 0; }
	lt *err = NULL;
	if (!restore_all(x) && !apply_one(x, d, mask, &err)) {
		lt_sets(x->rss, "active", want);
		lt_sets(x->rss, "state", "active");
		lt_set(x->rss, "error", NULL);
		x->rss_reconcile = 0;
		logx(x, LOG_NOTICE, "RSS workaround active: mode=%s mask=%.0f USFP=%s", mode, mask, identity);
		return 0;
	}
	if (err) lt_set(x->rss, "error", err);
	lt_sets(x->rss, "state", "error");
	logx(x, LOG_ERR, "RSS apply failed: %s", lt_gets(x->rss, "error") ? lt_gets(x->rss, "error") : "?");
	return -1;
}

/* Keep prepare/apply/restore together across npud and maintenance clients. */
int rss_lock(npud_ctx *x)
{
	int rc = x->chan.rss_lock ? x->chan.rss_lock(x->chan.xfer_ud) : 0;
	if (rc) {
		if (!x->rss) x->rss = lt_tab();
		lt_sets(x->rss, "state", "error");
		lt_set(x->rss, "error", lt_strf("RSS transaction lock: %s", strerror(-rc)));
	}
	return rc;
}
void rss_unlock(npud_ctx *x)
{
	if (x->chan.rss_unlock) x->chan.rss_unlock(x->chan.xfer_ud);
}
int rss_restore_all(npud_ctx *x)
{
	if (rss_lock(x)) return -1;
	int rc = restore_all(x);
	rss_unlock(x);
	return rc;
}
int rss_reconcile(npud_ctx *x, const char *identity)
{
	if (rss_lock(x)) return -1;
	int rc = reconcile(x, identity);
	rss_unlock(x);
	return rc;
}

lt *rss_status(npud_ctx *x)
{
	lt *t = x->rss ? lt_copy(x->rss) : lt_tab();
	if (!lt_get(t, "state")) lt_sets(t, "state", "pending");   /* before the first reconcile */
	lt_sets(t, "enabled", conf_gets(x->cf, "rss", "enabled", "1"));
	lt_sets(t, "mode", conf_gets(x->cf, "rss", "mode", "parser"));
	char db[24];
	lt_sets(t, "mask", conf_mask(x, db, sizeof db));
	lt_sets(t, "config", conf_source(x->cf, "rss"));
	return t;
}
