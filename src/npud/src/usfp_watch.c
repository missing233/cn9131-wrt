#include "npud.h"
#include <stdio.h>
#include <string.h>
#include <math.h>

struct range { const char *k; double lo, hi; };
static const struct range RANGES[] = { { "interval", 5, 300 }, { "threshold", 2, 20 }, { "boot_grace", 120, 3600 }, { "npu_grace", 60, 3600 },
	{ "cooldown", 300, 86400 }, { "max_reboots", 0, 10 }, { "window", 600, 86400 }, { NULL, 0, 0 } };

lt *uw_defaults(void)
{
	lt *d = lt_tab();
	lt_set(d, "enabled", LT_TRUE); lt_set(d, "usfp_reboot", LT_TRUE);
	lt_setn(d, "interval", 15); lt_setn(d, "threshold", 3); lt_setn(d, "boot_grace", 300); lt_setn(d, "npu_grace", 150);
	lt_set(d, "require_kmsg", LT_TRUE); lt_setn(d, "cooldown", 600); lt_setn(d, "max_reboots", 2); lt_setn(d, "window", 3600);
	return d;
}

static const char *PATS[] = { "Keep alive watchdog timeout", "reply from FW is timed out", "usfp watchdog dead", "unable to xmit usfp watchdog", "usfp watchdog activating", NULL };
/* x86 cmsg.c: DEAD after 120 s without a keep-alive reply, UNDEAD once usfp answers again */
static const char DEAD[] = "usfp watchdog dead", UNDEAD[] = "usfp watchdog became undead";
lt *uw_kmsg_patterns(void) { lt *t = lt_tab(); for (int i = 0; PATS[i]; i++) lt_pushs(t, PATS[i]); return t; }

static lt *boolv(const lt *v, lt *d)
{
	const char *s = lt_s(v);
	if (s && (!strcmp(s, "0") || !strcmp(s, "false") || !strcmp(s, "off") || !strcmp(s, "no"))) return LT_FALSE;
	if (s && (!strcmp(s, "1") || !strcmp(s, "true") || !strcmp(s, "on") || !strcmp(s, "yes"))) return LT_TRUE;
	return d;
}

lt *uw_config(const lt *raw)
{
	lt *c = uw_defaults();
	lt_set(c, "enabled", boolv(lt_get(raw, "enabled"), lt_get(c, "enabled")));
	lt_set(c, "usfp_reboot", boolv(lt_get(raw, "usfp_reboot"), lt_get(c, "usfp_reboot")));
	lt_set(c, "require_kmsg", boolv(lt_get(raw, "require_kmsg"), lt_get(c, "require_kmsg")));
	for (int i = 0; RANGES[i].k; i++) {
		lt *s = lt_get(raw, RANGES[i].k);
		lt *v = NULL;
		if (lt_isstr(s)) v = lp_gsub(lt_s(s), lt_slen(s), "^0+(%d)", "%1", -1, NULL);
		else v = lt_ref(s);
		lt *n = lt_tonumber(v);
		lt_unref(v);
		if (n && lt_n(n) == floor(lt_n(n)) && lt_n(n) >= RANGES[i].lo && lt_n(n) <= RANGES[i].hi) lt_set(c, RANGES[i].k, n);
		else lt_unref(n);
	}
	return c;
}

lt *uw_kmsg_hits(const lt *text)
{
	lt *out = lt_tab();
	const char *s = lt_isstr(text) ? lt_s(text) : "";
	lp_gm g; lp_gmatch_init(&g, s, strlen(s), "[^\n]+");
	lt *ln[1];
	while (lp_gmatch_next(&g, ln, 1)) {
		lt *tsm = lp_match1(lt_s(ln[0]), lt_slen(ln[0]), "^%[%s*([%d%.]+)%]");
		lt *ts = lt_tonumber(tsm);
		lt_unref(tsm);
		if (ts) {
			int m = strstr(lt_s(ln[0]), UNDEAD) != NULL;
			for (int i = 0; !m && PATS[i]; i++) m = strstr(lt_s(ln[0]), PATS[i]) != NULL;
			if (m) { lt *h = lt_tab(); lt_set(h, "ts", lt_ref(ts)); lt_set(h, "text", lt_ref(ln[0])); lt_push(out, h); }
			lt_unref(ts);
		}
		lt_unref(ln[0]);
	}
	return out;
}

lt *uw_parse_probe(const lt *text, int ok)
{
	lt *r = lt_tab();
	if (!ok || !lt_isstr(text)) { lt_set(r, "reachable", LT_FALSE); return r; }
	lt *b = lp_match1(lt_s(text), lt_slen(text), "XGSW_B=([%w%-]+)");
	lt *um = lp_match1(lt_s(text), lt_slen(text), "XGSW_U=([%d%.]+)");
	lt *u = lt_tonumber(um);
	lt_unref(um);
	if (!b || !u || !strstr(lt_s(text), "XGSW_END")) { lt_unref(b); lt_unref(u); lt_set(r, "reachable", LT_FALSE); return r; }
	lt *p = lp_match1(lt_s(text), lt_slen(text), "XGSW_P=([%d ]*)");
	lt *pt = p ? lp_gsub(lt_s(p), lt_slen(p), "%s+$", "", -1, NULL) : lt_str("");
	lt_unref(p);
	lt_set(r, "reachable", LT_TRUE);
	if (lt_slen(pt) > 0) lt_set(r, "pid", lt_ref(pt));
	lt_unref(pt);
	lt_set(r, "boot", b);
	lt_set(r, "uptime", u);
	return r;
}

static int recent(const lt *reboots, double now, double window, double *last)
{
	int n = 0; int have = 0; *last = 0;
	for (size_t i = 1; i <= lt_len(reboots); i++) {
		double t = lt_n(lt_geti(reboots, (double)i));
		if (t > now) { n++; *last = now; have = 1; }
		else if (now - t < window) { n++; if (!have || t > *last) { *last = t; have = 1; } }
	}
	return have ? n : -n - 1;   /* negative = no last (encodes n) */
}

static lt *info(lt *s, const char *state, const lt *ob, lt *extra)
{
	lt_sets(s, "state", state);
	lt *i = lt_tab();
	lt_sets(i, "state", state);
	lt_set(i, "count", lt_copy(lt_get(s, "count")));
	lt_set(i, "up", lt_copy(lt_get(ob, "up")));
	lt_set(i, "now", lt_copy(lt_get(ob, "now")));
	if (extra) {
		size_t it = 0; lt *k, *v;
		while (lt_next(extra, &it, &k, &v)) lt_setk(i, lt_copy(k), lt_copy(v));
		lt_unref(extra);
	}
	return i;
}

static lt *ext(void) { return lt_tab(); }

/* reboot unless switched off, over the window limit or in cooldown */
static lt *crashed(const lt *cfg, lt *s, const lt *ob, lt *ev, const char *why, lt **action, lt **inf)
{
	double now = lt_getn(ob, "now", 0);
	lt_set(s, "crash_pending", LT_TRUE);
	const char *al = lt_gets(s, "alerted");
	if (!lt_truthy(lt_get(cfg, "usfp_reboot"))) {
		if (!al || strcmp(al, "reboot-disabled")) {
			lt_sets(s, "alerted", "reboot-disabled"); lt_set(ev, "reason", lt_strf("%s-reboot-disabled", why));
			*action = lt_str("alert"); *inf = info(s, "crashed", ob, ev); return s;
		}
		*inf = info(s, "crashed", ob, ev);
		return s;
	}
	double last;
	int n = recent(lt_get(ob, "reboots"), now, lt_getn(cfg, "window", 0), &last);
	int havelast = n >= 0;
	if (n < 0) n = -n - 1;
	if (n >= lt_getn(cfg, "max_reboots", 0)) {
		if (!al || strcmp(al, "suppressed")) {
			lt_sets(s, "alerted", "suppressed"); lt_set(ev, "reason", lt_strf("%s-reboot-limit", why)); lt_setn(ev, "reboots", n);
			*action = lt_str("alert"); *inf = info(s, "crashed", ob, ev); return s;
		}
		*inf = info(s, "crashed", ob, ev);
		return s;
	}
	if (havelast && now - last < lt_getn(cfg, "cooldown", 0)) {
		lt_setn(ev, "cooldown_left", lt_getn(cfg, "cooldown", 0) - (now - last));
		*inf = info(s, "cooldown", ob, ev);
		return s;
	}
	lt_sets(ev, "reason", why); lt_setn(ev, "reboots", n);
	*action = lt_str("reboot");
	*inf = info(s, "crashed", ob, ev);
	return s;
}

lt *uw_step(const lt *cfg, const lt *st, const lt *ob, lt **action, lt **inf)
{
	lt *s = lt_shallow(st ? st : NULL);
	if (!lt_istab(s)) { lt_unref(s); s = lt_tab(); }
	*action = NULL;
	if (!lt_get(s, "count")) lt_setn(s, "count", 0);
	if (!lt_truthy(lt_get(cfg, "enabled"))) { lt_setn(s, "count", 0); *inf = info(s, "disabled", ob, NULL); return s; }
	lt *npu = lt_get(ob, "npu");
	lt *own_npu = NULL;
	if (!npu) { npu = own_npu = lt_tab(); lt_set(own_npu, "reachable", LT_FALSE); }
	double up = lt_getn(ob, "up", 0);
	/* Vendor channel verdict since the last healthy probe. A dead channel stays dead while usfp
	 * keeps its pid or the NPU stops answering, so it overrides both. */
	lt *hits = lt_tab();
	int dead = 0;
	lt *km = lt_get(ob, "kmsg");
	lt *hu = lt_get(s, "healthy_up");
	for (size_t i = 1; i <= lt_len(km); i++) {
		lt *h = lt_geti(km, (double)i);
		if (lt_truthy(hu) && lt_getn(h, "ts", 0) < lt_n(hu) - 5) continue;
		const char *t = lt_gets(h, "text");
		if (strstr(t, UNDEAD)) { dead = 0; continue; }
		if (strstr(t, DEAD)) dead = 1;
		lt_push(hits, lt_ref(h));
	}
	if (!dead && lt_truthy(lt_get(npu, "reachable")) && lt_truthy(lt_get(npu, "pid"))) {
		int was = lt_truthy(lt_get(s, "crash_pending"));
		lt_set(s, "seen_boot", lt_copy(lt_get(npu, "boot")));
		lt_set(s, "healthy_up", lt_copy(lt_get(ob, "up")));
		lt_setn(s, "count", 0);
		lt_set(s, "alerted", NULL);
		lt_set(s, "crash_pending", NULL);
		lt *e = ext();
		lt_set(e, "pid", lt_copy(lt_get(npu, "pid")));
		if (was) {
			lt_set(e, "npu_boot", lt_copy(lt_get(npu, "boot"))); lt_set(e, "npu_up", lt_copy(lt_get(npu, "uptime")));
			*action = lt_str("recovered");
		}
		*inf = info(s, "ok", ob, e);
		lt_unref(hits); lt_unref(own_npu);
		return s;
	}
	lt *upv = lt_get(ob, "up");
	if ((lt_truthy(upv) ? up : 0) < lt_getn(cfg, "boot_grace", 0)) { lt_setn(s, "count", 0); *inf = info(s, "boot-grace", ob, NULL); lt_unref(hits); lt_unref(own_npu); return s; }
	double nup = lt_truthy(lt_get(npu, "uptime")) ? lt_getn(npu, "uptime", 0) : 0;
	if (!dead && !lt_truthy(lt_get(npu, "reachable"))) { lt_setn(s, "count", 0); *inf = info(s, "npu-unreachable", ob, NULL); lt_unref(hits); lt_unref(own_npu); return s; }
	if (!dead && !lt_eq(lt_get(s, "seen_boot"), lt_get(npu, "boot"))) {
		lt_setn(s, "count", 0);
		if (nup < lt_getn(cfg, "npu_grace", 0)) { *inf = info(s, "npu-grace", ob, NULL); lt_unref(hits); lt_unref(own_npu); return s; }
		const char *al = lt_gets(s, "alerted");
		if (!al || strcmp(al, "usfp-never-started")) {
			lt_sets(s, "alerted", "usfp-never-started");
			lt *e = ext();
			lt_sets(e, "reason", "usfp-never-started"); lt_set(e, "npu_boot", lt_copy(lt_get(npu, "boot"))); lt_set(e, "npu_up", lt_copy(lt_get(npu, "uptime")));
			*action = lt_str("alert");
			*inf = info(s, "usfp-never-started", ob, e);
			lt_unref(hits); lt_unref(own_npu);
			return s;
		}
		*inf = info(s, "usfp-never-started", ob, NULL);
		lt_unref(hits); lt_unref(own_npu);
		return s;
	}
	if (nup < lt_getn(cfg, "npu_grace", 0)) { lt_setn(s, "count", 0); *inf = info(s, "npu-grace", ob, NULL); lt_unref(hits); lt_unref(own_npu); return s; }
	if (lt_truthy(lt_get(cfg, "require_kmsg")) && lt_len(hits) == 0) {
		lt_setn(s, "count", 0);
		lt *e = ext();
		lt_set(e, "npu_boot", lt_copy(lt_get(npu, "boot"))); lt_set(e, "npu_up", lt_copy(lt_get(npu, "uptime")));
		*inf = info(s, "usfp-missing-unconfirmed", ob, e);
		lt_unref(hits); lt_unref(own_npu);
		return s;
	}
	lt_setn(s, "count", lt_getn(s, "count", 0) + 1);
	lt *ev = lt_tab();
	lt_set(ev, "npu_boot", lt_copy(lt_get(npu, "boot"))); lt_set(ev, "npu_up", lt_copy(lt_get(npu, "uptime")));
	lt_set(ev, "kmsg", lt_len(hits) > 0 ? lt_copy(lt_get(lt_geti(hits, 1), "text")) : NULL);
	lt_setn(ev, "kmsg_n", (double)lt_len(hits));
	lt_unref(hits);
	lt_unref(own_npu);
	if (lt_getn(s, "count", 0) < lt_getn(cfg, "threshold", 0)) { *inf = info(s, "suspect", ob, ev); return s; }
	(void)up;
	return crashed(cfg, s, ob, ev, "usfp-crash", action, inf);
}

static int korder(const char *k)
{
	if (!strcmp(k, "time")) return 1;
	if (!strcmp(k, "epoch")) return 2;
	if (!strcmp(k, "event")) return 3;
	if (!strcmp(k, "reason")) return 4;
	return 9;
}
static int rec_cmp(const lt *a, const lt *b, void *ud)
{
	(void)ud;
	int x = korder(lt_s(a)), y = korder(lt_s(b));
	if (x != y) return x < y ? -1 : 1;
	return lt_keycmp(a, b);
}

lt *uw_format_record(const lt *t)
{
	lt *keys = lt_tab();
	size_t it = 0; lt *k, *v;
	while (lt_next(t, &it, &k, &v)) lt_push(keys, lt_copy(k));
	lt_sort(keys, rec_cmp, NULL);
	lt *out = lt_tab();
	for (size_t i = 1; i <= lt_len(keys); i++) {
		lt *kk = lt_geti(keys, (double)i);
		lt *vs = lt_tostring(lt_getk(t, kk));
		lt *a = lp_gsub(lt_s(vs), lt_slen(vs), "[%s]+", "_", -1, NULL);
		lt *b = lp_gsub(lt_s(a), lt_slen(a), "[^%w%._:/%-%+%[%]=,()]", "", -1, NULL);
		lt *ks = lt_tostring(kk);
		lt_push(out, lt_strf("%s=%s", lt_s(ks), lt_s(b)));
		lt_unref(ks); lt_unref(a); lt_unref(b); lt_unref(vs);
	}
	lt *r = lt_concat(out, " ");
	lt_unref(out); lt_unref(keys);
	return r;
}

lt *uw_parse_records(const lt *text)
{
	lt *out = lt_tab();
	const char *s = lt_isstr(text) ? lt_s(text) : "";
	lp_gm g; lp_gmatch_init(&g, s, strlen(s), "[^\n]+");
	lt *ln[1];
	while (lp_gmatch_next(&g, ln, 1)) {
		lt *r = lt_tab();
		lp_gm g2; lp_gmatch_init(&g2, lt_s(ln[0]), lt_slen(ln[0]), "([%w_]+)=(%S*)");
		lt *kv[2];
		while (lp_gmatch_next(&g2, kv, 2)) { lt_setk(r, kv[0], kv[1]); }
		if (lt_get(r, "event")) { lt_set(r, "epoch", lt_tonumber(lt_get(r, "epoch"))); lt_push(out, r); }
		else lt_unref(r);
		lt_unref(ln[0]);
	}
	return out;
}

lt *uw_reboot_epochs(const lt *records)
{
	lt *t = lt_tab();
	for (size_t i = 1; i <= lt_len(records); i++) {
		lt *r = lt_geti(records, (double)i);
		if (lt_isstr(lt_get(r, "event")) && !strcmp(lt_gets(r, "event"), "reboot") && lt_truthy(lt_get(r, "epoch"))) lt_push(t, lt_copy(lt_get(r, "epoch")));
	}
	return t;
}

lt *uw_summary(const lt *records, double now, const lt *cfg0)
{
	lt *own = NULL;
	const lt *cfg = cfg0;
	if (!cfg) cfg = own = uw_defaults();
	lt *last = NULL, *lastcrash = NULL;
	for (size_t i = 1; i <= lt_len(records); i++) {
		lt *r = lt_geti(records, (double)i);
		last = r;
		const char *ev = lt_gets(r, "event");
		if (ev && (!strcmp(ev, "reboot") || !strcmp(ev, "alert"))) lastcrash = r;
		if (ev && !strcmp(ev, "ack")) lastcrash = NULL;
	}
	lt *ep = uw_reboot_epochs(records);
	double lastt;
	int n = recent(ep, now, lt_getn(cfg, "window", 0), &lastt);
	if (n < 0) n = -n - 1;
	lt_unref(ep);
	lt *warn = NULL;
	if (lastcrash && lt_truthy(lt_get(lastcrash, "epoch")) && now - lt_getn(lastcrash, "epoch", 0) < 7 * 86400) {
		warn = lt_truthy(lt_get(lastcrash, "reason")) ? lt_copy(lt_get(lastcrash, "reason")) : lt_copy(lt_get(lastcrash, "event"));
	}
	lt *s = lt_tab();
	lt_setn(s, "records", (double)lt_len(records));
	lt_set(s, "last", lt_copy(last));
	lt_set(s, "last_crash", lt_copy(lastcrash));
	lt_setn(s, "reboots_window", n);
	lt_set(s, "warning", warn);
	lt_unref(own);
	return s;
}
