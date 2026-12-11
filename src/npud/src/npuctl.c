/* NPU adapter operation list and the line protocol of the resident control channel (src/ctl.c). */
#include "npud.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static lt *BD(void) { return board_active(); }

static lt *mac_hex(const lt *s)
{
	if (!lt_isstr(s) || !lp_test(lt_s(s), lt_slen(s), "^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$")) { lerr("mac"); return NULL; }
	lbuf b; lb_init(&b); lb_adds(&b, "0x");
	for (const char *p = lt_s(s); *p; p++) if (*p != ':') lb_addc(&b, *p);
	return lb_lt(&b);
}

/* op: {fn,cmd,args,label,want}; want "any" → nil, missing → 0, "+" → positive */
static void op(lt *L, const char *fn, const char *cmd, lt *args, lt *label, lt *want)
{
	lt *o = lt_tab();
	lt_sets(o, "fn", fn); lt_sets(o, "cmd", cmd); lt_set(o, "args", args); lt_set(o, "label", label); lt_set(o, "want", want);
	lt_push(L, o);
}
static lt *wraps(lt *s) { lt *t = lt_tab(); lt_set(t, "s", s); return t; }
#define CHK(cond) do { if (!(cond)) { lerr("assertion failed!"); goto fail; } } while (0)

static int num_in(const lt *v, double lo, double hi) { return lt_isnum(v) && lt_n(v) >= lo && lt_n(v) <= hi; }

lt *npuctl_ops(const lt *dels, const lt *sets, const lt *ports, const lt *detach)
{
	lt *L = lt_tab(), *inst = NULL;
	int retag = 0;
	double UPLINK = lt_getn(BD(), "uplink_dpdk", -999), DMAX = lt_getn(BD(), "dpdk_max", -1);
	char nb[32];
	const lt *delv = dels;
	if (lt_isstr(dels) && !strcmp(lt_s(dels), "all")) { op(L, "xgsproto_disable", "disable", lt_tab(), lt_str("DISABLE"), lt_num(0)); delv = NULL; }
	for (size_t i = 1; i <= lt_len(delv); i++) {
		lt *k = lt_geti(delv, (double)i);
		CHK(num_in(k, 0, 63.999999));
		lt *a = lt_tab(); lt_push(a, lt_copy(k));
		op(L, "xgsproto_ctx_del", "ctx-del", a, lt_strf("DEL%s", lt_numfmt(lt_n(k), nb)), lt_num(0));
	}
	for (size_t i = 1; i <= lt_len(detach); i++) {
		lt *d = lt_geti(detach, (double)i);
		CHK(num_in(d, 0, DMAX));
		lt *a = lt_tab(); lt_push(a, lt_copy(d));
		op(L, "xgsproto_detach_port", "detach-port", a, lt_strf("DETACH%s", lt_numfmt(lt_n(d), nb)), lt_num(0));
	}
	/* a bond or bridge underlay: one context per member, slot ks[j] on the member's port; a bridge
	 * member carries the VID on its own wire */
	inst = lt_tab();
	for (size_t i = 1; i <= lt_len(sets); i++) {
		lt *c = lt_geti(sets, (double)i), *ms = lt_get(c, "members"), *ks = lt_get(c, "ks");
		if (lt_len(ms) == 0) { lt_push(inst, lt_ref(c)); continue; }
		CHK(lt_len(ks) == lt_len(ms));
		for (size_t j = 1; j <= lt_len(ms); j++) {
			lt *m = lt_geti(ms, (double)j), *e = lt_shallow(c);
			lt_set(e, "k", lt_copy(lt_geti(ks, (double)j))); lt_set(e, "dpdk", lt_copy(lt_get(m, "dpdk"))); lt_set(e, "dsa", lt_copy(lt_get(m, "dsa")));
			if (lt_get(m, "vid")) lt_set(e, "vid", lt_copy(lt_get(m, "vid")));
			if (lt_get(m, "pp")) lt_set(e, "pp", lt_copy(lt_get(m, "pp")));
			lt_push(inst, e);
		}
	}
	for (size_t i = 1; i <= lt_len(inst); i++) {
		lt *c = lt_geti(inst, (double)i);
		lt *k = lt_get(c, "k"), *dp = lt_get(c, "dpdk"), *vid = lt_get(c, "vid");
		CHK(num_in(k, 0, 63.999999) && num_in(dp, 0, DMAX) && lt_isnum(vid) && accel_wire_ok(lt_n(vid)));
		lt *dsav = NULL;
		if (lt_n(dp) == UPLINK && lt_truthy(lt_get(c, "dsa"))) dsav = lt_copy(lt_get(c, "dsa"));
		if (!dsav) dsav = lt_num(-1);
		char kb[32]; lt_numfmt(lt_n(k), kb);
		const char *kind = lt_gets(c, "kind");
		if (kind && !strcmp(kind, "tunnel")) {
			lt *l6 = lt_get(c, "local6_hex"), *p6 = lt_get(c, "peer6_hex");
			if (!(lt_isstr(l6) && lp_test(lt_s(l6), lt_slen(l6), "^%x+$") && lt_slen(l6) == 32 && lt_isstr(p6) &&
			      lp_test(lt_s(p6), lt_slen(p6), "^%x+$") && lt_slen(p6) == 32)) { lt_unref(dsav); lerr("assertion failed!"); goto fail; }
			lt *pm = mac_hex(lt_get(c, "peer_mac")); if (!pm) { lt_unref(dsav); goto fail; }
			lt *lm = mac_hex(lt_get(c, "local_mac")); if (!lm) { lt_unref(pm); lt_unref(dsav); goto fail; }
			lt *tg = mac_hex(lt_get(c, "tag")); if (!tg) { lt_unref(pm); lt_unref(lm); lt_unref(dsav); goto fail; }
			lt *a = lt_tab();
			lt_push(a, lt_copy(k)); lt_push(a, lt_copy(dp)); lt_push(a, dsav); lt_push(a, lt_copy(vid));
			lt_push(a, wraps(lt_copy(l6))); lt_push(a, wraps(lt_copy(p6)));
			lt_push(a, pm); lt_push(a, lm); lt_push(a, tg);
			op(L, "xgsproto_ctx_ipip6", "ctx-ipip6", a, lt_strf("CTX%s", kb), lt_num(0));
		} else {
			lt *sid = lt_get(c, "sid");
			lt *sn = lt_tonumber(sid);
			int ok = sn && lt_isnum(sid) && lt_n(sid) >= 1 && lt_n(sid) <= 65535;
			lt_unref(sn);
			if (!ok) { lt_unref(dsav); lerr("assertion failed!"); goto fail; }
			lt *fv = lt_get(c, "fam");
			double fam = lt_truthy(fv) ? lt_n(fv) : 1;
			if (!(fam >= 1 && fam <= 3)) { lt_unref(dsav); lerr("assertion failed!"); goto fail; }
			if (fmod(fam, 2) == 1) {
				lt *pm = mac_hex(lt_get(c, "peer_mac")); if (!pm) { lt_unref(dsav); goto fail; }
				lt *lm = mac_hex(lt_get(c, "local_mac")); if (!lm) { lt_unref(pm); lt_unref(dsav); goto fail; }
				lt *tg = mac_hex(lt_get(c, "tag")); if (!tg) { lt_unref(pm); lt_unref(lm); lt_unref(dsav); goto fail; }
				lt *a = lt_tab();
				lt_push(a, lt_copy(k)); lt_push(a, lt_copy(dp)); lt_push(a, dsav); lt_push(a, lt_copy(vid)); lt_push(a, lt_copy(sid));
				lt_push(a, pm); lt_push(a, lm); lt_push(a, tg);
				op(L, "xgsproto_ctx_ppp", "ctx-ppp", a, lt_strf("CTX%s", kb), lt_num(0));
				if (fam == 3) {
					lt *b = lt_tab(); lt_push(b, lt_copy(k)); lt_push(b, lt_num(3));
					op(L, "xgsproto_ctx_fam", "ctx-fam", b, lt_strf("FAM%s", kb), lt_num(0));
				}
			} else {
				lt *pm = mac_hex(lt_get(c, "peer_mac")); if (!pm) { lt_unref(dsav); goto fail; }
				lt *lm = mac_hex(lt_get(c, "local_mac")); if (!lm) { lt_unref(pm); lt_unref(dsav); goto fail; }
				lt *tg = mac_hex(lt_get(c, "tag")); if (!tg) { lt_unref(pm); lt_unref(lm); lt_unref(dsav); goto fail; }
				lt *a = lt_tab();
				lt_push(a, lt_copy(k)); lt_push(a, lt_copy(dp)); lt_push(a, dsav); lt_push(a, lt_copy(vid)); lt_push(a, lt_copy(sid));
				lt_push(a, pm); lt_push(a, lm); lt_push(a, tg);
				op(L, "xgsproto_ctx_ppp6", "ctx-ppp6", a, lt_strf("CTX%s", kb), lt_num(0));
			}
		}
		/* a re-tagged leg: the pport tag its first frames reach the host with (restore() in the agent) */
		if (lt_n(vid) > 4095) {
			lt *pp = lt_get(c, "pp");
			CHK(num_in(pp, 0, 65535));
			lt *a = lt_tab(); lt_push(a, lt_copy(k)); lt_push(a, lt_copy(pp));
			op(L, "xgsproto_ctx_host", "ctx-host", a, lt_strf("CTXHOST%s", kb), lt_num(0));
			retag = 1;
		}
	}
	lt_unref(inst); inst = NULL;
	for (size_t i = 1; i <= lt_len(ports); i++) {
		lt *d = lt_geti(ports, (double)i);
		CHK(num_in(d, 0, DMAX));
		lt *a = lt_tab(); lt_push(a, lt_copy(d)); lt_push(a, lt_num(ACCEL_ATTACH_MAXQ));
		op(L, "xgsproto_attach", "attach", a, lt_strf("ATTACH%s", lt_numfmt(lt_n(d), nb)), lt_str("+"));
	}
	/* restore() runs in the TX callback of giu-0, the first eth_mvgiu port after the PP2 ports in USFP's DPDK
	 * order; the agent answers with the number of queues it covers. npuctl_ctl_lines sends it first. */
	if (retag) {
		lt *a = lt_tab(); lt_push(a, lt_num(DMAX + 1));
		op(L, "xgsproto_attach_host", "attach-host", a, lt_str("HOST"), lt_str("+"));
	}
	return L;
fail:
	lt_unref(inst);
	lt_unref(L);
	return NULL;
}

static int is_table_op(const lt *o)
{
	const char *c = lt_gets(o, "cmd");
	return c && (!strcmp(c, "disable") || !strncmp(c, "ctx-", 4));
}
static int is_host_op(const lt *o)
{
	const char *c = lt_gets(o, "cmd");
	return c && !strcmp(c, "attach-host");
}

lt *npuctl_ctl_lines(const lt *ops, lt **expect)
{
	lt *lines = lt_tab(), *ex = lt_tab(), *host = lt_tab(), *tbl = lt_tab(), *rest = lt_tab();
	for (size_t i = 1; i <= lt_len(ops); i++) { lt *o = lt_geti(ops, (double)i); lt_push(is_host_op(o) ? host : is_table_op(o) ? tbl : rest, lt_ref(o)); }
	/* the host callback before the transaction: a re-tagged context decapsulates from commit on */
	lt *lists[3] = { host, tbl, rest };
	for (int li = 0; li < 3; li++) {
		lt *l = lists[li];
		if (li == 1 && lt_len(tbl) > 0) {
			lt_pushs(lines, "begin");
			lt *e = lt_tab(); lt_sets(e, "label", "BEGIN"); lt_setn(e, "want", 0); lt_push(ex, e);
		}
		for (size_t i = 1; i <= lt_len(l); i++) {
			lt *o = lt_geti(l, (double)i);
			lt *a = lt_tab(), *args = lt_get(o, "args");
			for (size_t j = 1; j <= lt_len(args); j++) {
				lt *v = lt_geti(args, (double)j);
				lt_push(a, lt_istab(v) ? lt_copy(lt_get(v, "s")) : lt_tostring(v));
			}
			lbuf b; lb_init(&b);
			lb_adds(&b, lt_gets(o, "cmd"));
			if (lt_len(a) > 0) { lt *cat = lt_concat(a, " "); lb_addc(&b, ' '); lb_adds(&b, lt_s(cat)); lt_unref(cat); }
			lt_push(lines, lb_lt(&b));
			lt_unref(a);
			lt *e = lt_tab(); lt_set(e, "label", lt_copy(lt_get(o, "label"))); lt_set(e, "want", lt_copy(lt_get(o, "want"))); lt_push(ex, e);
		}
		if (li == 1 && lt_len(tbl) > 0) {
			lt_pushs(lines, "commit");
			lt *e = lt_tab(); lt_sets(e, "label", "COMMIT"); lt_setn(e, "want", 0); lt_push(ex, e);
		}
	}
	lt *cat = lt_concat(lines, "\n");
	lbuf b; lb_init(&b); lb_add(&b, lt_s(cat), lt_slen(cat)); if (lt_len(lines) > 0) lb_addc(&b, '\n');
	lt_unref(cat); lt_unref(lines); lt_unref(host); lt_unref(tbl); lt_unref(rest);
	*expect = ex;
	return lb_lt(&b);
}

int npuctl_ctl_ok(const lt *out, const lt *expect, lt **bad)
{
	*bad = NULL;
	lt *got = lt_tab();
	const char *s = lt_isstr(out) ? lt_s(out) : "";
	lp_gm g; lp_gmatch_init(&g, s, lt_isstr(out) ? lt_slen(out) : 0, "[^\n]+");
	lt *ln[1];
	while (lp_gmatch_next(&g, ln, 1)) {
		if (lp_test(lt_s(ln[0]), lt_slen(ln[0]), "^OK ") || lp_test(lt_s(ln[0]), lt_slen(ln[0]), "^ERR ")) lt_push(got, ln[0]);
		else lt_unref(ln[0]);
	}
	for (size_t i = 1; i <= lt_len(expect); i++) {
		lt *e = lt_geti(expect, (double)i);
		lt *line = lt_geti(got, (double)i);
		lt *lab = lt_tostring(lt_get(e, "label"));
		if (!line) { *bad = lt_strf("%s=missing", lt_s(lab)); lt_unref(lab); lt_unref(got); return 0; }
		lt *v = lp_match1(lt_s(line), lt_slen(line), "^OK (%-?%d+)");
		lt *want = lt_get(e, "want");
		if (!v) {
			if (!(lp_test(lt_s(line), lt_slen(line), "^OK ") && !want)) { *bad = lt_strf("%s=%s", lt_s(lab), lt_s(line)); lt_unref(lab); lt_unref(got); return 0; }
		}
		if (want) {
			lt *n = lt_tonumber(v);
			/* want "+": a count that must be positive */
			int eq = n && (lt_isstr(want) ? lt_n(n) > 0 : lt_eq(n, want));
			lt_unref(n);
			if (!eq) {
				lt *vs = lt_tostring(v);
				*bad = lt_strf("%s=%s", lt_s(lab), lt_s(vs));
				lt_unref(vs); lt_unref(v); lt_unref(lab); lt_unref(got); return 0;
			}
		}
		lt_unref(v); lt_unref(lab);
	}
	lt_unref(got);
	return 1;
}

lt *npuctl_errors(void)
{
	static const char *m[] = { "invalid argument", "session/tunnel already owned by another context", "ambiguous egress (same port, tag and overlapping source range)",
		"protocol/parse error", "unknown command", "table pool busy (readers inside old tables)", "writer lock busy", "library verification or dlopen failed",
		"port not ready (queues not configured)", "symbol not found", "line too long", "control thread creation failed" };
	lt *t = lt_tab();
	for (int i = 0; i < 12; i++) lt_seti(t, -(i + 1), lt_str(m[i]));
	return t;
}

int npuctl_retryable(const lt *bad)
{
	const char *s = lt_isstr(bad) ? lt_s(bad) : "";
	lt *v = lp_match1(s, strlen(s), "=(%-?%d+)$");
	double d = 0; int ok = v && lt_str2num(lt_s(v), lt_slen(v), &d);
	lt_unref(v);
	return ok && (d == -6 || d == -7);
}

lt *npuctl_parse_header(const lt *out)
{
	lt *t = lt_tab();
	const char *s = lt_isstr(out) ? lt_s(out) : "";
	lp_gm g; lp_gmatch_init(&g, s, strlen(s), "[^\n]+");
	lt *ln[1];
	while (lp_gmatch_next(&g, ln, 1)) {
		lp_gm g2; lp_gmatch_init(&g2, lt_s(ln[0]), lt_slen(ln[0]), "(%u[%u%d_]*)=(%S*)");
		lt *kv[2];
		while (lp_gmatch_next(&g2, kv, 2)) {
			if (!lt_getk(t, kv[0])) lt_setk(t, lt_ref(kv[0]), lt_ref(kv[1]));
			lp_free(kv, 2);
		}
		lt_unref(ln[0]);
	}
	return t;
}
