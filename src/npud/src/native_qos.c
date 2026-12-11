/* WAN QoS read/compile; npud applies only the NPU part (pp2, dscp_pri, wan), the chip cells belong
 * to switchd. */
#include "npud.h"
#include <stdio.h>
#include <string.h>
#include <math.h>

static lt *BD(void) { return board_active(); }
static const char *PORT_OPTIONS[] = { "qos_trust", "qos_prefer", "qos_default", "qos_pcp_queue", "qos_sched", "egress_rate", "egress_mode", "ingress_rate", "ingress_burst", NULL };
#define INGRESS_TYPES (1 + 2 + 4 + 16)
#define PIRL_RES 3

#define CHECK(cond, ...) do { if (!(cond)) { lbuf _b; lb_init(&_b); lb_adds(&_b, "QoS: "); lb_addf(&_b, __VA_ARGS__); lerr("%s", lb_cstr(&_b)); lb_free(&_b); goto fail; } } while (0)

lt *nq_caps(void)
{
	lt *c = lt_tab();
	lt_set(c, "dscp_table", LT_TRUE); lt_set(c, "ingress_priority", LT_TRUE); lt_set(c, "dsa_pri_queue", LT_TRUE);
	return c;
}

static int trust_v(const char *s) { return !s ? -1 : !strcmp(s, "none") ? 0 : !strcmp(s, "pcp") ? 1 : !strcmp(s, "dscp") ? 2 : !strcmp(s, "both") ? 3 : -1; }
static int mode_v(const char *s) { return !s ? -1 : !strcmp(s, "l1") ? 1 : !strcmp(s, "l2") ? 2 : !strcmp(s, "l3") ? 3 : -1; }

static int qint(const lt *s, double lo, double hi, double *out)
{
	if (!lt_isstr(s) || !lp_test(lt_s(s), lt_slen(s), "^%d+$")) return 0;
	double n; lt_str2num(lt_s(s), lt_slen(s), &n);
	if (n < lo || n > hi) return 0;
	*out = floor(n);
	return 1;
}

/* SDK rate steps; returns dec (and *word) or NULL and *why */
lt *nq_egress_words(const lt *kv, lt **word_or_why)
{
	*word_or_why = NULL;
	if (!lt_isnum(kv) || lt_n(kv) <= 0 || fmod(lt_n(kv), 1) != 0) { *word_or_why = lt_str("invalid-rate"); return NULL; }
	double kbps = lt_n(kv), dec;
	if (kbps < 1000) { if (fmod(kbps, 64) != 0) { *word_or_why = lt_str("not-a-rate-step (64k steps below 1M)"); return NULL; } dec = kbps / 64; }
	else if (kbps <= 100000) { if (fmod(kbps, 1000) != 0) { *word_or_why = lt_str("not-a-rate-step (1M steps up to 100M)"); return NULL; } dec = kbps / 1000; }
	else if (kbps <= 1000000) { if (fmod(kbps, 10000) != 0) { *word_or_why = lt_str("not-a-rate-step (10M steps up to 1G)"); return NULL; } dec = kbps / 10000; }
	else if (kbps <= 10000000) { if (fmod(kbps, 100000) != 0) { *word_or_why = lt_str("not-a-rate-step (100M steps above 1G)"); return NULL; } dec = kbps / 100000; }
	else { *word_or_why = lt_str("rate-out-of-range"); return NULL; }
	dec = floor(dec);
	double num = 8000000 * dec;
	double word = floor(num / (16 * kbps)) + ((fmod(num, 16 * kbps) != 0) ? 1 : 0);
	*word_or_why = lt_num(word);
	return lt_num(dec);
}

lt *nq_step_down(const lt *kv)
{
	if (!lt_isnum(kv) || lt_n(kv) < 64) return NULL;
	double k = lt_n(kv);
	if (k < 1000) return lt_num(floor(k / 64) * 64);
	if (k <= 100000) return lt_num(floor(k / 1000) * 1000);
	if (k <= 1000000) return lt_num(floor(k / 10000) * 10000);
	return lt_num(floor(k / 100000) * 100000);
}

double nq_pp2_cbs(double kbps) { double v = floor(kbps / 2000); if (v > 4096) v = 4096; return v < 64 ? 64 : v; }

/* returns 1 ok (*out list or NULL when value nil), 0 error raised */
static int pairs_list(const lt *value, const char *what, int maxk, int maxv, lt **out)
{
	*out = NULL;
	if (!value) return 1;
	lt *o = NULL;
	CHECK(lt_istab(value), "use UCI list entries for %s", what);
	o = lt_tab();
	for (size_t i = 1; i <= lt_len(value); i++) {
		lt *e = lt_geti(value, (double)i);
		lt *c[2] = { NULL, NULL };
		int m = lt_isstr(e) && lp_matchv(e, "^(%d+):(%d+)$", c, 2);
		double k = 0, v = 0;
		if (m) { lt_str2num(lt_s(c[0]), lt_slen(c[0]), &k); lt_str2num(lt_s(c[1]), lt_slen(c[1]), &v); }
		if (m) lp_free(c, 2);
		if (!(m && k <= maxk && v <= maxv)) {
			lt *es = lt_tostring(e);
			lbuf b; lb_init(&b);
			lb_addf(&b, "QoS: %s entries are \"N:queue\" with N 0..%d, queue 0..%d: %s", what, maxk, maxv, lt_s(es));
			lerr("%s", lb_cstr(&b)); lb_free(&b); lt_unref(es);
			goto fail;
		}
		k = floor(k); v = floor(v);
		char nb[32];
		CHECK(!lt_geti(o, k), "%s lists %s twice", what, lt_numfmt(k, nb));
		lt_seti(o, k, lt_num(v));
	}
	CHECK(lt_count(value) == lt_len(value), "sparse %s list", what);
	*out = o;
	return 1;
fail:
	lt_unref(o);
	return 0;
}

static double port_max(const char *name, int *have)
{
	lt *ports = lt_get(BD(), "ports");
	double m = 0; *have = 0;
	for (size_t i = 1; i <= lt_len(ports); i++) {
		lt *b = lt_geti(ports, (double)i);
		if (lt_gets(b, "name") && !strcmp(lt_gets(b, "name"), name)) { m = lt_getn(b, "max_mbps", 0); *have = lt_hasn(b, "max_mbps"); }
	}
	return m;
}

static int read_port(const lt *s, const char *name, lt **res)
{
	*res = NULL;
	int any = 0;
	for (int i = 0; PORT_OPTIONS[i]; i++) if (lt_get(s, PORT_OPTIONS[i])) any = 1;
	if (!any) return 1;
	lt *p = lt_tab();
	int npu = lt_get(lt_get(BD(), "npu"), name) != NULL;
	if (npu) for (int i = 0; PORT_OPTIONS[i]; i++)
		CHECK(!lt_get(s, PORT_OPTIONS[i]) || !strcmp(PORT_OPTIONS[i], "egress_rate"),
			"%s is not supported on %s (not-supported-on-npu-port: the port does not pass the switch chip)", PORT_OPTIONS[i], name);
	lt *v;
	if ((v = lt_get(s, "qos_trust"))) { CHECK(trust_v(lt_s(v)) >= 0, "%s: qos_trust must be none, pcp, dscp or both", name); lt_set(p, "trust", lt_copy(v)); }
	if ((v = lt_get(s, "qos_prefer"))) { CHECK(lt_s(v) && (!strcmp(lt_s(v), "pcp") || !strcmp(lt_s(v), "dscp")), "%s: qos_prefer must be pcp or dscp", name); lt_set(p, "prefer", lt_copy(v)); }
	if ((v = lt_get(s, "qos_default"))) { double d; int ok = qint(v, 0, 7, &d); if (ok) lt_setn(p, "default", d); CHECK(ok, "%s: qos_default must be 0..7", name); }
	{
		char what[64]; snprintf(what, sizeof(what), "%s qos_pcp_queue", name);
		lt *pl; if (!pairs_list(lt_get(s, "qos_pcp_queue"), what, 7, 7, &pl)) goto fail;
		lt_set(p, "pcp", pl);
	}
	if ((v = lt_get(s, "qos_sched"))) {
		double n = -1;
		const char *ss = lt_s(v);
		if (ss && !strcmp(ss, "wrr")) n = 0;
		else if (ss && !strcmp(ss, "strict")) n = 7;
		else { lt *m = lp_match1s(ss ? ss : "", "^strict([1-6])$"); if (m) { lt_str2num(lt_s(m), lt_slen(m), &n); lt_unref(m); } }
		CHECK(n >= 0, "%s: qos_sched must be wrr, strict or strict1..strict6", name);
		lt_setn(p, "sched", n); lt_set(p, "sched_name", lt_copy(v));
	}
	int havemax; double max = port_max(name, &havemax);
	if ((v = lt_get(s, "egress_rate"))) {
		double e; int ok = qint(v, 1, 10000000, &e);
		CHECK(ok, "%s: egress_rate must be kbit/s 64..10000000", name);
		lt_setn(p, "egress", e);
		lt *ev = lt_num(e), *why;
		lt *dec = nq_egress_words(ev, &why);
		lt_unref(ev);
		int good = npu || dec;
		lt *ws = lt_tostring(dec ? NULL : why);
		char nb[32];
		if (!good) { lbuf b; lb_init(&b); lb_addf(&b, "QoS: %s: egress_rate %s: %s", name, lt_numfmt(e, nb), lt_s(ws)); lerr("%s", lb_cstr(&b)); lb_free(&b); }
		lt_unref(ws); lt_unref(dec); lt_unref(why);
		if (!good) goto fail;
		CHECK(!havemax || e <= max * 1000, "%s: egress_rate above the port speed (%s Mbit/s)", name, lt_numfmt(max, nb));
	}
	if ((v = lt_get(s, "egress_mode"))) {
		CHECK(mode_v(lt_s(v)) >= 0, "%s: egress_mode must be l1, l2 or l3", name);
		CHECK(lt_get(s, "egress_rate"), "%s: egress_mode needs egress_rate", name);
		lt_set(p, "egress_mode", lt_copy(v));
	}
	if ((v = lt_get(s, "ingress_rate"))) {
		double e; int ok = qint(v, 64, 10000000, &e);
		CHECK(ok, "%s: ingress_rate must be kbit/s 64..10000000", name);
		lt_setn(p, "ingress", e);
		char nb[32];
		CHECK(!havemax || e <= max * 1000, "%s: ingress_rate above the port speed (%s Mbit/s)", name, lt_numfmt(max, nb));
	}
	if ((v = lt_get(s, "ingress_burst"))) {
		CHECK(lt_get(s, "ingress_rate"), "%s: ingress_burst needs ingress_rate", name);
		double e; int ok = qint(v, 1600, 8000000, &e);
		CHECK(ok, "%s: ingress_burst must be 1600..8000000 bytes", name);
		lt_setn(p, "burst", e);
	}
	*res = p;
	return 1;
fail:
	lt_unref(p);
	return 0;
}

static int read_global(const lt *s, lt *out)
{
	size_t it = 0; lt *k, *x;
	while (lt_next(s, &it, &k, &x)) {
		const char *ks = lt_s(k);
		lt *kt = lt_tostring(k);
		int ok = ks && (ks[0] == '.' || !strcmp(ks, "dscp_queue") || !strcmp(ks, "ingress_method") || !strcmp(ks, "unconfirmed"));
		if (!ok) { lerr("QoS: unknown option %s in qos section", lt_s(kt)); lt_unref(kt); return 0; }
		lt_unref(kt);
	}
	const char *u = lt_gets(s, "unconfirmed"), *im = lt_gets(s, "ingress_method");
	CHECK(!lt_get(s, "unconfirmed") || (u && (!strcmp(u, "0") || !strcmp(u, "1"))), "qos unconfirmed must be 0 or 1");
	CHECK(!lt_get(s, "ingress_method") || (im && (!strcmp(im, "types") || !strcmp(im, "priority"))), "qos ingress_method must be types or priority");
	lt_set(out, "unconfirmed", lt_bool(u && !strcmp(u, "1")));
	lt_set(out, "ingress_method", lt_truthy(lt_get(s, "ingress_method")) ? lt_copy(lt_get(s, "ingress_method")) : lt_str("types"));
	lt *d;
	if (!pairs_list(lt_get(s, "dscp_queue"), "qos dscp_queue", 63, 7, &d)) return 0;
	lt_set(out, "dscp", d);
	return 1;
fail:
	return 0;
}

static int wan_opt(const char *k)
{
	static const char *o[] = { "interface", "port", "mode", "upload", "download", "download_port", "priority", NULL };
	for (int i = 0; o[i]; i++) if (!strcmp(k, o[i])) return 1;
	return 0;
}

static int fset(const lt *v) { return lt_isstr(v) && lt_truthy(lt_getk(lt_get(BD(), "front_set"), v)); }

static int read_wan(const lt *s, const char *name, lt **res)
{
	*res = NULL;
	size_t it = 0; lt *k, *x;
	while (lt_next(s, &it, &k, &x)) {
		const char *ks = lt_s(k);
		if (!(ks && (ks[0] == '.' || wan_opt(ks)))) { lt *kt = lt_tostring(k); lerr("QoS: wan_qos %s: unknown option %s", name, lt_s(kt)); lt_unref(kt); return 0; }
	}
	lt *w = lt_tab();
	lt_sets(w, "name", name);
	lt_set(w, "mode", lt_truthy(lt_get(s, "mode")) ? lt_copy(lt_get(s, "mode")) : lt_str("hardware"));
	lt_set(w, "interface", lt_copy(lt_get(s, "interface")));
	lt_set(w, "port", lt_copy(lt_get(s, "port")));
	lt_set(w, "download_port", lt_copy(lt_get(s, "download_port")));
	lt_set(w, "priority", lt_truthy(lt_get(s, "priority")) ? lt_copy(lt_get(s, "priority")) : lt_str("off"));
	const char *mode = lt_gets(w, "mode"), *pri = lt_gets(w, "priority");
	CHECK(mode && (!strcmp(mode, "hardware") || !strcmp(mode, "sqm") || !strcmp(mode, "off")), "wan_qos %s: mode must be hardware, sqm or off", name);
	CHECK(pri && (!strcmp(pri, "off") || !strcmp(pri, "strict") || !strcmp(pri, "wrr")), "wan_qos %s: priority must be off, strict or wrr", name);
	lt *iface = lt_get(w, "interface");
	CHECK(!iface || (lt_isstr(iface) && lp_test(lt_s(iface), lt_slen(iface), "^[%w_]+$")), "wan_qos %s: invalid interface", name);
	if (lt_get(s, "upload")) { double u; int ok = qint(lt_get(s, "upload"), 100, 10000000, &u); if (ok) lt_setn(w, "upload", u); CHECK(ok, "wan_qos %s: upload must be kbit/s 100..10000000", name); }
	if (lt_get(s, "download")) { double u; int ok = qint(lt_get(s, "download"), 100, 10000000, &u); if (ok) lt_setn(w, "download", u); CHECK(ok, "wan_qos %s: download must be kbit/s 100..10000000", name); }
	lt *port = lt_get(w, "port"), *dp = lt_get(w, "download_port");
	if (!strcmp(mode, "hardware")) {
		CHECK(lt_isstr(port) && fset(port), "wan_qos %s: port must be a front-panel port", name);
		CHECK(!dp || (fset(dp) && !lt_eq(dp, port)), "wan_qos %s: download_port must be another front-panel port", name);
		CHECK(!dp || lt_get(w, "download"), "wan_qos %s: download_port needs download", name);
	} else {
		CHECK(strcmp(mode, "sqm") || iface || port, "wan_qos %s: mode sqm needs port or interface", name);
		CHECK(!port || fset(port), "wan_qos %s: port must be a front-panel port", name);
	}
	*res = w;
	return 1;
fail:
	lt_unref(w);
	return 0;
}

static double max_kbps(const char *name)
{
	lt *ports = lt_get(BD(), "ports");
	for (size_t i = 1; i <= lt_len(ports); i++) {
		lt *b = lt_geti(ports, (double)i);
		if (lt_gets(b, "name") && !strcmp(lt_gets(b, "name"), name)) return (lt_hasn(b, "max_mbps") ? lt_getn(b, "max_mbps", 0) : 10000) * 1000;
	}
	return 10000000;
}

static int wset(lt *out, const lt *w, const char *pname, const char *key, lt *val)
{
	lt *ports = lt_get(out, "ports");
	lt *p = lt_get(ports, pname);
	if (!p) { p = lt_tab(); lt_set(ports, pname, p); }
	lt *pw = lt_get(p, "wan");
	lt *cur = lt_get(p, key);
	int ok = !cur || (pw && lt_eq(lt_get(pw, key), lt_get(w, "name")) && lt_eq(cur, val));
	if (!ok) { lerr("QoS: %s: %s is set both by a port section/other wan_qos and by wan_qos %s", pname, key, lt_gets(w, "name")); lt_unref(val); return 0; }
	lt_set(p, key, val);
	if (!pw) { pw = lt_tab(); lt_set(p, "wan", pw); }
	lt_set(pw, key, lt_copy(lt_get(w, "name")));
	return 1;
}

static int egress(lt *out, const lt *w, const char *pname, double kbps, double *res)
{
	double cap = max_kbps(pname), v = kbps < cap ? kbps : cap;
	int have = 1;
	if (!lt_get(lt_get(BD(), "npu"), pname)) {
		lt *vv = lt_num(v), *sd = nq_step_down(vv);
		lt_unref(vv);
		if (sd) v = lt_n(sd); else have = 0;
		lt_unref(sd);
	}
	char nb[32];
	if (!have) { lerr("QoS: wan_qos %s: rate %s too small for %s", lt_gets(w, "name"), lt_numfmt(kbps, nb), pname); return 0; }
	if (!wset(out, w, pname, "egress", lt_num(v))) return 0;
	*res = v;
	return 1;
}

static int merge_wan(lt *out, const lt *w)
{
	lt *rep = lt_tab(), *notes = lt_tab();
	lt_sets(rep, "mode", "hardware");
	lt_set(rep, "port", lt_copy(lt_get(w, "port"))); lt_set(rep, "interface", lt_copy(lt_get(w, "interface")));
	lt_set(rep, "priority", lt_copy(lt_get(w, "priority")));
	lt_set(rep, "notes", notes);
	const char *port = lt_gets(w, "port");
	int npu = lt_get(lt_get(BD(), "npu"), port) != NULL;
	double v;
	if (lt_hasn(w, "upload")) {
		if (!egress(out, w, port, lt_getn(w, "upload", 0), &v)) goto fail;
		lt_setn(rep, "upload", v); lt_sets(rep, "upload_path", npu ? "npu-pp2-hw" : "asic-hw");
	}
	if (lt_hasn(w, "download")) {
		const char *dp = lt_gets(w, "download_port");
		double dl = lt_getn(w, "download", 0);
		if (dp) {
			if (!egress(out, w, dp, dl, &v)) goto fail;
			lt_setn(rep, "download", v);
			lt_set(rep, "download_path", lt_strf("egress:%s", dp));
			lt_push(notes, lt_strf("download-port-shapes-all-traffic-leaving-%s", dp));
		} else if (!npu) {
			double cap = max_kbps(port);
			double d = dl < cap ? dl : cap;
			lt_setn(rep, "download", d);
			if (!wset(out, w, port, "ingress", lt_num(d))) goto fail;
			lt_sets(rep, "download_path", "asic-ingress-policer");
		} else {
			lt_sets(rep, "download_path", "none");
			lt_pushs(notes, "download-not-limited: no NPU ingress policer (set download_port)");
		}
	}
	const char *pri = lt_gets(w, "priority");
	if (strcmp(pri, "off")) {
		int any = 0;
		const char *pns[2] = { port, lt_gets(w, "download_port") };
		for (int i = 0; i < 2; i++) {
			const char *pn = pns[i];
			if (pn && !lt_get(lt_get(BD(), "npu"), pn)) {
				if (!wset(out, w, pn, "trust", lt_str("dscp"))) goto fail;
				if (!wset(out, w, pn, "sched", lt_num(!strcmp(pri, "strict") ? 7 : 0))) goto fail;
				if (!wset(out, w, pn, "sched_name", lt_str(pri))) goto fail;
				any = 1;
			}
		}
		if (npu) lt_pushs(notes, "upload-priority-unavailable: NPU line ports have no class queues (TX queue = worker core)");
		lt_sets(rep, "priority_path", any ? "asic-queues" : "none");
		if (!lt_truthy(lt_get(out, "dscp_pri"))) lt_set(out, "dscp_pri", lt_bool(any));
	}
	lt_set(lt_get(out, "wan"), lt_gets(w, "name"), rep);
	return 1;
fail:
	lt_unref(rep);
	return 0;
}

/* sections: UCI sections of switchd in file order, or nil without a cursor. */
lt *nq_read(const lt *sections)
{
	if (!lt_istab(sections)) { lerr("attempt to call method 'foreach' (a nil value)"); return NULL; }
	lt *out = lt_tab(), *glob = lt_tab(), *wans = lt_tab();
	lt_set(out, "ports", lt_tab());
	lt_set(glob, "unconfirmed", LT_FALSE); lt_sets(glob, "ingress_method", "types");
	lt_set(out, "global", glob);
	lt_set(out, "wan", lt_tab());
	int seen = 0;
	for (size_t i = 1; i <= lt_len(sections); i++) {
		lt *s = lt_geti(sections, (double)i);
		const char *ty = lt_gets(s, ".type");
		lt *nm = lt_get(s, ".name");
		if (ty && !strcmp(ty, "port") && lt_isstr(nm) && fset(nm)) {
			lt *p;
			if (!read_port(s, lt_s(nm), &p)) goto fail;
			lt_setk(lt_get(out, "ports"), lt_copy(nm), p);
		} else if (ty && !strcmp(ty, "qos")) {
			CHECK(!seen, "multiple qos sections");
			seen = 1;
			if (!read_global(s, glob)) goto fail;
		} else if (ty && !strcmp(ty, "wan_qos")) {
			lt *ns = lt_tostring(nm);
			lt *w;
			int ok = read_wan(s, lt_s(ns), &w);
			lt_unref(ns);
			if (!ok) goto fail;
			lt_push(wans, w);
		}
	}
	for (size_t i = 1; i <= lt_len(wans); i++) {
		lt *w = lt_geti(wans, (double)i);
		if (!strcmp(lt_gets(w, "mode"), "hardware")) { if (!merge_wan(out, w)) goto fail; }
		else {
			lt *r = lt_tab();
			lt_set(r, "mode", lt_copy(lt_get(w, "mode"))); lt_set(r, "interface", lt_copy(lt_get(w, "interface")));
			lt_set(r, "port", lt_copy(lt_get(w, "port"))); lt_set(r, "priority", lt_copy(lt_get(w, "priority")));
			lt_set(r, "notes", lt_tab());
			lt_set(lt_get(out, "wan"), lt_gets(w, "name"), r);
		}
	}
	lt_unref(wans);
	return out;
fail:
	lt_unref(wans); lt_unref(out);
	return NULL;
}

static int idx_cmp(const lt *a, const lt *b, void *ud) { (void)ud; double x = lt_getn(a, ".index", 0), y = lt_getn(b, ".index", 0); return x < y ? -1 : x > y ? 1 : 0; }

lt *nq_from_ubus(const lt *reply)
{
	if (!lt_istab(reply) || !lt_gett(reply, "values")) { lerr("QoS: invalid UCI reply"); return NULL; }
	lt *secs = lt_tab();
	size_t it = 0; lt *k, *s;
	while (lt_next(lt_get(reply, "values"), &it, &k, &s)) if (lt_istab(s)) lt_push(secs, lt_ref(s));
	lt_sort(secs, idx_cmp, NULL);
	lt *r = nq_read(secs);
	lt_unref(secs);
	return r;
}

static lt *custom_setup(double rate, double burst, lt **why)
{
	*why = NULL;
	if (rate <= 0 || fmod(rate, 1) != 0) { *why = lt_str("invalid-rate"); return NULL; }
	if (burst < 1600 || fmod(burst, 1) != 0) { *why = lt_str("invalid-burst"); return NULL; }
	double irl = 500000000, target = rate * 1000.0, dmin = 1.0;
	lt *best = NULL;
	for (int j = 1; j <= 0x1FFE; j++) {
		if (floor((double)0xFFFFFF / j + 0.5) >= burst + 1) {
			double brf = floor(target / irl * j + 0.5);
			if (brf < 0xFFFF) {
				double r = irl * (brf / j);
				double d = fabs((target - r) / target);
				if (dmin > d) {
					dmin = d;
					lt_unref(best);
					best = lt_tab();
					lt_setn(best, "inc", j); lt_setn(best, "brf", brf); lt_setn(best, "cbs", j * burst); lt_setn(best, "delta", d);
					if (d == 0) break;
				}
			}
		}
	}
	if (!best) *why = lt_str("rate-out-of-range");
	return best;
}
static lt *resource_words(double mask, const lt *setup)
{
	lt *w = lt_tab();
	double inc = lt_getn(setup, "inc", 0), brf = lt_getn(setup, "brf", 0), cbs = lt_getn(setup, "cbs", 0);
	lt_push(w, lt_num(mask)); lt_push(w, lt_num(0));
	lt_push(w, lt_num(2 * 16384 + fmod(inc, 8192)));
	lt_push(w, lt_num(fmod(brf, 65536)));
	lt_push(w, lt_num(fmod(cbs, 65536)));
	lt_push(w, lt_num(fmod(floor(cbs / 65536), 256)));
	lt_push(w, lt_num(0)); lt_push(w, lt_num(0)); lt_push(w, lt_num(0));
	return w;
}

static void add_cell(lt *out, double chip, const char *item, lt *c)
{
	char nb[32];
	lt_set(c, "item", lt_strf("%s:%s", lt_numfmt(chip, nb), item));
	lt_setn(c, "value", floor(lt_getn(c, "value", 0)));
	lt_push(lt_get(out, "cells"), c);
}
static lt *cell(const char *k, double port) { lt *c = lt_tab(); lt_sets(c, "k", k); lt_setn(c, "port", port); return c; }

lt *nq_compile(const lt *q, const lt *caps0)
{
	lt *own_caps = NULL;
	const lt *caps = caps0;
	if (!caps) caps = own_caps = nq_caps();
	lt *g0 = lt_gett(q, "global");
	lt *gown = NULL;
	const lt *g = g0 ? g0 : (gown = lt_tab());
	lt *out = lt_tab();
	lt_set(out, "cells", lt_tab()); lt_set(out, "pirl", lt_tab()); lt_set(out, "report", lt_tab()); lt_set(out, "refused", lt_tab());
	lt_set(out, "dscp_ports", lt_tab()); lt_set(out, "pp2", lt_tab());
	lt_set(out, "wan", lt_get(q, "wan") ? lt_ref(lt_get(q, "wan")) : lt_tab());
	lt *names = lt_tab();
	size_t it = 0; lt *k, *v;
	while (lt_next(lt_get(q, "ports"), &it, &k, &v)) lt_push(names, lt_copy(k));
	char nb[32];
	for (size_t ni = 1; ni <= lt_len(names); ni++) {
		lt *name = lt_geti(names, (double)ni);
		const char *nm = lt_s(name);
		lt *p = lt_getk(lt_get(q, "ports"), name);
		lt *chipv = lt_getk(lt_get(BD(), "asic"), name);
		lt *pw = lt_get(p, "wan");
		if (!chipv) {
			if (lt_truthy(lt_get(p, "egress"))) {
				double e = lt_getn(p, "egress", 0);
				lt *x = lt_tab();
				lt_set(x, "dpdk", lt_copy(lt_getk(lt_get(BD(), "npu"), name))); lt_setn(x, "kbps", e); lt_setn(x, "cbs", nq_pp2_cbs(e));
				lt_setk(lt_get(out, "pp2"), lt_copy(name), x);
				lt *r = lt_tab();
				lt_sets(r, "path", "npu-pp2-hw"); lt_setn(r, "egress_rate", e); lt_setn(r, "egress_burst_kb", nq_pp2_cbs(e));
				lt_set(r, "wan", pw ? lt_copy(lt_get(pw, "egress")) : NULL);
				lt_setk(lt_get(out, "report"), lt_copy(name), r);
			} else { lt *r = lt_tab(); lt_sets(r, "path", "none"); lt_setk(lt_get(out, "report"), lt_copy(name), r); }
			continue;
		}
		double chip = lt_n(chipv);
		lt *r = lt_tab();
		lt_sets(r, "path", "asic-hw");
		lt_set(r, "wan", lt_ref(pw));
		const char *trust = lt_gets(p, "trust");
		if (trust) { lt *c = cell("field", chip); lt_setn(c, "reg", 4); lt_setn(c, "mask", 0x30); lt_setn(c, "value", trust_v(trust) * 16); add_cell(out, chip, "trust", c); lt_sets(r, "trust", trust); }
		const char *prefer = lt_gets(p, "prefer");
		if (prefer) { lt *c = cell("field", chip); lt_setn(c, "reg", 4); lt_setn(c, "mask", 0x40); lt_setn(c, "value", !strcmp(prefer, "pcp") ? 64 : 0); add_cell(out, chip, "prefer", c); lt_sets(r, "prefer", prefer); }
		double queue[8];
		lt *pcp = lt_get(p, "pcp");
		for (int i = 0; i < 8; i++) queue[i] = (pcp && lt_geti(pcp, i)) ? lt_n(lt_geti(pcp, i)) : i;
		if (pcp) {
			int tabs[2] = { 0, 4 };
			for (int t = 0; t < 2; t++) for (int i = 0; i < 8; i++) {
				lt *c = cell("ieee", chip); lt_setn(c, "table", tabs[t]); lt_setn(c, "ptr", i); lt_setn(c, "mask", 0xf0); lt_setn(c, "value", queue[i] * 16);
				add_cell(out, chip, "pcp", c);
			}
			lt *pq = lt_tab(); for (int i = 0; i < 8; i++) lt_push(pq, lt_num(queue[i]));
			lt_set(r, "pcp_queue", pq);
		}
		if (lt_truthy(lt_get(p, "default"))) {
			double d = lt_getn(p, "default", 0);
			lt *c = cell("field", chip); lt_setn(c, "reg", 7); lt_setn(c, "mask", 0xe000); lt_setn(c, "value", d * 8192); add_cell(out, chip, "default", c);
			c = cell("field", chip); lt_setn(c, "reg", 8); lt_setn(c, "mask", 0x7); lt_setn(c, "value", queue[(int)d]); add_cell(out, chip, "default", c);
			lt_setn(r, "default", d); lt_setn(r, "default_queue", queue[(int)d]);
		}
		if (lt_truthy(lt_get(p, "sched"))) {
			lt *c = cell("qctrl", chip); lt_setn(c, "ptr", 0); lt_setn(c, "mask", 0xff); lt_set(c, "value", lt_copy(lt_get(p, "sched"))); add_cell(out, chip, "sched", c);
			lt_set(r, "sched", lt_copy(lt_get(p, "sched_name")));
		}
		if (lt_truthy(lt_get(p, "egress"))) {
			lt *wd;
			lt *dec = nq_egress_words(lt_get(p, "egress"), &wd);
			const char *em = lt_gets(p, "egress_mode");
			int mode = mode_v(em ? em : "l2");
			lt *c = cell("field", chip); lt_setn(c, "reg", 9); lt_setn(c, "mask", 0x7f); lt_setn(c, "value", lt_n(dec)); add_cell(out, chip, "egress", c);
			c = cell("field", chip); lt_setn(c, "reg", 10); lt_setn(c, "mask", 0xffff); lt_setn(c, "value", mode * 16384 + lt_n(wd)); add_cell(out, chip, "egress", c);
			lt_unref(dec); lt_unref(wd);
			lt_set(r, "egress_rate", lt_copy(lt_get(p, "egress"))); lt_sets(r, "egress_mode", em ? em : "l2");
		}
		if (lt_truthy(lt_get(p, "ingress"))) {
			double ing = lt_getn(p, "ingress", 0);
			double burst;
			if (lt_truthy(lt_get(p, "burst"))) burst = lt_getn(p, "burst", 0);
			else {
				lt *why0;
				lt *s0 = custom_setup(ing, 1600, &why0);
				lt_unref(why0);
				burst = floor(ing * 1000 / 8 * 0.25); if (burst < 16000) burst = 16000;
				if (s0) { double m = floor((double)0xFFFFFF / lt_getn(s0, "inc", 1)) - 1; if (m < burst) burst = m; if (burst < 1600) burst = 1600; }
				lt_unref(s0);
			}
			lt *why;
			lt *setup = custom_setup(ing, burst, &why);
			if (!setup) {
				lt *ws = lt_tostring(why);
				lerr("QoS: %s: ingress_rate %s: %s", nm, lt_numfmt(ing, nb), lt_s(ws));
				lt_unref(ws); lt_unref(why); lt_unref(r);
				goto fail;
			}
			lt *w = NULL;
			const char *imeth = lt_gets(g, "ingress_method");
			if (imeth && !strcmp(imeth, "priority")) {
				if (lt_truthy(lt_get(caps, "ingress_priority")) || lt_truthy(lt_get(g, "unconfirmed"))) { w = resource_words(0, setup); lt_seti(w, 2, lt_num(255)); }
				else {
					lt *rf = lt_tab(); lt_set(rf, "port", lt_copy(name)); lt_sets(rf, "option", "ingress_method=priority");
					lt_sets(rf, "reason", "unverified on hardware (set qos.unconfirmed=1 to measure)");
					lt_push(lt_get(out, "refused"), rf);
				}
			}
			if (!w) w = resource_words(INGRESS_TYPES, setup);
			lt_unref(setup);
			lt *pr = lt_tab();
			lt_setn(pr, "port", chip); lt_setn(pr, "res", PIRL_RES); lt_set(pr, "words", w); lt_setn(pr, "rate", ing); lt_setn(pr, "burst", burst);
			char cb[32];
			lt *pk = lt_strf("%s:%d", lt_numfmt(chip, cb), PIRL_RES);
			lt_setk(lt_get(out, "pirl"), pk, pr);
			lt_setn(r, "ingress_rate", ing); lt_setn(r, "ingress_burst", burst);
			lt_sets(r, "ingress_method", lt_n(lt_geti(w, 1)) == 0 ? "priority" : "types");
		}
		lt *gd = lt_get(g, "dscp");
		if (gd && trust && (!strcmp(trust, "dscp") || !strcmp(trust, "both"))) {
			if (lt_truthy(lt_get(caps, "dscp_table")) || lt_truthy(lt_get(g, "unconfirmed"))) {
				for (int d = 0; d <= 63; d++) {
					lt *qd = lt_geti(gd, d);
					if (qd) { lt *c = cell("dscp", chip); lt_setn(c, "ptr", d); lt_setn(c, "mask", 0xf0); lt_setn(c, "value", lt_n(qd) * 16); add_cell(out, chip, "dscp", c); }
				}
				lt_push(lt_get(out, "dscp_ports"), lt_num(chip));
				lt_set(r, "dscp_queue", LT_TRUE);
			} else {
				lt *rf = lt_tab(); lt_set(rf, "port", lt_copy(name)); lt_sets(rf, "option", "dscp_queue");
				lt_sets(rf, "reason", "unverified on hardware: port register 0x17 format (set qos.unconfirmed=1 to measure)");
				lt_push(lt_get(out, "refused"), rf);
			}
		}
		lt_setk(lt_get(out, "report"), lt_copy(name), r);
	}
	if (lt_truthy(lt_get(q, "dscp_pri")) && !(lt_truthy(lt_get(caps, "dsa_pri_queue")) || lt_truthy(lt_get(g, "unconfirmed")))) {
		lt *rf = lt_tab(); lt_sets(rf, "port", "*"); lt_sets(rf, "option", "wan_qos priority (NPU dscp-pri)");
		lt_sets(rf, "reason", "unverified on hardware: FROM_CPU DSA PRI -> chip queue (set qos.unconfirmed=1 to measure)");
		lt_push(lt_get(out, "refused"), rf);
	} else if (lt_truthy(lt_get(q, "dscp_pri"))) {
		lbuf b; lb_init(&b);
		lt *gd = lt_get(g, "dscp");
		for (int d = 0; d <= 63; d++) { lt *x = gd ? lt_geti(gd, d) : NULL; lb_addf(&b, "%02x", x ? (unsigned)lt_n(x) : (unsigned)(d / 8)); }
		lt_set(out, "dscp_pri", lb_lt(&b));
	}
	if (lt_empty(lt_get(out, "pp2"))) lt_set(out, "pp2", NULL);
	if (lt_empty(lt_get(out, "wan"))) lt_set(out, "wan", NULL);
	lt_unref(names); lt_unref(own_caps); lt_unref(gown);
	return out;
fail:
	lt_unref(names); lt_unref(own_caps); lt_unref(gown); lt_unref(out);
	return NULL;
}
