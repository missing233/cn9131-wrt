#include "npud.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static int name_ok(const lt *s) { return lt_isstr(s) && valid_ifname(lt_s(s)); }

static int ip_ok(const lt *s)
{
	if (!lt_isstr(s)) return 0;
	lt *c[4];
	if (!lp_matchv(s, "^(%d+)%.(%d+)%.(%d+)%.(%d+)$", c, 4)) return 0;
	int ok = 1; double first = 0;
	for (int i = 0; i < 4; i++) {
		double d; lt_str2num(lt_s(c[i]), lt_slen(c[i]), &d);
		char nb[32];
		if (d > 255 || strcmp(lt_numfmt(d, nb), lt_s(c[i]))) ok = 0;
		if (i == 0) first = d;
	}
	lp_free(c, 4);
	return ok && first > 0 && first < 224;
}

static lt *mac(const lt *s)
{
	if (!lt_isstr(s) || !lp_test(lt_s(s), lt_slen(s), "^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$")) return NULL;
	char h[3] = { lt_s(s)[0], lt_s(s)[1], 0 };
	if (strtol(h, NULL, 16) % 2 != 0 || !strcmp(lt_s(s), "00:00:00:00:00:00")) return NULL;
	lbuf b; lb_init(&b);
	for (const char *p = lt_s(s); *p; p++) lb_addc(&b, (char)((*p >= 'A' && *p <= 'Z') ? *p + 32 : *p));
	return lb_lt(&b);
}

/* integer(s,lo,hi): '^%s*(%d+)%s*$' within [lo,hi] */
static int integer(const lt *s, double lo, double hi, double *out)
{
	if (!lt_isstr(s)) return 0;
	lt *n = lp_match1(lt_s(s), lt_slen(s), "^%s*(%d+)%s*$");
	if (!n) return 0;
	double d; int ok = lt_str2num(lt_s(n), lt_slen(n), &d);
	lt_unref(n);
	if (ok && d >= lo && d <= hi) { *out = d; return 1; }
	return 0;
}

static lt *rd(lfn *read, const char *path)
{
	lt *p = lt_str(path);
	lt *r = lfn_call(read, 1, p);
	lt_unref(p);
	return r;
}

static lt *getk_or_new(lt *t, const lt *k, lt *(*mk)(void))
{
	lt *a = lt_getk(t, k);
	if (!a) { a = mk(); lt_setk(t, lt_copy(k), a); }
	return a;
}
static lt *new_rows(void) { lt *a = lt_tab(); lt_set(a, "rows", lt_tab()); return a; }

lt *ppp_prepare(const lt *dump, const lt *pppoe)
{
	lt *t = lt_tab(), *by = lt_tab(), *owners = lt_tab(), *l3 = lt_tab(), *sessions = lt_tab();
	lt_set(t, "by", by); lt_set(t, "owners", owners); lt_set(t, "l3", l3); lt_set(t, "sessions", sessions);
	lt *ifs = lt_gett(dump, "interface");
	int valid = lt_istab(dump) && ifs;
	lt_set(t, "valid", lt_bool(valid));
	if (valid) {
		for (size_t i = 1; i <= lt_len(ifs); i++) {
			lt *v = lt_geti(ifs, (double)i);
			lt *in = lt_get(v, "interface");
			if (lt_truthy(in)) lt_push(getk_or_new(by, in, lt_tab), lt_ref(v));
			lt *proto = lt_get(v, "proto"), *dev = lt_get(v, "device");
			if (lt_isstr(proto) && !strcmp(lt_s(proto), "pppoe") && lt_truthy(dev) && (lt_truthy(lt_get(v, "up")) || lt_truthy(lt_get(v, "pending")))) {
				lt_setk(owners, lt_copy(dev), lt_num(lt_n(lt_getk(owners, dev)) + 1));
			}
			lt *l3d = lt_get(v, "l3_device");
			if (lt_truthy(l3d)) lt_push(getk_or_new(l3, l3d, lt_tab), lt_ref(v));
		}
	}
	if (!lt_isstr(pppoe) || !lp_test(lt_s(pppoe), lt_slen(pppoe), "^Id%s+Address%s+Device%s*\n")) {
		lt_sets(t, "header_error", "invalid-pppoe-table");
		return t;
	}
	lp_gm g; lp_gmatch_init(&g, lt_s(pppoe), lt_slen(pppoe), "[^\n]+");
	lt *ln[1];
	while (lp_gmatch_next(&g, ln, 1)) {
		lt *line = ln[0];
		if (lp_test(lt_s(line), lt_slen(line), "^Id%s")) { lt_unref(line); continue; }
		lt *c[3];
		int ok = lp_matchv(line, "^%s*(%x%x%x%x%x%x%x%x)%s+([%x:]+)%s+(%S+)%s*$", c, 3);
		lt *m = ok ? mac(c[1]) : NULL;
		if (!ok || !m) { if (ok) lp_free(c, 3); lt_unref(line); lt_sets(t, "row_error", "invalid-pppoe-row"); break; }
		lt *a = getk_or_new(sessions, c[2], new_rows);
		double v = (double)strtoul(lt_s(c[0]), NULL, 16);
		if (!lt_get(a, "reason")) {
			if (v > 65535 || v == 0 || v == 65535) lt_sets(a, "reason", "invalid-session-id");
			else {
				lt *r = lt_tab();
				lt_setn(r, "sid", fmod(v, 256) * 256 + floor(v / 256));
				lt_set(r, "peer", lt_ref(m));
				lt_push(lt_get(a, "rows"), r);
			}
		}
		lt_unref(m);
		lp_free(c, 3);
		lt_unref(line);
	}
	return t;
}

static lt *no(const char *reason)
{
	lt *r = lt_tab();
	lt_set(r, "ready", LT_FALSE);
	lt_sets(r, "reason", reason);
	return r;
}

lt *ppp_observe(const lt *iface, const lt *dump, const lt *pppoe, lfn *read, const lt *prepared)
{
	lt *own_t = NULL;
	const lt *t = prepared;
	if (!t) t = own_t = ppp_prepare(dump, pppoe);
	lt *result = NULL;
#define NO(r) do { result = no(r); goto out; } while (0)
	if (!lt_truthy(lt_get(t, "valid"))) NO("missing-netifd-dump");
	lt *matches = lt_getk(lt_get(t, "by"), iface);
	lt *s = lt_geti(matches, 1);
	lt *proto = lt_get(s, "proto");
	if (lt_len(matches) != 1 || !lt_isstr(proto) || strcmp(lt_s(proto), "pppoe") || lt_get(s, "up") != LT_TRUE || lt_get(s, "pending") == LT_TRUE)
		NO("interface-not-ready");
	lt *dev = lt_get(s, "device"), *l3 = lt_get(s, "l3_device");
	if (!name_ok(dev) || !name_ok(l3) || lt_eq(dev, l3)) NO("invalid-devices");
	double owners = lt_n(lt_getk(lt_get(t, "owners"), dev));
	lt *addr = lt_get(s, "ipv4-address");
	lt *v4 = NULL;
	lt *a1 = lt_geti(addr, 1);
	if (lt_istab(addr) && lt_len(addr) == 1 && ip_ok(lt_get(a1, "address")) && ip_ok(lt_get(a1, "ptpaddress")) && lt_getn(a1, "mask", -1) == 32 && lt_hasn(a1, "mask"))
		v4 = a1;
	else if (addr && (!lt_istab(addr) || lt_len(addr) > 0)) NO("ipv4-not-ready");
	lt *wrap = lt_tab();
	lt *l3list = lt_getk(lt_get(t, "l3"), l3);
	lt_set(wrap, "interface", l3list ? lt_ref(l3list) : lt_tab());
	lt *v6why = NULL;
	lt *v6 = ppp_ipv6_info(wrap, l3, &v6why);
	lt_unref(wrap);
	lt *p6 = v6 ? lt_ref(lt_get(v6, "prefixes")) : lt_tab();
	lt_unref(v6);
	if (!v4 && lt_len(p6) == 0) { const char *w = lt_s(v6why); lt_unref(p6); result = no(w ? w : "ipv4-not-ready"); lt_unref(v6why); goto out; }
	if (lt_gets(t, "header_error")) { lt_unref(p6); lt_unref(v6why); NO(lt_gets(t, "header_error")); }
	char path[300];
	double index = 0, rec_sid = -1;
	snprintf(path, sizeof(path), "/sys/class/net/%s/ifindex", lt_s(l3));
	lt *ri = rd(read, path);
	int have_index = integer(ri, 1, 2147483647, &index);
	lt_unref(ri);
	lt *rec_mac = NULL;
	snprintf(path, sizeof(path), "/var/run/pppoe-session/%s", lt_s(l3));
	lt *rec = rd(read, path);
	if (lt_truthy(rec) && have_index) {
		lt *c[3];
		if (lp_matchv(rec, "^(%d+):([%x:]+) (%d+)", c, 3)) {
			lt *parts = lt_tab();
			lp_gm g; lp_gmatch_init(&g, lt_s(c[1]), lt_slen(c[1]), "[^:]+");
			lt *h[1];
			while (lp_gmatch_next(&g, h, 1)) lt_push(parts, h[0]);
			double rv; lt_str2num(lt_s(c[2]), lt_slen(c[2]), &rv);
			if (rv == index && lt_len(parts) == 6) {
				int ok = 1;
				lt *fm = lt_tab();
				for (size_t i = 1; i <= 6; i++) {
					lt *hh = lt_geti(parts, (double)i);
					if (!lp_test(lt_s(hh), lt_slen(hh), "^%x%x?$")) ok = 0;
					lt_push(fm, lt_strf("%02lx", strtoul(lt_s(hh), NULL, 16)));
				}
				if (ok) { lt_str2num(lt_s(c[0]), lt_slen(c[0]), &rec_sid); rec_mac = lt_concat(fm, ":"); }
				lt_unref(fm);
			}
			lt_unref(parts);
			lp_free(c, 3);
		}
	}
	lt_unref(rec);
	lt *session = lt_getk(lt_get(t, "sessions"), dev);
	lt *sreason = lt_get(session, "reason");
	if (lt_truthy(sreason) || lt_get(t, "row_error")) {
		const char *w = lt_truthy(sreason) ? lt_s(sreason) : lt_gets(t, "row_error");
		result = no(w); lt_unref(p6); lt_unref(v6why); lt_unref(rec_mac); goto out;
	}
	lt *rows = lt_get(session, "rows");
	double sid = -1; lt *peer = NULL;
	if (owners == 1 && lt_len(rows) == 1) {
		lt *r1 = lt_geti(rows, 1);
		sid = lt_getn(r1, "sid", -1); peer = lt_get(r1, "peer");
		if (rec_sid >= 0 && (rec_sid != sid || !lt_eq(rec_mac, peer))) { result = no("session-record-mismatch"); lt_unref(p6); lt_unref(v6why); lt_unref(rec_mac); goto out; }
	} else {
		if (rec_sid < 0) { result = no(owners != 1 ? "ambiguous-netifd-owner" : "ambiguous-kernel-session"); lt_unref(p6); lt_unref(v6why); lt_unref(rec_mac); goto out; }
		int n = 0;
		for (size_t i = 1; i <= lt_len(rows); i++) {
			lt *r = lt_geti(rows, (double)i);
			if (lt_getn(r, "sid", -1) == rec_sid && lt_eq(lt_get(r, "peer"), rec_mac)) { sid = lt_getn(r, "sid", -1); peer = lt_get(r, "peer"); n++; }
		}
		if (n != 1) { result = no("ambiguous-kernel-session"); lt_unref(p6); lt_unref(v6why); lt_unref(rec_mac); goto out; }
	}
	lt_unref(rec_mac);
	double under = 0, mtu = 0;
	snprintf(path, sizeof(path), "/sys/class/net/%s/ifindex", lt_s(dev));
	lt *x = rd(read, path); int hu = integer(x, 1, 2147483647, &under); lt_unref(x);
	snprintf(path, sizeof(path), "/sys/class/net/%s/mtu", lt_s(l3));
	x = rd(read, path); int hm = integer(x, 576, 1492, &mtu); lt_unref(x);
	snprintf(path, sizeof(path), "/sys/class/net/%s/address", lt_s(dev));
	x = rd(read, path);
	lt *own = NULL;
	if (lt_truthy(x)) { lt *w = lt_isstr(x) ? lp_match1(lt_s(x), lt_slen(x), "^%s*(%S+)%s*$") : NULL; own = mac(w); lt_unref(w); }
	lt_unref(x);
	x = rd(read, "/proc/sys/kernel/random/boot_id");
	lt *boot = (lt_truthy(x) && lt_isstr(x)) ? lp_match1(lt_s(x), lt_slen(x), "^%s*([%x%-]+)%s*$") : NULL;
	lt_unref(x);
	if (!have_index || !hu || !hm || !own || !boot || lt_slen(boot) != 36) {
		lt_unref(own); lt_unref(boot); lt_unref(p6); lt_unref(v6why); NO("kernel-device-not-ready");
	}
	result = lt_tab();
	lt_set(result, "ready", LT_TRUE);
	lt_set(result, "interface", lt_copy(iface));
	lt_set(result, "device", lt_copy(dev));
	lt_set(result, "l3_device", lt_copy(l3));
	lt_setn(result, "ifindex", index);
	lt_setn(result, "underlay_ifindex", under);
	lt_setn(result, "mtu", mtu);
	lt_set(result, "local_mac", lt_ref(own));
	lt_set(result, "peer_mac", lt_copy(peer));
	lt_setn(result, "sid", sid);
	lt_set(result, "local4", v4 ? lt_copy(lt_get(v4, "address")) : NULL);
	lt_set(result, "peer4", v4 ? lt_copy(lt_get(v4, "ptpaddress")) : NULL);
	lt_set(result, "boot_id", lt_ref(boot));
	lt_set(result, "prefixes6", lt_ref(p6));
	lt_set(result, "ipv6_reason", v6why);
	lt *idl = lt_tab();
	lt_push(idl, lt_ref(boot)); lt_push(idl, lt_copy(iface)); lt_push(idl, lt_copy(dev)); lt_push(idl, lt_num(under));
	lt_push(idl, lt_copy(l3)); lt_push(idl, lt_num(index)); lt_push(idl, lt_num(mtu)); lt_push(idl, lt_ref(own));
	lt_push(idl, lt_copy(peer)); lt_push(idl, lt_num(sid));
	lt_push(idl, v4 ? lt_copy(lt_get(v4, "address")) : lt_str("-"));
	lt_push(idl, v4 ? lt_copy(lt_get(v4, "ptpaddress")) : lt_str("-"));
	lt_push(idl, lt_concat(p6, ","));
	lt_set(result, "identity", lt_concat(idl, "|"));
	lt_unref(idl); lt_unref(own); lt_unref(boot); lt_unref(p6);
#undef NO
out:
	lt_unref(own_t);
	return result;
}

lt *ppp_record(const lt *l3dev, lfn *read, lfn *run, lt *cache, const lt *generation, const lt *uptime)
{
	lt *l3s = lt_tostring(l3dev);
	const char *l3 = lt_s(l3s);
	char path[300];
	snprintf(path, sizeof(path), "/var/run/pppoe-session/%s", l3);
	lt *file = rd(read, path);
	lt *result = NULL;
	if (!name_ok(l3dev)) { result = file; goto out; }
	double idx;
	snprintf(path, sizeof(path), "/sys/class/net/%s/ifindex", l3);
	lt *x = rd(read, path); int hi = integer(x, 1, 2147483647, &idx); lt_unref(x);
	if (!hi) { result = file; goto out; }
	if (lt_isstr(file)) {
		lt *m = lp_match1(lt_s(file), lt_slen(file), "^%d+:[%x:]+ (%d+)");
		double d; int eq = m && lt_str2num(lt_s(m), lt_slen(m), &d) && d == idx;
		lt_unref(m);
		if (eq) { result = file; goto out; }
	}
	snprintf(path, sizeof(path), "/var/run/pppd/%s.pid", l3);
	lt *pf = rd(read, path);
	if (!lt_truthy(pf)) { lt_unref(pf); snprintf(path, sizeof(path), "/var/run/%s.pid", l3); pf = rd(read, path); }
	lt *pm = lt_isstr(pf) ? lp_match1(lt_s(pf), lt_slen(pf), "^%s*(%d+)") : NULL;
	lt_unref(pf);
	double pid;
	int hp = integer(pm, 2, 4194304, &pid);
	lt_unref(pm);
	if (!hp) { result = file; goto out; }
	char pids[32]; lt_numfmt(pid, pids);
	snprintf(path, sizeof(path), "/proc/%s/comm", pids);
	x = rd(read, path);
	lt *comm = lt_isstr(x) ? lp_match1(lt_s(x), lt_slen(x), "^(%S+)") : lp_match1("", 0, "^(%S+)");
	int ispppd = comm && !strcmp(lt_s(comm), "pppd");
	lt_unref(comm); lt_unref(x);
	if (!ispppd) { result = file; goto out; }
	lt *stat = NULL;
	if (cache && lt_truthy(generation)) { snprintf(path, sizeof(path), "/proc/%s/stat", pids); stat = rd(read, path); }
	lt *fields = lt_tab();
	lt *tail = lt_isstr(stat) ? lp_match1(lt_s(stat), lt_slen(stat), "^%d+ %(.+%) (.*)") : NULL;
	lt_unref(stat);
	if (tail) {
		lp_gm g; lp_gmatch_init(&g, lt_s(tail), lt_slen(tail), "%S+");
		lt *f[1];
		while (lp_gmatch_next(&g, f, 1)) lt_push(fields, f[0]);
		lt_unref(tail);
	}
	lt *start = lt_geti(fields, 20);
	lt *key = NULL;
	if (start && lt_truthy(generation)) {
		lt *kl = lt_tab();
		lt_push(kl, lt_copy(generation)); lt_push(kl, lt_num(idx)); lt_push(kl, lt_num(pid)); lt_push(kl, lt_copy(start));
		lt_push(kl, lt_isstr(file) ? lt_ref(file) : lt_str(""));
		key = lt_concat(kl, "|");
		lt_unref(kl);
	}
	lt_unref(fields);
	lt *old = cache ? lt_getk(cache, l3dev) : NULL;
	if (key && old && lt_eq(lt_get(old, "key"), key) && lt_isnum(uptime) && lt_isnum(lt_get(old, "uptime")) && lt_n(uptime) >= lt_getn(old, "uptime", 0)) {
		lt_setn(old, "uptime", lt_n(uptime));
		result = lt_ref(lt_get(old, "record"));
		lt_unref(key); lt_unref(file);
		goto out;
	}
	if (cache) lt_setk(cache, lt_copy(l3dev), NULL);
	lt *outp = NULL;
	if (run) { lt *cmd = lt_strf("/usr/lib/npu/npucmd pppoe-sid %s", pids); outp = lfn_call(run, 1, cmd); lt_unref(cmd); }
	lt *c[2];
	const char *os = lt_isstr(outp) ? lt_s(outp) : "";
	size_t ol = lt_isstr(outp) ? lt_slen(outp) : 0;
	int ok = lp_match(os, ol, "^(%d+) (%x%x:%x%x:%x%x:%x%x:%x%x:%x%x) [%w_.%-]+\n?$", c, 2);
	lt_unref(outp);
	double sv;
	if (!ok || !integer(c[0], 1, 65534, &sv)) { if (ok) lp_free(c, 2); lt_unref(key); result = file; goto out; }
	char is[32];
	lt *record = lt_strf("%s:%s %s %s\n", lt_s(c[0]), lt_s(c[1]), lt_numfmt(idx, is), pids);
	lp_free(c, 2);
	if (key && cache && lt_isnum(uptime)) {
		lt *e = lt_tab();
		lt_set(e, "key", lt_ref(key)); lt_setn(e, "uptime", lt_n(uptime)); lt_set(e, "record", lt_ref(record));
		lt_setk(cache, lt_copy(l3dev), e);
	}
	lt_unref(key); lt_unref(file);
	result = record;
out:
	lt_unref(l3s);
	return result;
}

/* memo_read: each path read at most once per round (also missing files) */
struct memo { lfn f; lfn *inner; lt *values; lt *seen; };
static lt *memo_call(lfn *self, lt **args, int n)
{
	struct memo *m = (struct memo *)self;
	lt *path = n > 0 ? args[0] : NULL;
	if (!path) return lfn_call(m->inner, 1, path);
	if (!lt_getk(m->seen, path)) {
		lt *v = lfn_call(m->inner, 1, path);
		lt_setk(m->values, lt_copy(path), v);
		lt_setk(m->seen, lt_copy(path), LT_TRUE);
	}
	return lt_ref(lt_getk(m->values, path));
}
lfn *ppp_memo_read(lfn *read)
{
	struct memo *m = calloc(1, sizeof(*m));
	m->f.call = memo_call; m->inner = read; m->values = lt_tab(); m->seen = lt_tab();
	return &m->f;
}
void ppp_memo_free(lfn *f)
{
	if (!f) return;
	struct memo *m = (struct memo *)f;
	lt_unref(m->values); lt_unref(m->seen); free(m);
}

struct recrd { lfn f; lfn *read; lfn *run; lt *cache; const lt *s; const lt *t; lt *live; };
static lt *recrd_call(lfn *self, lt **args, int n)
{
	struct recrd *r = (struct recrd *)self;
	lt *path = n > 0 ? args[0] : NULL;
	lt *l3 = lt_isstr(path) ? lp_match1(lt_s(path), lt_slen(path), "^/var/run/pppoe%-session/([%w_.%-]+)$") : NULL;
	if (!l3) return lfn_call(r->read, 1, path);
	lt_setk(r->live, lt_copy(l3), LT_TRUE);
	lt *boot = rd(r->read, "/proc/sys/kernel/random/boot_id");
	if (!lt_truthy(boot)) { lt_unref(boot); boot = lt_str(""); }
	char p[300];
	lt *dv = lt_tostring(lt_get(r->s, "device"));
	snprintf(p, sizeof(p), "/sys/class/net/%s/ifindex", lt_s(dv));
	lt *under = rd(r->read, p);
	if (!lt_truthy(under)) { lt_unref(under); under = lt_str(""); }
	lt *sessions = lt_tab();
	lt *srows = lt_get(lt_getk(lt_get(r->t, "sessions"), lt_get(r->s, "device")), "rows");
	char nb[32];
	for (size_t i = 1; i <= lt_len(srows); i++) {
		lt *row = lt_geti(srows, (double)i);
		lt_push(sessions, lt_strf("%s:%s", lt_numfmt(lt_getn(row, "sid", 0), nb), lt_gets(row, "peer")));
	}
	lt_sort_strings(sessions);
	lt *gl = lt_tab();
	lt_push(gl, boot); lt_push(gl, lt_ref(dv)); lt_push(gl, under); lt_push(gl, lt_concat(sessions, ","));
	lt *gen = lt_concat(gl, "|");
	lt *res = ppp_record(l3, r->read, r->run, r->cache, gen, lt_get(r->s, "uptime"));
	lt_unref(gen); lt_unref(gl); lt_unref(sessions); lt_unref(dv); lt_unref(l3);
	return res;
}

lt *ppp_batch(const lt *dump, lfn *read0, lfn *run, lt *cache, lt **index)
{
	lfn *read = ppp_memo_read(read0);
	lt *pppoe = rd(read, "/proc/net/pppoe");
	lt *t = ppp_prepare(dump, pppoe);
	lt *out = lt_tab(), *live = lt_tab();
	size_t it = 0; lt *iface, *matches;
	while (lt_next(lt_get(t, "by"), &it, &iface, &matches)) {
		const lt *s = NULL;
		for (size_t i = 1; i <= lt_len(matches); i++) {
			lt *v = lt_geti(matches, (double)i);
			if (lt_isstr(lt_get(v, "proto")) && !strcmp(lt_gets(v, "proto"), "pppoe")) { s = v; break; }
		}
		if (!s) continue;
		struct recrd rr = { { recrd_call, NULL }, read, run, cache, s, t, live };
		lfn *mr = ppp_memo_read(&rr.f);
		lt *o = ppp_observe(iface, dump, pppoe, mr, t);
		ppp_memo_free(mr);
		lt_setk(out, lt_copy(iface), o);
	}
	if (cache) {
		lt *drop = lt_tab();
		it = 0; lt *k, *v;
		while (lt_next(cache, &it, &k, &v)) if (!lt_getk(live, k)) lt_push(drop, lt_copy(k));
		for (size_t i = 1; i <= lt_len(drop); i++) lt_setk(cache, lt_copy(lt_geti(drop, (double)i)), NULL);
		lt_unref(drop);
	}
	lt_unref(live); lt_unref(pppoe);
	ppp_memo_free(read);
	*index = t;
	return out;
}

lt *ppp_stable(const lt *first, const lt *last)
{
	if (lt_truthy(lt_get(first, "ready")) && lt_truthy(lt_get(last, "ready")) && lt_eq(lt_get(first, "identity"), lt_get(last, "identity")))
		return lt_ref((lt *)last);
	lt *r = lt_tab();
	lt_set(r, "ready", LT_FALSE);
	lt_sets(r, "reason", "binding-unavailable-or-changed");
	lt_set(r, "first_reason", lt_copy(lt_get(first, "reason")));
	lt_set(r, "last_reason", lt_copy(lt_get(last, "reason")));
	return r;
}

lt *ppp_ipv6_info(const lt *dump, const lt *l3dev, lt **why)
{
	*why = NULL;
	lt *ifs = lt_gett(dump, "interface");
	if (!lt_istab(dump) || !ifs || !name_ok(l3dev)) { *why = lt_str("missing-netifd-dump"); return NULL; }
	lt *raw = lt_tab(), *addrs = lt_tab(), *defs = lt_tab();
	static const char *keys[] = { "ipv6-address", "ipv6-prefix" };
	for (size_t i = 1; i <= lt_len(ifs); i++) {
		lt *v = lt_geti(ifs, (double)i);
		if (!lt_eq(lt_get(v, "l3_device"), l3dev) || lt_get(v, "up") != LT_TRUE) continue;
		for (int ki = 0; ki < 2; ki++) {
			lt *t = lt_get(v, keys[ki]);
			int bad = t && !lt_istab(t);
			for (size_t j = 1; !bad && j <= lt_len(t); j++) {
				lt *e = lt_geti(t, (double)j);
				if (!lt_istab(e) || !lt_isstr(lt_get(e, "address")) || !lt_isnum(lt_get(e, "mask"))) { bad = 1; break; }
				char nb[32];
				lt *ps = lt_strf("%s/%s", lt_gets(e, "address"), lt_numfmt(floor(lt_getn(e, "mask", 0)), nb));
				lt *p = ip6_prefix(ps);
				lt_unref(ps);
				if (!p) { bad = 1; break; }
				lt_push(raw, p);
				if (ki == 0 && !ip6_special(p)) {
					lt *g = ip6_parse(lt_get(e, "address"));
					if (g) { lt_push(addrs, ip6_format(g)); lt_unref(g); }
				}
			}
			if (bad) {
				lt_unref(raw); lt_unref(addrs); lt_unref(defs);
				*why = lt_strf("invalid-%s", keys[ki]);
				return NULL;
			}
		}
		lt *routes = lt_gett(v, "route");
		for (size_t j = 1; j <= lt_len(routes); j++) {
			lt *r = lt_geti(routes, (double)j);
			if (lt_istab(r) && lt_isstr(lt_get(r, "target")) && !strcmp(lt_gets(r, "target"), "::") && lt_isnum(lt_get(r, "mask")) && lt_getn(r, "mask", 1) == 0) {
				lt *d = lt_tab();
				lt_set(d, "nexthop", lt_copy(lt_get(r, "nexthop"))); lt_set(d, "source", lt_copy(lt_get(r, "source")));
				lt_set(d, "metric", lt_copy(lt_get(r, "metric"))); lt_set(d, "interface", lt_copy(lt_get(v, "interface")));
				lt_push(defs, d);
			}
		}
	}
	lt *pfx = ip6_compact(raw);
	lt_unref(raw);
	lt_sort_strings(addrs);
	lt *texts = lt_tab();
	for (size_t i = 1; i <= lt_len(pfx); i++) lt_push(texts, lt_copy(lt_get(lt_geti(pfx, (double)i), "text")));
	lt_unref(pfx);
	lt *r = lt_tab();
	lt_set(r, "prefixes", texts); lt_set(r, "addresses", addrs); lt_set(r, "defaults", defs);
	return r;
}
