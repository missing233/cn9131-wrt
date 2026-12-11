/* IPv6 address helpers. Addresses are lists of 8 numbers. */
#include "npud.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

/* groups(x): '' → {}, else each ':'-terminated part must be 1..4 hex digits */
static lt *groups(const char *x, size_t len)
{
	lt *t = lt_tab();
	if (len == 0) return t;
	lbuf b; lb_init(&b); lb_add(&b, x, len); lb_addc(&b, ':');
	lp_gm g; lp_gmatch_init(&g, b.p, b.len, "([^:]*):");
	lt *c[1];
	while (lp_gmatch_next(&g, c, 1)) {
		if (!lp_test(lt_s(c[0]), lt_slen(c[0]), "^%x%x?%x?%x?$")) { lt_unref(c[0]); lt_unref(t); lb_free(&b); return NULL; }
		lt_push(t, lt_num((double)strtol(lt_s(c[0]), NULL, 16)));
		lt_unref(c[0]);
	}
	lb_free(&b);
	return t;
}

static long find_plain(const char *s, size_t len, const char *needle, size_t from)
{
	size_t nl = strlen(needle);
	for (size_t i = from; i + nl <= len; i++) if (!memcmp(s + i, needle, nl)) return (long)i;
	return -1;
}

lt *ip6_parse(const lt *sv)
{
	if (!lt_isstr(sv)) return NULL;
	const char *s0 = lt_s(sv); size_t len = lt_slen(sv);
	if (len < 2 || len > 45 || !lp_test(s0, len, "^[%x:%.]+$")) return NULL;
	lt *c[5];
	lbuf sb; lb_init(&sb);
	if (lp_match(s0, len, "^(.*:)(%d+)%.(%d+)%.(%d+)%.(%d+)$", c, 5)) {
		double v[4];
		for (int i = 0; i < 4; i++) {
			lt_str2num(lt_s(c[i + 1]), lt_slen(c[i + 1]), &v[i]);
			if (v[i] > 255) { lp_free(c, 5); lb_free(&sb); return NULL; }
		}
		lb_add(&sb, lt_s(c[0]), lt_slen(c[0]));
		lb_addf(&sb, "%x:%x", (unsigned)(v[0] * 256 + v[1]), (unsigned)(v[2] * 256 + v[3]));
		lp_free(c, 5);
	} else {
		if (memchr(s0, '.', len)) return NULL;
		lb_add(&sb, s0, len);
	}
	const char *s = lb_cstr(&sb); size_t sl = sb.len;
	long at = find_plain(s, sl, "::", 0);
	lt *out;
	if (at >= 0) {
		if (find_plain(s, sl, "::", (size_t)at + 1) >= 0 || find_plain(s, sl, ":::", 0) >= 0) { lb_free(&sb); return NULL; }
		lt *L = groups(s, (size_t)at), *R = groups(s + at + 2, sl - (size_t)at - 2);
		if (!L || !R || lt_len(L) + lt_len(R) > 7) { lt_unref(L); lt_unref(R); lb_free(&sb); return NULL; }
		out = lt_tab();
		for (size_t i = 1; i <= lt_len(L); i++) lt_push(out, lt_copy(lt_geti(L, (double)i)));
		for (size_t i = 0; i < 8 - lt_len(L) - lt_len(R); i++) lt_push(out, lt_num(0));
		for (size_t i = 1; i <= lt_len(R); i++) lt_push(out, lt_copy(lt_geti(R, (double)i)));
		lt_unref(L); lt_unref(R);
	} else {
		out = groups(s, sl);
		if (!out || lt_len(out) != 8) { lt_unref(out); lb_free(&sb); return NULL; }
	}
	lb_free(&sb);
	return out;
}

static double G(const lt *g, int i) { return lt_n(lt_geti(g, i)); }

static void part(lbuf *b, const lt *g, int i, int j)
{
	for (int k = i; k <= j; k++) { if (k > i) lb_addc(b, ':'); lb_addf(b, "%x", (unsigned)G(g, k)); }
}

lt *ip6_format(const lt *g)
{
	int bs = 0, bl = 0, cs = 0, cl = 0;
	for (int i = 1; i <= 8; i++) {
		if (G(g, i) == 0) { if (cl == 0) cs = i; cl++; if (cl > bl) { bs = cs; bl = cl; } }
		else cl = 0;
	}
	lbuf b; lb_init(&b);
	if (bl < 2) { part(&b, g, 1, 8); return lb_lt(&b); }
	part(&b, g, 1, bs - 1);
	lb_adds(&b, "::");
	part(&b, g, bs + bl, 8);
	return lb_lt(&b);
}

lt *ip6_mask(const lt *g, double len)
{
	lt *o = lt_tab();
	for (int i = 1; i <= 8; i++) {
		double bits = len - (i - 1) * 16, v = G(g, i);
		if (bits >= 16) lt_push(o, lt_num(v));
		else if (bits <= 0) lt_push(o, lt_num(0));
		else lt_push(o, lt_num(v - fmod(v, pow(2, 16 - bits))));
	}
	return o;
}

lt *ip6_hex(const lt *g)
{
	lbuf b; lb_init(&b);
	for (int i = 1; i <= 8; i++) lb_addf(&b, "%04x", (unsigned)G(g, i));
	return lb_lt(&b);
}

static int eq8(const lt *a, const lt *b) { for (int i = 1; i <= 8; i++) if (G(a, i) != G(b, i)) return 0; return 1; }

lt *ip6_prefix(const lt *sv)
{
	if (!lt_isstr(sv)) return NULL;
	lt *c[2], *a, *l;
	if (lp_matchv(sv, "^([%x:%.]+)/(%d+)$", c, 2)) { a = c[0]; l = c[1]; }
	else { a = lt_ref((lt *)sv); l = lt_str("128"); }
	lt *g = ip6_parse(a);
	lt *ln = lt_tonumber(l);
	lt_unref(a); lt_unref(l);
	if (!g || !ln || lt_n(ln) < 0 || lt_n(ln) > 128) { lt_unref(g); lt_unref(ln); return NULL; }
	double len = lt_n(ln);
	lt *m = ip6_mask(g, len);
	lt_unref(g);
	lt *p = lt_tab();
	lt *f = ip6_format(m);
	char nb[32];
	lt_set(p, "text", lt_strf("%s/%s", lt_s(f), lt_numfmt(len, nb)));
	lt_unref(f);
	lt_set(p, "hex", ip6_hex(m));
	lt_set(p, "g", m);
	lt_set(p, "len", ln);
	return p;
}

int ip6_contains(const lt *p, const lt *q)
{
	double pl = lt_getn(p, "len", 0), ql = lt_getn(q, "len", 0);
	if (!(ql >= pl)) return 0;
	lt *m = ip6_mask(lt_get(q, "g"), pl);
	int r = eq8(m, lt_get(p, "g"));
	lt_unref(m);
	return r;
}
int ip6_overlap(const lt *p, const lt *q) { return ip6_contains(p, q) || ip6_contains(q, p); }

int ip6_special(const lt *p)
{
	const lt *g = lt_get(p, "g");
	if (lt_getn(p, "len", 0) < 16) return 1;
	if (G(g, 1) >= 0xff00) return 1;
	if (G(g, 1) >= 0xfe80 && G(g, 1) <= 0xfebf) return 1;
	if (G(g, 1) == 0 && G(g, 2) == 0 && G(g, 3) == 0 && G(g, 4) == 0 && G(g, 5) == 0) return 1;
	return 0;
}

static int cmp_lenhex(const lt *a, const lt *b, void *ud)
{
	(void)ud;
	double la = lt_getn(a, "len", 0), lb = lt_getn(b, "len", 0);
	if (la != lb) return la < lb ? -1 : 1;
	return lt_keycmp(lt_get(a, "hex"), lt_get(b, "hex"));
}
static int cmp_text(const lt *a, const lt *b, void *ud) { (void)ud; return lt_keycmp(lt_get(a, "text"), lt_get(b, "text")); }

lt *ip6_compact(const lt *list)
{
	lt *ok = lt_tab();
	for (size_t i = 1; i <= lt_len(list); i++) { lt *p = lt_geti(list, (double)i); if (!ip6_special(p)) lt_push(ok, lt_ref(p)); }
	lt_sort(ok, cmp_lenhex, NULL);
	lt *out = lt_tab();
	for (size_t i = 1; i <= lt_len(ok); i++) {
		lt *p = lt_geti(ok, (double)i);
		int covered = 0;
		for (size_t j = 1; j <= lt_len(out); j++) if (ip6_contains(lt_geti(out, (double)j), p)) { covered = 1; break; }
		if (!covered) lt_push(out, lt_ref(p));
	}
	lt_unref(ok);
	lt_sort(out, cmp_text, NULL);
	return out;
}

lt *ip6_intersect(const lt *p, const lt *q)
{
	if (ip6_contains(p, q)) return (lt *)q;
	if (ip6_contains(q, p)) return (lt *)p;
	return NULL;
}

lt *ip6_first_host(const lt *p)
{
	const lt *pg = lt_get(p, "g");
	lt *g = lt_tab();
	for (int i = 1; i <= 8; i++) lt_push(g, lt_num(G(pg, i)));
	if (lt_getn(p, "len", 0) < 128) lt_seti(g, 8, lt_num(G(g, 8) + 1));
	lt *r = ip6_format(g);
	lt_unref(g);
	return r;
}
