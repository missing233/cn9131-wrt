#include "npud.h"
#include <stdio.h>
#include <string.h>

static const char *SH[] = { "cake", "htb", "hfsc", "tbf", "cbq", NULL };
static int is_shaper(const char *k) { for (int i = 0; k && SH[i]; i++) if (!strcmp(k, SH[i])) return 1; return 0; }
lt *wq_shapers(void) { lt *t = lt_tab(); for (int i = 0; SH[i]; i++) lt_set(t, SH[i], LT_TRUE); return t; }

lt *wq_parse_qdiscs(const lt *list)
{
	lt *by = lt_tab();
	if (!lt_istab(list)) return by;
	for (size_t i = 1; i <= lt_len(list); i++) {
		lt *q = lt_geti(list, (double)i);
		lt *dev = lt_get(q, "dev"), *kind = lt_get(q, "kind");
		if (!lt_istab(q) || !lt_isstr(dev) || !lt_isstr(kind)) continue;
		lt *d = lt_getk(by, dev);
		if (!d) { d = lt_tab(); lt_setk(by, lt_copy(dev), d); }
		if (!strcmp(lt_s(kind), "ingress") || !strcmp(lt_s(kind), "clsact")) lt_set(d, "ingress", LT_TRUE);
		else if (lt_get(q, "root") == LT_TRUE) lt_set(d, "root", lt_copy(kind));
	}
	return by;
}

static void walk(const lt *v, lt *out)
{
	if (!lt_istab(v)) return;
	const char *k = lt_gets(v, "kind");
	if (k && !strcmp(k, "mirred") && lt_isstr(lt_get(v, "to_dev"))) lt_push(out, lt_copy(lt_get(v, "to_dev")));
	if (k && !strcmp(k, "mirred") && lt_isstr(lt_get(v, "ifindex"))) lt_push(out, lt_copy(lt_get(v, "ifindex")));
	size_t it = 0; lt *kk, *x;
	while (lt_next(v, &it, &kk, &x)) if (lt_istab(x)) walk(x, out);
}
lt *wq_parse_mirred(const lt *list) { lt *out = lt_tab(); walk(list, out); return out; }

lt *wq_shaped(const lt *by, const lt *mirred)
{
	lt *out = lt_tab();
	size_t it = 0; lt *dev, *d;
	while (lt_next(by, &it, &dev, &d)) {
		if (lt_isstr(dev) && !strncmp(lt_s(dev), "ifb", 3)) continue;
		lt *root = lt_get(d, "root");
		lt *e = (lt_truthy(root) && is_shaper(lt_s(root))) ? root : NULL;
		lt *ing = NULL, *ifb = NULL;
		if (lt_truthy(lt_get(d, "ingress"))) {
			lt *ml = lt_getk(mirred, dev);
			for (size_t i = 1; i <= lt_len(ml); i++) {
				lt *t = lt_geti(ml, (double)i);
				lt *td = lt_getk(by, t);
				if (td && lt_truthy(lt_get(td, "root")) && is_shaper(lt_gets(td, "root"))) { ing = lt_get(td, "root"); ifb = t; break; }
			}
		}
		if (e || ing) {
			lt *x = lt_tab();
			lt_set(x, "egress", lt_copy(e)); lt_set(x, "ingress", lt_copy(ing)); lt_set(x, "ifb", lt_copy(ifb));
			lt_setk(out, lt_copy(dev), x);
		}
	}
	return out;
}

/* sections: UCI sections of config sqm, type queue (list of tables) */
lt *wq_sqm_sections(const lt *sections)
{
	lt *out = lt_tab();
	for (size_t i = 1; i <= lt_len(sections); i++) {
		lt *s = lt_geti(sections, (double)i);
		if (lt_isstr(lt_get(s, "enabled")) && !strcmp(lt_gets(s, "enabled"), "1") && lt_isstr(lt_get(s, "interface"))) {
			lt *n = lt_get(s, ".name");
			lt_setk(out, lt_copy(lt_get(s, "interface")), lt_truthy(n) ? lt_copy(n) : lt_str("queue"));
		}
	}
	return out;
}

lt *wq_reason(const lt *dev, const lt *sh, const lt *sqm)
{
	lt *ds = lt_tostring(dev);
	lt *r;
	if (sqm && lt_truthy(lt_getk(sqm, dev))) {
		lt *q = lt_tostring(lt_getk(sqm, dev));
		r = lt_strf("sqm-active:%s (%s)", lt_s(ds), lt_s(q));
		lt_unref(q); lt_unref(ds);
		return r;
	}
	lt *k = lt_get(sh, "egress");
	if (!lt_truthy(k)) k = lt_get(sh, "ingress");
	lt *ks = lt_truthy(k) ? lt_tostring(k) : lt_str("?");
	lbuf b; lb_init(&b);
	lb_adds(&b, "tc-shaper:"); lb_adds(&b, lt_s(ds)); lb_adds(&b, " ("); lb_adds(&b, lt_s(ks));
	if (lt_truthy(lt_get(sh, "ingress"))) {
		if (lt_truthy(lt_get(sh, "ifb"))) { lt *f = lt_tostring(lt_get(sh, "ifb")); lb_adds(&b, " ingress via "); lb_adds(&b, lt_s(f)); lt_unref(f); }
		else lb_adds(&b, " ingress");
	}
	lb_addc(&b, ')');
	lt_unref(ks); lt_unref(ds);
	return lb_lt(&b);
}

static lt *chain(const lt *dev, int depth, lt *seen, const lt *shaped, lfn *lower)
{
	if (!dev || lt_getk(seen, dev) || depth > 4) return NULL;
	lt_setk(seen, lt_copy(dev), LT_TRUE);
	if (lt_getk(shaped, dev)) return lt_copy(dev);
	lt *l = lower ? lfn_call(lower, 1, dev) : NULL;
	for (size_t i = 1; i <= lt_len(l); i++) {
		lt *h = chain(lt_geti(l, (double)i), depth + 1, seen, shaped, lower);
		if (h) { lt_unref(l); return h; }
	}
	lt_unref(l);
	return NULL;
}
lt *wq_context_hit(const lt *c, const lt *shaped, lfn *lower)
{
	lt *seen = lt_tab();
	lt *h = chain(lt_get(c, "l3_device"), 0, seen, shaped, lower);
	if (!h) h = chain(lt_get(c, "device"), 0, seen, shaped, lower);
	lt_unref(seen);
	return h;
}

lt *wq_flag_targets(const lt *shaped, lfn *front, lfn *is_bridge, lfn *uppers, lt **warn)
{
	lt *want = lt_tab(), *w = lt_tab();
	size_t it = 0; lt *dev, *x;
	while (lt_next(shaped, &it, &dev, &x)) {
		lt *br = is_bridge ? lfn_call(is_bridge, 1, dev) : NULL;
		int isbr = lt_truthy(br); lt_unref(br);
		if (isbr) { lt *ds = lt_tostring(dev); lt_push(w, lt_strf("shaper-on-bridge-not-enforced:%s (offloaded bridge flows bypass it)", lt_s(ds))); lt_unref(ds); continue; }
		lt *fr = lfn_call(front, 1, dev);
		int isf = lt_truthy(fr); lt_unref(fr);
		if (!isf) continue;
		lt_setk(want, lt_copy(dev), lt_copy(dev));
		lt *ups = uppers ? lfn_call(uppers, 1, dev) : NULL;
		for (size_t i = 1; i <= lt_len(ups); i++) {
			lt *u = lt_geti(ups, (double)i);
			lt *fu = lfn_call(front, 1, u);
			int f = lt_truthy(fu); lt_unref(fu);
			if (f && !lt_getk(want, u)) lt_setk(want, lt_copy(u), lt_copy(dev));
		}
		lt_unref(ups);
	}
	lt_sort_strings(w);
	*warn = w;
	return want;
}

lt *wq_flag_plan(const lt *want, const lt *owned, lfn *cur, lfn *ifindex, lt **clear, lt **forget)
{
	lt *set = lt_tab(), *cl = lt_tab(), *fg = lt_tab();
	size_t it = 0; lt *dev, *o;
	while (lt_next(want, &it, &dev, &o)) {
		lt *v = lfn_call(cur, 1, dev);
		if (lt_isnum(v) && lt_n(v) == 0) lt_push(set, lt_copy(dev));
		lt_unref(v);
	}
	it = 0;
	while (lt_next(owned, &it, &dev, &o)) {
		if (lt_getk(want, dev)) continue;
		lt *v = lfn_call(cur, 1, dev), *idx = lfn_call(ifindex, 1, dev);
		if (!v || !lt_eq(idx, lt_get(o, "ifindex"))) lt_push(fg, lt_copy(dev));
		else if (lt_isnum(v) && lt_n(v) == 1) lt_push(cl, lt_copy(dev));
		else lt_push(fg, lt_copy(dev));
		lt_unref(v); lt_unref(idx);
	}
	lt_sort_strings(set); lt_sort_strings(cl); lt_sort_strings(fg);
	*clear = cl; *forget = fg;
	return set;
}

int wq_cache_ok(const lt *cache, const lt *gen, lfn *ifindex)
{
	if (!lt_istab(cache) || !lt_eq(lt_get(cache, "gen"), gen)) return 0;
	size_t it = 0; lt *dev, *idx;
	while (lt_next(lt_get(cache, "ifindex"), &it, &dev, &idx)) {
		lt *v = lfn_call(ifindex, 1, dev);
		int eq = lt_eq(v, idx);
		lt_unref(v);
		if (!eq) return 0;
	}
	return 1;
}

static lt *label(const char *l, int want, int has_want)
{
	lt *e = lt_tab();
	lt_sets(e, "label", l);
	if (has_want) lt_setn(e, "want", want);
	return e;
}

lt *wq_npu_plan(const lt *want_pp2, const lt *dscp, const lt *have0, int fresh, const lt *npu_ports, lt **expect, lt **nextj)
{
	lt *own_have = NULL;
	const lt *have = have0;
	if (!lt_istab(have)) have = own_have = lt_tab();
	lt *empty = lt_tab();
	const lt *hp = fresh ? empty : (lt_get(have, "pp2") ? lt_get(have, "pp2") : empty);
	lt *lines = lt_tab(), *ex = lt_tab(), *nj = lt_tab(), *npp = lt_tab();
	lt_set(nj, "pp2", npp);
	lt_set(nj, "dscp", lt_copy(dscp));
	lt_set(nj, "port0", lt_bool(dscp != NULL));
	lt *ports = lt_tab();
	for (size_t i = 1; i <= lt_len(npu_ports); i++) lt_push(ports, lt_copy(lt_geti(npu_ports, (double)i)));
	lt_sort_strings(ports);
	char nb[32];
	for (size_t i = 1; i <= lt_len(ports); i++) {
		lt *d = lt_geti(ports, (double)i);
		lt *ds = lt_tostring(d);
		lt *w = lt_getk(want_pp2, d), *h = lt_getk(hp, ds);
		if (w) {
			lt *e = lt_tab();
			lt_set(e, "kbps", lt_copy(lt_get(w, "kbps"))); lt_set(e, "cbs", lt_copy(lt_get(w, "cbs")));
			lt_setk(npp, lt_ref(ds), e);
			if (fresh || !h || !lt_eq(lt_get(h, "kbps"), lt_get(w, "kbps")) || !lt_eq(lt_get(h, "cbs"), lt_get(w, "cbs"))) {
				lt *kb = lt_tostring(lt_get(w, "kbps")), *cb = lt_tostring(lt_get(w, "cbs"));
				lt_push(lines, lt_strf("pp2-rate %s %s %s", lt_s(ds), lt_s(kb), lt_s(cb)));
				lt_unref(kb); lt_unref(cb);
				lt *lab = lt_strf("PP2_%s", lt_s(ds)); lt_push(ex, label(lt_s(lab), 0, 0)); lt_unref(lab);
			}
		} else if (h || (fresh && lt_getk(lt_get(have, "pp2"), ds))) {
			lt_push(lines, lt_strf("pp2-rate %s 0 0", lt_s(ds)));
			lt *lab = lt_strf("PP2OFF_%s", lt_s(ds)); lt_push(ex, label(lt_s(lab), 0, 0)); lt_unref(lab);
		}
		lt_unref(ds);
	}
	(void)nb;
	if (dscp && (fresh || !lt_eq(lt_get(have, "dscp"), dscp) || !lt_truthy(lt_get(have, "port0")))) {
		lt_push(lines, lt_strf("attach 0 %d", ACCEL_ATTACH_MAXQ));
		{ lt *e = label("ATTACH0", 0, 0); lt_sets(e, "want", "+"); lt_push(ex, e); }
		lt *dsx = lt_tostring(dscp);
		lt_push(lines, lt_strf("dscp-pri %s", lt_s(dsx))); lt_unref(dsx);
		lt_push(ex, label("DSCPPRI", 0, 1));
	} else if (!dscp && (lt_truthy(lt_get(have, "dscp")) || (fresh && lt_truthy(lt_get(have, "port0"))))) {
		lt_pushs(lines, "dscp-pri off"); lt_push(ex, label("DSCPOFF", 0, 1));
	}
	lt *cat = lt_concat(lines, "\n");
	lbuf b; lb_init(&b); lb_add(&b, lt_s(cat), lt_slen(cat)); if (lt_len(lines) > 0) lb_addc(&b, '\n');
	lt_unref(cat); lt_unref(lines); lt_unref(ports); lt_unref(empty); lt_unref(own_have);
	*expect = ex; *nextj = nj;
	return lb_lt(&b);
}
