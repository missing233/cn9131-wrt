/* Automatic port/VLAN ownership. Pure; never writes network. Sorted
 * iteration is by key text. */
#include "l2.h"
#include <stdlib.h>
#include <ctype.h>
#include <math.h>

#define SET(o, k) sv_set((o), (k), sv_bool(1))

/* list(x): a table gives its strings; otherwise split tostring(x or '') on whitespace */
static sv *alist(sv *x)
{
	sv *r = sv_arr();
	if (sv_istable(x)) { for (int i = 0; i < sv_len(x); i++) if (sv_is(sv_at(x, i), SV_STR)) sv_push(r, sv_at(x, i)); return r; }
	const char *s = sv_s(x) ? sv_s(x) : sv_is(x, SV_NUM) ? NUMTXT(x->u.n) : sv_is(x, SV_BOOL) ? (x->u.b ? "true" : "false") : "";
	while (*s) {
		while (*s && isspace((unsigned char)*s)) s++;
		size_t n = 0;
		while (s[n] && !isspace((unsigned char)s[n])) n++;
		if (n) sv_push(r, sv_strn(s, n));
		s += n;
	}
	return r;
}
static double hash(const char *s) { double h = 5381; for (; *s; s++) h = fmod(h * 33 + (unsigned char)*s, 1000003); return h; }
static int asic_rank(const char *p) { int a = bd_asic(BD, p); return a ? a : 99; }
static int asic_cmp(sv *a, sv *b, void *ud) { (void)ud; return asic_rank(sv_s(a)) - asic_rank(sv_s(b)); }
/* a port of a hardware-only VLAN that the chip does not carry (one member left) */
static void guard_only(sv *cfg, const char *port)
{
	sv *g = sv_ensure_arr(cfg, "guard_only");
	if (!sv_arr_has(g, port)) { sv_push(g, sv_str(port)); sv_sort(g, asic_cmp, NULL); }
}
static sv *keys_sorted(sv *o) { sv *r = sv_arr(); int n; const char **k = sv_sorted_keys(o, &n); for (int i = 0; i < n; i++) sv_push(r, sv_str(k[i])); return r; }
static const char *join(sv *a, const char *sep) { sbuf b = { 0 }; for (int i = 0; i < sv_len(a); i++) { if (i) sb_puts(&b, sep); sb_puts(&b, sv_s(sv_at(a, i))); } return sb_done(&b); }

/* resolver: dev -> {base, vid, qinq}; a macvlan or ipvlan device resolves as its lower device */
typedef struct { const char *base; int vid, qinq; } res;
static int resolve(sv *devsec, const char *dev, int depth, res *o)
{
	if (!dev || depth > 4) return 0;
	sv *d = sv_get(devsec, dev);
	if (d) {
		res p;
		if (!resolve(devsec, sv_gets(d, "parent"), depth + 1, &p)) return 0;
		if (p.vid || p.qinq || sv_getb(d, "stacked")) { *o = p; return 1; }
		if (val_is(sv_get(d, "type"), "8021ad")) { o->base = p.base; o->vid = 0; o->qinq = 1; return 1; }
		o->base = p.base; o->vid = (int)sv_n(sv_get(d, "vid"), 0); o->qinq = 0;
		return 1;
	}
	if (bd_front(BD, dev) >= 0) { o->base = dev; o->vid = 0; o->qinq = 0; return 1; }
	const char *digits;
	const char *b = bd_base_dot(BD, dev, &digits);
	if (b && bd_front(BD, b) >= 0) {
		double v = tonum(digits);
		if (v >= 1 && v <= 4094) { o->base = b; o->vid = (int)v; o->qinq = 0; return 1; }
	}
	return 0;
}

/* bridge-vlan port string: '^%s*([^:%s*]+):?([ut]?%*?)%s*$', fallback '^%s*([^:%s]+)' */
static int is_ws(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'; }
static int tail_ws(const char *s) { while (is_ws(*s)) s++; return *s == 0; }
static int rest_match(const char *s, int *t, int *star)
{
	/* :?  [ut]?  %*?  %s*$ -- each greedy, then backtracks */
	for (int c = (*s == ':'); c >= 0; c--) {
		const char *a = s + c;
		for (int f = (*a == 'u' || *a == 't'); f >= 0; f--) {
			const char *b = a + f;
			for (int st = (*b == '*'); st >= 0; st--) {
				if (tail_ws(b + st)) { *t = f && *a == 't'; *star = st; return 1; }
			}
		}
	}
	return 0;
}
static const char *bvport(const char *s0, int *tagged, int *pvid)
{
	const char *s = s0;
	while (is_ws(*s)) s++;
	size_t n = 0;
	while (s[n] && s[n] != ':' && !is_ws(s[n]) && s[n] != '*') n++;
	for (size_t k = n; k >= 1; k--) {
		int t, st;
		if (rest_match(s + k, &t, &st)) { *tagged = t; *pvid = st; return ar_strndup(s, k); }
	}
	*tagged = *pvid = 0;
	n = 0;
	while (s[n] && s[n] != ':' && !is_ws(s[n])) n++;
	return n ? ar_strndup(s, n) : NULL;
}

struct ctx { const char *source, *bridge, *interface, *untagged_key; int untagged_vid, pending; };

typedef struct {
	int manual;
	sv *R, *devsec, *bridges, *bonds, *dom, *doms_order, *holder, *qinq, *Rports;
} A;

static sv *conflict(A *a, const char *code, sv *t)
{
	if (!t) t = sv_obj();
	sv_set(t, "code", sv_str(code));
	if (sv_isnil(sv_get(t, "winner"))) sv_set(t, "winner", sv_str("router"));
	sv_set(t, "applied", sv_bool(!a->manual));
	sv_push(sv_get(a->R, "conflicts"), t);
	return t;
}
static void pconf(A *a, const char *p, const char *code) { sv *pr = sv_get(a->Rports, p); if (pr) sv_push(sv_get(pr, "conflicts"), sv_str(code)); }
/* the one place a slot conflict picks its winner: the router, unless the switch VLAN is locked */
static const char *winner(sv *s) { return sv_getb(s, "locked") ? "switch" : "router"; }
static sv *domain(A *a, const char *key, int vid)
{
	sv *d = sv_get(a->dom, key);
	if (d) {
		/* a VID domain keeps its VID whichever member names it first (an NPU member does not carry one) */
		if (vid && sv_isnil(sv_get(d, "vid"))) sv_set(d, "vid", sv_num(vid));
		return d;
	}
	{
		d = sv_obj();
		sv_set(d, "key", sv_str(key));
		if (vid) sv_set(d, "vid", sv_num(vid));
		sv_set(d, "members", sv_obj()); sv_set(d, "devices", sv_obj()); sv_set(d, "bridges", sv_obj());
		sv_set(d, "interfaces", sv_obj()); sv_set(d, "sources", sv_obj()); sv_set(d, "npu", sv_arr()); sv_set(d, "reasons", sv_arr());
		sv_set(a->dom, key, d);
		sv_push(a->doms_order, sv_str(key));
	}
	return d;
}
static sv *hold(A *a, const char *p)
{
	sv *h = sv_get(a->holder, p);
	if (!h) {
		h = sv_obj();
		sv_set(h, "parent", sv_arr()); sv_set(h, "tagged", sv_obj()); sv_set(h, "untagged_all", sv_arr());
		sv_set(a->holder, p, h);
	}
	return h;
}

/* VLAN device on a bond (bond0.100, or an 8021q section on the bond): the bond and the VID */
static const char *bond_vlan(A *a, const char *dev, int *vid)
{
	const char *bond; double v;
	sv *d = sv_get(a->devsec, dev);
	for (int i = 0; d && sv_getb(d, "stacked") && i < 4; i++) { dev = sv_gets(d, "parent"); d = sv_get(a->devsec, dev); }
	if (!dev) return NULL;
	if (d) {
		if (!val_is(sv_get(d, "type"), "8021q")) return NULL;
		bond = sv_gets(d, "parent"); v = sv_n(sv_get(d, "vid"), 0);
	} else {
		const char *dot = strrchr(dev, '.');
		if (!dot || !dot[1] || dot[1 + strspn(dot + 1, "0123456789")]) return NULL;
		bond = ar_strndup(dev, (size_t)(dot - dev)); v = tonum(dot + 1);
	}
	if (!bond || !sv_get(a->bonds, bond) || v < 1 || v > 4094) return NULL;
	*vid = (int)v;
	return bond;
}

static void use_at(A *a, const char *dev, res r, struct ctx *c);
/* A VLAN device on a bond tags its VID on every chip member of the bond: the chip drops tagged
 * frames of a VID the ingress port is not a member of. */
static void use(A *a, const char *dev, struct ctx *c)
{
	res r; int vid;
	if (resolve(a->devsec, dev, 0, &r)) { use_at(a, dev, r, c); return; }
	const char *bond = bond_vlan(a, dev, &vid);
	if (!bond) return;
	sv *bp = sv_get(sv_get(a->bonds, bond), "ports");
	for (int i = 0; i < sv_len(bp); i++)
		if (resolve(a->devsec, sv_s(sv_at(bp, i)), 0, &r) && !r.vid && !r.qinq) { r.vid = vid; use_at(a, dev, r, c); }
}
static void use_at(A *a, const char *dev, res r, struct ctx *c)
{
	const char *p = r.base;
	sv *pr = sv_get(a->Rports, p);
	sv *u = sv_obj();
	sv_set(u, "device", sv_str(dev));
	sv_set(u, "source", c->source ? sv_str(c->source) : NULL);
	sv_set(u, "bridge", c->bridge ? sv_str(c->bridge) : NULL);
	sv_set(u, "interface", c->interface ? sv_str(c->interface) : NULL);
	if (r.vid) sv_set(u, "vid", sv_num(r.vid));
	sv_set(u, "tagged", sv_bool(r.vid != 0));
	if (r.qinq) sv_set(u, "qinq", sv_bool(1));
	if (c->pending) sv_set(u, "pending", sv_bool(1));
	sv_push(sv_get(pr, "router"), u);
	if (c->pending) {
		sv *h = hold(a, p);
		if (r.vid) {
			sv *tg = sv_get(h, "tagged");
			if (sv_isnil(sv_geti(tg, r.vid))) sv_seti(tg, r.vid, sv_str(c->source));
			sv_push(sv_get(h, "parent"), sv_str(c->source));
		} else sv_set(h, "pending", sv_str(c->source));
		return;
	}
	if (bd_is_npu(BD, p)) {
		const char *key = r.vid ? ar_printf("vid:%d", r.vid) : c->untagged_key;
		if (key && sv_get(a->dom, key)) sv_push(sv_get(sv_get(a->dom, key), "npu"), sv_str(dev));
		else if (key) sv_push(sv_get(domain(a, key, r.vid), "npu"), sv_str(dev));
		return;
	}
	sv *h = hold(a, p);
	if (r.qinq) {
		if (!sv_has(a->qinq, p)) sv_set(a->qinq, p, sv_str(c->source));
		sv_push(sv_get(h, "parent"), sv_str(c->source));
		return;
	}
	const char *key; int tag, vid;
	if (r.vid) {
		key = ar_printf("vid:%d", r.vid); tag = 2; vid = r.vid;
		sv_push(sv_get(h, "parent"), sv_str(c->source));
		sv *tg = sv_get(h, "tagged");
		if (sv_isnil(sv_geti(tg, r.vid))) sv_seti(tg, r.vid, sv_str(c->source));
	} else { key = c->untagged_key; tag = 1; vid = c->untagged_vid; }
	if (!key) return;
	if (tag == 1) {
		sv *e = sv_obj(); sv_set(e, "key", sv_str(key)); sv_set(e, "source", sv_str(c->source));
		sv_push(sv_get(h, "untagged_all"), e);
		sv *hu = sv_get(h, "untagged");
		if (hu && !val_is(sv_get(hu, "key"), key)) {
			sv *t = sv_obj();
			sv_set(t, "port", sv_str(p));
			sv_set(t, "detail", sv_strf("%s / %s", sv_gets(hu, "source"), c->source));
			sv *x = conflict(a, "router-port-in-multiple-domains", t);
			pconf(a, p, sv_gets(x, "code"));
			return;
		}
		if (!hu) { hu = sv_obj(); sv_set(hu, "key", sv_str(key)); sv_set(hu, "source", sv_str(c->source)); sv_set(h, "untagged", hu); }
	}
	sv *d = domain(a, key, vid);
	sv_set(sv_get(d, "members"), p, sv_num(tag));
	sv_set(sv_get(d, "devices"), p, sv_str(dev));
	if (c->bridge) SET(sv_get(d, "bridges"), c->bridge);
	if (c->interface) SET(sv_get(d, "interfaces"), c->interface);
	SET(sv_get(d, "sources"), c->source);
}

/* A filtering bridge port's VLANs as the kernel has them; uci entries are compared only for the
 * status. The chip has one native VLAN per port (PVID = untagged egress), so a PVID on a tagged
 * VLAN or an extra untagged VLAN stays out of the chip as a conflict. */
static const char *ent_txt(sv *e) { return ar_printf("%s%s%s", NUMTXT(sv_n(sv_get(e, "vid"), 0)), sv_getb(e, "tagged") ? "t" : "u", sv_getb(e, "pvid") ? "*" : ""); }
static sv *kernel_entries(A *a, sv *b, sv *ranges, sv *uci, const char *dev, const char *port, int ad)
{
	sv *out = sv_arr(), *pv = NULL;
	for (int i = 0; i < sv_len(ranges); i++) {
		sv *r = sv_at(ranges, i);
		for (int v = (int)sv_n(sv_get(r, "lo"), 0); v <= (int)sv_n(sv_get(r, "hi"), 0); v++) {
			sv *x = sv_obj();
			sv_set(x, "vid", sv_num(v)); sv_set(x, "tagged", sv_bool(!sv_getb(r, "untagged"))); sv_set(x, "pvid", sv_bool(sv_getb(r, "pvid")));
			if (sv_getb(r, "pvid")) pv = x;
			sv_push(out, x);
		}
	}
	sv *seen = sv_obj(), *diff = sv_ensure_arr(b, "vlan_diff");
	for (int i = 0; i < sv_len(out); i++) sv_set(seen, ent_txt(sv_at(out, i)), sv_bool(1));
	for (int i = 0; i < sv_len(out); i++) { const char *t = ent_txt(sv_at(out, i)); int in = 0; for (int k = 0; k < sv_len(uci); k++) if (streq(ent_txt(sv_at(uci, k)), t)) in = 1; if (!in) sv_push(diff, sv_strf("%s:+%s", dev, t)); }
	for (int k = 0; k < sv_len(uci); k++) if (!sv_has(seen, ent_txt(sv_at(uci, k)))) sv_push(diff, sv_strf("%s:-%s", dev, ent_txt(sv_at(uci, k))));
	sv *keep = sv_arr();
	for (int i = 0; i < sv_len(out); i++) {
		sv *x = sv_at(out, i);
		const char *why = NULL;
		/* the chip's one native VLAN per port does not bind an 802.1ad port: its S-VLANs are payload there */
		if (!ad && x == pv && sv_getb(x, "tagged")) why = "pvid on a tagged VLAN";
		else if (!ad && pv && !sv_getb(pv, "tagged") && x != pv && !sv_getb(x, "tagged")) why = "untagged VLAN that is not the pvid";
		if (!why) { sv_push(keep, x); continue; }
		sv *t = sv_obj();
		sv_set(t, "port", sv_str(port)); sv_set(t, "vid", sv_copy(sv_get(x, "vid"))); sv_set(t, "detail", sv_strf("%s: %s", dev, why));
		pconf(a, port, sv_gets(conflict(a, "router-kernel-vlan-unsupported", t), "code"));
	}
	return keep;
}

static double sec_index(sv *s) { sv *i = sv_get(s, ".index"); if (sv_is(i, SV_NUM)) return i->u.n; if (sv_s(i)) { double d = tonum(sv_s(i)); return isnan(d) ? 0 : d; } return 0; }
static int sec_cmp(sv *a, sv *b, void *ud)
{
	(void)ud;
	double x = sec_index(a), y = sec_index(b);
	if (x != y) return x < y ? -1 : 1;
	return strcmp(sv_gets(a, ".name") ? sv_gets(a, ".name") : "", sv_gets(b, ".name") ? sv_gets(b, ".name") : "");
}
static int num_text_cmp(const void *a, const void *b, void *ud) { (void)ud; return strcmp(*(const char *const *)a, *(const char *const *)b); }
static int rmember_cmp(sv *a, sv *b, void *ud)
{
	(void)ud;
	int x = asic_rank(sv_gets(a, "port")), y = asic_rank(sv_gets(b, "port"));
	if (x != y) return x - y;
	return strcmp(sv_getb(a, "tagged") ? "true" : "false", sv_getb(b, "tagged") ? "true" : "false");
}
static int rvlan_cmp(sv *a, sv *b, void *ud)
{
	(void)ud;
	double x = sv_n(sv_get(a, "vid"), 0), y = sv_n(sv_get(b, "vid"), 0);
	if (x != y) return x < y ? -1 : 1;
	const char *p = sv_gets(a, "kind"), *q = sv_gets(b, "kind");
	return strcmp(p ? p : "nil", q ? q : "nil");
}
static int vid_cmp(sv *a, sv *b, void *ud) { (void)ud; double x = sv_n(sv_get(a, "vid"), 0), y = sv_n(sv_get(b, "vid"), 0); return x < y ? -1 : x > y; }

void auto_derive(sv *adm, sv *net, sv *facts, int opt_manual, sv **cfg_out, sv **ownership)
{
	A st = { 0 }, *a = &st;
	a->manual = opt_manual || val_is(sv_get(adm, "mode"), "manual");
	sv *cfg = sv_get(adm, "config");
	if (!cfg) cfg = sv_obj();
	if (!facts) { facts = sv_obj(); sv_set(facts, "devices", sv_obj()); sv_set(facts, "bridges", sv_obj()); }
	sv *fdev = sv_get(facts, "devices"), *fbr = sv_get(facts, "bridges");
	int preview = sv_truthy(sv_get(facts, "preview_pending"));
	sv *R = a->R = sv_obj();
	sv_set(R, "mode", sv_str(a->manual ? "manual" : "auto"));
	sv_set(R, "vlans", sv_arr());
	sv *Rports = a->Rports = sv_obj();
	sv_set(R, "ports", Rports);
	sv_set(R, "conflicts", sv_arr());
	sv_set(R, "network_known", sv_bool(sv_istable(net)));
	for (int i = 0; i < BD->nports; i++) {
		sv *pr = sv_obj();
		sv_set(pr, "owner", sv_str("unused"));
		sv_set(pr, "kind", sv_str(BD->ports[i].kind == BD_NPU ? "npu" : "asic"));
		sv_set(pr, "router", sv_arr()); sv_set(pr, "switch", sv_arr()); sv_set(pr, "conflicts", sv_arr());
		sv_set(Rports, BD->ports[i].name, pr);
	}

	/* 1 network (UCI intent) */
	sv *sections = sv_arr();
	if (sv_istable(net)) {
		int n; const char **k = sv_sorted_keys(net, &n);
		for (int i = 0; i < n; i++) {
			sv *s = sv_get(net, k[i]);
			if (!sv_istable(s)) continue;
			s = sv_copy(s);
			if (sv_isnil(sv_get(s, ".name"))) sv_set(s, ".name", sv_str(k[i]));
			sv_push(sections, s);
		}
	}
	sv_sort(sections, sec_cmp, NULL);
	sv *devsec = a->devsec = sv_obj(), *bridges = a->bridges = sv_obj(), *ifaces = sv_arr(), *bvlans = sv_arr(), *bonds = a->bonds = sv_obj();
	for (int i = 0; i < sv_len(sections); i++) {
		sv *s = sv_at(sections, i);
		const char *t = sv_gets(s, ".type"), *sname = sv_gets(s, ".name");
		if (streq(t, "device") && sv_gets(s, "name")) {
			const char *name = sv_gets(s, "name"), *type = sv_gets(s, "type");
			if (streq(type, "bridge")) {
				sv *b = sv_obj();
				sv_set(b, "name", sv_str(name)); sv_set(b, "uci_ports", alist(sv_get(s, "ports"))); sv_set(b, "uci", sv_bool(1));
				sv_set(b, "uci_filtering", sv_bool(val_is(sv_get(s, "vlan_filtering"), "1")));
				sv_set(b, "interfaces", sv_arr()); sv_set(b, "bvlans", sv_arr()); sv_set(b, "section", sv_copy(sv_get(s, ".name")));
				sv_set(bridges, name, b);
			} else if ((streq(type, "8021q") || streq(type, "8021ad")) && sv_truthy(sv_get(s, "ifname")) && !isnan(sv_is(sv_get(s, "vid"), SV_NUM) ? sv_get(s, "vid")->u.n : tonum(sv_gets(s, "vid")))) {
				sv *d = sv_obj();
				sv_set(d, "parent", sv_copy(sv_get(s, "ifname")));
				sv_set(d, "vid", sv_num(sv_is(sv_get(s, "vid"), SV_NUM) ? sv_get(s, "vid")->u.n : tonum(sv_gets(s, "vid"))));
				sv_set(d, "type", sv_str(type));
				sv_set(devsec, name, d);
			} else if ((streq(type, "macvlan") || streq(type, "ipvlan")) && sv_gets(s, "ifname")) {
				/* sends and receives on its lower device as is: uses the port, or the VID, of that device */
				sv *d = sv_obj();
				sv_set(d, "parent", sv_copy(sv_get(s, "ifname")));
				sv_set(d, "type", sv_str(type)); sv_set(d, "stacked", sv_bool(1));
				sv_set(devsec, name, d);
			} else if (streq(type, "bonding")) {
				sv *b = sv_obj();
				sv_set(b, "ports", alist(sv_get(s, "ports"))); sv_set(b, "source", sv_strf("device %s", name));
				sv_set(bonds, name, b);
			}
		} else if (streq(t, "bridge-vlan") && sv_gets(s, "device") && !isnan(sv_is(sv_get(s, "vlan"), SV_NUM) ? sv_get(s, "vlan")->u.n : tonum(sv_gets(s, "vlan")))) {
			sv *b = sv_obj();
			sv_set(b, "device", sv_copy(sv_get(s, "device")));
			sv_set(b, "vid", sv_num(sv_is(sv_get(s, "vlan"), SV_NUM) ? sv_get(s, "vlan")->u.n : tonum(sv_gets(s, "vlan"))));
			sv_set(b, "ports", alist(sv_get(s, "ports")));
			sv_push(bvlans, b);
		} else if (streq(t, "interface") && !streq(sname, "loopback")) {
			if (val_is(sv_get(s, "proto"), "bonding")) {
				sv *b = sv_obj();
				sv_set(b, "ports", alist(sv_get(s, "slaves"))); sv_set(b, "source", sv_strf("interface %s", sname)); sv_set(b, "iface", sv_str(sname));
				sv_set(bonds, ar_printf("bond-%s", sname), b);
			} else if (!val_is(sv_get(s, "disabled"), "1")) {
				if (val_is(sv_get(s, "type"), "bridge")) {
					const char *bn = ar_printf("br-%s", sname);
					if (!sv_get(bridges, bn)) {
						sv *b = sv_obj();
						sv_set(b, "name", sv_str(bn));
						sv_set(b, "uci_ports", alist(sv_truthy(sv_get(s, "ifname")) ? sv_get(s, "ifname") : sv_get(s, "ports")));
						sv_set(b, "uci", sv_bool(1)); sv_set(b, "uci_filtering", sv_bool(0));
						sv_set(b, "interfaces", sv_arr()); sv_set(b, "bvlans", sv_arr());
						sv_set(bridges, bn, b);
					}
					sv *i2 = sv_obj(), *dv = sv_arr();
					sv_push(dv, sv_str(bn));
					sv_set(i2, "name", sv_str(sname)); sv_set(i2, "devices", dv);
					sv_push(ifaces, i2);
				} else {
					sv *i2 = sv_obj();
					sv_set(i2, "name", sv_str(sname));
					sv_set(i2, "devices", alist(sv_truthy(sv_get(s, "device")) ? sv_get(s, "device") : sv_get(s, "ifname")));
					sv_push(ifaces, i2);
				}
			}
		}
	}
	for (int i = 0; i < sv_len(bvlans); i++) {
		sv *b = sv_at(bvlans, i);
		sv *br = sv_get(bridges, sv_gets(b, "device"));
		if (br) sv_push(sv_get(br, "bvlans"), b);
	}

	/* 2 runtime facts */
	sv *runtime = sv_obj();
	{
		int n; const char **k = sv_sorted_keys(fdev, &n);
		for (int i = 0; i < n; i++) {
			sv *d = sv_get(fdev, k[i]);
			if (!sv_istable(d)) continue;
			const char *br = sv_gets(d, "kernel_bridge");
			if (!sv_truthy(sv_get(d, "kernel_bridge"))) br = sv_gets(d, "bridge");
			if (br) sv_push(sv_ensure_arr(runtime, br), sv_str(k[i]));
			const char *bond = sv_gets(d, "bond");
			if (bond) {
				sv *b = sv_get(bonds, bond);
				if (!b) { b = sv_obj(); sv_set(b, "ports", sv_arr()); sv_set(b, "source", sv_strf("kernel bond %s", bond)); sv_set(bonds, bond, b); }
				if (!sv_arr_has(sv_get(b, "ports"), k[i])) sv_push(sv_get(b, "ports"), sv_str(k[i]));
			}
		}
	}
	{
		int n; const char **k = sv_sorted_keys(runtime, &n);
		for (int i = 0; i < n; i++) {
			sv *devs = sv_get(runtime, k[i]);
			/* devs were added in name order */
			if (!sv_get(bridges, k[i])) {
				sv *b = sv_obj();
				sv_set(b, "name", sv_str(k[i])); sv_set(b, "uci_ports", sv_arr()); sv_set(b, "uci", sv_bool(0));
				sv_set(b, "interfaces", sv_arr()); sv_set(b, "bvlans", sv_arr()); sv_set(b, "kernel_only", sv_bool(1));
				sv_set(bridges, k[i], b);
			}
			(void)devs;
		}
	}
	{
		int n; const char **k = sv_sorted_keys(bridges, &n);
		for (int i = 0; i < n; i++) {
			sv *b = sv_get(bridges, k[i]);
			sv *live = sv_get(runtime, k[i]);
			sv *known = fbr ? sv_get(fbr, k[i]) : NULL;
			if (!preview && (live || known)) { sv_set(b, "ports", live ? live : sv_arr()); sv_set(b, "source", sv_str("runtime")); }
			else { sv_set(b, "ports", sv_get(b, "uci_ports")); sv_set(b, "source", sv_str("uci")); }
			sv *f = known ? sv_get(known, "vlan_filtering") : NULL;
			if (preview || sv_isnil(f)) sv_set(b, "filtering", sv_bool(sv_getb(b, "uci_filtering")));
			else sv_set(b, "filtering", sv_bool(sv_is(f, SV_BOOL) && f->u.b));
			sv *inlive = sv_obj(), *ports = sv_get(b, "ports"), *pend = sv_arr();
			for (int j = 0; j < sv_len(ports); j++) SET(inlive, sv_s(sv_at(ports, j)));
			sv *up = sv_get(b, "uci_ports");
			for (int j = 0; j < sv_len(up); j++) if (!sv_has(inlive, sv_s(sv_at(up, j)))) sv_push(pend, sv_at(up, j));
			sv_set(b, "pending", pend);
		}
	}
	for (int i = 0; i < sv_len(ifaces); i++) {
		sv *it = sv_at(ifaces, i), *dv = sv_get(it, "devices");
		for (int j = 0; j < sv_len(dv); j++) {
			sv *br = sv_get(bridges, sv_s(sv_at(dv, j)));
			if (br) sv_push(sv_get(br, "interfaces"), sv_copy(sv_get(it, "name")));
		}
	}

	/* 3 router use */
	a->dom = sv_obj(); a->doms_order = sv_arr(); a->holder = sv_obj(); a->qinq = sv_obj();
	{
		int nb; const char **bk = sv_sorted_keys(bridges, &nb);
		for (int i = 0; i < nb; i++) {
			const char *bn = bk[i];
			sv *b = sv_get(bridges, bn);
			const char *src = ar_printf("bridge %s", bn);
			sv *ports = sv_get(b, "ports");
			if (sv_getb(b, "filtering")) {
				sv *bvl = sv_get(b, "bvlans");
				/* The chip parses only 0x8100 tags: on an 802.1ad bridge port untagged and S-tagged frames
				 * alike reach the PVID, so the port's S-VLANs are one untagged chip domain. */
				int ad = sv_getb(sv_get(fbr, bn), "vlan_8021ad");
				for (int j = 0; j < sv_len(ports); j++) {
					const char *dev = sv_s(sv_at(ports, j));
					res r; int ok = resolve(devsec, dev, 0, &r);
					if (ok && r.vid) { struct ctx c = { src, bn, NULL, NULL, 0, 0 }; use(a, dev, &c); }
					else if (ok && !r.qinq) {
						sv *entries = sv_arr();
						for (int e = 0; e < sv_len(bvl); e++) {
							sv *ev = sv_at(bvl, e), *ep = sv_get(ev, "ports");
							for (int q = 0; q < sv_len(ep); q++) {
								int t, pv;
								const char *n = bvport(sv_s(sv_at(ep, q)), &t, &pv);
								if (streq(n, dev)) {
									sv *x = sv_obj();
									sv_set(x, "vid", sv_copy(sv_get(ev, "vid"))); sv_set(x, "tagged", sv_bool(t)); sv_set(x, "pvid", sv_bool(pv));
									sv_push(entries, x);
								}
							}
						}
						if (sv_len(bvl) == 0) {
							entries = sv_arr();
							sv *x = sv_obj();
							sv_set(x, "vid", sv_num(1)); sv_set(x, "tagged", sv_bool(0)); sv_set(x, "pvid", sv_bool(1)); sv_set(x, "default", sv_bool(1));
							sv_push(entries, x);
						}
						sv *kt = preview ? NULL : sv_get(sv_get(fbr, bn), "kernel_vlans");
						if (kt) entries = kernel_entries(a, b, sv_get(kt, dev), entries, dev, r.base, ad);
						if (sv_len(entries) == 0) {
							sv *h = hold(a, r.base);
							sv *e = sv_obj(); sv_set(e, "key", sv_str("none")); sv_set(e, "source", sv_str(src));
							sv_push(sv_get(h, "untagged_all"), e);
							sv_set(h, "filtering_none", sv_str(src));
							sv *u = sv_obj();
							sv_set(u, "device", sv_str(dev)); sv_set(u, "source", sv_str(src)); sv_set(u, "bridge", sv_str(bn)); sv_set(u, "note", sv_str("filtering-bridge-port-without-vlan"));
							sv_push(sv_get(sv_get(Rports, r.base), "router"), u);
						} else if (ad) {
							struct ctx c = { src, bn, NULL, ar_printf("br:%s", bn), 0, 0 };
							use(a, dev, &c);
						} else {
							sv *untag = sv_arr();
							for (int e = 0; e < sv_len(entries); e++) if (!sv_getb(sv_at(entries, e), "tagged")) sv_push(untag, sv_at(entries, e));
							sv *keep = NULL;
							if (sv_len(untag) == 1) keep = sv_at(untag, 0);
							else if (sv_len(untag) > 1) {
								for (int e = 0; e < sv_len(untag); e++) if (sv_getb(sv_at(untag, e), "pvid")) keep = sv_at(untag, e);
								if (!keep) keep = sv_at(untag, 0);
								for (int e = 0; e < sv_len(untag); e++) if (sv_at(untag, e) != keep) {
									sv *t = sv_obj();
									sv_set(t, "port", sv_str(r.base)); sv_set(t, "vid", sv_copy(sv_get(sv_at(untag, e), "vid"))); sv_set(t, "detail", sv_str(src));
									sv *x = conflict(a, "router-untagged-multi", t);
									pconf(a, r.base, sv_gets(x, "code"));
								}
							}
							for (int e = 0; e < sv_len(entries); e++) {
								sv *ev = sv_at(entries, e);
								int vid = (int)sv_n(sv_get(ev, "vid"), 0);
								if (sv_getb(ev, "tagged")) {
									sv *h = hold(a, r.base);
									sv_push(sv_get(h, "parent"), sv_str(src));
									if (sv_isnil(sv_geti(sv_get(h, "tagged"), vid))) sv_seti(sv_get(h, "tagged"), vid, sv_str(src));
									sv *u = sv_obj();
									sv_set(u, "device", sv_str(dev)); sv_set(u, "source", sv_str(src)); sv_set(u, "bridge", sv_str(bn));
									sv_set(u, "vid", sv_num(vid)); sv_set(u, "tagged", sv_bool(1));
									sv_push(sv_get(sv_get(Rports, r.base), "router"), u);
									sv *d = domain(a, ar_printf("vid:%d", vid), vid);
									if (!bd_is_npu(BD, r.base)) {
										sv_set(sv_get(d, "members"), r.base, sv_num(2));
										sv_set(sv_get(d, "devices"), r.base, sv_strf("%s.%d", dev, vid));
										SET(sv_get(d, "bridges"), bn);
										SET(sv_get(d, "sources"), src);
									} else sv_push(sv_get(d, "npu"), sv_strf("%s:t", dev));
								} else if (ev == keep) {
									struct ctx c = { src, bn, NULL, ar_printf("vid:%d", vid), vid, 0 };
									use(a, dev, &c);
								}
							}
						}
					} else if (ok) { struct ctx c = { src, bn, NULL, ar_printf("br:%s", bn), 0, 0 }; use(a, dev, &c); }
				}
			} else {
				for (int j = 0; j < sv_len(ports); j++) { struct ctx c = { src, bn, NULL, ar_printf("br:%s", bn), 0, 0 }; use(a, sv_s(sv_at(ports, j)), &c); }
			}
			sv *pend = sv_get(b, "pending");
			for (int j = 0; j < sv_len(pend); j++) { struct ctx c = { ar_printf("%s (pending)", src), bn, NULL, NULL, 0, 1 }; use(a, sv_s(sv_at(pend, j)), &c); }
		}
	}
	for (int i = 0; i < sv_len(ifaces); i++) {
		sv *it = sv_at(ifaces, i), *dv = sv_get(it, "devices");
		const char *iname = sv_gets(it, "name");
		for (int j = 0; j < sv_len(dv); j++) {
			const char *dev = sv_s(sv_at(dv, j));
			if (sv_get(bridges, dev) || dev[0] == '@') continue;
			res r;
			struct ctx c = { ar_printf("interface %s", iname), NULL, iname, resolve(devsec, dev, 0, &r) ? ar_printf("dev:%s", r.base) : NULL, 0, 0 };
			use(a, dev, &c);
		}
	}
	{
		int n; const char **k = sv_sorted_keys(bonds, &n);
		for (int i = 0; i < n; i++) {
			sv *bp = sv_get(sv_get(bonds, k[i]), "ports");
			for (int j = 0; j < sv_len(bp); j++) {
				const char *dev = sv_s(sv_at(bp, j));
				res r;
				if (!resolve(devsec, dev, 0, &r)) continue;
				if (!r.vid) {
					sv_set(hold(a, r.base), "bond", sv_str(k[i]));
					struct ctx c = { ar_printf("bond %s", k[i]), NULL, NULL, ar_printf("bond:%s", k[i]), 0, 0 };
					use(a, dev, &c);
				} else { struct ctx c = { ar_printf("bond %s", k[i]), NULL, NULL, NULL, 0, 0 }; use(a, dev, &c); }
			}
		}
	}
	{
		int n; const char **k = sv_sorted_keys(fdev, &n);
		for (int i = 0; i < n; i++) {
			sv *d = sv_get(fdev, k[i]);
			if (!sv_istable(d) || !sv_getb(d, "owned")) continue;
			res r;
			if (resolve(devsec, k[i], 0, &r) && r.vid && sv_isnil(sv_geti(sv_get(hold(a, r.base), "tagged"), r.vid))) {
				struct ctx c = { ar_printf("device %s", k[i]), NULL, NULL, NULL, 0, 0 };
				use(a, k[i], &c);
			}
		}
	}
	/* front ports and their VLAN devices npud forwards for a passthrough rule (ubus npud passthrough in_use):
	 * allocated like a standalone router port or router VLAN unless the network configuration already uses them */
	{
		sv *pt = sv_get(facts, "passthrough");
		int n; const char **k = sv_istable(pt) ? sv_sorted_keys(pt, &n) : NULL;
		for (int i = 0; k && i < n; i++) {
			res r;
			if (!resolve(devsec, k[i], 0, &r) || r.qinq) continue;
			sv *pr = sv_get(Rports, r.base);
			if (!pr || (r.vid ? !sv_isnil(sv_geti(sv_get(hold(a, r.base), "tagged"), r.vid)) : sv_len(sv_get(pr, "router")) > 0)) continue;
			struct ctx c = { ar_printf("passthrough %s", sv_gets(pt, k[i])), NULL, NULL, r.vid ? NULL : ar_printf("dev:%s", r.base), 0, 0 };
			use(a, k[i], &c);
		}
	}
	{
		int n; const char **k = sv_sorted_keys(a->qinq, &n);
		for (int i = 0; i < n; i++) {
			const char *p = k[i], *src = sv_gets(a->qinq, p);
			sv *h = hold(a, p);
			const char *key = sv_gets(sv_get(h, "untagged"), "key");
			if (!key) {
				key = ar_printf("dev:%s", p);
				sv *d = domain(a, key, 0);
				sv_set(sv_get(d, "members"), p, sv_num(1));
				sv_set(sv_get(d, "devices"), p, sv_str(p));
				SET(sv_get(d, "sources"), src);
				sv *hu = sv_obj(); sv_set(hu, "key", sv_str(key)); sv_set(hu, "source", sv_str(src));
				sv_set(h, "untagged", hu);
			}
			sv_set(sv_get(a->dom, key), "force", sv_strf("router-qinq-subif:%s", p));
		}
	}

	/* 4 switch VLANs */
	sv *disabled_cfg = sv_obj(), *switch_vids = sv_obj();
	for (int i = 0; i < sv_len(sv_get(cfg, "disabled")); i++) SET(disabled_cfg, sv_s(sv_at(sv_get(cfg, "disabled"), i)));
	sv *cvl = sv_get(cfg, "vlans");
	for (int i = 0; i < sv_len(cvl); i++) SET(switch_vids, NUMTXT(sv_n(sv_get(sv_at(cvl, i), "vid"), 0)));
	sv *svl = sv_arr(), *linked_dom = sv_obj();
	sv *meta_all = sv_get(adm, "vlan_meta");
	for (int idx = 0; idx < sv_len(cvl); idx++) {
		sv *v = sv_at(cvl, idx);
		sv *meta = sv_at(meta_all, idx);
		if (!meta) meta = sv_obj();
		int vid = (int)sv_n(sv_get(v, "vid"), 0);
		sv *s = sv_obj();
		sv_set(s, "vid", sv_num(vid));
		sv_set(s, "section", sv_copy(sv_get(meta, "section")));
		sv *cpu = sv_get(v, "cpu");
		int scpu = !(sv_is(cpu, SV_BOOL) && !cpu->u.b);
		sv_set(s, "cpu", sv_bool(scpu));
		sv_set(s, "device", sv_copy(sv_get(meta, "device")));
		if (sv_getb(meta, "locked")) sv_set(s, "locked", sv_bool(1));
		sv_set(s, "entry", v);
		sv_set(s, "conflicts", sv_arr());
		sv *members = sv_arr();
		sv *un = sv_get(v, "untagged"), *tg = sv_get(v, "tagged");
		for (int k = 0; k < sv_len(un); k++) { sv *m = sv_obj(); sv_set(m, "port", sv_at(un, k)); sv_set(m, "dev", sv_at(un, k)); sv_set(m, "tag", sv_num(1)); sv_push(members, m); }
		for (int k = 0; k < sv_len(tg); k++) { sv *m = sv_obj(); sv_set(m, "port", sv_at(tg, k)); sv_set(m, "dev", sv_strf("%s.%d", sv_s(sv_at(tg, k)), vid)); sv_set(m, "tag", sv_num(2)); sv_push(members, m); }
		sv_set(s, "members", members);
		sv_push(svl, s);
		const char *section = sv_gets(s, "section");
		sv *sconf = sv_get(s, "conflicts");
#define CONF(code, t) do { sv *x_ = conflict(a, (code), (t)); sv_push(sconf, sv_copy(sv_get(x_, "code"))); } while (0)
		if (!scpu) continue;
		const char *link = NULL, *how = NULL;
		const char *device = sv_gets(s, "device");
		if (device) {
			if (sv_get(bridges, device)) { link = device; how = "device"; }
			else {
				sv *t = sv_obj();
				sv_set(t, "vid", sv_num(vid)); sv_set(t, "section", section ? sv_str(section) : NULL); sv_set(t, "detail", sv_str(device)); sv_set(t, "winner", sv_str("switch"));
				CONF("router-device-missing", t);
			}
		} else {
			sv *cand = sv_obj();
			int nb; const char **bk = sv_sorted_keys(bridges, &nb);
			for (int b = 0; b < nb; b++) {
				sv *br = sv_get(bridges, bk[b]);
				sv *set = sv_obj();
				for (int j = 0; j < sv_len(sv_get(br, "ports")); j++) SET(set, sv_s(sv_at(sv_get(br, "ports"), j)));
				for (int j = 0; j < sv_len(sv_get(br, "uci_ports")); j++) SET(set, sv_s(sv_at(sv_get(br, "uci_ports"), j)));
				for (int j = 0; j < sv_len(members); j++) if (sv_has(set, sv_gets(sv_at(members, j), "dev"))) SET(cand, bk[b]);
			}
			sv *c = keys_sorted(cand);
			if (sv_len(c) == 1) { link = sv_s(sv_at(c, 0)); how = "inferred"; }
			else if (sv_len(c) > 1) {
				sv *t = sv_obj();
				sv_set(t, "vid", sv_num(vid)); sv_set(t, "section", section ? sv_str(section) : NULL); sv_set(t, "detail", sv_str(join(c, ",")));
				CONF("switch-vlan-ambiguous-bridge", t);
			}
		}
		if (!link) continue;
		sv *b = sv_get(bridges, link);
		int filt = sv_getb(b, "filtering");
		const char *key = filt ? ar_printf("vid:%d", vid) : ar_printf("br:%s", link);
		if (sv_get(linked_dom, key)) {
			sv *t = sv_obj();
			sv_set(t, "vid", sv_num(vid)); sv_set(t, "section", section ? sv_str(section) : NULL);
			sv_set(t, "detail", sv_strf("%s (VLAN %s)", link, NUMTXT(sv_n(sv_get(sv_get(linked_dom, key), "vid"), 0))));
			CONF("bridge-linked-twice", t);
			continue;
		}
		sv *d = domain(a, key, filt ? vid : 0);
		SET(sv_get(d, "bridges"), link);
		int ok = 1;
		if (!filt) {
			sv *dm = sv_get(d, "members");
			int nm; const char **mk = sv_sorted_keys(dm, &nm);
			for (int j = 0; j < nm; j++) {
				if (sv_n(sv_get(dm, mk[j]), 0) == 1 && !sv_isnil(sv_geti(sv_get(hold(a, mk[j]), "tagged"), vid))) {
					ok = 0;
					sv *t = sv_obj();
					sv_set(t, "port", sv_str(mk[j])); sv_set(t, "vid", sv_num(vid)); sv_set(t, "section", section ? sv_str(section) : NULL); sv_set(t, "detail", sv_str(link));
					sv *x = conflict(a, "switch-vid-native-tagged", t);
					sv_push(sconf, sv_copy(sv_get(x, "code")));
					pconf(a, mk[j], sv_gets(x, "code"));
				}
			}
			sv *other = sv_get(a->dom, ar_printf("vid:%d", vid));
			if (ok && other) {
				sv *om = sv_get(other, "members");
				for (int j = 0; j < sv_nkeys(om); j++) if (sv_has(dm, sv_key(om, j))) ok = 0;
				if (!ok) {
					sv *t = sv_obj();
					sv_set(t, "vid", sv_num(vid)); sv_set(t, "section", section ? sv_str(section) : NULL); sv_set(t, "detail", sv_str(link));
					CONF("switch-vid-native-tagged", t);
				}
			}
			if (ok) sv_set(d, "vid", sv_num(vid));
		}
		sv_set(d, "switch", s);
		sv_set(s, "link", sv_str(link)); sv_set(s, "how", sv_str(how)); sv_set(s, "key", sv_str(key));
		sv_set(linked_dom, key, s);
		sv *bset = sv_obj();
		for (int j = 0; j < sv_len(sv_get(b, "ports")); j++) SET(bset, sv_s(sv_at(sv_get(b, "ports"), j)));
		for (int j = 0; j < sv_len(members); j++) {
			sv *m = sv_at(members, j);
			int inb;
			if (filt) inb = sv_n(sv_get(sv_get(d, "members"), sv_gets(m, "port")), -1) == sv_n(sv_get(m, "tag"), 0);
			else inb = sv_getb(bset, sv_gets(m, "dev"));
			sv_set(m, "effective", sv_bool(inb));
			if (!inb) {
				sv *t = sv_obj();
				sv_set(t, "port", sv_copy(sv_get(m, "port"))); sv_set(t, "vid", sv_num(vid)); sv_set(t, "section", section ? sv_str(section) : NULL); sv_set(t, "detail", sv_str(link));
				sv *x = conflict(a, "switch-member-not-in-bridge", t);
				sv_push(sconf, sv_copy(sv_get(x, "code")));
				pconf(a, sv_gets(m, "port"), sv_gets(x, "code"));
			}
		}
	}
	/* fixed VIDs */
	sv *router_vid = sv_obj();
	for (int i = 0; i < sv_len(a->doms_order); i++) {
		sv *d = sv_get(a->dom, sv_s(sv_at(a->doms_order, i)));
		sv *dv = sv_get(d, "vid");
		if (!sv_isnil(dv) && (sv_nkeys(sv_get(d, "members")) > 0 || sv_get(d, "switch")) && !sv_get(router_vid, NUMTXT(dv->u.n))) sv_set(router_vid, NUMTXT(dv->u.n), d);
	}
	for (int i = 0; i < sv_len(svl); i++) {
		sv *s = sv_at(svl, i);
		if (sv_get(s, "link")) continue;
		int vid = (int)sv_n(sv_get(s, "vid"), 0);
		const char *section = sv_gets(s, "section");
		sv *sconf = sv_get(s, "conflicts");
		const char *win = winner(s);
		sv *guarded = sv_arr();
		sv_set(s, "active", sv_bool(1));
		sv *rd = sv_geti(router_vid, vid);
		if (rd && sv_get(rd, "switch") != s) {
			sv *t = sv_obj();
			sv_set(t, "vid", sv_num(vid)); sv_set(t, "section", section ? sv_str(section) : NULL);
			sv_set(t, "detail", sv_str(join(keys_sorted(sv_get(rd, "sources")), ", ")));
			sv_set(t, "winner", sv_str(win));
			if (streq(win, "switch")) {
				/* the router VLAN stays out of the chip; its Linux devices are left to the x86 guard */
				CONF("router-vid-locked", t);
				sv_set(rd, "dead", sv_bool(1));
				sv *rm = sv_get(rd, "members");
				for (int j = 0; j < sv_nkeys(rm); j++) if (!sv_arr_has(guarded, sv_key(rm, j))) sv_push(guarded, sv_str(sv_key(rm, j)));
			} else {
				CONF("router-owns-vid", t);
				sv_set(s, "active", sv_bool(0));
			}
		}
		sv *keep = sv_obj(), *ku = sv_arr(), *kt = sv_arr();
		sv_set(keep, "untagged", ku); sv_set(keep, "tagged", kt);
		sv *members = sv_get(s, "members");
		for (int j = 0; j < sv_len(members); j++) {
			sv *m = sv_at(members, j);
			const char *port = sv_gets(m, "port");
			int tag = (int)sv_n(sv_get(m, "tag"), 0);
			sv *h = sv_get(a->holder, port);
			const char *why = NULL;
			if (sv_has(disabled_cfg, port)) why = "port-disabled";
			else if (h && sv_truthy(sv_get(h, "bond"))) why = "router-owns-port";
			/* a parent of router VLAN sub-interfaces gives its untagged slot only to a hardware-only VLAN: the x86 guard
			 * then drops untagged frames there and keeps the router's tagged slots */
			else if (tag == 1 && h && (sv_truthy(sv_get(h, "untagged")) || sv_truthy(sv_get(h, "pending")) || sv_len(sv_get(h, "untagged_all")) > 0 || (sv_getb(s, "cpu") && sv_len(sv_get(h, "parent")) > 0))) why = "router-owns-port";
			else if (tag == 2 && h && !sv_isnil(sv_geti(sv_get(h, "tagged"), vid)) && !sv_getb(rd, "dead")) why = "router-owns-port";
			if (why) {
				const char *detail = NULL;
				if (h) {
					sv *hu = sv_get(h, "untagged");
					if (hu && sv_gets(hu, "source")) detail = sv_gets(hu, "source");
					else if (sv_gets(h, "pending")) detail = sv_gets(h, "pending");
					else if (sv_len(sv_get(h, "parent")) > 0) detail = sv_s(sv_at(sv_get(h, "parent"), 0));
					else if (sv_s(sv_geti(sv_get(h, "tagged"), vid))) detail = sv_s(sv_geti(sv_get(h, "tagged"), vid));
					else if (sv_gets(h, "bond")) detail = ar_printf("bond %s", sv_gets(h, "bond"));
				}
				int locked = streq(why, "router-owns-port") && streq(win, "switch");
				sv *t = sv_obj();
				sv_set(t, "port", sv_str(port)); sv_set(t, "vid", sv_num(vid)); sv_set(t, "section", section ? sv_str(section) : NULL);
				sv_set(t, "detail", detail ? sv_str(detail) : NULL);
				if (locked) sv_set(t, "winner", sv_str("switch"));
				sv *x = conflict(a, locked ? "router-slot-locked" : why, t);
				sv_push(sconf, sv_copy(sv_get(x, "code")));
				pconf(a, port, sv_gets(x, "code"));
				if (!locked) { sv_set(m, "effective", sv_bool(0)); continue; }
				/* the router's use of this slot leaves the chip; Linux keeps it, behind the x86 guard */
				const char *key = sv_truthy(sv_get(h, "bond")) ? ar_printf("bond:%s", sv_gets(h, "bond")) : tag == 1 ? sv_gets(sv_get(h, "untagged"), "key") : NULL;
				sv *d = key ? sv_get(a->dom, key) : NULL;
				if (d) { sv_set(sv_get(d, "members"), port, NULL); sv_set(sv_get(d, "devices"), port, NULL); }
			}
			/* the router may use the other slots of this port (Linux brings the base device up for them) */
			if ((why || (tag == 1 && h && sv_len(sv_get(h, "parent")) > 0)) && !sv_arr_has(guarded, port)) sv_push(guarded, sv_str(port));
			sv_set(m, "effective", sv_bool(sv_getb(s, "active")));
			sv_push(tag == 1 ? ku : kt, sv_str(port));
		}
		int n = sv_len(ku) + sv_len(kt);
		if (sv_getb(s, "active") && n == 0) {
			sv *t = sv_obj();
			sv_set(t, "vid", sv_num(vid)); sv_set(t, "section", section ? sv_str(section) : NULL); sv_set(t, "winner", sv_str("router"));
			CONF("switch-vlan-too-few-members", t);
			sv_set(s, "active", sv_bool(0));
			for (int j = 0; j < sv_len(members); j++) sv_set(sv_at(members, j), "effective", sv_bool(0));
		} else if (sv_getb(s, "active") && !sv_getb(s, "cpu") && n == 1) {
			/* stays active so its port is not closed as unassigned; one port forwards nothing, so it stays out of the chip */
			sv *t = sv_obj();
			sv_set(t, "vid", sv_num(vid)); sv_set(t, "section", section ? sv_str(section) : NULL); sv_set(t, "winner", sv_str("router"));
			sv_set(t, "port", sv_copy(sv_at(sv_len(ku) ? ku : kt, 0)));
			CONF("switch-vlan-degraded", t);
			sv_set(s, "degraded", sv_bool(1));
		}
		sv_set(s, "keep", keep);
		if (sv_len(guarded) > 0) { sv_sort(guarded, asic_cmp, NULL); sv_set(s, "guarded", guarded); }
	}
#undef CONF

	/* 5 internal VID allocation */
	sv *used = sv_obj();
	for (int i = 0; i < sv_nkeys(router_vid); i++) SET(used, sv_key(router_vid, i));
	for (int i = 0; i < sv_nkeys(switch_vids); i++) SET(used, sv_key(switch_vids, i));
	const char *need[4096]; int nn = 0;
	for (int i = 0; i < sv_len(a->doms_order); i++) {
		const char *k = sv_s(sv_at(a->doms_order, i));
		sv *d = sv_get(a->dom, k);
		if (sv_isnil(sv_get(d, "vid")) && sv_nkeys(sv_get(d, "members")) > 0 && nn < 4096) need[nn++] = k;
	}
	sort_strings(need, nn);
	int span = AUTO_INTERNAL_HI - AUTO_INTERNAL_LO + 1;
	for (int i = 0; i < nn; i++) {
		int vid = AUTO_INTERNAL_HI - (int)fmod(hash(need[i]), span);
		int tries = 0;
		while (sv_has(used, NUMTXT(vid)) && tries < span) { vid--; if (vid < AUTO_INTERNAL_LO) vid = AUTO_INTERNAL_HI; tries++; }
		sv *d = sv_get(a->dom, need[i]);
		if (sv_has(used, NUMTXT(vid))) { sv *t = sv_obj(); sv_set(t, "detail", sv_str(need[i])); conflict(a, "internal-vid-exhausted", t); sv_set(d, "dead", sv_bool(1)); }
		else { SET(used, NUMTXT(vid)); sv_set(d, "vid", sv_num(vid)); sv_set(d, "internal", sv_bool(1)); }
	}

	/* 6 merge into chip VLANs */
	sv *chip = sv_obj();
	sv *g = sv_get(cfg, "multicast");
	for (int i = 0; i < sv_len(a->doms_order); i++) {
		const char *k = sv_s(sv_at(a->doms_order, i));
		sv *d = sv_get(a->dom, k);
		sv *dv = sv_get(d, "vid");
		if (sv_isnil(dv) || sv_getb(d, "dead") || !(sv_nkeys(sv_get(d, "members")) > 0 || sv_len(sv_get(d, "npu")) > 0 || sv_get(d, "switch"))) continue;
		const char *vk = NUMTXT(dv->u.n);
		sv *c = sv_get(chip, vk);
		if (!c) {
			c = sv_obj();
			sv_set(c, "vid", sv_num(dv->u.n));
			sv_set(c, "members", sv_obj()); sv_set(c, "devices", sv_obj()); sv_set(c, "bridges", sv_obj()); sv_set(c, "interfaces", sv_obj());
			sv_set(c, "sources", sv_obj()); sv_set(c, "npu", sv_arr());
			sv_set(c, "internal", sv_copy(sv_get(d, "internal")));
			sv_set(c, "keys", sv_arr());
			sv_set(chip, vk, c);
		}
		sv_push(sv_get(c, "keys"), sv_str(k));
		sv *dm = sv_get(d, "members"), *dd = sv_get(d, "devices");
		for (int j = 0; j < sv_nkeys(dm); j++) {
			sv_set(sv_get(c, "members"), sv_key(dm, j), sv_val(dm, j));
			sv_set(sv_get(c, "devices"), sv_key(dm, j), sv_get(dd, sv_key(dm, j)));
		}
		static const char *SETS[] = { "bridges", "interfaces", "sources" };
		for (int s = 0; s < 3; s++) { sv *x = sv_get(d, SETS[s]); for (int j = 0; j < sv_nkeys(x); j++) SET(sv_get(c, SETS[s]), sv_key(x, j)); }
		sv *np = sv_get(d, "npu");
		for (int j = 0; j < sv_len(np); j++) sv_push(sv_get(c, "npu"), sv_at(np, j));
		if (sv_get(d, "switch")) sv_set(c, "switch", sv_get(d, "switch"));
		if (sv_truthy(sv_get(d, "force"))) sv_set(c, "force", sv_get(d, "force"));
		if (!sv_truthy(sv_get(d, "internal"))) sv_set(c, "internal", sv_bool(0));
	}
	for (int i = 0; i < sv_nkeys(chip); i++) {
		sv *c = sv_val(chip, i), *cb = sv_get(c, "bridges");
		for (int j = 0; j < sv_nkeys(cb); j++) {
			sv *br = sv_get(bridges, sv_key(cb, j));
			sv *itf = br ? sv_get(br, "interfaces") : NULL;
			for (int k = 0; k < sv_len(itf); k++) SET(sv_get(c, "interfaces"), sv_s(sv_at(itf, k)));
		}
	}

	/* 7 compiler input and report */
	sv *out = sv_copy(cfg);
	sv *vlans = sv_arr(), *force = sv_obj(), *member_of = sv_obj();
	sv *hwr = sv_get(adm, "router_hardware_raw");
	int hwdef = sv_isnil(hwr) ? 1 : sv_truthy(hwr);
	int nck; const char **ck = sv_sorted_keys(chip, &nck);   /* tostring order */
	for (int i = 0; i < nck; i++) {
		sv *c = sv_get(chip, ck[i]);
		sv *cm = sv_get(c, "members");
		if (sv_nkeys(cm) == 0) continue;
		sv *e = sv_obj(), *et = sv_arr(), *eu = sv_arr();
		sv_set(e, "vid", sv_copy(sv_get(c, "vid"))); sv_set(e, "tagged", et); sv_set(e, "untagged", eu); sv_set(e, "cpu", sv_bool(1));
		int np; const char **pk = sv_sorted_keys(cm, &np);
		for (int j = 0; j < np; j++) { sv_push(sv_n(sv_get(cm, pk[j]), 0) == 1 ? eu : et, sv_str(pk[j])); SET(member_of, pk[j]); }
		sv_sort(et, asic_cmp, NULL); sv_sort(eu, asic_cmp, NULL);
		sv *sw = sv_get(c, "switch");
		sv *s = sw ? sv_get(sw, "entry") : NULL;
		if (s && !sv_isnil(sv_get(s, "cpu_hardware"))) sv_set(e, "cpu_hardware", sv_copy(sv_get(s, "cpu_hardware")));
		else sv_set(e, "cpu_hardware", sv_bool(hwdef));
		if (s && sv_truthy(sv_get(s, "igmp"))) sv_set(e, "igmp", sv_copy(sv_get(s, "igmp")));
		else { sv *ig = sv_obj(); sv_set(ig, "snooping", sv_bool(sv_getb(g, "snooping"))); sv_set(e, "igmp", ig); }
		if (s && sv_truthy(sv_get(s, "control_to_cpu"))) sv_set(e, "control_to_cpu", sv_copy(sv_get(s, "control_to_cpu")));
		sv_push(vlans, e);
		if (sv_truthy(sv_get(c, "force"))) sv_set(force, NUMTXT(sv_n(sv_get(c, "vid"), 0)), sv_get(c, "force"));
	}
	for (int i = 0; i < sv_len(svl); i++) {
		sv *s = sv_at(svl, i);
		if (!sv_get(s, "link") && sv_getb(s, "active") && sv_getb(s, "degraded")) {
			/* its one port stays open but out of the chip: x86 must not send there either */
			sv *keep = sv_get(s, "keep");
			for (int k = 0; k < 2; k++) { sv *l = sv_get(keep, k ? "tagged" : "untagged"); for (int j = 0; j < sv_len(l); j++) guard_only(out, sv_s(sv_at(l, j))); }
			continue;
		}
		if (sv_get(s, "link") || !sv_getb(s, "active")) continue;
		sv *e = sv_copy(sv_get(s, "entry"));
		sv *keep = sv_get(s, "keep");
		sv_set(e, "untagged", sv_get(keep, "untagged"));
		sv_set(e, "tagged", sv_get(keep, "tagged"));
		sv_set(e, "device", NULL); sv_set(e, "section", NULL);
		if (sv_get(s, "guarded")) sv_set(e, "guarded", sv_get(s, "guarded"));
		for (int j = 0; j < sv_len(sv_get(e, "untagged")); j++) SET(member_of, sv_s(sv_at(sv_get(e, "untagged"), j)));
		for (int j = 0; j < sv_len(sv_get(e, "tagged")); j++) SET(member_of, sv_s(sv_at(sv_get(e, "tagged"), j)));
		sv_push(vlans, e);
	}
	sv_sort(vlans, vid_cmp, NULL);
	sv *disabled = sv_arr();
	for (int i = 0; i < BD->nasic; i++) if (!sv_has(member_of, BD->asic_list[i])) sv_push(disabled, sv_str(BD->asic_list[i]));
	if (!a->manual) {
		sv *cd = sv_get(cfg, "disabled");
		for (int i = 0; i < sv_len(cd); i++) {
			const char *p = sv_s(sv_at(cd, i));
			sv *h = sv_get(a->holder, p);
			if (sv_has(member_of, p) && h && sv_truthy(sv_get(h, "untagged"))) {
				sv *t = sv_obj();
				sv_set(t, "port", sv_str(p)); sv_set(t, "detail", sv_copy(sv_get(sv_get(h, "untagged"), "source")));
				sv *x = conflict(a, "router-port-disabled-in-switch", t);
				pconf(a, p, sv_gets(x, "code"));
			}
		}
	}
	sv_set(out, "vlans", vlans);
	sv_set(out, "disabled", disabled);
	if (sv_nkeys(force) > 0) sv_set(out, "force_cpu", force);

	/* report: router devices */
	sv *dev_vids = sv_obj();
	for (int i = 0; i < nck; i++) {
		sv *c = sv_get(chip, ck[i]), *cb = sv_get(c, "bridges");
		int nb; const char **bk = sv_sorted_keys(cb, &nb);
		for (int j = 0; j < nb; j++) sv_push(sv_ensure_arr(dev_vids, bk[j]), sv_copy(sv_get(c, "vid")));
	}
	sv *Rdev = sv_arr();
	sv_set(R, "devices", Rdev);
	{
		int nb; const char **bk = sv_sorted_keys(bridges, &nb);
		for (int i = 0; i < nb; i++) {
			sv *b = sv_get(bridges, bk[i]), *e = sv_obj();
			sv_set(e, "name", sv_str(bk[i])); sv_set(e, "type", sv_str("bridge"));
			sv_set(e, "interfaces", sv_copy(sv_get(b, "interfaces"))); sv_set(e, "members", sv_copy(sv_get(b, "ports")));
			sv_set(e, "pending", sv_copy(sv_get(b, "pending"))); sv_set(e, "vlan_filtering", sv_copy(sv_get(b, "filtering")));
			sv_set(e, "source", sv_copy(sv_get(b, "source")));
			if (sv_getb(b, "kernel_only")) sv_set(e, "kernel_only", sv_bool(1));
			sv *kt = preview ? NULL : sv_get(sv_get(fbr, bk[i]), "kernel_vlans");
			if (sv_getb(b, "filtering") && kt) {
				sv *self = sv_arr(), *sr = sv_get(kt, bk[i]);
				for (int k = 0; k < sv_len(sr); k++) {
					sv *r = sv_at(sr, k);
					double lo = sv_n(sv_get(r, "lo"), 0), hi = sv_n(sv_get(r, "hi"), 0);
					sv_push(self, sv_strf("%s%s%s%s", NUMTXT(lo), hi > lo ? ar_printf("-%s", NUMTXT(hi)) : "", sv_getb(r, "untagged") ? "u" : "t", sv_getb(r, "pvid") ? "*" : ""));
				}
				sv_set(e, "vlan_source", sv_str("kernel")); sv_set(e, "vlans_self", self);
				sv_set(e, "vlan_diff", sv_copy(sv_truthy(sv_get(b, "vlan_diff")) ? sv_get(b, "vlan_diff") : sv_arr()));
			}
			sv_set(e, "chip_vids", sv_get(dev_vids, bk[i]) ? sv_get(dev_vids, bk[i]) : sv_arr());
			sv_push(Rdev, e);
		}
	}
	for (int i = 0; i < sv_len(ifaces); i++) {
		sv *it = sv_at(ifaces, i), *dv = sv_get(it, "devices");
		for (int j = 0; j < sv_len(dv); j++) {
			const char *dev = sv_s(sv_at(dv, j));
			res r;
			if (sv_get(bridges, dev) || !resolve(devsec, dev, 0, &r)) continue;
			double vid = r.vid;
			if (!r.vid) { sv *dd = sv_get(a->dom, ar_printf("dev:%s", r.base)); vid = dd ? sv_n(sv_get(dd, "vid"), 0) : 0; }
			sv *e = sv_obj(), *itf = sv_arr(), *mm = sv_arr(), *cv = sv_arr();
			sv_push(itf, sv_copy(sv_get(it, "name"))); sv_push(mm, sv_str(dev));
			if (bd_asic(BD, r.base) && vid) sv_push(cv, sv_num(vid));
			sv_set(e, "name", sv_str(dev)); sv_set(e, "type", sv_str("device")); sv_set(e, "interfaces", itf); sv_set(e, "members", mm); sv_set(e, "chip_vids", cv);
			sv_push(Rdev, e);
		}
	}
	/* report: VLANs */
	sv *Rvl = sv_get(R, "vlans");
	if (a->manual) {
		for (int i = 0; i < sv_len(svl); i++) {
			sv *s = sv_at(svl, i), *r = sv_obj();
			const char *link = sv_gets(s, "link");
			int scpu = sv_getb(s, "cpu");
			sv_set(r, "vid", sv_copy(sv_get(s, "vid"))); sv_set(r, "internal", sv_bool(0)); sv_set(r, "owner", sv_str("switch"));
			sv_set(r, "kind", sv_str(!scpu ? "switch-hardware" : link ? "switch-to-router" : "switch-cpu"));
			sv_set(r, "cpu", sv_bool(scpu)); sv_set(r, "section", sv_copy(sv_get(s, "section")));
			sv_set(r, "device", link ? sv_str(link) : sv_copy(sv_get(s, "device")));
			sv_set(r, "link", sv_copy(sv_get(s, "how"))); sv_set(r, "active", sv_bool(1)); sv_set(r, "conflicts", sv_get(s, "conflicts"));
			sv *rm = sv_arr(), *rb = sv_arr();
			if (link) sv_push(rb, sv_str(link));
			sv_set(r, "members", rm); sv_set(r, "bridges", rb);
			sv_set(r, "interfaces", link ? sv_copy(sv_get(sv_get(bridges, link), "interfaces")) : sv_arr());
			sv *src = sv_arr();
			sv *sec = sv_get(s, "section");
			sv_push(src, sv_strf("asic_vlan %s", sv_s(sec) ? sv_s(sec) : NUMTXT(sv_n(sv_get(s, "vid"), 0))));
			sv_set(r, "sources", src);
			sv *mem = sv_get(s, "members");
			for (int j = 0; j < sv_len(mem); j++) {
				sv *m = sv_at(mem, j), *x = sv_obj();
				sv_set(x, "port", sv_copy(sv_get(m, "port"))); sv_set(x, "tagged", sv_bool(sv_n(sv_get(m, "tag"), 0) == 2));
				sv_set(x, "device", sv_copy(sv_get(m, "dev"))); sv_set(x, "owner", sv_str("switch"));
				sv_push(rm, x);
			}
			sv_push(Rvl, r);
		}
	} else {
		for (int i = 0; i < nck; i++) {
			sv *c = sv_get(chip, ck[i]), *s = sv_get(c, "switch"), *r = sv_obj();
			sv_set(r, "vid", sv_copy(sv_get(c, "vid")));
			sv_set(r, "internal", sv_bool(sv_getb(c, "internal")));
			sv_set(r, "owner", sv_str(s ? "switch" : "router"));
			sv_set(r, "kind", sv_str(s ? "switch-to-router" : "router"));
			sv_set(r, "cpu", sv_bool(1));
			sv_set(r, "bridges", keys_sorted(sv_get(c, "bridges")));
			sv_set(r, "interfaces", keys_sorted(sv_get(c, "interfaces")));
			sv_set(r, "sources", keys_sorted(sv_get(c, "sources")));
			sv *rm = sv_arr();
			sv_set(r, "members", rm);
			sv_set(r, "npu_members", sv_get(c, "npu"));
			sv_set(r, "active", sv_bool(sv_nkeys(sv_get(c, "members")) > 0));
			sv_set(r, "section", s ? sv_copy(sv_get(s, "section")) : NULL);
			sv_set(r, "device", s ? sv_copy(sv_get(s, "link")) : NULL);
			sv_set(r, "link", s ? sv_copy(sv_get(s, "how")) : NULL);
			sv_set(r, "conflicts", s ? sv_get(s, "conflicts") : sv_arr());
			sv *rs = sv_arr();
			if (sv_truthy(sv_get(c, "force"))) sv_push(rs, sv_get(c, "force"));
			sv_set(r, "reasons", rs);
			sv *listed = sv_obj();
			if (s) { sv *mem = sv_get(s, "members"); for (int j = 0; j < sv_len(mem); j++) SET(listed, ar_printf("%s:%s", sv_gets(sv_at(mem, j), "port"), NUMTXT(sv_n(sv_get(sv_at(mem, j), "tag"), 0)))); }
			sv *cm = sv_get(c, "members");
			int np; const char **pk = sv_sorted_keys(cm, &np);
			for (int j = 0; j < np; j++) {
				int tag = (int)sv_n(sv_get(cm, pk[j]), 0);
				sv *x = sv_obj();
				sv_set(x, "port", sv_str(pk[j])); sv_set(x, "tagged", sv_bool(tag == 2));
				sv_set(x, "device", sv_copy(sv_get(sv_get(c, "devices"), pk[j])));
				sv_set(x, "owner", sv_str(s && sv_has(listed, ar_printf("%s:%d", pk[j], tag)) ? "switch" : "router"));
				sv_push(rm, x);
			}
			sv_push(Rvl, r);
		}
		for (int i = 0; i < sv_len(svl); i++) {
			sv *s = sv_at(svl, i);
			if (sv_get(s, "link")) continue;
			int scpu = sv_getb(s, "cpu");
			sv *r = sv_obj();
			sv_set(r, "vid", sv_copy(sv_get(s, "vid"))); sv_set(r, "internal", sv_bool(0)); sv_set(r, "owner", sv_str("switch"));
			sv_set(r, "kind", sv_str(scpu ? "switch-cpu" : "switch-hardware")); sv_set(r, "cpu", sv_bool(scpu));
			sv_set(r, "section", sv_copy(sv_get(s, "section"))); sv_set(r, "device", sv_copy(sv_get(s, "device")));
			sv_set(r, "active", sv_bool(sv_getb(s, "active"))); sv_set(r, "conflicts", sv_get(s, "conflicts"));
			if (sv_getb(s, "locked")) sv_set(r, "locked", sv_bool(1));
			sv *rm = sv_arr();
			sv_set(r, "members", rm); sv_set(r, "bridges", sv_arr()); sv_set(r, "interfaces", sv_arr());
			sv *src = sv_arr();
			sv *sec = sv_get(s, "section");
			sv_push(src, sv_strf("asic_vlan %s", sv_s(sec) ? sv_s(sec) : NUMTXT(sv_n(sv_get(s, "vid"), 0))));
			sv_set(r, "sources", src);
			sv *mem = sv_get(s, "members");
			for (int j = 0; j < sv_len(mem); j++) {
				sv *m = sv_at(mem, j), *x = sv_obj();
				sv_set(x, "port", sv_copy(sv_get(m, "port"))); sv_set(x, "tagged", sv_bool(sv_n(sv_get(m, "tag"), 0) == 2));
				sv_set(x, "device", sv_copy(sv_get(m, "dev"))); sv_set(x, "owner", sv_str("switch"));
				sv_set(x, "effective", sv_copy(sv_get(m, "effective")));
				sv_push(rm, x);
			}
			sv_push(Rvl, r);
		}
	}
	for (int i = 0; i < sv_len(Rvl); i++) sv_sort(sv_get(sv_at(Rvl, i), "members"), rmember_cmp, NULL);
	sv_sort(Rvl, rvlan_cmp, NULL);
	for (int i = 0; i < sv_len(Rvl); i++) {
		sv *r = sv_at(Rvl, i), *mem = sv_get(r, "members");
		for (int j = 0; j < sv_len(mem); j++) {
			sv *m = sv_at(mem, j);
			sv *pr = sv_get(Rports, sv_gets(m, "port"));
			sv *eff = sv_get(m, "effective");
			if (pr && val_is(sv_get(r, "owner"), "switch") && val_is(sv_get(m, "owner"), "switch") && !(sv_is(eff, SV_BOOL) && !eff->u.b)) {
				sv *u = sv_obj();
				sv_set(u, "vid", sv_copy(sv_get(r, "vid"))); sv_set(u, "tagged", sv_copy(sv_get(m, "tagged")));
				sv_set(u, "kind", sv_copy(sv_get(r, "kind"))); sv_set(u, "device", sv_copy(sv_get(r, "device")));
				sv_push(sv_get(pr, "switch"), u);
			}
		}
	}
	{
		int n; const char **k = sv_sorted_keys(Rports, &n);
		for (int i = 0; i < n; i++) {
			sv *pr = sv_get(Rports, k[i]);
			int router = 0, sw = sv_len(sv_get(pr, "switch")) > 0;
			sv *linked = sv_obj();
			for (int j = 0; j < sv_len(sv_get(pr, "switch")); j++) { const char *d = sv_gets(sv_at(sv_get(pr, "switch"), j), "device"); if (d) SET(linked, d); }
			for (int j = 0; j < sv_len(sv_get(pr, "router")); j++) { const char *b = sv_gets(sv_at(sv_get(pr, "router"), j), "bridge"); if (!(b && sv_has(linked, b))) router = 1; }
			sv_set(pr, "owner", sv_str(router && sw ? "mixed" : router ? "router" : sw ? "switch" : "unused"));
			if (bd_asic(BD, k[i]) && !a->manual) sv_set(pr, "chip_disabled", sv_bool(!sv_has(member_of, k[i])));
		}
	}
	/* no management-port exception: factory br-lan ports stay open only because netifd uses them;
	 * manual mode has no unassigned field */
	if (!a->manual) {
		sv *un = sv_arr();
		sv_set(R, "unassigned", un);
		sv *cu = sv_get(adm, "close_unassigned");
		if (!(sv_is(cu, SV_BOOL) && !cu->u.b))
			for (int i = 0; i < BD->nports; i++) {
				sv *pr = sv_get(Rports, BD->ports[i].name);
				if (val_is(sv_get(pr, "owner"), "unused")) { sv_set(pr, "unassigned", sv_bool(1)); sv_push(un, sv_str(BD->ports[i].name)); }
			}
	}
	(void)num_text_cmp;
	*ownership = R;
	*cfg_out = a->manual ? cfg : out;
}

/* unassigned ports join the port table as enabled=false (admin_apply closes them and reopens only its own);
 * explicit port options are kept; returns a new table */
sv *auto_close_ports(sv *ports, sv *R)
{
	sv *out = ports ? sv_copy(ports) : sv_obj();
	if (sv_is(out, SV_ARR) && sv_len(out) == 0) out = sv_obj();
	sv *un = sv_istable(R) ? sv_get(R, "unassigned") : NULL;
	for (int i = 0; i < sv_len(un); i++) {
		const char *name = sv_s(sv_at(un, i));
		sv *p = sv_get(out, name);
		if (!p) { p = sv_obj(); sv_set(p, "enabled", sv_bool(1)); sv_set(p, "protected", sv_bool(0)); sv_set(out, name, p); }
		sv_set(p, "enabled", sv_bool(0)); sv_set(p, "unassigned", sv_bool(1));
	}
	return out;
}
sv *auto_annotate(sv *report, sv *R)
{
	if (!sv_istable(report) || !sv_istable(R)) return report;
	sv *by = sv_obj();
	sv *rv = sv_get(R, "vlans");
	for (int i = 0; i < sv_len(rv); i++) {
		sv *v = sv_at(rv, i), *act = sv_get(v, "active");
		const char *k = NUMTXT(sv_n(sv_get(v, "vid"), 0));
		if (!(sv_is(act, SV_BOOL) && !act->u.b) && !sv_get(by, k)) sv_set(by, k, v);
	}
	for (int i = 0; i < sv_len(report); i++) {
		sv *v = sv_at(report, i);
		sv *o = sv_get(by, NUMTXT(sv_n(sv_get(v, "vid"), 0)));
		if (o) {
			sv_set(v, "owner", sv_copy(sv_get(o, "owner")));
			sv_set(v, "kind", sv_copy(sv_get(o, "kind")));
			sv_set(v, "internal", sv_getb(o, "internal") ? sv_bool(1) : NULL);
			sv_set(v, "section", sv_copy(sv_get(o, "section")));
			sv_set(v, "device", sv_copy(sv_get(o, "device")));
			sv_set(v, "interfaces", sv_copy(sv_get(o, "interfaces")));
			sv_set(v, "router_bridges", sv_copy(sv_get(o, "bridges")));
		} else if (val_is(sv_get(R, "mode"), "manual")) sv_set(v, "owner", sv_str("switch"));
	}
	return report;
}

static sv *entry_of(sv *cfg, int vid)
{
	sv *vl = sv_get(cfg, "vlans");
	for (int i = 0; i < sv_len(vl); i++) if (sv_n(sv_get(sv_at(vl, i), "vid"), 0) == vid) return sv_at(vl, i);
	return NULL;
}
static int drop_member(sv *cfg, sv *e, const char *port)
{
	int n = 0;
	static const char *K[] = { "untagged", "tagged" };
	for (int k = 0; k < 2; k++) {
		sv *l = sv_get(e, K[k]), *keep = sv_arr();
		for (int i = 0; i < sv_len(l); i++) if (!streq(sv_s(sv_at(l, i)), port)) sv_push(keep, sv_at(l, i));
		sv_set(e, K[k], keep);
		n += sv_len(keep);
	}
	sv *vl = sv_get(cfg, "vlans");
	if (n == 0) { sv *keep = sv_arr(); for (int i = 0; i < sv_len(vl); i++) if (sv_at(vl, i) != e) sv_push(keep, sv_at(vl, i)); sv_set(cfg, "vlans", keep); vl = keep; }
	int used = 0;
	for (int i = 0; i < sv_len(vl); i++) for (int k = 0; k < 2; k++) if (sv_arr_has(sv_get(sv_at(vl, i), K[k]), port)) used = 1;
	if (!used) { sv *d = sv_ensure_arr(cfg, "disabled"); sv_push(d, sv_str(port)); sv_sort(d, asic_cmp, NULL); }
	return n;
}
/* A hardware-only switch VLAN and a VLAN the CPU must see share a port pair (port mapping is per port,
 * not per VLAN): the loser by winner() gives up the later port of the pair. 0 = nothing to resolve. */
int auto_resolve_clash(sv *cfg, sv *R, const l2_peer_clash *c)
{
	sv *hw = entry_of(cfg, c->hw_vid), *cpu = entry_of(cfg, c->cpu_vid), *row = NULL;
	if (!hw || !cpu || !val_is(sv_get(R, "mode"), "auto")) return 0;
	sv *rv = sv_get(R, "vlans");
	for (int i = 0; i < sv_len(rv); i++) {
		sv *r = sv_at(rv, i);
		if (sv_n(sv_get(r, "vid"), 0) == c->hw_vid && val_is(sv_get(r, "kind"), "switch-hardware")) row = r;
	}
	if (!row) return 0;
	const char *port = asic_rank(c->p) > asic_rank(c->q) ? c->p : c->q;
	const char *win = sv_getb(row, "locked") ? "switch" : "router";
	sv *t = sv_obj();
	sv_set(t, "port", sv_str(port)); sv_set(t, "vid", sv_num(c->hw_vid)); sv_set(t, "section", sv_copy(sv_get(row, "section")));
	sv_set(t, "detail", sv_strf("%s/%s with VLAN %d", c->p, c->q, c->cpu_vid)); sv_set(t, "winner", sv_str(win)); sv_set(t, "applied", sv_bool(1));
	sv_set(t, "code", sv_str(streq(win, "switch") ? "router-slot-locked" : "router-shared-peer"));
	sv_push(sv_get(R, "conflicts"), t);
	sv_push(sv_ensure_arr(row, "conflicts"), sv_copy(sv_get(t, "code")));
	sv *pr = sv_get(sv_get(R, "ports"), port);
	if (pr) sv_push(sv_get(pr, "conflicts"), sv_copy(sv_get(t, "code")));
	if (streq(win, "switch")) {
		sv *g = sv_ensure_arr(hw, "guarded");
		if (!sv_arr_has(g, port)) { sv_push(g, sv_str(port)); sv_sort(g, asic_cmp, NULL); }
		drop_member(cfg, cpu, port);
		return 1;
	}
	sv *mem = sv_get(row, "members");
	for (int i = 0; i < sv_len(mem); i++) if (val_is(sv_get(sv_at(mem, i), "port"), port)) sv_set(sv_at(mem, i), "effective", sv_bool(0));
	if (pr) {
		sv *sw = sv_get(pr, "switch"), *keep = sv_arr();
		for (int i = 0; i < sv_len(sw); i++) if (sv_n(sv_get(sv_at(sw, i), "vid"), 0) != c->hw_vid) sv_push(keep, sv_at(sw, i));
		sv_set(pr, "switch", keep);
	}
	int left = drop_member(cfg, hw, port);
	if (left == 1) {
		/* one port left forwards nothing: out of the chip, the VLAN stays active (degraded) */
		const char *last = sv_len(sv_get(hw, "untagged")) ? sv_s(sv_at(sv_get(hw, "untagged"), 0)) : sv_s(sv_at(sv_get(hw, "tagged"), 0));
		guard_only(cfg, last);
		drop_member(cfg, hw, last);
		sv *d = sv_obj();
		sv_set(d, "code", sv_str("switch-vlan-degraded")); sv_set(d, "vid", sv_num(c->hw_vid)); sv_set(d, "port", sv_str(last));
		sv_set(d, "section", sv_copy(sv_get(row, "section"))); sv_set(d, "winner", sv_str("router")); sv_set(d, "applied", sv_bool(1));
		sv_push(sv_get(R, "conflicts"), d);
		sv_push(sv_get(row, "conflicts"), sv_str("switch-vlan-degraded"));
	}
	return 1;
}

/* one line per conflict, stable text: switchd logs the lines that appear and disappear */
sv *auto_conflict_lines(sv *R)
{
	sv *out = sv_arr(), *c = sv_get(R, "conflicts");
	for (int i = 0; i < sv_len(c); i++) {
		sv *x = sv_at(c, i);
		sbuf b = { 0 };
		sb_puts(&b, "");
		if (!sv_isnil(sv_get(x, "vid"))) sb_printf(&b, "VLAN %s", NUMTXT(sv_n(sv_get(x, "vid"), 0)));
		if (sv_gets(x, "port")) sb_printf(&b, "%s%s", b.n ? " " : "", sv_gets(x, "port"));
		sb_printf(&b, "%s%s", b.n ? ": " : "", sv_gets(x, "code"));
		if (sv_gets(x, "detail")) sb_printf(&b, " (%s)", sv_gets(x, "detail"));
		sb_printf(&b, ", %s wins", sv_gets(x, "winner") ? sv_gets(x, "winner") : "router");
		const char *line = sb_done(&b);
		if (!sv_arr_has(out, line)) sv_push(out, sv_str(line));
	}
	return out;
}
