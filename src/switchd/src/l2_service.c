/* Pure functions of the l2 service: FDB pins, fast ageing on link down, port admin/ageing/static
 * MAC plans, port paths. */
#include "l2.h"
#include "l2_sync.h"
#include <stdlib.h>
#include <math.h>

#define PIN_REFRESH_AGE 3

/* front_port(dev): the front port of dev itself or of its VLAN subinterface (PortN.vid) */
const char *svc_front_port(const char *dev)
{
	if (!dev) return NULL;
	const char *digits;
	const char *b = bd_base_dot(BD, dev, &digits);
	const char *base = dev;
	/* dev:match(base_pattern..'%.%d+$'): .digits up to the end */
	if (b && !strcmp(dev + strlen(b) + 1, digits)) base = b;
	return bd_front(BD, base) >= 0 ? (base == dev ? dev : ar_strdup(base)) : NULL;
}
static const char *key_of(sv *e) { return ar_printf("%s|%s", NUMTXT(sv_n(sv_get(e, "vid"), 0)), sv_gets(e, "mac")); }
static int vidmac_cmp(sv *a, sv *b, void *ud)
{
	(void)ud;
	double x = sv_n(sv_get(a, "vid"), 0), y = sv_n(sv_get(b, "vid"), 0);
	if (x != y) return x < y ? -1 : 1;
	return strcmp(sv_gets(a, "mac"), sv_gets(b, "mac"));
}

sv *svc_fdb_sync_plan(sv *domains, sv *fdb)
{
	sv *out = sv_arr(), *seen = sv_obj();
	for (int i = 0; i < sv_len(domains); i++) {
		sv *d = sv_at(domains, i);
		sv *vv = sv_get(d, "vid");
		double vid = sv_is(vv, SV_NUM) ? vv->u.n : sv_s(vv) ? tonum(sv_s(vv)) : NAN;
		const char *br = sv_gets(d, "bridge");
		if (!br || isnan(vid) || vid < 1 || vid > 4094) continue;
		sv *asic = sv_obj();
		for (int k = 0; k < sv_len(sv_get(d, "asic")); k++) sv_set(asic, sv_s(sv_at(sv_get(d, "asic"), k)), sv_bool(1));
		sv *list = sv_get(fdb, br);
		for (int k = 0; k < sv_len(list); k++) {
			sv *e = sv_at(list, k);
			const char *m0 = sv_gets(e, "mac");
			char *mac = m0 ? lower(m0) : NULL;
			sv *ports = sv_get(e, "ports");
			const char *dev = sv_s(sv_at(ports, 0));
			int mc = mac && strlen(mac) >= 2 && isxdigit((unsigned char)mac[0]) && isxdigit((unsigned char)mac[1]) ? (int)strtol(ar_strndup(mac, 2), NULL, 16) : -1;
			int local = val_is(sv_get(e, "type"), "local");
			if (mac && m_mac(mac) && mc >= 0 && mc % 2 == 0 && strcmp(mac, "00:00:00:00:00:00") && (local || (dev && !sv_has(asic, dev)))) {
				const char *k2 = ar_printf("%s|%s", NUMTXT(vid), mac);
				if (!sv_has(seen, k2)) {
					sv_set(seen, k2, sv_bool(1));
					sv *x = sv_obj();
					sv_set(x, "vid", sv_num(vid)); sv_set(x, "mac", sv_str(mac)); sv_set(x, "port", sv_str("cpu")); sv_set(x, "vector", sv_num(1));
					sv_set(x, "reason", local ? sv_str("bridge-local") : sv_strf("behind-%s", dev ? dev : "nil"));
					sv_push(out, x);
				}
			}
		}
	}
	sv_sort(out, vidmac_cmp, NULL);
	return out;
}
static int cpu_only(sv *e) { sv *p = sv_get(e, "ports"); return e && sv_len(p) == 1 && val_is(sv_at(p, 0), "cpu"); }
void svc_pin_plan(sv *desired, sv *atu, sv *owned, sv **add, sv **del, sv **moved)
{
	sv *have = sv_obj(), *mine = sv_obj(), *want = sv_obj();
	*add = sv_arr(); *del = sv_arr(); *moved = sv_arr();
	for (int i = 0; i < sv_len(atu); i++) sv_set(have, key_of(sv_at(atu, i)), sv_at(atu, i));
	for (int i = 0; i < sv_len(owned); i++) sv_set(mine, key_of(sv_at(owned, i)), sv_bool(1));
	for (int i = 0; i < sv_len(desired); i++) {
		sv *m = sv_at(desired, i);
		const char *k = key_of(m);
		sv_set(want, k, sv_bool(1));
		sv *e = sv_get(have, k);
		const char *ty = sv_gets(e, "type");
		if (val_is(sv_get(m, "reason"), "bridge-local")) {
			if (!(e && streq(ty, "static") && cpu_only(e))) sv_push(*add, m);
		} else if (sv_has(mine, k) && e && streq(ty, "dynamic") && sv_len(sv_get(e, "ports")) > 0 && !cpu_only(e)) sv_push(*moved, m);
		else if (!(cpu_only(e) && (streq(ty, "static") || (streq(ty, "dynamic") && sv_n(sv_get(e, "age"), 0) > PIN_REFRESH_AGE)))) sv_push(*add, m);
	}
	for (int i = 0; i < sv_len(owned); i++) {
		sv *m = sv_at(owned, i);
		const char *k = key_of(m);
		sv *e = sv_get(have, k);
		if (!sv_has(want, k) && !(e && val_is(sv_get(e, "type"), "dynamic") && !cpu_only(e))) sv_push(*del, m);
	}
}
sv *svc_pin_additions(sv *desired, sv *owned)
{
	sv *want = sv_obj(), *mine = sv_obj();
	for (int i = 0; i < sv_len(desired); i++) sv_set(want, key_of(sv_at(desired, i)), sv_bool(1));
	for (int i = 0; i < sv_len(owned); i++) {
		const char *k = key_of(sv_at(owned, i));
		if (!sv_has(want, k)) return NULL;
		sv_set(mine, k, sv_bool(1));
	}
	sv *add = sv_arr();
	for (int i = 0; i < sv_len(desired); i++) if (!sv_has(mine, key_of(sv_at(desired, i)))) sv_push(add, sv_at(desired, i));
	return add;
}
void svc_link_flush_plan(sv *groups, sv *carrier, sv *prev, sv **flush, sv **now)
{
	*flush = sv_arr(); *now = sv_obj();
	sv *seen = sv_obj();
	const char *fl[NA + 1]; int nf = 0;
	for (int i = 0; i < sv_len(groups); i++) {
		sv *devs = sv_get(sv_at(groups, i), "devices");
		for (int k = 0; k < sv_len(devs); k++) {
			const char *f = svc_front_port(sv_s(sv_at(devs, k)));
			if (!f || !bd_asic(BD, f) || sv_has(seen, f)) continue;
			sv_set(seen, f, sv_bool(1));
			sv *c = sv_get(carrier, f);   /* recorded carrier(f) result; default nil */
			if (!sv_isnil(c)) sv_set(*now, f, sv_copy(c));
			sv *p = sv_get(prev, f);
			if (sv_is(c, SV_NUM) && c->u.n == 0 && !(sv_is(p, SV_NUM) && p->u.n == 0) && nf < NA) fl[nf++] = f;
		}
	}
	sort_strings(fl, nf);
	for (int i = 0; i < nf; i++) sv_push(*flush, sv_str(fl[i]));
}
sv *svc_fdb_sync_filter(sv *plan, sv *user_static, double max, int has_max, double *dropped)
{
	sv *taken = sv_obj(), *out = sv_arr();
	for (int i = 0; i < sv_len(user_static); i++) sv_set(taken, key_of(sv_at(user_static, i)), sv_bool(1));
	*dropped = 0;
	for (int pass = 1; pass <= 2; pass++)
		for (int i = 0; i < sv_len(plan); i++) {
			sv *e = sv_at(plan, i);
			if ((pass == 1) == val_is(sv_get(e, "reason"), "bridge-local") && !sv_has(taken, key_of(e))) {
				if (has_max && sv_len(out) >= max) (*dropped)++;
				else sv_push(out, e);
			}
		}
	sv_sort(out, vidmac_cmp, NULL);
	return out;
}
char *svc_entry_keys(sv *list)
{
	int n = sv_len(list);
	const char **k = ar_alloc(sizeof(char *) * (size_t)(n + 1));
	for (int i = 0; i < n; i++) k[i] = key_of(sv_at(list, i));
	sort_strings(k, n);
	sbuf b = { 0 };
	for (int i = 0; i < n; i++) { if (i) sb_puts(&b, ";"); sb_puts(&b, k[i]); }
	return sb_done(&b);
}
sv *svc_entries_union(sv *a, sv *b)
{
	sv *out = sv_arr(), *seen = sv_obj();
	sv *ls[2] = { a, b };
	for (int l = 0; l < 2; l++)
		for (int i = 0; i < sv_len(ls[l]); i++) {
			sv *e = sv_at(ls[l], i);
			const char *k = key_of(e);
			if (sv_has(seen, k)) continue;
			sv_set(seen, k, sv_bool(1));
			sv *x = sv_obj();
			sv_set(x, "vid", sv_copy(sv_get(e, "vid"))); sv_set(x, "mac", sv_copy(sv_get(e, "mac")));
			sv_set(x, "port", sv_get(e, "port") ? sv_copy(sv_get(e, "port")) : sv_str("cpu"));
			sv_push(out, x);
		}
	return out;
}
sv *svc_exact_ports(sv *isolated, sv *admin_down)
{
	sv *out = sv_arr();
	for (int i = 0; i < sv_len(isolated); i++) if (!sv_arr_has(admin_down, sv_s(sv_at(isolated, i)))) sv_push(out, sv_at(isolated, i));
	return out;
}
void svc_admin_plan(sv *ports, sv *owned, sv **down, sv **up, sv **keep)
{
	*down = sv_arr(); *up = sv_arr(); *keep = sv_arr();
	sv *want = sv_obj();
	int n; const char **k = sv_sorted_keys(ports, &n);
	for (int i = 0; i < n; i++) {
		sv *p = sv_get(ports, k[i]), *en = sv_get(p, "enabled");
		if (bd_front(BD, k[i]) >= 0 && sv_is(en, SV_BOOL) && !en->u.b) { sv_set(want, k[i], sv_bool(1)); sv_push(*down, sv_str(k[i])); sv_push(*keep, sv_str(k[i])); }
	}
	const char *u[BD_MAXP]; int nu = 0;
	for (int i = 0; i < sv_len(owned) && nu < BD_MAXP; i++) if (!sv_has(want, sv_s(sv_at(owned, i)))) u[nu++] = sv_s(sv_at(owned, i));
	sort_strings(u, nu);
	for (int i = 0; i < nu; i++) sv_push(*up, sv_str(u[i]));
}
double svc_age_units(double seconds) { double u = floor(seconds * 4 / 15); if (u > 255) u = 255; return u < 1 ? 1 : u; }
void svc_static_plan(sv *desired, sv *atu, sv *owned, sv **add, sv **del)
{
	sv *have = sv_obj(), *want = sv_obj();
	*add = sv_arr(); *del = sv_arr();
	for (int i = 0; i < sv_len(atu); i++) { sv *e = sv_at(atu, i); if (val_is(sv_get(e, "type"), "static")) sv_set(have, key_of(e), e); }
	for (int i = 0; i < sv_len(desired); i++) {
		sv *m = sv_at(desired, i);
		const char *k = key_of(m);
		sv_set(want, k, sv_bool(1));
		sv *e = sv_get(have, k), *p = sv_get(e, "ports");
		if (!e || sv_len(p) != 1 || !streq(sv_s(sv_at(p, 0)), sv_gets(m, "port"))) sv_push(*add, m);
	}
	for (int i = 0; i < sv_len(owned); i++) if (!sv_has(want, key_of(sv_at(owned, i)))) sv_push(*del, sv_at(owned, i));
}
static int pp_cmp(sv *a, sv *b, void *ud) { (void)ud; double x = sv_n(sv_get(a, "vid"), 0), y = sv_n(sv_get(b, "vid"), 0); return x < y ? -1 : x > y; }
/* l2fwd: bridge member device -> bridge where npu.ko l2fwd switches unicast IP flows between front ports,
 * or {cpu: reason} for a member it leaves on the CPU. The CPU side of an l2fwd member is the NPU; its other
 * frames stay on the CPU. */
static const char *l2fwd_cpu(sv *l2fwd, const char *device) { return device ? sv_gets(sv_get(l2fwd, device), "cpu") : NULL; }
/* l2fwd forwards between two members of a bridge. Members of one chip VLAN never meet in the bridge (the
 * chip switches them), so a member is on the NPU only if its bridge has an l2fwd member on a port outside
 * that VLAN. Bond masters have no port; their slaves are listed. */
static int l2fwd_peer(sv *l2fwd, const char *br, sv *own)
{
	for (int j = 0; br && j < sv_nkeys(l2fwd); j++) {
		const char *port = bd_base(BD, sv_key(l2fwd, j));
		if (port && streq(sv_s(sv_val(l2fwd, j)), br) && !sv_has(own, port)) return 1;
	}
	return 0;
}
static const char *npu_path(const char *path, int on)
{
	if (!on || !path) return path;
	if (streq(path, "asic-hardware+cpu")) return "asic-hardware+npu";
	if (streq(path, "cpu")) return "npu+cpu";
	return path;
}
sv *svc_port_paths(sv *vlans, sv *l2fwd)
{
	sv *out = sv_obj();
	if (!sv_istable(l2fwd)) l2fwd = sv_obj();
	for (int i = 0; i < sv_len(vlans); i++) {
		sv *v = sv_at(vlans, i), *ms = sv_get(v, "members"), *own = sv_obj();
		for (int k = 0; k < sv_len(ms); k++) sv_set(own, sv_gets(sv_at(ms, k), "port"), sv_bool(1));
		for (int k = 0; k < sv_len(ms); k++) {
			sv *m = sv_at(ms, k);
			sv *t = sv_ensure_arr(out, sv_gets(m, "port"));
			sv *e = sv_obj();
			const char *dev = sv_gets(m, "device"), *why = l2fwd_cpu(l2fwd, dev);
			const char *vpath = sv_gets(v, "path");
			const char *path = npu_path(vpath, dev && l2fwd_peer(l2fwd, sv_s(sv_get(l2fwd, dev)), own));
			sv_set(e, "vid", sv_copy(sv_get(v, "vid"))); sv_set(e, "path", path ? sv_str(path) : sv_copy(sv_get(v, "path")));
			sv_set(e, "tagged", sv_copy(sv_get(m, "tagged")));
			/* the VLAN reasons say why the chip does not switch it; they do not apply to a member the NPU
			 * switches instead of the CPU (they stay on the VLAN entry) */
			int npu_only = vpath && streq(vpath, "cpu") && path && !streq(path, vpath);
			sv_set(e, "reasons", sv_get(v, "reasons") && !npu_only ? sv_copy(sv_get(v, "reasons")) : sv_arr());
			if (path && !streq(path, sv_gets(v, "path"))) sv_push(sv_get(e, "reasons"), sv_str("npu-l2fwd"));
			if (why) sv_push(sv_get(e, "reasons"), sv_str(why));
			if (sv_gets(m, "cpu_only")) sv_push(sv_get(e, "reasons"), sv_copy(sv_get(m, "cpu_only")));
			sv_push(t, e);
		}
	}
	for (int i = 0; i < BD->nnpu; i++) {
		sv *t = sv_arr(), *e = sv_obj(), *r = sv_arr(), *own = sv_obj();
		const char *p = BD->npu_list[i], *why = l2fwd_cpu(l2fwd, p);
		sv_set(own, p, sv_bool(1));
		int on = l2fwd_peer(l2fwd, sv_s(sv_get(l2fwd, p)), own);
		/* an NPU port whose VLAN device is a bridge member */
		for (int j = 0; !on && !why && j < sv_nkeys(l2fwd); j++) {
			const char *d = sv_key(l2fwd, j);
			size_t n = strlen(p);
			if (!strncmp(d, p, n) && d[n] == '.') why = l2fwd_cpu(l2fwd, d);
		}
		sv_push(r, sv_str(on ? "npu-l2fwd" : "npu-port"));
		if (why) sv_push(r, sv_str(why));
		sv_set(e, "path", sv_str(on ? "npu+cpu" : "cpu")); sv_set(e, "reasons", r);
		sv_push(t, e);
		sv_set(out, p, t);
	}
	for (int i = 0; i < sv_nkeys(out); i++) sv_sort(sv_val(out, i), pp_cmp, NULL);
	return out;
}

/* hwdom (CPU copy suppression) and the enable/withdraw transaction. Invariant: every port pair the
 * chip forwards directly is covered by an hwdom mark, so Linux never forwards a second copy. */
#include "l2_hwdom.h"
static int hm_cmp(const void *a, const void *b, void *ud)
{
	(void)ud;
	sv *x = *(sv *const *)a, *y = *(sv *const *)b;
	double vx = sv_n(sv_get(x, "vid"), 0), vy = sv_n(sv_get(y, "vid"), 0);
	if (vx != vy) return vx < vy ? -1 : 1;
	return strcmp(sv_gets(x, "dev"), sv_gets(y, "dev"));
}
char *svc_hwdom_members(sv *groups)
{
	sv *items = sv_arr();
	for (int i = 0; i < sv_len(groups); i++) {
		sv *g = sv_at(groups, i), *d = sv_get(g, "devices");
		for (int k = 0; k < sv_len(d); k++) { sv *e = sv_obj(); sv_set(e, "vid", sv_num(sv_n(sv_get(g, "vid"), 0))); sv_set(e, "dev", sv_at(d, k)); sv_push(items, e); }
	}
	ptr_sort((void **)items->u.a.v, items->u.a.n, hm_cmp, NULL);
	sbuf b = { 0 };
	for (int i = 0; i < sv_len(items); i++) sb_printf(&b, i ? ",%s:%s" : "%s:%s", sv_gets(sv_at(items, i), "dev"), NUMTXT(sv_n(sv_get(sv_at(items, i), "vid"), 0)));
	return sb_done(&b);
}
sv *svc_hwdom_parse(const char *text)
{
	if (!text) return NULL;
	sv *out = sv_arr();
	size_t n = strlen(text);
	while (n && isspace((unsigned char)text[n - 1])) n--;
	if (!n) return out;
	char *body = ar_strndup(text, n);
	char *p = body;
	for (;;) {
		char *c = strchr(p, ',');
		char *item = c ? ar_strndup(p, (size_t)(c - p)) : ar_strdup(p);
		/* ^%s*([%w_.-]+):(%d+)%(hwdom (%-?%d+)%)%s*$ */
		char *s = item; while (isspace((unsigned char)*s)) s++;
		size_t dl = 0; while (s[dl] && (isalnum((unsigned char)s[dl]) || s[dl] == '_' || s[dl] == '.' || s[dl] == '-')) dl++;
		if (!dl || s[dl] != ':') return NULL;
		char *v = s + dl + 1; size_t vl = strspn(v, "0123456789");
		if (!vl || strncmp(v + vl, "(hwdom ", 7)) return NULL;
		char *h = v + vl + 7; char *he = h; if (*he == '-') he++;
		size_t hl = strspn(he, "0123456789");
		if (!hl || he[hl] != ')') return NULL;
		char *t = he + hl + 1; while (isspace((unsigned char)*t)) t++;
		if (*t) return NULL;
		sv *e = sv_obj();
		sv_set(e, "dev", sv_strn(s, dl)); sv_set(e, "vid", sv_num(atof(ar_strndup(v, vl)))); sv_set(e, "hwdom", sv_num(atof(ar_strndup(h, (size_t)(he + hl - h)))));
		sv_push(out, e);
		if (!c) break;
		p = c + 1;
	}
	return out;
}
static const char *dv(const char *d, sv *vid) { return ar_printf("%s:%s", d, NUMTXT(sv_n(vid, 0))); }
int svc_hwdom_same_set(sv *groups, sv *parsed)
{
	if (!parsed) return 0;
	sv *want = sv_obj(); int n = 0;
	for (int i = 0; i < sv_len(groups); i++) { sv *g = sv_at(groups, i), *d = sv_get(g, "devices"); for (int k = 0; k < sv_len(d); k++) { sv_set(want, dv(sv_s(sv_at(d, k)), sv_get(g, "vid")), sv_bool(1)); n++; } }
	if (sv_len(parsed) != n) return 0;
	for (int i = 0; i < sv_len(parsed); i++) { sv *e = sv_at(parsed, i); if (!sv_has(want, dv(sv_gets(e, "dev"), sv_get(e, "vid")))) return 0; }
	return 1;
}
static int num_cmp(sv *a, sv *b, void *ud) { (void)ud; double x = sv_n(a, 0), y = sv_n(b, 0); return x < y ? -1 : x > y; }
/* dev:vid -> hwdom of a parsed read-back (empty when the read failed) */
static sv *hwdom_by_key(sv *parsed)
{
	sv *m = sv_obj();
	for (int i = 0; i < sv_len(parsed); i++) { sv *e = sv_at(parsed, i); sv_set(m, dv(sv_gets(e, "dev"), sv_get(e, "vid")), sv_copy(sv_get(e, "hwdom"))); }
	return m;
}
/* A member that is not (yet) a port of its group's bridge holds no mark there; the kernel marks it
 * on CHANGEUPPER, so it is left out of the check. A port read at 0 is read again: br_add_if adds
 * the sysfs entry before CHANGEUPPER sets the mark. */
int svc_hwdom_verify(sv *groups, sv *parsed, const hwdom_ops *ops, sv **bad_out)
{
	sv *bad = sv_arr(), *seen = sv_obj(), *want = sv_obj();
#define MARK(vid) do { const char *k_ = NUMTXT(sv_n(vid, 0)); if (!sv_has(seen, k_)) { sv_set(seen, k_, sv_bool(1)); sv_push(bad, sv_num(sv_n(vid, 0))); } } while (0)
	for (int i = 0; i < sv_len(groups); i++) { sv *g = sv_at(groups, i), *d = sv_get(g, "devices"); for (int k = 0; k < sv_len(d); k++) sv_set(want, dv(sv_s(sv_at(d, k)), sv_get(g, "vid")), sv_num(i + 1)); }
	if (!parsed) {
		for (int i = 0; i < sv_len(groups); i++) MARK(sv_get(sv_at(groups, i), "vid"));
		sv_sort(bad, num_cmp, NULL); *bad_out = bad;
		return sv_len(bad) == 0;
	}
	sv *got = sv_obj();
	for (int i = 0; i < sv_len(parsed); i++) {
		sv *e = sv_at(parsed, i);
		const char *k = dv(sv_gets(e, "dev"), sv_get(e, "vid"));
		if (!sv_has(want, k) || sv_has(got, k)) MARK(sv_get(e, "vid"));
		else sv_set(got, k, sv_copy(sv_get(e, "hwdom")));
	}
	sv *by_bridge = sv_obj();
	for (int i = 0; i < sv_len(groups); i++) {
		sv *g = sv_at(groups, i), *d = sv_get(g, "devices");
		double h = 0; int have = 0, odd = 0;
		for (int k = 0; k < sv_len(d); k++) {
			sv *x = sv_get(got, dv(sv_s(sv_at(d, k)), sv_get(g, "vid")));
			if (!x) MARK(sv_get(g, "vid"));
			else if (x->u.n <= 0 || (have && h != x->u.n)) odd = 1;
			else { h = x->u.n; have = 1; }
		}
		if (odd) {
			h = 0; have = 0;
			sv *again = NULL;
			for (int k = 0; k < sv_len(d); k++) {
				const char *key = dv(sv_s(sv_at(d, k)), sv_get(g, "vid"));
				sv *x = sv_get(got, key);
				if (!x || !ops->bridge_port(ops->ud, sv_s(sv_at(d, k)), sv_gets(g, "bridge"))) continue;
				if (x->u.n <= 0) {
					if (!again) again = hwdom_by_key(svc_hwdom_parse(ops->read_members(ops->ud)));
					x = sv_get(again, key);
				}
				if (!x || x->u.n <= 0 || (have && h != x->u.n)) MARK(sv_get(g, "vid"));
				else { h = x->u.n; have = 1; }
			}
		}
		if (have) {
			sv *bb = sv_get(g, "bridge");
			const char *b = sv_s(bb) ? sv_s(bb) : "nil";
			sv *m = sv_ensure_obj(by_bridge, b);
			sv *other = sv_get(m, NUMTXT(h));
			if (other) { MARK(other); MARK(sv_get(g, "vid")); }
			else sv_set(m, NUMTXT(h), sv_num(sv_n(sv_get(g, "vid"), 0)));
		}
	}
#undef MARK
	sv_sort(bad, num_cmp, NULL);
	*bad_out = bad;
	return sv_len(bad) == 0;
}
char *svc_hwdom_group_key(sv *g)
{
	sv *d = sv_get(g, "devices");
	int n = sv_len(d);
	const char **k = ar_alloc(sizeof(char *) * (size_t)(n + 1));
	for (int i = 0; i < n; i++) k[i] = sv_s(sv_at(d, i));
	sort_strings(k, n);
	sbuf b = { 0 };
	sb_printf(&b, "%s|", NUMTXT(sv_n(sv_get(g, "vid"), 0)));
	for (int i = 0; i < n; i++) sb_printf(&b, i ? ",%s" : "%s", k[i]);
	return sb_done(&b);
}
char *svc_hwdom_key(sv *groups)
{
	int n = sv_len(groups);
	const char **k = ar_alloc(sizeof(char *) * (size_t)(n + 1));
	for (int i = 0; i < n; i++) k[i] = svc_hwdom_group_key(sv_at(groups, i));
	sort_strings(k, n);
	sbuf b = { 0 };
	for (int i = 0; i < n; i++) sb_printf(&b, i ? ";%s" : "%s", k[i]);
	return sb_done(&b);
}
sv *svc_hwdom_transition(sv *cur, sv *target)
{
	sv *c = sv_obj(), *t = sv_obj();
	for (int i = 0; i < sv_len(cur); i++) sv_set(c, svc_hwdom_group_key(sv_at(cur, i)), sv_at(cur, i));
	for (int i = 0; i < sv_len(target); i++) sv_set(t, svc_hwdom_group_key(sv_at(target, i)), sv_at(target, i));
	sv *r = sv_obj(), *rem = sv_arr(), *add = sv_arr(), *un = sv_arr(), *force = sv_arr();
	int n; const char **k = sv_sorted_keys(c, &n);
	for (int i = 0; i < n; i++) sv_push(sv_has(t, k[i]) ? un : rem, sv_num(sv_n(sv_get(sv_get(c, k[i]), "vid"), 0)));
	k = sv_sorted_keys(t, &n);
	for (int i = 0; i < n; i++) if (!sv_has(c, k[i])) sv_push(add, sv_num(sv_n(sv_get(sv_get(t, k[i]), "vid"), 0)));
	sv_sort(rem, num_cmp, NULL); sv_sort(add, num_cmp, NULL); sv_sort(un, num_cmp, NULL);
	if (sv_len(rem) > 0) for (int i = 0; i < sv_len(add); i++) sv_push(force, sv_at(add, i));
	sv_set(r, "removed", rem); sv_set(r, "added", add); sv_set(r, "unchanged", un); sv_set(r, "force", force);
	return r;
}
static const char *dom_key(sv *g) { sv *b = sv_get(g, "bridge"); return ar_printf("%s|%s", sv_s(b) ? sv_s(b) : "nil", NUMTXT(sv_n(sv_get(g, "vid"), 0))); }
/* Marks to hold while the chip goes from cur to target in one write: per (bridge, vid) domain
 * the union of old and new ports. The chip forwards a pair directly only when both ports are
 * in the same domain before or after the write, so Linux suppresses every such pair at every
 * instant (the changing ports lose traffic for the write, nothing is forwarded twice).
 * NULL when a port changes domain: it would need two marks at once. */
sv *svc_hwdom_premarks(sv *cur, sv *target)
{
	sv *dom = sv_obj(), *by = sv_obj();
	for (int i = 0; i < sv_len(cur); i++) {
		sv *g = sv_at(cur, i), *d = sv_get(g, "devices");
		const char *k = dom_key(g);
		for (int j = 0; j < sv_len(d); j++) sv_set(dom, sv_s(sv_at(d, j)), sv_str(k));
		sv_set(by, k, sv_copy(g));
	}
	for (int i = 0; i < sv_len(target); i++) {
		sv *g = sv_at(target, i), *d = sv_get(g, "devices");
		const char *k = dom_key(g);
		for (int j = 0; j < sv_len(d); j++) { const char *o = sv_gets(dom, sv_s(sv_at(d, j))); if (o && strcmp(o, k)) return NULL; }
		sv *old = sv_get(by, k);
		if (!old) { sv_set(by, k, sv_copy(g)); continue; }
		sv *od = sv_get(old, "devices"), *seen = sv_obj();
		const char **u = ar_alloc(sizeof(char *) * (size_t)(sv_len(od) + sv_len(d) + 1)); int n = 0;
		for (int j = 0; j < sv_len(od); j++) { sv_set(seen, sv_s(sv_at(od, j)), sv_bool(1)); u[n++] = sv_s(sv_at(od, j)); }
		for (int j = 0; j < sv_len(d); j++) if (!sv_has(seen, sv_s(sv_at(d, j)))) u[n++] = sv_s(sv_at(d, j));
		sort_strings(u, n);
		sv *devs = sv_arr();
		for (int j = 0; j < n; j++) sv_push(devs, sv_str(u[j]));
		sv *ng = sv_copy(g); sv_set(ng, "devices", devs); sv_set(by, k, ng);
	}
	sv *out = sv_arr();
	int n; const char **k = sv_sorted_keys(by, &n);
	for (int i = 0; i < n; i++) sv_push(out, sv_get(by, k[i]));
	return out;
}
/* every dev:vid of a is marked by b */
static int ports_within(sv *a, sv *b)
{
	sv *k = sv_obj();
	for (int i = 0; i < sv_len(b); i++) { sv *g = sv_at(b, i), *d = sv_get(g, "devices"); for (int j = 0; j < sv_len(d); j++) sv_set(k, dv(sv_s(sv_at(d, j)), sv_get(g, "vid")), sv_bool(1)); }
	for (int i = 0; i < sv_len(a); i++) { sv *g = sv_at(a, i), *d = sv_get(g, "devices"); for (int j = 0; j < sv_len(d); j++) if (!sv_has(k, dv(sv_s(sv_at(d, j)), sv_get(g, "vid")))) return 0; }
	return 1;
}
int svc_hwdom_subset(sv *a, sv *b)
{
	sv *k = sv_obj();
	for (int i = 0; i < sv_len(b); i++) sv_set(k, svc_hwdom_group_key(sv_at(b, i)), sv_bool(1));
	for (int i = 0; i < sv_len(a); i++) if (!sv_has(k, svc_hwdom_group_key(sv_at(a, i)))) return 0;
	return 1;
}
static sv *all_vids(sv *groups) { sv *b = sv_arr(); for (int i = 0; i < sv_len(groups); i++) sv_push(b, sv_num(sv_n(sv_get(sv_at(groups, i), "vid"), 0))); sv_sort(b, num_cmp, NULL); return b; }
int svc_hwdom_set(const hwdom_ops *ops, sv *groups, sv **bad, const char **why)
{
	char *want = svc_hwdom_members(groups);
	const char *cur = ops->read_members(ops->ud);
	*why = NULL;
	if (!cur) {
		if (!*want) { *bad = sv_arr(); return 1; }
		*bad = all_vids(groups); *why = "hwdom-module-missing"; return 0;
	}
	sv *parsed = svc_hwdom_parse(cur);
	if (!svc_hwdom_same_set(groups, parsed)) {
		char err[HWDOM_ERR] = "";
		if (ops->write_members(ops->ud, want, err)) { *bad = all_vids(groups); *why = ar_printf("hwdom-write-failed: %s", err); return 0; }
		parsed = svc_hwdom_parse(ops->read_members(ops->ud));
	}
	int ok = svc_hwdom_verify(groups, parsed, ops, bad);
	if (!ok) *why = "hwdom-verify-failed";
	return ok;
}
/* marked: the groups the kernel holds now; pre: what the before hook writes (a superset of every
 * group the chip forwards during the write, see svc_hwdom_premarks) */
struct txn_ctx { const hwdom_ops *ops; sv *target, *chip, *marked, *pre; int after_ran, after_unmarked, mk_done, mk_ok; sv *mk_bad; const char *mk_why; };
/* after the chip write: marks may only shrink here, growing them is the before hook's job.
 * A written plan with groups outside the marks fails the transaction and leaves the marks. */
int hwdom_hook_after(void *c, sv *g)
{
	struct txn_ctx *x = c;
	if (!ports_within(g, x->marked)) { x->after_unmarked = 1; return 0; }
	sv *b; const char *w; x->after_ran = 1;
	if (svc_hwdom_set(x->ops, g, &b, &w)) x->marked = g;
	return 0;
}
int hwdom_hook_before(void *c)
{
	struct txn_ctx *x = c;
	sv *bad; const char *why;
	int ok = svc_hwdom_set(x->ops, x->pre, &bad, &why);
	if (ok) x->marked = x->pre;
	else { sv *b2; const char *w2; svc_hwdom_set(x->ops, x->chip, &b2, &w2); }
	x->mk_done = 1; x->mk_ok = ok; x->mk_bad = bad; x->mk_why = why;
	return ok;
}
/* One armed write with both hooks; on an unknown outcome the ledger keeps x->pre, which covers
 * whatever the chip now forwards, and the next reconcile shrinks it to the target. */
static sv *chip_write(struct txn_ctx *x, sv *res, int hooks)
{
	const hwdom_ops *ops = x->ops;
	char err[HWDOM_ERR] = ""; int rolled = -1;
	sv *g = ops->chip(ops->ud, "target", sv_arr(), hooks, x, err, &rolled);
	if (x->mk_done && !x->mk_ok) {
		sv_set(res, "error", sv_str(x->mk_why ? x->mk_why : "hwdom-verify-failed")); sv_set(res, "bad", x->mk_bad); sv_set(res, "chip", x->chip);
		return NULL;
	}
	if (g && x->after_unmarked) {
		x->chip = g; ops->save_chip(ops->ud, x->chip);
		sv_set(res, "error", sv_str("written plan keeps unmarked hardware groups")); sv_set(res, "chip", x->chip);
		return NULL;
	}
	if (g) { x->chip = g; ops->save_chip(ops->ud, x->chip); return g; }
	if (!x->mk_done) ops->save_chip(ops->ud, x->chip);
	else if (rolled > 0) { sv *b; const char *w; svc_hwdom_set(ops, x->chip, &b, &w); ops->save_chip(ops->ud, x->chip); }
	else ops->save_chip(ops->ud, x->pre);
	sv_set(res, "error", sv_strf("chip apply failed: %s", err));
	sv_set(res, "chip", !x->mk_done || rolled > 0 ? x->chip : x->pre);
	if (rolled >= 0) sv_set(res, "rolled_back", sv_bool(rolled));
	return NULL;
}
sv *svc_hwdom_txn(const hwdom_ops *ops, sv *cur, sv *target, int need_chip)
{
	if (!cur) cur = sv_arr();
	if (!target) target = sv_arr();
	sv *tr = svc_hwdom_transition(cur, target);
	struct txn_ctx x = { ops, target, cur, cur, NULL, 0, 0, 0, 0, NULL, NULL };
	sv *res = sv_obj();
	sv_set(res, "ok", sv_bool(0));
	sv_set(res, "transition", tr);
	char err[HWDOM_ERR]; int rolled;
	sv *pre = sv_len(sv_get(tr, "removed")) > 0 ? svc_hwdom_premarks(cur, target) : NULL;
	if (pre && ops->armed) {
		if (sv_len(sv_get(tr, "added")) > 0 && ops->prefdb) ops->prefdb(ops->ud, target);
		x.pre = pre;
		/* a write that only shrinks grows no marks (they were checked when the reconcile started) */
		if (!chip_write(&x, res, (ports_within(pre, cur) ? 0 : HOOK_BEFORE) | HOOK_AFTER)) return res;
		need_chip = 0;
	} else if (sv_len(sv_get(tr, "removed")) > 0) {
		err[0] = 0; rolled = -1;
		sv *g = ops->chip(ops->ud, "stage", sv_get(tr, "force"), ops->armed ? HOOK_AFTER : 0, &x, err, &rolled);
		if (!g) {
			if (x.after_ran) { sv *b; const char *w; svc_hwdom_set(ops, x.chip, &b, &w); }
			ops->save_chip(ops->ud, x.chip);
			sv_set(res, "error", sv_strf("stage chip apply failed: %s", err));
			sv_set(res, "chip", x.chip);
			if (rolled >= 0) sv_set(res, "rolled_back", sv_bool(rolled));
			return res;
		}
		if (!svc_hwdom_subset(g, cur)) {
			ops->save_chip(ops->ud, x.chip);
			sv_set(res, "error", sv_str("staged plan keeps unmarked hardware groups")); sv_set(res, "chip", x.chip);
			return res;
		}
		x.chip = g; ops->save_chip(ops->ud, x.chip);
		if (sv_len(sv_get(tr, "force")) == 0) need_chip = 0;
	}
	if (need_chip && ops->armed) {
		if (sv_len(sv_get(tr, "added")) > 0 && ops->prefdb) ops->prefdb(ops->ud, target);
		x.pre = target;
		if (!chip_write(&x, res, HOOK_BEFORE)) return res;
		need_chip = 0;
	}
	sv *bad; const char *why;
	if (!svc_hwdom_set(ops, target, &bad, &why)) {
		sv *b2; const char *w2; svc_hwdom_set(ops, x.chip, &b2, &w2);
		sv_set(res, "error", sv_str(why ? why : "hwdom-verify-failed")); sv_set(res, "bad", bad); sv_set(res, "chip", x.chip);
		return res;
	}
	if (need_chip) {
		err[0] = 0; rolled = -1;
		sv *g = ops->chip(ops->ud, "target", sv_arr(), 0, &x, err, &rolled);
		if (!g) {
			if (rolled > 0) { sv *b; const char *w; svc_hwdom_set(ops, x.chip, &b, &w); ops->save_chip(ops->ud, x.chip); }
			else ops->save_chip(ops->ud, target);
			sv_set(res, "error", sv_strf("chip apply failed: %s", err));
			sv_set(res, "chip", rolled > 0 ? x.chip : target);
			if (rolled >= 0) sv_set(res, "rolled_back", sv_bool(rolled));
			return res;
		}
		x.chip = g; ops->save_chip(ops->ud, x.chip);
	}
	err[0] = 0;
	if (ops->fdb(ops->ud, target, err)) { sv *r = sv_obj(); sv_set(r, "raised", sv_str(err)); return r; }
	sv_set(res, "ok", sv_bool(1));
	sv_set(res, "chip", x.chip);
	return res;
}
int svc_hwdom_withdraw(const hwdom_ops *ops, const char **why)
{
	char err[HWDOM_ERR] = "";
	if (ops->chip_restore(ops->ud, err)) { *why = ar_printf("chip restore failed (marks kept): %s", err); return 0; }
	ops->save_chip(ops->ud, sv_arr());
	sv *bad; const char *w;
	if (!svc_hwdom_set(ops, sv_arr(), &bad, &w)) { *why = ar_printf("hwdom clear failed: %s", w ? w : "nil"); return 0; }
	err[0] = 0;
	if (ops->fdb(ops->ud, sv_arr(), err)) { *why = ar_printf("fdb clear failed: %s", err); return 0; }
	*why = NULL;
	return 1;
}
