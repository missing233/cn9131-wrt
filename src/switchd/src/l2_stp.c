/* STP/RSTP compile chain part: UCI, fact hooks, admission, watch. */
#include "l2.h"
#include <stdlib.h>
#include <math.h>

int STP_CAPS_trap_to_cpu = 0;
#define CHK(ok, ...) CHECKF(ok, "native L2 STP: " __VA_ARGS__)

const char *stp_state_name(int st)
{
	static const char *n[] = { "disabled", "listening", "learning", "forwarding", "blocking" };
	return st >= 0 && st <= 4 ? n[st] : NULL;
}
void stp_allow(sv *t, int l2)
{
	if (l2) { sv_set(t, "stp_hardware", sv_bool(1)); sv_set(t, "stp_userspace_hardware", sv_bool(1)); }
	else sv_set(t, "stp", sv_bool(1));
}
/* nil → -1 */
static int b01(sv *s, const char *k)
{
	sv *v = sv_get(s, k);
	if (sv_isnil(v)) return -1;
	CHK(is01(v), "%s must be 0 or 1", k);
	return val_is(v, "1");
}
sv *stp_read_l2(sv *s)
{
	sv *r = sv_obj();
	/* absent = 1 (same defaults as native_l2_stp.read_l2) */
	sv_set(r, "hardware", sv_bool(b01(s, "stp_hardware") != 0));
	sv_set(r, "userspace", sv_bool(b01(s, "stp_userspace_hardware") != 0));
	return r;
}
sv *stp_read_vlan(sv *s)
{
	int v = b01(s, "stp");
	CHK(v == -1 || val_is(sv_get(s, "cpu"), "0"), "asic_vlan stp applies only to hardware-only VLANs (cpu=0); CPU domains use the netifd bridge option stp");
	return v == -1 ? sv_nil() : sv_bool(v);
}

/* strict integer read of the facts layer */
int facts_integer(const sysread *sys, const char *path, double *out);

void stp_bridge_facts(const sysread *sys, const char *root, sv *b)
{
	double sst;
	int ok = facts_integer(sys, ar_printf("%s/bridge/stp_state", root), &sst);
	if (ok && sst == 0) sv_set(b, "stp", sv_bool(0));
	else if (ok && (sst == 1 || sst == 2)) sv_set(b, "stp", sv_bool(1));
	else sv_set(b, "stp", NULL);
	sv_set(b, "stp_mode", !ok ? NULL : sst == 0 ? sv_str("off") : sst == 1 ? sv_str("kernel") : sst == 2 ? sv_str("user") : NULL);
	if (sv_getb(b, "stp")) {
		double fd;
		if (facts_integer(sys, ar_printf("%s/bridge/forward_delay", root), &fd)) sv_set(b, "forward_delay", sv_num(fd / 100));
		sv_set(b, "stp_ports", sv_obj());
	}
}
int stp_port_fact(sv *b, const char *dev, int st, int have_st)
{
	if (!sv_getb(b, "stp")) return -1;
	if (have_st && stp_state_name(st)) { sv_set(sv_get(b, "stp_ports"), dev, sv_num(st)); return 1; }
	return 0;
}

const char *stp_admit(sv *cfg, sv *b, const char *const *devices, int ndev)
{
	if (!sv_getb(b, "stp") || !sv_getb(cfg, "hardware")) return "stp-or-unknown";
	const char *mode = sv_gets(b, "stp_mode");
	if (streq(mode, "user") && !sv_getb(cfg, "userspace")) return "stp-userspace-fast-transitions";
	if (!streq(mode, "kernel") && !streq(mode, "user")) return "stp-or-unknown";
	sv *fd = sv_get(b, "forward_delay");
	if (!sv_is(fd, SV_NUM) || fd->u.n < STP_MIN_FORWARD_DELAY) return ar_printf("stp-forward-delay-below-%ds", STP_MIN_FORWARD_DELAY);
	const char **d = ar_alloc(sizeof(char *) * (size_t)(ndev + 1));
	for (int i = 0; i < ndev; i++) d[i] = devices[i];
	sort_strings(d, ndev);
	sv *sp = sv_get(b, "stp_ports");
	for (int i = 0; i < ndev; i++) {
		sv *st = sv_get(sp, d[i]);
		if (!sv_istable(sp) || !sv_isint(st) || !stp_state_name((int)st->u.n)) return ar_printf("stp-port-state-unknown:%s", d[i]);
	}
	return NULL;
}

sv *stp_watch(l2plan *p)
{
	sv *out = sv_arr();
	for (int i = 0; i < p->nvlans; i++) {
		l2vlan *v = &p->vlans[i];
		if (!v->stp) continue;
		const char *d[NA + 1]; int n = 0;
		for (int q = 1; q <= NA; q++) if (v->devices[q]) d[n++] = v->devices[q];
		sort_strings(d, n);
		sv *w = sv_obj(), *devs = sv_arr();
		for (int k = 0; k < n; k++) sv_push(devs, sv_str(d[k]));
		sv_set(w, "vid", sv_num(v->vid));
		sv_set(w, "bridge", v->bridge ? sv_str(v->bridge) : NULL);
		sv_set(w, "devices", devs);
		sv_push(out, w);
	}
	return out;
}

/* fast ageing on topology change */
#include "l2_sync.h"
static int tc_cmp(sv *a, sv *b, void *ud)
{
	(void)ud;
	double fa = sv_n(sv_get(a, "fid"), 0), fb = sv_n(sv_get(b, "fid"), 0);
	if (fa != fb) return fa < fb ? -1 : 1;
	double pa = sv_n(sv_get(a, "port"), 0), pb = sv_n(sv_get(b, "port"), 0);
	return pa < pb ? -1 : pa > pb;
}
/* flags: bridge -> true/false (missing = nil, unreadable); chip_ports: device -> chip port (missing
 * = nil) */
void stp_tc_flush_plan(sv *groups, sv *stp_bridges, sv *flags, sv *chip_ports, sv *prev, sv **out, sv **now)
{
	*now = sv_obj(); *out = sv_arr();
	sv *seen = sv_obj(), *looked = sv_obj();
	for (int i = 0; i < sv_len(groups); i++) {
		sv *g = sv_at(groups, i);
		const char *br = sv_gets(g, "bridge");
		if (!br || !sv_truthy(sv_get(stp_bridges, br))) continue;
		if (!sv_get(looked, br)) {
			sv *f = sv_get(flags, br);
			sv_set(looked, br, sv_bool(sv_is(f, SV_BOOL) && f->u.b));
			if (sv_is(f, SV_BOOL)) sv_set(*now, br, sv_bool(f->u.b));
		}
		sv *pv = sv_get(prev, br);
		if (sv_getb(looked, br) && !(sv_is(pv, SV_BOOL) && pv->u.b)) {
			sv *devs = sv_get(g, "devices");
			for (int k = 0; k < sv_len(devs); k++) {
				sv *p = sv_get(chip_ports, sv_s(sv_at(devs, k)));
				if (!sv_is(p, SV_NUM)) continue;
				const char *key = ar_printf("%s:%s", NUMTXT(p->u.n), NUMTXT(sv_n(sv_get(g, "vid"), 0)));
				if (sv_has(seen, key)) continue;
				sv_set(seen, key, sv_bool(1));
				sv *e = sv_obj();
				sv_set(e, "port", sv_num(p->u.n)); sv_set(e, "fid", sv_copy(sv_get(g, "vid")));
				sv_push(*out, e);
			}
		}
	}
	sv_sort(*out, tc_cmp, NULL);
}
/* user-space STP (ustp/RSTP) port flush following. umode: bridge -> true; dels: device -> delete
 * events since the last sync; prevn: device -> entries Linux had then; chip_ports: device -> chip
 * port. */
sv *stp_user_flush_plan(sv *groups, sv *umode, sv *dels, sv *prevn, sv *chip_ports)
{
	sv *out = sv_arr(), *seen = sv_obj();
	for (int i = 0; i < sv_len(groups); i++) {
		sv *g = sv_at(groups, i);
		const char *br = sv_gets(g, "bridge");
		if (!br || !sv_istable(umode) || !sv_truthy(sv_get(umode, br))) continue;
		sv *devs = sv_get(g, "devices");
		for (int k = 0; k < sv_len(devs); k++) {
			const char *d = sv_s(sv_at(devs, k));
			double n = sv_n(sv_get(dels, d), 0);
			double pv = sv_n(sv_get(prevn, d), 0);
			if (n > 0 && n >= (pv > 1 ? pv : 1)) {
				sv *p = sv_get(chip_ports, d);
				if (!sv_is(p, SV_NUM)) continue;
				const char *key = ar_printf("%s:%s", NUMTXT(p->u.n), NUMTXT(sv_n(sv_get(g, "vid"), 0)));
				if (sv_has(seen, key)) continue;
				sv_set(seen, key, sv_bool(1));
				sv *e = sv_obj();
				sv_set(e, "port", sv_num(p->u.n)); sv_set(e, "fid", sv_copy(sv_get(g, "vid")));
				sv_push(out, e);
			}
		}
	}
	sv_sort(out, tc_cmp, NULL);
	return out;
}

/* Blocking cut table. For every watched device the chip plan forwards in hardware: its chip port
 * and the mask of its VLAN co-members (the pairs stp-cut withdraws when Linux takes the device out
 * of forwarding).
 * chip_ports: device -> chip port number (missing = nil). Returns [{dev,bridge,port,peers}] sorted
 * by dev. */
#define CUT_MAXVID 4096
struct cut_tables { char has_vlan[CUT_MAXVID]; long d1[CUT_MAXVID], d2[CUT_MAXVID]; int has_port[11]; long map[11]; };
static int cut_bit(long x, int n) { return (int)((x >> n) & 1); }
static void cut_parse(const char *text, struct cut_tables *t)
{
	memset(t, 0, sizeof *t);
	for (const char *p = text ? text : ""; *p;) {
		const char *e = strchr(p, '\n');
		size_t n = e ? (size_t)(e - p) : strlen(p);
		/* ^(%u+) ([%d ]+)$ */
		size_t k = 0;
		while (k < n && p[k] >= 'A' && p[k] <= 'Z') k++;
		int ok = k > 0 && k + 1 < n && p[k] == ' ';
		for (size_t i = k + 1; ok && i < n; i++) if (!(p[i] == ' ' || (p[i] >= '0' && p[i] <= '9'))) ok = 0;
		if (ok) {
			long v[16]; int nv = 0;
			for (size_t i = k + 1; i < n;) {
				if (p[i] >= '0' && p[i] <= '9') {
					long x = 0;
					while (i < n && p[i] >= '0' && p[i] <= '9') { if (x < 100000000) x = x * 10 + (p[i] - '0'); i++; }
					if (nv < 16) v[nv++] = x;
				} else i++;
			}
			if (k == 4 && !strncmp(p, "VLAN", 4) && nv >= 5 && v[0] < CUT_MAXVID) { t->has_vlan[v[0]] = 1; t->d1[v[0]] = v[3]; t->d2[v[0]] = v[4]; }
			else if (k == 4 && !strncmp(p, "PORT", 4) && nv >= 3 && v[0] <= 10) { t->has_port[v[0]] = 1; t->map[v[0]] = v[2]; }
		}
		p += n + (e ? 1 : 0);
	}
}
static long cut_members(long d1, long d2)
{
	long m = 0;
	for (int p = 1; p <= 10; p++) {
		int tag = p < 8 ? cut_bit(d1, 2 * p) + 2 * cut_bit(d1, 2 * p + 1) : cut_bit(d2, 2 * (p - 8)) + 2 * cut_bit(d2, 2 * (p - 8) + 1);
		if (tag != 3) m |= 1L << p;
	}
	return m;
}
static int cut_cmp(sv *a, sv *b, void *ud) { (void)ud; return strcmp(sv_gets(a, "dev"), sv_gets(b, "dev")); }
sv *stp_cut_table(const char *text, sv *watch, sv *chip_ports)
{
	static struct cut_tables t;
	cut_parse(text, &t);
	sv *by = sv_obj();
	for (int i = 0; i < sv_len(watch); i++) {
		sv *w = sv_at(watch, i);
		double vid = sv_n(sv_get(w, "vid"), -1);
		if (vid < 0 || vid >= CUT_MAXVID || vid != (int)vid || !t.has_vlan[(int)vid]) continue;
		long mem = cut_members(t.d1[(int)vid], t.d2[(int)vid]);
		sv *devs = sv_get(w, "devices");
		for (int k = 0; k < sv_len(devs); k++) {
			const char *d = sv_s(sv_at(devs, k));
			sv *xp = d ? sv_get(chip_ports, d) : NULL;
			if (!sv_is(xp, SV_NUM)) continue;
			int x = (int)xp->u.n;
			if (x < 1 || x > 10 || !cut_bit(mem, x) || !t.has_port[x]) continue;
			long peers = mem & ~(1L << x);
			int hw = 0;
			for (int q = 1; q <= 10; q++) if (cut_bit(peers, q) && (cut_bit(t.map[x], q) || (t.has_port[q] && cut_bit(t.map[q], x)))) hw = 1;
			if (!hw) continue;
			sv *e = sv_get(by, d);
			if (!e) {
				e = sv_obj();
				sv_set(e, "dev", sv_str(d)); sv_set(e, "bridge", sv_copy(sv_get(w, "bridge")));
				sv_set(e, "port", sv_num(x)); sv_set(e, "peers", sv_num(0));
				sv_set(by, d, e);
			}
			sv_set(e, "peers", sv_num((double)((long)sv_n(sv_get(e, "peers"), 0) | peers)));
		}
	}
	sv *out = sv_arr();
	int n; const char **keys = sv_sorted_keys(by, &n);
	for (int i = 0; i < n; i++) sv_push(out, sv_get(by, keys[i]));
	sv_sort(out, cut_cmp, NULL);
	return out;
}
#include <stdlib.h>

/* STP state display (role/live/annotate) */
static sv *snum(const char *s, int hex)
{
	if (!s) return NULL;
	while (*s == ' ' || *s == '\t' || *s == '\n') s++;
	if (hex) { if (strncmp(s, "0x", 2)) return NULL; s += 2; size_t n = strspn(s, "0123456789abcdefABCDEF"); if (!n) return NULL; return sv_num((double)strtoul(ar_strndup(s, n), NULL, 16)); }
	size_t n = strspn(s, "0123456789");
	if (!n) return NULL;
	return sv_num(atof(ar_strndup(s, n)));
}
static sv *sstr(const char *s)
{
	if (!s) return NULL;
	while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') s++;
	size_t n = 0; while (s[n] && s[n] != ' ' && s[n] != '\t' && s[n] != '\n' && s[n] != '\r') n++;
	return n ? sv_strn(s, n) : NULL;
}
const char *stp_role(sv *bi, sv *pi)
{
	const char *mode = sv_gets(bi, "mode");
	if (streq(mode, "off")) return "none";
	sv *st = sv_get(pi, "state");
	if (sv_is(st, SV_NUM) && st->u.n == 0) return "disabled";
	if (!streq(mode, "kernel")) return "unknown";
	sv *pn = sv_get(pi, "port_no"), *rp = sv_get(bi, "root_port");
	if (pn && rp && rp->u.n != 0 && pn->u.n == rp->u.n) return "root";
	sv *db = sv_get(pi, "designated_bridge"), *bid = sv_get(bi, "bridge_id");
	if (db && bid && sv_equal(db, bid)) return sv_equal(sv_get(pi, "designated_port"), sv_get(pi, "port_id")) ? "designated" : "backup";
	if (db) return "alternate";
	return "unknown";
}
sv *stp_live(const sysread *sys, sv *bridges)
{
	sv *out = sv_obj(), *ob = sv_obj(), *od = sv_obj();
	sv_set(out, "bridges", ob); sv_set(out, "devices", od);
#define RD(p) sys->read(sys->ud, (p))
	for (int i = 0; i < sv_len(bridges); i++) {
		const char *br = sv_s(sv_at(bridges, i));
		const char *r = ar_printf("/sys/class/net/%s/bridge/", br);
		sv *sst = snum(RD(ar_printf("%sstp_state", r)), 0);
		sv *bi = sv_obj();
		int s = sst ? (int)sst->u.n : -1;
		sv_set(bi, "mode", sv_str(s == 0 ? "off" : s == 1 ? "kernel" : s == 2 ? "user" : "unknown"));
		if (s != 0) {
			sv_set(bi, "bridge_id", sstr(RD(ar_printf("%sbridge_id", r))));
			sv_set(bi, "root_id", sstr(RD(ar_printf("%sroot_id", r))));
			sv_set(bi, "root_port", snum(RD(ar_printf("%sroot_port", r)), 0));
			sv_set(bi, "root_path_cost", snum(RD(ar_printf("%sroot_path_cost", r)), 0));
			sv *tc = snum(RD(ar_printf("%stopology_change", r)), 0), *tcd = snum(RD(ar_printf("%stopology_change_detected", r)), 0);
			sv_set(bi, "topology_change", sv_bool(tc && tc->u.n == 1));
			sv_set(bi, "topology_change_detected", sv_bool(tcd && tcd->u.n == 1));
			static const char *T3[] = { "forward_delay", "hello_time", "max_age" };
			for (int k = 0; k < 3; k++) { sv *v = snum(RD(ar_printf("%s%s", r, T3[k])), 0); if (v) sv_set(bi, T3[k], sv_num(v->u.n / 100)); }
			sv_set(bi, "priority", snum(RD(ar_printf("%spriority", r)), 0));
			sv *bid = sv_get(bi, "bridge_id");
			sv_set(bi, "is_root", sv_bool(bid && sv_equal(bid, sv_get(bi, "root_id"))));
		}
		sv_set(ob, br, bi);
		sv *devs = sys->list(sys->ud, ar_printf("/sys/class/net/%s/brif", br));
		for (int k = 0; k < sv_len(devs); k++) {
			const char *dev = sv_s(sv_at(devs, k));
			const char *p = ar_printf("/sys/class/net/%s/brif/%s/", br, dev);
			sv *pi = sv_obj();
			sv_set(pi, "bridge", sv_str(br));
			sv *code = snum(RD(ar_printf("%sstate", p)), 0);
			sv_set(pi, "state", code);
			if (s != 0) {
				sv_set(pi, "port_no", snum(RD(ar_printf("%sport_no", p)), 1));
				sv_set(pi, "port_id", snum(RD(ar_printf("%sport_id", p)), 1));
				sv_set(pi, "path_cost", snum(RD(ar_printf("%spath_cost", p)), 0));
				sv_set(pi, "designated_bridge", sstr(RD(ar_printf("%sdesignated_bridge", p))));
				sv_set(pi, "designated_root", sstr(RD(ar_printf("%sdesignated_root", p))));
				sv_set(pi, "designated_port", snum(RD(ar_printf("%sdesignated_port", p)), 0));
				sv_set(pi, "designated_cost", snum(RD(ar_printf("%sdesignated_cost", p)), 0));
			}
			sv_set(pi, "role", sv_str(stp_role(bi, pi)));
			const char *nm = code ? stp_state_name((int)code->u.n) : NULL;
			sv_set(pi, "state", sv_str(nm ? nm : "unknown"));
			sv_set(od, dev, pi);
		}
	}
#undef RD
	return out;
}
sv *stp_annotate(sv *paths, sv *vlans, sv *live, sv *ports, sv *npu)
{
	if (!paths) paths = sv_obj();
	sv *ld = sv_get(live, "devices");
	for (int i = 0; i < sv_len(vlans); i++) {
		sv *v = sv_at(vlans, i), *ms = sv_get(v, "members");
		for (int k = 0; k < sv_len(ms); k++) {
			sv *m = sv_at(ms, k);
			sv *pl = sv_get(paths, sv_gets(m, "port"));
			for (int j = 0; j < sv_len(pl); j++) {
				sv *e = sv_at(pl, j);
				if (!sv_equal(sv_get(e, "vid"), sv_get(v, "vid"))) continue;
				const char *path = sv_gets(v, "path");
				sv *d = sv_get(ld, sv_gets(m, "device"));
				sv *hw = sv_get(m, "hardware");
				int hw_false = sv_is(hw, SV_BOOL) && !hw->u.b;
				if (streq(path, "asic-hardware-only") && sv_truthy(sv_get(v, "stp")) && d) {
					sv *x = sv_copy(d);
					sv_set(x, "chip", sv_str(hw_false ? "cpu-only" : "hardware")); sv_set(x, "bpdu", sv_str("to-cpu"));
					sv_set(e, "stp", x);
				} else if (streq(path, "asic-hardware-only")) {
					sv *x = sv_obj();
					sv *pp = sv_get(ports, sv_gets(m, "port"));
					sv_set(x, "role", sv_str("none")); sv_set(x, "state", sv_str("forwarding"));
					sv_set(x, "bpdu", sv_str(pp && sv_truthy(sv_get(pp, "bpdu_filter")) ? "filter" : "transparent"));
					sv_set(x, "chip", sv_str("hardware")); sv_set(x, "note", sv_copy(sv_get(v, "stp_note")));
					sv_set(e, "stp", x);
				} else if (d) {
					sv *x = sv_copy(d);
					sv_set(x, "chip", sv_str(streq(path, "asic-hardware+cpu") ? (hw_false ? "cpu-only" : "hardware") : "cpu-only"));
					sv_set(e, "stp", x);
				}
			}
		}
	}
	for (int i = 0; i < sv_len(npu); i++) {
		const char *p = sv_s(sv_at(npu, i));
		sv *d = sv_get(ld, p), *pl = sv_get(paths, p);
		if (d && sv_len(pl) > 0) { sv *x = sv_copy(d); sv_set(x, "chip", sv_str("n/a")); sv_set(sv_at(pl, 0), "stp", x); }
	}
	return paths;
}
/* User-space STP: the kernel keeps no role, so role and state come from ustpd (ustp status). A path
 * entry with a VID belongs to that VLAN's member device, one without to the port device itself. */
static const char *member_device(sv *vlans, const char *port, sv *vid)
{
	for (int i = 0; i < sv_len(vlans); i++) {
		sv *v = sv_at(vlans, i), *ms = sv_get(v, "members");
		if (!sv_equal(sv_get(v, "vid"), vid)) continue;
		for (int k = 0; k < sv_len(ms); k++) if (val_is(sv_get(sv_at(ms, k), "port"), port)) return sv_gets(sv_at(ms, k), "device");
	}
	return NULL;
}
void stp_user_roles(sv *status, sv *ustp)
{
	sv *brs = sv_get(sv_get(status, "stp"), "bridges"), *paths = sv_get(status, "port_paths"), *vlans = sv_get(status, "vlans");
	for (int i = 0; i < sv_nkeys(brs); i++) {
		sv *bi = sv_val(brs, i), *u = sv_get(ustp, sv_key(brs, i));
		if (!val_is(sv_get(bi, "mode"), "user") || !u) continue;
		static const char *K[] = { "root_id", "root_path_cost" };
		for (int k = 0; k < 2; k++) sv_set(bi, K[k], sv_copy(sv_get(u, K[k])));
		sv_set(bi, "is_root", sv_bool(sv_equal(sv_get(u, "bridge_id"), sv_get(u, "root_id"))));
	}
	for (int i = 0; i < sv_nkeys(paths); i++) {
		const char *port = sv_key(paths, i);
		sv *pl = sv_val(paths, i);
		for (int j = 0; j < sv_len(pl); j++) {
			sv *e = sv_at(pl, j), *x = sv_get(e, "stp");
			const char *br = sv_gets(x, "bridge");
			if (!br || !val_is(sv_get(sv_get(brs, br), "mode"), "user")) continue;
			const char *dev = sv_get(e, "vid") ? member_device(vlans, port, sv_get(e, "vid")) : port;
			sv *up = dev ? sv_get(sv_get(sv_get(ustp, br), "ports"), dev) : NULL;
			if (!sv_gets(up, "role") || !sv_gets(up, "state")) continue;
			sv_set(x, "role", sv_copy(sv_get(up, "role"))); sv_set(x, "state", sv_copy(sv_get(up, "state")));
		}
	}
}
