/* Pure functions of the chip transaction layer (l2_tx.h). */
#include "l2_tx.h"
#include "l2_sync.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <math.h>

/* a numeric-key table may come back from JSON as an array (keys 1..n) or an object ("6"...): both
 * are accessed by key text */
static sv *kget(sv *o, const char *k) { if (sv_is(o, SV_ARR)) { char *e; long i = strtol(k, &e, 10); return *e ? NULL : sv_geti(o, i); } return sv_get(o, k); }
static const char **kkeys(sv *o, int *n)
{
	if (sv_is(o, SV_ARR)) { *n = sv_len(o); const char **k = ar_alloc(sizeof(char *) * (size_t)(*n + 1)); for (int i = 0; i < *n; i++) k[i] = ar_printf("%d", i + 1); return k; }
	return sv_sorted_keys(o, n);
}
static int str_cmp(sv *a, sv *b, void *ud) { (void)ud; return strcmp(sv_s(a), sv_s(b)); }
static void sort_str_arr(sv *a) { sv_sort(a, str_cmp, NULL); }
static int lspace(int c) { return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r'; }
/* iterate gmatch('[^\n]+') */
static int next_line(const char **p, const char **s, size_t *n)
{
	const char *q = *p;
	while (*q == '\n') q++;
	if (!*q) return 0;
	const char *e = q;
	while (*e && *e != '\n') e++;
	*s = q; *n = (size_t)(e - q); *p = e;
	return 1;
}
/* parse a "%d+" prefix: returns the length consumed (0 = no digits) */
static size_t digits(const char *s, size_t n) { size_t i = 0; while (i < n && isdigit((unsigned char)s[i])) i++; return i; }
static double dnum(const char *s, size_t n) { return strtod(ar_strndup(s, n), NULL); }
static sv *numarr_from(const char *s)   /* gmatch('%d+') as an array */
{
	sv *out = sv_arr();
	for (const char *p = s; *p;) {
		if (isdigit((unsigned char)*p)) { size_t k = digits(p, strlen(p)); sv_push(out, sv_num(dnum(p, k))); p += k; }
		else p++;
	}
	return out;
}

sv *svc_list(sv *t)
{
	sv *out = sv_arr();
	if (!sv_istable(t)) return out;
	for (int i = 0; i < sv_len(t); i++) { const char *v = sv_s(sv_at(t, i)); if (v && bd_asic(BD, v)) sv_push(out, sv_str(v)); }
	sort_str_arr(out);
	return out;
}
static int has_prefix(const char *s, const char *p) { return s && !strncmp(s, p, strlen(p)); }
static int has_suffix(const char *s, const char *p) { size_t a = strlen(s), b = strlen(p); return a >= b && !strcmp(s + a - b, p); }
/* line is "REG <d+> 4 <d+>": returns 1 with the port text and value */
static int reg4(const char *line, size_t n, const char **p, size_t *pn, double *v)
{
	if (n < 4 || strncmp(line, "REG ", 4)) return 0;
	size_t i = 4, k = digits(line + i, n - i);
	if (!k) return 0;
	*p = line + i; *pn = k; i += k;
	if (n - i < 3 || strncmp(line + i, " 4 ", 3)) return 0;
	i += 3;
	size_t m = digits(line + i, n - i);
	if (!m || i + m != n) return 0;
	*v = dnum(line + i, m);
	return 1;
}
char *svc_normalize(const char *snapshot, sv *isolated)
{
	if (!snapshot || !has_prefix(snapshot, "XGS_ASIC_SNAPSHOT_2\n") || !has_suffix(snapshot, "\nEND\n")) return NULL;
	int keep[BD_MAXP + 1] = { 0 };
	for (int i = 0; i < sv_len(isolated); i++) {
		int q = bd_asic(BD, sv_s(sv_at(isolated, i)));
		if (!q) swd_fail("table index is nil");
		keep[q] = 1;
	}
	sbuf b = { 0 };
	const char *s = snapshot;
	while (*s) {
		const char *e = strchr(s, '\n');
		if (!e) break;
		size_t n = (size_t)(e - s);
		const char *p; size_t pn; double v;
		if (reg4(s, n, &p, &pn, &v)) {
			double q = dnum(p, pn);
			if (!(q >= 0 && q <= BD_MAXP && keep[(int)q])) { sb_printf(&b, "REG %.*s 4 %s\n", (int)pn, p, NUMTXT(v - fmod(v, 4))); s = e + 1; continue; }
		}
		sb_add(&b, s, n); sb_puts(&b, "\n");
		s = e + 1;
	}
	return sb_done(&b);
}
static int map_reg(const char *line, size_t n, int *p, int *r, int *v)
{
	char tail;
	return n < 40 && sscanf(ar_strndup(line, n), "REG %d %d %d%c", p, r, v, &tail) == 3 && (*r == 6 || *r == 11);
}
int svc_withdrawn_only(const char *after, const char *before)
{
	if (!after || !before) return 0;
	while (*after && *before) {
		const char *ea = strchr(after, '\n'), *eb = strchr(before, '\n');
		if (!ea || !eb) return 0;
		size_t na = (size_t)(ea - after), nb = (size_t)(eb - before);
		int pa, ra, va, pb, rb, vb;
		if (!(na == nb && !memcmp(after, before, na)) &&
		    !(map_reg(after, na, &pa, &ra, &va) && map_reg(before, nb, &pb, &rb, &vb) && pa == pb && ra == rb &&
		      !(va & ~vb) && !((va ^ vb) & ~0x7ff)))
			return 0;
		after = ea + 1; before = eb + 1;
	}
	return !*after && !*before;
}
int svc_port_state(const char *snapshot, const char *name)
{
	int p = bd_asic(BD, name);
	if (!p || !snapshot) return -1;
	char pat[32];
	snprintf(pat, sizeof pat, "\nREG %d 4 ", p);
	for (const char *s = strstr(snapshot, pat); s; s = strstr(s + 1, pat)) {
		const char *d = s + strlen(pat);
		size_t k = digits(d, strlen(d));
		if (k && d[k] == '\n') return (int)fmod(dnum(d, k), 4);
	}
	return -1;
}
static int vid_num_cmp(sv *a, sv *b, void *ud) { (void)ud; double x = sv_n(a, 0), y = sv_n(b, 0); return x < y ? -1 : x > y; }
/* Per front port, the wire VIDs x86 may still use on a port that carries a hardware-only VLAN (in the
 * chip, or left out of it with one member: guard_only): 0 for its untagged CPU VLAN, the VID of each
 * tagged CPU VLAN; a port with no CPU VLAN gets none. */
sv *svc_guard_slots(sv *config)
{
	sv *out = sv_obj(), *vl = sv_get(config, "vlans"), *go = sv_get(config, "guard_only");
	for (int i = 0; i < sv_len(go); i++) if (sv_s(sv_at(go, i)) && !sv_get(out, sv_s(sv_at(go, i)))) sv_set(out, sv_s(sv_at(go, i)), sv_arr());
	static const char *K[] = { "untagged", "tagged" };
	for (int i = 0; i < sv_len(vl); i++) {
		sv *v = sv_at(vl, i), *cpu = sv_get(v, "cpu");
		if (!(sv_is(cpu, SV_BOOL) && !cpu->u.b)) continue;
		for (int k = 0; k < 2; k++) for (int j = 0; j < sv_len(sv_get(v, K[k])); j++) {
			const char *p = sv_s(sv_at(sv_get(v, K[k]), j));
			if (p && !sv_get(out, p)) sv_set(out, p, sv_arr());
		}
	}
	for (int i = 0; i < sv_len(vl); i++) {
		sv *v = sv_at(vl, i), *cpu = sv_get(v, "cpu");
		if (sv_is(cpu, SV_BOOL) && !cpu->u.b) continue;
		for (int k = 0; k < 2; k++) for (int j = 0; j < sv_len(sv_get(v, K[k])); j++) {
			sv *a = sv_get(out, sv_s(sv_at(sv_get(v, K[k]), j)));
			if (!a) continue;
			double w = k ? sv_n(sv_get(v, "vid"), 0) : 0;
			int seen = 0;
			for (int m = 0; m < sv_len(a); m++) if (sv_n(sv_at(a, m), -1) == w) seen = 1;
			if (!seen) sv_push(a, sv_num(w));
		}
	}
	for (int i = 0; i < sv_nkeys(out); i++) sv_sort(sv_val(out, i), vid_num_cmp, NULL);
	return out;
}
/* Before the chip write the old and the new plan are both possible: every port of either, a port in both
 * allowed only what both allow. A list of names (an applied state without slots) means whole ports. */
static sv *slots_of(sv *x)
{
	if (sv_is(x, SV_OBJ)) return x;
	sv *o = sv_obj();
	for (int i = 0; i < sv_len(x); i++) if (sv_s(sv_at(x, i))) sv_set(o, sv_s(sv_at(x, i)), sv_arr());
	return o;
}
sv *svc_guard_union(sv *a, sv *b)
{
	a = slots_of(a); b = slots_of(b);
	sv *out = sv_obj();
	for (int i = 0; i < sv_nkeys(a); i++) {
		const char *p = sv_key(a, i);
		sv *x = sv_val(a, i), *y = sv_get(b, p), *r = sv_arr();
		for (int m = 0; m < sv_len(x); m++) {
			int in = !y;
			for (int n = 0; y && n < sv_len(y); n++) if (sv_n(sv_at(y, n), -1) == sv_n(sv_at(x, m), -2)) in = 1;
			if (in) sv_push(r, sv_at(x, m));
		}
		sv_set(out, p, r);
	}
	for (int i = 0; i < sv_nkeys(b); i++) if (!sv_get(out, sv_key(b, i))) sv_set(out, sv_key(b, i), sv_val(b, i));
	return out;
}
/* l2port hwonly text in the module's canonical form: sorted by port, VIDs ascending, runs of two or more as a-b */
char *svc_l2port_hwonly(sv *slots, sv *modes)
{
	slots = slots_of(slots);
	sv *l = sv_arr();
	for (int i = 0; i < sv_nkeys(slots); i++) if (bd_front(BD, sv_key(slots, i)) >= 0) sv_push(l, sv_str(sv_key(slots, i)));
	sort_str_arr(l);
	sbuf b = { 0 };
	sb_puts(&b, "");
	for (int i = 0; i < sv_len(l); i++) {
		const char *d = sv_s(sv_at(l, i));
		sb_printf(&b, "%s%s", i ? "," : "", d);
		sv *v = sv_get(slots, d);
		for (int m = 0; m < sv_len(v);) {
			int lo = (int)sv_n(sv_at(v, m), 0), hi = lo;
			while (m + 1 < sv_len(v) && (int)sv_n(sv_at(v, m + 1), 0) == hi + 1) { hi++; m++; }
			m++;
			if (hi > lo) sb_printf(&b, "+%d-%d", lo, hi); else sb_printf(&b, "+%d", lo);
		}
		if (val_is(sv_get(modes, d), "ctrl-stp")) sb_puts(&b, "=bpdu");
	}
	return sb_done(&b);
}
char *svc_l2port_protected(sv *protected_)
{
	sv *l = sv_arr();
	for (int i = 0; i < sv_len(protected_); i++) {
		const char *d = sv_s(sv_at(protected_, i));
		if (!d || bd_front(BD, d) < 0 || sv_arr_has(l, d)) continue;
		sv_push(l, sv_str(d));
	}
	sort_str_arr(l);
	sbuf b = { 0 };
	sb_puts(&b, "");
	for (int i = 0; i < sv_len(l); i++) sb_printf(&b, "%s%s", i ? "," : "", sv_s(sv_at(l, i)));
	return sb_done(&b);
}
char *svc_l2port_bpdu(sv *ports)
{
	int n; const char **k = sv_sorted_keys(ports, &n);
	sbuf b = { 0 };
	sb_puts(&b, "");
	for (int i = 0, m = 0; i < n; i++)
		if (sv_truthy(sv_get(sv_get(ports, k[i]), "bpdu_filter")) && bd_asic(BD, k[i])) sb_printf(&b, "%s%s", m++ ? "," : "", k[i]);
	return sb_done(&b);
}
sv *svc_union(sv *a, sv *b)
{
	sv *out = sv_arr();
	sv *ls[2] = { a, b };
	for (int l = 0; l < 2; l++) for (int i = 0; i < sv_len(ls[l]); i++) if (!sv_arr_has(out, sv_s(sv_at(ls[l], i)))) sv_push(out, sv_at(ls[l], i));
	return out;
}

static const char *vm_key(sv *e) { return ar_printf("%.0f|%s", floor(sv_n(sv_get(e, "vid"), 0)), sv_gets(e, "mac")); }
sv *ctrl_override(sv *desired, sv *capture)
{
	sv *want = sv_obj();
	for (int i = 0; i < sv_len(capture); i++) sv_set(want, vm_key(sv_at(capture, i)), sv_at(capture, i));
	for (int i = 0; i < sv_len(desired); i++) {
		sv *e = sv_at(desired, i), *x = sv_get(want, vm_key(e));
		if (x) { sv_set(e, "mask", sv_copy(sv_get(x, "mask"))); sv_set(e, "reason", sv_copy(sv_get(x, "reason"))); }
	}
	return desired;
}
static int vidmac_cmp(sv *x, sv *y, void *ud)
{
	(void)ud;
	double a = sv_n(sv_get(x, "vid"), 0), b = sv_n(sv_get(y, "vid"), 0);
	if (a != b) return a < b ? -1 : 1;
	return strcmp(sv_gets(x, "mac"), sv_gets(y, "mac"));
}
sv *ctrl_union(sv *a, sv *b)
{
	sv *by = sv_obj(), *out = sv_arr();
	sv *ls[2] = { a, b };
	for (int l = 0; l < 2; l++) for (int i = 0; i < sv_len(ls[l]); i++) {
		sv *e = sv_at(ls[l], i);
		const char *k = vm_key(e);
		sv *x = sv_get(by, k);
		if (x) sv_set(x, "mask", sv_num(bor_d(sv_n(sv_get(x, "mask"), 0), sv_n(sv_get(e, "mask"), 0))));
		else {
			x = sv_obj();
			sv_set(x, "vid", sv_copy(sv_get(e, "vid"))); sv_set(x, "mac", sv_copy(sv_get(e, "mac"))); sv_set(x, "mask", sv_copy(sv_get(e, "mask"))); sv_set(x, "reason", sv_copy(sv_get(e, "reason")));
			sv_set(by, k, x); sv_push(out, x);
		}
	}
	sv_sort(out, vidmac_cmp, NULL);
	return out;
}

static const char *tostr(sv *v) { if (!v || sv_isnil(v)) return "nil"; if (sv_s(v)) return sv_s(v); if (sv_is(v, SV_NUM)) return NUMTXT(v->u.n); if (sv_is(v, SV_BOOL)) return v->u.b ? "true" : "false"; return "table"; }
static char *join_sorted(sv *k)
{
	sort_str_arr(k);
	sbuf b = { 0 };
	for (int i = 0; i < sv_len(k); i++) { if (i) sb_puts(&b, ";"); sb_puts(&b, sv_s(sv_at(k, i))); }
	return sb_done(&b);
}
char *stp_facts_key(sv *watch, sv *facts)
{
	sv *k = sv_arr();
	for (int i = 0; i < sv_len(watch); i++) {
		sv *w = sv_at(watch, i), *devs = sv_get(w, "devices");
		const char *br = sv_gets(w, "bridge");
		sv *b = br ? sv_get(sv_get(facts, "bridges"), br) : NULL;
		for (int j = 0; j < sv_len(devs); j++) {
			const char *d = sv_s(sv_at(devs, j));
			sv *st = b ? sv_get(sv_get(b, "stp_ports"), d) : NULL;
			sv_push(k, sv_strf("%s|%s=%s", tostr(sv_get(w, "bridge")), d, tostr(st)));
		}
	}
	return join_sorted(k);
}
char *stp_live_key(sv *watch, const sysread *sys)
{
	sv *k = sv_arr();
	for (int i = 0; i < sv_len(watch); i++) {
		sv *w = sv_at(watch, i), *devs = sv_get(w, "devices");
		for (int j = 0; j < sv_len(devs); j++) {
			const char *d = sv_s(sv_at(devs, j));
			const char *r = sys->read(sys->ud, ar_printf("/sys/class/net/%s/brif/%s/state", tostr(sv_get(w, "bridge")), d));
			const char *st = "nil";
			if (r) { const char *q = r; while (lspace((unsigned char)*q)) q++; size_t n = digits(q, strlen(q)); if (n) st = NUMTXT(dnum(q, n)); }
			sv_push(k, sv_strf("%s|%s=%s", tostr(sv_get(w, "bridge")), d, st));
		}
	}
	return join_sorted(k);
}
sv *stp_watch_vids(sv *watch)
{
	sv *v = sv_arr();
	for (int i = 0; i < sv_len(watch); i++) sv_push(v, sv_copy(sv_get(sv_at(watch, i), "vid")));
	return v;
}
sv *stp_guard_entries(sv *vids)
{
	sv *out = sv_arr();
	for (int i = 0; i < sv_len(vids); i++) {
		sv *e = sv_obj();
		sv_set(e, "vid", sv_copy(sv_at(vids, i))); sv_set(e, "mac", sv_str("01:80:c2:00:00:00")); sv_set(e, "mask", sv_num(1)); sv_set(e, "reason", sv_str("stp-bpdu-to-cpu"));
		sv_push(out, e);
	}
	return out;
}

sv *mc_mcport_parse(const char *text)
{
	const char *s = text ? strstr(text, "MCPORT ") : NULL;
	/* match('MCPORT ([%d,]+)'): at least one [%d,] after the first "MCPORT ", else try the next */
	while (s) {
		const char *v = s + 7;
		size_t k = 0;
		while (isdigit((unsigned char)v[k]) || v[k] == ',') k++;
		if (k) {
			sv *t = numarr_from(ar_strndup(v, k));
			return sv_len(t) == 10 ? t : NULL;
		}
		s = strstr(s + 1, "MCPORT ");
	}
	return NULL;
}
sv *mc_mcport_target(sv *cur, sv *base, sv *bits)
{
	(void)cur;
	sv *out = sv_arr();
	for (int q = 1; q <= 10; q++) {
		sv *b = sv_geti(bits, q);
		if (b && !sv_isnil(b)) sv_push(out, sv_num((sv_truthy(sv_get(b, "snoop")) ? 2 : 0) + (sv_truthy(sv_get(b, "flood")) ? 1 : 0)));
		else { sv *x = sv_geti(base, q); sv_push(out, x ? sv_copy(x) : sv_nil()); }
	}
	return out;
}
char *mc_expected_patch(const char *expected, sv *values)
{
	if (!expected) return NULL;
	sbuf b = { 0 };
	const char *s = expected;
	for (;;) {
		const char *r = strstr(s, "REG ");
		if (!r) { sb_puts(&b, s); break; }
		sb_add(&b, s, (size_t)(r - s));
		/* REG (%d+) 4 (%d+)\n */
		const char *p = r + 4;
		size_t k = digits(p, strlen(p));
		const char *q = p + k;
		int ok = k && !strncmp(q, " 4 ", 3);
		size_t m = ok ? digits(q + 3, strlen(q + 3)) : 0;
		ok = ok && m && q[3 + m] == '\n';
		if (!ok) { sb_add(&b, r, 1); s = r + 1; continue; }
		const char *end = q + 3 + m + 1;
		double pn = dnum(p, k), v = dnum(q + 3, m);
		sv *x = (pn >= 1 && pn <= 10) ? sv_geti(values, (long)pn) : NULL;
		if (!x || sv_isnil(x)) { sb_add(&b, r, (size_t)(end - r)); s = end; continue; }
		double xv = sv_n(x, 0);
		double keep = v - (bitset(v, 10) ? 1024 : 0) - (bitset(v, 3) ? 8 : 0);
		sb_printf(&b, "REG %s 4 %.0f\n", NUMTXT(pn), keep + fmod(floor(xv / 2), 2) * 1024 + fmod(xv, 2) * 8);
		s = end;
	}
	return sb_done(&b);
}
char *mcast_hash(const char *text)
{
	unsigned long long h = 5381;
	for (const unsigned char *p = (const unsigned char *)(text ? text : ""); *p; p++) h = (h * 33 + *p) % 4294967296ULL;
	return ar_printf("%04llx%04llx", h / 65536, h % 65536);
}
static int all_s(const char *s, size_t n, int (*f)(int)) { for (size_t i = 0; i < n; i++) if (!f((unsigned char)s[i])) return 0; return 1; }
static int nsp(int c) { return !lspace(c); }
static sv *split_commas(const char *s, size_t n)
{
	sv *out = sv_arr();
	size_t i = 0;
	while (i < n) {
		while (i < n && s[i] == ',') i++;
		size_t j = i;
		while (j < n && s[j] != ',') j++;
		if (j > i) sv_push(out, sv_strn(s + i, j - i));
		i = j;
	}
	return out;
}
sv *mcast_parse_state(const char *text)
{
	if (!text) return NULL;
	const char *h = "XGS_MCSNOOP_STATE_1 ";
	if (strncmp(text, h, strlen(h))) return NULL;
	const char *a = text + strlen(h);
	size_t k = digits(a, strlen(a));
	if (!k || a[k] != '\n' || !has_suffix(text, "\nEND\n")) return NULL;
	sv *st = sv_obj();
	sv_set(st, "at", sv_num(dnum(a, k)));
	sv *entries = sv_arr(), *reserved = sv_arr(), *routers = sv_arr(), *queriers = sv_arr();
	sv_set(st, "entries", entries); sv_set(st, "reserved", reserved); sv_set(st, "routers", routers); sv_set(st, "queriers", queriers);
	const char *p = text, *s; size_t n;
	while (next_line(&p, &s, &n)) {
		size_t kl = 0;
		while (kl < n && isupper((unsigned char)s[kl])) kl++;
		const char *kind = ar_strndup(s, kl);
		if (!strcmp(kind, "ENTRY") || !strcmp(kind, "RESERVED")) {
			/* ^%u+ (%d+) (mac) (%d+) (%S*) (%S+)$ */
			size_t i = kl;
			if (i >= n || s[i] != ' ') return NULL;
			i++;
			size_t d1 = digits(s + i, n - i); if (!d1) return NULL;
			const char *vid = s + i; i += d1;
			if (i >= n || s[i] != ' ' || n - i - 1 < 17) return NULL;
			i++;
			const char *mac = s + i;
			if (!m_mac(ar_strndup(mac, 17))) return NULL;
			i += 17;
			if (i >= n || s[i] != ' ') return NULL;
			i++;
			size_t d2 = digits(s + i, n - i); if (!d2) return NULL;
			const char *mask = s + i; i += d2;
			if (i >= n || s[i] != ' ') return NULL;
			i++;
			const char *rest = s + i; size_t rn = n - i;
			size_t sp = 0, sc = 0;
			for (size_t j = 0; j < rn; j++) if (rest[j] == ' ') { sp = j; sc++; }
			if (sc != 1 || sp + 1 >= rn || !all_s(rest, sp, nsp) || !all_s(rest + sp + 1, rn - sp - 1, nsp)) return NULL;
			sv *e = sv_obj();
			sv_set(e, "vid", sv_num(dnum(vid, d1))); sv_set(e, "mac", sv_strn(mac, 17)); sv_set(e, "mask", sv_num(dnum(mask, d2)));
			sv_set(e, "ports", split_commas(rest, sp)); sv_set(e, "groups", split_commas(rest + sp + 1, rn - sp - 1));
			sv_push(!strcmp(kind, "ENTRY") ? entries : reserved, e);
		} else if (!strcmp(kind, "ROUTER")) {
			/* ^ROUTER (%d+) (%S+) (%d+)$ */
			const char *t = ar_strndup(s, n);
			if (strncmp(t, "ROUTER ", 7)) return NULL;
			const char *q = t + 7;
			size_t d1 = digits(q, strlen(q)); if (!d1 || q[d1] != ' ') return NULL;
			const char *dev = q + d1 + 1;
			const char *sp = strrchr(dev, ' ');
			if (!sp || sp == dev || !all_s(dev, (size_t)(sp - dev), nsp)) return NULL;
			size_t d2 = digits(sp + 1, strlen(sp + 1));
			if (!d2 || sp[1 + d2]) return NULL;
			sv *r = sv_obj();
			sv_set(r, "vid", sv_num(dnum(q, d1))); sv_set(r, "dev", sv_strn(dev, (size_t)(sp - dev))); sv_set(r, "port", sv_num(dnum(sp + 1, d2)));
			sv_push(routers, r);
		} else if (!strcmp(kind, "QUERIER")) {
			/* ^QUERIER (%d+) ([46]) ([01]) (%S+) ([01])$ */
			const char *t = ar_strndup(s, n);
			if (strncmp(t, "QUERIER ", 8)) return NULL;
			const char *q = t + 8;
			size_t d1 = digits(q, strlen(q)); if (!d1 || q[d1] != ' ') return NULL;
			const char *f = q + d1 + 1;
			if (!(f[0] == '4' || f[0] == '6') || f[1] != ' ' || !(f[2] == '0' || f[2] == '1') || f[3] != ' ') return NULL;
			const char *addr = f + 4;
			size_t al = strlen(addr);
			if (al < 3 || addr[al - 2] != ' ' || !(addr[al - 1] == '0' || addr[al - 1] == '1') || !all_s(addr, al - 2, nsp)) return NULL;
			sv *x = sv_obj();
			sv_set(x, "vid", sv_num(dnum(q, d1))); sv_set(x, "family", sv_num(f[0] - '0')); sv_set(x, "self", sv_bool(f[2] == '1'));
			sv_set(x, "addr", sv_strn(addr, al - 2)); sv_set(x, "established", sv_bool(addr[al - 1] == '1'));
			sv_push(queriers, x);
		} else if (!strcmp(kind, "CONFIG")) {
			const char *t = ar_strndup(s, n);
			const char *c = t + 6;
			if (!strncmp(t, "CONFIG ", 7) && *(c + 1) && all_s(c + 1, strlen(c + 1), isxdigit)) sv_set(st, "config", sv_str(c + 1));
			else sv_set(st, "config", NULL);
		} else if (!strcmp(kind, "STAT")) {
			const char *t = ar_strndup(s, n);
			if (!strncmp(t, "STAT ", 5)) {
				const char *q = t + 5;
				double v[5]; int ok = 1;
				for (int i = 0; i < 5 && ok; i++) {
					size_t d = digits(q, strlen(q));
					if (!d) { ok = 0; break; }
					v[i] = dnum(q, d); q += d;
					if (i < 4) { if (*q != ' ') ok = 0; else q++; }
				}
				if (ok && !*q) {
					sv *x = sv_obj();
					sv_set(x, "rx", sv_num(v[0])); sv_set(x, "bad", sv_num(v[1])); sv_set(x, "foreign", sv_num(v[2])); sv_set(x, "tx", sv_num(v[3])); sv_set(x, "dropped_groups", sv_num(v[4]));
					sv_set(st, "stats", x);
				}
			}
		}
	}
	return st;
}

static const char *STORM_TYPES[3] = { "broadcast", "multicast", "unknown_unicast" };
static const int STORM_BITS[3] = { 2, 1, 0 };
sv *storm_desired(sv *ports, const char **why)
{
	sv *out = sv_obj();
	int n; const char **k = sv_sorted_keys(ports, &n);
	for (int i = 0; i < n; i++) {
		sv *cfg = sv_get(ports, k[i]);
		for (int t = 0; t < 3; t++) {
			sv *rate = sv_get(cfg, ar_printf("storm_%s", STORM_TYPES[t]));
			if (!sv_truthy(rate)) continue;
			int p = bd_asic(BD, k[i]);
			if (!p) { *why = ar_printf("storm control on non-ASIC port %s", k[i]); return NULL; }
			storm_setup su; const char *w = NULL;
			if (!sv_is(rate, SV_NUM)) w = "invalid-rate";
			else storm_custom_setup(rate->u.n, 3000, 2, &su, &w);
			if (w) { *why = ar_printf("%s %s: %s", k[i], STORM_TYPES[t], w); return NULL; }
			sv *d = sv_obj();
			sv_set(d, "port", sv_num(p)); sv_set(d, "res", sv_num(t)); sv_set(d, "type", sv_str(STORM_TYPES[t])); sv_set(d, "rate", sv_copy(rate));
			sv_set(d, "words", storm_resource_words(pow2(STORM_BITS[t]), &su, 2));
			sv_set(out, ar_printf("%d:%d", p, t), d);
		}
	}
	return out;
}
sv *storm_parse_words(const char *text)
{
	const char *s = text ? strstr(text, "words=") : NULL;
	while (s) {
		const char *v = s + 6;
		size_t k = 0;
		while (isdigit((unsigned char)v[k]) || v[k] == ',') k++;
		if (k) { sv *t = numarr_from(ar_strndup(v, k)); return sv_len(t) == 9 ? t : NULL; }
		s = strstr(s + 1, "words=");
	}
	return NULL;
}
int storm_same(sv *a, sv *b)
{
	if (!a || !b || sv_isnil(a) || sv_isnil(b) || sv_len(a) != sv_len(b)) return 0;
	for (int i = 0; i < sv_len(a); i++) if (sv_n(sv_at(a, i), NAN) != sv_n(sv_at(b, i), NAN)) return 0;
	return 1;
}
int storm_zero(sv *w)
{
	for (int i = 0; i < sv_len(w); i++) if (sv_n(sv_at(w, i), 1) != 0) return 0;
	return w && !sv_isnil(w);
}

static const int MASK_TABLE[8][8] = {
	{ 0xff }, { 0x0f, 0xf0 }, { 0x07, 0x38, 0xc0 }, { 0x03, 0x0c, 0x30, 0xc0 }, { 0x03, 0x0c, 0x30, 0x40, 0x80 },
	{ 0x03, 0x0c, 0x10, 0x20, 0x40, 0x80 }, { 0x03, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80 }, { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80 },
};
sv *lag_parse_state(const char *text)
{
	if (!text || !has_prefix(text, "XGS_LAG_STATE_1\n") || !has_suffix(text, "\nEND\n")) return NULL;
	sv *s = sv_obj(), *ports = sv_obj(), *masks = sv_obj(), *maps = sv_obj();
	sv_set(s, "ports", ports); sv_set(s, "masks", masks); sv_set(s, "maps", maps);
	const char *p = text, *l; size_t n;
	while (next_line(&p, &l, &n)) {
		const char *t = ar_strndup(l, n);
		sv *v = numarr_from(t);
		size_t i = 0;
		/* PORT (%d+) (%d+) (%d) (%d)$ */
		if (has_prefix(t, "PORT ")) {
			const char *q = t + 5; size_t a = digits(q, strlen(q));
			if (a && q[a] == ' ') { const char *r = q + a + 1; size_t b = digits(r, strlen(r));
				if (b && r[b] == ' ' && isdigit((unsigned char)r[b + 1]) && r[b + 2] == ' ' && isdigit((unsigned char)r[b + 3]) && !r[b + 4]) {
					sv *x = sv_obj();
					sv_set(x, "ctl1", sv_copy(sv_at(v, 1))); sv_set(x, "link", sv_copy(sv_at(v, 2))); sv_set(x, "state", sv_copy(sv_at(v, 3)));
					sv_set(ports, NUMTXT(sv_n(sv_at(v, 0), 0)), x);
				} }
		}
		if (has_prefix(t, "MASK ") && sv_len(v) == 2) { const char *q = t + 5; i = digits(q, strlen(q)); if (i && q[i] == ' ' && digits(q + i + 1, strlen(q + i + 1)) == strlen(q + i + 1) && q[i + 1]) sv_set(masks, NUMTXT(sv_n(sv_at(v, 0), 0)), sv_copy(sv_at(v, 1))); }
		if (has_prefix(t, "MAP ") && sv_len(v) == 2) { const char *q = t + 4; i = digits(q, strlen(q)); if (i && q[i] == ' ' && digits(q + i + 1, strlen(q + i + 1)) == strlen(q + i + 1) && q[i + 1]) sv_set(maps, NUMTXT(sv_n(sv_at(v, 0), 0)), sv_copy(sv_at(v, 1))); }
		if (has_prefix(t, "MISC ") && t[5] && digits(t + 5, strlen(t + 5)) == strlen(t + 5)) sv_set(s, "misc", sv_num(dnum(t + 5, strlen(t + 5))));
	}
	for (int q = 1; q <= 10; q++) if (!sv_geti(ports, q)) return NULL;
	for (int q = 0; q <= 7; q++) if (!sv_geti(masks, q)) return NULL;
	for (int q = 0; q <= 15; q++) if (!sv_geti(maps, q)) return NULL;
	return s;
}
static int num_cmp(sv *a, sv *b, void *ud) { (void)ud; double x = sv_n(a, 0), y = sv_n(b, 0); return x < y ? -1 : x > y; }
sv *lag_active(sv *hw, sv *st)
{
	sv *out = sv_obj();
	for (int i = 0; i < sv_len(hw); i++) {
		sv *e = sv_at(hw, i), *a = sv_arr(), *nums = sv_get(e, "numbers");
		for (int k = 0; k < sv_len(nums); k++) {
			double p = sv_n(sv_at(nums, k), 0);
			sv *x = sv_geti(sv_get(st, "ports"), (long)p);
			if (x && sv_n(sv_get(x, "link"), -1) == 1 && sv_n(sv_get(x, "state"), -1) == 3) sv_push(a, sv_num(p));
		}
		sv_sort(a, num_cmp, NULL);
		sv_set(out, NUMTXT(sv_n(sv_get(e, "id"), 0)), a);
	}
	return out;
}
sv *lag_masks(sv *hw, sv *active)
{
	double members = 0;
	for (int i = 0; i < sv_len(hw); i++) members += sv_n(sv_get(sv_at(hw, i), "mask"), 0);
	double mask[8];
	for (int i = 0; i < 8; i++) mask[i] = 2047 - members;
	for (int i = 0; i < sv_len(hw); i++) {
		sv *e = sv_at(hw, i);
		sv *act = active ? kget(active, NUMTXT(sv_n(sv_get(e, "id"), 0))) : NULL;
		int n = sv_len(act) < 8 ? sv_len(act) : 8;
		for (int nth = 1; nth <= sv_len(act); nth++) {
			double p = sv_n(sv_at(act, nth - 1), 0);
			int buckets = (n > 0 && nth <= n) ? MASK_TABLE[n - 1][nth - 1] : 0;
			for (int k = 0; k < 8; k++) if (buckets & (1 << k)) mask[k] += pow2((int)p);
		}
	}
	sv *out = sv_obj();
	for (int i = 0; i < 8; i++) sv_seti(out, i, sv_num(mask[i]));
	return out;
}
int lag_verify(sv *hw, sv *st, int *ok_masks, const char **why)
{
	double lagof[11]; int has[11] = { 0 };
	double mask[16]; int hm[16] = { 0 };
	for (int i = 0; i < sv_len(hw); i++) {
		sv *e = sv_at(hw, i), *nums = sv_get(e, "numbers");
		for (int k = 0; k < sv_len(nums); k++) { int p = (int)sv_n(sv_at(nums, k), 0); if (p >= 0 && p <= 10) { lagof[p] = sv_n(sv_get(e, "id"), 0); has[p] = 1; } }
		int id = (int)sv_n(sv_get(e, "id"), 0);
		if (id >= 0 && id < 16) { mask[id] = sv_n(sv_get(e, "mask"), 0); hm[id] = 1; }
	}
	*ok_masks = 0; *why = NULL;
	sv *ports = sv_get(st, "ports");
	for (int p = 1; p <= 10; p++) {
		double c = sv_n(sv_get(sv_geti(ports, p), "ctl1"), 0);
		int trunk = bitset(c, 14);
		double id = fmod(floor(c / 256), 16);
		if (has[p]) {
			if (!trunk || id != lagof[p]) { *why = ar_printf("port %d ctl1 %s (want trunk %s)", p, NUMTXT(c), NUMTXT(lagof[p])); return 0; }
		} else if (trunk) { *why = ar_printf("port %d unexpectedly in trunk %s", p, NUMTXT(id)); return 0; }
	}
	sv *maps = sv_get(st, "maps"), *masks = sv_get(st, "masks");
	for (int id = 0; id <= 15; id++) {
		double want = hm[id] ? mask[id] : 0, m = sv_n(sv_geti(maps, id), 0);
		if (fmod(m, 2048) != want) { *why = ar_printf("trunk map %d=%s (want %s)", id, NUMTXT(m), NUMTXT(want)); return 0; }
	}
	sv *want = lag_masks(hw, lag_active(hw, st));
	for (int n = 0; n <= 7; n++) {
		double m = fmod(sv_n(sv_geti(masks, n), 0), 2048), w = sv_n(sv_geti(want, n), 0);
		if (m != w) { *why = ar_printf("trunk mask %d=%s (want %s)", n, NUMTXT(m), NUMTXT(w)); return 1; }
	}
	*ok_masks = 1;
	return 1;
}
sv *bpdu_rsvd_want(sv *base, sv *bpdu)
{
	sv *out = sv_arr();
	for (int p = 1; p <= 10; p++) {
		double v = sv_n(sv_geti(base, p), 0);
		if (sv_truthy(sv_geti(bpdu, p)) && fmod(v, 2) == 0) v += 1;
		sv_push(out, sv_num(v));
	}
	return out;
}
sv *lag_annotate(sv *paths, sv *report)
{
	for (int i = 0; i < sv_len(report); i++) {
		sv *r = sv_at(report, i);
		if (!sv_truthy(sv_get(r, "enabled"))) continue;
		sv *ps = sv_get(r, "ports");
		for (int k = 0; k < sv_len(ps); k++) {
			const char *p = sv_s(sv_at(ps, k));
			sv *l = sv_get(paths, p);
			if (!l) { l = sv_arr(); sv *t = sv_obj(); sv_set(t, "path", sv_str("cpu")); sv_push(l, t); sv_set(paths, p, l); }
			for (int j = 0; j < sv_len(l); j++) { sv *t = sv_at(l, j); sv_set(t, "lag", sv_copy(sv_get(r, "name"))); sv_set(t, "lag_path", sv_copy(sv_get(r, "path"))); }
		}
	}
	return paths;
}

double qos_band(double a, double b)
{
	double r = 0, bit = 1;
	for (int i = 0; i < 16; i++) {
		if (fmod(a, 2) == 1 && fmod(b, 2) == 1) r += bit;
		a = floor(a / 2); b = floor(b / 2); bit *= 2;
	}
	return r;
}
double qos_egress_kbps(double dec, double word)
{
	if (dec == 0 || word == 0) return 0;
	double num = 8000000 * dec;
	return floor(num / (16 * word)) + (fmod(num, 16 * word) != 0 ? 1 : 0);
}
static long long I(sv *c, const char *k) { return (long long)sv_n(sv_get(c, k), 0); }
char *qos_cell_key(sv *c)
{
	const char *k = sv_gets(c, "k");
	if (streq(k, "field")) return ar_printf("field:%lld:%lld:%lld", I(c, "port"), I(c, "reg"), I(c, "mask"));
	if (streq(k, "ieee")) return ar_printf("ieee:%lld:%lld:%lld:%lld", I(c, "port"), I(c, "table"), I(c, "ptr"), I(c, "mask"));
	if (streq(k, "qctrl")) return ar_printf("qctrl:%lld:%lld:%lld", I(c, "port"), I(c, "ptr"), I(c, "mask"));
	return ar_printf("dscp:%lld:%lld:%lld", I(c, "port"), I(c, "ptr"), I(c, "mask"));
}
sv *qos_parse_state(const char *raw, const char **why)
{
	if (!raw || !has_prefix(raw, "XGS_QOS_STATE_1\n") || !has_suffix(raw, "\nEND\n")) { *why = "invalid QoS state"; return NULL; }
	sv *s = sv_obj(), *ports = sv_obj();
	sv_set(s, "ports", ports);
	const char *p = raw, *l; size_t n;
	while (next_line(&p, &l, &n)) {
		const char *line = ar_strndup(l, n);
		sv *v = numarr_from(line);
		size_t kl = 0; while (isupper((unsigned char)line[kl])) kl++;
		const char *kind = kl ? ar_strndup(line, kl) : NULL;
		int nv = sv_len(v);
#define V(i) sv_n(sv_at(v, (i) - 1), 0)
		if (streq(kind, "PORT") && nv == 7) {
			sv *x = sv_get(ports, NUMTXT(V(1)));
			if (!x) { x = sv_obj(); sv_set(x, "ieee", sv_obj()); sv_set(ports, NUMTXT(V(1)), x); }
			sv_set(x, "r4", sv_num(V(2))); sv_set(x, "r7", sv_num(V(3))); sv_set(x, "r8", sv_num(V(4))); sv_set(x, "r9", sv_num(V(5))); sv_set(x, "r10", sv_num(V(6))); sv_set(x, "sched", sv_num(V(7)));
		} else if (streq(kind, "IEEE") && nv == 10) {
			sv *x = sv_get(ports, NUMTXT(V(1)));
			if (!x) { *why = "IEEE before PORT"; return NULL; }
			sv *t = sv_obj();
			for (int i = 0; i <= 7; i++) sv_seti(t, i, sv_num(V(3 + i)));
			sv_set(sv_get(x, "ieee"), NUMTXT(V(2)), t);
		} else if (streq(kind, "DSCP") && nv == 65) {
			sv *x = sv_get(ports, NUMTXT(V(1)));
			if (!x) { *why = "DSCP before PORT"; return NULL; }
			sv *t = sv_obj();
			for (int i = 0; i <= 63; i++) sv_seti(t, i, sv_num(V(2 + i)));
			sv_set(x, "dscp", t);
		} else if (!streq(kind, "XGS_QOS_STATE_1") && !streq(kind, "END") && strcmp(line, "XGS_QOS_STATE_1")) {
			/* kind may be nil (not starting upper-case): nil ~= 'END' is an error */
			*why = ar_printf("invalid QoS state record: %s", line); return NULL;
		}
#undef V
	}
	return s;
}
static int numkey_cmp(const void *a, const void *b, void *ud) { (void)ud; double x = strtod(*(const char *const *)a, NULL), y = strtod(*(const char *const *)b, NULL); return x < y ? -1 : x > y; }
static const char **numkeys(sv *o, int *n)
{
	const char **k = kkeys(o, n);
	ptr_sort((void **)k, *n, numkey_cmp, NULL);
	return k;
}
char *qos_encode_state(sv *s)
{
	sbuf b = { 0 };
	sb_puts(&b, "XGS_QOS_STATE_1\n");
	sv *ports = sv_get(s, "ports");
	int n; const char **k = numkeys(ports, &n);
	for (int i = 0; i < n; i++) {
		sv *x = kget(ports, k[i]);
		sb_printf(&b, "PORT %lld %lld %lld %lld %lld %lld %lld\n", (long long)strtod(k[i], NULL), I(x, "r4"), I(x, "r7"), I(x, "r8"), I(x, "r9"), I(x, "r10"), I(x, "sched"));
		static const int tabs[2] = { 0, 4 };
		for (int t = 0; t < 2; t++) {
			sv *ie = sv_geti(sv_get(x, "ieee"), tabs[t]);
			if (!ie || sv_isnil(ie)) continue;
			sb_printf(&b, "IEEE %lld %d ", (long long)strtod(k[i], NULL), tabs[t]);
			for (int j = 0; j <= 7; j++) sb_printf(&b, "%s%lld", j ? " " : "", (long long)sv_n(sv_geti(ie, j), 0));
			sb_puts(&b, "\n");
		}
		sv *d = sv_get(x, "dscp");
		if (d && !sv_isnil(d)) {
			sb_printf(&b, "DSCP %lld ", (long long)strtod(k[i], NULL));
			for (int j = 0; j <= 63; j++) sb_printf(&b, "%s%lld", j ? " " : "", (long long)sv_n(sv_geti(d, j), 0));
			sb_puts(&b, "\n");
		}
	}
	sb_puts(&b, "END\n");
	return sb_done(&b);
}
sv *qos_cell_value(sv *s, sv *c)
{
	sv *p = s ? kget(sv_get(s, "ports"), NUMTXT(sv_n(sv_get(c, "port"), 0))) : NULL;
	if (!p) return NULL;
	const char *k = sv_gets(c, "k");
	sv *raw = NULL;
	if (streq(k, "field")) {
		int reg = (int)sv_n(sv_get(c, "reg"), -1);
		raw = reg == 4 ? sv_get(p, "r4") : reg == 7 ? sv_get(p, "r7") : reg == 8 ? sv_get(p, "r8") : reg == 9 ? sv_get(p, "r9") : reg == 10 ? sv_get(p, "r10") : NULL;
	} else if (streq(k, "ieee")) {
		sv *t = sv_get(sv_get(p, "ieee"), NUMTXT(sv_n(sv_get(c, "table"), 0)));
		raw = t ? sv_get(t, NUMTXT(sv_n(sv_get(c, "ptr"), 0))) : NULL;
	} else if (streq(k, "qctrl")) raw = sv_n(sv_get(c, "ptr"), -1) == 0 ? sv_get(p, "sched") : NULL;
	else if (streq(k, "dscp")) { sv *d = sv_get(p, "dscp"); raw = d ? sv_get(d, NUMTXT(sv_n(sv_get(c, "ptr"), 0))) : NULL; }
	if (!raw || sv_isnil(raw)) return NULL;
	return sv_num(qos_band(sv_n(raw, 0), sv_n(sv_get(c, "mask"), 0)));
}
sv *qos_merge_dscp(sv *base, sv *extra)
{
	sv *ep = sv_get(extra, "ports"), *bp = sv_get(base, "ports");
	int n; const char **k = kkeys(ep, &n);
	for (int i = 0; i < n; i++) {
		sv *x = kget(ep, k[i]), *b = kget(bp, k[i]);
		if (sv_get(x, "dscp") && b && !sv_get(b, "dscp")) sv_set(b, "dscp", sv_copy(sv_get(x, "dscp")));
	}
	return base;
}
static sv *spec_of(sv *c, int with_value)
{
	sv *o = sv_obj();
	static const char *F[] = { "k", "port", "reg", "table", "ptr", "mask" };
	for (int i = 0; i < 6; i++) if (sv_get(c, F[i])) sv_set(o, F[i], sv_copy(sv_get(c, F[i])));
	(void)with_value;
	return o;
}
sv *qos_target(sv *desired, sv *owned, sv *base)
{
	sv *out = sv_arr(), *seen = sv_obj();
	for (int i = 0; i < sv_len(desired); i++) { sv *c = sv_at(desired, i); const char *k = qos_cell_key(c); if (!sv_has(seen, k)) { sv_set(seen, k, sv_bool(1)); sv_push(out, c); } }
	for (int i = 0; i < sv_len(owned); i++) {
		sv *c = sv_at(owned, i);
		const char *k = qos_cell_key(c);
		if (sv_has(seen, k)) continue;
		sv_set(seen, k, sv_bool(1));
		sv *v = qos_cell_value(base, c);
		if (!v) swd_fail("QoS: no baseline for %s", k);
		sv *o = spec_of(c, 0);
		sv_set(o, "value", v); sv_set(o, "item", sv_str("restore"));
		sv_push(out, o);
	}
	return out;
}
struct rank_ctx { sv *target; };
static int qrank(sv *c, sv *target)
{
	const char *k = sv_gets(c, "k");
	double reg = sv_n(sv_get(c, "reg"), -1);
	if (streq(k, "field") && reg == 9)
		for (int i = 0; i < sv_len(target); i++) {
			sv *o = sv_at(target, i);
			if (val_is(sv_get(o, "k"), "field") && sv_n(sv_get(o, "reg"), -1) == 10 && sv_n(sv_get(o, "port"), -1) == sv_n(sv_get(c, "port"), -2))
				return qos_band(sv_n(sv_get(o, "value"), 0), 0x3fff) == 0 ? 2 : 0;
		}
	if (streq(k, "field") && reg == 10) return 1;
	return 0;
}
static int diff_cmp(sv *a, sv *b, void *ud)
{
	struct rank_ctx *x = ud;
	double pa = sv_n(sv_get(a, "port"), 0), pb = sv_n(sv_get(b, "port"), 0);
	if (pa != pb) return pa < pb ? -1 : 1;
	int ra = qrank(a, x->target), rb = qrank(b, x->target);
	if (ra != rb) return ra < rb ? -1 : 1;
	return strcmp(qos_cell_key(a), qos_cell_key(b));
}
sv *qos_diff(sv *target, sv *cur)
{
	sv *d = sv_arr();
	for (int i = 0; i < sv_len(target); i++) {
		sv *c = sv_at(target, i), *v = qos_cell_value(cur, c);
		if (!v) swd_fail("QoS: cell %s missing from readback", qos_cell_key(c));
		if (v->u.n != sv_n(sv_get(c, "value"), NAN)) sv_push(d, c);
	}
	struct rank_ctx x = { target };
	sv_sort(d, diff_cmp, &x);
	return d;
}
int qos_verify(sv *target, sv *cur, const char **why)
{
	for (int i = 0; i < sv_len(target); i++) {
		sv *c = sv_at(target, i), *v = qos_cell_value(cur, c);
		if (!v || v->u.n != sv_n(sv_get(c, "value"), NAN)) {
			*why = ar_printf("%s = %s, want %s", qos_cell_key(c), v ? NUMTXT(v->u.n) : "nil", tostr(sv_get(c, "value")));
			return 0;
		}
	}
	*why = NULL;
	return 1;
}
char *qos_plan_text(sv *cells)
{
	sbuf b = { 0 };
	sb_puts(&b, "XGS_QOS_PLAN_1\n");
	for (int i = 0; i < sv_len(cells); i++) {
		sv *c = sv_at(cells, i);
		const char *k = sv_gets(c, "k");
		if (streq(k, "field")) sb_printf(&b, "FIELD %lld %lld %lld %lld\n", I(c, "port"), I(c, "reg"), I(c, "mask"), I(c, "value"));
		else if (streq(k, "ieee")) sb_printf(&b, "IEEE %lld %lld %lld %lld %lld\n", I(c, "port"), I(c, "table"), I(c, "ptr"), I(c, "mask"), I(c, "value"));
		else if (streq(k, "qctrl")) sb_printf(&b, "QCTRL %lld %lld %lld %lld\n", I(c, "port"), I(c, "ptr"), I(c, "mask"), I(c, "value"));
		else sb_printf(&b, "DSCP %lld %lld %lld %lld\n", I(c, "port"), I(c, "ptr"), I(c, "mask"), I(c, "value"));
	}
	sb_puts(&b, "END\n");
	return sb_done(&b);
}
static int key_cmp(sv *a, sv *b, void *ud) { (void)ud; return strcmp(qos_cell_key(a), qos_cell_key(b)); }
sv *qos_specs(sv *cells)
{
	sv *out = sv_arr(), *seen = sv_obj();
	for (int i = 0; i < sv_len(cells); i++) {
		sv *c = sv_at(cells, i);
		const char *k = qos_cell_key(c);
		if (!sv_has(seen, k)) { sv_set(seen, k, sv_bool(1)); sv_push(out, spec_of(c, 0)); }
	}
	sv_sort(out, key_cmp, NULL);
	return out;
}
int qos_touches_snapshot(sv *cells)
{
	for (int i = 0; i < sv_len(cells); i++) {
		sv *c = sv_at(cells, i);
		double r = sv_n(sv_get(c, "reg"), -1);
		if (val_is(sv_get(c, "k"), "field") && (r == 4 || r == 7 || r == 8)) return 1;
	}
	return 0;
}
sv *qos_decode(sv *s, double chip)
{
	sv *p = s ? kget(sv_get(s, "ports"), NUMTXT(chip)) : NULL;
	if (!p) return NULL;
	static const char *TRUST_NAME[4] = { "none", "pcp", "dscp", "both" };
	static const char *MODE_NAME[4] = { "frame", "l1", "l2", "l3" };
	double r4 = sv_n(sv_get(p, "r4"), 0), r7 = sv_n(sv_get(p, "r7"), 0), r9 = sv_n(sv_get(p, "r9"), 0), r10 = sv_n(sv_get(p, "r10"), 0), sched = sv_n(sv_get(p, "sched"), 0);
	sv *r = sv_obj();
	int ti = (int)floor(qos_band(r4, 0x30) / 16);
	if (ti >= 0 && ti < 4) sv_set(r, "trust", sv_str(TRUST_NAME[ti]));
	sv_set(r, "prefer", sv_str(qos_band(r4, 0x40) != 0 ? "pcp" : "dscp"));
	sv_set(r, "default", sv_num(floor(r7 / 8192)));
	sv_set(r, "default_queue", sv_copy(sv_get(p, "r8")));
	sv_set(r, "sched", sched == 0 ? sv_str("wrr") : sched == 7 ? sv_str("strict") : sv_strf("strict%s", NUMTXT(sched)));
	int mode = (int)floor(r10 / 16384);
	sv_set(r, "egress_kbps", sv_num(qos_egress_kbps(r9, qos_band(r10, 0x3fff))));
	if (mode >= 0 && mode < 4) sv_set(r, "egress_mode", sv_str(MODE_NAME[mode]));
	sv *ie = sv_geti(sv_get(p, "ieee"), 0);
	if (ie && !sv_isnil(ie)) {
		sv *q = sv_arr();
		for (int i = 0; i <= 7; i++) sv_push(q, sv_num(floor(qos_band(sv_n(sv_geti(ie, i), 0), 0x70) / 16)));
		sv_set(r, "pcp_queue", q);
	}
	return r;
}
