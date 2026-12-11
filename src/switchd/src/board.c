#include "board.h"
#include "common.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <math.h>
#include <dirent.h>
#include <sys/stat.h>
#ifdef __linux__
#include <sys/klog.h>
#endif

const board *BD;
static arena *bd_arena;
static const char *dir_override;

const char *bd_dir(void)
{
	return dir_override ? dir_override : "/usr/share/platform/boards";
}
void bd_set_dir(const char *d) { dir_override = d; }

static int isint(sv *v, double lo, double hi) { return sv_isint(v) && v->u.n >= lo && v->u.n <= hi; }
static int alnum_us_dash(const char *s) { if (!*s) return 0; for (; *s; s++) if (!isalnum((unsigned char)*s) && *s != '_' && *s != '-') return 0; return 1; }
static int all_alnum(const char *s) { if (!*s) return 0; for (; *s; s++) if (!isalnum((unsigned char)*s)) return 0; return 1; }
static int led_name(const char *s) { if (!*s) return 0; for (; *s; s++) if (!isalnum((unsigned char)*s) && *s != '_' && *s != ':' && *s != '-') return 0; return 1; }
/* ^%a*%d+$ */
static int alpha_digits(const char *s)
{
	while (isalpha((unsigned char)*s)) s++;
	if (!isdigit((unsigned char)*s)) return 0;
	while (isdigit((unsigned char)*s)) s++;
	return *s == 0;
}

static const char *bad(const char *m) { return ar_printf("board-table-invalid: %s", m); }

static const char *validate_sensors(sv *s)
{
	if (!sv_is(s, SV_OBJ)) return "not a table";
#define ID(v) (sv_s(v) && isalpha((unsigned char)sv_s(v)[0]) && strlen(sv_s(v)) <= 32 && ({ int ok_ = 1; for (const char *c_ = sv_s(v); *c_; c_++) if (!isalnum((unsigned char)*c_) && *c_ != '_') ok_ = 0; ok_; }))
#define TEXT(v) (sv_s(v) && strlen(sv_s(v)) <= 64 && ({ int ok_ = 1; for (const char *c_ = sv_s(v); *c_; c_++) if ((unsigned char)*c_ < 32 || *c_ == 127 || *c_ == '"' || *c_ == '\'' || *c_ == '\\') ok_ = 0; ok_; }))
	sv *ids = sv_obj();
	sv *temps = sv_get(s, "temps");
	for (int i = 0; i < sv_len(temps); i++) {
		sv *t = sv_at(temps, i);
		if (!sv_is(t, SV_OBJ) || !ID(sv_get(t, "id")) || sv_has(ids, sv_gets(t, "id")) || !TEXT(sv_get(t, "label")))
			return ar_printf("temps %d", i + 1);
		sv_set(ids, sv_gets(t, "id"), sv_bool(1));
	}
	/* optional overrides; the controller and its channels are discovered at run time */
	sv *fids = sv_obj();
	sv *fans = sv_get(s, "fans");
	for (int i = 0; i < sv_len(fans); i++) {
		sv *f = sv_at(fans, i);
		const char *pw = sv_gets(f, "pwm");
		if (!sv_is(f, SV_OBJ) || !ID(sv_get(f, "id")) || sv_has(fids, sv_gets(f, "id")) || !TEXT(sv_get(f, "label"))
		    || (sv_has(f, "pwm") && (!pw || strncmp(pw, "pwm", 3) || !pw[3] || strspn(pw + 3, "0123456789") != strlen(pw + 3)))
		    || (sv_has(f, "min_pwm") && !isint(sv_get(f, "min_pwm"), 0, 255)) || (sv_has(f, "max_temp") && !isint(sv_get(f, "max_temp"), 40, 127)))
			return ar_printf("fans %d", i + 1);
		sv_set(fids, sv_gets(f, "id"), sv_bool(1));
	}
	sv *npu = sv_get(s, "npu");
	if (!sv_isnil(npu)) {
		sv *z = sv_get(npu, "zones");
		if (!sv_is(npu, SV_OBJ) || !sv_istable(z) || sv_len(z) == 0 || (sv_has(npu, "label") && !TEXT(sv_get(npu, "label")))) return "npu";
		for (int i = 0; i < sv_len(z); i++) {
			const char *zz = sv_s(sv_at(z, i));
			if (!zz || !*zz) return "npu zone";
			for (const char *c = zz; *c; c++) if (!isalnum((unsigned char)*c) && *c != '_' && *c != '-' && *c != '.') return "npu zone";
		}
	}
	sv *phy = sv_get(s, "phy");
	for (int i = 0; i < sv_len(phy); i++) {
		sv *p = sv_at(phy, i);
		const char *l = sv_gets(p, "label");
		if (!sv_is(p, SV_OBJ) || !ID(sv_get(p, "id")) || sv_has(ids, sv_gets(p, "id")) || !l || !all_alnum(l) || strlen(l) > 8 || !TEXT(sv_get(p, "title"))
		    || (sv_has(p, "smi_port") && !isint(sv_get(p, "smi_port"), 0, 31)))
			return ar_printf("phy %d", i + 1);
		sv_set(ids, sv_gets(p, "id"), sv_bool(1));
	}
#undef ID
#undef TEXT
	return NULL;
}

const char *bd_validate(sv *b)
{
	if (!sv_is(b, SV_OBJ)) return bad("not a table");
	const char *model = sv_gets(b, "model");
	if (!model || !alnum_us_dash(model) || !strcmp(model, "unknown")) return bad("model");
	const char *pre = sv_gets(b, "name_prefix");
	if (!pre || !isalpha((unsigned char)pre[0]) || !all_alnum(pre)) return bad("name_prefix");
	sv *ports = sv_get(b, "ports");
	if (!sv_is(ports, SV_ARR) || sv_len(ports) == 0) return bad("ports");
	sv *names = sv_obj(), *chip = sv_obj(), *dpdk = sv_obj(), *poe = sv_obj(), *ledphy = sv_obj();
	int has_asic = 0;
	size_t pl = strlen(pre);
	for (int i = 0; i < sv_len(ports); i++) {
		sv *p = sv_at(ports, i);
		const char *n = sv_gets(p, "name");
		if (!sv_is(p, SV_OBJ) || !n) return bad(ar_printf("port %d", i + 1));
		if (strlen(n) > 15 || strncmp(n, pre, pl) || !alpha_digits(n + pl)) return bad(ar_printf("port name %s", n));
		if (sv_has(names, n)) return bad(ar_printf("duplicate port %s", n));
		sv_set(names, n, sv_bool(1));
		const char *kind = sv_gets(p, "kind");
		if (kind && !strcmp(kind, "asic")) {
			has_asic = 1;
			sv *a = sv_get(p, "asic");
			if (!isint(a, 1, 63) || sv_has(chip, sv_num_text(a->u.n))) return bad(ar_printf("asic port number of %s", n));
			sv_set(chip, sv_num_text(a->u.n), sv_str(n));
			if (sv_has(p, "dpdk")) return bad(ar_printf("asic port %s has dpdk", n));
		} else if (kind && !strcmp(kind, "npu")) {
			sv *d = sv_get(p, "dpdk");
			if (!isint(d, 0, 63) || sv_has(dpdk, sv_num_text(d->u.n))) return bad(ar_printf("dpdk port number of %s", n));
			sv_set(dpdk, sv_num_text(d->u.n), sv_str(n));
			if (sv_has(p, "asic")) return bad(ar_printf("npu port %s has asic", n));
		} else return bad(ar_printf("kind of %s", n));
		if (sv_has(p, "lif") && !isint(sv_get(p, "lif"), 0, 126)) return bad(ar_printf("lif of %s", n));
		if (sv_has(p, "max_mbps") && !isint(sv_get(p, "max_mbps"), 10, 400000)) return bad(ar_printf("max_mbps of %s", n));
		const char *media = sv_gets(p, "media");
		if (sv_has(p, "media") && (!media || (strcmp(media, "rj45") && strcmp(media, "sfp") && strcmp(media, "sfp+")))) return bad(ar_printf("media of %s", n));
		sv *pp = sv_get(p, "poe");
		if (!sv_isnil(pp)) {
			const char *l = sv_gets(pp, "label");
			if (!l || !all_alnum(l) || strlen(l) > 8 || sv_has(poe, l)) return bad(ar_printf("poe label of %s", n));
			sv_set(poe, l, sv_str(n));
		}
		sv *L = sv_get(p, "led");
		if (!sv_isnil(L)) {
			sv *ph = sv_get(L, "phy");
			if (!sv_is(L, SV_OBJ) || !isint(ph, 0, 31) || sv_has(ledphy, sv_num_text(ph->u.n))) return bad(ar_printf("led phy of %s", n));
			sv_set(ledphy, sv_num_text(ph->u.n), sv_str(n));
			const char *c = sv_gets(L, "chip");
			if (c && !strcmp(c, "88e6193x")) {
				if (strcmp(kind, "asic") || !isint(sv_get(L, "default"), 0, 255)) return bad(ar_printf("led of %s", n));
			} else if (c && !strcmp(c, "aqr412c")) {
				if (!isint(sv_get(L, "mdio"), 0, 31)) return bad(ar_printf("led mdio of %s", n));
			} else if (c && !strcmp(c, "npu-gpio")) {
				if (strcmp(kind, "npu") || !media || (strcmp(media, "sfp") && strcmp(media, "sfp+"))) return bad(ar_printf("led of %s", n));
			} else return bad(ar_printf("led chip of %s", n));
		}
	}
	sv *a = sv_get(b, "asic");
	if (has_asic) {
		if (!sv_is(a, SV_OBJ) || !sv_gets(a, "chip") || !isint(sv_get(a, "cpu_port"), 0, 63) || !isint(sv_get(a, "ports"), 1, 63) || !isint(sv_get(a, "uplink_dpdk"), 0, 63))
			return bad("asic");
		const char *u = sv_num_text(sv_get(a, "uplink_dpdk")->u.n);
		if (sv_has(dpdk, u)) return bad(ar_printf("asic uplink dpdk collides with %s", sv_gets(dpdk, u)));
		int ks; const char **k = sv_sorted_keys(chip, &ks);
		for (int i = 0; i < ks; i++) {
			double n = atof(k[i]);
			if (n > sv_get(a, "ports")->u.n || n == sv_get(a, "cpu_port")->u.n) return bad(ar_printf("asic port %s outside chip", k[i]));
		}
	} else if (!sv_isnil(a)) return bad("asic without asic ports");
	/* OpenWrt sysinfo names: ^[a-z0-9][a-z0-9_,%-]*$ and ^[%w][%w ._/%-]*$, at most 63 bytes */
	if (sv_has(b, "board_name")) {
		const char *s = sv_gets(b, "board_name");
		int ok = s && strlen(s) <= 63 && (islower((unsigned char)s[0]) || isdigit((unsigned char)s[0]));
		for (const char *c = s; ok && *c; c++) ok = islower((unsigned char)*c) || isdigit((unsigned char)*c) || strchr("_,-", *c);
		if (!ok) return bad("board_name");
	}
	if (sv_has(b, "model_name")) {
		const char *s = sv_gets(b, "model_name");
		int ok = s && strlen(s) <= 63 && isalnum((unsigned char)s[0]);
		for (const char *c = s; ok && *c; c++) ok = isalnum((unsigned char)*c) || strchr(" ._/-", *c);
		if (!ok) return bad("model_name");
	}
	sv *m = sv_get(b, "match");
	if (!sv_istable(m)) return bad("match");
	if (sv_has(m, "partno") && !sv_istable(sv_get(m, "partno"))) return bad("match.partno");
	if (sv_has(m, "dmi") && !sv_istable(sv_get(m, "dmi"))) return bad("match.dmi");
	sv *rss = sv_get(b, "rss");
	if (!sv_isnil(rss) && (!sv_istable(rss) || (sv_has(rss, "default_mask") && !isint(sv_get(rss, "default_mask"), 0, 2147483648.0)))) return bad("rss");
	sv *df = sv_get(b, "defaults");
	if (!sv_isnil(df)) {
		if (!sv_istable(df)) return bad("defaults");
		/* default ports (wan, lan...) must be front-panel ports */
		for (int i = 0; i < sv_nkeys(df); i++) {
			sv *v = sv_val(df, i);
			if (!sv_s(v) || !sv_has(names, sv_s(v))) return bad("defaults");
		}
	}
	if (sv_has(b, "sensors")) { const char *w = validate_sensors(sv_get(b, "sensors")); if (w) return bad(ar_printf("sensors: %s", w)); }
	sv *sl = sv_get(b, "status_led");
	if (!sv_isnil(sl) && (!sv_istable(sl) || !sv_gets(sl, "green") || !led_name(sv_gets(sl, "green")) || !sv_gets(sl, "red") || !led_name(sv_gets(sl, "red"))))
		return bad("status_led");
	return NULL;
}

char *bd_range(const char **names, int n, const char *style, const char *prefix)
{
	if (!prefix) prefix = "Port";
	size_t pl = strlen(prefix);
	const char *order[BD_MAXP]; int no = 0;
	long g[BD_MAXP][BD_MAXP]; int gn[BD_MAXP] = { 0 };
	for (int i = 0; i < n; i++) {
		const char *s = names[i] + (strlen(names[i]) >= pl ? pl : strlen(names[i]));
		const char *d = s;
		while (isalpha((unsigned char)*d)) d++;
		if (!isdigit((unsigned char)*d) || strspn(d, "0123456789") != strlen(d)) continue;
		char *l = ar_strndup(s, (size_t)(d - s));
		int gi = -1;
		for (int j = 0; j < no; j++) if (!strcmp(order[j], l)) gi = j;
		if (gi < 0) { gi = no; order[no++] = l; }
		g[gi][gn[gi]++] = atol(d);
	}
	int dots = !strcmp(style, "dots");
	sbuf all = { 0 };
	for (int gi = 0; gi < no; gi++) {
		sort_ints(g[gi], gn[gi]);
		sbuf part = { 0 };
		int i = 0, first = 1;
		while (i < gn[gi]) {
			int j = i;
			while (j < gn[gi] - 1 && g[gi][j + 1] == g[gi][j] + 1) j++;
			long a = g[gi][i], b = g[gi][j];
			const char *l = order[gi];
#define SEP() do { if (!first) sb_puts(&part, dots ? "/" : ", "); first = 0; } while (0)
			if (dots) {
				if (b - a >= 2) { SEP(); sb_printf(&part, "%s%s%ld..%s%s%ld", prefix, l, a, prefix, l, b); }
				else for (long x = a; x <= b; x++) { SEP(); sb_printf(&part, "%s%s%ld", prefix, l, x); }
			} else {
				SEP();
				if (b - a >= 2) sb_printf(&part, "%s%s%ld-%ld", prefix, l, a, b);
				else if (b > a) sb_printf(&part, "%s%s%ld/%s%ld", prefix, l, a, l, b);
				else sb_printf(&part, "%s%s%ld", prefix, l, a);
			}
#undef SEP
			i = j + 1;
		}
		if (gi) sb_puts(&all, dots ? "/" : ", ");
		sb_puts(&all, sb_done(&part));
	}
	return sb_done(&all);
}

static board *empty(const char *model, const char *reason)
{
	board *D = ar_alloc(sizeof *D);
	D->model = model ? model : "unknown";
	D->reason = reason;
	D->dpdk_max = -1;
	D->cpu_port = D->uplink_dpdk = -1;
	D->ranges.asic = D->ranges.npu = D->ranges.front = D->ranges.front_dots = "";
	D->base_class = "";
	D->defaults = sv_obj();
	return D;
}

static board *derive(sv *b)
{
	board *D = empty(sv_gets(b, "model"), NULL);
	D->known = 1;
	D->description = sv_gets(b, "description");
	D->prefix = sv_gets(b, "name_prefix");
	D->raw = b;
	D->defaults = sv_istable(sv_get(b, "defaults")) ? sv_get(b, "defaults") : sv_obj();
	D->sensors = sv_get(b, "sensors");
	D->status_led = sv_get(b, "status_led");
	D->board_name = sv_gets(b, "board_name");
	D->model_name = sv_gets(b, "model_name");
	char letters[64] = { 0 };
	size_t pl = strlen(D->prefix);
	sv *ports = sv_get(b, "ports");
	const char *front[BD_MAXP];
	for (int i = 0; i < sv_len(ports) && i < BD_MAXP; i++) {
		sv *p = sv_at(ports, i);
		bd_port *P = &D->ports[D->nports++];
		P->raw = p;
		P->name = sv_gets(p, "name");
		front[i] = P->name;
		P->kind = !strcmp(sv_gets(p, "kind"), "npu") ? BD_NPU : BD_ASIC;
		P->asic = P->kind == BD_ASIC ? (int)sv_n(sv_get(p, "asic"), 0) : 0;
		P->dpdk = P->kind == BD_NPU ? (int)sv_n(sv_get(p, "dpdk"), 0) : -1;
		P->max_mbps = (int)sv_n(sv_get(p, "max_mbps"), 0);
		for (const char *c = P->name + pl; *c; c++)
			if (isalpha((unsigned char)*c) && !strchr(letters, *c)) letters[strlen(letters)] = *c;
		if (P->kind == BD_NPU) D->npu_list[D->nnpu++] = P->name;
		else D->asic_name[P->asic] = P->name;
		sv *pp = sv_get(p, "poe");
		if (!sv_isnil(pp)) { P->poe_label = sv_gets(pp, "label"); D->poe_list[D->npoe++] = P->name; }
		sv *L = sv_get(p, "led");
		if (!sv_isnil(L)) {
			P->has_led = 1;
			P->led_phy = (int)sv_n(sv_get(L, "phy"), 0);
			P->led_chip = sv_gets(L, "chip");
			P->led_default = (int)sv_n(sv_get(L, "default"), -1);
			P->led_mdio = (int)sv_n(sv_get(L, "mdio"), -1);
			D->led_list[D->nled++] = P->name;
		}
	}
	for (int c = 0; c < BD_MAXP; c++) if (D->asic_name[c]) D->asic_list[D->nasic++] = D->asic_name[c];
	/* base_class: digits followed by the sorted letters */
	size_t ln = strlen(letters);
	for (size_t i = 0; i < ln; i++) for (size_t j = i + 1; j < ln; j++) if (letters[j] < letters[i]) { char t = letters[i]; letters[i] = letters[j]; letters[j] = t; }
	D->base_class = ar_printf("0123456789%s", letters);
	int dp[BD_MAXP] = { 0 }, any = 0;
	for (int i = 0; i < D->nports; i++) if (D->ports[i].kind == BD_NPU) { dp[D->ports[i].dpdk] = 1; any = 1; }
	sv *a = sv_get(b, "asic");
	if (D->nasic > 0) {
		D->cpu_port = (int)sv_n(sv_get(a, "cpu_port"), 0);
		D->uplink_dpdk = (int)sv_n(sv_get(a, "uplink_dpdk"), 0);
		dp[D->uplink_dpdk] = 1; any = 1;
		D->asic_chip = sv_gets(a, "chip");
	}
	for (int d = 0; d < BD_MAXP; d++) if (dp[d]) {
		if (d > D->dpdk_max) D->dpdk_max = d;
		D->rss_max_mask += ldexp(1, d);
	}
	D->npu_present = any;
	sv *rss = sv_get(b, "rss");
	D->rss_default_mask = sv_has(rss, "default_mask") ? sv_n(sv_get(rss, "default_mask"), 0) : D->rss_max_mask;
	/* 88E6193X, CPU port 0, ports 1..10; bd_validate keeps the board ports within them, the others stay disabled */
	D->asic_driver = D->nasic > 0 && !strcmp(sv_gets(a, "chip"), "88E6193X") && D->cpu_port == 0 && sv_n(sv_get(a, "ports"), 0) == 10;
	if (D->nasic > 0 && !D->asic_driver) D->asic_reason = ar_printf("asic-driver-unsupported: %s ports %d", sv_gets(a, "chip"), D->nasic);
	D->ranges.asic = bd_range(D->asic_list, D->nasic, "dash", D->prefix);
	D->ranges.npu = bd_range(D->npu_list, D->nnpu, "dash", D->prefix);
	D->ranges.front = bd_range(front, D->nports, "dash", D->prefix);
	D->ranges.front_dots = bd_range(front, D->nports, "dots", D->prefix);
	return D;
}

const board *bd_from_table(sv *t, const char *method)
{
	const char *why = bd_validate(t);
	board *D = why ? empty(sv_gets(t, "model"), why) : derive(t);
	D->method = method;
	return D;
}

/* <model>.json → validated table, or NULL and *why (board.lua M.load) */
static sv *load_table(const char *model, const char **why)
{
	if (!alnum_us_dash(model)) { *why = ar_printf("board-model-invalid: %s", model); return NULL; }
	char *path = ar_printf("%s/%s.json", bd_dir(), model);
	size_t n;
	char *s = read_file(path, 1048576, &n);
	if (!s) { *why = ar_printf("board-table-missing: %s", path); return NULL; }
	char err[128];
	sv *t = sv_parse(s, n, err, sizeof err);
	if (!t) { *why = ar_printf("board-table-syntax: %s", err); return NULL; }
	*why = bd_validate(t);
	if (!*why && strcmp(sv_gets(t, "model"), model)) *why = ar_printf("board-table-invalid: model %s in %s.json", sv_gets(t, "model"), model);
	return *why ? NULL : t;
}

static const board *from_model(const char *model, const char *method)
{
	arena *old = arena_use(bd_arena);
	board *D;
	const char *why = NULL;
	sv *t = strcmp(model, "unknown") ? load_table(model, &why) : NULL;
	if (!strcmp(model, "unknown")) D = empty("unknown", "board-forced-unknown");
	else D = t ? derive(t) : empty(model, why);
	D->method = method;
	arena_use(old);
	return D;
}

const board *bd_use(const char *model)
{
	if (!bd_arena) bd_arena = arena_new();
	BD = from_model(model, "use");
	return BD;
}
void bd_reset(void) { BD = NULL; }

bd_paths_t BD_PATHS = { "/sys/class/dmi/id/", "/sys/firmware/dmi/tables/DMI", "/opt/sophos/bin/xgs-platform",
	"/var/run/board", "/tmp/sysinfo" };
int bd_no_npu;

/* Board match patterns use a subset of Lua patterns: ^ anchor, %x literal escapes, [a-z] sets, $ end. */
static int lua_match_simple(const char *s, const char *pat)
{
	int anchored = *pat == '^';
	if (anchored) pat++;
	for (const char *start = s; *start || start == s; start++) {
		const char *a = start, *p = pat;
		int ok = 1;
		while (*p) {
			if (*p == '$' && !p[1]) { if (*a) ok = 0; p++; break; }
			char lit;
			if (*p == '%') { lit = p[1]; p += 2; if (*a != lit) { ok = 0; break; } a++; continue; }
			if (*p == '[') {
				const char *q = p + 1; int in = 0;
				while (*q && *q != ']') {
					if (q[1] == '-' && q[2] && q[2] != ']') { if (*a >= q[0] && *a <= q[2]) in = 1; q += 3; }
					else { if (*a == *q) in = 1; q++; }
				}
				if (!*a || !in) { ok = 0; break; }
				a++; p = *q ? q + 1 : q; continue;
			}
			if (*a != *p) { ok = 0; break; }
			a++; p++;
		}
		if (ok) return 1;
		if (anchored || !*start) break;
	}
	return 0;
}
static int lspace(char c) { return c == ' ' || (c >= '\t' && c <= '\r'); }
/* trim; NULL stays NULL, "" stays "" */
static char *trim_n(const char *s, size_t n)
{
	if (!s) return NULL;
	const char *e = s + n;
	while (s < e && lspace(*s)) s++;
	while (e > s && lspace(e[-1])) e--;
	return ar_strndup(s, (size_t)(e - s));
}

/* Raw SMBIOS table to the sysfs key names: type, length, handle(2), formatted area, string set
 * ending in an empty string; string numbers start at 1. */
sv *bd_parse_smbios(const char *blob, size_t n)
{
	static const struct { unsigned typ, off; const char *key; } F[] = {
		{ 0, 5, "bios_version" }, { 1, 4, "sys_vendor" }, { 1, 5, "product_name" }, { 1, 6, "product_version" },
		{ 2, 4, "board_vendor" }, { 2, 5, "board_name" }, { 2, 7, "board_serial" } };
	sv *f = sv_obj();
	if (!blob) return f;
	const unsigned char *b = (const unsigned char *)blob;
	size_t pos = 1;
	while (pos + 3 <= n) {
		unsigned typ = b[pos - 1], len = b[pos];
		if (len < 4 || pos + len - 1 > n) break;
		const char *strs[256]; size_t sl[256]; unsigned ns = 0;
		size_t q = pos + len;
		while (q <= n) {
			const unsigned char *z = memchr(b + q - 1, 0, n - q + 1);
			if (!z) { q = n + 1; break; }
			size_t zi = (size_t)(z - b) + 1;
			if (zi == q) { q++; if (ns == 0 && q <= n && b[q - 1] == 0) q++; break; }   /* an empty string set is two NULs */
			if (ns < 256) { strs[ns] = blob + q - 1; sl[ns] = zi - q; }
			ns++;
			q = zi + 1;
		}
		for (size_t k = 0; k < sizeof F / sizeof *F; k++) {
			if (F[k].typ != typ) continue;
			unsigned i = len > F[k].off ? b[pos + F[k].off - 1] : 0;
			char *v = i > 0 && i <= ns && i <= 256 ? trim_n(strs[i - 1], sl[i - 1]) : NULL;
			if (v && *v && !sv_has(f, F[k].key)) sv_set(f, F[k].key, sv_str(v));
		}
		if (typ == 127) break;
		pos = q;
	}
	return f;
}

/* xgs-platform is the vendor's only reader of the NPU-provided platform blob; no library exists */
static char *run(const char *cmd)
{
	FILE *p = popen(ar_printf("%s 2>/dev/null", cmd), "r");
	if (!p) return NULL;
	sbuf b = { 0 }; char t[512]; size_t n;
	while ((n = fread(t, 1, sizeof t, p)) > 0) sb_add(&b, t, n);
	pclose(p);
	return b.p ? b.p : ar_strdup("");
}
/* first kernel log line containing pat (what dmesg | grep -m1 gave) */
static char *klog_line(const char *pat)
{
#ifdef __linux__
	int sz = klogctl(10, NULL, 0);   /* SYSLOG_ACTION_SIZE_BUFFER */
	if (sz <= 0) return NULL;
	char *buf = ar_alloc((size_t)sz + 1);
	int n = klogctl(3, buf, sz);     /* SYSLOG_ACTION_READ_ALL */
	if (n <= 0) return NULL;
	buf[n] = 0;
	char *hit = strstr(buf, pat);
	if (!hit) return NULL;
	char *s = hit, *e = strchr(hit, '\n');
	while (s > buf && s[-1] != '\n') s--;
	return ar_strndup(s, e ? (size_t)(e - s) : strlen(s));
#else
	(void)pat;
	return NULL;
#endif
}
/* first prefix followed by [%w%-]+; the capture also takes the last keep chars of the prefix */
static const char *match_word(const char *s, const char *prefix, size_t keep)
{
	size_t pl = strlen(prefix);
	for (const char *h = s ? strstr(s, prefix) : NULL; h; h = strstr(h + 1, prefix)) {
		const char *v = h + pl;
		size_t k = 0;
		while (isalnum((unsigned char)v[k]) || v[k] == '-') k++;
		if (k) return ar_strndup(v - keep, k + keep);
	}
	return NULL;
}

sv *bd_facts(void)
{
	static const char *keys[] = { "sys_vendor", "product_name", "product_version", "board_name", "board_vendor", "bios_version" };
	sv *f = sv_obj();
	for (size_t i = 0; i < sizeof keys / sizeof *keys; i++) {
		size_t n;
		char *raw = read_file(ar_printf("%s%s", BD_PATHS.dmi, keys[i]), 65536, &n);
		char *v = raw ? trim_n(raw, n) : NULL;
		if (v && *v) sv_set(f, keys[i], sv_str(v));
	}
	/* this kernel has no DMI sysfs: the raw SMBIOS table fills the keys sysfs did not give */
	size_t n;
	char *raw = read_file(BD_PATHS.dmi_raw, 65536, &n);
	sv *sm = bd_parse_smbios(raw, raw ? n : 0);
	for (int i = 0; i < sv_nkeys(sm); i++) if (!sv_has(f, sv_key(sm, i))) sv_set(f, sv_key(sm, i), sv_val(sm, i));
	if (bd_no_npu) return f;
	const char *part = match_word(run(ar_printf("%s npu0.assembly.partno", BD_PATHS.platform)), "npu0.assembly.partno=", 0);
	/* usfp_firewall logs "Detected platform XGS_DT2, Assembly AMDA0201-0003, ..." */
	if (!part) part = match_word(klog_line("Detected platform"), "Assembly AMDA", 4);
	if (part) sv_set(f, "partno", sv_str(part));
	return f;
}

static int match_all(sv *spec, sv *facts)
{
	for (int k = 0; k < sv_nkeys(spec); k++) {
		const char *fv = sv_gets(facts, sv_key(spec, k)), *pat = sv_s(sv_val(spec, k));
		if (!fv || !pat || !lua_match_simple(fv, pat)) return 0;
	}
	return sv_nkeys(spec) > 0;
}
static const char *tostr(sv *v) { return sv_s(v) ? sv_s(v) : "nil"; }

/* boards: {model=table}. Returns the model and *how = method, or NULL and *how = reason. */
const char *bd_detect(sv *facts, sv *boards, const char **how)
{
	const char *part = sv_gets(facts, "partno");
	int nk; const char **models = sv_sorted_keys(boards, &nk);
	const char **hit = ar_alloc(sizeof(char *) * (size_t)(nk + 1));
	int nh = 0;
	for (int i = 0; i < nk; i++) {
		sv *m = sv_get(sv_get(boards, models[i]), "match");
		int ok = 0;
		if (part) {
			sv *pp = sv_get(m, "partno");
			for (int j = 0; j < sv_len(pp) && !ok; j++) if (sv_s(sv_at(pp, j)) && lua_match_simple(part, sv_s(sv_at(pp, j)))) ok = 1;
		} else {
			sv *dl = sv_get(m, "dmi");
			for (int j = 0; j < sv_len(dl) && !ok; j++) ok = match_all(sv_at(dl, j), facts);
		}
		if (ok) hit[nh++] = models[i];
	}
	const char *id = part ? ar_printf("partno %s", part)
	                      : ar_printf("dmi %s/%s bios %s", tostr(sv_get(facts, "product_name")), tostr(sv_get(facts, "board_name")), tostr(sv_get(facts, "bios_version")));
	if (nh == 1) { *how = part ? "partno" : "dmi"; return hit[0]; }
	if (nh == 0) { *how = ar_printf("board-unknown: %s", id); return NULL; }
	sbuf j = { 0 };
	for (int i = 0; i < nh; i++) { if (i) sb_puts(&j, ","); sb_puts(&j, hit[i]); }
	*how = ar_printf("board-ambiguous: %s (%s)", sb_done(&j), id);
	return NULL;
}

static sv *dir_sorted(const char *path)
{
	DIR *d = opendir(path);
	if (!d) return NULL;
	sv *l = sv_arr();
	struct dirent *e;
	while ((e = readdir(d))) if (e->d_name[0] != '.') sv_push(l, sv_str(e->d_name));
	closedir(d);
	int n = sv_len(l);
	const char **k = ar_alloc(sizeof(char *) * (size_t)(n + 1));
	for (int i = 0; i < n; i++) k[i] = sv_s(sv_at(l, i));
	sort_strings(k, n);
	sv *o = sv_arr();
	for (int i = 0; i < n; i++) sv_push(o, sv_str(k[i]));
	return o;
}

/* identification from facts (no forced model, no cache); writes the cache on success when asked */
const board *bd_detect_live(int write_cache)
{
	if (!bd_arena) bd_arena = arena_new();
	arena *old = arena_use(bd_arena);
	sv *boards = sv_obj(), *ls = dir_sorted(bd_dir());
	sbuf errs = { 0 };
	for (int li = 0; li < sv_len(ls); li++) {
		const char *line = sv_s(sv_at(ls, li));
		size_t n = strlen(line);
		if (n < 6 || strcmp(line + n - 5, ".json")) continue;
		char *model = ar_strndup(line, n - 5);
		if (!alnum_us_dash(model)) continue;
		const char *why = NULL;
		sv *t = load_table(model, &why);
		if (t) sv_set(boards, model, t);
		else { sb_puts(&errs, "; "); sb_puts(&errs, why); }
	}
	sv *facts = bd_facts();
	const char *how = NULL, *model = bd_detect(facts, boards, &how);
	board *D;
	if (model) { D = derive(sv_get(boards, model)); D->method = how; }
	else { const char *e = sb_done(&errs); D = empty("unknown", ar_printf("%s%s", how, e ? e : "")); D->method = "detect"; }
	D->facts = facts;
	if (model && write_cache) {
		char *tmp = ar_printf("%s.new", BD_PATHS.cache);
		FILE *f = fopen(tmp, "w");
		if (f) { fprintf(f, "model=%s\nmethod=%s\n", model, how); fclose(f); rename(tmp, BD_PATHS.cache); }
	}
	arena_use(old);
	return D;
}

const board *bd_active(void)
{
	if (BD) return BD;
	if (!bd_arena) bd_arena = arena_new();
	arena *old = arena_use(bd_arena);
	char *c = read_file(BD_PATHS.cache, 65536, NULL);
	char cm[64] = "";
	if (c && strstr(c, "model=")) sscanf(strstr(c, "model=") + 6, "%63[A-Za-z0-9_-]", cm);
	arena_use(old);
	if (cm[0]) { BD = from_model(cm, "cache"); return BD; }
	BD = bd_detect_live(0);
	return BD;
}

static int put_file(const char *path, const char *text)
{
	char *tmp = ar_printf("%s.new", path);
	FILE *f = fopen(tmp, "w");
	if (!f) return 0;
	fprintf(f, "%s\n", text);
	if (fclose(f)) return 0;
	return rename(tmp, path) == 0;
}
static void mkdirs(const char *dir)
{
	char *p = ar_strdup(dir);
	for (char *s = p + 1; *s; s++) if (*s == '/') { *s = 0; mkdir(p, 0755); *s = '/'; }
	mkdir(p, 0755);
}

/* OpenWrt sysinfo files (<sysinfo_dir>/{board_name,model}) from the board table names.
 * early: DMI only (preinit, NPU not up). Returns 0 with the names, or -1 with *b = reason. */
int bd_sysinfo(int early, const char **a, const char **b)
{
	int saved = bd_no_npu;
	bd_no_npu = early;
	bd_reset();
	const board *D = bd_active();
	bd_no_npu = saved;
	bd_reset();
	*a = NULL;
	if (!D->known) { *b = D->reason ? D->reason : "board-unknown"; return -1; }
	if (!D->board_name || !D->model_name) { *b = "board-table-without-names"; return -1; }
	mkdirs(BD_PATHS.sysinfo_dir);
	if (!(put_file(ar_printf("%s/board_name", BD_PATHS.sysinfo_dir), D->board_name) && put_file(ar_printf("%s/model", BD_PATHS.sysinfo_dir), D->model_name))) {
		*b = "sysinfo-write-failed";
		return -1;
	}
	*a = D->board_name; *b = D->model_name;
	return 0;
}

const bd_port *bd_port_of(const board *b, const char *name)
{
	if (!name) return NULL;
	for (int i = 0; i < b->nports; i++) if (!strcmp(b->ports[i].name, name)) return &b->ports[i];
	return NULL;
}
int bd_asic(const board *b, const char *name) { const bd_port *p = bd_port_of(b, name); return p && p->kind == BD_ASIC ? p->asic : 0; }
int bd_is_npu(const board *b, const char *name) { const bd_port *p = bd_port_of(b, name); return p && p->kind == BD_NPU; }
int bd_npu_dpdk(const board *b, const char *name) { const bd_port *p = bd_port_of(b, name); return p && p->kind == BD_NPU ? p->dpdk : -1; }
int bd_front(const board *b, const char *name) { const bd_port *p = bd_port_of(b, name); return p ? (int)(p - b->ports) : -1; }

const char *bd_base(const board *b, const char *dev)
{
	if (!b->known || !dev) return NULL;
	size_t pl = strlen(b->prefix);
	if (strncmp(dev, b->prefix, pl)) return NULL;
	size_t n = strspn(dev + pl, b->base_class);
	if (!n) return NULL;
	return ar_strndup(dev, pl + n);
}
const char *bd_base_dot(const board *b, const char *dev, const char **digits)
{
	const char *base = bd_base(b, dev);
	if (!base) return NULL;
	const char *r = dev + strlen(base);
	if (*r != '.') return NULL;
	size_t n = strspn(r + 1, "0123456789");
	if (!n) return NULL;
	if (digits) *digits = ar_strndup(r + 1, n);
	return base;
}
