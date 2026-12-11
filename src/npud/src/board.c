/* Board derivation and identification. Board data: /usr/share/npud/boards/<model>.json. */
#include "npud.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/stat.h>
#ifdef __linux__
#include <sys/klog.h>
#endif

lt *board_empty(const char *model, const char *reason)
{
	lt *D = lt_tab();
	lt_sets(D, "model", model ? model : "unknown");
	lt_set(D, "known", LT_FALSE);
	lt_sets(D, "reason", reason);
	const char *tabs[] = { "ports", "front", "front_set", "kind", "npu", "npu_list", "asic", "asic_name", "asic_list",
		"poe", "poe_list", "led", "led_list", "defaults", NULL };
	for (int i = 0; tabs[i]; i++) lt_set(D, tabs[i], lt_tab());
	lt_set(D, "asic_driver", LT_FALSE);
	lt_set(D, "npu_present", LT_FALSE);
	lt_setn(D, "dpdk_max", -1);
	lt_setn(D, "rss_max_mask", 0);
	lt_setn(D, "rss_default_mask", 0);
	lt_sets(D, "base_pattern", "^(\xff+)");
	lt *r = lt_tab();
	lt_sets(r, "asic", ""); lt_sets(r, "npu", ""); lt_sets(r, "front", ""); lt_sets(r, "front_dots", "");
	lt_set(D, "ranges", r);
	return D;
}

/* names: list of port names. style "dash" → "Port1-8, PortF1/F2"; "dots" → "Port1..Port12/PortF1/PortF2". */
lt *board_range(const lt *names, const char *style, const char *prefix)
{
	if (!prefix) prefix = "Port";
	lt *groups = lt_tab(), *order = lt_tab();
	size_t pl = strlen(prefix);
	int dots = !strcmp(style, "dots");
	for (size_t i = 1; i <= lt_len(names); i++) {
		const char *n = lt_s(lt_geti(names, (double)i));
		if (!n) continue;
		size_t nl = strlen(n);
		const char *rest = nl >= pl ? n + pl : "";
		lt *c[2];
		if (lp_match(rest, strlen(rest), "^(%a*)(%d+)$", c, 2)) {
			const char *l = lt_s(c[0]);
			if (!lt_get(groups, l)) { lt_set(groups, l, lt_tab()); lt_pushs(order, l); }
			lt_push(lt_get(groups, l), lt_tonumber(c[1]));
		}
		lp_free(c, 2);
	}
	lt *parts = lt_tab();
	for (size_t oi = 1; oi <= lt_len(order); oi++) {
		const char *l = lt_s(lt_geti(order, (double)oi));
		lt *g = lt_get(groups, l);
		lt_sort_strings(g);
		lt *outl = lt_tab();
		size_t n = lt_len(g), i = 1;
		while (i <= n) {
			size_t j = i;
			while (j < n && lt_n(lt_geti(g, (double)j + 1)) == lt_n(lt_geti(g, (double)j)) + 1) j++;
			double a = lt_n(lt_geti(g, (double)i)), b = lt_n(lt_geti(g, (double)j));
			char sa[32], sb[32];
			lt_numfmt(a, sa); lt_numfmt(b, sb);
			if (dots) {
				if (b - a >= 2) lt_push(outl, lt_strf("%s%s%s..%s%s%s", prefix, l, sa, prefix, l, sb));
				else for (double x = a; x <= b; x++) { char sx[32]; lt_push(outl, lt_strf("%s%s%s", prefix, l, lt_numfmt(x, sx))); }
			} else {
				if (b - a >= 2) lt_push(outl, lt_strf("%s%s%s-%s", prefix, l, sa, sb));
				else if (b > a) lt_push(outl, lt_strf("%s%s%s/%s%s", prefix, l, sa, l, sb));
				else lt_push(outl, lt_strf("%s%s%s", prefix, l, sa));
			}
			i = j + 1;
		}
		lt_push(parts, lt_concat(outl, dots ? "/" : ", "));
		lt_unref(outl);
	}
	lt *res = lt_concat(parts, dots ? "/" : ", ");
	lt_unref(parts); lt_unref(groups); lt_unref(order);
	return res;
}

static lt *sorted_keys(const lt *t)
{
	lt *k = lt_tab();
	size_t it = 0; lt *kk, *v;
	while (lt_next(t, &it, &kk, &v)) lt_push(k, lt_copy(kk));
	return k;
}

lt *board_derive(const lt *b)
{
	lt *D = board_empty(lt_gets(b, "model"), NULL);
	lt_set(D, "known", LT_TRUE);
	lt_set(D, "description", lt_copy(lt_get(b, "description")));
	lt_set(D, "board", lt_copy(b));
	const char *prefix = lt_gets(b, "name_prefix");
	lt_sets(D, "prefix", prefix);
	lt_set(D, "defaults", lt_copy(lt_get(b, "defaults")) ?: lt_tab());
	lt_set(D, "board_name", lt_copy(lt_get(b, "board_name")));
	lt_set(D, "model_name", lt_copy(lt_get(b, "model_name")));
	lt_set(D, "sensors", lt_copy(lt_get(b, "sensors")));
	lt *letters = lt_tab();
	lt *ports = lt_get(b, "ports");
	lt *Dp = lt_get(D, "ports"), *front = lt_get(D, "front"), *fset = lt_get(D, "front_set"), *kind = lt_get(D, "kind");
	lt *npu = lt_get(D, "npu"), *npul = lt_get(D, "npu_list"), *asic = lt_get(D, "asic"), *asicn = lt_get(D, "asic_name");
	lt *poe = lt_get(D, "poe"), *poel = lt_get(D, "poe_list"), *led = lt_get(D, "led"), *ledl = lt_get(D, "led_list");
	size_t pfl = prefix ? strlen(prefix) : 0;
	for (size_t i = 1; i <= lt_len(ports); i++) {
		lt *p = lt_geti(ports, (double)i);
		const char *name = lt_gets(p, "name");
		lt_push(Dp, lt_copy(p));
		lt_pushs(front, name);
		lt_set(fset, name, LT_TRUE);
		lt_set(kind, name, lt_copy(lt_get(p, "kind")));
		const char *rest = strlen(name) >= pfl ? name + pfl : "";
		for (const char *c = rest; *c; c++)
			if ((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z')) { char s[2] = { *c, 0 }; lt_set(letters, s, LT_TRUE); }
		const char *k = lt_gets(p, "kind");
		if (k && !strcmp(k, "npu")) { lt_set(npu, name, lt_copy(lt_get(p, "dpdk"))); lt_pushs(npul, name); }
		else { lt_set(asic, name, lt_copy(lt_get(p, "asic"))); lt_setk(asicn, lt_copy(lt_get(p, "asic")), lt_str(name)); }
		lt *pp = lt_gett(p, "poe");
		if (pp) { lt_set(poe, name, lt_copy(lt_get(pp, "label"))); lt_pushs(poel, name); }
		lt *pl = lt_gett(p, "led");
		if (pl) {
			lt *e = lt_tab();
			lt_set(e, "phy", lt_copy(lt_get(pl, "phy"))); lt_set(e, "chip", lt_copy(lt_get(pl, "chip")));
			lt_set(e, "port", lt_copy(lt_get(p, "asic"))); lt_set(e, "mdio", lt_copy(lt_get(pl, "mdio")));
			lt_set(e, "default", lt_copy(lt_get(pl, "default")));
			lt_set(led, name, e); lt_pushs(ledl, name);
		}
	}
	lt_set(D, "status_led", lt_copy(lt_get(b, "status_led")));
	lt *ak = sorted_keys(asicn), *al = lt_get(D, "asic_list");
	for (size_t i = 1; i <= lt_len(ak); i++) lt_push(al, lt_copy(lt_getk(asicn, lt_geti(ak, (double)i))));
	lt_unref(ak);
	lt *lk = sorted_keys(letters);
	lt *lcat = lt_concat(lk, "");
	lt_unref(lk);
	lt_set(D, "base_class", lt_strf("[%%d%s]+", lt_s(lcat)));
	lt_set(D, "base_pattern", lt_strf("^(%s[%%d%s]+)", prefix ? prefix : "", lt_s(lcat)));
	lt_unref(lcat);
	lt *dp = lt_tab();
	size_t it = 0; lt *kk, *v;
	while (lt_next(npu, &it, &kk, &v)) lt_setk(dp, lt_copy(v), LT_TRUE);
	lt *ba = lt_gett(b, "asic");
	if (lt_len(al) > 0 && ba) {
		lt_set(D, "cpu_port", lt_copy(lt_get(ba, "cpu_port")));
		lt_set(D, "uplink_dpdk", lt_copy(lt_get(ba, "uplink_dpdk")));
		lt_setk(dp, lt_copy(lt_get(ba, "uplink_dpdk")), LT_TRUE);
		lt_set(D, "asic_chip", lt_copy(lt_get(ba, "chip")));
	}
	double dmax = -1, mask = 0;
	it = 0;
	while (lt_next(dp, &it, &kk, &v)) {
		double d = lt_n(kk);
		if (d > dmax) dmax = d;
		double m = 1; for (int x = 0; x < (int)d; x++) m *= 2;
		mask += m;
	}
	lt_setn(D, "dpdk_max", dmax);
	lt_setn(D, "rss_max_mask", mask);
	lt_set(D, "npu_present", lt_bool(!lt_empty(dp)));
	lt *rss = lt_gett(b, "rss");
	lt_setn(D, "rss_default_mask", rss && lt_hasn(rss, "default_mask") ? lt_getn(rss, "default_mask", 0) : mask);
	lt_unref(dp);
	/* ASIC driver: 88E6193X, CPU port 0, ports 1..10; the board may use any subset of them */
	int drv = lt_len(al) > 0 && ba && lt_gets(ba, "chip") && !strcmp(lt_gets(ba, "chip"), "88E6193X") &&
		lt_getn(ba, "cpu_port", -1) == 0 && lt_getn(ba, "ports", -1) == 10;
	lt_set(D, "asic_driver", lt_bool(drv));
	if (lt_len(al) > 0 && !drv) {
		lt *chip = lt_tostring(ba ? lt_get(ba, "chip") : NULL);
		char nb[32];
		lt_set(D, "asic_reason", lt_strf("asic-driver-unsupported: %s ports %s", lt_s(chip), lt_numfmt((double)lt_len(al), nb)));
		lt_unref(chip);
	}
	lt *r = lt_get(D, "ranges");
	const char *pf = prefix ? prefix : "";
	lt_set(r, "asic", board_range(al, "dash", pf));
	lt_set(r, "npu", board_range(npul, "dash", pf));
	lt_set(r, "front", board_range(front, "dash", pf));
	lt_set(r, "front_dots", board_range(front, "dots", pf));
	lt_unref(letters);
	return D;
}

static lt *g_board;

lt *board_active(void)
{
	if (!g_board) g_board = board_empty("unknown", "board-not-loaded");
	return g_board;
}

void board_set(lt *D) { lt_unref(g_board); g_board = D; }

static char *slurp(const char *path, size_t *len)
{
	FILE *f = fopen(path, "rb");
	if (!f) return NULL;
	lbuf b; lb_init(&b);
	char tmp[4096]; size_t n;
	while ((n = fread(tmp, 1, sizeof(tmp), f)) > 0) lb_add(&b, tmp, n);
	fclose(f);
	*len = b.len;
	return lb_cstr(&b);
}

/* JSON board table → derived table; unknown/missing → empty (reason set). */
lt *board_load(const char *dir, const char *model)
{
	if (!model || !lp_tests(model, "^[%w_%-]+$")) {
		lt *m = lt_strf("board-model-invalid: %s", model ? model : "nil");
		lt *D = board_empty(model, lt_s(m)); lt_unref(m); return D;
	}
	char path[512];
	snprintf(path, sizeof(path), "%s/%s.json", dir, model);
	size_t len; char *s = slurp(path, &len);
	if (!s) { lt *m = lt_strf("board-table-missing: %s", path); lt *D = board_empty(model, lt_s(m)); lt_unref(m); return D; }
	lt *b = lt_json_parse(s, len);
	free(s);
	if (!lt_istab(b) || !lt_gets(b, "model") || strcmp(lt_gets(b, "model"), model) || !lt_gett(b, "ports") || !lt_gets(b, "name_prefix")) {
		lt_unref(b);
		lt *m = lt_strf("board-table-invalid: %s", path); lt *D = board_empty(model, lt_s(m)); lt_unref(m); return D;
	}
	lt *D = board_derive(b);
	lt_unref(b);
	return D;
}

/* Port name helpers shared by accel and wan_qos. */
lt *board_base(const char *dev, const char *suffix_pat)
{
	lt *BD = board_active();
	lbuf p; lb_init(&p);
	lb_adds(&p, lt_gets(BD, "base_pattern"));
	lb_adds(&p, suffix_pat);
	lt *c = lp_match1(dev, strlen(dev), lb_cstr(&p));
	lb_free(&p);
	return c;
}

/* Paths are variables so tests can point them at a scratch tree. */
board_paths BOARD_PATHS = { "/sys/class/dmi/id/", "/sys/firmware/dmi/tables/DMI", "/opt/sophos/bin/xgs-platform",
	"/var/run/board", "/tmp/sysinfo" };
int board_no_npu;   /* identify from DMI only (NPU not up yet, early boot) */

static int lspace(char c) { return c == ' ' || (c >= '\t' && c <= '\r'); }
static lt *trim(const lt *s)
{
	if (!lt_isstr(s)) return NULL;
	const char *p = lt_s(s), *e = p + lt_slen(s);
	while (p < e && lspace(*p)) p++;
	while (e > p && lspace(e[-1])) e--;
	return lt_strn(p, (size_t)(e - p));
}

/* Raw SMBIOS table to the sysfs key names. Structure: type, length, handle(2), formatted area,
 * string set ending in an empty string; string numbers start at 1. */
lt *board_parse_smbios(const lt *blob)
{
	static const struct { unsigned typ, off; const char *key; } F[] = {
		{ 0, 5, "bios_version" }, { 1, 4, "sys_vendor" }, { 1, 5, "product_name" }, { 1, 6, "product_version" },
		{ 2, 4, "board_vendor" }, { 2, 5, "board_name" }, { 2, 7, "board_serial" } };
	lt *f = lt_tab();
	if (!lt_isstr(blob)) return f;
	const unsigned char *b = (const unsigned char *)lt_s(blob);
	size_t n = lt_slen(blob), pos = 1;
	while (pos + 3 <= n) {
		unsigned typ = b[pos - 1], len = b[pos];
		if (len < 4 || pos + len - 1 > n) break;
		lt *strs = lt_tab();
		size_t q = pos + len;
		while (q <= n) {
			const unsigned char *z = memchr(b + q - 1, 0, n - q + 1);
			if (!z) { q = n + 1; break; }
			size_t zi = (size_t)(z - b) + 1;
			if (zi == q) { q++; if (lt_len(strs) == 0 && q <= n && b[q - 1] == 0) q++; break; }   /* an empty string set is two NULs */
			lt_push(strs, lt_strn((const char *)b + q - 1, zi - q));
			q = zi + 1;
		}
		for (size_t k = 0; k < sizeof(F) / sizeof(*F); k++) {
			if (F[k].typ != typ) continue;
			unsigned i = len > F[k].off ? b[pos + F[k].off - 1] : 0;
			lt *v = i > 0 ? trim(lt_geti(strs, i)) : NULL;
			if (v && lt_slen(v) && !lt_get(f, F[k].key)) lt_set(f, F[k].key, v);
			else lt_unref(v);
		}
		lt_unref(strs);
		if (typ == 127) break;
		pos = q;
	}
	return f;
}

/* Live readers. The dmesg query returns the first kernel log line containing the text (grep -m1). */
static lt *def_read(lfn *self, lt **a, int n)
{
	if (n < 1 || !lt_isstr(a[0])) return NULL;
	FILE *fp = fopen(lt_s(a[0]), "rb");
	if (!fp) return NULL;
	char *buf = malloc(65536);
	size_t got = buf ? fread(buf, 1, 65536, fp) : 0;
	fclose(fp);
	lt *r = buf ? lt_strn(buf, got) : NULL;
	free(buf);
	return r;
}
static lt *def_run(lfn *self, lt **a, int n)
{
	if (n < 1 || !lt_isstr(a[0])) return NULL;
	if (!strcmp(lt_s(a[0]), BOARD_DMESG_CMD)) {
		lt *r = lt_str("");
#ifdef __linux__
		int sz = klogctl(10, NULL, 0);   /* SYSLOG_ACTION_SIZE_BUFFER */
		char *buf = sz > 0 ? malloc((size_t)sz + 1) : NULL;
		int got = buf ? klogctl(3, buf, sz) : 0;   /* SYSLOG_ACTION_READ_ALL */
		if (got > 0) {
			buf[got] = 0;
			char *hit = strstr(buf, "Detected platform");
			if (hit) {
				char *s = hit, *e = strchr(hit, '\n');
				while (s > buf && s[-1] != '\n') s--;
				lt_unref(r);
				r = lt_strf("%.*s\n", (int)(e ? (size_t)(e - s) : strlen(s)), s);
			}
		}
		free(buf);
#endif
		return r;
	}
	lbuf cmd; lb_init(&cmd);
	lb_addf(&cmd, "%s 2>/dev/null", lt_s(a[0]));
	FILE *p = popen(lb_cstr(&cmd), "r");   /* xgs-platform: the vendor's only reader of the NPU platform blob */
	lb_free(&cmd);
	if (!p) return NULL;
	lbuf o; lb_init(&o);
	char t[512]; size_t k;
	while ((k = fread(t, 1, sizeof(t), p)) > 0) lb_add(&o, t, k);
	pclose(p);
	return lb_lt(&o);
}
static lfn LF_READ = { def_read, NULL }, LF_RUN = { def_run, NULL };

/* {partno=,sys_vendor=,product_name=,board_name=,bios_version=,...}; readf/run NULL = live */
lt *board_facts(lfn *readf, lfn *run)
{
	static const char *keys[] = { "sys_vendor", "product_name", "product_version", "board_name", "board_vendor", "bios_version" };
	if (!readf) readf = &LF_READ;
	if (!run) run = &LF_RUN;
	lt *f = lt_tab();
	for (size_t i = 0; i < sizeof(keys) / sizeof(*keys); i++) {
		lt *p = lt_strf("%s%s", BOARD_PATHS.dmi, keys[i]);
		lt *r = lfn_call(readf, 1, p);
		lt *v = trim(r);
		lt_unref(r); lt_unref(p);
		if (v && lt_slen(v)) lt_set(f, keys[i], v); else lt_unref(v);
	}
	/* this kernel has no DMI sysfs: the raw SMBIOS table fills the keys sysfs did not give */
	lt *p = lt_str(BOARD_PATHS.dmi_raw);
	lt *raw = lfn_call(readf, 1, p);
	lt_unref(p);
	lt *sm = board_parse_smbios(raw);
	lt_unref(raw);
	size_t it = 0; lt *k, *v;
	while (lt_next(sm, &it, &k, &v)) if (!lt_getk(f, k)) lt_setk(f, lt_copy(k), lt_copy(v));
	lt_unref(sm);
	if (board_no_npu) return f;
	lt *c = lt_strf("%s npu0.assembly.partno", BOARD_PATHS.platform);
	lt *s = lfn_call(run, 1, c);
	lt_unref(c);
	lt *m = lt_isstr(s) ? lp_match1(lt_s(s), lt_slen(s), "npu0%.assembly%.partno=([%w%-]+)") : NULL;
	lt_unref(s);
	if (!m) {
		/* usfp_firewall logs "Detected platform XGS_DT2, Assembly AMDA0201-0003, ..." */
		c = lt_str(BOARD_DMESG_CMD);
		s = lfn_call(run, 1, c);
		lt_unref(c);
		m = lt_isstr(s) ? lp_match1(lt_s(s), lt_slen(s), "Assembly (AMDA[%w%-]+)") : NULL;
		lt_unref(s);
	}
	if (m) lt_set(f, "partno", m);
	return f;
}

static int match_all(const lt *spec, const lt *facts)
{
	size_t it = 0; lt *k, *pat;
	while (lt_next(spec, &it, &k, &pat)) {
		lt *fv = lt_getk(facts, k);
		if (!lt_isstr(fv) || !lt_isstr(pat) || !lp_test(lt_s(fv), lt_slen(fv), lt_s(pat))) return 0;
	}
	return !lt_empty(spec);
}

/* boards: {model=board table}. Returns the model and *how = method, or NULL and *how = reason. */
lt *board_detect(const lt *facts, const lt *boards, lt **how)
{
	lt *hit = lt_tab();
	lt *part = lt_get(facts, "partno");
	int bypart = part != NULL;
	size_t it = 0; lt *model, *b;
	while (lt_next(boards, &it, &model, &b)) {
		lt *m = lt_gett(b, "match");
		if (bypart) {
			lt *pl = lt_gett(m, "partno");
			for (size_t i = 1; i <= lt_len(pl); i++) {
				lt *pat = lt_geti(pl, (double)i);
				if (lt_isstr(part) && lt_isstr(pat) && lp_test(lt_s(part), lt_slen(part), lt_s(pat))) { lt_push(hit, lt_copy(model)); break; }
			}
		} else {
			lt *dl = lt_gett(m, "dmi");
			for (size_t i = 1; i <= lt_len(dl); i++)
				if (match_all(lt_geti(dl, (double)i), facts)) { lt_push(hit, lt_copy(model)); break; }
		}
	}
	lt *id;
	if (bypart) { lt *ps = lt_tostring(part); id = lt_strf("partno %s", lt_s(ps)); lt_unref(ps); }
	else {
		lt *a = lt_tostring(lt_get(facts, "product_name")), *bn = lt_tostring(lt_get(facts, "board_name")), *bv = lt_tostring(lt_get(facts, "bios_version"));
		id = lt_strf("dmi %s/%s bios %s", lt_s(a), lt_s(bn), lt_s(bv));
		lt_unref(a); lt_unref(bn); lt_unref(bv);
	}
	lt *r = NULL;
	if (lt_len(hit) == 1) { r = lt_copy(lt_geti(hit, 1)); *how = lt_str(bypart ? "partno" : "dmi"); }
	else if (lt_len(hit) == 0) *how = lt_strf("board-unknown: %s", lt_s(id));
	else { lt *j = lt_concat(hit, ","); *how = lt_strf("board-ambiguous: %s (%s)", lt_s(j), lt_s(id)); lt_unref(j); }
	lt_unref(id); lt_unref(hit);
	return r;
}

/* every <model>.json in the board directory: {model=table}; *errs = load errors */
static lt *all_boards(const char *dir, lt **errs)
{
	lt *t = lt_tab(), *names = lt_tab();
	*errs = lt_tab();
	DIR *d = opendir(dir);
	if (d) {
		struct dirent *e;
		while ((e = readdir(d))) {
			lt *m = lp_match1s(e->d_name, "^([%w_%-]+)%.json$");
			if (m) lt_push(names, m);
		}
		closedir(d);
	}
	lt_sort_strings(names);
	for (size_t i = 1; i <= lt_len(names); i++) {
		const char *model = lt_s(lt_geti(names, (double)i));
		char path[512];
		snprintf(path, sizeof(path), "%s/%s.json", dir, model);
		size_t len; char *s = slurp(path, &len);
		lt *b = s ? lt_json_parse(s, len) : NULL;
		free(s);
		if (!lt_istab(b) || !lt_gets(b, "model") || strcmp(lt_gets(b, "model"), model) || !lt_gett(b, "ports") || !lt_gets(b, "name_prefix")) {
			lt_push(*errs, lt_strf("board-table-invalid: %s", path));
			lt_unref(b);
			continue;
		}
		lt_set(t, model, b);
	}
	lt_unref(names);
	return t;
}

/* identification from facts (no cache); writes the cache on success when asked */
lt *board_detect_live(const char *dir, int write_cache)
{
	lt *errs, *boards = all_boards(dir, &errs);
	lt *facts = board_facts(NULL, NULL);
	lt *how = NULL, *model = board_detect(facts, boards, &how);
	lt *D;
	if (model) { D = board_derive(lt_get(boards, lt_s(model))); lt_set(D, "method", lt_ref(how)); }
	else {
		lt *j = lt_concat(errs, "; ");
		lt *r = lt_len(errs) ? lt_strf("%s; %s", lt_s(how), lt_s(j)) : lt_ref(how);
		D = board_empty("unknown", lt_s(r));
		lt_sets(D, "method", "detect");
		lt_unref(r); lt_unref(j);
	}
	lt_set(D, "facts", facts);
	if (model && write_cache) {
		char tmp[512];
		snprintf(tmp, sizeof(tmp), "%s.new", BOARD_PATHS.cache);
		FILE *fp = fopen(tmp, "w");
		if (fp) { fprintf(fp, "model=%s\nmethod=%s\n", lt_s(model), lt_s(how)); fclose(fp); rename(tmp, BOARD_PATHS.cache); }
	}
	lt_unref(model); lt_unref(how); lt_unref(boards); lt_unref(errs);
	return D;
}

static lt *from_model(const char *dir, const char *model, const char *method)
{
	lt *D = board_load(dir, model);
	lt_sets(D, "method", method);
	return D;
}

/* Active board: the boot-time identification cache, else live identification. */
lt *board_select(const char *dir)
{
	size_t len; char *c = slurp(BOARD_PATHS.cache, &len);
	lt *cm = c ? lp_match1(c, len, "model=([%w_%-]+)") : NULL;
	free(c);
	if (cm) { lt *D = from_model(dir, lt_s(cm), "cache"); lt_unref(cm); return D; }
	return board_detect_live(dir, 0);
}

static int put_file(const char *path, const char *text)
{
	char tmp[512];
	snprintf(tmp, sizeof(tmp), "%s.new", path);
	FILE *fp = fopen(tmp, "w");
	if (!fp) return 0;
	fprintf(fp, "%s\n", text);
	if (fclose(fp)) return 0;
	return rename(tmp, path) == 0;
}
static void mkdirs(const char *dir)
{
	char p[512];
	snprintf(p, sizeof(p), "%s", dir);
	for (char *s = p + 1; *s; s++) if (*s == '/') { *s = 0; mkdir(p, 0755); *s = '/'; }
	mkdir(p, 0755);
}

/* OpenWrt sysinfo files (<sysinfo_dir>/{board_name,model}) from the board table names.
 * early: DMI only (preinit, NPU not up). Returns 0 with the names, or -1 with *b = reason. */
int board_sysinfo(const char *dir, int early, lt **a, lt **b)
{
	int saved = board_no_npu;
	board_no_npu = early;
	lt *D = board_select(dir);
	board_no_npu = saved;
	*a = NULL;
	int rc = -1;
	if (!lt_truthy(lt_get(D, "known"))) *b = lt_str(lt_gets(D, "reason") ? lt_gets(D, "reason") : "board-unknown");
	else if (!lt_gets(D, "board_name") || !lt_gets(D, "model_name")) *b = lt_str("board-table-without-names");
	else {
		char p1[512], p2[512];
		mkdirs(BOARD_PATHS.sysinfo_dir);
		snprintf(p1, sizeof(p1), "%s/board_name", BOARD_PATHS.sysinfo_dir);
		snprintf(p2, sizeof(p2), "%s/model", BOARD_PATHS.sysinfo_dir);
		if (!(put_file(p1, lt_gets(D, "board_name")) && put_file(p2, lt_gets(D, "model_name")))) *b = lt_str("sysinfo-write-failed");
		else { *a = lt_str(lt_gets(D, "board_name")); *b = lt_str(lt_gets(D, "model_name")); rc = 0; }
	}
	lt_unref(D);
	return rc;
}
