#include "npud.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static int in_set(const char *v, const char *const *set) { for (int i = 0; v && set[i]; i++) if (!strcmp(v, set[i])) return 1; return 0; }
static const char *const SERDES[] = { "auto", "1000base-x", "sgmii", "2500base-x", NULL };
static const char *const AN[] = { "auto", "on", "off", NULL };
static const char *const TX[] = { "auto", "never", "vendor", NULL };

/* SFP cages: board ports with media sfp/sfp+, cage = port name without the board prefix (PortF1 -> F1).
 * A cage on an NPU port gets npu=true: module status only, no chip SERDES. */
lt *sfp_cages(const lt *board)
{
	lt *out = lt_tab();
	lt *ports = lt_get(board, "ports");
	const char *pre = lt_gets(board, "prefix");
	size_t pl = pre ? strlen(pre) : 0;
	for (size_t i = 1; i <= lt_len(ports); i++) {
		lt *p = lt_geti(ports, (double)i);
		const char *media = lt_gets(p, "media"), *kind = lt_gets(p, "kind"), *name = lt_gets(p, "name");
		if (!media || (strcmp(media, "sfp") && strcmp(media, "sfp+")) || !kind || !name || strncmp(name, pre ? pre : "", pl)) continue;
		lt *g = lt_tab(); lt_sets(g, "port", name); lt_sets(g, "cage", name + pl);
		if (!strcmp(kind, "npu")) lt_set(g, "npu", LT_TRUE);
		if (lt_get(p, "sfp")) lt_set(g, "sfp", lt_copy(lt_get(p, "sfp")));
		lt_push(out, g);
	}
	return out;
}

static lt *pick(const lt *section, const char *opt, const char *const *set, lt *warn)
{
	lt *v = lt_get(section, opt);
	if (!v || (lt_isstr(v) && lt_slen(v) == 0)) return lt_str("auto");
	if (lt_isstr(v) && in_set(lt_s(v), set)) return lt_copy(v);
	lt *vs = lt_tostring(v);
	lt_push(warn, lt_strf("%s=%s invalid, using auto", opt, lt_s(vs)));
	lt_unref(vs);
	return lt_str("auto");
}

lt *sfp_port_config(const lt *section, lt **warn)
{
	lt *c = lt_tab(), *w = lt_tab();
	lt_set(c, "serdes", pick(section, "sfp_serdes", SERDES, w));
	lt_set(c, "an", pick(section, "sfp_an", AN, w));
	lt_set(c, "tx", pick(section, "sfp_tx_disable", TX, w));
	*warn = w;
	return c;
}

lt *sfp_batch(const lt *cages, const lt *configs)
{
	lt *l = lt_tab();
	for (size_t i = 1; i <= lt_len(cages); i++) {
		lt *c = lt_geti(cages, (double)i);
		lt *k = lt_getk(configs, lt_get(c, "port"));
		lt_push(l, lt_strf("sfp config %s %s %s %s", lt_gets(c, "cage"),
			k ? lt_gets(k, "serdes") : "auto", k ? lt_gets(k, "an") : "auto", k ? lt_gets(k, "tx") : "auto"));
	}
	for (size_t i = 1; i <= lt_len(cages); i++) lt_push(l, lt_strf("sfp status %s", lt_gets(lt_geti(cages, (double)i), "cage")));
	lt *cat = lt_concat(l, "\n");
	lt_unref(l);
	lt *r = lt_strf("%s\n", lt_s(cat));
	lt_unref(cat);
	return r;
}

lt *sfp_parse(const lt *line)
{
	if (!lt_isstr(line)) return NULL;
	lt *rest = lp_match1(lt_s(line), lt_slen(line), "^OK sfp (.*)$");
	if (!rest) return NULL;
	lt *t = lt_tab();
	lp_gm g; lp_gmatch_init(&g, lt_s(rest), lt_slen(rest), "([%w_]+)=(%S*)");
	lt *kv[2];
	while (lp_gmatch_next(&g, kv, 2)) lt_setk(t, kv[0], kv[1]);
	lt_unref(rest);
	if (!lt_get(t, "port")) { lt_unref(t); return NULL; }
	return t;
}

static double rnd(double x, int d) { double m = pow(10, d); return floor(x * m + 0.5) / m; }

lt *sfp_dbm(const lt *raw)
{
	lt *n = lt_tonumber(raw);
	if (!n) return NULL;
	double v = lt_n(n);
	lt_unref(n);
	if (v <= 0) return lt_num(-40);
	return lt_num(rnd(10 * log10(v / 10000), 2));
}

static lt *u16(const lt *v)
{
	const char *s = lt_isstr(v) ? lt_s(v) : "";
	lt *h = lp_match1(s, strlen(s), "^0x(%x+)$");
	if (!h) return NULL;
	lt *r = lt_num((double)strtoul(lt_s(h), NULL, 16));
	lt_unref(h);
	return r;
}
static int is1(const lt *t, const char *k) { const char *s = lt_gets(t, k); return s && !strcmp(s, "1"); }

/* SFF-8024 table 4-3 connector types; 0x00 (unspecified) is not reported */
static const char *const CONNECTOR[0x29] = {
	[0x01] = "SC", [0x02] = "Fibre Channel Style 1 copper", [0x03] = "Fibre Channel Style 2 copper",
	[0x04] = "BNC/TNC", [0x05] = "Fibre Channel coax", [0x06] = "Fiber Jack", [0x07] = "LC", [0x08] = "MT-RJ",
	[0x09] = "MU", [0x0a] = "SG", [0x0b] = "Optical pigtail", [0x0c] = "MPO 1x12", [0x0d] = "MPO 2x16",
	[0x20] = "HSSDC II", [0x21] = "Copper pigtail", [0x22] = "RJ45", [0x23] = "No separable connector",
	[0x24] = "MXC 2x16", [0x25] = "CS", [0x26] = "SN", [0x27] = "MPO 2x12", [0x28] = "MPO 1x16",
};
static int hexbytes(const char *s, unsigned char *b, int n)
{
	if (!s || strlen(s) != (size_t)n * 2) return -1;
	for (int i = 0; i < n; i++) {
		char x[3] = { s[2 * i], s[2 * i + 1], 0 }, *e;
		b[i] = (unsigned char)strtoul(x, &e, 16);
		if (*e) return -1;
	}
	return 0;
}

/* connector (A0 byte 2) and link lengths (bytes 14-19, SFF-8472 table 5-1) */
static void sfp_media(lt *v, const lt *t)
{
	unsigned char c, len[6], comp[8];
	if (hexbytes(lt_gets(t, "conn"), &c, 1)) return;
	if (c < 0x29 && CONNECTOR[c]) lt_sets(v, "connector", CONNECTOR[c]);
	else if (c) lt_set(v, "connector", lt_strf("0x%02x", c));
	if (hexbytes(lt_gets(t, "len"), len, 6)) return;
	/* byte 18 is the copper cable length in m for copper modules, else OM4 in 10 m: copper
	 * connector, 1000BASE-T/CX (byte 6) or SFP+ passive/active cable (byte 8) */
	int copper = (c >= 0x02 && c <= 0x05) || (c >= 0x20 && c <= 0x22) ||
		(!hexbytes(lt_gets(t, "comp"), comp, 8) && ((comp[3] & 0x0c) || (comp[5] & 0x0c)));
	static const struct { const char *key; int unit; } L[6] = {
		{ "smf_km", 1 }, { "smf_m", 100 }, { "om2_m", 10 }, { "om1_m", 10 }, { "om4_m", 10 }, { "om3_m", 10 },
	};
	lt *o = lt_tab();
	for (int i = 0; i < 6; i++) {
		if (!len[i]) continue;
		if (i == 4 && copper) lt_setn(o, "copper_m", len[i]);
		else lt_setn(o, L[i].key, len[i] * L[i].unit);
	}
	if (lt_empty(o)) lt_unref(o);
	else lt_set(v, "length", o);
}

lt *sfp_view(const lt *t, const lt *port) { return sfp_view_cage(t, port, 0); }

/* npu: a cage on an NPU port has no chip SERDES; its line rate is up to 10G */
lt *sfp_view_cage(const lt *t, const lt *port, int npu)
{
	lt *v = lt_tab();
	lt_set(v, "port", lt_copy(port));
	lt_set(v, "cage", lt_copy(lt_get(t, "port")));
	int present = is1(t, "present");
	lt_set(v, "present", lt_bool(present));
	lt_set(v, "link", lt_bool(is1(t, "link")));
	if (npu) {
		lt *na = lt_get(t, "na2500");
		lt_set(v, "netagent_2500", na ? lt_copy(na) : lt_str("agent-without-fix"));
		goto module;
	}
	lt *cfg = lt_tab();
	const char *cs = lt_gets(t, "cfg");
	lt *c[3];
	if (lp_match(cs ? cs : "", cs ? strlen(cs) : 0, "^([^/]*)/([^/]*)/([^/]*)$", c, 3)) { lt_set(cfg, "serdes", c[0]); lt_set(cfg, "an", c[1]); lt_set(cfg, "tx", c[2]); }
	lt_set(v, "cfg", cfg);
	const char *cm = lt_gets(t, "cmode");
	const char *iface = cm && !strcmp(cm, "9") ? "1000base-x" : cm && !strcmp(cm, "10") ? "sgmii" : cm && !strcmp(cm, "11") ? "2500base-x" : NULL;
	if (iface) lt_sets(v, "serdes", iface);
	else { lt *x = lt_tostring(lt_get(t, "cmode")); lt_set(v, "serdes", lt_strf("cmode %s", lt_s(x))); lt_unref(x); }
	lt_set(v, "an", lt_bool(is1(t, "an")));
	lt_set(v, "an_done", lt_bool(is1(t, "an_done")));
	if (lt_get(t, "sig")) lt_set(v, "signal", lt_bool(is1(t, "sig")));   /* SERDES in sync; agents before xgs21 do not report it */
	lt_set(v, "tx_hold", lt_bool(is1(t, "txhold")));
	lt_set(v, "drift", lt_tonumber(lt_get(t, "drift")));
	lt_set(v, "error", lt_bool(is1(t, "err")));
	lt *raw = lt_tab();
	static const char *rk[] = { "reg0", "reg1", "bmcr", "bmsr", "lpa", "phys", NULL };
	for (int i = 0; rk[i]; i++) lt_set(raw, rk[i], u16(lt_get(t, rk[i])));
	lt_set(v, "raw", raw);
module:
	if (!present) return v;
	lt_set(v, "kind", lt_truthy(lt_get(t, "kind")) ? lt_copy(lt_get(t, "kind")) : lt_str("unknown"));
	if (lt_gets(t, "eeprom") && !strcmp(lt_gets(t, "eeprom"), "unread")) lt_sets(v, "eeprom", "unread");
	lt_set(v, "vendor", lt_copy(lt_get(t, "vendor"))); lt_set(v, "pn", lt_copy(lt_get(t, "pn")));
	lt_set(v, "sn", lt_copy(lt_get(t, "sn"))); lt_set(v, "rev", lt_copy(lt_get(t, "rev"))); lt_set(v, "date", lt_copy(lt_get(t, "date")));
	lt_set(v, "wavelength", lt_tonumber(lt_get(t, "wl")));
	lt *br = lt_tonumber(lt_get(t, "br"));
	if (br) { lt_setn(v, "bitrate_mbd", lt_n(br) * 100); lt_unref(br); }
	lt_set(v, "compliance", lt_copy(lt_get(t, "comp")));
	sfp_media(v, t);
	const char *cc = lt_gets(t, "cc");
	if (cc) {
		lt *ck = lt_tab();
		lt_set(ck, "base", lt_bool(cc[0] == '1'));
		lt_set(ck, "ext", lt_bool(strlen(cc) >= 2 && cc[1] == '1'));
		lt_set(v, "checksum", ck);
	}
	lt_set(v, "read_mode", lt_copy(lt_get(t, "rd")));
	if (lt_truthy(lt_get(t, "phy"))) {
		lt *ph = lt_tab();
		lt_set(ph, "id", lt_copy(lt_get(t, "phy"))); lt_set(ph, "mode", lt_tonumber(lt_get(t, "phymode")));
		lt_set(v, "phy", ph);
	}
	lt *pr = lt_tab();
	const char *cand = lt_gets(t, "cand");
	lt *ci = lp_match1s(cand ? cand : "", "^(%d+)/"), *cn = lp_match1s(cand ? cand : "", "/(%d+)$");
	lt_set(pr, "index", lt_tonumber(ci)); lt_set(pr, "count", lt_tonumber(cn));
	lt_unref(ci); lt_unref(cn);
	lt_set(pr, "switches", lt_tonumber(lt_get(t, "switches")));
	lt_set(pr, "locked", lt_bool(is1(t, "locked")));
	if (lt_get(t, "an_seen")) lt_set(pr, "an_seen", lt_bool(is1(t, "an_seen")));
	lt_set(v, "probe", pr);
	if (is1(t, "ddm")) {
		lt *d = lt_tab();
		lt *temp = lt_tonumber(lt_get(t, "temp"));
		if (temp) lt_setn(d, "temp_c", rnd(lt_n(temp) / 256, 1));
		lt_unref(temp);
		lt *vcc = lt_tonumber(lt_get(t, "vcc"));
		if (vcc) lt_setn(d, "vcc_v", rnd(lt_n(vcc) / 10000, 3));
		lt_unref(vcc);
		lt *bias = lt_tonumber(lt_get(t, "bias"));
		if (bias) lt_setn(d, "bias_ma", rnd(lt_n(bias) * 2 / 1000, 2));
		lt_unref(bias);
		lt_set(d, "tx_dbm", sfp_dbm(lt_get(t, "txp")));
		lt_set(d, "rx_dbm", sfp_dbm(lt_get(t, "rxp")));
		lt_set(d, "calibration", lt_copy(lt_get(t, "cal")));
		lt_set(d, "checksum", lt_bool(is1(t, "ccd")));
		lt_set(v, "ddm", d);
	}
	lt *w = lt_tab();
	lt *ck = lt_get(v, "checksum");
	if (ck && !lt_truthy(lt_get(ck, "base"))) lt_pushs(w, "eeprom-checksum-base");
	if (ck && !lt_truthy(lt_get(ck, "ext"))) lt_pushs(w, "eeprom-checksum-ext");
	const char *kind = lt_gets(v, "kind");
	if (kind && !strcmp(kind, "unknown")) lt_pushs(w, "eeprom-unrecognised");
	if (kind && !strcmp(kind, "100m")) lt_pushs(w, "100m-not-supported");
	/* switch cages run up to 2500BASE-X, NPU cages up to 10GBASE-R (10312.5 MBd) */
	if (lt_getn(v, "bitrate_mbd", 0) > (npu ? 10500 : 3200)) lt_pushs(w, "speed-not-supported");
	if (lt_gets(v, "serdes") && !strcmp(lt_gets(v, "serdes"), "2500base-x")) lt_pushs(w, "2500base-x-experimental");
	if (lt_getn(v, "drift", 0) > 0) lt_pushs(w, "serdes-rewritten-by-vendor");
	lt_set(v, "warnings", w);
	return v;
}

lt *sfp_collect(const lt *text, lt **err)
{
	lt *recs = lt_tab();
	*err = NULL;
	const char *s = lt_isstr(text) ? lt_s(text) : "";
	lp_gm g; lp_gmatch_init(&g, s, strlen(s), "[^\n]+");
	lt *ln[1];
	while (lp_gmatch_next(&g, ln, 1)) {
		lt *t = sfp_parse(ln[0]);
		if (t) lt_setk(recs, lt_copy(lt_get(t, "port")), t);
		else if (lp_test(lt_s(ln[0]), lt_slen(ln[0]), "^ERR ") && !*err) *err = lt_ref(ln[0]);
		lt_unref(ln[0]);
	}
	return recs;
}

lt *sfp_hex_reply(const lt *line, lt **bytes)
{
	*bytes = NULL;
	const char *s = lt_isstr(line) ? lt_s(line) : "";
	lt *c[2];
	if (!lp_match(s, strlen(s), "^OK (%d+) (%x+)$", c, 2)) return NULL;
	if (lt_slen(c[1]) % 2 == 1) { lp_free(c, 2); return NULL; }
	lbuf b; lb_init(&b);
	const char *h = lt_s(c[1]);
	for (size_t i = 0; i + 1 < lt_slen(c[1]) + 1 && h[i]; i += 2) { char x[3] = { h[i], h[i + 1], 0 }; lb_addc(&b, (char)strtol(x, NULL, 16)); }
	*bytes = lb_lt(&b);
	lt *gen = lt_tonumber(c[0]);
	lp_free(c, 2);
	return gen;
}

lt *sfp_blob(int present, const lt *a0, const lt *a2)
{
	int f = (present ? 1 : 0) + ((a2 && lt_slen(a2) == 256) ? 2 : 0);
	lbuf b; lb_init(&b);
	lb_addc(&b, (char)f);
	const lt *parts[2] = { present ? a0 : NULL, a2 };
	for (int i = 0; i < 2; i++) {
		size_t n = parts[i] ? lt_slen(parts[i]) : 0;
		if (n > 256) n = 256;
		if (n) lb_add(&b, lt_s(parts[i]), n);
		for (size_t z = n; z < 256; z++) lb_addc(&b, (char)0xff);
	}
	return lb_lt(&b);
}
