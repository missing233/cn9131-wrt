/* L2 QoS: UCI read and compile. */
#include "l2.h"
#include <stdlib.h>
#include <math.h>

#define CHK(ok, ...) CHECKF(ok, "QoS: " __VA_ARGS__)
static int CAPS_dscp_table = 1, CAPS_ingress_priority = 1, CAPS_dsa_pri_queue = 1;
/* tests/replay: override CAPS */
void qos_set_caps(sv *caps);
void qos_set_caps(sv *caps)
{
	CAPS_dscp_table = caps && sv_has(caps, "dscp_table") ? sv_getb(caps, "dscp_table") : 1;
	CAPS_ingress_priority = caps && sv_has(caps, "ingress_priority") ? sv_getb(caps, "ingress_priority") : 1;
	CAPS_dsa_pri_queue = caps && sv_has(caps, "dsa_pri_queue") ? sv_getb(caps, "dsa_pri_queue") : 1;
}
#define PIRL_RES 3
#define INGRESS_TYPES (1 + 2 + 4 + 16)
static const char *PORT_OPTIONS[] = { "qos_trust", "qos_prefer", "qos_default", "qos_pcp_queue", "qos_sched", "egress_rate", "egress_mode", "ingress_rate", "ingress_burst" };
#define NPO 9
static int trust_val(const char *s) { return streq(s, "none") ? 0 : streq(s, "pcp") ? 1 : streq(s, "dscp") ? 2 : streq(s, "both") ? 3 : -1; }
static int mode_val(const char *s) { return streq(s, "l1") ? 1 : streq(s, "l2") ? 2 : streq(s, "l3") ? 3 : 0; }

void qos_allow(sv *t) { for (int i = 0; i < NPO; i++) sv_set(t, PORT_OPTIONS[i], sv_bool(1)); }

/* int(s,lo,hi): '^%d+$' within range, floored; else NAN */
static double qint(sv *s, double lo, double hi)
{
	const char *t = sv_s(s);
	if (!t || !m_digits(t)) return NAN;
	double n = tonum(t);
	if (n < lo || n > hi) return NAN;
	return floor(n);
}

int qos_egress_words(double kbps, double *dec, double *word, const char **why)
{
	if (!(kbps > 0) || fmod(kbps, 1) != 0) { *why = "invalid-rate"; return 0; }
	double d;
	if (kbps < 1000) { if (fmod(kbps, 64) != 0) { *why = "not-a-rate-step (64k steps below 1M)"; return 0; } d = kbps / 64; }
	else if (kbps <= 100000) { if (fmod(kbps, 1000) != 0) { *why = "not-a-rate-step (1M steps up to 100M)"; return 0; } d = kbps / 1000; }
	else if (kbps <= 1000000) { if (fmod(kbps, 10000) != 0) { *why = "not-a-rate-step (10M steps up to 1G)"; return 0; } d = kbps / 10000; }
	else if (kbps <= 10000000) { if (fmod(kbps, 100000) != 0) { *why = "not-a-rate-step (100M steps above 1G)"; return 0; } d = kbps / 100000; }
	else { *why = "rate-out-of-range"; return 0; }
	d = floor(d);
	double num = 8000000 * d;
	*dec = d;
	*word = floor(num / (16 * kbps)) + (fmod(num, 16 * kbps) != 0 ? 1 : 0);
	return 1;
}

static sv *pairs_list(sv *value, const char *what, int maxk, int maxv)
{
	if (sv_isnil(value)) return NULL;
	CHK(sv_istable(value), "use UCI list entries for %s", what);
	sv *out = sv_obj();
	for (int i = 0; i < sv_len(value); i++) {
		sv *e = sv_at(value, i);
		const char *s = sv_s(e);
		char k[32] = "", v[32] = "";
		int ok = 0;
		if (s) {
			const char *c = strchr(s, ':');
			if (c && c > s && (size_t)(c - s) < sizeof k && strlen(c + 1) < sizeof v) {
				memcpy(k, s, (size_t)(c - s)); k[c - s] = 0; strcpy(v, c + 1);
				ok = m_digits(k) && m_digits(v);
			}
		}
		CHK(ok && tonum(k) <= maxk && tonum(v) <= maxv, "%s entries are \"N:queue\" with N 0..%d, queue 0..%d: %s", what, maxk, maxv,
		    s ? s : sv_is(e, SV_NUM) ? NUMTXT(e->u.n) : sv_is(e, SV_BOOL) ? (e->u.b ? "true" : "false") : "table");
		double kk = floor(tonum(k)), vv = floor(tonum(v));
		CHK(!sv_has(out, NUMTXT(kk)), "%s lists %s twice", what, NUMTXT(kk));
		sv_set(out, NUMTXT(kk), sv_num(vv));
	}
	CHK(sv_is_seq(value), "sparse %s list", what);
	return out;
}

static sv *read_port(sv *s, const char *name)
{
	int any = 0;
	for (int i = 0; i < NPO; i++) if (!sv_isnil(sv_get(s, PORT_OPTIONS[i]))) any = 1;
	if (!any) return NULL;
	sv *p = sv_obj();
	int npu = bd_is_npu(BD, name);
	if (npu)
		for (int i = 0; i < NPO; i++)
			CHK(sv_isnil(sv_get(s, PORT_OPTIONS[i])) || !strcmp(PORT_OPTIONS[i], "egress_rate"),
			    "%s is not supported on %s (not-supported-on-npu-port: the port does not pass the switch chip)", PORT_OPTIONS[i], name);
	sv *v;
	if (!sv_isnil(v = sv_get(s, "qos_trust"))) { CHK(trust_val(sv_s(v)) >= 0, "%s: qos_trust must be none, pcp, dscp or both", name); sv_set(p, "trust", sv_copy(v)); }
	if (!sv_isnil(v = sv_get(s, "qos_prefer"))) { CHK(val_is(v, "pcp") || val_is(v, "dscp"), "%s: qos_prefer must be pcp or dscp", name); sv_set(p, "prefer", sv_copy(v)); }
	if (!sv_isnil(v = sv_get(s, "qos_default"))) { double d = qint(v, 0, 7); CHK(!isnan(d), "%s: qos_default must be 0..7", name); sv_set(p, "default", sv_num(d)); }
	sv_set(p, "pcp", pairs_list(sv_get(s, "qos_pcp_queue"), ar_printf("%s qos_pcp_queue", name), 7, 7));
	if (!sv_isnil(v = sv_get(s, "qos_sched"))) {
		const char *t = sv_s(v);
		int n = -1;
		if (streq(t, "wrr")) n = 0;
		else if (streq(t, "strict")) n = 7;
		else if (t && !strncmp(t, "strict", 6) && t[6] >= '1' && t[6] <= '6' && !t[7]) n = t[6] - '0';
		CHK(n >= 0, "%s: qos_sched must be wrr, strict or strict1..strict6", name);
		sv_set(p, "sched", sv_num(n));
		sv_set(p, "sched_name", sv_copy(v));
	}
	const bd_port *bp = bd_port_of(BD, name);
	int max = bp ? bp->max_mbps : 0;
	if (!sv_isnil(v = sv_get(s, "egress_rate"))) {
		double e = qint(v, 1, 10000000);
		CHK(!isnan(e), "%s: egress_rate must be kbit/s 64..10000000", name);
		sv_set(p, "egress", sv_num(e));
		double dec, word; const char *why = NULL;
		int ok = qos_egress_words(e, &dec, &word, &why);
		CHK(npu || ok, "%s: egress_rate %s: %s", name, NUMTXT(e), why ? why : "nil");
		CHK(!max || e <= max * 1000.0, "%s: egress_rate above the port speed (%s Mbit/s)", name, max ? NUMTXT(max) : "nil");
	}
	if (!sv_isnil(v = sv_get(s, "egress_mode"))) {
		CHK(mode_val(sv_s(v)), "%s: egress_mode must be l1, l2 or l3", name);
		CHK(!sv_isnil(sv_get(s, "egress_rate")), "%s: egress_mode needs egress_rate", name);
		sv_set(p, "egress_mode", sv_copy(v));
	}
	if (!sv_isnil(v = sv_get(s, "ingress_rate"))) {
		double e = qint(v, 64, 10000000);
		CHK(!isnan(e), "%s: ingress_rate must be kbit/s 64..10000000", name);
		sv_set(p, "ingress", sv_num(e));
		CHK(!max || e <= max * 1000.0, "%s: ingress_rate above the port speed (%s Mbit/s)", name, max ? NUMTXT(max) : "nil");
	}
	if (!sv_isnil(v = sv_get(s, "ingress_burst"))) {
		CHK(!sv_isnil(sv_get(s, "ingress_rate")), "%s: ingress_burst needs ingress_rate", name);
		double b = qint(v, 1600, 8000000);
		CHK(!isnan(b), "%s: ingress_burst must be 1600..8000000 bytes", name);
		sv_set(p, "burst", sv_num(b));
	}
	return p;
}

static void read_global(sv *s, sv *out)
{
	int nk; const char **ks = sv_sorted_keys(s, &nk);
	for (int i = 0; i < nk; i++)
		CHK(ks[i][0] == '.' || !strcmp(ks[i], "dscp_queue") || !strcmp(ks[i], "ingress_method") || !strcmp(ks[i], "unconfirmed"), "unknown option %s in qos section", ks[i]);
	sv *u = sv_get(s, "unconfirmed"), *m = sv_get(s, "ingress_method");
	CHK(sv_isnil(u) || is01(u), "qos unconfirmed must be 0 or 1");
	CHK(sv_isnil(m) || val_is(m, "types") || val_is(m, "priority"), "qos ingress_method must be types or priority");
	sv_set(out, "unconfirmed", sv_bool(val_is(u, "1")));
	sv_set(out, "ingress_method", sv_str(sv_isnil(m) ? "types" : sv_s(m)));
	sv_set(out, "dscp", pairs_list(sv_get(s, "dscp_queue"), "qos dscp_queue", 63, 7));
}

static double step_down(double kbps)
{
	if (!(kbps >= 64)) return NAN;
	if (kbps < 1000) return floor(kbps / 64) * 64;
	if (kbps <= 100000) return floor(kbps / 1000) * 1000;
	if (kbps <= 1000000) return floor(kbps / 10000) * 10000;
	return floor(kbps / 100000) * 100000;
}
static double pp2_cbs(double kbps) { double c = floor(kbps / 2000); if (c > 4096) c = 4096; return c < 64 ? 64 : c; }
static double max_kbps(const char *name) { const bd_port *p = bd_port_of(BD, name); if (p) return (p->max_mbps ? p->max_mbps : 10000) * 1000.0; return 10000000; }

static sv *read_wan(sv *s, const char *name)
{
	static const char *W[] = { "interface", "port", "mode", "upload", "download", "download_port", "priority" };
	int nk; const char **ks = sv_sorted_keys(s, &nk);
	for (int i = 0; i < nk; i++) {
		int ok = ks[i][0] == '.';
		for (int k = 0; k < 7; k++) if (!strcmp(ks[i], W[k])) ok = 1;
		CHK(ok, "wan_qos %s: unknown option %s", name, ks[i]);
	}
	sv *w = sv_obj();
	sv_set(w, "name", sv_str(name));
	sv_set(w, "mode", sv_has(s, "mode") ? sv_copy(sv_get(s, "mode")) : sv_str("hardware"));
	sv_set(w, "interface", sv_copy(sv_get(s, "interface")));
	sv_set(w, "port", sv_copy(sv_get(s, "port")));
	sv_set(w, "download_port", sv_copy(sv_get(s, "download_port")));
	sv_set(w, "priority", sv_has(s, "priority") ? sv_copy(sv_get(s, "priority")) : sv_str("off"));
	sv *mode = sv_get(w, "mode"), *pri = sv_get(w, "priority"), *itf = sv_get(w, "interface");
	CHK(val_is(mode, "hardware") || val_is(mode, "sqm") || val_is(mode, "off"), "wan_qos %s: mode must be hardware, sqm or off", name);
	CHK(val_is(pri, "off") || val_is(pri, "strict") || val_is(pri, "wrr"), "wan_qos %s: priority must be off, strict or wrr", name);
	CHK(sv_isnil(itf) || m_word(sv_s(itf)), "wan_qos %s: invalid interface", name);
	if (sv_has(s, "upload")) { double u = qint(sv_get(s, "upload"), 100, 10000000); CHK(!isnan(u), "wan_qos %s: upload must be kbit/s 100..10000000", name); sv_set(w, "upload", sv_num(u)); }
	if (sv_has(s, "download")) { double u = qint(sv_get(s, "download"), 100, 10000000); CHK(!isnan(u), "wan_qos %s: download must be kbit/s 100..10000000", name); sv_set(w, "download", sv_num(u)); }
	const char *port = sv_gets(w, "port"), *dp = sv_gets(w, "download_port");
	if (val_is(mode, "hardware")) {
		CHK(port && bd_front(BD, port) >= 0, "wan_qos %s: port must be a front-panel port", name);
		CHK(sv_isnil(sv_get(w, "download_port")) || (bd_front(BD, dp) >= 0 && strcmp(dp, port)), "wan_qos %s: download_port must be another front-panel port", name);
		CHK(sv_isnil(sv_get(w, "download_port")) || sv_has(w, "download"), "wan_qos %s: download_port needs download", name);
	} else {
		CHK(!val_is(mode, "sqm") || sv_truthy(itf) || sv_truthy(sv_get(w, "port")), "wan_qos %s: mode sqm needs port or interface", name);
		CHK(sv_isnil(sv_get(w, "port")) || bd_front(BD, port) >= 0, "wan_qos %s: port must be a front-panel port", name);
	}
	return w;
}

struct mw { sv *out, *w; };
static void mw_set(struct mw *m, const char *pname, const char *key, sv *val)
{
	sv *ports = sv_get(m->out, "ports");
	sv *p = sv_get(ports, pname);
	if (!p) { p = sv_obj(); sv_set(ports, pname, p); }
	const char *wn = sv_gets(m->w, "name");
	sv *pw = sv_get(p, "wan");
	CHK(sv_isnil(sv_get(p, key)) || (pw && streq(sv_gets(pw, key), wn) && sv_equal(sv_get(p, key), val)),
	    "%s: %s is set both by a port section/other wan_qos and by wan_qos %s", pname, key, wn);
	sv_set(p, key, val);
	if (!pw) { pw = sv_obj(); sv_set(p, "wan", pw); }
	sv_set(pw, key, sv_str(wn));
}
static double mw_egress(struct mw *m, const char *pname, double kbps)
{
	double cap = max_kbps(pname);
	double v = kbps < cap ? kbps : cap;
	if (!bd_is_npu(BD, pname)) v = step_down(v);
	CHK(!isnan(v), "wan_qos %s: rate %s too small for %s", sv_gets(m->w, "name"), NUMTXT(kbps), pname);
	mw_set(m, pname, "egress", sv_num(v));
	return v;
}
static void merge_wan(sv *out, sv *w)
{
	struct mw m = { out, w };
	sv *rep = sv_obj(), *notes = sv_arr();
	const char *port = sv_gets(w, "port"), *dp = sv_gets(w, "download_port");
	sv_set(rep, "mode", sv_str("hardware"));
	sv_set(rep, "port", sv_copy(sv_get(w, "port")));
	sv_set(rep, "interface", sv_copy(sv_get(w, "interface")));
	sv_set(rep, "priority", sv_copy(sv_get(w, "priority")));
	sv_set(rep, "notes", notes);
	int npu = bd_is_npu(BD, port);
	if (sv_has(w, "upload")) {
		sv_set(rep, "upload", sv_num(mw_egress(&m, port, sv_n(sv_get(w, "upload"), 0))));
		sv_set(rep, "upload_path", sv_str(npu ? "npu-pp2-hw" : "asic-hw"));
	}
	if (sv_has(w, "download")) {
		double dl = sv_n(sv_get(w, "download"), 0);
		if (dp) {
			sv_set(rep, "download", sv_num(mw_egress(&m, dp, dl)));
			sv_set(rep, "download_path", sv_strf("egress:%s", dp));
			sv_push(notes, sv_strf("download-port-shapes-all-traffic-leaving-%s", dp));
		} else if (!npu) {
			double cap = max_kbps(port);
			sv_set(rep, "download", sv_num(dl < cap ? dl : cap));
			mw_set(&m, port, "ingress", sv_copy(sv_get(rep, "download")));
			sv_set(rep, "download_path", sv_str("asic-ingress-policer"));
		} else {
			sv_set(rep, "download_path", sv_str("none"));
			sv_push(notes, sv_str("download-not-limited: no NPU ingress policer (set download_port)"));
		}
	}
	if (!val_is(sv_get(w, "priority"), "off")) {
		int any = 0;
		const char *pn[2] = { port, dp };
		for (int i = 0; i < 2; i++) {
			if (pn[i] && !bd_is_npu(BD, pn[i])) {
				mw_set(&m, pn[i], "trust", sv_str("dscp"));
				mw_set(&m, pn[i], "sched", sv_num(val_is(sv_get(w, "priority"), "strict") ? 7 : 0));
				mw_set(&m, pn[i], "sched_name", sv_copy(sv_get(w, "priority")));
				any = 1;
			}
		}
		if (npu) sv_push(notes, sv_str("upload-priority-unavailable: NPU line ports have no class queues (TX queue = worker core)"));
		sv_set(rep, "priority_path", sv_str(any ? "asic-queues" : "none"));
		sv_set(out, "dscp_pri", sv_bool(sv_getb(out, "dscp_pri") || any));
	}
	sv_set(sv_get(out, "wan"), sv_gets(w, "name"), rep);
}

sv *qos_read(sv *sections)
{
	sv *out = sv_obj(), *ports = sv_obj(), *global = sv_obj(), *wan = sv_obj(), *wans = sv_arr();
	sv_set(global, "unconfirmed", sv_bool(0));
	sv_set(global, "ingress_method", sv_str("types"));
	sv_set(out, "ports", ports); sv_set(out, "global", global); sv_set(out, "wan", wan);
	int seen = 0;
	for (int i = 0; i < sv_len(sections); i++) {
		sv *s = sv_at(sections, i);
		const char *t = sv_gets(s, ".type"), *name = sv_gets(s, ".name");
		if (streq(t, "port") && name && bd_front(BD, name) >= 0) sv_set(ports, name, read_port(s, name));
		else if (streq(t, "qos")) { CHK(!seen, "multiple qos sections"); seen = 1; read_global(s, global); }
		else if (streq(t, "wan_qos")) {
			sv *nm = sv_get(s, ".name");
			sv_push(wans, read_wan(s, sv_s(nm) ? sv_s(nm) : sv_is(nm, SV_NUM) ? NUMTXT(nm->u.n) : "nil"));
		}
	}
	for (int i = 0; i < sv_len(wans); i++) {
		sv *w = sv_at(wans, i);
		if (val_is(sv_get(w, "mode"), "hardware")) merge_wan(out, w);
		else {
			sv *r = sv_obj();
			sv_set(r, "mode", sv_copy(sv_get(w, "mode"))); sv_set(r, "interface", sv_copy(sv_get(w, "interface")));
			sv_set(r, "port", sv_copy(sv_get(w, "port"))); sv_set(r, "priority", sv_copy(sv_get(w, "priority")));
			sv_set(r, "notes", sv_arr());
			sv_set(wan, sv_gets(w, "name"), r);
		}
	}
	return out;
}
/* Enabled sqm queues with script npu.qos (sqm UCI sections): [{device, up, down}]. A direction counts unless
 * its rate is 0 (sqm-scripts shapes at a default rate when the option is missing). */
sv *qos_npu_wanted(sv *sections)
{
	sv *l = sv_arr();
	for (int i = 0; i < sv_len(sections); i++) {
		sv *s = sv_at(sections, i);
		if (!streq(sv_gets(s, ".type"), "queue") || !val_is(sv_get(s, "enabled"), "1") || !val_is(sv_get(s, "script"), "npu.qos") || !sv_gets(s, "interface")) continue;
		sv *x = sv_obj();
		sv_set(x, "device", sv_str(sv_gets(s, "interface")));
		sv_set(x, "up", sv_bool(!val_is(sv_get(s, "upload"), "0"))); sv_set(x, "down", sv_bool(!val_is(sv_get(s, "download"), "0")));
		sv_push(l, x);
	}
	return l;
}
/* 1: frames of the Linux device dev leave through front port `port`, as far as the network config tells:
 * the port itself, a VLAN device on it, a bridge or bond with it, or the device of an interface (pppoe-wan,
 * map-wan) that stands on one of those. A tunnel interface with neither device nor tunlink follows the
 * route: any port. */
static int dev_on_port(sv *net, const char *dev, const char *port, int depth);
static int any_on_port(sv *net, sv *v, const char *port, int depth)
{
	if (sv_s(v)) {   /* one name, or the space-separated form */
		const char *p = sv_s(v);
		while (*p) {
			size_t n = strcspn(p, " ");
			if (n && dev_on_port(net, ar_printf("%.*s", (int)n, p), port, depth)) return 1;
			p += n + (p[n] == ' ');
		}
		return 0;
	}
	for (int i = 0; i < sv_len(v); i++) if (dev_on_port(net, sv_s(sv_at(v, i)), port, depth)) return 1;
	return 0;
}
static int itf_on_port(sv *net, sv *s, const char *port, int depth)
{
	static const char *const U[] = { "device", "ifname", "slaves" };
	int told = 0;
	for (int k = 0; k < 3; k++) if (sv_truthy(sv_get(s, U[k]))) { told = 1; if (any_on_port(net, sv_get(s, U[k]), port, depth)) return 1; }
	sv *t = sv_gets(s, "tunlink") ? sv_get(net, sv_gets(s, "tunlink")) : NULL;
	if (t && depth < 8) return itf_on_port(net, t, port, depth + 1);
	return !told;
}
static int dev_on_port(sv *net, const char *dev, const char *port, int depth)
{
	if (!dev || depth > 8) return 0;
	if (streq(dev, port)) return 1;
	if (bd_front(BD, dev) >= 0) return 0;
	const char *dash = strchr(dev, '-'), *dot = strrchr(dev, '.');
	for (int i = 0; i < sv_nkeys(net); i++) {
		sv *s = sv_val(net, i);
		if (streq(sv_gets(s, ".type"), "device") && streq(sv_gets(s, "name"), dev))
			return any_on_port(net, sv_get(s, "ports"), port, depth + 1) || any_on_port(net, sv_get(s, "ifname"), port, depth + 1);
	}
	for (int i = 0; dash && i < sv_nkeys(net); i++) {
		sv *s = sv_val(net, i);
		if (streq(sv_gets(s, ".type"), "interface") && streq(dash + 1, sv_gets(s, ".name"))) return itf_on_port(net, s, port, depth + 1);
	}
	return dot && dot > dev ? dev_on_port(net, ar_printf("%.*s", (int)(dot - dev), dev), port, depth + 1) : 0;
}
/* What npud shapes on switch ports (facts npu_shaped): a hardware wan_qos does not shape that traffic on the
 * chip as well. Once npud has answered, a direction is the NPU's when an entry for the port and direction takes
 * every frame (code -1), the wan_qos's interface, or (no interface) the port's untagged frames. Before that it
 * is held back when an enabled npu.qos queue is on a device that stands on the port. Priority queues stay. */
static int npu_dir(sv *shaped, sv *net, const char *port, const char *dir, const char *itf)
{
	if (!sv_getb(shaped, "known")) {
		sv *w = sv_get(shaped, "wanted");
		for (int i = 0; i < sv_len(w); i++)
			if (sv_getb(sv_at(w, i), dir) && dev_on_port(net, sv_gets(sv_at(w, i), "device"), port, 0)) return 1;
		return 0;
	}
	sv *l = sv_get(shaped, "entries");
	for (int i = 0; i < sv_len(l); i++) {
		sv *e = sv_at(l, i);
		double c = sv_n(sv_get(e, "code"), -1);
		if (streq(sv_gets(e, "port"), port) && streq(sv_gets(e, "dir"), dir) &&
		    (c == -1 || (itf ? streq(sv_gets(e, "interface"), itf) : c == 0))) return 1;
	}
	return 0;
}
void qos_supersede(sv *q, sv *shaped, sv *net)
{
	sv *wan = sv_get(q, "wan"), *ports = sv_get(q, "ports");
	int nk; const char **names = sv_sorted_keys(wan, &nk);
	for (int i = 0; i < nk; i++) {
		sv *rep = sv_get(wan, names[i]);
		const char *port = sv_gets(rep, "port"), *itf = sv_gets(rep, "interface");
		if (!port || !val_is(sv_get(rep, "mode"), "hardware")) continue;
		const char *dp = NULL;
		if (sv_gets(rep, "download_path") && !strncmp(sv_gets(rep, "download_path"), "egress:", 7)) dp = sv_gets(rep, "download_path") + 7;
		/* {direction, port the chip shapes it on, its option} */
		const char *dir[2] = { "up", "down" }, *on[2] = { port, dp ? dp : port }, *key[2] = { "egress", dp ? "egress" : "ingress" };
		const char *path[2] = { "upload_path", "download_path" };
		int any = 0;
		for (int k = 0; k < 2; k++) {
			sv *p = sv_get(ports, on[k]), *pw = sv_get(p, "wan");
			if (!streq(sv_gets(pw, key[k]), names[i]) || !npu_dir(shaped, net, port, dir[k], itf)) continue;
			sv_set(p, key[k], NULL); sv_set(pw, key[k], NULL);
			sv_set(rep, path[k], sv_str("superseded-by-npu-sqm"));
			any = 1;
		}
		if (any) sv_push(sv_get(rep, "notes"), sv_str("superseded-by-npu-sqm"));
	}
}
sv *qos_from_ubus(sv *reply)
{
	CHK(sv_istable(reply) && sv_istable(sv_get(reply, "values")), "invalid UCI reply");
	sv *values = sv_get(reply, "values");
	sv *list = sv_arr();
	int nk; const char **ks = sv_sorted_keys(values, &nk);
	for (int i = 0; i < nk; i++) if (sv_istable(sv_get(values, ks[i]))) sv_push(list, sv_get(values, ks[i]));
	sv *r = sv_obj();
	sv *vv = sv_obj();
	for (int i = 0; i < sv_len(list); i++) sv_set(vv, ar_printf("%08d", i), sv_at(list, i));
	sv_set(r, "values", vv);
	return qos_read(uci_sections(r, "QoS: invalid UCI reply"));
}

static sv *cell(const char *k, int port)
{
	sv *c = sv_obj();
	sv_set(c, "k", sv_str(k)); sv_set(c, "port", sv_num(port));
	return c;
}
sv *qos_compile(sv *q)
{
	sv *g = sv_get(q, "global");
	if (!g) g = sv_obj();
	sv *out = sv_obj(), *cells = sv_arr(), *pirl = sv_obj(), *report = sv_obj(), *refused = sv_arr(), *dscp_ports = sv_arr(), *pp2 = sv_obj();
	sv *wan = sv_get(q, "wan") ? sv_get(q, "wan") : sv_obj();
	sv_set(out, "cells", cells); sv_set(out, "pirl", pirl); sv_set(out, "report", report); sv_set(out, "refused", refused);
	sv_set(out, "dscp_ports", dscp_ports); sv_set(out, "pp2", pp2); sv_set(out, "wan", wan);
#define ADD(item, c, val) do { sv_set((c), "item", sv_str(item)); sv_set((c), "value", sv_num(floor(val))); sv_push(cells, (c)); } while (0)
#define REFUSE(nm, opt, why) do { sv *r_ = sv_obj(); sv_set(r_, "port", sv_str(nm)); sv_set(r_, "option", sv_str(opt)); sv_set(r_, "reason", sv_str(why)); sv_push(refused, r_); } while (0)
	sv *qp = sv_get(q, "ports");
	int nk; const char **names = sv_sorted_keys(qp, &nk);
	for (int i = 0; i < nk; i++) {
		const char *name = names[i];
		sv *p = sv_get(qp, name);
		if (sv_isnil(p)) continue;
		int chip = bd_asic(BD, name);
		sv *pw = sv_get(p, "wan");
		if (!chip) {
			if (sv_has(p, "egress")) {
				double e = sv_n(sv_get(p, "egress"), 0);
				sv *x = sv_obj();
				sv_set(x, "dpdk", sv_num(bd_npu_dpdk(BD, name))); sv_set(x, "kbps", sv_num(e)); sv_set(x, "cbs", sv_num(pp2_cbs(e)));
				sv_set(pp2, name, x);
				sv *r = sv_obj();
				sv_set(r, "path", sv_str("npu-pp2-hw")); sv_set(r, "egress_rate", sv_num(e)); sv_set(r, "egress_burst_kb", sv_num(pp2_cbs(e)));
				sv_set(r, "wan", pw ? sv_copy(sv_get(pw, "egress")) : NULL);
				sv_set(report, name, r);
			} else { sv *r = sv_obj(); sv_set(r, "path", sv_str("none")); sv_set(report, name, r); }
			continue;
		}
		sv *r = sv_obj();
		sv_set(r, "path", sv_str("asic-hw"));
		sv_set(r, "wan", pw);
		const char *ITEM_trust = ar_printf("%d:trust", chip);
		if (sv_has(p, "trust")) {
			sv *c = cell("field", chip); sv_set(c, "reg", sv_num(4)); sv_set(c, "mask", sv_num(0x30));
			ADD(ITEM_trust, c, trust_val(sv_gets(p, "trust")) * 16);
			sv_set(r, "trust", sv_copy(sv_get(p, "trust")));
		}
		if (sv_has(p, "prefer")) {
			sv *c = cell("field", chip); sv_set(c, "reg", sv_num(4)); sv_set(c, "mask", sv_num(0x40));
			ADD(ar_printf("%d:prefer", chip), c, val_is(sv_get(p, "prefer"), "pcp") ? 64 : 0);
			sv_set(r, "prefer", sv_copy(sv_get(p, "prefer")));
		}
		double queue[8];
		sv *pcp = sv_get(p, "pcp");
		for (int k = 0; k < 8; k++) { sv *x = sv_geti(pcp, k); queue[k] = pcp && !sv_isnil(x) ? x->u.n : k; }
		if (pcp) {
			static const int T[] = { 0, 4 };
			for (int t = 0; t < 2; t++) for (int k = 0; k < 8; k++) {
				sv *c = cell("ieee", chip); sv_set(c, "table", sv_num(T[t])); sv_set(c, "ptr", sv_num(k)); sv_set(c, "mask", sv_num(0xf0));
				ADD(ar_printf("%d:pcp", chip), c, queue[k] * 16);
			}
			sv *pq = sv_arr();
			for (int k = 0; k < 8; k++) sv_push(pq, sv_num(queue[k]));
			sv_set(r, "pcp_queue", pq);
		}
		if (sv_has(p, "default")) {
			int d = (int)sv_n(sv_get(p, "default"), 0);
			sv *c = cell("field", chip); sv_set(c, "reg", sv_num(7)); sv_set(c, "mask", sv_num(0xe000));
			ADD(ar_printf("%d:default", chip), c, d * 8192.0);
			c = cell("field", chip); sv_set(c, "reg", sv_num(8)); sv_set(c, "mask", sv_num(0x7));
			ADD(ar_printf("%d:default", chip), c, queue[d]);
			sv_set(r, "default", sv_num(d)); sv_set(r, "default_queue", sv_num(queue[d]));
		}
		if (sv_has(p, "sched")) {
			sv *c = cell("qctrl", chip); sv_set(c, "ptr", sv_num(0)); sv_set(c, "mask", sv_num(0xff));
			ADD(ar_printf("%d:sched", chip), c, sv_n(sv_get(p, "sched"), 0));
			sv_set(r, "sched", sv_copy(sv_get(p, "sched_name")));
		}
		if (sv_has(p, "egress")) {
			double e = sv_n(sv_get(p, "egress"), 0), dec, word; const char *why;
			qos_egress_words(e, &dec, &word, &why);
			const char *em = sv_gets(p, "egress_mode");
			int mode = mode_val(em ? em : "l2");
			sv *c = cell("field", chip); sv_set(c, "reg", sv_num(9)); sv_set(c, "mask", sv_num(0x7f));
			ADD(ar_printf("%d:egress", chip), c, dec);
			c = cell("field", chip); sv_set(c, "reg", sv_num(10)); sv_set(c, "mask", sv_num(0xffff));
			ADD(ar_printf("%d:egress", chip), c, mode * 16384.0 + word);
			sv_set(r, "egress_rate", sv_num(e)); sv_set(r, "egress_mode", sv_str(em ? em : "l2"));
		}
		if (sv_has(p, "ingress")) {
			double ing = sv_n(sv_get(p, "ingress"), 0);
			double burst;
			if (sv_has(p, "burst")) burst = sv_n(sv_get(p, "burst"), 0);
			else {
				storm_setup s0; const char *w0;
				int ok0 = storm_custom_setup(ing, 1600, 2, &s0, &w0);
				burst = floor(ing * 1000 / 8 * 0.25);
				if (burst < 16000) burst = 16000;
				if (ok0) { double lim = floor(0xFFFFFF / s0.inc) - 1; if (lim < burst) burst = lim; if (burst < 1600) burst = 1600; }
			}
			storm_setup st; const char *why = NULL;
			int ok = storm_custom_setup(ing, burst, 2, &st, &why);
			CHK(ok, "%s: ingress_rate %s: %s", name, NUMTXT(ing), why);
			sv *w = NULL;
			if (val_is(sv_get(g, "ingress_method"), "priority")) {
				if (CAPS_ingress_priority || sv_getb(g, "unconfirmed")) { w = storm_resource_words(0, &st, 2); w->u.a.v[1] = sv_num(255); }
				else REFUSE(name, "ingress_method=priority", "unconfirmed on hardware (set qos.unconfirmed=1 to measure)");
			}
			if (!w) w = storm_resource_words(INGRESS_TYPES, &st, 2);
			sv *e = sv_obj();
			sv_set(e, "port", sv_num(chip)); sv_set(e, "res", sv_num(PIRL_RES)); sv_set(e, "words", w); sv_set(e, "rate", sv_num(ing)); sv_set(e, "burst", sv_num(burst));
			sv_set(pirl, ar_printf("%d:%d", chip, PIRL_RES), e);
			sv_set(r, "ingress_rate", sv_num(ing)); sv_set(r, "ingress_burst", sv_num(burst));
			sv_set(r, "ingress_method", sv_str(sv_n(sv_at(w, 0), -1) == 0 ? "priority" : "types"));
		}
		sv *dscp = sv_get(g, "dscp");
		if (dscp && (val_is(sv_get(p, "trust"), "dscp") || val_is(sv_get(p, "trust"), "both"))) {
			if (CAPS_dscp_table || sv_getb(g, "unconfirmed")) {
				for (int d = 0; d <= 63; d++) {
					sv *qd = sv_geti(dscp, d);
					if (!sv_isnil(qd)) {
						sv *c = cell("dscp", chip); sv_set(c, "ptr", sv_num(d)); sv_set(c, "mask", sv_num(0xf0));
						ADD(ar_printf("%d:dscp", chip), c, qd->u.n * 16);
					}
				}
				sv_push(dscp_ports, sv_num(chip));
				sv_set(r, "dscp_queue", sv_bool(1));
			} else REFUSE(name, "dscp_queue", "unconfirmed on hardware: port register 0x17 format (set qos.unconfirmed=1 to measure)");
		}
		sv_set(report, name, r);
	}
	if (sv_getb(q, "dscp_pri") && !(CAPS_dsa_pri_queue || sv_getb(g, "unconfirmed")))
		REFUSE("*", "wan_qos priority (NPU dscp-pri)", "unconfirmed on hardware: FROM_CPU DSA PRI -> chip queue (set qos.unconfirmed=1 to measure)");
	else if (sv_getb(q, "dscp_pri")) {
		sbuf t = { 0 };
		sv *dscp = sv_get(g, "dscp");
		for (int d = 0; d <= 63; d++) { sv *x = sv_geti(dscp, d); sb_printf(&t, "%02x", (int)(dscp && !sv_isnil(x) ? x->u.n : floor(d / 8.0))); }
		sv_set(out, "dscp_pri", sv_str(sb_done(&t)));
	}
	if (sv_nkeys(pp2) == 0) sv_set(out, "pp2", NULL);
	if (sv_nkeys(wan) == 0) sv_set(out, "wan", NULL);
	return out;
#undef ADD
#undef REFUSE
}
