#include "sqm_npu.h"
#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Tiers on in this build: NPUD_SQM_TIERS (package Makefile, CMakeLists.txt) names those that passed on the
 * device; none by default. */
#ifndef NPUD_SQM_TIER_plain
#define NPUD_SQM_TIER_plain 0
#endif
#ifndef NPUD_SQM_TIER_vlan
#define NPUD_SQM_TIER_vlan 0
#endif
#ifndef NPUD_SQM_TIER_pppoe
#define NPUD_SQM_TIER_pppoe 0
#endif
#ifndef NPUD_SQM_TIER_port0
#define NPUD_SQM_TIER_port0 0
#endif
#ifndef NPUD_SQM_TIER_tunnel
#define NPUD_SQM_TIER_tunnel 0
#endif
#ifndef NPUD_SQM_TIER_bond
#define NPUD_SQM_TIER_bond 0
#endif
#ifndef NPUD_SQM_TIER_diffserv
#define NPUD_SQM_TIER_diffserv 0
#endif
int sqm_tier[SQM_NTIER] = { [SQM_PLAIN] = NPUD_SQM_TIER_plain, [SQM_VLAN] = NPUD_SQM_TIER_vlan, [SQM_PPPOE] = NPUD_SQM_TIER_pppoe,
	[SQM_PORT0] = NPUD_SQM_TIER_port0, [SQM_TUNNEL] = NPUD_SQM_TIER_tunnel, [SQM_BOND] = NPUD_SQM_TIER_bond, [SQM_DIFFSERV] = NPUD_SQM_TIER_diffserv };
const char *const sqm_tier_name[SQM_NTIER] = { "plain", "vlan", "pppoe", "port0", "tunnel", "bond", "diffserv" };

#define F_ECN 1
#define F_WASH 2
#define F_INGRESS 4
#define F_DS_SHIFT 4

/* number, numeric string, or "" (0) */
static int num_of(const lt *v, double *out)
{
	if (!v) { *out = 0; return 0; }
	if (lt_isnum(v)) { *out = lt_n(v); return 0; }
	if (!lt_isstr(v)) return -1;
	if (!lt_slen(v)) { *out = 0; return 0; }
	return lt_str2num(lt_s(v), lt_slen(v), out) ? 0 : -1;
}

static int unit_split(const char *s, double *v, const char **unit)
{
	char *e;
	if (!*s) return -1;
	*v = strtod(s, &e);
	if (e == s || *v < 0) return -1;
	*unit = e;
	return 0;
}
static int ieq(const char *a, const char *b) { return !strcasecmp(a, b); }

/* tc time: bare = us */
static int parse_time(const char *s, double *us)
{
	double v; const char *u;
	if (unit_split(s, &v, &u)) return -1;
	if (!*u || ieq(u, "us") || ieq(u, "usec") || ieq(u, "usecs")) *us = v;
	else if (ieq(u, "ms") || ieq(u, "msec") || ieq(u, "msecs")) *us = v * 1e3;
	else if (ieq(u, "s") || ieq(u, "sec") || ieq(u, "secs")) *us = v * 1e6;
	else return -1;
	*us = floor(*us + 0.5);
	return 0;
}
/* tc rate: bare = bit/s; result kbit/s */
static int parse_rate(const char *s, double *kbps)
{
	static const struct { const char *u; double m; } U[] = {
		{ "", 1 }, { "bit", 1 }, { "kbit", 1e3 }, { "mbit", 1e6 }, { "gbit", 1e9 }, { "tbit", 1e12 },
		{ "bps", 8 }, { "kbps", 8e3 }, { "mbps", 8e6 }, { "gbps", 8e9 }, { "tbps", 8e12 } };
	double v; const char *u;
	if (unit_split(s, &v, &u)) return -1;
	for (size_t i = 0; i < sizeof U / sizeof *U; i++)
		if (ieq(u, U[i].u)) { *kbps = floor(v * U[i].m / 1e3 + 0.5); return 0; }
	return -1;
}
/* tc size: bare = bytes, k/m/g binary */
static int parse_size(const char *s, double *bytes)
{
	double v; const char *u;
	if (unit_split(s, &v, &u)) return -1;
	if (!*u || ieq(u, "b")) *bytes = v;
	else if (ieq(u, "k") || ieq(u, "kb")) *bytes = v * 1024;
	else if (ieq(u, "m") || ieq(u, "mb")) *bytes = v * 1048576;
	else if (ieq(u, "g") || ieq(u, "gb")) *bytes = v * 1073741824.0;
	else return -1;
	return 0;
}
static int parse_int(const char *s, double *v)
{
	char *e;
	if (!*s) return -1;
	long n = strtol(s, &e, 10);
	if (*e) return -1;
	*v = (double)n;
	return 0;
}

/* tc-cake link-layer keywords: overhead added (raw resets), mpu (-1 kept), cell (-1 kept) */
static const struct { const char *k; int add, mpu, cell; } PRESET[] = {
	{ "raw", 0, -1, 0 }, { "conservative", 48, -1, 1 }, { "ethernet", 38, 84, 0 }, { "docsis", 18, 64, 0 },
	{ "ether-vlan", 4, -1, -1 }, { "pppoe-ptm", 30, -1, 2 }, { "bridged-ptm", 22, -1, 2 },
	{ "pppoa-vcmux", 10, -1, 1 }, { "pppoa-llc", 14, -1, 1 }, { "pppoe-vcmux", 32, -1, 1 }, { "pppoe-llcsnap", 40, -1, 1 },
	{ "bridged-vcmux", 24, -1, 1 }, { "bridged-llcsnap", 32, -1, 1 }, { "ipoa-vcmux", 8, -1, 1 }, { "ipoa-llcsnap", 16, -1, 1 },
	{ "atm", 0, -1, 1 }, { "ptm", 0, -1, 2 }, { "noatm", 0, -1, 0 } };
static const struct { const char *k; double us; } RTT[] = {
	{ "datacentre", 100 }, { "lan", 1000 }, { "metro", 10000 }, { "regional", 30000 }, { "internet", 100000 },
	{ "oceanic", 300000 }, { "satellite", 1000000 }, { "interplanetary", 3600000000.0 } };
static const char *const HOSTS[] = { "nat", "dual-srchost", "dual-dsthost", "triple-isolate", "srchost", "dsthost", "hosts", NULL };
static const char *const SILENT[] = { "besteffort", "flows", "flowblind", "nonat", "split-gso", "no-split-gso", "no-ack-filter", NULL };
static int in_list(const char *const *l, const char *s) { for (; *l; l++) if (!strcmp(*l, s)) return 1; return 0; }

typedef struct {
	double kbps, overhead, mpu, cell, quantum, target, interval, limit, rtt;
	int mode, cake, flags, ds, have_target, have_interval, have_quantum;
	int oh_set, raw;   /* cake: an overhead was given (counted from the IP header unless raw) */
} dirp;

static void too_big_limit(double frames, lt *warn, const char *what, const char *val)
{
	if (frames > SQM_LCORE_FRAMES) lt_push(warn, lt_strf("%s %s clamped to %d frames per core", what, val, SQM_LCORE_FRAMES));
}

/* eopts / iopts tokens; 0 or -1 and *err */
static int tokens(dirp *d, const char *opts, lt *warn, lt **err)
{
	char buf[1024], *save = NULL;
	snprintf(buf, sizeof buf, "%s", opts ? opts : "");
	char *tok[128]; int n = 0;
	for (char *p = strtok_r(buf, " \t\n", &save); p && n < 128; p = strtok_r(NULL, " \t\n", &save)) tok[n++] = p;
	for (int i = 0; i < n; i++) {
		const char *t = tok[i], *a = i + 1 < n ? tok[i + 1] : "";
		double v;
		int took = 0;
#define ARG(ok) do { if (!(ok)) { *err = lt_strf("invalid option value: %s %s", t, a); return -1; } took = 1; } while (0)
		if (!strcmp(t, "ack-filter") || !strcmp(t, "ack-filter-aggressive")) { *err = lt_strf("unsupported option: %s", t); return -1; }
		else if (!strcmp(t, "bandwidth")) { ARG(!parse_rate(a, &v) && v >= 1); d->kbps = v; }
		else if (!strcmp(t, "overhead")) { ARG(!parse_int(a, &v)); d->overhead = v; d->oh_set = 1; }
		else if (!strcmp(t, "mpu")) { ARG(!parse_int(a, &v) && v >= 0); d->mpu = v; }
		else if (!strcmp(t, "rtt")) { ARG(!parse_time(a, &v) && v >= 1); d->rtt = v; }
		else if (!strcmp(t, "target")) { ARG(!parse_time(a, &v) && v >= 1); d->target = v; d->have_target = 1; }
		else if (!strcmp(t, "interval")) { ARG(!parse_time(a, &v) && v >= 1); d->interval = v; d->have_interval = 1; }
		else if (!strcmp(t, "quantum")) { ARG(!parse_int(a, &v) && v >= 1); d->quantum = v; d->have_quantum = 1; }
		else if (!strcmp(t, "limit")) { ARG(!parse_int(a, &v) && v >= 1); too_big_limit(v, warn, t, a); }
		else if (!strcmp(t, "memlimit") || !strcmp(t, "memory_limit")) { ARG(!parse_size(a, &v)); too_big_limit(v / 1514, warn, t, a); }
		else if (!strcmp(t, "flows") && i + 1 < n && !parse_int(a, &v)) took = 1;   /* fq_codel flows N: 1024 per lcore */
		else if (!strcmp(t, "ecn")) d->flags |= F_ECN;
		else if (!strcmp(t, "noecn")) d->flags &= ~F_ECN;
		else if (!strcmp(t, "wash")) d->flags |= F_WASH;
		else if (!strcmp(t, "nowash")) d->flags &= ~F_WASH;
		else if (!strcmp(t, "ingress")) d->flags |= F_INGRESS;
		else if (!strcmp(t, "egress")) d->flags &= ~F_INGRESS;
		else if (!strcmp(t, "diffserv3") || !strcmp(t, "diffserv4")) {
			if (sqm_tier[SQM_DIFFSERV]) d->ds = t[8] == '3' ? 1 : 2;
			else { d->ds = 0; lt_push(warn, lt_strf("%s not verified on this release: besteffort", t)); }
		} else if (!strcmp(t, "diffserv8") || !strcmp(t, "precedence")) { d->ds = 0; lt_push(warn, lt_strf("%s not supported: besteffort", t)); }
		else if (in_list(HOSTS, t)) lt_push(warn, lt_strf("%s not supported: per-flow fairness", t));
		else if (in_list(SILENT, t)) {}
		else {
			size_t k;
			for (k = 0; k < sizeof PRESET / sizeof *PRESET && strcmp(PRESET[k].k, t); k++) {}
			if (k < sizeof PRESET / sizeof *PRESET) {
				d->overhead = !strcmp(t, "raw") ? 0 : d->overhead + PRESET[k].add;
				if (!strcmp(t, "raw")) d->raw = 1;
				else if (PRESET[k].add) d->oh_set = 1;
				if (PRESET[k].mpu >= 0) d->mpu = PRESET[k].mpu;
				if (PRESET[k].cell >= 0) d->cell = PRESET[k].cell;
				continue;
			}
			for (k = 0; k < sizeof RTT / sizeof *RTT && strcmp(RTT[k].k, t); k++) {}
			if (k < sizeof RTT / sizeof *RTT) { d->rtt = RTT[k].us; continue; }
			lt_push(warn, lt_strf("ignored option: %s", t));
		}
#undef ARG
		if (took) i++;
	}
	return 0;
}

static lt *dir_tab(const dirp *d)
{
	lt *t = lt_tab();
	lt_setn(t, "kbps", d->kbps); lt_setn(t, "mode", d->mode); lt_setn(t, "quantum", d->quantum);
	lt_setn(t, "overhead", d->overhead); lt_setn(t, "mpu", d->mpu); lt_setn(t, "cell", d->cell);
	lt_setn(t, "target", d->target); lt_setn(t, "interval", d->interval);
	lt_setn(t, "flags", d->flags | d->ds << F_DS_SHIFT);
	/* sch_cake: with an overhead the length starts at the network header; tc stab and cake without one use skb->len */
	lt_set(t, "ip", lt_bool(d->cake && d->oh_set && !d->raw));
	return t;
}

static lt *direction(const lt *req, int down, lt *warn, lt **err)
{
	dirp d; memset(&d, 0, sizeof d);
	if (num_of(lt_get(req, down ? "down" : "up"), &d.kbps) || d.kbps < 0 || d.kbps > SQM_KBPS_MAX || d.kbps != floor(d.kbps)) {
		lt *s = lt_tostring(lt_get(req, down ? "down" : "up"));
		*err = lt_strf("invalid rate: %s", lt_s(s) ? lt_s(s) : "?");
		lt_unref(s);
		return NULL;
	}
	if (!d.kbps) return NULL;
	const char *q = lt_gets(req, "qdisc");
	if (!q || !*q) q = "fq_codel";
	if (!strcmp(q, "cake")) { d.cake = 1; d.flags = F_ECN; }
	else if (!strcmp(q, "fq_codel")) { const char *e = lt_gets(req, down ? "iecn" : "eecn"); if (e && !strcmp(e, "ECN")) d.flags = F_ECN; }
	else if (!strcmp(q, "tbf") || !strcmp(q, "pfifo") || !strcmp(q, "bfifo")) d.mode = 1;
	else { *err = lt_strf("unsupported qdisc: %s", q); return NULL; }
	const char *ll = lt_gets(req, "linklayer");
	if (ll && (!strcmp(ll, "ethernet") || !strcmp(ll, "atm"))) {
		if (num_of(lt_get(req, "overhead"), &d.overhead) || num_of(lt_get(req, "mpu"), &d.mpu)) { *err = lt_str("invalid overhead or mpu"); return NULL; }
		d.cell = !strcmp(ll, "atm");
		d.oh_set = 1;   /* sqm passes it to cake as "overhead N" */
	} else if (ll && *ll && strcmp(ll, "none")) { *err = lt_strf("unsupported linklayer: %s", ll); return NULL; }
	double zd;
	if (down && !num_of(lt_get(req, "zero_dscp"), &zd) && zd == 1) d.flags |= F_WASH;
	double lim;
	lt *lv = lt_get(req, down ? "ilimit" : "elimit");
	if (lv && !num_of(lv, &lim) && lim > SQM_LCORE_FRAMES) {
		lt *s = lt_tostring(lv);
		too_big_limit(lim, warn, "limit", lt_s(s));
		lt_unref(s);
	}
	d.rtt = 100000;
	if (tokens(&d, lt_gets(req, down ? "iopts" : "eopts"), warn, err)) return NULL;
	if (d.mpu > 256) { *err = lt_strf("mpu out of range: %.0f", d.mpu); return NULL; }
	if (d.mode == 1) { d.target = 5000; d.interval = 100000; d.quantum = 1514; d.flags &= ~F_ECN; }
	else if (d.cake) {
		/* sch_cake cake_set_rate: CoDel target no shorter than 1.5 MTU times at the rate */
		double t0 = fmax(floor(d.rtt / 20), 1), mtu_us = 1514 * 8000.0 / d.kbps;
		d.target = fmax(floor(1.5 * mtu_us + 0.5), t0);
		d.interval = fmax(d.rtt + d.target - t0, 2 * d.target);
		d.quantum = fmin(fmax(floor(d.kbps * 125 / 4096), 300), 1514);
	} else {
		/* sqm functions.sh get_target: "auto" = adapt_target_to_slow_link / adapt_interval_to_slow_link */
		const char *t = lt_gets(req, down ? "itarget" : "etarget");
		double tg = 5000, iv = 100000;
		if (t && !strcmp(t, "auto")) { tg = fmax(floor(13992000 / d.kbps), 5000); iv = 95000 + tg; }
		else if (t && *t && (parse_time(t, &tg) || tg < 1)) { *err = lt_strf("invalid target: %s", t); return NULL; }
		if (!d.have_target) d.target = tg;
		if (!d.have_interval) d.interval = iv;
		if (!d.have_quantum) d.quantum = 1514;
		if (d.quantum < 300 || d.quantum > 1514) {
			lt_push(warn, lt_strf("quantum %.0f clamped to %.0f", d.quantum, d.quantum < 300 ? 300.0 : 1514.0));
			d.quantum = d.quantum < 300 ? 300 : 1514;
		}
	}
	return dir_tab(&d);
}

lt *sqm_translate(const lt *req, const lt *sections, lt **err)
{
	*err = NULL;
	const char *dev = lt_gets(req, "dev");
	if (!dev || !valid_ifname(dev)) { lt *s = lt_tostring(lt_get(req, "dev")); *err = lt_strf("invalid dev: %s", lt_s(s) ? lt_s(s) : "?"); lt_unref(s); return NULL; }
	for (size_t i = 1; i <= lt_len(sections); i++) {
		lt *s = lt_geti(sections, (double)i);
		const char *en = lt_gets(s, "enabled"), *mq = lt_gets(s, "use_mq");
		if (en && !strcmp(en, "1") && lt_gets(s, "interface") && !strcmp(lt_gets(s, "interface"), dev) && mq && !strcmp(mq, "1")) {
			*err = lt_str("unsupported option: use_mq");
			return NULL;
		}
	}
	lt *e = lt_tab(), *warn = lt_tab();
	lt_sets(e, "dev", dev);
	lt *up = direction(req, 0, warn, err);
	lt *down = *err ? NULL : direction(req, 1, warn, err);
	if (*err) { lt_unref(up); lt_unref(down); lt_unref(warn); lt_unref(e); return NULL; }
	lt_set(e, "up", up); lt_set(e, "down", down); lt_set(e, "warnings", warn);
	return e;
}

/* header bytes after the source MAC the NPU sees for a link-layer code (adapter.c w_len) */
static int wlen(int port0, long c)
{
	int vid = c > 0 && (c & 4095), in = c > 0 && ((c >> 13) & 4095);
	return (port0 || vid ? 4 : 0) + (port0 && c > 0 && (c & ACCEL_W_OAD) ? 4 : 0) + (in ? 4 : 0);
}

const lt *sqm_pick_iface(const lt *ifs, const char *dev)
{
	const lt *first = NULL;
	for (size_t i = 1; i <= lt_len(ifs); i++) {
		const lt *s = lt_geti(ifs, (double)i);
		const char *p = lt_gets(s, "proto"), *l3 = lt_gets(s, "l3_device");
		if (!l3 || strcmp(l3, dev)) continue;
		if (p && (!strcmp(p, "pppoe") || !strcmp(p, "map") || !strcmp(p, "dslite") || !strcmp(p, "ipip6"))) return s;
		if (!first) first = s;
	}
	return first;
}

lt *sqm_keys(const lt *facts, lt **why)
{
	*why = NULL;
	const char *kind = lt_gets(facts, "kind");
	lt *u = lt_get(facts, "u"), *ms = lt_get(u, "members");
	double up0 = lt_getn(board_active(), "uplink_dpdk", 0), brif = lt_getn(facts, "brif", 1);
	int bridge = lt_truthy(lt_get(u, "bridge")), chip = bridge && lt_len(ms) > 0;
	for (size_t i = 1; chip && i <= lt_len(ms); i++) chip = lt_getn(lt_geti(ms, (double)i), "dpdk", -1) == up0;
	/* A bridge of switch ports only (the internal WAN on the switch domain) is seen whole on the uplink, one
	 * key per line code with the bitmap of its ports; any other bridge only with one member. */
	if (bridge && brif > 1 && !(chip && brif == lt_len(ms))) { *why = lt_strf("bridge with %.0f members", brif); return NULL; }
	size_t n = lt_len(ms) ? lt_len(ms) : 1;
	if (n > SQM_KEYS && !chip) { *why = lt_strf("too many bond members: %zu", n); return NULL; }
	int eth = !strcmp(kind, "eth"), ppp = !strcmp(kind, "ppp"), tun = !strcmp(kind, "tun");
	lt *keys = lt_tab();
	int tagged = 0, port0 = 0, nport = 0;
	for (size_t i = 1; i <= n; i++) {
		const lt *m = lt_len(ms) ? lt_geti(ms, (double)i) : u;
		/* a bond member without its own tag carries the bond's (npuctl_ops) */
		long code = (long)lt_getn(lt_get(m, "vid") ? m : u, "vid", 0);
		double port = lt_getn(m, "dpdk", -1);
		tagged |= code > 0;
		port0 |= port == up0;
		/* the device itself: every frame on it, as Linux shapes it (a VLAN on top goes through its qdisc);
		 * a leg of a bridge of several switch ports: its own code, the port may carry other VLANs */
		double c = eth && !code && !(chip && brif > 1) ? -1 : (double)code;
		/* on the uplink, a bitmap of the DSA ports (one key per code); elsewhere any */
		double dsa = port == up0 ? (double)(1L << (long)lt_getn(m, "dsa", 0)) : -1;
		lt *k = NULL;
		for (size_t j = 1; !k && j <= lt_len(keys); j++) {
			lt *o = lt_geti(keys, (double)j);
			if (lt_getn(o, "port", -1) == port && lt_getn(o, "code", -1) == c && dsa >= 0) k = o;
		}
		if (k) { lt_setn(k, "dsa", (double)((long)lt_getn(k, "dsa", 0) | (long)dsa)); continue; }
		int seen = 0;
		for (size_t j = 1; j <= lt_len(keys); j++) seen |= lt_getn(lt_geti(keys, (double)j), "port", -1) == port;
		nport += !seen;
		k = lt_tab();
		lt_setn(k, "port", port);
		lt_setn(k, "dsa", dsa);
		lt_setn(k, "code", c);
		lt_setn(k, "sid", ppp ? lt_getn(facts, "sid", 0) : 0);
		lt_sets(k, "tun", tun ? lt_gets(facts, "tun") : "00000000000000000000000000000000");
		lt_push(keys, k);
	}
	lt *r = lt_tab(), *tiers = lt_tab();
	if (lt_len(keys) > SQM_KEYS) { size_t nk = lt_len(keys); lt_unref(keys); lt_unref(r); lt_unref(tiers); *why = lt_strf("too many line codes in the bridge: %zu", nk); return NULL; }
	lt_push(tiers, lt_num(ppp ? SQM_PPPOE : tun ? SQM_TUNNEL : tagged ? SQM_VLAN : SQM_PLAIN));
	if (!eth && tagged) lt_push(tiers, lt_num(SQM_VLAN));
	/* a bond, also as the one member of a bridge */
	if ((lt_len(ms) && !bridge) || nport > 1) lt_push(tiers, lt_num(SQM_BOND));
	if (port0) lt_push(tiers, lt_num(SQM_PORT0));
	/* bytes of a frame on the NPU port before what the qdisc on dev counts: extra from skb->len (the
	 * Ethernet header is in an eth device's skb, not in a ppp or tunnel one's), extra_ip from the IP header */
	const lt *k1 = lt_geti(keys, 1);
	double w = wlen(lt_getn(k1, "port", -1) == up0, (long)lt_getn(k1, "code", 0)), l3 = ppp ? 8 : tun ? 40 : 0;
	lt_set(r, "keys", keys); lt_set(r, "tiers", tiers);
	lt_setn(r, "extra", (eth ? 0 : 14 + l3) + w); lt_setn(r, "extra_ip", 14 + l3 + w);
	return r;
}

static lt *key_text(const lt *k)
{
	return lt_strf("%.0f %.0f %.0f %.0f %s", lt_getn(k, "port", 0), lt_getn(k, "dsa", -1), lt_getn(k, "code", -1), lt_getn(k, "sid", 0), lt_gets(k, "tun"));
}
static int rank(const lt *k)
{
	return strspn(lt_gets(k, "tun"), "0") != 32 ? 3 : lt_getn(k, "sid", 0) ? 2 : lt_getn(k, "code", -1) >= 0 ? 1 : 0;
}
/* some frame could match both: same port, DSA port bitmaps (-1 = any) that meet */
static int meet(const lt *a, const lt *b)
{
	long x = (long)lt_getn(a, "dsa", -1), y = (long)lt_getn(b, "dsa", -1);
	return lt_getn(a, "port", 0) == lt_getn(b, "port", 0) && (x < 0 || y < 0 || (x & y));
}
/* frames of b would match a too: a is the coarser key */
static int coarser(const lt *a, const lt *b)
{
	return meet(a, b) && rank(a) < rank(b) && (lt_getn(a, "code", 0) == -1 || lt_getn(a, "code", 0) == lt_getn(b, "code", 0));
}
/* the same frames for both: the agent could not tell which shaper they belong to */
static int clash(const lt *a, const lt *b)
{
	return meet(a, b) && lt_getn(a, "code", -1) == lt_getn(b, "code", -1) && lt_getn(a, "sid", 0) == lt_getn(b, "sid", 0) && !strcmp(lt_gets(a, "tun"), lt_gets(b, "tun"));
}

static int seq_cmp(const lt *a, const lt *b, void *ud) { (void)ud; double x = lt_getn(a, "seq", 0), y = lt_getn(b, "seq", 0); return x < y ? -1 : x > y; }

lt *sqm_eval(const lt *reqs, const lt *keyres)
{
	lt *order = lt_tab();
	size_t it = 0; lt *dev, *r;
	while (lt_next(reqs, &it, &dev, &r)) { lt *e = lt_tab(); lt_set(e, "dev", lt_copy(dev)); lt_setn(e, "seq", lt_getn(r, "seq", 0)); lt_push(order, e); }
	lt_sort(order, seq_cmp, NULL);
	lt *out = lt_tab(), *devs = lt_tab(), *shapers = lt_tab(), *ports = lt_tab(), *active = lt_tab(), *sw = lt_tab();
	double up0 = lt_getn(board_active(), "uplink_dpdk", 0);
	int pk[2][SQM_NPORT] = { { 0 } };   /* keys of the shapers taken, per direction and NPU port */
	for (size_t i = 1; i <= lt_len(order); i++) {
		const char *d = lt_gets(lt_geti(order, (double)i), "dev");
		lt *rq = lt_get(reqs, d), *e = lt_get(rq, "e"), *kr = lt_get(keyres, d);
		lt *v = lt_tab(), *reason = NULL;
		lt_set(v, "warnings", lt_copy(lt_get(e, "warnings")));
		for (size_t w = 1; w <= lt_len(lt_get(kr, "warnings")); w++) lt_push(lt_get(v, "warnings"), lt_copy(lt_geti(lt_get(kr, "warnings"), (double)w)));
		lt_setn(v, "up", lt_getn(lt_get(e, "up"), "kbps", 0)); lt_setn(v, "down", lt_getn(lt_get(e, "down"), "kbps", 0));
		lt *keys = lt_get(kr, "keys");
		if (lt_get(rq, "err")) reason = lt_copy(lt_get(rq, "err"));
		else if (lt_get(kr, "refused")) reason = lt_copy(lt_get(kr, "refused"));
		else if (!keys && lt_truthy(lt_get(kr, "pending"))) {
			/* not there yet (binding, NPU channel): kept, tried again on the next tick */
			lt_sets(v, "state", "pending"); lt_set(v, "reason", lt_gets(kr, "why") ? lt_copy(lt_get(kr, "why")) : lt_str("not-ready"));
			lt_set(devs, d, v);
			continue;
		}
		else if (!keys) reason = lt_strf("not on an NPU path: %s", lt_gets(kr, "why") ? lt_gets(kr, "why") : "unknown");
		for (size_t t = 1; !reason && t <= lt_len(lt_get(kr, "tiers")); t++) {
			int tier = (int)lt_n(lt_geti(lt_get(kr, "tiers"), (double)t));
			if (!sqm_tier[tier]) reason = lt_strf("not verified on this release: %s", sqm_tier_name[tier]);
		}
		lt *texts = lt_tab();
		for (size_t k = 1; k <= lt_len(keys); k++) lt_push(texts, key_text(lt_geti(keys, (double)k)));
		size_t ait = 0; lt *ad, *ax;
		while (!reason && lt_next(active, &ait, &ad, &ax))
			for (size_t k = 1; !reason && k <= lt_len(keys); k++)
				for (size_t j = 1; !reason && j <= lt_len(lt_get(ax, "keys")); j++)
					if (clash(lt_geti(keys, (double)k), lt_geti(lt_get(ax, "keys"), (double)j)))
						reason = lt_strf("port and line code already shaped by %s", lt_s(ad));
		/* the agent holds received frames per port: one ingress shaper cannot span two */
		for (size_t k = 2; !reason && lt_get(e, "down") && k <= lt_len(keys); k++)
			if (lt_getn(lt_geti(keys, (double)k), "port", 0) != lt_getn(lt_geti(keys, 1), "port", 0)) reason = lt_str("ingress shaping on a bond is not supported");
		for (int down = 0; !reason && down < 2; down++) {
			lt *p = lt_get(e, down ? "down" : "up");
			double adj = lt_getn(p, "overhead", 0) - lt_getn(kr, lt_truthy(lt_get(p, "ip")) ? "extra_ip" : "extra", 0);
			if (p && (adj < -128 || adj > 256)) reason = lt_strf("overhead out of range: adj %.0f", adj);
		}
		int add[2][SQM_NPORT] = { { 0 } };
		for (int down = 0; !reason && down < 2; down++)
			for (size_t k = 1; !reason && lt_get(e, down ? "down" : "up") && k <= lt_len(keys); k++) {
				int pt = (int)lt_getn(lt_geti(keys, (double)k), "port", 0);
				if (pt < 0 || pt >= SQM_NPORT || pk[down][pt] + ++add[down][pt] > SQM_PK) reason = lt_str("too many shaping keys on one port");
			}
		if (reason) {
			lt_sets(v, "state", "refused"); lt_set(v, "reason", reason);
			lt_unref(texts); lt_set(devs, d, v);
			continue;
		}
		for (int down = 0; down < 2; down++) for (int pt = 0; pt < SQM_NPORT; pt++) pk[down][pt] += add[down][pt];
		lt *ids = lt_tab();
		double slot = lt_getn(rq, "slot", 0);
		for (int down = 0; down < 2; down++) {
			lt *p = lt_get(e, down ? "down" : "up");
			if (!p) continue;
			int id = (int)slot * 2 + down;
			lt *s = lt_tab();
			lt_set(s, "line", lt_strf("shape %d %d %d %.0f %.0f %.0f %.0f %.0f %.0f %.0f %.0f %.0f", id, down, id, lt_getn(p, "kbps", 0),
				lt_getn(p, "mode", 0), lt_getn(p, "quantum", 0), lt_getn(p, "overhead", 0) - lt_getn(kr, lt_truthy(lt_get(p, "ip")) ? "extra_ip" : "extra", 0), lt_getn(p, "mpu", 0),
				lt_getn(p, "cell", 0), lt_getn(p, "target", 0), lt_getn(p, "interval", 0), lt_getn(p, "flags", 0)));
			lt_set(s, "keys", lt_copy(texts));
			char ib[16]; snprintf(ib, sizeof ib, "%d", id);
			lt_set(shapers, ib, s);
			lt_push(ids, lt_num(id));
		}
		for (size_t k = 1; k <= lt_len(keys); k++) {
			double pt = lt_getn(lt_geti(keys, (double)k), "port", 0);
			int seen = 0;
			for (size_t j = 1; j <= lt_len(ports); j++) seen |= lt_n(lt_geti(ports, (double)j)) == pt;
			if (!seen) lt_push(ports, lt_num(pt));
			/* what it shapes on switch ports, per port and direction: for switchd's wan_qos */
			double dsa = lt_getn(lt_geti(keys, (double)k), "dsa", -1);
			size_t an = 0; lt *an_k, *an_v;
			while (pt == up0 && lt_next(lt_get(board_active(), "asic_name"), &an, &an_k, &an_v)) {
				if (dsa >= 0 && !(((long)dsa >> (long)lt_n(an_k)) & 1)) continue;
				for (int down = 0; down < 2; down++) {
					if (!lt_get(e, down ? "down" : "up")) continue;
					lt *c = lt_strf("%s %s %.0f %s", lt_s(an_v), down ? "down" : "up", lt_getn(lt_geti(keys, (double)k), "code", -1), lt_gets(kr, "iface") ? lt_gets(kr, "iface") : "");
					lt *x = lt_tab();
					lt_sets(x, "port", lt_s(an_v)); lt_sets(x, "dir", down ? "down" : "up");
					lt_setn(x, "code", lt_getn(lt_geti(keys, (double)k), "code", -1));
					if (lt_gets(kr, "iface")) lt_sets(x, "interface", lt_gets(kr, "iface"));
					lt_set(sw, lt_s(c), x);
					lt_unref(c);
				}
			}
		}
		lt_sets(v, "state", "active"); lt_set(v, "ids", ids); lt_setn(v, "seq", lt_getn(rq, "seq", 0));
		lt_set(devs, d, v);
		lt *a = lt_tab(); lt_set(a, "texts", texts); lt_set(a, "keys", lt_copy(keys));
		lt_set(active, d, a);
	}
	/* both shaped: the more specific key wins, so the coarser interface no longer sees those frames */
	size_t ai = 0; lt *ad, *ax;
	while (lt_next(active, &ai, &ad, &ax)) {
		int nested = 0;
		size_t bi = 0; lt *bd, *bx;
		while (!nested && lt_next(active, &bi, &bd, &bx))
			for (size_t k = 1; !nested && k <= lt_len(lt_get(ax, "keys")); k++)
				for (size_t j = 1; !nested && j <= lt_len(lt_get(bx, "keys")); j++)
					nested = coarser(lt_geti(lt_get(ax, "keys"), (double)k), lt_geti(lt_get(bx, "keys"), (double)j));
		if (nested) lt_pushs(lt_get(lt_get(devs, lt_s(ad)), "warnings"), "inner interface shaped separately");
	}
	lt_unref(active); lt_unref(order);
	lt_set(out, "devs", devs); lt_set(out, "shapers", shapers); lt_set(out, "ports", ports);
	lt *swk = lt_tab(), *swl = lt_tab();
	size_t si = 0; lt *sk, *sv_;
	while (lt_next(sw, &si, &sk, &sv_)) lt_push(swk, lt_copy(sk));
	lt_sort_strings(swk);
	for (size_t i = 1; i <= lt_len(swk); i++) lt_push(swl, lt_copy(lt_get(sw, lt_s(lt_geti(swk, (double)i)))));
	lt_unref(swk); lt_unref(sw);
	lt_set(out, "switch_ports", swl);
	return out;
}

static lt *ex(const char *label, lt *want) { lt *e = lt_tab(); lt_sets(e, "label", label); lt_set(e, "want", want); return e; }
static int keys_eq(const lt *a, const lt *b)
{
	if (lt_len(a) != lt_len(b)) return 0;
	for (size_t i = 1; i <= lt_len(a); i++) if (!lt_eq(lt_geti(a, (double)i), lt_geti(b, (double)i))) return 0;
	return 1;
}

lt *sqm_dev_sig(const lt *ev, const char *dev)
{
	const lt *v = lt_get(lt_get(ev, "devs"), dev);
	if (!v || strcmp(lt_gets(v, "state"), "active")) return NULL;
	lbuf b; lb_init(&b);
	for (size_t i = 1; i <= lt_len(lt_get(v, "ids")); i++) {
		char ib[16]; snprintf(ib, sizeof ib, "%.0f", lt_n(lt_geti(lt_get(v, "ids"), (double)i)));
		const lt *s = lt_get(lt_get(ev, "shapers"), ib);
		lb_addf(&b, "%s\n", lt_gets(s, "line"));
		for (size_t k = 1; k <= lt_len(lt_get(s, "keys")); k++) lb_addf(&b, "key %s\n", lt_s(lt_geti(lt_get(s, "keys"), (double)k)));
	}
	return lb_lt(&b);
}

const char *sqm_blame(const lt *ev, const lt *have)
{
	const char *who = NULL;
	double last = -1;
	size_t it = 0; lt *d, *v;
	while (lt_next(lt_get(ev, "devs"), &it, &d, &v)) {
		if (strcmp(lt_gets(v, "state"), "active") || lt_getn(v, "seq", 0) <= last) continue;
		int changed = 0;
		for (size_t i = 1; !changed && i <= lt_len(lt_get(v, "ids")); i++) {
			char ib[16]; snprintf(ib, sizeof ib, "%.0f", lt_n(lt_geti(lt_get(v, "ids"), (double)i)));
			const lt *w = lt_get(lt_get(ev, "shapers"), ib), *h = lt_get(have, ib);
			changed = !h || !lt_eq(lt_get(w, "line"), lt_get(h, "line")) || !keys_eq(lt_get(w, "keys"), lt_get(h, "keys"));
		}
		if (changed) { who = lt_s(d); last = lt_getn(v, "seq", 0); }
	}
	return who;
}

lt *sqm_plan(const lt *want, const lt *have, lt **expect)
{
	lbuf b; lb_init(&b);
	lt *exl = lt_tab();
	int staged = 0;
	size_t it = 0; lt *id, *h;
	while (lt_next(have, &it, &id, &h)) {
		lt *w = lt_getk(want, id);
		if (!w || !keys_eq(lt_get(w, "keys"), lt_get(h, "keys"))) {
			lb_addf(&b, "shape-del %s\n", lt_s(id));
			lt_push(exl, ex("SHAPEDEL", lt_num(0)));
			staged = 1;
		}
	}
	size_t nwant = 0;
	it = 0; lt *w;
	while (lt_next(want, &it, &id, &w)) {
		nwant++;
		h = lt_getk(have, id);
		int rekey = !h || !keys_eq(lt_get(w, "keys"), lt_get(h, "keys"));
		/* a shape-del closed it: set up again before its new keys */
		if (rekey || !lt_eq(lt_get(w, "line"), lt_get(h, "line"))) { lb_addf(&b, "%s\n", lt_gets(w, "line")); lt_push(exl, ex("SHAPE", lt_num(0))); }
		for (size_t k = 1; rekey && k <= lt_len(lt_get(w, "keys")); k++) {
			lb_addf(&b, "shape-key %s %zu %s\n", lt_s(id), k - 1, lt_s(lt_geti(lt_get(w, "keys"), (double)k)));
			lt_push(exl, ex("SHAPEKEY", lt_num(0)));
		}
		staged |= rekey;
	}
	if (staged) { lb_adds(&b, "shape-commit\n"); lt_push(exl, ex("SHAPECOMMIT", lt_num((double)nwant))); }
	*expect = exl;
	return lb_lt(&b);
}

static const char *const STATS[] = { "backlog", "flows", "sent", "bypass", "queued", "drop_codel", "drop_full", "drop_pmd", "marked", "bytes", "lc0", "ds", "bulk", "video", "voice", NULL };
lt *sqm_parse_get(const lt *line)
{
	if (!lt_isstr(line) || strncmp(lt_s(line), "OK on=", 6)) return NULL;
	lt *t = lt_tab();
	lp_gm g; lp_gmatch_init(&g, lt_s(line), lt_slen(line), "([%w_]+)=(%-?%d+)");
	lt *m[2];
	while (lp_gmatch_next(&g, m, 2)) { if (in_list(STATS, lt_s(m[0]))) lt_set(t, lt_s(m[0]), lt_tonumber(m[1])); lp_free(m, 2); }
	/* frames per class only for a diffserv shaper (ds: 1 diffserv3, 2 diffserv4) */
	if (!lt_getn(t, "ds", 0)) { lt_set(t, "ds", NULL); lt_set(t, "bulk", NULL); lt_set(t, "video", NULL); lt_set(t, "voice", NULL); }
	return t;
}

/* shape-commit (ctl.c): nothing published */
static const struct { int code; const char *text; } COMMIT_ERR[] = {
	{ -9, "npu: port not ready" }, { -4, "npu: port 0 transmit path is not the PMD's" }, { -6, "npu: port 0 device operations unexpected" },
	{ -5, "npu: too many keys on a port" }, { -8, "npu: receive hook refused" }, { -2, "npu: ingress shaper on two ports" },
	{ -11, "npu: worker still in the retired key table" } };
lt *sqm_reply_error(const lt *out, const lt *bad)
{
	if (lp_tests(lt_isstr(out) ? lt_s(out) : "", "\nERR %-5 unknown command")) return lt_str("npu agent without shape support");
	lt *c = lt_isstr(bad) ? lp_match1(lt_s(bad), lt_slen(bad), "^SHAPECOMMIT=ERR (%-%d+)") : NULL;
	int code = c ? atoi(lt_s(c)) : 0;
	lt_unref(c);
	for (size_t i = 0; code && i < sizeof COMMIT_ERR / sizeof *COMMIT_ERR; i++) if (COMMIT_ERR[i].code == code) return lt_str(COMMIT_ERR[i].text);
	return lt_strf("npu: %s", lt_isstr(bad) ? lt_s(bad) : "no reply");
}

/* ---------------------------------------------------------------- request table */
static lt *reqs, *view, *view_sw;

/* NULL while empty */
const lt *sqm_reqs(void) { return reqs; }

static double next_seq(void)
{
	double seq = 0;
	size_t it = 0; lt *k, *r;
	while (lt_next(reqs, &it, &k, &r)) if (lt_getn(r, "seq", 0) >= seq) seq = lt_getn(r, "seq", 0) + 1;
	return seq;
}
static int put(const lt *req, const lt *sections, lt **err)
{
	lt *e = sqm_translate(req, sections, err);
	if (!e) return -1;
	const char *dev = lt_gets(e, "dev");
	if (!reqs) reqs = lt_tab();
	lt *old = lt_get(reqs, dev);
	double slot = old ? lt_getn(old, "slot", -1) : -1;
	for (int s = 0; slot < 0 && s < SQM_IFACES; s++) {
		int used = 0;
		size_t it = 0; lt *k, *r;
		while (lt_next(reqs, &it, &k, &r)) used |= lt_getn(r, "slot", -1) == s;
		if (!used) slot = s;
	}
	if (slot < 0) { lt_unref(e); *err = lt_strf("more than %d interfaces shaped", SQM_IFACES); return -1; }
	lt *r = lt_tab();
	lt_set(r, "e", e); lt_setn(r, "slot", slot); lt_setn(r, "seq", next_seq());
	lt_set(reqs, dev, r);
	return 0;
}
int sqm_req_set(const lt *req, const lt *sections, lt **err) { return put(req, sections, err); }
int sqm_req_clear(const char *dev)
{
	if (!lt_get(reqs, dev)) return 0;
	lt_set(reqs, dev, NULL);
	if (lt_empty(reqs)) { lt_unref(reqs); reqs = NULL; }
	return 1;
}
void sqm_req_boot(const lt *req, const char *name, const lt *sections)
{
	lt *err = NULL;
	if (!lt_istab(req)) err = lt_str("unreadable request file");
	else if (!put(req, sections, &err)) {
		lt_set(lt_get(reqs, lt_gets(req, "dev")), "boot", LT_TRUE);
		return;
	}
	/* kept, refused, until sqm_clear: the queue stays configured in sqm */
	const char *dev = lt_gets(req, "dev") ? lt_gets(req, "dev") : name;
	if (!reqs) reqs = lt_tab();
	lt *r = lt_tab();
	lt_set(r, "err", err); lt_setn(r, "slot", -1); lt_setn(r, "seq", next_seq()); lt_set(r, "boot", LT_TRUE);
	lt_set(reqs, dev, r);
}
lt *sqm_req_boot_report(void)
{
	lt *out = lt_tab();
	size_t it = 0; lt *k, *r;
	while (lt_next(reqs, &it, &k, &r)) {
		const lt *v = lt_get(view, lt_s(k));
		if (!lt_get(r, "boot") || !v || !strcmp(lt_gets(v, "state"), "pending")) continue;
		lt_set(r, "boot", NULL);
		if (strcmp(lt_gets(v, "state"), "active")) lt_push(out, lt_strf("%s: %s", lt_s(k), lt_gets(v, "reason")));
	}
	return out;
}
void sqm_req_reset(void) { lt_unref(reqs); reqs = NULL; lt_unref(view); view = NULL; lt_unref(view_sw); view_sw = NULL; }
const lt *sqm_view(void) { return view; }
const lt *sqm_view_switch(void) { return view_sw; }
void sqm_view_set(lt *v) { lt_unref(view); view = v; }
void sqm_switch_set(lt *sw) { lt_unref(view_sw); view_sw = sw; }
