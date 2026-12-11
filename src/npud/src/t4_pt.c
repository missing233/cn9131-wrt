/* IPv4 passthrough: the active 'ipv4' sections of the passthrough service (ubus passthrough status, its
 * derived values) with mode dedicated (fixed-IP IPIP6 or PPPoE) or dslite become the agent's t4 table
 * (t4_pt.c of the agent). The rest of the hand-over (addresses off the tunnel, routes, DHCP, MSS
 * clamping, the kernel path) stays with the service; the agent takes the steady-state frames off the
 * kernel. MAP-E (shared) stays tracked in the kernel. */
#include "t4_pt.h"
#include "pppoe_pt.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define T4_MAX 8
#define T4_NLOCAL 256   /* the agent's set of this router's addresses (t4_pt.h) */

static lt *fact(const ppt_facts *f, lt *(*fn)(void *, const char *), const char *dev) { return fn ? fn(f->ud, dev) : NULL; }
static const char *opt(const lt *s, const char *k, const char *def) { const char *v = lt_gets(s, k); return v && *v ? v : def; }
static int ip4(const char *s, uint32_t *a) { struct in_addr x; if (!s || inet_pton(AF_INET, s, &x) != 1) return 0; *a = ntohl(x.s_addr); return 1; }
static int mac48(const lt *m, unsigned long long *v)
{
	unsigned b[6];
	if (!lt_isstr(m) || sscanf(lt_s(m), "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) return 0;
	*v = 0; for (int i = 0; i < 6; i++) *v = *v << 8 | b[i];
	return 1;
}
/* "a.b.c.d" or "a.b.c.d/len" -> network and mask; 0 when malformed or host bits are set */
static int block(const char *s, uint32_t *net, uint32_t *mask)
{
	char a[32]; int len = 32;
	const char *sl = strchr(s, '/');
	if (sl) { if ((size_t)(sl - s) >= sizeof a) return 0; memcpy(a, s, (size_t)(sl - s)); a[sl - s] = 0; len = atoi(sl + 1); }
	else snprintf(a, sizeof a, "%s", s);
	if (!ip4(a, net) || len < 1 || len > 32) return 0;
	*mask = len == 32 ? 0xffffffffU : ~(0xffffffffU >> len);
	return !(*net & ~*mask);
}
static unsigned long long fnv(unsigned long long h, const char *s, size_t n) { for (size_t i = 0; i < n; i++) { h ^= (unsigned char)s[i]; h *= 0x100000001b3ULL; } return h; }

/* One instance as the agent prints it (xgsproto_t4_text). */
static int text(char *o, size_t n, int i, int wp, int wd, int wv, int dp, int dd, int dv, unsigned long long wm, unsigned long long pm,
		unsigned long long dm, const char *l6, const char *p6, uint32_t net, uint32_t mask, int mtu, int sid, const lt *legs,
		const lt *dlegs)
{
	int at = snprintf(o, n, "%d %d %d %d %d %d %d %012llx %012llx %012llx %s %s %08x %08x %d", i, wp, wp ? -1 : wd, wv, dp,
			dp ? -1 : dd, dv, wm, pm, dm, l6, p6, net, mask, mtu);
	if (sid) at += snprintf(o + at, n - (size_t)at, " P%d", sid);
	for (size_t k = 1; k <= lt_len(legs); k++) {
		lt *l = lt_geti(legs, (double)k);
		int lp = (int)lt_getn(l, "dpdk", 0);
		at += snprintf(o + at, n - (size_t)at, " L%x.%d", lp ? lp : 4 + (int)lt_getn(l, "dsa", 0), (int)lt_getn(l, "vid", 0));
	}
	for (size_t k = 1; k <= lt_len(dlegs); k++) {
		lt *l = lt_geti(dlegs, (double)k);
		int lp = (int)lt_getn(l, "dpdk", 0);
		at += snprintf(o + at, n - (size_t)at, " D%x.%d", lp ? lp : 4 + (int)lt_getn(l, "dsa", 0), (int)lt_getn(l, "vid", 0));
	}
	return at + snprintf(o + at, n - (size_t)at, ";");
}
/* The underlay u of a VLAN device on a port gets the 802.1ad bit of its code (legs carry theirs); 0 when the
 * kernel reports no TPID for it. */
static int wire_code(const ppt_facts *f, lt *u, const lt *legs)
{
	int vid = (int)lt_getn(u, "vid", 0), ad = legs || !vid ? 0 : ppt_vlan_tpid(f, lt_gets(u, "device"));
	if (ad > 0) lt_setn(u, "vid", vid | ad);
	return ad >= 0;
}
static int u32cmp(const void *a, const void *b) { uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b; return x < y ? -1 : x > y; }
/* This router's own IPv4 addresses, sorted and unique: the agent leaves frames to them to the kernel,
 * which delivers them locally whichever downstream port they come from. Each section's "local" and
 * own_ip, and the interface addresses (router4) except those inside a block the service has handed
 * over: netifd keeps reporting a handed-over tunnel address, the kernel no longer has it. */
static uint32_t *local_set(const lt *sections, size_t *count)
{
	size_t ns = lt_len(sections), max = 0, n = 0;
	for (size_t i = 1; i <= ns; i++) {
		const lt *s = lt_geti(sections, (double)i);
		max += lt_len(lt_get(s, "local")) + 1 + lt_len(lt_get(s, "router4"));
	}
	uint32_t *v = malloc((max + 2 * ns + 1) * sizeof *v), *blk = v + max, a;
	if (!v) { fputs("npud: out of memory\n", stderr); abort(); }
	size_t nb = 0;
	for (size_t i = 1; i <= ns; i++) {
		const lt *s = lt_geti(sections, (double)i);
		if (lt_truthy(lt_get(s, "active")) && block(opt(s, "forward", ""), &blk[nb], &blk[nb + 1])) nb += 2;
	}
	for (size_t i = 1; i <= ns; i++) {
		const lt *s = lt_geti(sections, (double)i), *loc = lt_get(s, "local"), *r4 = lt_get(s, "router4");
		for (size_t j = 1; j <= lt_len(loc); j++) if (ip4(lt_s(lt_geti(loc, (double)j)), &a)) v[n++] = a;
		if (ip4(opt(s, "own_ip", ""), &a)) v[n++] = a;
		for (size_t j = 1; j <= lt_len(r4); j++) {
			if (!ip4(lt_s(lt_geti(r4, (double)j)), &a)) continue;
			size_t k = 0;
			while (k < nb && (a & blk[k + 1]) != blk[k]) k += 2;
			if (k == nb) v[n++] = a;
		}
	}
	qsort(v, n, sizeof *v, u32cmp);
	size_t u = 0;
	for (size_t i = 0; i < n; i++) if (v[i] && (!u || v[i] != v[u - 1])) v[u++] = v[i];
	*count = u;
	return v;
}

/* A bond (or a VLAN on one), underlay or downstream: the slaves it transmits on, as legs carrying the VLAN;
 * frames to the peer or a downstream address leave on the leg it was last seen on. NULL when dev is no bond;
 * *why when it is one that cannot be. */
static lt *bond_legs(const ppt_facts *f, const char *dev, const char **why)
{
	lt *d = lt_str(dev), *base = accel_vlan_parent(d), *bs = lt_isstr(base) ? fact(f, f->bond, lt_s(base)) : NULL, *legs = NULL;
	if (!bs) goto out;
	int mode = (int)lt_getn(bs, "mode", -1), vid = strcmp(dev, lt_s(base)) ? atoi(strrchr(dev, '.') + 1) : 0;
	int ad = vid ? ppt_vlan_tpid(f, dev) : 0;
	lt *us = lt_get(bs, "usable");
	if (mode != 1 && mode != 2 && mode != 4) { *why = "bond-mode"; goto out; }
	if (ad < 0) { *why = "vlan-protocol-unknown"; goto out; }
	if (!lt_len(us)) { *why = "bond-down"; goto out; }
	legs = lt_tab();
	for (size_t i = 1; i <= lt_len(us); i++) {
		lt *w = NULL, *u = accel_underlay(lt_geti(us, (double)i), &w);
		lt_unref(w);
		if (!u || lt_getn(u, "vid", 0)) { lt_unref(u); lt_unref(legs); legs = NULL; *why = "unsupported-underlay"; goto out; }
		lt_setn(u, "vid", vid | ad);
		lt_push(legs, u);
	}
out:
	lt_unref(d); lt_unref(base); lt_unref(bs);
	return legs;
}

/* The legs of a bond or bridge device dev (or a VLAN of one), the first standing for the device; NULL and
 * *bad set to the reason, or to other when there is none to name. */
static lt *multi_legs(const ppt_facts *f, const char *dev, const char **bad, const char *other)
{
	const char *lw = NULL;
	lt *d = dev ? lt_str(dev) : NULL, *base = d ? accel_vlan_parent(d) : NULL;
	lt *legs = dev ? bond_legs(f, dev, &lw) : NULL;
	if (!legs && !lw && lt_isstr(base)) legs = ppt_bridge_legs(f, dev, lt_s(base), &lw);
	if (!legs) *bad = lw && (!strcmp(lw, "bridge-firewall") || !strcmp(lw, "switchd-facts-unavailable") || !strcmp(lw, "stp-blocked") ||
		!strcmp(lw, "vlan-protocol-unknown") || !strncmp(lw, "bond-", 5)) ? lw : other;
	lt_unref(d); lt_unref(base);
	return legs;
}

/* The ports a downstream device dn stands on, whether or not the NPU takes the instance: the service
 * hands the address to it either way, so switchd must count them as allocated (an unallocated front
 * port is closed). Names as the pppoe kind gives them: dn, its VLAN parent, a bridge's members, every
 * slave of a bond, backup slaves included. */
static void take_ports(const ppt_facts *f, const char *dn, lt *used)
{
	lt *d = lt_str(dn), *base = accel_vlan_parent(d), *mem = NULL;
	lt_set(used, dn, LT_TRUE);
	const char *b = lt_isstr(base) ? lt_s(base) : dn;
	lt_set(used, b, LT_TRUE);
	lt *bs = fact(f, f->bond, b), *sl = lt_get(bs, "slaves");
	for (size_t i = 1; i <= lt_len(sl); i++) lt_set(used, lt_s(lt_geti(sl, (double)i)), LT_TRUE);
	if (!bs && f->members && (mem = f->members(f->ud, b)))
		for (size_t i = 1; i <= lt_len(mem); i++) {
			const char *m = lt_s(lt_geti(mem, (double)i));
			lt *ms = fact(f, f->bond, m), *msl = lt_get(ms, "slaves");
			lt_set(used, m, LT_TRUE);
			for (size_t k = 1; k <= lt_len(msl); k++) lt_set(used, lt_s(lt_geti(msl, (double)k)), LT_TRUE);
			lt_unref(ms);
		}
	lt_unref(mem); lt_unref(bs); lt_unref(base); lt_unref(d);
}

/* The service's derived state of its sections, each with the router's own IPv4 addresses ("router4":
 * netifd interfaces and what is on the downstream port, e.g. the private gateway; they stay local,
 * whatever the downstream device sends to them). A proxy-ARP gateway (neighbour30/31) is not on the
 * port and not the router's: traffic to it goes into the tunnel. */
static lt *t4_source(npud_ctx *x)
{
	lt *st = x->io->ubus(x->io, "passthrough", "status"), *dump = x->io->ubus(x->io, "network.interface", "dump");
	lt *mine = lt_tab(), *out = lt_tab(), *ifs = lt_get(dump, "interface");
	for (size_t i = 1; i <= lt_len(ifs); i++) {
		lt *a = lt_get(lt_geti(ifs, (double)i), "ipv4-address");
		for (size_t j = 1; j <= lt_len(a); j++) if (lt_isstr(lt_get(lt_geti(a, (double)j), "address"))) lt_push(mine, lt_copy(lt_get(lt_geti(a, (double)j), "address")));
	}
	size_t it = 0; lt *k, *v;
	lt *v4 = lt_get(st, "ipv4");
	while (lt_next(v4, &it, &k, &v)) {
		lt *s = lt_copy(v), *r4 = lt_copy(mine);
		const char *dev = lt_gets(v, "device");
		int ok;
		lt *t = dev && valid_ifname(dev) ? io_q1(x->io, "ip-addr4", dev, &ok) : NULL;
		lp_gm g; lp_gmatch_init(&g, lt_isstr(t) ? lt_s(t) : "", lt_slen(t), "inet ([%d.]+)/");
		lt *c[1];
		while (lp_gmatch_next(&g, c, 1)) lt_push(r4, c[0]);
		lt_unref(t);
		lt_set(s, ".name", lt_copy(k)); lt_set(s, "router4", r4);
		lt_push(out, s);
	}
	lt_unref(st); lt_unref(dump); lt_unref(mine);
	return out;
}

lt *t4_plan(const lt *sections, const lt *ifaces, const ppt_facts *f)
{
	(void)ifaces;
	lt *P = lt_tab(), *secs = lt_tab(), *used = lt_tab();
	lt_set(P, "sections", secs);
	lbuf cmd; lb_init(&cmd);
	unsigned long long sig = 0xcbf29ce484222325ULL;
	int n = 0;
	size_t nloc;
	uint32_t *loc = local_set(sections, &nloc);
	for (size_t i = 1; i <= lt_len(sections); i++) {
		const lt *s = lt_geti(sections, (double)i);
		lt *r = lt_tab();
		lt_set(r, "name", lt_copy(lt_get(s, ".name"))); lt_set(r, "tunnel", lt_copy(lt_get(s, "tunnel"))); lt_set(r, "device", lt_copy(lt_get(s, "device")));
		lt_push(secs, r);
		if (!lt_truthy(lt_get(s, "active"))) { lt_sets(r, "state", "inactive"); continue; }
		const char *tn = lt_gets(s, "tunnel"), *dn = lt_gets(s, "device"), *mode = opt(s, "mode", "");
		if (dn) take_ports(f, dn, used);
		lt *T = tn ? fact(f, f->tunnel, tn) : NULL;
		const char *bad = !strcmp(mode, "shared") ? "shared-address-in-kernel" : strcmp(mode, "dedicated") && strcmp(mode, "dslite") ? "unsupported-mode"
			: !T || lt_gets(T, "reason") ? (T && lt_gets(T, "reason") ? lt_gets(T, "reason") : "tunnel-not-ready")
			: n == T4_MAX ? "too-many" : !dn ? "no-device" : NULL;
		uint32_t net = 0, mask = 0;
		if (!bad && !block(opt(s, "forward", ""), &net, &mask)) bad = "invalid-forward";
		if (!bad && nloc > T4_NLOCAL) bad = "too-many-local-addresses";
		lt *why = NULL, *wu = NULL, *du = NULL, *legs = NULL, *dlegs = NULL;
		int ppp = !bad && !strcmp(opt(T, "proto", ""), "pppoe"), sid = ppp ? (int)lt_getn(T, "sid", 0) : 0;
		if (ppp && (sid < 1 || sid > 0xfffe)) bad = "invalid-session";
		if (!bad && !(wu = accel_underlay(lt_get(T, "device"), &why)) && !(legs = multi_legs(f, lt_gets(T, "device"), &bad, "unsupported-underlay")))
			bad = bad ? bad : "unsupported-underlay";
		if (legs) wu = lt_copy(lt_geti(legs, 1));
		lt_unref(why); why = NULL;
		/* the downstream likewise: a bridge or bond, each address on the leg it was seen on */
		if (!bad && !(du = accel_underlay(lt_get(s, "device"), &why)) && !(dlegs = multi_legs(f, dn, &bad, "unsupported-device")))
			bad = bad ? bad : "unsupported-device";
		if (dlegs) du = lt_copy(lt_geti(dlegs, 1));
		lt_unref(why);
		if (!bad && f->t4_v1 && (ppp || dlegs)) bad = "agent-unsupported";
		if (!bad && (!wire_code(f, wu, legs) || !wire_code(f, du, dlegs))) bad = "vlan-protocol-unknown";
		unsigned long long wm = 0, pm = 0, dm = 0;
		lt *dmac = !bad ? fact(f, f->mac, dn) : NULL;
		if (!bad && (!mac48(lt_get(T, "local_mac"), &wm) || !mac48(lt_get(T, "peer_mac"), &pm))) bad = "neighbor-unresolved";
		if (!bad && !mac48(dmac, &dm)) bad = "no-mac";
		lt_unref(dmac);
		/* a session has no IPv6 header: the agent takes zeros */
		static const char z6[] = "00000000000000000000000000000000";
		lt *l6 = bad ? NULL : ppp ? lt_str(z6) : tun_hex6(lt_get(T, "local6")), *p6 = bad ? NULL : ppp ? lt_str(z6) : tun_hex6(lt_get(T, "peer6"));
		if (!bad && (!l6 || !p6)) bad = "invalid-ipv6";
		for (size_t k = 0; !bad && k <= lt_len(legs); k++)
			for (size_t j = 0; !bad && j <= lt_len(dlegs); j++) {
				const lt *u = k ? lt_geti(legs, (double)k) : wu, *d = j ? lt_geti(dlegs, (double)j) : du;
				if (lt_n(lt_get(u, "dpdk")) == lt_n(lt_get(d, "dpdk")) && lt_n(lt_get(u, "dsa")) == lt_n(lt_get(d, "dsa")) &&
				    lt_n(lt_get(u, "vid")) == lt_n(lt_get(d, "vid"))) bad = "device-is-underlay";
			}
		if (bad) lt_sets(r, "state", bad);
		else {
			int wp = (int)lt_n(lt_get(wu, "dpdk")), wd = (int)lt_n(lt_get(wu, "dsa")), wv = (int)lt_n(lt_get(wu, "vid"));
			int dp = (int)lt_n(lt_get(du, "dpdk")), dd = (int)lt_n(lt_get(du, "dsa")), dv = (int)lt_n(lt_get(du, "vid"));
			int mtu = (int)lt_getn(T, "mtu", 1500);
			lb_addf(&cmd, "t4-set %d %d %d %d %d %d %d %llu %llu %llu %s %s %u %u %d\n", n, wp, wp ? 0 : wd, wv, dp, dp ? 0 : dd, dv, wm, pm, dm,
				lt_s(l6), lt_s(p6), net, mask, mtu);
			if (ppp) lb_addf(&cmd, "t4-ppp %d %d\n", n, sid);
			for (size_t k = 1; k <= lt_len(legs); k++) {
				lt *l = lt_geti(legs, (double)k);
				int lp = (int)lt_getn(l, "dpdk", 0);
				lb_addf(&cmd, "t4-leg %d %d %d %d\n", n, lp, lp ? 0 : (int)lt_getn(l, "dsa", 0), (int)lt_getn(l, "vid", 0));
			}
			for (size_t k = 1; k <= lt_len(dlegs); k++) {
				lt *l = lt_geti(dlegs, (double)k);
				int lp = (int)lt_getn(l, "dpdk", 0);
				lb_addf(&cmd, "t4-dleg %d %d %d %d\n", n, lp, lp ? 0 : (int)lt_getn(l, "dsa", 0), (int)lt_getn(l, "vid", 0));
			}
			if (ppp || dlegs) lt_set(P, "v2", LT_TRUE);
			char t[512]; int len = text(t, sizeof t, n, wp, wd, wv, dp, dd, dv, wm, pm, dm, lt_s(l6), lt_s(p6), net, mask, mtu, sid, legs, dlegs);
			sig = fnv(sig, t, (size_t)len);
			lt_sets(r, "state", "active");
			char a[16]; struct in_addr x = { htonl(net) }; inet_ntop(AF_INET, &x, a, sizeof a);
			int plen = 0; for (uint32_t m = mask; m; m <<= 1) plen++;
			lt_set(r, "block", lt_strf("%s/%d", a, plen));
			n++;
		}
		lt_unref(l6); lt_unref(p6); lt_unref(wu); lt_unref(du); lt_unref(T); lt_unref(legs); lt_unref(dlegs);
	}
	if (n) for (size_t i = 0; i < nloc; i++) {
		char t[16]; int len = snprintf(t, sizeof t, " %08x", loc[i]);
		sig = fnv(sig, t, (size_t)len);
		lb_addf(&cmd, "t4-local %u\n", loc[i]);
	}
	free(loc);
	lbuf lines; lb_init(&lines);
	lb_adds(&lines, "begin\nt4-reset\n");
	if (n) lb_add(&lines, lb_cstr(&cmd), strlen(lb_cstr(&cmd)));
	lb_adds(&lines, "commit\n");
	lt_set(P, "lines", lb_lt(&lines));
	lt_set(P, "want", lt_strf("on=%d sig=%016llx", n ? 1 : 0, n ? sig : 0ULL));
	lt_set(P, "on", lt_bool(n > 0));
	lt *in_use = lt_tab();
	size_t it = 0; lt *k, *v;
	while (lt_next(used, &it, &k, &v)) lt_push(in_use, lt_copy(k));
	lt_unref(used);
	lt_set(P, "in_use", in_use);
	lb_free(&cmd);
	return P;
}

/* "OK on=1 n=1 sig=… v=2 txdrop=… ctr=…" -> "on=1 sig=…"; v=2 is read by t4_v2() */
int t4_v2(const lt *line) { return lt_isstr(line) && !strncmp(lt_s(line), "OK ", 3) && strstr(lt_s(line), " v=2 ") != NULL; }

static lt *t4_state(const lt *line)
{
	if (!lt_isstr(line) || strncmp(lt_s(line), "OK ", 3)) return NULL;
	lt *o = lp_match1(lt_s(line), lt_slen(line), " on=(%d)"), *g = lp_match1(lt_s(line), lt_slen(line), " sig=(%x+)");
	lt *r = o && g ? lt_strf("on=%s sig=%s", lt_s(o), lt_s(g)) : NULL;
	lt_unref(o); lt_unref(g);
	return r;
}

const pt_kind ppt_t4 = { "ipv4", "t4-status\n", t4_plan, t4_state, NULL, t4_source };
