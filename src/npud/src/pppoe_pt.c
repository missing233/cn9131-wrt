/* PPPoE passthrough: the pppoe sections of /etc/config/passthrough become the agent's PPPoE table
 * (pt-wan / pt-down / pt-member, pppoe_pt.c of the agent). The rule kind "pppoe" of passthrough.c. */
#include "pppoe_pt.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PPT_MAX_WAN 2
#define PPT_MAX_DOWN 16
/* clients per downstream port; the agent's table holds 256 */
#define PPT_MAX_CLIENTS 8
/* usable members of a bond endpoint (the agent's PT_NM) */
#define PPT_MAX_MEMBERS 8

static lt *fact(const ppt_facts *f, lt *(*fn)(void *, const char *), const char *dev) { return fn ? fn(f->ud, dev) : NULL; }
static int popcount(unsigned m) { int n = 0; for (; m; m &= m - 1) n++; return n; }
static int front(const lt *B, const char *dev) { return lt_get(lt_get(B, "npu"), dev) || lt_get(lt_get(B, "asic"), dev); }

/* The 802.1ad bit of a VLAN device's link-layer code, from the kernel's TPID; -1 when the kernel does not
 * report one (no such device, not a VLAN device): its frames cannot be told apart. */
int ppt_vlan_tpid(const ppt_facts *f, const char *dev)
{
	lt *pr = fact(f, f->vproto, dev);
	int r = !lt_isstr(pr) ? -1 : !strcmp(lt_s(pr), "88a8") ? (int)ACCEL_W_OAD : 0;
	lt_unref(pr);
	return r;
}
/* A VLAN device: its link-layer code (VID, 802.1ad bit) and *parent, from its 8021q/8021ad section, else from a
 * <parent>.<vid> name and the kernel's TPID; 0 for any other device, -1 for a VID out of range, -2 for a TPID
 * the kernel does not report. */
static int vlan_of(const ppt_facts *f, const lt *devs, const char *dev, lt **parent)
{
	*parent = NULL;
	for (size_t i = 1; i <= lt_len(devs); i++) {
		const lt *d = lt_geti(devs, (double)i);
		const char *ty = lt_gets(d, "type"), *nm = lt_gets(d, "name");
		if (ty && nm && lt_gets(d, "ifname") && (!strcmp(ty, "8021q") || !strcmp(ty, "8021ad")) && !strcmp(nm, dev)) {
			int v = lt_gets(d, "vid") ? atoi(lt_gets(d, "vid")) : 0;
			*parent = lt_str(lt_gets(d, "ifname"));
			return v >= 1 && v <= 4094 ? v | (strcmp(ty, "8021ad") ? 0 : (int)ACCEL_W_OAD) : -1;
		}
	}
	const char *dot = strrchr(dev, '.');
	if (!dot || dot == dev || !dot[1] || dot[1 + strspn(dot + 1, "0123456789")]) return 0;
	int v = atoi(dot + 1);
	*parent = lt_strn(dev, (size_t)(dot - dev));
	if (v < 1 || v > 4094) return -1;
	int ad = ppt_vlan_tpid(f, dev);
	return ad < 0 ? -2 : v | ad;
}

/* A bridge: it has members. */
static int is_bridge(const ppt_facts *f, const char *dev) { lt *m = f->members(f->ud, dev); int r = lt_len(m) > 0; lt_unref(m); return r; }
/* Switch-port mask of the chip members of a bridge; *other: it also has members that are not chip ports. */
static unsigned chip_members(const lt *B, const ppt_facts *f, const char *bridge, int *other)
{
	lt *mem = f->members(f->ud, bridge);
	unsigned mask = 0;
	*other = 0;
	for (size_t i = 1; i <= lt_len(mem); i++) {
		lt *a = lt_get(lt_get(B, "asic"), lt_s(lt_geti(mem, (double)i)));
		if (a) mask |= 1u << (int)lt_n(a); else *other = 1;
	}
	lt_unref(mem);
	return mask;
}
/* A chip port bridged with another chip port is switched by the chip: the bridge is its switching
 * domain, one passthrough endpoint. Returns the bridge name (*mask its members) or NULL. */
static lt *domain_of(const lt *B, const ppt_facts *f, const char *port, unsigned *mask)
{
	if (!lt_get(lt_get(B, "asic"), port)) return NULL;
	lt *m = fact(f, f->master, port), *bs = lt_isstr(m) ? fact(f, f->bond, lt_s(m)) : NULL;
	int other;
	if (lt_isstr(m) && !bs) {
		*mask = chip_members(B, f, lt_s(m), &other);
		if (*mask & (*mask - 1)) return m;
	}
	lt_unref(m); lt_unref(bs);
	return NULL;
}

/* An endpoint of the agent's table: {kind (port, domain, bond), id, dpdk, dsa, vid, mask, untag[, bridge]
 * [, policy, members={{dpdk,dsa}...}]}, keys: its (port, switch port, VID on the wire), names: the devices it
 * takes (in_use), dports: its DPDK ports. A bond's dpdk/dsa is its first slave, which names the endpoint in the
 * agent across failovers. */
static lt *ep_new(const char *kind, lt *id, int dpdk, int dsa, int vid)
{
	lt *e = lt_tab();
	lt_sets(e, "kind", kind); lt_set(e, "id", id);
	lt_setn(e, "dpdk", dpdk); lt_setn(e, "dsa", dsa); lt_setn(e, "vid", vid); lt_setn(e, "mask", 0); lt_setn(e, "untag", 0);
	lt_set(e, "keys", lt_tab()); lt_set(e, "names", lt_tab()); lt_set(e, "dports", lt_tab());
	return e;
}
static void ep_key(lt *e, int dpdk, int dsa, int vid) { lt_push(lt_get(e, "keys"), lt_strf("%d/%d/%d", dpdk, dpdk ? -1 : dsa, vid)); }
static void ep_dport(lt *e, int dpdk) { lt_set(lt_get(e, "dports"), lt_numfmt(dpdk, (char[32]){0}), LT_TRUE); }
static void ep_dpdk(const lt *B, const char *port, int *dpdk, int *dsa)
{
	lt *npu = lt_get(lt_get(B, "npu"), port);
	*dpdk = npu ? (int)lt_n(npu) : (int)lt_getn(B, "uplink_dpdk", 0);
	*dsa = npu ? -1 : (int)lt_n(lt_get(lt_get(B, "asic"), port));
}
static lt *port_ep(const lt *B, const char *port, const char *dev, int vid)
{
	int dp, ds;
	ep_dpdk(B, port, &dp, &ds);
	lt *e = ep_new("port", lt_strf("%s/%d", port, vid), dp, ds, vid);
	ep_key(e, dp, ds, vid); ep_dport(e, dp); lt_pushs(lt_get(e, "names"), dev);
	return e;
}
/* names: the member devices, the bridge first */
static lt *domain_ep(const lt *B, const char *bridge, int vid, unsigned mask, unsigned untag, lt *names)
{
	int up = (int)lt_getn(B, "uplink_dpdk", 0);
	lt *e = ep_new("domain", lt_strf("%s/%d", bridge, vid), up, -1, vid);
	lt_setn(e, "mask", mask); lt_setn(e, "untag", untag); lt_sets(e, "bridge", bridge);
	for (int b = 1; b < 32; b++) if (mask >> b & 1) ep_key(e, 0, b, untag >> b & 1 ? 0 : vid);
	ep_dport(e, up);
	lt_set(e, "names", names);
	return e;
}
/* The legs of a bridge (or of an 802.1Q device on it) as one endpoint: what accel_bridge_underlay derives
 * for protocol offload, a bond member standing for the slaves it transmits on (same VLAN on their wire).
 * Frames to it leave on the leg its peer was last seen on. NULL and *why without a front-port leg, or
 * while the host has a bridge firewall: frames taken from the legs would pass by it. */
lt *ppt_bridge_legs(const ppt_facts *f, const char *dev, const char *bridge, const char **why)
{
	if (f->bridge_fw && (*why = f->bridge_fw(f->ud))) return NULL;
	lt *mem = f->members(f->ud, bridge), *vl = fact(f, f->brvlans, bridge), *flat = lt_tab();
	for (size_t i = 1; i <= lt_len(mem); i++) {
		const char *m = lt_s(lt_geti(mem, (double)i));
		lt *bs = fact(f, f->bond, m), *us = lt_get(bs, "usable");
		if (!bs) lt_pushs(flat, m);
		for (size_t k = 1; k <= lt_len(us); k++) {
			lt_push(flat, lt_copy(lt_geti(us, (double)k)));
			if (vl && lt_get(vl, m)) lt_set(vl, lt_s(lt_geti(us, (double)k)), lt_copy(lt_get(vl, m)));
		}
		lt_unref(bs);
	}
	lt *d = lt_str(dev), *b = lt_str(bridge), *w = NULL, *protos = lt_tab();
	/* the TPIDs of the VLAN devices among dev and the members: legs carry their wire's tags */
	int unknown = 0, V = 0;
	for (size_t i = 0; i <= lt_len(flat); i++) {
		const char *n = i ? lt_s(lt_geti(flat, (double)i)) : dev;
		lt *par = NULL;
		int c = n ? vlan_of(f, NULL, n, &par) : 0;
		if (c > 0 && (c & ACCEL_W_OAD)) lt_sets(protos, n, "88a8");
		if (!i && c > 0) V = c & 4095;
		unknown |= c == -2;
		lt_unref(par);
	}
	lt *u = unknown ? NULL : accel_bridge_underlay(d, b, flat, vl, protos, NULL, &w), *legs = u ? lt_ref(lt_get(u, "members")) : NULL;
	lt_unref(protos);
	/* a leg whose port does not forward the VLAN (per-VLAN STP, MST): the bridge drops its frames */
	if (vl && !V) V = (int)lt_getn(lt_get(vl, bridge), "pvid", 0);
	char vs[16]; snprintf(vs, sizeof vs, "%d", V);
	for (size_t i = lt_len(legs); vl && i >= 1; i--) {
		lt *x = NULL, *l = lt_geti(legs, (double)i);
		const char *ld = lt_gets(l, "device");
		int lv = ld ? vlan_of(f, NULL, ld, &x) : 0;
		const char *pn = lv > 0 && x ? lt_s(x) : ld;
		if (pn && (lt_get(lt_get(lt_get(vl, ld), "blocked"), vs) || lt_get(lt_get(lt_get(vl, pn), "blocked"), vs))) lt_unref(lt_remove(legs, (size_t)i));
		lt_unref(x);
	}
	if (legs && !lt_len(legs)) { lt_unref(legs); legs = NULL; *why = "stp-blocked"; }
	if (!u) *why = unknown ? "vlan-protocol-unknown" : lt_s(w) && !strcmp(lt_s(w), "bridge-without-front-port") ? "not-a-port"
		: lt_s(w) && !strcmp(lt_s(w), "vlan-protocol-mismatch") ? "vlan-protocol-mismatch" : "unsupported-underlay";
	lt_unref(u); lt_unref(w); lt_unref(d); lt_unref(b); lt_unref(flat); lt_unref(vl); lt_unref(mem);
	return legs;
}
static lt *legs_ep(const lt *B, const ppt_facts *f, const char *dev, const char *bridge, const char **why)
{
	lt *legs = ppt_bridge_legs(f, dev, bridge, why), *e = NULL, *mem = f->members(f->ud, bridge);
	(void)B;
	if (legs) {
		lt *l1 = lt_geti(legs, 1);
		e = ep_new("legs", lt_strf("%s/%s", bridge, dev), (int)lt_getn(l1, "dpdk", 0), (int)lt_getn(l1, "dsa", -1), (int)lt_getn(l1, "vid", 0));
		lt_sets(e, "bridge", bridge);
		lt_pushs(lt_get(e, "names"), dev);
		for (size_t i = 1; i <= lt_len(mem); i++) lt_push(lt_get(e, "names"), lt_copy(lt_geti(mem, (double)i)));
		lt *ls = lt_tab();
		for (size_t i = 1; i <= lt_len(legs); i++) {
			lt *l = lt_geti(legs, (double)i), *x = lt_tab();
			int dp = (int)lt_getn(l, "dpdk", 0), ds = (int)lt_getn(l, "dsa", -1), v = (int)lt_getn(l, "vid", 0);
			lt_setn(x, "dpdk", dp); lt_setn(x, "dsa", ds); lt_setn(x, "vid", v); lt_push(ls, x);
			ep_key(e, dp, ds, v); ep_dport(e, dp);
		}
		lt_set(e, "legs", ls);
	}
	lt_unref(legs); lt_unref(mem);
	return e;
}
/* A bond, or a VLAN of it: every slave a member bondnh takes (accel_bond_member); the members the bond transmits
 * on now. Tagged slaves put the endpoint in their VLAN: one VID for all of them (the agent's endpoint has one),
 * and no tag on the bond itself. */
static lt *bond_ep(const ppt_facts *f, const lt *bs, const char *bond, const char *dev, int vid, const char **why)
{
	int mode = (int)lt_getn(bs, "mode", -1);
	lt *sl = lt_get(bs, "slaves"), *us = lt_get(bs, "usable");
	if (mode != 1 && mode != 2 && mode != 4) { *why = "bond-mode"; return NULL; }
	if (!lt_len(sl) || !lt_len(us)) { *why = "bond-down"; return NULL; }
	if (lt_len(us) > PPT_MAX_MEMBERS) { *why = "too-many-members"; return NULL; }
	lt *ms = lt_tab();
	int sv = -1;
	for (size_t i = 1; i <= lt_len(sl); i++) {
		lt *s = lt_geti(sl, (double)i), *pr = lt_isstr(s) ? fact(f, f->vproto, lt_s(s)) : NULL;
		lt *e = accel_bond_member(s, lt_isstr(pr) ? lt_s(pr) : NULL);
		lt_unref(pr);
		int v = e ? (int)lt_getn(e, "vid", 0) : 0;
		*why = !e ? "not-a-port" : sv >= 0 && v != sv ? "bond-member-vids-differ" : v && vid ? "bond-member-two-tags" : NULL;
		if (*why) { lt_unref(e); lt_unref(ms); return NULL; }
		sv = v;
		lt_set(ms, lt_s(s), e);
	}
	int wv = sv ? sv : vid;
	lt *m1 = lt_get(ms, lt_s(lt_geti(sl, 1)));
	lt *e = ep_new("bond", lt_strf("%s/%d", bond, wv), (int)lt_getn(m1, "dpdk", 0), (int)lt_getn(m1, "dsa", -1), wv), *m = lt_tab();
	lt_setn(e, "policy", mode == 1 ? 0 : lt_getn(bs, "policy", 0));
	lt_pushs(lt_get(e, "names"), dev);
	for (size_t i = 1; i <= lt_len(sl); i++) {
		lt *x = lt_get(ms, lt_s(lt_geti(sl, (double)i)));
		int dp = (int)lt_getn(x, "dpdk", 0), ds = (int)lt_getn(x, "dsa", -1);
		ep_key(e, dp, ds, wv); ep_dport(e, dp); lt_pushs(lt_get(e, "names"), lt_s(lt_geti(sl, (double)i)));
	}
	for (size_t i = 1; i <= lt_len(us); i++) {
		lt *u = lt_get(ms, lt_s(lt_geti(us, (double)i))), *x = lt_tab();
		lt_setn(x, "dpdk", lt_getn(u, "dpdk", 0)); lt_setn(x, "dsa", lt_getn(u, "dsa", -1)); lt_push(m, x);
	}
	lt_set(e, "members", m);
	lt_unref(ms);
	return e;
}
/* The chip VLAN a downstream device is switched in, as one endpoint: a port of a filtering bridge stands for
 * the bridge's members carrying its native VLAN (tagged or untagged), a VLAN device bridged with VLAN devices
 * of other chip ports for those, a port of another bridge for the bridge's chip ports. NULL: not switched. */
static lt *switched_ep(const lt *B, const ppt_facts *f, const lt *devs, const char *port, const char *dev, int vid)
{
	if (!lt_get(lt_get(B, "asic"), port)) return NULL;
	lt *m = fact(f, f->master, dev), *bs = lt_isstr(m) ? fact(f, f->bond, lt_s(m)) : NULL;
	lt *vl = lt_isstr(m) && !bs ? fact(f, f->brvlans, lt_s(m)) : NULL, *e = NULL;
	if (!lt_isstr(m) || bs || (vid && vl)) goto out;
	int v = vid;
	if (vl && !(v = (int)lt_getn(lt_get(vl, port), "pvid", 0))) goto out;
	char vs[16]; snprintf(vs, sizeof vs, "%d", v);
	const char *bp = lt_gets(lt_get(vl, lt_s(m)), "proto");
	if (bp && !strcmp(bp, "88a8")) v |= (int)ACCEL_W_OAD;
	unsigned mask = 0, untag = 0;
	lt *mem = f->members(f->ud, lt_s(m)), *names = lt_tab();
	lt_pushs(names, lt_s(m));
	for (size_t i = 1; i <= lt_len(mem); i++) {
		const char *x = lt_s(lt_geti(mem, (double)i)), *tg = vl ? lt_gets(lt_get(lt_get(vl, x), "vids"), vs) : NULL;
		lt *par = NULL;
		int xv = vid ? vlan_of(f, devs, x, &par) : 0;
		lt *a = vid && !par ? NULL : lt_get(lt_get(B, "asic"), vid ? lt_s(par) : x);
		if (a && (vl ? tg != NULL : xv == vid)) {
			mask |= 1u << (int)lt_n(a);
			if (tg && !strcmp(tg, "u")) untag |= 1u << (int)lt_n(a);
			lt_pushs(names, x);
		}
		lt_unref(par);
	}
	lt_unref(mem);
	if (popcount(mask) >= 2) e = domain_ep(B, lt_s(m), v, mask, vl ? untag : 0, names);
	else lt_unref(names);
out:
	lt_unref(m); lt_unref(bs); lt_unref(vl);
	return e;
}
/* A VLAN of a filtering bridge: its chip members carrying the VLAN. A VLAN device whose TPID is not the
 * bridge's puts its tag inside the bridge's PVID instead (br_allowed_ingress): no single wire VLAN. */
static lt *brvlan_ep(const lt *B, const ppt_facts *f, const char *bridge, int vid, const char **why)
{
	lt *vl = fact(f, f->brvlans, bridge), *mem = f->members(f->ud, bridge), *names = lt_tab(), *e = NULL;
	const char *bp = lt_gets(lt_get(vl, bridge), "proto");
	char vs[16]; snprintf(vs, sizeof vs, "%d", vid & 4095);
	if (vl && !(vid & ACCEL_W_OAD) != !(bp && !strcmp(bp, "88a8"))) {
		*why = "vlan-protocol-mismatch";
		lt_unref(names); lt_unref(vl); lt_unref(mem);
		return NULL;
	}
	unsigned mask = 0, untag = 0;
	lt_pushs(names, bridge);
	for (size_t i = 1; vl && i <= lt_len(mem); i++) {
		const char *x = lt_s(lt_geti(mem, (double)i)), *tg = lt_gets(lt_get(lt_get(vl, x), "vids"), vs);
		lt *a = lt_get(lt_get(B, "asic"), x);
		if (!a || !tg) continue;
		mask |= 1u << (int)lt_n(a);
		if (!strcmp(tg, "u")) untag |= 1u << (int)lt_n(a);
		lt_pushs(names, x);
	}
	if (mask) e = domain_ep(B, bridge, vid, mask, untag, names);
	else { lt_unref(names); *why = "not-a-port"; }
	lt_unref(vl); lt_unref(mem);
	return e;
}
/* The endpoint a downstream device stands for, or NULL and *why. A port enslaved to a bond stands for the bond. */
static lt *down_ep(const lt *B, const ppt_facts *f, const lt *devs, const char *n, const char **why)
{
	lt *par = NULL, *e = NULL, *bs = NULL, *m = NULL;
	int vid = n && valid_ifname(n) ? vlan_of(f, devs, n, &par) : -1;
	const char *base = vid ? lt_s(par) : n;
	*why = vid == -2 ? "vlan-protocol-unknown" : "not-a-port";
	if (vid < 0) goto out;
	if (front(B, base)) {
		m = fact(f, f->master, base);
		bs = lt_isstr(m) ? fact(f, f->bond, lt_s(m)) : NULL;
		if (!bs && vid) {	/* a VLAN device enslaved to a bond stands for the bond like a port */
			lt_unref(m); m = fact(f, f->master, n);
			bs = lt_isstr(m) ? fact(f, f->bond, lt_s(m)) : NULL;
			if (bs) { e = bond_ep(f, bs, lt_s(m), lt_s(m), 0, why); goto out; }
		}
		if (bs && vid) *why = "bond-member";   /* the bond takes the tagged frames of its slaves */
		else if (bs) e = bond_ep(f, bs, lt_s(m), lt_s(m), 0, why);
		else if (!(e = switched_ep(B, f, devs, base, n, vid))) e = port_ep(B, base, n, vid);
	} else if ((bs = fact(f, f->bond, base))) e = bond_ep(f, bs, base, n, vid, why);
	else if (vid) e = brvlan_ep(B, f, base, vid, why);
out:
	lt_unref(par); lt_unref(bs); lt_unref(m);
	return e;
}

/* An upstream candidate: {iface, device} with *ep its endpoint, or {iface, device, reason}. A bridge of chip
 * ports (the production WAN behind the switching domain) is a domain endpoint. */
static lt *wan_entry(const lt *B, const ppt_facts *f, const lt *devs, const lt *ifc, lt **ep)
{
	const char *dev = lt_gets(ifc, "device"), *why = NULL;
	lt *e = lt_tab();
	*ep = NULL;
	lt_set(e, "iface", lt_copy(lt_get(ifc, "interface")));
	lt_sets(e, "device", dev);
	int other;
	unsigned bm = valid_ifname(dev) ? chip_members(B, f, dev, &other) : 0;
	if (bm && !other) {
		lt *names = lt_tab(); lt_pushs(names, dev); lt *mem = f->members(f->ud, dev);
		for (size_t i = 1; i <= lt_len(mem); i++) lt_push(names, lt_copy(lt_geti(mem, (double)i)));
		lt_unref(mem); *ep = domain_ep(B, dev, 0, bm, 0, names);
		return e;
	}
	if (bm || other) {
		if (!(*ep = legs_ep(B, f, dev, dev, &why))) lt_sets(e, "reason", why);
		return e;
	}
	lt *par = NULL, *m = NULL, *bs = NULL, *dom = NULL;
	int vid = valid_ifname(dev) ? vlan_of(f, devs, dev, &par) : -3;
	const char *base = vid ? lt_s(par) : dev;
	unsigned dm;
	if (vid < 0) why = vid == -1 ? "invalid-vlan" : vid == -2 ? "vlan-protocol-unknown" : "invalid-underlay";
	else if (front(B, base)) {
		m = fact(f, f->master, base);
		bs = lt_isstr(m) ? fact(f, f->bond, lt_s(m)) : NULL;
		if (!bs && vid) { lt_unref(m); m = fact(f, f->master, dev); bs = lt_isstr(m) ? fact(f, f->bond, lt_s(m)) : NULL; }
		if (bs) why = "bond-member";
		else if (!vid && (dom = domain_of(B, f, base, &dm))) why = "port-in-switching-domain";
		else *ep = port_ep(B, base, dev, vid);
	} else if ((bs = fact(f, f->bond, base))) *ep = bond_ep(f, bs, base, dev, vid, &why);
	else if (vid > 0 && is_bridge(f, base)) *ep = legs_ep(B, f, dev, base, &why);
	else why = "unsupported-underlay";
	if (why) lt_sets(e, "reason", why);
	lt_unref(par); lt_unref(m); lt_unref(bs); lt_unref(dom);
	return e;
}

static int enabled(const lt *s) { const char *v = lt_gets(s, "enabled"); return v && !strcmp(v, "1"); }
/* port dsa vlan as the agent stores them: no switch port on a line port or for a domain */
static int ep_dsa(const lt *e) { return lt_getn(e, "dpdk", 0) || lt_getn(e, "mask", 0) ? -1 : (int)lt_getn(e, "dsa", 0); }
/* The endpoint in the agent's pt-status form and its pt-member lines (side 0 WAN, 1 downstream). */
static void ep_program(const lt *e, int side, int slot, lbuf *st, lbuf *cmd)
{
	lb_addf(st, "%d:%d:%d:%x:%x", (int)lt_getn(e, "dpdk", 0), ep_dsa(e), (int)lt_getn(e, "vid", 0), (unsigned)lt_getn(e, "mask", 0), (unsigned)lt_getn(e, "untag", 0));
	lt *ls = lt_get(e, "legs");
	if (ls) lb_adds(st, ":L/");
	for (size_t i = 1; i <= lt_len(ls); i++) {
		lt *l = lt_geti(ls, (double)i);
		int dp = (int)lt_getn(l, "dpdk", 0), ds = (int)lt_getn(l, "dsa", 0), v = (int)lt_getn(l, "vid", 0);
		lb_addf(st, "%x.%d,", dp ? dp : 4 + ds, v);
		lb_addf(cmd, "pt-leg %d %d %d %d %d\n", side, slot, dp, dp ? 0 : ds, v);
	}
	lt *m = lt_get(e, "members");
	if (!m) return;
	int pol = (int)lt_getn(e, "policy", 0);
	lb_addf(st, ":%d/", pol);
	for (size_t i = 1; i <= lt_len(m); i++) {
		int dp = (int)lt_getn(lt_geti(m, (double)i), "dpdk", 0), ds = (int)lt_getn(lt_geti(m, (double)i), "dsa", 0);
		lb_addf(st, "%x", dp ? dp : 4 + ds);
		lb_addf(cmd, "pt-member %d %d %d %d %d\n", side, slot, dp, dp ? 0 : ds, pol);
	}
}
/* NULL: free; "wan-port": the keys of this section's WAN; "port-in-use": taken by another */
static const char *ep_clash(const lt *e, const lt *keys, int nw)
{
	char own[16]; snprintf(own, sizeof own, "w%d", nw);
	const char *r = NULL;
	lt *k = lt_get(e, "keys");
	for (size_t i = 1; i <= lt_len(k); i++) {
		const char *o = lt_gets(keys, lt_s(lt_geti(k, (double)i)));
		if (o && !strcmp(o, own)) return "wan-port";
		if (o) r = "port-in-use";
	}
	return r;
}
static void ep_take(const lt *e, lt *keys, const char *owner, lt *used)
{
	lt *k = lt_get(e, "keys"), *n = lt_get(e, "names");
	for (size_t i = 1; i <= lt_len(k); i++) lt_sets(keys, lt_s(lt_geti(k, (double)i)), owner);
	for (size_t i = 1; i <= lt_len(n); i++) lt_set(used, lt_s(lt_geti(n, (double)i)), LT_TRUE);
}

/* The device to hold promiscuous for an endpoint with an NPU line port (its first name: the port, the bond or
 * a VLAN device of either, and the kernel passes the mode down to the ports). Chip ports arrive on the uplink,
 * which takes every address. */
static void ep_promisc(const lt *B, const lt *e, lt *rx)
{
	size_t it = 0; lt *k, *v;
	while (lt_next(lt_get(e, "dports"), &it, &k, &v))
		if (atoi(lt_s(k)) != (int)lt_getn(B, "uplink_dpdk", 0)) lt_setk(rx, lt_copy(lt_geti(lt_get(e, "names"), 1)), LT_TRUE);
}

/* Downstream candidates beyond the front ports: the bonds and VLAN devices of the network configuration. */
static void candidates(const lt *B, const ppt_facts *f, const lt *dump, lt *ports)
{
	lt *seen = lt_tab(), *devs = lt_get(dump, "device"), *ifs = lt_get(dump, "interface");
	for (size_t k = 0; k < 2; k++) {
		lt *l = k ? ifs : devs;
		for (size_t i = 1; i <= lt_len(l); i++) {
			const lt *d = lt_geti(l, (double)i);
			const char *n = lt_gets(d, k ? "device" : "name");
			lt *par = NULL, *bs = NULL;
			if (!n || !valid_ifname(n) || front(B, n) || lt_get(seen, n)) continue;
			/* a TPID the kernel does not report is listed with its reason */
			int vid = vlan_of(f, devs, n, &par), tagged = vid > 0 || vid == -2;
			bs = vid ? NULL : fact(f, f->bond, n);
			lt *mem = tagged && !front(B, lt_s(par)) ? f->members(f->ud, lt_s(par)) : NULL;
			lt *pbs = tagged && !front(B, lt_s(par)) && !lt_len(mem) ? fact(f, f->bond, lt_s(par)) : NULL;
			if (bs || (tagged && (front(B, lt_s(par)) || lt_len(mem) || pbs))) {
				const char *why = NULL;
				lt *e = down_ep(B, f, devs, n, &why), *p = lt_tab();
				lt_sets(p, "name", n);
				if (!e) lt_sets(p, "reason", why);
				lt_push(ports, p);
				lt_set(seen, n, LT_TRUE);
				lt_unref(e);
			}
			lt_unref(par); lt_unref(bs); lt_unref(mem); lt_unref(pbs);
		}
	}
	lt_unref(seen);
}

lt *ppt_plan(const lt *sections, const lt *dump, const ppt_facts *f)
{
	lt *B = board_active(), *P = lt_tab(), *ports = lt_tab(), *wans = lt_tab(), *secs = lt_tab(), *downs = lt_tab();
	lt *dbr = lt_tab(), *dwan = lt_tab(), *wbr = lt_tab(), *devs = lt_get(dump, "device"), *weps = lt_tab();
	lt_set(P, "ports", ports); lt_set(P, "wans", wans); lt_set(P, "sections", secs); lt_set(P, "downstream", downs);
	/* agent downstream index -> domain bridge and WAN index, WAN index -> domain bridge (FDB pins) */
	lt_set(P, "dbridge", dbr); lt_set(P, "dwan", dwan); lt_set(P, "wbridge", wbr);
	lt *front_l = lt_get(B, "front");
	for (size_t i = 1; i <= lt_len(front_l); i++) {
		const char *n = lt_s(lt_geti(front_l, (double)i)), *why = NULL;
		lt *e = down_ep(B, f, devs, n, &why), *p = lt_tab();
		lt_sets(p, "name", n);
		if (!e) lt_sets(p, "reason", why);
		lt_push(ports, p);
		lt_unref(e);
	}
	candidates(B, f, dump, ports);
	lt *ifs = lt_get(dump, "interface");
	for (size_t i = 1; i <= lt_len(ifs); i++) {
		lt *v = lt_geti(ifs, (double)i), *ep = NULL;
		if (!lt_isstr(lt_get(v, "device")) || !lt_isstr(lt_get(v, "interface"))) continue;
		lt_push(wans, wan_entry(B, f, devs, v, &ep));
		if (ep) lt_set(weps, lt_gets(v, "interface"), ep);
	}
	lbuf cmd, want, wl, dl; lb_init(&cmd); lb_init(&want); lb_init(&wl); lb_init(&dl);
	lt *keys = lt_tab(), *ids = lt_tab(), *used = lt_tab(), *rx = lt_tab();
	int nw = 0, nd = 0;
	for (size_t i = 1; i <= lt_len(sections); i++) {
		const lt *s = lt_geti(sections, (double)i);
		lt *r = lt_tab(), *rd = lt_tab();
		lt_set(r, "name", lt_copy(lt_get(s, ".name"))); lt_set(r, "wan", lt_copy(lt_get(s, "wan"))); lt_set(r, "downstream", rd);
		lt_push(secs, r);
		if (!enabled(s)) { lt_sets(r, "state", "disabled"); continue; }
		lt *w = NULL;
		for (size_t k = 1; k <= lt_len(wans); k++) if (lt_eq(lt_get(lt_geti(wans, (double)k), "iface"), lt_get(s, "wan"))) w = lt_geti(wans, (double)k);
		lt *we = w ? lt_get(weps, lt_gets(w, "iface")) : NULL;
		const char *bad = !w ? "no-such-interface" : lt_gets(w, "reason") ? lt_gets(w, "reason") : nw == PPT_MAX_WAN ? "too-many-wans"
			: ep_clash(we, keys, -1) ? "port-in-use" : NULL;
		if (bad) { lt_sets(r, "state", bad); continue; }
		lt *mac = fact(f, f->mac, lt_gets(w, "device"));
		unsigned b[6], ok = lt_isstr(mac) && sscanf(lt_s(mac), "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) == 6;
		lt_unref(mac);
		if (!ok) { lt_sets(r, "state", "no-mac"); continue; }
		unsigned long long m = 0;
		for (int k = 0; k < 6; k++) m = m << 8 | b[k];
		int dp = (int)lt_getn(we, "dpdk", 0), wm = (int)lt_getn(we, "mask", 0);
		lb_addf(&cmd, "pt-wan %d %d %d %d %llu %d %u %u\n", nw, dp, dp || wm ? 0 : (int)lt_getn(we, "dsa", 0), (int)lt_getn(we, "vid", 0), m, PPT_MAX_CLIENTS,
			(unsigned)wm, (unsigned)lt_getn(we, "untag", 0));
		lb_addf(&wl, "%d:", nw);
		ep_program(we, 0, nw, &wl, &cmd);
		lb_addc(&wl, ',');
		char owner[16]; snprintf(owner, sizeof owner, "w%d", nw);
		ep_take(we, keys, owner, used);
		if (wm || lt_get(we, "legs")) lt_seti(wbr, nw + 1, lt_copy(lt_get(we, "bridge")));
		lt *dl_names = lt_get(s, "downstream");
		lt *one = lt_isstr(dl_names) ? lt_tab() : NULL;
		if (one) lt_push(one, lt_copy(dl_names));
		lt *names = one ? one : dl_names;
		int any = 0;
		for (size_t k = 1; k <= lt_len(names); k++) {
			const char *n = lt_s(lt_geti(names, (double)k)), *why = NULL;
			lt *e = lt_tab(); lt_sets(e, "name", n); lt_push(rd, e);
			lt *de = down_ep(B, f, devs, n, &why);
			lt *own = de ? lt_get(ids, lt_gets(de, "id")) : NULL;
			/* another name of an endpoint this WAN has already (a second port of a domain or a bond) */
			if (own && lt_n(own) == nw) { lt_sets(e, "state", "active"); lt_unref(de); continue; }
			const char *rs = !de ? why : ep_clash(de, keys, nw) ? ep_clash(de, keys, nw) : nd == PPT_MAX_DOWN ? "too-many-ports" : NULL;
			if (rs) { lt_sets(e, "state", rs); lt_unref(de); continue; }
			int pdp = (int)lt_getn(de, "dpdk", 0), dm = (int)lt_getn(de, "mask", 0);
			lb_addf(&cmd, "pt-down %d %d %d %d %d %u %u\n", nd, pdp, pdp || dm ? 0 : (int)lt_getn(de, "dsa", 0), (int)lt_getn(de, "vid", 0), nw,
				(unsigned)dm, (unsigned)lt_getn(de, "untag", 0));
			lb_addf(&dl, "%d:%d:", nd, nw);
			ep_program(de, 1, nd, &dl, &cmd);
			lb_addc(&dl, ',');
			ep_take(de, keys, "d", used);
			ep_promisc(B, de, rx);
			lt_set(ids, lt_gets(de, "id"), lt_num(nw));
			if (dm) lt_seti(dbr, nd + 1, lt_copy(lt_get(de, "bridge")));
			lt_seti(dwan, nd + 1, lt_num(nw));
			lt_sets(e, "state", "active");
			lt_seti(downs, nd + 1, dm ? lt_copy(lt_get(de, "bridge")) : lt_str(n));
			lt_unref(de);
			nd++; any = 1;
		}
		lt_unref(one);
		if (any) ep_promisc(B, we, rx);
		lt_sets(r, "state", any ? "active" : "no-downstream");
		nw++;
	}
	lbuf lines; lb_init(&lines);
	lb_adds(&lines, "begin\npt-reset\n");
	if (nd) lb_add(&lines, lb_cstr(&cmd), strlen(lb_cstr(&cmd)));
	lb_adds(&lines, "commit\n");
	lb_addf(&want, "on=%d wan=%s downstream=%s", nd ? 1 : 0, nd ? lb_cstr(&wl) : "", nd ? lb_cstr(&dl) : "");
	lt_set(P, "lines", lb_lt(&lines));
	lt_set(P, "want", lb_lt(&want));
	lt_set(P, "on", lt_bool(nd > 0));
	lt *in_use = lt_tab();
	size_t it = 0; lt *k, *v;
	if (nd) while (lt_next(used, &it, &k, &v)) lt_push(in_use, lt_copy(k));
	lt_set(P, "in_use", in_use);
	lt *pr = lt_tab(); it = 0;
	while (lt_next(rx, &it, &k, &v)) lt_push(pr, lt_copy(k));
	lt_set(P, "promisc", pr);
	lt_unref(rx); lt_unref(used); lt_unref(keys); lt_unref(ids); lt_unref(weps);
	lb_free(&cmd); lb_free(&wl); lb_free(&dl);
	return P;
}

/* "OK on=1 frames_up=.. wan=0:0:3:0, downstream=0:0:6:0:0," -> "on=1 wan=... downstream=..." */
static lt *agent_state(const lt *line)
{
	if (!lt_isstr(line) || strncmp(lt_s(line), "OK ", 3)) return NULL;
	lt *on = lp_match1(lt_s(line), lt_slen(line), " on=(%d)");
	lt *w = lp_match1(lt_s(line), lt_slen(line), " wan=(%S*)");
	lt *d = lp_match1(lt_s(line), lt_slen(line), " downstream=(%S*)");
	lt *r = on && w && d ? lt_strf("on=%s wan=%s downstream=%s", lt_s(on), lt_s(w), lt_s(d)) : NULL;
	lt_unref(on); lt_unref(w); lt_unref(d);
	return r;
}

lt *ppt_parse_clients(const lt *line, const lt *downs, const lt *dbridge, int *next)
{
	lt *out = lt_tab();
	*next = -1;
	if (!lt_isstr(line) || strncmp(lt_s(line), "OK", 2)) { *next = -2; return out; }
	lp_gm g; lp_gmatch_init(&g, lt_s(line), lt_slen(line), " (%x+),(%d+),(%d+),(%d+),(%d+),(%d+),(%d+),(%d+),(%x+),(%d+)");
	lt *c[10];
	while (lp_gmatch_next(&g, c, 10)) {
		lt *e = lt_tab();
		const char *h = lt_s(c[0]);
		lt_set(e, "mac", lt_strf("%.2s:%.2s:%.2s:%.2s:%.2s:%.2s", h, h + 2, h + 4, h + 6, h + 8, h + 10));
		lt_set(e, "port", lt_copy(lt_geti(downs, atof(lt_s(c[1])) + 1)));
		lt_setn(e, "session", atof(lt_s(c[2])));
		lt_setn(e, "rx_packets", atof(lt_s(c[3]))); lt_setn(e, "rx_bytes", atof(lt_s(c[4])));
		lt_setn(e, "tx_packets", atof(lt_s(c[5]))); lt_setn(e, "tx_bytes", atof(lt_s(c[6])));
		lt_setn(e, "idle", atof(lt_s(c[7])));
		lt_setn(e, "down", atof(lt_s(c[1])));
		const char *pm = lt_s(c[8]);
		if (lt_slen(c[8]) == 12 && strcmp(pm, "000000000000"))
			lt_set(e, "peer", lt_strf("%.2s:%.2s:%.2s:%.2s:%.2s:%.2s", pm, pm + 2, pm + 4, pm + 6, pm + 8, pm + 10));
		/* a switching-domain downstream: the member the client is on */
		lt *dn = lt_get(e, "port"), *sp = lt_geti(lt_get(board_active(), "asic_name"), atof(lt_s(c[9])));
		if (lt_isstr(dn) && lt_isstr(lt_geti(dbridge, atof(lt_s(c[1])) + 1)) && lt_isstr(sp)) {
			lt_set(e, "domain", lt_copy(dn)); lt_set(e, "port", lt_copy(sp));
		}
		if (lt_slen(c[0]) == 12) lt_push(out, e); else lt_unref(e);
		lp_free(c, 10);
	}
	lt *n = lp_match1(lt_s(line), lt_slen(line), " next=(%-?%d+)");
	if (n) *next = atoi(lt_s(n));
	lt_unref(n);
	return out;
}

static double clients_at = -1e9;
static lt *last_clients, *pinned;   /* pinned: "bridge|mac" -> true, the FDB entries this module added */

/* A switching domain only sends to the CPU port what its FDB points there. Downstream domain: the BRAS
 * MACs its clients talk to; WAN domain: the clients' MACs. Each is a local entry on the bridge, which
 * switchd pins to the CPU port in the chip (pppoe_pt_sys.c fdb). */
static void ppt_pins(const lt *P, const lt *clients, const ppt_facts *f)
{
	lt *want = lt_tab();
	for (size_t i = 1; i <= lt_len(clients); i++) {
		const lt *c = lt_geti(clients, (double)i);
		double d = lt_getn(c, "down", -1);
		lt *db = lt_geti(lt_get(P, "dbridge"), d + 1), *wb = lt_geti(lt_get(P, "wbridge"), lt_n(lt_geti(lt_get(P, "dwan"), d + 1)) + 1);
		if (lt_isstr(db) && lt_isstr(lt_get(c, "peer"))) lt_setk(want, lt_strf("%s|%s", lt_s(db), lt_gets(c, "peer")), LT_TRUE);
		if (lt_isstr(wb)) lt_setk(want, lt_strf("%s|%s", lt_s(wb), lt_gets(c, "mac")), LT_TRUE);
	}
	if (!pinned) pinned = lt_tab();
	size_t it = 0; lt *k, *v;
	lt *gone = lt_tab();
	while (lt_next(pinned, &it, &k, &v)) if (!lt_getk(want, k)) lt_push(gone, lt_copy(k));
	for (size_t i = 1; i <= lt_len(gone); i++) {
		const char *e = lt_s(lt_geti(gone, (double)i)), *bar = strchr(e, '|');
		char br[32]; snprintf(br, sizeof br, "%.*s", (int)(bar - e), e);
		f->fdb(f->ud, br, bar + 1, 0);
		lt_setk(pinned, lt_copy(lt_geti(gone, (double)i)), NULL);
	}
	/* re-added every round (replace): the entry goes with its port when that port leaves the bridge */
	it = 0;
	while (lt_next(want, &it, &k, &v)) {
		const char *e = lt_s(k), *bar = strchr(e, '|');
		char br[32]; snprintf(br, sizeof br, "%.*s", (int)(bar - e), e);
		if (!f->fdb(f->ud, br, bar + 1, 1)) lt_setk(pinned, lt_copy(k), LT_TRUE);
	}
	lt_unref(gone); lt_unref(want);
}

/* pt-clients pages, at most every 5 s; the last complete list is kept between refreshes. Off: the
 * FDB pins go. */
static void ppt_refresh(npud_ctx *x, lt *P, const ppt_facts *f)
{
	if (!lt_truthy(lt_get(P, "on"))) { lt_unref(last_clients); last_clients = NULL; lt *none = lt_tab(); ppt_pins(P, none, f); lt_unref(none); return; }
	double now = x->uptime(x);
	if (now - clients_at >= 5) {
		lt *all = lt_tab(), *err = NULL;
		int next = 0;
		while (next >= 0) {
			char q[32]; snprintf(q, sizeof q, "pt-clients %d\n", next);
			lt *r = rss_batch(x, q, &err);
			lt *page = r ? ppt_parse_clients(lt_geti(r, 1), lt_get(P, "downstream"), lt_get(P, "dbridge"), &next) : NULL;
			lt_unref(r);
			if (!page) { next = -2; break; }
			for (size_t i = 1; i <= lt_len(page); i++) lt_push(all, lt_copy(lt_geti(page, (double)i)));
			lt_unref(page);
		}
		lt_unref(err);
		if (next == -1) { lt_unref(last_clients); last_clients = all; clients_at = now; ppt_pins(P, all, f); } else lt_unref(all);
	}
	lt_set(P, "clients", last_clients ? lt_copy(last_clients) : lt_tab());
}

const pt_kind ppt_pppoe = { "pppoe", "pt-status\n", ppt_plan, agent_state, ppt_refresh, NULL };

/* ---- PPPoE relay inside a bridge: every bridge VLAN with two legs or more, while Linux would forward
 * PPPoE frames between them unchanged (docs/acceleration.md, "Bridged traffic") */
#define RL_MAX_DOM 8
#define RL_MAX_LEGS 16
/* the agent's RL_NX */
#define RL_MAX_EXCL 32
/* the dom= part of rl-status within the agent's 1008-byte reply */
#define RL_MAX_STATUS 900
/* "Port3+0,Port6,Port7=bpdu" (npu.ko l2port): port -> NULL (whole port) or its list of VIDs x86 keeps */
static int l2p_lists(const char *s, const char *port, int vid)
{
	size_t pl = strlen(port);
	for (const char *p = s ? s : ""; *p;) {
		size_t n = strcspn(p, ",\n");
		if (n >= pl && !strncmp(p, port, pl) && (n == pl || p[pl] == '+' || p[pl] == '=')) {
			if (p[pl] != '+') return 0;   /* whole port */
			for (const char *q = p + pl; q < p + n && *q == '+';) {
				int a = atoi(++q), b = a;
				q += strspn(q, "0123456789");
				if (*q == '-') { b = atoi(++q); q += strspn(q, "0123456789"); }
				if (vid >= a && vid <= b) return 1;
			}
			return 0;
		}
		p += n; p += strspn(p, ",\n");
	}
	return 1;
}
static int listed(const char *s, const char *port)
{
	size_t pl = strlen(port);
	for (const char *p = s ? s : ""; *p;) {
		size_t n = strcspn(p, ",\n");
		if (n == pl && !strncmp(p, port, pl)) return 1;
		p += n; p += strspn(p, ",\n");
	}
	return 0;
}
/* the front port under a leg device: Port3 for Port3.20, the device itself otherwise */
static lt *front_of(const char *dev) { const char *d = strchr(dev, '.'); return d ? lt_strn(dev, (size_t)(d - dev)) : lt_str(dev); }
/* the leg's bridge port: the device itself, or the bond it is a slave of */
static const lt *port_facts(const ppt_facts *f, const lt *ports, const char *dev)
{
	const lt *p = lt_get(ports, dev);
	if (p) return p;
	lt *m = fact(f, f->master, dev);
	p = lt_isstr(m) ? lt_get(ports, lt_s(m)) : NULL;
	lt_unref(m);
	return p;
}
/* One bridge VLAN as a relay domain: the legs Linux forwards on, each with its wire key and front port. */
static lt *rl_domain(const ppt_facts *f, const lt *R, const char *dev, const char *bridge)
{
	const char *why = NULL;
	lt *legs = ppt_bridge_legs(f, dev, bridge, &why), *ok = lt_tab(), *keys = lt_tab();
	for (size_t i = 1; i <= lt_len(legs); i++) {
		lt *l = lt_geti(legs, (double)i), *fp = front_of(lt_gets(l, "device"));
		const lt *pf = port_facts(f, lt_get(R, "ports"), lt_gets(l, "device"));
		int dp = (int)lt_getn(l, "dpdk", 0), v = (int)lt_getn(l, "vid", 0);
		lt *key = lt_strf("%d/%d/%d", dp, dp ? 0 : (int)lt_getn(l, "dsa", 0), v);
		/* forwarding, not isolated, not locked (802.1X/MAB drops unknown sources), learning (else the bridge
		 * floods), the wire VID not dropped by l2port, and a wire VLAN once */
		if (pf && lt_getn(pf, "state", 0) == 3 && !lt_getn(pf, "isolated", 1) && !lt_getn(pf, "locked", 1) && lt_getn(pf, "learning", 0) &&
		    l2p_lists(lt_gets(R, "hwonly"), lt_s(fp), v & 4095) && !lt_get(keys, lt_s(key)) && lt_len(ok) < RL_MAX_LEGS) {
			lt *x = lt_copy(l); lt_set(x, "front", lt_ref(fp)); lt_set(x, "key", lt_ref(key)); lt_push(ok, x);
			lt_set(keys, lt_s(key), LT_TRUE);
		}
		lt_unref(key); lt_unref(fp);
	}
	lt_unref(keys); lt_unref(legs);
	return ok;
}
static unsigned rl_mac(const char *s, unsigned long long *m)
{
	unsigned b[6];
	if (!s || sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) return 0;
	*m = 0;
	for (int i = 0; i < 6; i++) *m = *m << 8 | b[i];
	return *m != 0;
}
/* The bridge's own MACs, sorted and unique, with the agent's FNV-1a digest; NULL when over its table (RL_NX). */
static lt *rl_excl(const lt *R, unsigned *sum)
{
	lt *u = lt_tab(), *out = lt_tab(), *k, *v;
	for (size_t i = 1; i <= lt_len(lt_get(R, "excl")); i++) {
		unsigned long long m;
		if (rl_mac(lt_s(lt_geti(lt_get(R, "excl"), (double)i)), &m)) lt_setk(u, lt_strf("%012llx", m), LT_TRUE);
	}
	size_t it = 0;
	while (lt_next(u, &it, &k, &v)) lt_push(out, lt_copy(k));
	lt_unref(u);
	lt_sort_strings(out);
	*sum = 2166136261u;
	for (size_t i = 1; i <= lt_len(out); i++) {
		unsigned long long m = strtoull(lt_s(lt_geti(out, (double)i)), NULL, 16);
		for (int b = 40; b >= 0; b -= 8) { *sum ^= (unsigned)(m >> b & 255); *sum *= 16777619u; }
	}
	if (lt_len(out) > RL_MAX_EXCL) { lt_unref(out); return NULL; }
	return out;
}
lt *rl_plan(const lt *sections, const lt *ifaces, const ppt_facts *f)
{
	(void)sections;
	lt *P = lt_tab(), *doms = lt_tab(), *cand = lt_tab(), *uses = lt_tab();
	lbuf cmd, want; lb_init(&cmd); lb_init(&want);
	int n = 0;
	/* pass 1: every bridge VLAN's legs; a wire VLAN in two of them belongs to neither (agent rl-leg -2) */
	lt *devs = lt_get(ifaces, "device");
	for (size_t i = 1; i <= lt_len(devs) && f->relay; i++) {
		const lt *d = lt_geti(devs, (double)i);
		const char *br = lt_gets(d, "name"), *ty = lt_gets(d, "type");
		if (!br || !ty || strcmp(ty, "bridge") || !valid_ifname(br)) continue;
		lt *R = f->relay(f->ud, br), *e = lt_tab();
		lt_sets(e, "bridge", br);
		lt_push(doms, e);
		unsigned sum = 0;
		lt *ex = R && !lt_gets(R, "why") ? rl_excl(R, &sum) : NULL;
		if (!R || lt_gets(R, "why") || !ex) {
			lt_sets(e, "state", !R ? "facts-unavailable" : lt_gets(R, "why") ? lt_gets(R, "why") : "too-many-fixed-macs");
			lt_unref(R); continue;
		}
		lt *vl = fact(f, f->brvlans, br), *dvs = lt_tab();
		if (!vl) lt_pushs(dvs, br);
		else {
			/* every VID a member carries */
			lt *vids = lt_tab(), *k, *v;
			size_t it = 0;
			while (lt_next(vl, &it, &k, &v)) { size_t j = 0; lt *vk, *vv; while (lt_next(lt_get(v, "vids"), &j, &vk, &vv)) lt_setk(vids, lt_copy(vk), LT_TRUE); }
			lt *vs = lt_tab(); it = 0;
			while (lt_next(vids, &it, &k, &v)) lt_push(vs, lt_copy(k));
			lt_sort_strings(vs);
			for (size_t j = 1; j <= lt_len(vs); j++) lt_push(dvs, lt_strf("%s.%s", br, lt_s(lt_geti(vs, (double)j))));
			lt_unref(vs); lt_unref(vids); lt_unref(vl);
		}
		for (size_t j = 1; j <= lt_len(dvs); j++) {
			lt *c = lt_tab(), *ok = rl_domain(f, R, lt_s(lt_geti(dvs, (double)j)), br);
			for (size_t k = 1; k <= lt_len(ok); k++) { const char *key = lt_gets(lt_geti(ok, (double)k), "key"); lt_setn(uses, key, lt_getn(uses, key, 0) + 1); }
			lt_set(c, "legs", ok); lt_set(c, "e", lt_ref(e)); lt_set(c, "R", lt_ref(R)); lt_set(c, "excl", lt_ref(ex)); lt_setn(c, "sum", sum);
			lt_push(cand, c);
		}
		lt_sets(e, "state", "no-two-legs");
		lt_unref(dvs); lt_unref(ex); lt_unref(R);
	}
	/* pass 2: program what is left, as long as the agent's status line holds it */
	for (size_t i = 1; i <= lt_len(cand); i++) {
		lt *c = lt_geti(cand, (double)i), *R = lt_get(c, "R"), *ex = lt_get(c, "excl"), *ok = lt_tab();
		int npu = 0;
		for (size_t k = 1; k <= lt_len(lt_get(c, "legs")); k++) {
			lt *l = lt_geti(lt_get(c, "legs"), (double)k);
			if (lt_getn(uses, lt_gets(l, "key"), 0) == 1) { lt_push(ok, lt_copy(l)); npu |= lt_getn(l, "dpdk", 0) != 0; }
		}
		/* between chip ports the chip forwards already; a relay copy would duplicate its flood */
		if (lt_len(ok) >= 2 && !npu) {
			if (!strcmp(lt_gets(lt_get(c, "e"), "state"), "no-two-legs")) lt_sets(lt_get(c, "e"), "state", "chip-only");
			lt_unref(ok); continue;
		}
		lbuf dc, dw; lb_init(&dc); lb_init(&dw);
		int age = (int)lt_getn(R, "age", 300);
		lb_addf(&dc, "rl-dom %d %d\n", n, age);
		lb_addf(&dw, "%d:%d:", n, age);
		for (size_t k = 1; k <= lt_len(ok); k++) {
			lt *l = lt_geti(ok, (double)k);
			int dp = (int)lt_getn(l, "dpdk", 0), ds = (int)lt_getn(l, "dsa", 0), v = (int)lt_getn(l, "vid", 0);
			lb_addf(&dc, "rl-leg %d %d %d %d\n", n, dp, dp ? 0 : ds, v);
			lb_addf(&dw, "%x.%d,", dp ? dp : 4 + ds, v);
		}
		lb_addc(&dw, '/');
		for (size_t a = 1; a <= lt_len(ok); a++) for (size_t b = a + 1; b <= lt_len(ok); b++)
			if (listed(lt_gets(R, "protected"), lt_gets(lt_geti(ok, (double)a), "front")) && listed(lt_gets(R, "protected"), lt_gets(lt_geti(ok, (double)b), "front"))) {
				lb_addf(&dc, "rl-block %d %d %d\n", n, (int)a - 1, (int)b - 1);
				lb_addf(&dw, "%d-%d,", (int)a - 1, (int)b - 1);
			}
		for (size_t k = 1; k <= lt_len(ex); k++) lb_addf(&dc, "rl-excl %d 0x%s\n", n, lt_s(lt_geti(ex, (double)k)));
		lb_addf(&dw, "/%d.%08x;", (int)lt_len(ex), (unsigned)lt_getn(c, "sum", 0));
		if (lt_len(ok) >= 2 && (n == RL_MAX_DOM || strlen(lb_cstr(&want)) + strlen(lb_cstr(&dw)) > RL_MAX_STATUS))
			lt_sets(lt_get(c, "e"), "state", "too-many-domains");
		else if (lt_len(ok) >= 2) {
			lb_adds(&cmd, lb_cstr(&dc)); lb_adds(&want, lb_cstr(&dw));
			lt_sets(lt_get(c, "e"), "state", "active");
			n++;
		}
		lb_free(&dc); lb_free(&dw); lt_unref(ok);
	}
	lbuf lines; lb_init(&lines);
	lb_adds(&lines, "begin\nrl-reset\n");
	if (n) lb_add(&lines, lb_cstr(&cmd), strlen(lb_cstr(&cmd)));
	lb_adds(&lines, "commit\n");
	lt_set(P, "lines", lb_lt(&lines));
	lt_set(P, "want", lt_strf("on=%d dom=%s", n ? 1 : 0, n ? lb_cstr(&want) : ""));
	lt_set(P, "on", lt_bool(n > 0));
	lt_set(P, "bridges", doms);
	lt_set(P, "in_use", lt_tab());
	lt_unref(cand); lt_unref(uses); lb_free(&cmd); lb_free(&want);
	return P;
}
/* "OK on=1 fwd=.. dom=0:300:5.0,2.0,//0.811c9dc5;" -> "on=1 dom=0:300:5.0,2.0,//0.811c9dc5;" */
static lt *rl_state(const lt *line)
{
	if (!lt_isstr(line) || strncmp(lt_s(line), "OK ", 3)) return NULL;
	lt *o = lp_match1(lt_s(line), lt_slen(line), " on=(%d)"), *d = lp_match1(lt_s(line), lt_slen(line), " dom=(%S*)");
	lt *r = o && d ? lt_strf("on=%s dom=%s", lt_s(o), lt_s(d)) : NULL;
	lt_unref(o); lt_unref(d);
	return r;
}
static lt *rl_source(npud_ctx *x) { (void)x; return lt_tab(); }
const pt_kind ppt_relay = { "relay", "rl-status\n", rl_plan, rl_state, NULL, rl_source };
