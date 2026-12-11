#include "npud.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static lt *BD(void) { return board_active(); }

/* Returns {device,base,dpdk,dsa,vid} or NULL and *why. */
lt *accel_underlay(const lt *dev, lt **why)
{
	*why = NULL;
	if (!lt_isstr(dev) || !valid_ifname(lt_s(dev))) { *why = lt_str("invalid-underlay"); return NULL; }
	lbuf p; lb_init(&p);
	lb_adds(&p, lt_gets(BD(), "base_pattern")); lb_adds(&p, "%.(%d+)$");
	lt *c[2], *base, *vids;
	if (lp_matchv(dev, lb_cstr(&p), c, 2)) { base = c[0]; vids = c[1]; }
	else { base = lt_ref((lt *)dev); vids = lt_str("0"); }
	lb_free(&p);
	lt *vid = lt_tonumber(vids);
	lt_unref(vids);
	if (!vid || lt_n(vid) < 0 || lt_n(vid) > 4094 || (lt_n(vid) == 0 && !lt_eq(dev, base))) {
		lt_unref(vid); lt_unref(base); *why = lt_str("invalid-vlan"); return NULL;
	}
	lt *npu = lt_getk(lt_get(BD(), "npu"), base), *asic = lt_getk(lt_get(BD(), "asic"), base);
	if (npu || asic) {
		lt *u = lt_tab();
		lt_set(u, "device", lt_copy(dev));
		lt_set(u, "base", base);
		if (npu) { lt_set(u, "dpdk", lt_copy(npu)); lt_setn(u, "dsa", -1); }
		else { lt_set(u, "dpdk", lt_copy(lt_get(BD(), "uplink_dpdk"))); lt_set(u, "dsa", lt_copy(asic)); }
		lt_set(u, "vid", vid);
		return u;
	}
	lt_unref(vid); lt_unref(base);
	*why = lt_str("unsupported-underlay");
	return NULL;
}

static lt *vid_on(const lt *dev, const lt *base, lt **why);
static const char *vproto(const lt *protos, const lt *dev) { return lt_isstr(dev) ? lt_gets(protos, lt_s(dev)) : NULL; }

/* A VLAN device on a front port, or one on such a device (two tags on the wire), that is not one
 * 802.1Q tag: the adapter re-tags it (npu.ko resolve_under takes the same). protos: name -> TPID of dev
 * and its parent as the kernel reports them; pports: front port -> pport tag. Returns
 * {device,base,dpdk,dsa,vid,pp} with vid the link-layer code; NULL without *why when dev is none
 * of this (a port, one 802.1Q tag, something else). */
lt *accel_vlan_underlay(const lt *dev, const lt *protos, const lt *pports, lt **why)
{
	*why = NULL;
	lt *par = accel_vlan_parent(dev), *w = NULL, *u = NULL;
	long code = 0;
	if (lt_eq(par, dev)) { lt_unref(par); return NULL; }
	const char *dp = vproto(protos, dev), *pp = vproto(protos, par);
	if ((u = accel_underlay(dev, &w))) {
		if (dp && !strcmp(dp, "88a8")) code = (long)lt_getn(u, "vid", 0) | ACCEL_W_OAD;
	} else if ((u = accel_underlay(par, (lt_unref(w), &w))) && lt_getn(u, "vid", 0) > 0) {
		lt *in = vid_on(dev, par, (lt_unref(w), &w));
		if (in && dp && pp)
			code = (long)lt_n(in) << 13 | (strcmp(dp, "88a8") ? 0 : ACCEL_W_IAD) | (long)lt_getn(u, "vid", 0) | (strcmp(pp, "88a8") ? 0 : ACCEL_W_OAD);
		else if (in) *why = lt_str("vlan-protocol-unknown");
		lt_unref(in);
	}
	lt_unref(w); lt_unref(par);
	if (!code) { lt_unref(u); return NULL; }
	lt *tag = lt_get(pports, lt_gets(u, "base"));
	if (!tag) { lt_unref(u); *why = lt_str("pport-unknown"); return NULL; }
	lt_set(u, "device", lt_copy(dev)); lt_setn(u, "vid", (double)code); lt_set(u, "pp", lt_copy(tag));
	return u;
}

/* The VID of dev on base: 0 for base itself, n for base.<n>; NULL and *why when invalid. */
static lt *vid_on(const lt *dev, const lt *base, lt **why)
{
	if (!lt_isstr(dev) || !valid_ifname(lt_s(dev)) || !lt_isstr(base) || !valid_ifname(lt_s(base))) { *why = lt_str("invalid-underlay"); return NULL; }
	if (lt_eq(dev, base)) return lt_num(0);
	lbuf p; lb_init(&p); lb_addc(&p, '^');
	/* '-' is a pattern quantifier ("br-wan") */
	for (const char *c = lt_s(base); *c; c++) { if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9') || *c == '_')) lb_addc(&p, '%'); lb_addc(&p, *c); }
	lb_adds(&p, "%.(%d+)$");
	lt *m = lp_match1(lt_s(dev), lt_slen(dev), lb_cstr(&p));
	lb_free(&p);
	lt *vid = lt_tonumber(m);
	lt_unref(m);
	if (!vid || lt_n(vid) < 1 || lt_n(vid) > 4094) { lt_unref(vid); *why = lt_str("invalid-vlan"); return NULL; }
	return vid;
}

/* A bond slave bondnh takes as a member (npu.ko bondnh_member_supported on xgs_member_lower): a front port,
 * or an 802.1Q device directly on one. proto: the slave's TPID as the kernel reports it, NULL when it reports
 * none (a port). Returns {device,dpdk,dsa[,vid]} with vid the slave's own tag, or NULL. */
lt *accel_bond_member(const lt *slave, const char *proto)
{
	lt *w = NULL, *m = accel_underlay(slave, &w);
	lt_unref(w);
	if (!m) return NULL;
	double v = lt_getn(m, "vid", 0);
	if (v && !(proto && !strcmp(proto, "8100"))) { lt_unref(m); return NULL; }
	lt *e = lt_tab();
	lt_set(e, "device", lt_copy(lt_get(m, "device"))); lt_set(e, "dpdk", lt_copy(lt_get(m, "dpdk"))); lt_set(e, "dsa", lt_copy(lt_get(m, "dsa")));
	if (v) lt_setn(e, "vid", v);
	lt_unref(m);
	return e;
}

/* A bond underlay: dev is the bond or one 802.1Q VLAN on it, slaves its members, each one accel_bond_member
 * (protos: slave -> TPID). A tag on the bond over tagged slaves would be two on the wire: refused. Returns
 * {device,base,vid,dpdk,dsa,members=[{device,dpdk,dsa[,vid]}...]} with the first member's dpdk/dsa and wire
 * VID, or NULL and *why. */
lt *accel_bond_underlay(const lt *dev, const lt *base, const lt *slaves, const lt *protos, lt **why)
{
	*why = NULL;
	lt *vid = vid_on(dev, base, why);
	if (!vid) return NULL;
	if (lt_len(slaves) == 0) { lt_unref(vid); *why = lt_str("bond-without-members"); return NULL; }
	lt *members = lt_tab();
	for (size_t i = 1; i <= lt_len(slaves); i++) {
		lt *s = lt_geti(slaves, (double)i);
		lt *e = accel_bond_member(s, lt_isstr(s) ? lt_gets(protos, lt_s(s)) : NULL);
		if (!e || (lt_get(e, "vid") && lt_n(vid))) {
			lt *ss = lt_tostring(s);
			*why = lt_strf("%s:%s", e ? "bond-member-two-tags" : "bond-member-unsupported", lt_s(ss) ? lt_s(ss) : "?");
			lt_unref(ss); lt_unref(e); lt_unref(members); lt_unref(vid);
			return NULL;
		}
		lt_push(members, e);
	}
	lt *u = lt_tab(), *m1 = lt_geti(members, 1);
	lt_set(u, "device", lt_copy(dev)); lt_set(u, "base", lt_copy(base));
	lt_set(u, "dpdk", lt_copy(lt_get(m1, "dpdk"))); lt_set(u, "dsa", lt_copy(lt_get(m1, "dsa")));
	if (lt_get(m1, "vid")) { lt_unref(vid); vid = lt_copy(lt_get(m1, "vid")); }
	lt_set(u, "vid", vid); lt_set(u, "members", members);
	return u;
}

/* dev is an 802.1ad VLAN device on a front port (proto: its TPID as the kernel reports it, NULL unknown),
 * or a VLAN device on a VLAN device of one. The NPU takes no flow of an interface on such a device
 *: the control plane programs no context for it and reports the CPU path, reason qinq-or-802.1ad. */
int accel_qinq(const lt *dev, const char *proto)
{
	lt *protos = lt_tab(), *w = NULL, *u;
	if (!accel_front_panel(dev)) { lt_unref(protos); return 0; }
	if (proto) lt_sets(protos, lt_s(dev), proto);
	u = accel_vlan_underlay(dev, protos, NULL, &w);
	int r = u || w;
	lt_unref(u); lt_unref(w); lt_unref(protos);
	return r;
}

/* A macvlan underlay: lower is the underlay of the device under it, a front port, one 802.1Q VLAN on it, or a
 * bond or its VLAN (not a bridge, whose forwarding the macvlan's frames do not pass). The context is the lower
 * device's with the macvlan as the device the kernel binds; port: the front port device without members.
 * Takes lower. */
lt *accel_macvlan_underlay(const lt *dev, lt *lower, lt **why)
{
	*why = NULL;
	if (lt_get(lower, "bridge")) { lt_unref(lower); *why = lt_str("macvlan-on-bridge"); return NULL; }
	if (!lt_get(lower, "members")) lt_set(lower, "port", lt_copy(lt_get(lower, "device")));
	lt_set(lower, "device", lt_copy(dev));
	return lower;
}

int accel_wire_ok(double c)
{
	long n = (long)c, o = n & 4095, in = (n >> 13) & 4095;
	return c == (double)n && n >= 0 && n < (1L << 26) && o <= 4094 && in <= 4094 && (!(n & ACCEL_W_OAD) || o) && (!in || o) &&
	       (!(n & ACCEL_W_IAD) || in);
}

/* A bridge underlay: dev is the bridge base or one VLAN device on it. members: the bridge's ports;
 * vlans: NULL without VLAN filtering, else name -> {pvid, vids={[vid]="u"|"t"}} for the ports and the
 * bridge itself (proto="88a8" on the bridge's entry of an 802.1ad bridge); protos: name -> "88a8" for
 * the 802.1ad VLAN devices among dev and the members; pports: front port -> pport tag, or NULL.
 * Every member the bridge sends the VLAN to as a front port is a leg {device,dpdk,dsa,vid[,pp]}, vid the
 * link-layer code of its wire, pp its pport tag when the wire is not one 802.1Q tag. Bond members are
 * replaced by their slaves; members that are no front port carry no leg; two members on one port with
 * the same outer VID but different wires are both dropped. Returns {device,base,vid,dpdk,dsa,
 * bridge=true,members} with the first leg's dpdk/dsa/vid, or NULL and *why. */
lt *accel_bridge_underlay(const lt *dev, const lt *base, const lt *members, const lt *vlans, const lt *protos,
			  const lt *pports, lt **why)
{
	*why = NULL;
	lt *vu = vid_on(dev, base, why);
	if (!vu) return NULL;
	int v = (int)lt_n(vu);
	lt_unref(vu);
	/* the bridge's tag: on a filtering bridge its protocol, else that of the VLAN device dev */
	const char *pr = vlans ? lt_gets(lt_get(vlans, lt_s(base)), "proto") : lt_gets(protos, lt_s(dev));
	int bad = pr && !strcmp(pr, "88a8") ? ACCEL_W_OAD : 0;
	/* a VLAN device of the other TPID: the filtering bridge takes its tag as payload of its PVID */
	const char *dp = lt_gets(protos, lt_s(dev));
	if (vlans && v && !bad != !(dp && !strcmp(dp, "88a8"))) { *why = lt_str("vlan-protocol-mismatch"); return NULL; }
	/* filtering: the bridge itself gets its PVID untagged, base.<vid> the VID tagged */
	if (vlans && !v) v = (int)lt_getn(lt_get(vlans, lt_s(base)), "pvid", 0);
	if (vlans && !v) { *why = lt_str("bridge-without-pvid"); return NULL; }
	char vs[16]; snprintf(vs, sizeof vs, "%d", v);
	lt *legs = lt_tab();
	for (size_t i = 1; i <= lt_len(members); i++) {
		lt *m = lt_geti(members, (double)i), *w;
		lt *mu = accel_underlay(m, &w);
		lt_unref(w);
		if (!mu) continue;
		int tag = v;
		if (vlans) {
			const lt *pv = lt_s(m) ? lt_get(vlans, lt_s(m)) : NULL;
			const char *t = lt_gets(lt_get(pv, "vids"), vs);
			if (!t) { lt_unref(mu); continue; }
			/* untagged out but another PVID: untagged frames in belong to another VLAN */
			if (!strcmp(t, "u") && lt_getn(pv, "pvid", 0) != v) { lt_unref(mu); continue; }
			if (!strcmp(t, "u")) tag = 0;
		}
		long code = tag ? tag | bad : 0;
		int own = (int)lt_getn(mu, "vid", 0);
		const char *mp = lt_gets(protos, lt_s(m));
		if (own) code = (code & 4095) << 13 | (code & ACCEL_W_OAD ? ACCEL_W_IAD : 0) | own | (mp && !strcmp(mp, "88a8") ? ACCEL_W_OAD : 0);
		lt *e = lt_tab();
		lt_set(e, "device", lt_copy(m)); lt_set(e, "dpdk", lt_copy(lt_get(mu, "dpdk"))); lt_set(e, "dsa", lt_copy(lt_get(mu, "dsa")));
		lt_setn(e, "vid", (double)code);
		lt *pp = code > 4095 ? lt_get(pports, lt_s(lt_get(mu, "base"))) : NULL;
		if (pp) lt_set(e, "pp", lt_copy(pp));
		lt_push(legs, e);
		lt_unref(mu);
	}
	/* one NPU (port, VID) per wire: same outer VID on a port with different wires drops them all */
	size_t n = lt_len(legs);
	char drop[n + 1];
	for (size_t i = 1; i <= n; i++) {
		lt *a = lt_geti(legs, (double)i);
		drop[i] = 0;
		for (size_t j = 1; j <= n && drop[i] < 2; j++) {
			lt *b = lt_geti(legs, (double)j);
			if (j == i || !lt_eq(lt_get(a, "dpdk"), lt_get(b, "dpdk")) || !lt_eq(lt_get(a, "dsa"), lt_get(b, "dsa")) ||
			    ((long)lt_getn(a, "vid", 0) & 4095) != ((long)lt_getn(b, "vid", 0) & 4095)) continue;
			drop[i] = lt_getn(a, "vid", 0) != lt_getn(b, "vid", 0) ? 2 : j < i;
		}
	}
	for (size_t i = n; i >= 1; i--) if (drop[i]) lt_unref(lt_remove(legs, i));
	if (!lt_len(legs)) { lt_unref(legs); *why = lt_str("bridge-without-front-port"); return NULL; }
	/* the first frames of a re-tagged leg reach the host through restore(), matched by the pport tag */
	for (size_t i = 1; pports && i <= lt_len(legs); i++)
		if (lt_getn(lt_geti(legs, (double)i), "vid", 0) > 4095 && !lt_get(lt_geti(legs, (double)i), "pp")) {
			lt_unref(legs); *why = lt_str("pport-unknown"); return NULL;
		}
	lt *u = lt_tab(), *l1 = lt_geti(legs, 1);
	lt_set(u, "device", lt_copy(dev)); lt_set(u, "base", lt_copy(base));
	lt_set(u, "dpdk", lt_copy(lt_get(l1, "dpdk"))); lt_set(u, "dsa", lt_copy(lt_get(l1, "dsa"))); lt_set(u, "vid", lt_copy(lt_get(l1, "vid")));
	lt_set(u, "bridge", LT_TRUE); lt_set(u, "members", legs);
	return u;
}

/* switchd's bridge firewall verdict (facts.host_filtering of `ubus call switchd facts`), the one hwdom is
 * built on: NULL while there is none, else the reason a bridge's frames must stay with the kernel. */
const char *accel_bridge_fw(const lt *switchd_facts)
{
	lt *hf = lt_get(lt_get(switchd_facts, "facts"), "host_filtering");
	return hf == LT_FALSE ? NULL : hf ? "bridge-firewall" : "switchd-facts-unavailable";
}

/* The members of a bridge with every bond member (or VLAN device on a bond) replaced by its slaves,
 * so each slave is a leg: a slave of bond.<vid> as <slave>.<vid>, the tag the bond puts on it. bonds:
 * bond name -> slaves; vlans (filtering) gets the member's VLAN entry, protos its protocol, under each
 * slave name. */
lt *accel_bridge_flatten(const lt *members, const lt *bonds, lt *vlans, lt *protos)
{
	lt *flat = lt_tab();
	for (size_t i = 1; i <= lt_len(members); i++) {
		lt *m = lt_geti(members, (double)i), *b = accel_vlan_parent(m), *sl = lt_get(bonds, lt_s(b)), *w = NULL;
		lt *v = sl ? vid_on(m, b, &w) : NULL;
		if (!sl) lt_push(flat, lt_copy(m));
		for (size_t k = 1; v && k <= lt_len(sl); k++) {
			lt *s = lt_geti(sl, (double)k);
			lt *n = lt_n(v) ? lt_strf("%s.%s", lt_s(s), lt_numfmt(lt_n(v), (char[32]){0})) : lt_copy(s);
			if (lt_get(vlans, lt_s(m))) lt_set(vlans, lt_s(n), lt_copy(lt_get(vlans, lt_s(m))));
			if (lt_get(protos, lt_s(m))) lt_set(protos, lt_s(n), lt_copy(lt_get(protos, lt_s(m))));
			lt_push(flat, n);
		}
		lt_unref(v); lt_unref(w); lt_unref(b);
	}
	return flat;
}

/* The parent name of a VLAN device named <parent>.<vid>, else dev itself; bonds are not board ports,
 * so the board pattern cannot split them. */
lt *accel_vlan_parent(const lt *dev)
{
	lt *m = lt_isstr(dev) ? lp_match1(lt_s(dev), lt_slen(dev), "^(.+)%.%d+$") : NULL;
	return m ? m : lt_copy(dev);
}

/* NPU adapter slots of a context: one per member (bond slave, bridge leg), else one */
size_t accel_slots(const lt *c) { size_t n = lt_len(lt_get(c, "members")); return n ? n : 1; }

lt *accel_auto_proto(void)
{
	lt *t = lt_tab();
	lt_set(t, "pppoe", LT_TRUE); lt_set(t, "map", LT_TRUE); lt_set(t, "dslite", LT_TRUE); lt_set(t, "ipip6", LT_TRUE);
	return t;
}
static int auto_proto(const lt *p)
{
	const char *s = lt_s(p);
	return s && (!strcmp(s, "pppoe") || !strcmp(s, "map") || !strcmp(s, "dslite") || !strcmp(s, "ipip6"));
}

int accel_front_panel(const lt *dev)
{
	if (!lt_isstr(dev) || !valid_ifname(lt_s(dev))) return 0;
	lt *base = board_base(lt_s(dev), "$");
	if (!base) base = board_base(lt_s(dev), "%.");
	int r = base && (lt_getk(lt_get(BD(), "npu"), base) || lt_getk(lt_get(BD(), "asic"), base));
	lt_unref(base);
	return r;
}

/* isbond(device) answers whether a non-front-panel device is a bond or a bridge, a VLAN on one, or a macvlan; asked only then */
lt *accel_select_ifaces(const lt *list, const lt *dump, lfn *isbond, int *autop)
{
	lt *seen = lt_tab(), *out = lt_tab();
	int au = 0;
	for (size_t i = 1; i <= lt_len(list); i++) {
		lt *w = lt_geti(list, (double)i);
		if (lt_isstr(w) && !strcmp(lt_s(w), "auto")) au = 1;
		else if (!lt_truthy(lt_getk(seen, w))) { lt_setk(seen, lt_copy(w), LT_TRUE); lt_push(out, lt_copy(w)); }
	}
	lt *ifs = lt_gett(dump, "interface");
	if (au && lt_istab(dump) && ifs) {
		for (size_t i = 1; i <= lt_len(ifs); i++) {
			lt *v = lt_geti(ifs, (double)i);
			lt *n = lt_get(v, "interface");
			if (lt_isstr(n) && lp_test(lt_s(n), lt_slen(n), "^[%w_]+$") && lt_slen(n) <= 64 && !lt_truthy(lt_getk(seen, n)) &&
			    lt_get(v, "up") == LT_TRUE && auto_proto(lt_get(v, "proto")) && lt_isstr(lt_get(v, "l3_device")) &&
			    valid_ifname(lt_gets(v, "l3_device"))) {
				int ok = strcmp(lt_gets(v, "proto"), "pppoe") || accel_front_panel(lt_get(v, "device"));
				if (!ok && isbond) { lt *r = lfn_call(isbond, 1, lt_get(v, "device")); ok = lt_truthy(r); lt_unref(r); }
				if (ok) {
					lt_setk(seen, lt_copy(n), LT_TRUE); lt_push(out, lt_copy(n));
				}
			}
		}
	}
	lt_sort_strings(out);
	lt_unref(seen);
	*autop = au;
	return out;
}

lt *accel_snapshot(lfn *call, lfn *read, lfn *run, lt *cache)
{
	lt *o = lt_str("network.interface"), *m = lt_str("dump"), *a = lt_tab();
	lt *dump = lfn_call(call, 3, o, m, a);
	lt_unref(o); lt_unref(m); lt_unref(a);
	if (lerr_pending()) { lt_unref(dump); return NULL; }
	if (!lt_istab(dump) || !lt_gett(dump, "interface")) { lt_unref(dump); lerr("missing-netifd-dump"); return NULL; }
	lt *index = NULL;
	lt *bindings = ppp_batch(dump, read, run, cache, &index);
	lt *s = lt_tab();
	lt_set(s, "dump", dump);
	lt_set(s, "ppp", bindings);
	lt_set(s, "index", index);
	return s;
}

lt *accel_ppp_binding(const lt *snap, const lt *iface)
{
	lt *b = lt_getk(lt_get(snap, "ppp"), iface);
	lt *own = NULL;
	if (!b) { own = lt_tab(); lt_set(own, "ready", LT_FALSE); lt_sets(own, "reason", "interface-not-ready"); b = own; }
	lt *r = ppp_stable(b, b);
	lt_unref(own);
	return r;
}

lt *accel_verify_ppp(const lt *snap, const lt *ifaces, lfn *call, lfn *read, lfn *run)
{
	lt *devices = lt_tab(), *l3 = lt_tab();
	lt *ppp = lt_get(snap, "ppp");
	for (size_t i = 1; i <= lt_len(ifaces); i++) {
		lt *b = lt_getk(ppp, lt_geti(ifaces, (double)i));
		if (b && lt_truthy(lt_get(b, "ready"))) {
			if (lt_get(b, "device")) lt_setk(devices, lt_copy(lt_get(b, "device")), LT_TRUE);
			if (lt_get(b, "l3_device")) lt_setk(l3, lt_copy(lt_get(b, "l3_device")), LT_TRUE);
		}
	}
	lt *dump = lt_tab(), *dl = lt_tab();
	lt_set(dump, "interface", lt_ref(dl));
	lt *queried = lt_tab();
	lt *ifs = lt_get(lt_get(snap, "dump"), "interface");
	for (size_t i = 1; i <= lt_len(ifs); i++) {
		lt *s = lt_geti(ifs, (double)i);
		lt *proto = lt_get(s, "proto");
		int hit = (lt_isstr(proto) && !strcmp(lt_s(proto), "pppoe") && lt_get(s, "device") && lt_truthy(lt_getk(devices, lt_get(s, "device")))) ||
			(lt_get(s, "l3_device") && lt_truthy(lt_getk(l3, lt_get(s, "l3_device"))));
		if (!hit) continue;
		lt *n = lt_get(s, "interface");
		if (!lt_getk(queried, n)) {
			lt *ns = lt_tostring(n);
			lt *on = lt_strf("network.interface.%s", lt_s(ns));
			lt_unref(ns);
			lt *m = lt_str("status"), *a = lt_tab();
			lt *st = lfn_call(call, 3, on, m, a);
			lt_unref(on); lt_unref(m); lt_unref(a);
			if (!lt_istab(st)) { lt_unref(st); st = lt_tab(); }
			lt_set(st, "interface", lt_copy(n));
			lt_setk(queried, lt_copy(n), st);
		}
		lt_push(dl, lt_ref(lt_getk(queried, n)));
	}
	lt *idx = NULL;
	lt *last = ppp_batch(dump, read, run, NULL, &idx);
	lt_unref(idx);
	lt *result = lt_tab();
	for (size_t i = 1; i <= lt_len(ifaces); i++) {
		lt *iface = lt_geti(ifaces, (double)i);
		lt *f = lt_getk(ppp, iface), *l = lt_getk(last, iface);
		lt *ef = NULL, *el = NULL;
		if (!f) f = ef = lt_tab();
		if (!l) l = el = lt_tab();
		lt_setk(result, lt_copy(iface), ppp_stable(f, l));
		lt_unref(ef); lt_unref(el);
	}
	lt_unref(last); lt_unref(dump); lt_unref(dl); lt_unref(queried); lt_unref(devices); lt_unref(l3);
	return result;
}

lt *accel_ctx_tag(double d, double k) { return lt_strf("02:58:47:53:%02x:%02x", (unsigned)d, (unsigned)k); }

/* the front port (board name) of one NPU context slot: a member's or the underlay's */
static void push_port(lt *dst, const lt *dev)
{
	lt *w = NULL, *u = accel_underlay(dev, &w);
	lt_unref(w);
	/* a VLAN device on a VLAN device of the port */
	if (!u && lt_isstr(dev)) { lt *par = accel_vlan_parent(dev); u = accel_underlay(par, &w); lt_unref(w); lt_unref(par); }
	if (u) lt_push(dst, lt_copy(lt_get(u, "base")));
	lt_unref(u);
}

static void push_tags(lt *tok, const lt *c, int covered)
{
	const lt *tag = lt_get(c, "tag"), *ms = lt_get(c, "members");
	if (!lt_isstr(tag)) return;
	if (!covered) { lt_push(tok, lt_copy(tag)); return; }
	lt *ports = lt_tab();
	if (lt_len(ms) == 0) push_port(ports, lt_get(c, "port") ? lt_get(c, "port") : lt_get(c, "device"));
	for (size_t i = 1; i <= lt_len(ms); i++) push_port(ports, lt_get(lt_geti(ms, (double)i), "device"));
	for (size_t i = 1; i <= lt_len(ports); i++) lt_push(tok, lt_strf("%s@%s", lt_s(tag), lt_s(lt_geti(ports, (double)i))));
	if (lt_len(ports) == 0) lt_push(tok, lt_copy(tag));
	lt_unref(ports);
}

lt *accel_tags_line(const lt *ctx, const lt *pending, int covered)
{
	lt *tok = lt_tab();
	size_t it = 0; lt *k, *c;
	while (lt_next(ctx, &it, &k, &c)) push_tags(tok, c, covered && lt_truthy(lt_get(c, "programmed")));
	for (size_t i = 1; i <= lt_len(pending); i++) push_tags(tok, lt_geti(pending, (double)i), 0);
	lt *seen = lt_tab(), *uniq = lt_tab();
	for (size_t i = 1; i <= lt_len(tok); i++) {
		lt *t = lt_geti(tok, (double)i);
		if (lt_getk(seen, t)) continue;
		lt_setk(seen, lt_copy(t), LT_TRUE);
		lt_push(uniq, lt_copy(t));
	}
	lt *line = lt_concat(uniq, " ");
	lt_unref(tok); lt_unref(seen); lt_unref(uniq);
	return line;
}

lt *accel_fam_text(const lt *f)
{
	if (!lt_isnum(f)) return NULL;
	if (lt_n(f) == 1) return lt_str("4");
	if (lt_n(f) == 2) return lt_str("6");
	if (lt_n(f) == 3) return lt_str("46");
	return NULL;
}

static int cidr4(const lt *s)
{
	lt *ts = lt_tostring(s);
	lt *c[5];
	int ok = lp_matchv(ts, "^(%d+)%.(%d+)%.(%d+)%.(%d+)/(%d+)$", c, 5) > 0;
	lt_unref(ts);
	if (!ok) return 0;
	for (int i = 0; i < 4; i++) { double d; lt_str2num(lt_s(c[i]), lt_slen(c[i]), &d); if (d > 255) ok = 0; }
	double l; lt_str2num(lt_s(c[4]), lt_slen(c[4]), &l);
	lp_free(c, 5);
	return ok && l <= 32;
}

lt *accel_bind_line(const lt *c, lt **why)
{
	*why = NULL;
	lt *l3 = lt_get(c, "l3_device"), *dev = lt_get(c, "device");
	if (!lt_isstr(l3) || !valid_ifname(lt_s(l3)) || !lt_isstr(dev) || !valid_ifname(lt_s(dev)) || lt_eq(l3, dev)) { *why = lt_str("invalid-device"); return NULL; }
	lt *tag = lt_get(c, "tag");
	if (!lt_isstr(tag) || !lp_test(lt_s(tag), lt_slen(tag), "^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$")) { *why = lt_str("invalid-tag"); return NULL; }
	lt *ft = accel_fam_text(lt_get(c, "fam"));
	if (!ft) { *why = lt_str("invalid-family"); return NULL; }
	lt *fmr = lt_get(c, "fmr");
	size_t nf = lt_len(fmr);
	if (nf > 16) { lt_unref(ft); *why = lt_str("too-many-fmr"); return NULL; }
	for (size_t i = 1; i <= nf; i++) if (!cidr4(lt_geti(fmr, (double)i))) { lt_unref(ft); *why = lt_str("invalid-fmr"); return NULL; }
	lt *psid = lt_get(c, "psid");
	if (psid && !(lt_isstr(psid) && lp_test(lt_s(psid), lt_slen(psid), "^%d+/%d+/%d+$"))) { lt_unref(ft); *why = lt_str("invalid-psid"); return NULL; }
	lbuf b; lb_init(&b);
	lb_adds(&b, lt_s(l3)); lb_addc(&b, ' '); lb_adds(&b, lt_s(dev)); lb_addc(&b, ' ');
	for (const char *p = lt_s(tag); *p; p++) lb_addc(&b, (char)((*p >= 'A' && *p <= 'Z') ? *p + 32 : *p));
	lb_addc(&b, ' '); lb_adds(&b, lt_s(ft));
	lt_unref(ft);
	if (nf > 0) { lt *cat = lt_concat(fmr, " "); lb_adds(&b, " fmr "); lb_adds(&b, lt_s(cat)); lt_unref(cat); }
	if (psid) { lb_adds(&b, " psid "); lb_adds(&b, lt_s(psid)); }
	/* bond or bridge underlay: the real next hop MAC, hashed by bondnh / looked up in the bridge FDB */
	if (lt_len(lt_get(c, "members")) > 0) {
		lt *pm = lt_get(c, "peer_mac");
		if (!lt_isstr(pm) || !lp_test(lt_s(pm), lt_slen(pm), "^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$")) { lb_free(&b); *why = lt_str("invalid-peer"); return NULL; }
		lb_adds(&b, " peer ");
		for (const char *p = lt_s(pm); *p; p++) lb_addc(&b, (char)((*p >= 'A' && *p <= 'Z') ? *p + 32 : *p));
	}
	return lb_lt(&b);
}

lt *accel_parse_status(const lt *text, int complete, int *cut)
{
	lt *by = lt_tab();
	const char *s = lt_isstr(text) ? lt_s(text) : "";
	size_t len = lt_isstr(text) ? lt_slen(text) : 0;
	int c = 0;
	lp_gm g; lp_gmatch_init(&g, s, len, "[^\n]+");
	lt *line[1];
	while (lp_gmatch_next(&g, line, 1)) {
		lt *m[2];
		if (lp_matchv(line[0], "^(%S+) (ifindex=.*)$", m, 2)) {
			lt *e = lt_tab();
			lt_set(e, "line", lt_ref(line[0]));
			lp_gm g2; lp_gmatch_init(&g2, lt_s(m[1]), lt_slen(m[1]), "([%w_]+)=(%S+)");
			lt *kv[2];
			while (lp_gmatch_next(&g2, kv, 2)) {
				lt *n = lt_tonumber(kv[1]);
				lt_setk(e, kv[0], n ? n : lt_ref(kv[1]));
				lt_unref(kv[1]);
			}
			lt_setk(by, lt_ref(m[0]), e);
			lp_free(m, 2);
		} else if (lp_matchv(line[0], "^# truncated", m, 1)) { lt_unref(m[0]); c = 1; }
		lt_unref(line[0]);
	}
	if (complete) { *cut = 0; return by; }
	*cut = c || len >= 4000;
	return by;
}

int accel_bound(const lt *e, const lt *c, lt **why)
{
	*why = NULL;
#define NO(r) do { *why = lt_str(r); return 0; } while (0)
	if (!e) NO("not-bound");
	if (!lt_eq(lt_get(e, "ifindex"), lt_get(c, "ifindex"))) NO("ifindex");
	if (!lt_eq(lt_get(e, "under"), lt_get(c, "device"))) NO("underlay");
	lt *tag = lt_get(c, "tag");
	lbuf b; lb_init(&b);
	for (const char *p = lt_s(tag) ? lt_s(tag) : ""; *p; p++) lb_addc(&b, (char)((*p >= 'A' && *p <= 'Z') ? *p + 32 : *p));
	lt *lo = lb_lt(&b);
	int tagok = lt_eq(lt_get(e, "tag"), lo);
	lt_unref(lo);
	if (!tagok) NO("tag");
	if (!lt_eq(lt_get(e, "fam"), lt_get(c, "fam"))) NO("family");
	lt *mk = lt_get(e, "marked");
	if (!(lt_isnum(mk) && lt_n(mk) == 1)) NO("not-marked");
	double fam = lt_getn(c, "fam", 0);
	lt *n4 = lt_get(e, "nhop4"), *n6 = lt_get(e, "nhop6");
	lt *t4 = lt_tonumber(n4), *t6 = lt_tonumber(n6);
	int ok4 = t4 && lt_isnum(n4) && lt_n(n4) >= 0, ok6 = t6 && lt_isnum(n6) && lt_n(n6) >= 0;
	lt_unref(t4); lt_unref(t6);
	/* a bond underlay has no static next hop: bondnh allocates one per flow and member; a bridge
	 * underlay has one only while the bridge FDB has the peer behind a leg */
	int bond = lt_getn(e, "bond", 0) == 1, bridge = lt_getn(e, "bridge", 0) == 1;
	if (bridge != lt_truthy(lt_get(c, "bridge"))) NO("bridge");
	if (bond != (lt_len(lt_get(c, "members")) > 0 && !bridge)) NO("bond");
	if (!bond && !bridge && fmod(fam, 2) == 1 && !ok4) NO("nhop4");
	if (!bond && !bridge && fam >= 2 && !ok6) NO("nhop6");
	lt *ef = lt_get(e, "fmr");
	if (!(lt_isnum(ef) && lt_n(ef) == (double)lt_len(lt_get(c, "fmr")))) NO("fmr");
	if (lt_get(c, "psid") && !lt_eq(lt_get(e, "psid"), lt_get(c, "psid"))) NO("psid");
#undef NO
	return 1;
}

/* A re-tagged bridge leg (wire above one 802.1Q tag) reaches the NPU as (port LIF, outer VID), a LIF
 * vlif creates on demand. Writes the /proc/npu/vlif key "lif=<lif>.<vid>" of that LIF; 0 when the
 * leg needs none. wire is printed in hex, so it is read from the status line, not the parsed number. */
int accel_leg_vlif(const lt *e, char *key, size_t n)
{
	lt *m[1];
	if (!e || !lp_matchv(lt_get(e, "line"), " wire=(%x+) ", m, 1)) return 0;
	unsigned long wire = strtoul(lt_s(m[0]), NULL, 16);
	lt_unref(m[0]);
	double lif = lt_getn(e, "lif", -1), vid = lt_getn(e, "vlan", 0);
	if (wire <= 4095 || lif < 0 || lif >= 127 || vid <= 0) return 0;
	snprintf(key, n, " lif=%d.%d ", (int)lif, (int)vid);
	return 1;
}

/* The path a context's traffic takes now ("npu"/"software", *why when software). A bridge binding has
 * a leg, and with it a next hop, only while the bridge FDB has the peer behind a member; without one the
 * kernel forwards everything (leg "-" in the l3dev status). A bond leg has no next hop of its own.
 * vlif: /proc/npu/vlif, read by the caller when accel_leg_vlif says the leg needs a LIF; until that LIF
 * exists on the NPU (no "pending") the leg's frames have no ingress flow and stay in software. */
const char *accel_ctx_path(const lt *e, const lt *c, const lt *vlif, lt **why)
{
	if (!accel_bound(e, c, why)) return "software";
	const char *leg = lt_gets(e, "leg");
	if (!lt_truthy(lt_get(c, "bridge"))) return "npu";
	if (!leg || !strcmp(leg, "-")) { *why = lt_str("bridge-peer-not-behind-a-port"); return "software"; }
	char key[40];
	if (accel_leg_vlif(e, key, sizeof(key))) {
		const char *t = lt_isstr(vlif) ? lt_s(vlif) : "", *l = strstr(t, key);
		const char *eol = l ? strchr(l, '\n') : NULL;
		const char *p = l ? strstr(l, " pending") : NULL;
		if (!l || (p && (!eol || p < eol))) { *why = lt_str("retagged-leg-lif-pending"); return "software"; }
	}
	return "npu";
}

/* Reconcile plan: returns {keep,drop,add,full}. */
lt *accel_plan(const lt *cur, const lt *want, const lt *kst)
{
	lt *p = lt_tab(), *keep = lt_tab(), *drop = lt_tab(), *add = lt_tab(), *full = lt_tab();
	lt *used = lt_tab();
	lt *names = lt_tab(), *old = lt_tab();
	size_t it = 0; lt *k, *v;
	while (lt_next(want, &it, &k, &v)) lt_push(names, lt_copy(k));
	lt_sort_strings(names);
	it = 0;
	while (lt_next(cur, &it, &k, &v)) lt_push(old, lt_copy(k));
	lt_sort_strings(old);
	for (size_t i = 1; i <= lt_len(old); i++) {
		lt *iface = lt_geti(old, (double)i);
		lt *c = lt_getk(cur, iface), *w = lt_getk(want, iface);
		int keepit = 0;
		if (w && lt_eq(lt_get(c, "identity"), lt_get(w, "identity")) && lt_truthy(lt_get(c, "programmed"))) {
			if (!kst) keepit = 1;
			else { lt *why; keepit = accel_bound(lt_getk(kst, lt_get(c, "l3_device")), c, &why); lt_unref(why); }
		}
		if (keepit) {
			lt_setk(keep, lt_copy(iface), lt_ref(c));
			if (lt_get(c, "k")) lt_setk(used, lt_copy(lt_get(c, "k")), LT_TRUE);
			for (size_t j = 1; j <= lt_len(lt_get(c, "ks")); j++) lt_setk(used, lt_copy(lt_geti(lt_get(c, "ks"), (double)j)), LT_TRUE);
		} else lt_push(drop, lt_ref(c));
	}
	lt *slot = lt_tab();
	for (size_t i = 1; i <= lt_len(names); i++) {
		lt *iface = lt_geti(names, (double)i);
		lt *o = lt_getk(cur, iface);
		lt *ok = lt_get(o, "k");
		if (!lt_getk(keep, iface) && o && lt_isnum(ok) && lt_n(ok) >= 1 && lt_n(ok) <= ACCEL_SLOTS && !lt_truthy(lt_getk(used, ok)) &&
		    accel_slots(lt_getk(want, iface)) == 1 && lt_len(lt_get(o, "ks")) <= 1) {
			lt_setk(used, lt_copy(ok), LT_TRUE);
			lt_setk(slot, lt_copy(iface), lt_copy(ok));
		}
	}
	for (size_t i = 1; i <= lt_len(names); i++) {
		lt *iface = lt_geti(names, (double)i);
		if (lt_getk(keep, iface)) continue;
		lt *ks = lt_getk(slot, iface);
		size_t need = accel_slots(lt_getk(want, iface));
		double kk = -1;
		lt *all = lt_tab();
		if (ks) { kk = lt_n(ks); lt_push(all, lt_copy(ks)); }
		else for (int s = 1; s <= ACCEL_SLOTS && lt_len(all) < need; s++) if (!lt_truthy(lt_geti(used, s))) { if (kk < 0) kk = s; lt_push(all, lt_num(s)); }
		if (kk < 0 || lt_len(all) < need) { lt_unref(all); lt_push(full, lt_copy(iface)); continue; }
		for (size_t j = 1; j <= lt_len(all); j++) lt_seti(used, lt_n(lt_geti(all, (double)j)), LT_TRUE);
		lt *c = lt_shallow(lt_getk(want, iface));
		lt_setn(c, "k", kk);
		/* one adapter context per member (bond slave, bridge leg), same tag */
		if (lt_len(lt_get(c, "members")) > 0) lt_set(c, "ks", all); else lt_unref(all);
		lt_set(c, "tag", accel_ctx_tag(lt_getn(c, "dpdk", 0), kk));
		lt_set(c, "programmed", LT_FALSE);
		lt_push(add, c);
	}
	lt_unref(slot); lt_unref(used); lt_unref(names); lt_unref(old);
	lt_set(p, "keep", keep); lt_set(p, "drop", drop); lt_set(p, "add", add); lt_set(p, "full", full);
	return p;
}

lt *accel_npu_ops(const lt *dels, const lt *sets, const lt *ports, const lt *detach)
{
	return npuctl_ops(dels, sets, ports, detach);
}
