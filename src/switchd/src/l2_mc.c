/* IGMP/MLD snooping: UCI options and the per-VLAN multicast plan. */
#include "l2.h"
#include <stdio.h>
#include <stdlib.h>

int MC_CAPS_trap_to_cpu = 0;
#define CHK(ok, ...) CHECKF(ok, "native L2 multicast: " __VA_ARGS__)

static const char *ALWAYS_MACS[] = { "01:00:5e:00:00:01", "01:00:5e:00:00:02", "01:00:5e:00:00:05", "01:00:5e:00:00:06", "01:00:5e:00:00:09",
	"01:00:5e:00:00:0d", "01:00:5e:00:00:12", "01:00:5e:00:00:16", "01:00:5e:00:00:fb", "01:00:5e:00:00:fc",
	"33:33:00:00:00:01", "33:33:00:00:00:02", "33:33:00:00:00:05", "33:33:00:00:00:06", "33:33:00:00:00:09",
	"33:33:00:00:00:0d", "33:33:00:00:00:12", "33:33:00:00:00:16", "33:33:00:00:00:fb", "33:33:00:01:00:03", "ff:ff:ff:ff:ff:ff" };

void mc_allow(sv *t, int l2)
{
	static const char *L2[] = { "igmp_snooping", "igmp_querier", "unknown_multicast" };
	static const char *VL[] = { "igmp_snooping", "igmp_querier", "igmp_fast_leave", "unknown_multicast", "igmp_version",
		"mld_version", "igmp_query_interval", "igmp_querier_address", "mld_querier_address", "igmp_router_port" };
	if (l2) for (size_t i = 0; i < 3; i++) sv_set(t, L2[i], sv_bool(1));
	else for (size_t i = 0; i < 10; i++) sv_set(t, VL[i], sv_bool(1));
}
static sv *b01(sv *s, const char *k)
{
	sv *v = sv_get(s, k);
	if (sv_isnil(v)) return NULL;
	CHK(is01(v), "%s must be 0 or 1", k);
	return sv_bool(val_is(v, "1"));
}
static sv *unknown(sv *s)
{
	sv *v = sv_get(s, "unknown_multicast");
	if (sv_isnil(v)) return NULL;
	CHK(val_is(v, "flood") || val_is(v, "router"), "unknown_multicast must be flood or router");
	return sv_copy(v);
}
sv *mc_read_l2(sv *s)
{
	sv *r = sv_obj();
	sv_set(r, "snooping", b01(s, "igmp_snooping"));
	sv_set(r, "querier", b01(s, "igmp_querier"));
	sv_set(r, "unknown", unknown(s));
	return r;
}
sv *mc_read_vlan(sv *s)
{
	sv *r = sv_obj();
	sv_set(r, "snooping", b01(s, "igmp_snooping"));
	sv_set(r, "querier", b01(s, "igmp_querier"));
	sv_set(r, "fast_leave", b01(s, "igmp_fast_leave"));
	sv_set(r, "unknown", unknown(s));
	sv *v;
	if (!sv_isnil(v = sv_get(s, "igmp_version"))) {
		CHK(val_is(v, "2") || val_is(v, "3"), "igmp_version must be 2 or 3");
		sv_set(r, "igmp_version", sv_num(tonum(sv_s(v))));
	}
	if (!sv_isnil(v = sv_get(s, "mld_version"))) {
		CHK(val_is(v, "1") || val_is(v, "2"), "mld_version must be 1 or 2");
		sv_set(r, "mld_version", sv_num(tonum(sv_s(v))));
	}
	if (!sv_isnil(v = sv_get(s, "igmp_query_interval"))) {
		const char *t = sv_s(v);
		double n = t && m_digits(t) ? tonum(t) : -1;
		CHK(n >= 20 && n <= 3600, "igmp_query_interval must be 20..3600 seconds");
		sv_set(r, "qi", sv_num(n));
	}
	if (!sv_isnil(v = sv_get(s, "igmp_querier_address"))) {
		unsigned char b[4];
		int ok = mc_ip4_bin(sv_s(v), b);
		CHK(ok && ((b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0) || (b[0] > 0 && b[0] < 224)), "igmp_querier_address must be a unicast IPv4 address or 0.0.0.0");
		sv_set(r, "qaddr4", sv_copy(v));
	}
	if (!sv_isnil(v = sv_get(s, "mld_querier_address"))) {
		unsigned char b[16];
		int ok = mc_ip6_bin(sv_s(v), b);
		CHK(ok && b[0] == 0xfe && b[1] >= 0x80 && b[1] < 0xc0, "mld_querier_address must be an IPv6 link-local address");
		sv_set(r, "qaddr6", sv_str(mc_ip6_text(b)));
	}
	if (!sv_isnil(v = sv_get(s, "igmp_router_port"))) {
		sv *seen = sv_obj(), *routers = sv_arr();
		sv *l = uci_list(v, "native L2 UCI: ");
		for (int i = 0; i < sv_len(l); i++) {
			const char *n = sv_s(sv_at(l, i));
			CHK(bd_asic(BD, n), "igmp_router_port must be an ASIC port: %s", n);
			CHK(!sv_has(seen, n), "duplicate igmp_router_port");
			sv_set(seen, n, sv_bool(1));
			sv_push(routers, sv_str(n));
		}
		sv_set(r, "routers", routers);
	}
	return r;
}
void mc_finish(sv *out)
{
	sv *g = sv_get(sv_get(out, "config"), "multicast");
	sv *vlans = sv_get(sv_get(out, "config"), "vlans");
	for (int i = 0; i < sv_len(vlans); i++) {
		sv *v = sv_at(vlans, i);
		sv *r = sv_get(v, "igmp_raw");
		if (!r) r = sv_obj();
		sv_set(v, "igmp_raw", NULL);
		sv *sn = sv_get(r, "snooping");
		int snoop = sv_isnil(sn) ? sv_getb(g, "snooping") : sv_truthy(sn);
		const char *vid = NUMTXT(sv_n(sv_get(v, "vid"), 0));
		sv *cpu = sv_get(v, "cpu");
		sv *ig = sv_obj();
		if (!(sv_is(cpu, SV_BOOL) && !cpu->u.b)) {
			static const char *K[] = { "querier", "fast_leave", "unknown", "igmp_version", "mld_version", "qi", "qaddr4", "qaddr6", "routers" };
			for (size_t k = 0; k < 9; k++)
				CHK(sv_isnil(sv_get(r, K[k])), "VLAN %s: %s only applies to hardware-only VLANs (cpu=0); CPU VLANs use the Linux bridge (netifd igmp_snooping / multicast_querier)", vid, K[k]);
			sv_set(ig, "snooping", sv_bool(snoop));
		} else {
			sv *q = sv_get(r, "querier");
			int qq = sv_isnil(q) ? sv_getb(g, "querier") : sv_truthy(q);
			sv_set(ig, "snooping", sv_bool(snoop));
			sv_set(ig, "querier", sv_bool(qq));
			sv_set(ig, "fast_leave", sv_bool(sv_getb(r, "fast_leave")));
			const char *u = sv_gets(r, "unknown");
			if (!u) u = sv_gets(g, "unknown");
			sv_set(ig, "unknown", sv_str(u ? u : "flood"));
			sv_set(ig, "igmp_version", sv_num(sv_n(sv_get(r, "igmp_version"), 3)));
			sv_set(ig, "mld_version", sv_num(sv_n(sv_get(r, "mld_version"), 2)));
			sv_set(ig, "qi", sv_num(sv_n(sv_get(r, "qi"), 125)));
			sv_set(ig, "qaddr4", sv_str(sv_gets(r, "qaddr4") ? sv_gets(r, "qaddr4") : "0.0.0.0"));
			sv_set(ig, "qaddr6", sv_gets(r, "qaddr6") ? sv_str(sv_gets(r, "qaddr6")) : NULL);
			sv_set(ig, "routers", sv_get(r, "routers") ? sv_get(r, "routers") : sv_arr());
			if (!snoop) {
				CHK(!qq, "VLAN %s: igmp_querier requires igmp_snooping", vid);
				CHK(val_is(sv_get(ig, "unknown"), "flood"), "VLAN %s: unknown_multicast=router requires igmp_snooping", vid);
			}
		}
		sv_set(v, "igmp", ig);
	}
}

static const char *path_of(l2vlan *v, sv *facts, const char **why)
{
	sv *ig = v->igmp;
	int snoop = sv_getb(ig, "snooping");
	*why = NULL;
	if (!v->cpu) {
		if (snoop && v->ctrl && v->ctrl_igmp) return "asic-snoop";
		if (snoop && !MC_CAPS_trap_to_cpu) { *why = (!(v->ctrl_req && sv_truthy(sv_get(v->ctrl_req, "igmp"))) && v->igmp_note) ? v->igmp_note : "asic-trap-not-delivered"; return "flood"; }
		return snoop ? "asic-snoop" : "flood";
	}
	sv *b = v->bridge ? sv_get(sv_get(facts, "bridges"), v->bridge) : NULL;
	int bsnoop = b && sv_getb(b, "multicast_snooping");
	if (v->hardware) {
		if (snoop && bsnoop) return "mdb-sync";
		if (snoop) *why = "linux-bridge-snooping-off";
		return "flood";
	}
	if (bsnoop) return "linux-bridge";
	return "linux-flood";
}

sv *mc_plan(l2plan *p, sv *facts)
{
	sv *out = sv_obj(), *ovl = sv_arr(), *regs = sv_obj(), *mdb = sv_arr(), *always = sv_arr();
	sv_set(out, "vlans", ovl); sv_set(out, "regs", regs); sv_set(out, "mdb", mdb); sv_set(out, "always", always);
	if (!facts) { facts = sv_obj(); sv_set(facts, "bridges", sv_obj()); }
	const char *paths[MAXVID + 1] = { 0 }, *whys[MAXVID + 1] = { 0 };
	for (int i = 0; i < p->nvlans; i++) paths[p->vlans[i].vid] = path_of(&p->vlans[i], facts, &whys[p->vlans[i].vid]);
	int snoop[NA + 1] = { 0 }, flood[NA + 1] = { 0 };
	/* port_vlans: port -> its member VLANs (in p.vlans order) */
	for (int q = 1; q <= NA; q++) {
		int any = 0, all = 1, router_only = 1, static_router = 0;
		for (int i = 0; i < p->nvlans; i++) {
			l2vlan *v = &p->vlans[i];
			if (!v->members[q]) continue;
			any = 1;
			if (strcmp(paths[v->vid], "asic-snoop")) { all = 0; router_only = 0; }
			else {
				if (!val_is(sv_get(v->igmp, "unknown"), "router")) router_only = 0;
				sv *rt = sv_get(v->igmp, "routers");
				for (int k = 0; k < sv_len(rt); k++) if (bd_asic(BD, sv_s(sv_at(rt, k))) == q) static_router = 1;
			}
		}
		if (!any) continue;
		snoop[q] = all && !p->ports[q].needs_cpu;
		flood[q] = !(snoop[q] && router_only && !static_router);
		int trap = snoop[q];
		sv *vids = sv_arr();
		for (int i = 0; i < p->nvlans; i++) {
			l2vlan *v = &p->vlans[i];
			if (!v->members[q] || strcmp(paths[v->vid], "asic-snoop")) continue;
			if (v->ctrl && v->ctrl_igmp) trap = 0;
			sv_push(vids, sv_num(v->vid));
		}
		if (sv_len(vids) > 0) {
			sv *r = sv_obj();
			sv_set(r, "port", sv_num(q)); sv_set(r, "snoop", sv_bool(trap)); sv_set(r, "flood", sv_bool(flood[q])); sv_set(r, "vids", vids);
			sv_set(regs, p->ports[q].name, r);
		}
	}
	sv *dvlans = sv_obj(), *ddevs = sv_obj();
	for (int i = 0; i < p->nvlans; i++) {
		l2vlan *v = &p->vlans[i];
		const char *path = paths[v->vid], *why = whys[v->vid];
		sv *r = sv_obj(), *reasons = sv_arr(), *rports = sv_arr();
		sv_set(r, "vid", sv_num(v->vid)); sv_set(r, "path", sv_str(path)); sv_set(r, "reasons", reasons); sv_set(r, "ports", rports);
		if (why) sv_push(reasons, sv_str(why));
		if (v->ctrl_note && v->ctrl_req && sv_truthy(sv_get(v->ctrl_req, "igmp")) && strcmp(path, "asic-snoop")) sv_push(reasons, sv_str(v->ctrl_note));
		if (v->cpu && !v->hardware && v->igmp && sv_getb(v->igmp, "snooping")) sv_push(reasons, sv_str("cpu-path"));
		if (!strcmp(path, "asic-snoop")) {
			sv *ig = v->igmp;
			sv_set(r, "querier", sv_copy(sv_get(ig, "querier")));
			sv_set(r, "unknown", sv_copy(sv_get(ig, "unknown")));
			sv_set(r, "fast_leave", sv_copy(sv_get(ig, "fast_leave")));
			sv *rt = sv_get(ig, "routers");
			for (int k = 0; k < sv_len(rt); k++) {
				const char *n = sv_s(sv_at(rt, k));
				int a = bd_asic(BD, n);
				CHK(a && v->members[a], "VLAN %d: igmp_router_port %s is not a member", v->vid, n);
			}
			sv *dv = sv_obj(), *dports = sv_obj();
			sv_set(dv, "vid", sv_num(v->vid));
			sv_set(dv, "querier", sv_copy(sv_get(ig, "querier")));
			sv_set(dv, "fast_leave", sv_copy(sv_get(ig, "fast_leave")));
			sv_set(dv, "igmp_version", sv_copy(sv_get(ig, "igmp_version")));
			sv_set(dv, "mld_version", sv_copy(sv_get(ig, "mld_version")));
			sv_set(dv, "qi", sv_copy(sv_get(ig, "qi")));
			sv_set(dv, "qri", sv_num(10)); sv_set(dv, "robustness", sv_num(2)); sv_set(dv, "lmqi", sv_num(1)); sv_set(dv, "lmqc", sv_num(2));
			sv_set(dv, "qaddr4", sv_copy(sv_get(ig, "qaddr4")));
			sv_set(dv, "qaddr6", sv_copy(sv_get(ig, "qaddr6")));
			sv_set(dv, "ports", dports);
			if (v->ctrl && v->ctrl_igmp) { sv_set(dv, "ctrl", sv_bool(1)); sv_set(r, "via", sv_str("forward-to-cpu")); }
			int snooped = 0;
			double all = 0;
			for (int q = 1; q <= NA; q++) {
				if (!v->members[q]) continue;
				const char *name = p->ports[q].name;
				int isr = sv_arr_has(rt, name);
				const char *mode = snoop[q] ? (isr ? "router" : "snoop") : "unsnooped";
				if (!snoop[q]) sv_push(reasons, sv_strf("%s%s", p->ports[q].needs_cpu ? "port-carries-cpu-vlans:" : "port-shared-with-unsnooped-vlan:", name));
				else snooped++;
				if (val_is(sv_get(ig, "unknown"), "router") && flood[q] && strcmp(mode, "router")) sv_push(reasons, sv_strf("unknown-multicast-flood-kept:%s", name));
				sv *dp = sv_obj();
				sv_set(dp, "port", sv_num(q)); sv_set(dp, "tagged", sv_bool(v->members[q] == 2)); sv_set(dp, "mode", sv_str(mode));
				sv_set(dports, name, dp);
				if (!sv_has(ddevs, name)) { sv *x = sv_obj(); sv_set(x, "pvid", sv_num(p->ports[q].pvid)); sv_set(ddevs, name, x); }
				sv *rp = sv_obj();
				sv_set(rp, "port", sv_str(name)); sv_set(rp, "mode", sv_str(mode));
				sv_push(rports, rp);
				all += pow2(q);
			}
			if (snooped == 0) sv_push(reasons, sv_str("no-snoopable-port"));
			sv_seti(dvlans, v->vid, dv);
			if (val_is(sv_get(ig, "unknown"), "router"))
				for (size_t k = 0; k < sizeof ALWAYS_MACS / sizeof *ALWAYS_MACS; k++) {
					sv *e = sv_obj();
					sv_set(e, "vid", sv_num(v->vid)); sv_set(e, "mac", sv_str(ALWAYS_MACS[k])); sv_set(e, "mask", sv_num(all)); sv_set(e, "reason", sv_str("always-flood"));
					sv_push(always, e);
				}
		} else if (!strcmp(path, "mdb-sync")) {
			sv *devs = sv_obj();
			for (int q = 1; q <= NA; q++) if (v->devices[q]) sv_set(devs, v->devices[q], sv_num(q));
			sv *e = sv_obj();
			sv_set(e, "vid", sv_num(v->vid)); sv_set(e, "bridge", v->bridge ? sv_str(v->bridge) : NULL); sv_set(e, "devices", devs);
			sv_push(mdb, e);
		}
		sv_push(ovl, r);
	}
	if (sv_nkeys(dvlans)) {
		sv *d = sv_obj();
		sv_set(d, "vlans", dvlans); sv_set(d, "devs", ddevs);
		sv_set(out, "daemon", sv_str(mc_config_text(d)));
	}
	return out;
}

/* The rsvd trap on a bpdu_filter port only catches BPDUs entering it; the chip still floods BPDUs from
 * the other members out of it. A static entry for the STP group without the filtered ports stops that.
 * STP-guarded VLANs are left out: their guard entry already sends BPDUs to the CPU only. */
sv *mc_bpdu_block(l2plan *p, sv *ports, sv *guard)
{
	sv *out = sv_arr();
	for (int i = 0; i < p->nvlans; i++) {
		l2vlan *v = &p->vlans[i];
		int guarded = 0;
		for (int k = 0; k < sv_len(guard); k++) if (sv_n(sv_at(guard, k), 0) == v->vid) guarded = 1;
		if ((v->cpu && !v->hardware) || guarded) continue;
		double m = v->cpu || v->ctrl ? 1 : 0;
		int cut = 0;
		for (int q = 1; q <= NA; q++) {
			if (!v->members[q]) continue;
			if (sv_truthy(sv_get(sv_get(ports, p->ports[q].name), "bpdu_filter"))) cut = 1;
			else m += pow2(q);
		}
		/* every member filtered: their rsvd traps already catch all BPDUs of the VLAN */
		if (!cut || m == 0) continue;
		sv *e = sv_obj();
		sv_set(e, "vid", sv_num(v->vid)); sv_set(e, "mac", sv_str("01:80:c2:00:00:00")); sv_set(e, "mask", sv_num(m)); sv_set(e, "reason", sv_str("bpdu-filter"));
		sv_push(out, e);
	}
	return out;
}

/* MDB -> ATU sync */
#include "l2_sync.h"
sv *mc_mdb_parse(sv *j)
{
	if (!sv_istable(j)) return NULL;
	sv *out = sv_obj();
#define BR(name) ({ sv *b_ = sv_get(out, (name)); if (!b_) { b_ = sv_obj(); sv_set(b_, "groups", sv_obj()); sv_set(b_, "routers", sv_obj()); sv_set(out, (name), b_); } b_; })
	for (int i = 0; i < sv_len(j); i++) {
		sv *blk = sv_at(j, i);
		if (!sv_istable(blk)) return NULL;
		sv *mdb = sv_get(blk, "mdb");
		for (int k = 0; k < sv_len(mdb); k++) {
			sv *e = sv_at(mdb, k);
			const char *dev = sv_gets(e, "dev"), *port = sv_gets(e, "port"), *grp = sv_gets(e, "grp");
			if (sv_is(e, SV_OBJ) && dev && port && grp) {
				sv *b = BR(dev);
				sv_set(sv_ensure_obj(sv_get(b, "groups"), grp), port, sv_bool(1));
			}
		}
		sv *r = sv_get(blk, "router");
		if (sv_istable(r)) {
			if (sv_len(r) > 0) {
				for (int k = 0; k < sv_len(r); k++) {
					sv *x = sv_at(r, k);
					if (sv_is(x, SV_OBJ) && sv_gets(x, "dev") && sv_gets(x, "port")) sv_set(sv_get(BR(sv_gets(x, "dev")), "routers"), sv_gets(x, "port"), sv_bool(1));
				}
			} else {
				int n; const char **ks = sv_sorted_keys(r, &n);
				for (int k = 0; k < n; k++) {
					sv *list = sv_get(r, ks[k]);
					if (!sv_istable(list)) continue;
					for (int q = 0; q < sv_len(list); q++) {
						sv *x = sv_at(list, q);
						if (sv_is(x, SV_OBJ) && sv_gets(x, "port")) sv_set(sv_get(BR(ks[k]), "routers"), sv_gets(x, "port"), sv_bool(1));
					}
				}
			}
		}
	}
#undef BR
	return out;
}
const char *mc_group_to_mac(const char *g)
{
	if (!g) return NULL;
	if (m_mac(g)) { char *m = lower(g); int b = isdigit((unsigned char)m[1]) ? m[1] - '0' : m[1] - 'a' + 10; return b % 2 == 1 ? m : NULL; }
	unsigned char a[16];
	if (mc_ip4_bin(g, a)) return mc_snoopable(4, a) ? mc_group_mac(4, a) : NULL;
	if (mc_ip6_bin(g, a)) return mc_snoopable(6, a) ? mc_group_mac(6, a) : NULL;
	return NULL;
}
void mc_mdb_entries(sv *domains, sv *mdb, sv *querier, sv **entries, sv **notes)
{
	sv *by = sv_obj();
	*notes = sv_arr();
	for (int i = 0; i < sv_len(domains); i++) {
		sv *d = sv_at(domains, i);
		const char *br = sv_gets(d, "bridge");
		sv *b = br ? sv_get(mdb, br) : NULL;
		int has = b && ((querier && sv_truthy(sv_get(querier, br))) || sv_nkeys(sv_get(b, "routers")) > 0);
		sv *vid = sv_get(d, "vid");
		if (!b || !has) { sv *x = sv_obj(); sv_set(x, "vid", sv_copy(vid)); sv_set(x, "reason", sv_str("no-querier")); sv_push(*notes, x); continue; }
		sv *devs = sv_get(d, "devices");
		double rmask = 0;
		int nr; const char **rk = sv_sorted_keys(sv_get(b, "routers"), &nr);
		for (int k = 0; k < nr; k++) { sv *q = sv_get(devs, rk[k]); if (sv_is(q, SV_NUM)) rmask = bor_d(rmask, pow2((int)q->u.n)); }
		sv *groups = sv_get(b, "groups");
		int ng; const char **gk = sv_sorted_keys(groups, &ng);
		for (int k = 0; k < ng; k++) {
			const char *mac = mc_group_to_mac(gk[k]);
			if (mac && !mc_mac_reserved(mac)) {
				double mask = bor_d(1, rmask);
				int np; const char **pk = sv_sorted_keys(sv_get(groups, gk[k]), &np);
				for (int q = 0; q < np; q++) { sv *c = sv_get(devs, pk[q]); if (sv_is(c, SV_NUM)) mask = bor_d(mask, pow2((int)c->u.n)); }
				const char *key = ar_printf("%s|%s", NUMTXT(sv_n(vid, 0)), mac);
				sv *x = sv_get(by, key);
				if (!x) { x = sv_obj(); sv_set(x, "vid", sv_copy(vid)); sv_set(x, "mac", sv_str(mac)); sv_set(x, "mask", sv_num(0)); sv_set(x, "groups", sv_arr()); sv_set(x, "reason", sv_str("mdb")); sv_set(by, key, x); }
				sv_set(x, "mask", sv_num(bor_d(sv_n(sv_get(x, "mask"), 0), mask)));
				sv_push(sv_get(x, "groups"), sv_str(gk[k]));
			} else if (mac) { sv *x = sv_obj(); sv_set(x, "vid", sv_copy(vid)); sv_set(x, "reason", sv_strf("mac-collides-with-link-local:%s", gk[k])); sv_push(*notes, x); }
		}
	}
	*entries = sv_arr();
	int n; const char **k = sv_sorted_keys(by, &n);
	for (int i = 0; i < n; i++) sv_push(*entries, sv_get(by, k[i]));
}
/* With a querier, Linux sends an unregistered IP group to the router ports only; the chip floods it.
 * A group that leaves the MDB keeps an entry to the CPU and the router ports while the bridge is
 * its own querier. own: bridge -> {ifindex, v6}; budget: free ATU entries, newest kept. */
sv *mc_prune(sv *domains, sv *mdb, sv *own, sv *prev, double at, double budget, sv **entries)
{
	*entries = sv_arr();
	/* a failed dump is not a leave */
	if (!mdb) return sv_len(domains) && prev ? sv_copy(prev) : sv_obj();
	sv *reg_prev = sv_obj(), *pr_prev = sv_obj(), *pb = prev ? sv_get(prev, "bridges") : NULL;
	sv *rl = prev ? sv_get(prev, "registered") : NULL, *pl = prev ? sv_get(prev, "pruned") : NULL;
	for (int i = 0; i < sv_len(rl); i++) if (sv_s(sv_at(rl, i))) sv_set(reg_prev, sv_s(sv_at(rl, i)), sv_bool(1));
	for (int i = 0; i < sv_len(pl); i++) {
		sv *e = sv_at(pl, i);
		if (sv_gets(e, "mac")) sv_set(pr_prev, ar_printf("%s|%s", NUMTXT(sv_n(sv_get(e, "vid"), 0)), sv_gets(e, "mac")), sv_num(sv_n(sv_get(e, "at"), at)));
	}
	sv *bridges = sv_obj(), *reg = sv_arr(), *cand = sv_arr(), *rmask = sv_obj();
	for (int i = 0; i < sv_len(domains); i++) {
		sv *d = sv_at(domains, i);
		const char *br = sv_gets(d, "bridge");
		sv *q = br ? sv_get(own, br) : NULL;
		if (!q) continue;
		sv_set(bridges, br, sv_copy(sv_get(q, "ifindex")));
		/* a re-created bridge starts with an empty MDB and floods until members report: not a leave */
		int same = pb && sv_n(sv_get(pb, br), -1) == sv_n(sv_get(q, "ifindex"), -2);
		const char *vid = NUMTXT(sv_n(sv_get(d, "vid"), 0));
		sv *b = sv_get(mdb, br), *devs = sv_get(d, "devices"), *now = sv_obj();
		double m = 1;
		int nr; const char **rk = sv_sorted_keys(b ? sv_get(b, "routers") : NULL, &nr);
		for (int k = 0; k < nr; k++) { sv *c = sv_get(devs, rk[k]); if (sv_is(c, SV_NUM)) m = bor_d(m, pow2((int)c->u.n)); }
		sv_set(rmask, vid, sv_num(m));
		int ng; const char **gk = sv_sorted_keys(b ? sv_get(b, "groups") : NULL, &ng);
		for (int k = 0; k < ng; k++) {
			const char *mac = m_mac(gk[k]) ? NULL : mc_group_to_mac(gk[k]);
			if (!mac || mc_mac_reserved(mac)) continue;
			const char *key = ar_printf("%s|%s", vid, mac);
			if (!sv_has(now, key)) { sv_set(now, key, sv_bool(1)); sv_push(reg, sv_str(key)); }
		}
		if (!same) continue;
		size_t vl = strlen(vid);
		for (int pass = 0; pass < 2; pass++) {
			sv *from = pass ? pr_prev : reg_prev;
			int n; const char **ks = sv_sorted_keys(from, &n);
			for (int k = 0; k < n; k++) {
				if (strncmp(ks[k], vid, vl) || ks[k][vl] != '|' || sv_has(now, ks[k])) continue;
				if (!strncmp(ks[k] + vl + 1, "33:33", 5) && !sv_getb(q, "v6")) continue;
				sv_set(now, ks[k], sv_bool(1));
				sv *c = sv_obj();
				sv_set(c, "key", sv_str(ks[k])); sv_set(c, "vid", sv_copy(sv_get(d, "vid"))); sv_set(c, "mac", sv_str(ks[k] + vl + 1));
				sv_set(c, "at", sv_num(sv_n(sv_get(pr_prev, ks[k]), at)));
				sv_push(cand, c);
			}
		}
	}
	int n = sv_len(cand);
	const char **ord = ar_alloc(sizeof(char *) * (size_t)(n + 1));
	sv *by = sv_obj();
	for (int i = 0; i < n; i++) {
		sv *c = sv_at(cand, i);
		ord[i] = ar_printf("%020.3f|%s", 1e15 - sv_n(sv_get(c, "at"), 0), sv_gets(c, "key"));
		sv_set(by, ord[i], c);
	}
	sort_strings(ord, n);
	sv *pruned = sv_arr();
	for (int i = 0; i < n && i < budget; i++) {
		sv *c = sv_get(by, ord[i]), *x = sv_obj(), *e = sv_obj();
		sv_set(x, "vid", sv_copy(sv_get(c, "vid"))); sv_set(x, "mac", sv_copy(sv_get(c, "mac"))); sv_set(x, "at", sv_copy(sv_get(c, "at")));
		sv_push(pruned, x);
		sv_set(e, "vid", sv_copy(sv_get(c, "vid"))); sv_set(e, "mac", sv_copy(sv_get(c, "mac")));
		sv_set(e, "mask", sv_copy(sv_get(rmask, NUMTXT(sv_n(sv_get(c, "vid"), 0))))); sv_set(e, "reason", sv_str("pruned"));
		sv_push(*entries, e);
	}
	sv *out = sv_obj();
	if (sv_nkeys(bridges)) { sv_set(out, "bridges", bridges); sv_set(out, "registered", reg); sv_set(out, "pruned", pruned); }
	return out;
}
/* The bridge's MLD querier needs a source address (else the kernel clears BROPT_HAS_IPV6_ADDR).
 * if_inet6: addr ifindex plen scope flags name; tentative (0x40) and dadfailed (0x08) do not count. */
int mc_inet6_usable(const char *t, const char *dev)
{
	while (t && *t) {
		const char *nl = strchr(t, '\n');
		size_t n = nl ? (size_t)(nl - t) : strlen(t);
		char line[256], name[64];
		unsigned flags;
		if (n < sizeof line) {
			memcpy(line, t, n); line[n] = 0;
			if (sscanf(line, "%*s %*x %*x %*x %x %63s", &flags, name) == 2 && !strcmp(name, dev) && !(flags & 0x48)) return 1;
		}
		t = nl ? nl + 1 : NULL;
	}
	return 0;
}
sv *mc_merge(sv *lists, double cap, int has_cap, double *dropped)
{
	sv *by = sv_obj();
	for (int i = 0; i < sv_len(lists); i++) {
		sv *l = sv_at(lists, i);
		for (int k = 0; k < sv_len(l); k++) {
			sv *e = sv_at(l, k);
			const char *key = ar_printf("%04d|%s", (int)sv_n(sv_get(e, "vid"), 0), sv_gets(e, "mac"));
			sv *x = sv_get(by, key);
			if (x) sv_set(x, "mask", sv_num(bor_d(sv_n(sv_get(x, "mask"), 0), sv_n(sv_get(e, "mask"), 0))));
			else { x = sv_obj(); sv_set(x, "vid", sv_copy(sv_get(e, "vid"))); sv_set(x, "mac", sv_copy(sv_get(e, "mac"))); sv_set(x, "mask", sv_copy(sv_get(e, "mask"))); sv_set(x, "reason", sv_copy(sv_get(e, "reason"))); sv_set(by, key, x); }
		}
	}
	sv *out = sv_arr();
	*dropped = 0;
	int n; const char **k = sv_sorted_keys(by, &n);
	for (int i = 0; i < n; i++) { if (has_cap && sv_len(out) >= cap) (*dropped)++; else sv_push(out, sv_get(by, k[i])); }
	return out;
}
sv *mc_established(sv *state)
{
	sv *est = sv_obj(), *q = sv_get(state, "queriers");
	for (int i = 0; i < sv_len(q); i++) {
		sv *x = sv_at(q, i);
		sv *fam = sv_get(x, "family");
		if (sv_truthy(sv_get(x, "established"))) sv_set(est, ar_printf("%s|%s", NUMTXT(sv_n(sv_get(x, "vid"), 0)), sv_s(fam) ? sv_s(fam) : NUMTXT(sv_n(fam, 0))), sv_bool(1));
	}
	return est;
}
sv *mc_daemon_entries(sv *state)
{
	sv *out = sv_arr(), *est = mc_established(state), *en = sv_get(state, "entries");
	for (int i = 0; i < sv_len(en); i++) {
		sv *e = sv_at(en, i);
		const char *mac = sv_gets(e, "mac");
		int f = mac && !strncmp(mac, "33:33", 5) ? 6 : 4;
		if (sv_has(est, ar_printf("%s|%d", NUMTXT(sv_n(sv_get(e, "vid"), 0)), f))) {
			sv *x = sv_obj();
			sv_set(x, "vid", sv_copy(sv_get(e, "vid"))); sv_set(x, "mac", sv_copy(sv_get(e, "mac"))); sv_set(x, "mask", sv_copy(sv_get(e, "mask"))); sv_set(x, "reason", sv_str("snoop"));
			sv_push(out, x);
		}
	}
	return out;
}
double mc_mask_of(sv *names)
{
	double m = 0;
	for (int i = 0; i < sv_len(names); i++) {
		const char *n = sv_s(sv_at(names, i));
		int q = streq(n, "cpu") ? 0 : bd_asic(BD, n) ? bd_asic(BD, n) : -1;
		if (q >= 0) m += pow2(q);
	}
	return m;
}
void mc_atu_plan(sv *desired, sv *atu, sv *owned, sv **add, sv **del)
{
	sv *have = sv_obj(), *want = sv_obj();
	*add = sv_arr(); *del = sv_arr();
	for (int i = 0; i < sv_len(atu); i++) {
		sv *e = sv_at(atu, i);
		if (val_is(sv_get(e, "type"), "mc-static")) sv_set(have, ar_printf("%s|%s", NUMTXT(sv_n(sv_get(e, "vid"), 0)), sv_gets(e, "mac")), sv_num(mc_mask_of(sv_get(e, "ports"))));
	}
	for (int i = 0; i < sv_len(desired); i++) {
		sv *e = sv_at(desired, i);
		const char *k = ar_printf("%s|%s", NUMTXT(sv_n(sv_get(e, "vid"), 0)), sv_gets(e, "mac"));
		sv_set(want, k, sv_bool(1));
		sv *h = sv_get(have, k);
		if (!h || h->u.n != sv_n(sv_get(e, "mask"), -1)) sv_push(*add, e);
	}
	for (int i = 0; i < sv_len(owned); i++) {
		sv *e = sv_at(owned, i);
		if (!sv_has(want, ar_printf("%s|%s", NUMTXT(sv_n(sv_get(e, "vid"), 0)), sv_gets(e, "mac")))) sv_push(*del, e);
	}
}
char *mc_keys(sv *list)
{
	int n = sv_len(list);
	const char **k = ar_alloc(sizeof(char *) * (size_t)(n + 1));
	for (int i = 0; i < n; i++) { sv *e = sv_at(list, i); k[i] = ar_printf("%s|%s|%s", NUMTXT(sv_n(sv_get(e, "vid"), 0)), sv_gets(e, "mac"), NUMTXT(sv_n(sv_get(e, "mask"), 0))); }
	sort_strings(k, n);
	sbuf b = { 0 };
	for (int i = 0; i < n; i++) { if (i) sb_puts(&b, ";"); sb_puts(&b, k[i]); }
	return sb_done(&b);
}
sv *mc_port_bits(sv *regs, sv *routers, sv *est)
{
	sv *out = sv_obj();
	int n; const char **k = sv_sorted_keys(regs, &n);
	for (int i = 0; i < n; i++) {
		sv *r = sv_get(regs, k[i]);
		int flood = sv_truthy(sv_get(r, "flood"));
		if (est && !flood) {
			sv *vids = sv_get(r, "vids");
			for (int q = 0; q < sv_len(vids); q++) {
				const char *v = NUMTXT(sv_n(sv_at(vids, q), 0));
				if (!(sv_has(est, ar_printf("%s|4", v)) && sv_has(est, ar_printf("%s|6", v)))) flood = 1;
			}
		}
		sv *x = sv_obj();
		sv_set(x, "snoop", sv_copy(sv_get(r, "snoop"))); sv_set(x, "flood", sv_bool(flood));
		sv_set(out, NUMTXT(sv_n(sv_get(r, "port"), 0)), x);
	}
	for (int i = 0; i < sv_len(routers); i++) {
		sv *x = sv_get(out, NUMTXT(sv_n(sv_get(sv_at(routers, i), "port"), 0)));
		if (x) sv_set(x, "flood", sv_bool(1));
	}
	return out;
}
