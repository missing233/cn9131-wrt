/* Pure hardware L2 compiler. UCI declares ASIC admission; the running Linux bridges decide which
 * peer forwarding may bypass the CPU. Emits the L2 plan (XGS_ASIC_PLAN_2, executed by the ASIC entries of agent.so on
 * the NPU). Iteration is by ascending port/VID or byte order of names. */
#include "l2.h"
#include <stdlib.h>
#include <math.h>

#define CHK(ok, ...) CHECKF(ok, "native L2: " __VA_ARGS__)

static int integer(sv *n, double lo, double hi) { return sv_isint(n) && n->u.n >= lo && n->u.n <= hi; }
static sv *array(sv *t, int limit)
{
	CHK(sv_istable(t) && sv_len(t) <= limit, "invalid list");
	CHK(sv_is_seq(t), "non-array list");
	return t;
}
static int asic_of(const char *name) { return name ? bd_asic(BD, name) : 0; }
/* A VID tagged on a bond member is carried by the bond's VLAN device (bond0.100), not by PortN.VID */
static sv *bond_vlan_dev(sv *fdev, const char *port, int vid)
{
	const char *b = sv_gets(sv_get(fdev, port), "bond");
	return b ? sv_get(fdev, ar_printf("%s.%d", b, vid)) : NULL;
}

static l2_peer_clash clash;
int l2_last_clash(l2_peer_clash *out) { *out = clash; return clash.hw_vid != 0; }

/* The bridge's IP/ARP rules (facts ip_filter, npu.ko brnf verdict per family): NULL when the chip may
 * forward its bridged frames, else the VLAN reason. The first family that is neither off nor pass decides. */
static const char *ip_filter_reason(sv *ipf)
{
	static const char *const fam[] = { "ipv4", "ipv6", "arp" };
	if (!ipf) return NULL;
	for (int k = 0; k < 3; k++) {
		sv *f = sv_get(ipf, fam[k]);
		const char *st = sv_gets(f, "state"), *why = sv_gets(f, "reason");
		if (st && (streq(st, "off") || streq(st, "pass"))) continue;
		if (st && streq(st, "filter") && sv_getb(f, "guard_ok")) continue;   /* the chip traps what the rules address (l2_tcam_guard.h) */
		if (st && streq(st, "filter") && why) return ar_printf("host-ip-firewall:%s", why);
		return ar_printf("host-ip-firewall:unknown:%s", st && why ? why : "no-verdict");
	}
	return NULL;
}
static void add_reason(l2vlan *v, const char *reason)
{
	if (!sv_has(v->reason_set, reason)) {
		sv_set(v->reason_set, reason, sv_bool(1));
		sv_push(v->reasons, sv_str(reason));
	}
	v->hardware = 0;
}
static void pack(const int *members, double cpu, int member_state, double *a, double *b)
{
	*a = cpu; *b = 0;
	for (int p = 1; p <= NA; p++) {
		int tag = members[p] ? (member_state ? member_state : members[p]) : (member_state ? 0 : 3);
		if (p < 8) *a += tag * pow2(2 * p);
		else *b += tag * pow2(2 * (p - 8));
	}
}
int l2_logical_members(const int *members, const int *lagof)
{
	int n = 0, seen[16] = { 0 };
	for (int p = 1; p <= NA; p++) {
		if (!members[p]) continue;
		int id = lagof[p];
		if (id < 0) n++;
		else if (!seen[id]) { seen[id] = 1; n++; }
	}
	return n;
}
static void port_add_vid(l2port *port, int vid, int tag)
{
	int i = port->nv;
	while (i > 0 && port->vid[i - 1] > vid) { port->vid[i] = port->vid[i - 1]; i--; }
	port->vid[i] = vid;
	port->nv++;
	port->tag[vid] = (unsigned char)tag;
}
static int vlan_vid_cmp(const void *a, const void *b, void *ud) { (void)ud; return (*(l2vlan *const *)a)->vid - (*(l2vlan *const *)b)->vid; }

/* LAG hooks (lag_members / lag_check) */
static double lag_members(sv *list, const int *disabled, int *lagof, double *lags, int *lag_used)
{
	list = array(sv_isnil(list) ? sv_arr() : list, 16);
	for (int i = 0; i < sv_len(list); i++) {
		sv *l = sv_at(list, i);
		sv *id = sv_get(l, "id");
		CHK(sv_istable(l) && integer(id, 0, 15) && !lag_used[(int)id->u.n], "invalid/duplicate LAG id");
		int lid = (int)id->u.n;
		double mask = 0; int n = 0;
		sv *ports = sv_get(l, "ports");
		ports = array(sv_isnil(ports) ? sv_arr() : ports, 8);
		for (int k = 0; k < sv_len(ports); k++) {
			sv *nm = sv_at(ports, k);
			int p = asic_of(sv_s(nm));
			CHK(p && lagof[p] < 0 && !disabled[p], "invalid/duplicate/disabled LAG member %s", sv_s(nm) ? sv_s(nm) : sv_is(nm, SV_NUM) ? NUMTXT(nm->u.n) : "nil");
			lagof[p] = lid; mask += pow2(p); n++;
		}
		CHK(n >= 1, "empty LAG");
		lags[lid] = mask; lag_used[lid] = 1;
	}
	return 0;
}

l2plan *l2_compile(sv *config, sv *facts)
{
	memset(&clash, 0, sizeof clash);
	CHK(sv_istable(config) && sv_istable(facts), "configuration/facts required");
	sv *fdev = sv_get(facts, "devices"), *fbr = sv_get(facts, "bridges");
	CHK(sv_istable(fdev) && sv_istable(fbr), "runtime topology required");
	CHK(sv_is(sv_get(facts, "host_filtering"), SV_BOOL), "bridge firewall state must be known");
	l2plan *P = ar_alloc(sizeof *P);
	l2port *ports = P->ports = ar_alloc(sizeof(l2port) * (NA + 1));
	l2vlan **vids = P->by_vid = ar_alloc(sizeof(l2vlan *) * (MAXVID + 1));
	int disabled[NA + 1] = { 0 }, protect[NA + 1] = { 0 };
	/* chip ports without a board port are not brought out: in the plan as disabled ports only */
	for (int p = 1; p <= NA; p++) if (!(ports[p].name = BD->asic_name[p])) disabled[p] = 1;
	sv *protected_ = sv_obj();
	sv *pl = array(sv_isnil(sv_get(config, "protected")) ? sv_arr() : sv_get(config, "protected"), BD->nports);
	for (int i = 0; i < sv_len(pl); i++) {
		const char *name = sv_s(sv_at(pl, i));
		CHK(name && (asic_of(name) || bd_is_npu(BD, name)), "invalid protected port");
		CHK(!sv_has(protected_, name), "duplicate protected port");
		sv_set(protected_, name, sv_bool(1));
		if (asic_of(name)) protect[asic_of(name)] = 1;
	}
	sv *dl = array(sv_isnil(sv_get(config, "disabled")) ? sv_arr() : sv_get(config, "disabled"), BD->nasic);
	for (int i = 0; i < sv_len(dl); i++) {
		int p = asic_of(sv_s(sv_at(dl, i)));
		CHK(p && !disabled[p], "invalid/duplicate disabled port");
		disabled[p] = 1;
	}
	int lagof[NA + 1], lag_used[16] = { 0 };
	double lags[16] = { 0 };
	for (int p = 0; p <= NA; p++) lagof[p] = -1;
	lag_members(sv_get(config, "lags"), disabled, lagof, lags, lag_used);
	sv *vl = array(sv_get(config, "vlans"), 4094);
	sv *lacp_vids = sv_obj(), *lv = sv_get(config, "lacp_vids");
	for (int i = 0; i < sv_len(lv); i++) sv_set(lacp_vids, NUMTXT(sv_n(sv_at(lv, i), 0)), sv_bool(1));
	int nv = sv_len(vl);
	l2vlan *vlans = ar_alloc(sizeof(l2vlan) * (size_t)(nv + 1));
	for (int i = 0; i < nv; i++) {
		sv *entry = sv_at(vl, i);
		sv *vid = sv_get(entry, "vid");
		CHK(sv_istable(entry) && integer(vid, 1, 4094) && !vids[(int)vid->u.n], "invalid/duplicate VID");
		sv *cpu = sv_get(entry, "cpu"), *ch = sv_get(entry, "cpu_hardware"), *st = sv_get(entry, "stp"), *cc = sv_get(entry, "control_to_cpu");
		CHK(sv_isnil(cpu) || sv_is(cpu, SV_BOOL), "cpu must be boolean");
		CHK(sv_isnil(ch) || sv_is(ch, SV_BOOL), "cpu_hardware must be boolean");
		int cpu_false = sv_is(cpu, SV_BOOL) && !cpu->u.b;
		CHK(sv_isnil(ch) || !cpu_false, "cpu_hardware applies only to CPU VLANs");
		l2vlan *v = &vlans[i];
		v->vid = (int)vid->u.n;
		v->hardware = 1;
		v->cpu = !cpu_false;
		v->reasons = sv_arr();
		v->reason_set = sv_obj();
		v->cpu_hardware = sv_isnil(ch) ? -1 : ch->u.b;
		v->igmp = sv_get(entry, "igmp");
		CHK(sv_isnil(st) || (sv_is(st, SV_BOOL) && cpu_false), "stp applies only to hardware-only VLANs");
		if (sv_truthy(st) && !STP_CAPS_trap_to_cpu) v->stp_note = "stp-participation-unsupported:asic-trap-not-delivered";
		CHK(sv_isnil(cc) || sv_istable(cc), "control_to_cpu must be a set");
		v->ctrl_req = sv_isnil(cc) ? NULL : cc;
		/* hardware VLAN with snooping and IGMPv3/MLDv2 but no control_to_cpu igmp: compile as igmp */
		sv *ig = v->igmp;
		if (cpu_false && ig && sv_truthy(sv_get(ig, "snooping")) && !(v->ctrl_req && sv_truthy(sv_get(v->ctrl_req, "igmp")))) {
			if (sv_n(sv_get(ig, "igmp_version"), -1) == 3 && sv_n(sv_get(ig, "mld_version"), -1) == 2) {
				sv *r = v->ctrl_req ? sv_copy(v->ctrl_req) : sv_obj();
				sv_set(r, "igmp", sv_bool(1));
				v->ctrl_req = r;
				v->ctrl_auto = "igmp";
			} else v->igmp_note = "asic-snoop-needs-igmpv3-mldv2";
		}
		/* native VLAN of LACP LAG members: compile as lacp */
		if (sv_has(lacp_vids, NUMTXT(v->vid)) && !(v->ctrl_req && sv_truthy(sv_get(v->ctrl_req, "lacp")))) {
			sv *r = v->ctrl_req ? sv_copy(v->ctrl_req) : sv_obj();
			sv_set(r, "lacp", sv_bool(1));
			v->ctrl_req = r;
			v->ctrl_auto = "lacp";
		}
		vids[v->vid] = v;
		static const char *kinds[] = { "untagged", "tagged" };
		for (int k = 0; k < 2; k++) {
			sv *ml = sv_get(entry, kinds[k]);
			ml = array(sv_isnil(ml) ? sv_arr() : ml, BD->nasic);
			for (int j = 0; j < sv_len(ml); j++) {
				const char *name = sv_s(sv_at(ml, j));
				int p = asic_of(name);
				CHK(p && !disabled[p] && !v->members[p], "invalid/duplicate VLAN member");
				l2port *port = &ports[p];
				int tag = k == 1 ? 2 : 1;
				v->members[p] = tag;
				port_add_vid(port, v->vid, tag);
				if (tag == 1) {
					CHK(!port->pvid, "multiple native VLANs on %s", name);
					port->pvid = v->vid;
				} else port->tagged = 1;
				v->devices[p] = tag == 1 ? name : ar_printf("%s.%d", name, v->vid);
			}
		}
		sv *gl = sv_get(entry, "guarded");
		for (int j = 0; j < sv_len(gl); j++) { int p = asic_of(sv_s(sv_at(gl, j))); if (p && v->members[p]) v->guarded[p] = 1; }
		int any = 0;
		for (int p = 1; p <= NA; p++) if (v->members[p]) any = 1;
		CHK(any, "VLAN has no ASIC member");
	}
	CHK(nv > 0, "empty VLAN configuration");
	/* control frames to CPU: admit in configuration order */
	P->vlans = vlans; P->nvlans = nv;
	ctrl_admit(P, config);
	for (int i = 0; i < nv; i++) if (vlans[i].ctrl && vlans[i].ctrl_stp) vlans[i].stp_note = NULL;
	for (int p = 1; p <= NA; p++) {
		if (lagof[p] < 0) continue;
		CHK(ports[p].nv > 0, "LAG member %s is in no VLAN", ports[p].name);
		for (int k = 0; k < ports[p].nv; k++) {
			int vid = ports[p].vid[k];
			CHK(!vids[vid]->cpu, "LAG member %s carries CPU VLAN %d (use a Linux bond)", ports[p].name, vid);
		}
		for (int q = 1; q <= NA; q++) {
			if (lagof[q] != lagof[p]) continue;
			for (int k = 0; k < ports[p].nv; k++) {
				int vid = ports[p].vid[k];
				CHK(ports[q].tag[vid] == ports[p].tag[vid], "LAG %d members %s/%s differ in VLAN %d", lagof[p], ports[p].name, ports[q].name, vid);
			}
		}
	}
	/* sorted by VID (VIDs are unique) */
	{
		l2vlan **order = ar_alloc(sizeof(l2vlan *) * (size_t)nv);
		for (int i = 0; i < nv; i++) order[i] = &vlans[i];
		ptr_sort((void **)order, nv, vlan_vid_cmp, NULL);
		l2vlan *sorted = ar_alloc(sizeof(l2vlan) * (size_t)(nv + 1));
		for (int i = 0; i < nv; i++) sorted[i] = *order[i];
		vlans = P->vlans = sorted;
		for (int i = 0; i < nv; i++) vids[vlans[i].vid] = &vlans[i];
	}
	for (int p = 1; p <= NA; p++) {
		l2port *port = &ports[p];
		CHK(disabled[p] || port->nv > 0, "port must be assigned or explicitly disabled: %s", port->name);
		if (port->pvid && !vids[port->pvid]->guarded[p]) {
			sv *sub = sv_get(fdev, ar_printf("%s.%d", port->name, port->pvid));
			CHK(!sub || !sv_truthy(sv_get(sub, "owned")), "native/tagged VID ambiguity on %s", port->name);
		}
	}
	for (int i = 0; i < nv; i++) {
		l2vlan *v = &vlans[i];
		if (v->cpu) continue;
		CHK(!sv_getb(facts, "kernel_bridges_unknown"), "hardware-only VLAN %d: kernel bridge membership unknown", v->vid);
		int n = 0;
		for (int p = 1; p <= NA; p++) {
			const char *dev = v->devices[p];
			if (!dev) continue;
			n++;
			sv *d = sv_get(fdev, dev);
			CHK(!d || v->guarded[p] || (v->ctrl && v->ctrl_stp) || (!sv_getb(d, "owned") && sv_isnil(sv_get(d, "bridge")) && sv_isnil(sv_get(d, "kernel_bridge")) && sv_isnil(sv_get(d, "bond"))),
			    "hardware-only VLAN %d: %s is configured in Linux", v->vid, dev);
		}
		if (v->ctrl && v->ctrl_stp) ctrl_stp_bridge(v, facts, sv_get(config, "stp"), lagof);
		CHK(n >= 2, "hardware-only VLAN %d needs at least two ASIC members", v->vid);
		CHK(l2_logical_members(v->members, lagof) >= 2, "hardware-only VLAN %d needs at least two logical members (a trunk counts once)", v->vid);
	}
	sv *force = sv_get(config, "force_cpu");
	if (sv_isnil(force)) force = sv_obj();
	CHK(sv_istable(force), "force_cpu must be a table");
	sv *hm = sv_get(facts, "hwdom_module");
	double mirror_dest = sv_n(sv_get(config, "mirror_dest"), -1);
	for (int i = 0; i < nv; i++) {
		l2vlan *v = &vlans[i];
		if (!v->cpu) continue;
		int want = v->cpu_hardware >= 0 ? v->cpu_hardware : sv_getb(config, "cpu_hardware");
		if (!want) add_reason(v, "cpu-peer-forwarding-disabled");
		else if (val_is(hm, "disabled")) add_reason(v, "hwdom-marking-disabled");
		else if (!(sv_is(hm, SV_BOOL) && hm->u.b)) add_reason(v, "hwdom-module-missing");
		sv *forced = sv_geti(force, v->vid);
		if (sv_truthy(forced)) add_reason(v, sv_s(forced) ? sv_s(forced) : "service-forced-cpu");
		if (mirror_dest >= 1 && mirror_dest <= NA && v->members[(int)mirror_dest]) add_reason(v, "mirror-destination-member");
		const char *bridge = NULL;
		int count = 0;
		for (int p = 1; p <= NA; p++) {
			const char *dev = v->devices[p];
			if (!dev) continue;
			count++;
			sv *d = sv_get(fdev, dev);
			if (!d && v->members[p] == 2 && bond_vlan_dev(fdev, ports[p].name, v->vid)) d = sv_get(fdev, dev = ports[p].name);
			const char *db = sv_gets(d, "bridge");
			/* a bridge port is judged by its own facts below (brport_ok), not by who put it there */
			if (!d || !db || (!sv_has(d, "brport_ok") && !sv_getb(d, "owned")))
				add_reason(v, (d && sv_truthy(sv_get(d, "bond"))) ? ar_printf("linux-bond-member:%s@%s", dev, sv_gets(d, "bond")) : ar_printf("unbridged-or-unowned:%s", dev));
			else if (bridge && strcmp(bridge, db)) add_reason(v, "different-linux-bridges");
			else bridge = db;
		}
		if (count < 2) add_reason(v, "single-asic-member");
		v->bridge = bridge;
		sv *b = bridge ? sv_get(fbr, bridge) : NULL;
		if (!b) add_reason(v, "bridge-state-unknown");
		else {
			sv *bs = sv_get(b, "stp");
			if (!(sv_is(bs, SV_BOOL) && !bs->u.b)) {
				const char *d[NA + 1]; int nd = 0;
				for (int p = 1; p <= NA; p++) if (v->devices[p]) d[nd++] = v->devices[p];
				const char *why = stp_admit(sv_get(config, "stp"), b, d, nd);
				if (why) add_reason(v, why);
				else if (want) v->stp = b;
			}
			sv *vf = sv_get(b, "vlan_filtering");
			if (!(sv_is(vf, SV_BOOL) && !vf->u.b)) add_reason(v, "bridge-vlan-filtering-or-unknown");
			if (sv_truthy(sv_get(b, "kernel_vlans_unknown"))) add_reason(v, "kernel-bridge-vlans-unknown");
			sv *ms = sv_get(b, "multicast_snooping");
			if (sv_isnil(ms) || (!(sv_is(ms, SV_BOOL) && !ms->u.b) && !(v->igmp && sv_truthy(sv_get(v->igmp, "snooping"))))) add_reason(v, "multicast-snooping-or-unknown");
			if (!sv_getb(b, "ports_safe")) add_reason(v, "bridge-port-policy-or-unknown");
			const char *nf = ip_filter_reason(sv_get(b, "ip_filter"));
			if (nf) add_reason(v, nf);
		}
		if (sv_truthy(sv_get(facts, "host_filtering"))) {
			const char *why = sv_gets(facts, "host_filtering_reason");
			add_reason(v, why ? ar_printf("host-bridge-firewall:%s", why) : "host-bridge-firewall");
		}
		for (int p = 1; p <= NA; p++) {
			if (v->members[p] != 1) continue;
			for (int k = 0; k < ports[p].nv; k++) {
				int vid = ports[p].vid[k];
				l2vlan *x = vids[vid];
				if (vid != v->vid && x->cpu) {
					sv *sub = sv_get(fdev, ar_printf("%s.%d", ports[p].name, vid));
					if (!sub) sub = bond_vlan_dev(fdev, ports[p].name, vid);
					if (!sub || !sv_getb(sub, "owned")) add_reason(v, ar_printf("linux-vlan-subif-missing:%s.%d", ports[p].name, vid));
				}
			}
		}
	}
	/* A member whose own bridge port policy fails, or whose frames an IP rule matches by port (physdev),
	 * stays a member on the CPU only, like an STP-blocked one below; the other members keep the
	 * hardware path while at least two are left. */
	unsigned char *cut = ar_alloc((size_t)nv + 1);
	for (int i = 0; i < nv; i++) {
		l2vlan *v = &vlans[i];
		cut[i] = 0;
		for (int p = 1; p <= NA; p++) v->active[p] = v->members[p] != 0;
		if (!(v->cpu && v->hardware)) continue;
		int policy = 0, ipf = 0;
		for (int p = 1; p <= NA; p++) {
			sv *d = v->devices[p] ? sv_get(fdev, v->devices[p]) : NULL, *ok = sv_get(d, "brport_ok");
			const char *where = sv_gets(d, "ip_port_filter");
			if (sv_is(ok, SV_BOOL) && !ok->u.b) { v->active[p] = 0; cut[i] = policy = 1; }
			else if (where) { v->active[p] = 0; cut[i] = ipf = 1; v->cut_why[p] = ar_printf("host-ip-firewall:%s", where); }
		}
		if (cut[i] && l2_logical_members(v->active, lagof) < 2) {
			if (policy) add_reason(v, "bridge-port-policy-or-unknown");
			if (ipf) add_reason(v, "host-ip-firewall:port");
		}
	}
	/* members Linux does not forward in an STP-synced VLAN go to the CPU only in the chip */
	for (int i = 0; i < nv; i++) {
		l2vlan *v = &vlans[i];
		if (!v->stp) continue;
		for (int j = 0; j < nv; j++) {
			l2vlan *w = &vlans[j];
			if (w->cpu || w == v) continue;
			for (int p = 1; p <= NA; p++) if (v->members[p]) for (int q = 1; q <= NA; q++) if (v->members[q]) {
				if (p != q && w->members[p] && w->members[q]) clash = (l2_peer_clash){ w->vid, v->vid, ports[p].name, ports[q].name };
				CHK(p == q || !(w->members[p] && w->members[q]), "hardware-only VLAN %d shares port pair %s/%s with STP VLAN %d: an STP block could not be enforced per VLAN",
				    w->vid, ports[p].name, ports[q].name, v->vid);
			}
		}
		if (v->hardware) {
			sv *sp = sv_get(v->stp, "stp_ports");
			for (int p = 1; p <= NA; p++) if (v->devices[p] && sv_n(sv_get(sp, v->devices[p]), -1) != 3) v->active[p] = 0;
			if (!v->cpu) {
				if (sv_truthy(sv_geti(force, v->vid))) { for (int p = 1; p <= NA; p++) v->active[p] = 0; v->stp_failsafe = 1; }
			} else if (l2_logical_members(v->active, lagof) < 2) add_reason(v, "stp-fewer-than-two-forwarding");
		}
	}
	/* port mapping is global across VLANs: a hardware peer pair cannot also be in a CPU-only VLAN;
	 * fallback propagates to a fixed point */
	int changed = 1;
	while (changed) {
		changed = 0;
		static unsigned char blocked[NA + 1][NA + 1];   /* 0 / 1 software / 2 stp / 3 port policy (cpu-only member) */
		static int blocker[NA + 1][NA + 1];             /* VID of the VLAN that blocks the pair */
		memset(blocked, 0, sizeof blocked);
		for (int i = 0; i < nv; i++) {
			l2vlan *v = &vlans[i];
			if (!v->hardware) {
				for (int p = 1; p <= NA; p++) if (v->members[p]) for (int q = 1; q <= NA; q++) if (v->members[q] && p != q) { blocked[p][q] = 1; blocker[p][q] = v->vid; }
			} else if (v->stp || cut[i]) {
				for (int p = 1; p <= NA; p++) if (v->members[p] && !v->active[p])
					for (int q = 1; q <= NA; q++) if (v->members[q] && p != q) {
						if (!blocked[p][q]) { blocked[p][q] = v->stp ? 2 : 3; blocker[p][q] = v->vid; }
						if (!blocked[q][p]) { blocked[q][p] = v->stp ? 2 : 3; blocker[q][p] = v->vid; }
					}
			}
		}
		for (int i = 0; i < nv; i++) {
			l2vlan *v = &vlans[i];
			if (!v->hardware) continue;
			for (int p = 1; p <= NA; p++) {
				if (!v->active[p]) continue;
				for (int q = 1; q <= NA; q++) {
					if (!v->active[q]) continue;
					if (blocked[p][q]) {
						if (!v->cpu) clash = (l2_peer_clash){ v->vid, blocker[p][q], ports[p].name, ports[q].name };
						CHK(v->cpu, "hardware-only VLAN %d shares a port pair with a CPU-only VLAN", v->vid);
						add_reason(v, blocked[p][q] == 2 ? "shared-peer-stp-blocked" : blocked[p][q] == 3 ? "shared-peer-cpu-only" : "shared-peer-software-fallback");
						changed = 1;
						break;
					}
				}
				if (!v->hardware) break;
			}
		}
	}

	sbuf out = { 0 };
	sb_puts(&out, "XGS_ASIC_PLAN_2");
	double cpu = 0;
	double stus[64][2]; int nstu = 0;
	sv *guards = sv_arr();
	for (int p = 1; p <= NA; p++) {
		l2port *port = &ports[p];
		port->map = 0;
		port->state = disabled[p] ? 0 : 3;
		if (port->state == 3) {
			port->needs_cpu = 0;
			for (int k = 0; k < port->nv; k++) if (vids[port->vid[k]]->cpu) port->needs_cpu = 1;
			if (port->needs_cpu) { cpu += pow2(p); port->map = 1; }
			else {
				for (int k = 0; k < port->nv; k++) if (vids[port->vid[k]]->ctrl) port->ctrl_cpu = 1;
				if (port->ctrl_cpu) { cpu += pow2(p); port->map = 1; }
			}
			int peers[NA + 1] = { 0 };
			for (int k = 0; k < port->nv; k++) {
				l2vlan *v = vids[port->vid[k]];
				if (v->hardware && v->active[p])
					for (int q = 1; q <= NA; q++)
						if (v->active[q] && q != p && !(protect[p] && protect[q]) && !(lagof[p] >= 0 && lagof[p] == lagof[q])) peers[q] = 1;
			}
			for (int q = 1; q <= NA; q++) if (peers[q]) port->map += pow2(q);
		}
		port->learning = port->map > 1 ? 1 : 0;
		/* a non-VLAN-filtering bridge forwards any tag, an 802.1ad bridge takes 0x8100 frames as untagged;
		 * secure 802.1Q mode would drop unknown VIDs */
		port->dot1q = 1;
		if (port->state == 3 && port->pvid && vids[port->pvid]->cpu && lagof[p] < 0) {
			const char *br = sv_gets(sv_get(fdev, port->name), "bridge");
			sv *b = br ? sv_get(fbr, br) : NULL, *vf = sv_get(b, "vlan_filtering");
			int ad = sv_getb(b, "vlan_8021ad");
			if (port->nv == 1 && !port->tagged) { if (ad || (sv_is(vf, SV_BOOL) && !vf->u.b)) port->dot1q = 0; }
			/* 802.1Q sub-interfaces keep their VIDs, other C-VIDs go to the CPU by the port map. Fallback does
			 * not drop member violations and learns them in the VLAN's FID: only for a port that reaches
			 * nothing but the CPU, which does not learn. */
			else if (ad && port->map == 1) port->dot1q = 2;
		}
	}
	sb_printf(&out, "\nCPU %s", NUMTXT(cpu));
	double pmask = 0;
	for (int p = 1; p <= NA; p++) if (protect[p]) pmask += pow2(p);
	sb_printf(&out, "\nPROTECT %s", NUMTXT(pmask));
	int any_ctrl = 0;
	for (int i = 0; i < nv; i++) if (vlans[i].ctrl) any_ctrl = 1;
	if (any_ctrl) sb_puts(&out, "\nCPUFLOOD 0");
	P->lags = sv_obj();
	for (int id = 0; id < 16; id++) if (lag_used[id]) { sb_printf(&out, "\nLAG %d %s", id, NUMTXT(lags[id])); sv_seti(P->lags, id, sv_num(lags[id])); }
	for (int p = 1; p <= NA; p++) {
		l2port *port = &ports[p];
		sb_printf(&out, "\nPORT %d %d %s %d %d %d %d %d", p, port->state, NUMTXT(port->map), port->pvid ? port->pvid : 4094, port->dot1q, port->learning, port->pvid ? 0 : 1, port->tagged || !port->dot1q ? 0 : 1);
	}
	for (int i = 0; i < nv; i++) {
		l2vlan *v = &vlans[i];
		double d1, d2, s1, s2;
		pack(v->members, (v->cpu || v->ctrl) ? 2 : 3, 0, &d1, &d2);
		pack(v->members, 3, 3, &s1, &s2);
		int sid = 0;
		for (int k = 0; k < nstu; k++) if (stus[k][0] == s1 && stus[k][1] == s2) sid = k + 1;
		if (!sid) {
			CHK(nstu < 63, "more than 63 distinct STU membership patterns");
			stus[nstu][0] = s1; stus[nstu][1] = s2;
			sid = ++nstu;
		}
		sb_printf(&out, "\nVLAN %d %d %d %s %s", v->vid, v->vid, sid, NUMTXT(d1), NUMTXT(d2));
		sb_printf(&out, "\nFORWARD %d %d", v->vid, !v->cpu ? 2 : v->hardware ? 1 : 0);
		if (v->ctrl) sb_printf(&out, "\nCTRL %d %d", v->vid, v->ctrl_mask);
		if (v->ctrl && v->ctrl_stp) {
			double sm = 0;
			for (int p = 1; p <= NA; p++) if (v->members[p] && !v->active[p]) sm += pow2(p);
			if (sm > 0) sb_printf(&out, "\nSTP %d %s", v->vid, NUMTXT(sm));
		}
		if (v->hardware && v->cpu) {
			double sm = 0;
			for (int p = 1; p <= NA; p++) if (v->members[p] && !v->active[p]) sm += pow2(p);
			if (sm > 0) sb_printf(&out, "\nSTP %d %s", v->vid, NUMTXT(sm));
			for (int p = 1; p <= NA; p++) if (v->active[p])
				for (int q = 1; q <= NA; q++) if (v->active[q] && p != q && !(protect[p] && protect[q])) {
					sv *g = sv_obj();
					sv_set(g, "source", sv_str(v->devices[p]));
					sv_set(g, "destination", sv_str(v->devices[q]));
					sv_set(g, "bridge", v->bridge ? sv_str(v->bridge) : NULL);
					sv_set(g, "vid", sv_num(v->vid));
					sv_push(guards, g);
				}
		}
	}
	sv *hwdom = sv_arr();
	for (int i = 0; i < nv; i++) {
		l2vlan *v = &vlans[i];
		if (!(v->hardware && v->cpu)) continue;
		const char *d[NA + 1]; int n = 0;
		for (int p = 1; p <= NA; p++) if (v->active[p]) d[n++] = v->devices[p];
		sort_strings(d, n);
		sv *devs = sv_arr();
		for (int k = 0; k < n; k++) sv_push(devs, sv_str(d[k]));
		sv *h = sv_obj();
		sv_set(h, "vid", sv_num(v->vid)); sv_set(h, "bridge", v->bridge ? sv_str(v->bridge) : NULL); sv_set(h, "devices", devs);
		sv_push(hwdom, h);
	}
	for (int k = 0; k < nstu; k++) sb_printf(&out, "\nSTU %d %s %s", k + 1, NUMTXT(stus[k][0]), NUMTXT(stus[k][1]));
	sb_puts(&out, "\nEND\n");
	sv *isolated = sv_arr();
	for (int p = 1; p <= NA; p++) if (ports[p].state == 3 && !ports[p].needs_cpu) sv_push(isolated, sv_str(ports[p].name));
	int npl; const char **plk = sv_sorted_keys(protected_, &npl);
	sv *plist = sv_arr();
	for (int i = 0; i < npl; i++) sv_push(plist, sv_str(plk[i]));
	sv *stp = sv_obj(), *watch = stp_watch(P), *guard = sv_arr();
	sv_set(stp, "watch", watch); sv_set(stp, "guard", guard);
	for (int i = 0; i < sv_len(watch); i++) sv_push(guard, sv_copy(sv_get(sv_at(watch, i), "vid")));
	for (int i = 0; i < nv; i++) {
		l2vlan *v = &vlans[i];
		if (!(v->ctrl && v->ctrl_stp)) continue;
		sv *devs = sv_arr();
		for (int p = 1; p <= NA; p++) if (v->active[p]) sv_push(devs, sv_str(v->devices[p]));
		sv *h = sv_obj();
		sv_set(h, "vid", sv_num(v->vid)); sv_set(h, "bridge", v->bridge ? sv_str(v->bridge) : NULL); sv_set(h, "devices", devs);
		sv_push(sv_ensure_arr(stp, "hwonly"), h);
	}
	P->text = sb_done(&out);
	P->guards = guards;
	P->isolated = isolated;
	P->protected_ = plist;
	P->hwdom = hwdom;
	P->stp = stp;
	P->ctrl = ctrl_summary(P);
	for (int i = 0; i < nv; i++) vlans[i].reason_set = NULL;
	return P;
}

static int member_port_cmp(sv *a, sv *b, void *ud) { (void)ud; return strcmp(sv_gets(a, "port"), sv_gets(b, "port")); }
sv *l2_report(l2plan *p)
{
	sv *out = sv_arr();
	for (int i = 0; i < p->nvlans; i++) {
		l2vlan *v = &p->vlans[i];
		sv *members = sv_arr();
		for (int q = 1; q <= NA; q++) {
			if (!v->members[q]) continue;
			sv *m = sv_obj();
			sv_set(m, "port", sv_str(p->ports[q].name));
			sv_set(m, "tagged", sv_bool(v->members[q] == 2));
			sv_set(m, "device", sv_str(v->devices[q]));
			if (v->stp) {
				sv_set(m, "hardware", sv_bool(v->hardware && v->active[q]));
				sv *st = sv_get(sv_get(v->stp, "stp_ports"), v->devices[q]);
				const char *nm = sv_isint(st) ? stp_state_name((int)st->u.n) : NULL;
				sv_set(m, "stp_state", nm ? sv_str(nm) : NULL);
			} else if (v->hardware && v->cpu && !v->active[q]) {
				sv_set(m, "hardware", sv_bool(0));
				sv_set(m, "cpu_only", v->cut_why[q] ? sv_str(v->cut_why[q]) : sv_strf("bridge-port-policy:%s", v->devices[q]));
			}
			sv_push(members, m);
		}
		sv_sort(members, member_port_cmp, NULL);
		sv *r = sv_obj();
		sv_set(r, "vid", sv_num(v->vid));
		sv_set(r, "cpu", sv_bool(v->cpu));
		sv_set(r, "bridge", v->bridge ? sv_str(v->bridge) : NULL);
		sv_set(r, "path", sv_str(!v->cpu ? "asic-hardware-only" : v->hardware ? "asic-hardware+cpu" : "cpu"));
		sv_set(r, "reasons", sv_copy(v->reasons));
		sv_set(r, "members", members);
		if (v->stp) { const char *m = sv_gets(v->stp, "stp_mode"); sv_set(r, "stp", m ? sv_str(m) : sv_bool(1)); }
		sv_set(r, "stp_note", v->stp_note ? sv_str(v->stp_note) : NULL);
		sv_set(r, "control_to_cpu", ctrl_report(v));
		if (v->stp_failsafe) sv_set(r, "stp_failsafe", sv_bool(1));
		sv_push(out, r);
	}
	return out;
}

sv *l2_plan_sv(l2plan *p)
{
	sv *o = sv_obj();
	sv_set(o, "text", sv_str(p->text));
	sv_set(o, "guards", p->guards);
	sv_set(o, "isolated", p->isolated);
	sv_set(o, "protected", p->protected_);
	sv_set(o, "hwdom", p->hwdom);
	sv_set(o, "lags", p->lags);
	sv_set(o, "stp", p->stp);
	sv_set(o, "ctrl", p->ctrl);
	return o;
}
