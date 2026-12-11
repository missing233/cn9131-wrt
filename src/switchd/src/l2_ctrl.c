/* Control frames to CPU, compile chain part. The x86 guard belongs to the chip transaction layer. */
#include "l2.h"
#include <stdlib.h>

int CTRL_CAPS_hwonly_flood_block = 1;
#define CHK(ok, ...) CHECKF(ok, "native L2 control-to-CPU: " __VA_ARGS__)
#define CHK2(ok, ...) CHECKF(ok, "native L2: " __VA_ARGS__)
static const char *ORDER[] = { "lacp", "igmp", "stp" };
static int kind_bit(const char *k) { return streq(k, "lacp") ? 1 : streq(k, "igmp") ? 2 : streq(k, "stp") ? 4 : 0; }
#define LACP_MAC "01:80:c2:00:00:02"
#define BCAST "ff:ff:ff:ff:ff:ff"
static const char *IGMP_COPY[] = { "01:00:5e:00:00:01", "01:00:5e:00:00:02", "33:33:00:00:00:01", "33:33:00:00:00:02" };
static const char *IGMP_CAPTURE[] = { "01:00:5e:00:00:16", "33:33:00:00:00:16" };

void ctrl_allow(sv *t, int l2) { sv_set(t, l2 ? "control_to_cpu_unverified" : "control_to_cpu", sv_bool(1)); }
int ctrl_read_l2(sv *s)
{
	sv *v = sv_get(s, "control_to_cpu_unverified");
	CHK(sv_isnil(v) || is01(v), "control_to_cpu_unverified must be 0 or 1");
	return val_is(v, "1");
}
sv *ctrl_read_vlan(sv *s)
{
	sv *raw = sv_get(s, "control_to_cpu");
	if (sv_isnil(raw)) return NULL;
	sv *set = sv_obj();
	int n = 0;
	sv *l = uci_list(raw, "native L2 UCI: ");
	for (int i = 0; i < sv_len(l); i++) {
		const char *k = sv_s(sv_at(l, i));
		CHK(kind_bit(k), "control_to_cpu entries must be lacp, igmp or stp: %s", k);
		CHK(!sv_has(set, k), "duplicate control_to_cpu %s", k);
		sv_set(set, k, sv_bool(1));
		n++;
	}
	return n ? set : NULL;
}
void ctrl_finish(sv *out)
{
	sv *vlans = sv_get(sv_get(out, "config"), "vlans");
	for (int i = 0; i < sv_len(vlans); i++) {
		sv *v = sv_at(vlans, i);
		sv *c = sv_get(v, "control_to_cpu");
		if (!sv_truthy(c)) continue;
		const char *vid = NUMTXT(sv_n(sv_get(v, "vid"), 0));
		sv *cpu = sv_get(v, "cpu");
		if (!(sv_is(cpu, SV_BOOL) && !cpu->u.b)) {
			CHK(!sv_truthy(sv_get(c, "igmp")), "VLAN %s: control_to_cpu igmp is for hardware-only VLANs (cpu=0); CPU VLANs snoop in the Linux bridge", vid);
			CHK(!sv_truthy(sv_get(c, "stp")), "VLAN %s: control_to_cpu stp is for hardware-only VLANs (cpu=0); CPU domains use the netifd bridge option stp", vid);
		} else {
			CHK(!sv_truthy(sv_get(c, "lacp")), "VLAN %s: control_to_cpu lacp needs a CPU VLAN (hardware-only trunks are static; x86 never sends LACPDUs into a hardware-only domain)", vid);
			if (sv_truthy(sv_get(c, "igmp"))) {
				sv *ig = sv_get(v, "igmp");
				CHK(sv_truthy(sv_get(ig, "snooping")), "VLAN %s: control_to_cpu igmp requires igmp_snooping 1", vid);
				CHK(sv_n(sv_get(ig, "igmp_version"), -1) == 3 && sv_n(sv_get(ig, "mld_version"), -1) == 2,
				    "VLAN %s: control_to_cpu igmp requires igmp_version 3 and mld_version 2 (IGMPv2/MLDv1 reports go to the group MAC, which the chip cannot send to the CPU without the group traffic)", vid);
			}
			if (sv_truthy(sv_get(c, "stp"))) {
				sv *st = sv_get(v, "stp");
				CHK(sv_is(st, SV_BOOL) && st->u.b, "VLAN %s: control_to_cpu stp requires asic_vlan stp 1 (spanning-tree participation)", vid);
				/* a bpdu_filter member stays in: BPDUs are dropped both ways there, so the bridge treats it as a port without a peer */
				CHK(sv_len(sv_get(v, "tagged")) == 0, "VLAN %s: control_to_cpu stp needs untagged members only (BPDUs are untagged)", vid);
			}
		}
	}
}

void ctrl_admit(l2plan *p, sv *config)
{
	long cpu_vids[MAXVID]; int nc = 0;
	for (int i = 0; i < p->nvlans; i++) if (p->vlans[i].cpu) cpu_vids[nc++] = p->vlans[i].vid;
	sort_ints(cpu_vids, nc);
	sbuf cv = { 0 };
	for (int i = 0; i < nc; i++) sb_printf(&cv, i ? ",%ld" : "%ld", cpu_vids[i]);
	for (int i = 0; i < p->nvlans; i++) {
		l2vlan *v = &p->vlans[i];
		sv *c = v->ctrl_req;
		if (!c) continue;
		int nk; const char **ks = sv_sorted_keys(c, &nk);
		for (int k = 0; k < nk; k++) CHK2(kind_bit(ks[k]), "unknown control_to_cpu kind %s", ks[k]);
		int lacp = sv_truthy(sv_get(c, "lacp")), igmp = sv_truthy(sv_get(c, "igmp")), stp = sv_truthy(sv_get(c, "stp"));
		if (v->cpu) {
			CHK2(!igmp && !stp, "VLAN %d: control_to_cpu igmp/stp only on hardware-only VLANs", v->vid);
			if (lacp) v->ctrl_cpu_lacp = 1;
		} else {
			CHK2(!lacp, "VLAN %d: control_to_cpu lacp only on CPU VLANs", v->vid);
			int mask = 0;
			for (int k = 0; k < nk; k++) mask += kind_bit(ks[k]);
			if (!(CTRL_CAPS_hwonly_flood_block || sv_getb(config, "control_to_cpu_unverified"))) v->ctrl_note = "control-to-cpu-unverified:cpu-flood-block";
			else if (nc > 0) v->ctrl_note = ar_printf("control-to-cpu-needs-cpu-flood-off:cpu-vlan-%s", sb_done(&cv));
			else { v->ctrl = 1; v->ctrl_mask = mask; v->ctrl_igmp = sv_getb(c, "igmp"); v->ctrl_stp = sv_getb(c, "stp"); }
		}
	}
}

void ctrl_stp_bridge(l2vlan *v, sv *facts, sv *stp_cfg, const int *lagof)
{
	sv *devset = sv_obj();
	const char *bridge = NULL;
	sv *devs = sv_get(facts, "devices");
	const char *list[NA + 1]; int nl = 0;
	for (int p = 1; p <= NA; p++) {
		const char *dev = v->devices[p];
		if (!dev) continue;
		list[nl++] = dev;
		CHK2(v->members[p] == 1, "hardware-only VLAN %d (stp participation): %s must be an untagged member", v->vid, dev);
		CHK2(lagof[p] < 0, "hardware-only VLAN %d (stp participation): trunk member %s (Linux STP would block one trunk member)", v->vid, dev);
		sv *d = sv_get(devs, dev);
		const char *kb = sv_gets(d, "kernel_bridge"), *db = sv_gets(d, "bridge");
		CHK2(d && sv_getb(d, "owned") && db && (sv_isnil(sv_get(d, "kernel_bridge")) || streq(kb, db)) && sv_isnil(sv_get(d, "bond")),
		     "hardware-only VLAN %d (stp participation): %s must be a netifd-owned port of the Linux STP control bridge", v->vid, dev);
		CHK2(!bridge || streq(bridge, db), "hardware-only VLAN %d (stp participation): members are in different Linux bridges", v->vid);
		bridge = db;
		sv_set(devset, dev, sv_bool(1));
	}
	int nd; const char **dk = sv_sorted_keys(devs, &nd);
	for (int i = 0; i < nd; i++) {
		sv *d = sv_get(devs, dk[i]);
		if (streq(sv_gets(d, "bridge"), bridge) || streq(sv_gets(d, "kernel_bridge"), bridge))
			CHK2(sv_has(devset, dk[i]), "hardware-only VLAN %d (stp participation): control bridge %s also has port %s (it may only hold this VLAN's members)", v->vid, bridge, dk[i]);
	}
	sv *b = sv_get(sv_get(facts, "bridges"), bridge);
	CHK2(b, "hardware-only VLAN %d (stp participation): bridge %s state unknown", v->vid, bridge);
	sv *cfg = sv_obj();
	sv_set(cfg, "hardware", sv_bool(1));
	sv_set(cfg, "userspace", sv_bool(stp_cfg && sv_getb(stp_cfg, "userspace")));
	const char *why = stp_admit(cfg, b, list, nl);
	CHK2(!why, "hardware-only VLAN %d (stp participation): control bridge %s: %s", v->vid, bridge, why);
	v->stp = b;
	v->bridge = bridge;
}

sv *ctrl_summary(l2plan *p)
{
	sv *out = sv_obj(), *vl = sv_arr(), *guard = sv_obj(), *bridges = sv_obj(), *lacp = sv_arr();
	sv_set(out, "vlans", vl); sv_set(out, "guard", guard); sv_set(out, "bridges", bridges);
	sv_set(out, "cpuflood", sv_bool(0)); sv_set(out, "lacp_vids", lacp);
	int any = 0;
	for (int i = 0; i < p->nvlans; i++) {
		l2vlan *v = &p->vlans[i];
		if (v->ctrl) {
			any = 1;
			sv_set(out, "cpuflood", sv_bool(1));
			double mask = 0;
			const char *d[NA + 1]; int n = 0;
			for (int q = 1; q <= NA; q++) if (v->members[q]) { mask += pow2(q); d[n++] = v->devices[q]; }
			sort_strings(d, n);
			sv *devs = sv_arr();
			for (int k = 0; k < n; k++) sv_push(devs, sv_str(d[k]));
			sv *kinds = sv_arr();
			int has[3] = { v->ctrl_mask & 1, v->ctrl_igmp, v->ctrl_stp };
			/* v.ctrl[k]: lacp is never on a hardware-only VLAN (admit refused it); igmp/stp are booleans */
			has[0] = 0;
			for (int k = 0; k < 3; k++) if (has[k]) sv_push(kinds, sv_str(ORDER[k]));
			sv *e = sv_obj();
			sv_set(e, "vid", sv_num(v->vid)); sv_set(e, "mask", sv_num(v->ctrl_mask)); sv_set(e, "kinds", kinds);
			sv_set(e, "members", sv_num(mask)); sv_set(e, "devices", devs);
			sv_set(e, "bridge", v->ctrl_stp && v->bridge ? sv_str(v->bridge) : NULL);
			sv_push(vl, e);
			for (int q = 1; q <= NA; q++) if (v->members[q]) {
				const char *nm = p->ports[q].name;
				sv_set(guard, nm, sv_str((v->ctrl_stp || val_is(sv_get(guard, nm), "ctrl-stp")) ? "ctrl-stp" : "ctrl"));
			}
			if (v->ctrl_stp && v->bridge) sv_set(bridges, v->bridge, sv_num(v->vid));
		} else if (v->ctrl_cpu_lacp) { any = 1; sv_push(lacp, sv_num(v->vid)); }
		else if (v->ctrl_note) any = 1;
	}
	/* vlans are in ascending VID order (p->vlans is sorted); lacp_vids too */
	return any ? out : NULL;
}

sv *ctrl_report(l2vlan *v)
{
	sv *req = v->ctrl_req;
	if (!req) return NULL;
	sv *kinds = sv_arr();
	for (int k = 0; k < 3; k++) if (sv_truthy(sv_get(req, ORDER[k]))) sv_push(kinds, sv_str(ORDER[k]));
	sv *r = sv_obj();
	sv_set(r, "kinds", kinds);
	if (v->ctrl || v->ctrl_cpu_lacp) {
		sv_set(r, "state", sv_str("forward-to-cpu"));
		if (v->ctrl) sv_set(r, "cpu_member", sv_bool(1));
	} else {
		sv_set(r, "state", sv_str("not-applied"));
		sv_set(r, "reason", v->ctrl_note ? sv_str(v->ctrl_note) : NULL);
	}
	if (v->ctrl_auto) sv_set(r, "auto", sv_str(v->ctrl_auto));
	return r;
}

static sv *atu(int vid, const char *mac, double mask, const char *reason)
{
	sv *e = sv_obj();
	sv_set(e, "vid", sv_num(vid)); sv_set(e, "mac", sv_str(mac)); sv_set(e, "mask", sv_num(mask)); sv_set(e, "reason", sv_str(reason));
	return e;
}
sv *ctrl_entries(l2plan *p)
{
	sv *st = sv_arr(), *cap = sv_arr();
	for (int i = 0; i < p->nvlans; i++) {
		l2vlan *v = &p->vlans[i];
		if (v->ctrl) {
			double m = 0;
			for (int q = 1; q <= NA; q++) if (v->members[q]) m += pow2(q);
			sv_push(st, atu(v->vid, BCAST, m, "ctrl-bcast-guard"));
			if (v->ctrl_igmp) {
				for (int k = 0; k < 4; k++) sv_push(st, atu(v->vid, IGMP_COPY[k], m + 1, "ctrl-igmp-copy"));
				for (int k = 0; k < 2; k++) sv_push(cap, atu(v->vid, IGMP_CAPTURE[k], 1, "ctrl-igmp-capture"));
			}
		} else if (v->ctrl_cpu_lacp) sv_push(st, atu(v->vid, LACP_MAC, 1, "ctrl-lacp"));
	}
	if (!sv_len(st) && !sv_len(cap)) return NULL;
	sv *r = sv_obj();
	sv_set(r, "static", st); sv_set(r, "capture", cap);
	return r;
}
