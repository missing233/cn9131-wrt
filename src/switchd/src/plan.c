/* Read-only plan, same output as l2-plan. Never touches netifd, UCI or MDIO.
 * Pure: the caller supplies config replies and facts (live or what-if). */
#include "l2.h"

sv *plan_build(const plan_input *in)
{
	sv *hw = in->hardware;
	sv *config = l2uci_from_ubus(hw);
	sv *lags = lag_from_ubus(hw);
	sv *q = qos_from_ubus(hw);
	sv *facts = in->facts;
	sv *net = in->network;
	sv *network = sv_istable(net) ? sv_get(net, "values") : NULL;
	if (sv_get(facts, "npu_shaped")) qos_supersede(q, sv_get(facts, "npu_shaped"), network);

	sv *result = sv_obj();
	sv_set(result, "enabled", sv_copy(sv_get(config, "enabled")));
	sv_set(result, "facts", facts);
	sv_set(result, "read_only", sv_bool(1));
	sv_set(result, "requires_synchronous_barrier", sv_bool(1));
	sv_set(result, "ports", sv_get(config, "ports"));
	sv_set(result, "age", sv_get(config, "age"));
	sv_set(result, "mirror", sv_get(config, "mirror"));
	sv *compile_cfg, *ownership;
	auto_derive(config, network, facts, 0, &compile_cfg, &ownership);
	sv_set(result, "mode", sv_copy(sv_get(ownership, "mode")));
	sv_set(result, "ownership", ownership);
	sv_set(config, "config", compile_cfg);
	sv_set(result, "ports", auto_close_ports(sv_get(config, "ports"), ownership));
	sv_set(result, "unassigned", sv_get(ownership, "unassigned"));
	sv_set(result, "config", compile_cfg);
	/* auto with no ASIC port in use (factory default): the chip stays idle, no plan, unassigned ports closed */
	int idle = sv_getb(config, "enabled") && val_is(sv_get(ownership, "mode"), "auto") && sv_len(sv_get(compile_cfg, "vlans")) == 0;
	if (idle) sv_set(result, "idle", sv_bool(1));
	if (!sv_getb(config, "enabled") || idle) return result;

	sv *cc = compile_cfg;
	CHECKF(sv_len(sv_get(cc, "vlans")) > 0, "native L2: enabled L2 requires VLAN admission");
	sv *m = sv_get(config, "mirror");
	sv_set(cc, "mirror_dest", m && sv_getb(m, "enabled") && sv_truthy(sv_get(m, "dest")) ? sv_get(m, "dest") : NULL);
	sv *extra = sv_obj();
	sv_set(extra, "mirror_dest", sv_get(cc, "mirror_dest"));
	sv_set(extra, "static_macs", sv_get(config, "static_macs"));
	sv *lr = lag_resolve(lags, cc, facts, extra);
	sv_set(cc, "lags", lag_compile_input(sv_get(lr, "hw")));
	if (sv_len(sv_get(lr, "lacp_vids")) > 0) sv_set(cc, "lacp_vids", sv_get(lr, "lacp_vids"));
	sv *lag = sv_obj();
	sv_set(lag, "report", sv_get(lr, "report"));
	sv_set(lag, "hw", sv_get(lr, "hw"));
	sv_set(lag, "plan", sv_get(lr, "plan"));
	sv_set(result, "lag", lag);
	l2plan *volatile plan = NULL;
	/* each round moves one port out of a shared pair, so this ends */
	while (!plan) {
		swd_try t;
		SWD_TRY(t) { plan = l2_compile(cc, facts); SWD_END(t); }
		else {
			SWD_END(t);
			l2_peer_clash c;
			if (!l2_last_clash(&c) || !auto_resolve_clash(cc, ownership, &c)) swd_fail("%s", t.msg);
		}
	}
	sv_set(result, "plan", sv_str(plan->text));
	sv_set(result, "guards", plan->guards);
	sv_set(result, "isolated", plan->isolated);
	sv_set(result, "protected", plan->protected_);
	sv_set(result, "hwdom", plan->hwdom);
	sv_set(result, "stp", plan->stp);
	/* static MACs only on hardware-programmed VLANs where the port is an ASIC member */
	sv *member = sv_obj();
	for (int i = 0; i < plan->nvlans; i++) {
		l2vlan *v = &plan->vlans[i];
		for (int p = 1; p <= NA; p++) if (v->members[p]) sv_set(member, ar_printf("%d:%s", v->vid, plan->ports[p].name), sv_num(p));
	}
	sv *smacs = sv_arr();
	sv_set(result, "static_macs", smacs);
	sv *sm = sv_get(config, "static_macs");
	for (int i = 0; i < sv_len(sm); i++) {
		sv *e = sv_at(sm, i);
		const char *vid = NUMTXT(sv_n(sv_get(e, "vid"), 0));
		sv *p = sv_get(member, ar_printf("%s:%s", vid, sv_gets(e, "port")));
		if (!p && val_is(sv_get(ownership, "mode"), "auto")) {
			sv *t = sv_obj();
			sv_set(t, "code", sv_str("static-mac-vlan-missing"));
			sv_set(t, "port", sv_copy(sv_get(e, "port"))); sv_set(t, "vid", sv_copy(sv_get(e, "vid")));
			sv_set(t, "detail", sv_copy(sv_get(e, "mac"))); sv_set(t, "winner", sv_str("router")); sv_set(t, "applied", sv_bool(1));
			sv_push(sv_get(ownership, "conflicts"), t);
		} else {
			CHECKF(p, "native L2: static MAC %s requires %s to be an ASIC member of VLAN %s", sv_gets(e, "mac"), sv_gets(e, "port"), vid);
			sv *x = sv_obj();
			sv_set(x, "vid", sv_copy(sv_get(e, "vid"))); sv_set(x, "mac", sv_copy(sv_get(e, "mac"))); sv_set(x, "port", sv_copy(sv_get(e, "port")));
			sv_set(x, "vector", sv_num(pow2((int)p->u.n)));
			sv_push(smacs, x);
		}
	}
	sv *vl = auto_annotate(l2_report(plan), ownership);
	sv_set(result, "vlans", vl);
	sv *mc = mc_plan(plan, facts);
	sv_set(result, "multicast", mc);
	sv_set(result, "ctrl", plan->ctrl);
	sv_set(mc, "ctrl", ctrl_entries(plan));
	sv *bb = mc_bpdu_block(plan, sv_get(result, "ports"), sv_get(plan->stp, "guard"));
	if (sv_len(bb) > 0) sv_set(mc, "bpdu_block", bb);
	sv_set(result, "qos", qos_compile(q));
	return result;
}
