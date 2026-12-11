/* Link aggregation compile chain part: UCI, bond facts, path decision, register plan text. */
#include "l2.h"
#include <stdlib.h>
#include <stdio.h>
#include <ctype.h>

#define CHK(ok, ...) CHECKF(ok, "LAG: " __VA_ARGS__)

static sv *list(sv *value)
{
	if (sv_isnil(value)) return sv_arr();
	CHK(sv_istable(value), "use UCI list entries for lag ports");
	CHK(sv_is_seq(value), "invalid port list");
	for (int i = 0; i < sv_len(value); i++) CHK(sv_is(sv_at(value, i), SV_STR), "invalid port list");
	return sv_copy(value);
}
static int front_lag(const char *p) { return bd_asic(BD, p) || bd_is_npu(BD, p); }

sv *lag_read(sv *sections)
{
	sv *out = sv_arr(), *owner = sv_obj(), *ids = sv_obj();
	static const char *ALLOWED[] = { "enabled", "ports", "mode", "id", "bond", "description" };
	for (int i = 0; i < sv_len(sections); i++) {
		sv *s = sv_at(sections, i);
		if (!val_is(sv_get(s, ".type"), "lag")) continue;
		const char *name = sv_gets(s, ".name");
		CHK(name && m_word(name) && strlen(name) <= 32, "lag section name must be [A-Za-z0-9_], at most 32 characters");
		int nk; const char **ks = sv_sorted_keys(s, &nk);
		for (int k = 0; k < nk; k++) {
			int ok = ks[k][0] == '.';
			for (size_t a = 0; a < 6; a++) if (!strcmp(ks[k], ALLOWED[a])) ok = 1;
			CHK(ok, "unknown option %s in lag %s", ks[k], name);
		}
		sv *en = sv_get(s, "enabled"), *mode = sv_get(s, "mode"), *id = sv_get(s, "id"), *bond = sv_get(s, "bond"), *ds = sv_get(s, "description");
		CHK(sv_isnil(en) || is01(en), "lag %s: enabled must be 0 or 1", name);
		CHK(sv_isnil(mode) || val_is(mode, "static") || val_is(mode, "lacp"), "lag %s: mode must be static or lacp", name);
		CHK(sv_isnil(id) || (sv_s(id) && m_digits(sv_s(id)) && tonum(sv_s(id)) <= 15), "lag %s: id must be 0..15", name);
		CHK(sv_isnil(bond) || m_netdev(sv_s(bond)), "lag %s: invalid bond device name", name);
		CHK(sv_isnil(ds) || (sv_s(ds) && strlen(sv_s(ds)) <= 64 && !m_has_cntrl(sv_s(ds))), "lag %s: invalid description", name);
		sv *ports = list(sv_get(s, "ports"));
		CHK(sv_len(ports) >= 1 && sv_len(ports) <= 8, "lag %s needs 1..8 ports (88E6193X trunk limit 8)", name);
		sv *seen = sv_obj();
		for (int k = 0; k < sv_len(ports); k++) {
			const char *p = sv_s(sv_at(ports, k));
			CHK(front_lag(p), "lag %s: unknown front port %s", name, p);
			CHK(!sv_has(seen, p), "lag %s: duplicate port %s", name, p);
			sv_set(seen, p, sv_bool(1));
		}
		sv *l = sv_obj();
		sv_set(l, "name", sv_str(name));
		sv_set(l, "enabled", sv_bool(!val_is(en, "0")));
		sv_set(l, "ports", ports);
		sv_set(l, "mode", sv_str(sv_isnil(mode) ? "static" : sv_s(mode)));
		if (!sv_isnil(id)) sv_set(l, "id", sv_num(tonum(sv_s(id))));
		if (!sv_isnil(bond)) sv_set(l, "bond", sv_copy(bond));
		if (!sv_isnil(ds)) sv_set(l, "description", sv_copy(ds));
		if (!val_is(en, "0")) {
			for (int k = 0; k < sv_len(ports); k++) {
				const char *p = sv_s(sv_at(ports, k));
				CHK(!sv_has(owner, p), "%s is in two LAGs (%s, %s)", p, sv_gets(owner, p), name);
				sv_set(owner, p, sv_str(name));
			}
			if (!sv_isnil(id)) {
				CHK(!sv_has(ids, sv_s(id)), "trunk id %s used twice", NUMTXT(tonum(sv_s(id))));
				sv_set(ids, sv_s(id), sv_str(name));
			}
		}
		sv_push(out, l);
	}
	return out;
}
sv *lag_from_ubus(sv *reply)
{
	CHK(sv_istable(reply) && sv_istable(sv_get(reply, "values")), "invalid UCI reply");
	sv *values = sv_get(reply, "values");
	int nk; const char **ks = sv_sorted_keys(values, &nk);
	for (int i = 0; i < nk; i++) {
		sv *s = sv_get(values, ks[i]);
		CHK(sv_istable(s) && sv_gets(s, ".type"), "invalid UCI section");
	}
	return lag_read(uci_sections(reply, "LAG: invalid UCI reply"));
}

void lag_collect_bonds(const sysread *sys, sv *facts)
{
	sv *bonds = sv_obj();
	sv_set(facts, "bonds", bonds);
	sv *all = sys->list(sys->ud, "/sys/class/net");
	if (!sv_istable(all)) { sv_set(facts, "bonds_unknown", sv_bool(1)); return; }
	int n = sv_len(all);
	const char **d = ar_alloc(sizeof(char *) * (size_t)(n + 1));
	for (int i = 0; i < n; i++) d[i] = sv_s(sv_at(all, i));
	sort_strings(d, n);
	sv *devices = sv_get(facts, "devices");
	for (int i = 0; i < n; i++) {
		const char *dev = d[i];
		const char *raw = m_netdev(dev) ? sys->read(sys->ud, ar_printf("/sys/class/net/%s/bonding/slaves", dev)) : NULL;
		if (!raw) continue;
		const char *sl[64]; int ns = 0;
		char *cp = ar_strdup(raw);
		for (char *t = strtok(cp, " \t\r\n"); t && ns < 64; t = strtok(NULL, " \t\r\n")) sl[ns++] = t;
		sort_strings(sl, ns);
		sv *slaves = sv_arr();
		for (int k = 0; k < ns; k++) sv_push(slaves, sv_str(sl[k]));
		char mode[64] = "", xmit[64] = "";
		const char *m = sys->read(sys->ud, ar_printf("/sys/class/net/%s/bonding/mode", dev));
		const char *x = sys->read(sys->ud, ar_printf("/sys/class/net/%s/bonding/xmit_hash_policy", dev));
		if (m) sscanf(m, "%63s", mode);
		if (x) sscanf(x, "%63s", xmit);
		/* ('' ):match('^(%S+)') is nil when the first character is whitespace or the string is empty */
		sv *b = sv_obj();
		sv_set(b, "slaves", slaves);
		sv_set(b, "mode", m && mode[0] && !isspace((unsigned char)m[0]) ? sv_str(mode) : NULL);
		sv_set(b, "xmit_hash_policy", x && xmit[0] && !isspace((unsigned char)x[0]) ? sv_str(xmit) : NULL);
		sv_set(bonds, dev, b);
		for (int k = 0; k < ns; k++) {
			if (!m_netdev(sl[k])) continue;
			sv *dd = sv_get(devices, sl[k]);
			if (!dd) { dd = sv_obj(); sv_set(dd, "owned", sv_bool(0)); sv_set(devices, sl[k], dd); }
			sv_set(dd, "bond", sv_str(dev));
		}
	}
}

static int port_key(const char *p) { int a = bd_asic(BD, p); if (a) return a; const char *d = p; while (*d && !isdigit((unsigned char)*d)) d++; return 100 + atoi(d); }
static int pk_cmp(const void *a, const void *b, void *ud) { (void)ud; return port_key(*(const char *const *)a) - port_key(*(const char *const *)b); }
static sv *sorted_ports(sv *ports)
{
	int n = sv_len(ports);
	const char **t = ar_alloc(sizeof(char *) * (size_t)(n + 1));
	for (int i = 0; i < n; i++) t[i] = sv_s(sv_at(ports, i));
	ptr_sort((void **)t, n, pk_cmp, NULL);
	sv *o = sv_arr();
	for (int i = 0; i < n; i++) sv_push(o, sv_str(t[i]));
	return o;
}
static void bond_check(sv *l, sv *r, sv *facts)
{
	sv *want = sorted_ports(sv_get(l, "ports"));
	sv *wantset = sv_obj();
	for (int i = 0; i < sv_len(want); i++) sv_set(wantset, sv_s(sv_at(want, i)), sv_bool(1));
	const char *name = sv_gets(l, "bond");
	sv *reasons = sv_get(r, "reasons");
	if (!name) {
		sv *masters = sv_obj();
		const char *ml[16]; int nm = 0;
		for (int i = 0; i < sv_len(want); i++) {
			sv *d = sv_get(sv_get(facts, "devices"), sv_s(sv_at(want, i)));
			const char *b = sv_gets(d, "bond");
			if (b && !sv_has(masters, b) && nm < 16) { sv_set(masters, b, sv_bool(1)); ml[nm++] = b; }
		}
		sort_strings(ml, nm);
		if (nm > 1) {
			sbuf s = { 0 };
			for (int i = 0; i < nm; i++) sb_printf(&s, i ? ",%s" : "%s", ml[i]);
			sv_push(reasons, sv_strf("linux-bond-split:%s", sb_done(&s)));
		}
		name = nm ? ml[0] : NULL;
	}
	sv *b = name ? sv_get(sv_get(facts, "bonds"), name) : NULL;
	if (!b) {
		sv_push(reasons, sv_strf("linux-bond-missing%s", name ? ar_printf(":%s", name) : ""));
		sv_set(r, "path", sv_str("not-aggregated"));
		return;
	}
	sv_set(r, "bond", sv_str(name));
	sv_set(r, "bond_mode", sv_copy(sv_get(b, "mode")));
	sv *slaves = sv_get(b, "slaves");
	int same = sv_len(slaves) == sv_len(want);
	for (int i = 0; i < sv_len(slaves); i++) if (!sv_has(wantset, sv_s(sv_at(slaves, i)))) same = 0;
	if (!same) {
		sbuf s = { 0 };
		for (int i = 0; i < sv_len(slaves); i++) sb_printf(&s, i ? ",%s" : "%s", sv_s(sv_at(slaves, i)));
		sv_push(reasons, sv_strf("linux-bond-slaves-mismatch:%s=%s", name, sb_done(&s)));
		sv_set(r, "path", sv_str("not-aggregated"));
		return;
	}
	const char *bm = sv_gets(b, "mode");
	const char *mode = sv_gets(l, "mode");
	if (streq(mode, "lacp") && !streq(bm, "802.3ad")) sv_push(reasons, sv_strf("linux-bond-mode:%s(want 802.3ad)", bm ? bm : "nil"));
	else if (streq(mode, "static") && !(streq(bm, "balance-xor") || streq(bm, "balance-rr"))) sv_push(reasons, sv_strf("linux-bond-mode:%s(want balance-xor)", bm ? bm : "nil"));
	sv_set(r, "path", sv_str("linux-bond"));
}

static const char *join(sv *a, const char *sep)
{
	sbuf s = { 0 };
	for (int i = 0; i < sv_len(a); i++) { if (i) sb_puts(&s, sep); sv *x = sv_at(a, i); sb_puts(&s, sv_s(x) ? sv_s(x) : NUMTXT(sv_n(x, 0))); }
	return sb_done(&s);
}
static int hw_id_cmp(sv *a, sv *b, void *ud) { (void)ud; double x = sv_n(sv_get(a, "id"), 0), y = sv_n(sv_get(b, "id"), 0); return x < y ? -1 : x > y; }
static int num_cmp(sv *a, sv *b, void *ud) { (void)ud; double x = sv_n(a, 0), y = sv_n(b, 0); return x < y ? -1 : x > y; }

sv *lag_resolve(sv *lags, sv *cfg, sv *facts, sv *extra)
{
	if (!extra) extra = sv_obj();
	if (!facts) facts = sv_obj();
	if (!cfg) cfg = sv_obj();
	sv *member = sv_obj();   /* port -> {vid: 'U'|'T'} */
	sv *vlan_cpu = sv_obj();
	sv *vl = sv_get(cfg, "vlans");
	for (int i = 0; i < sv_len(vl); i++) {
		sv *v = sv_at(vl, i);
		long vid = (long)sv_n(sv_get(v, "vid"), 0);
		sv *c = sv_get(v, "cpu");
		sv_seti(vlan_cpu, vid, sv_bool(!(sv_is(c, SV_BOOL) && !c->u.b)));
		static const char *K[] = { "untagged", "tagged" };
		for (int k = 0; k < 2; k++) {
			sv *l = sv_get(v, K[k]);
			for (int j = 0; j < sv_len(l); j++) {
				const char *p = sv_s(sv_at(l, j));
				sv_seti(sv_ensure_obj(member, p), vid, sv_str(k ? "T" : "U"));
			}
		}
	}
	sv *disabled = sv_obj(), *protected_ = sv_obj();
	for (int i = 0; i < sv_len(sv_get(cfg, "disabled")); i++) sv_set(disabled, sv_s(sv_at(sv_get(cfg, "disabled"), i)), sv_bool(1));
	for (int i = 0; i < sv_len(sv_get(cfg, "protected")); i++) sv_set(protected_, sv_s(sv_at(sv_get(cfg, "protected"), i)), sv_bool(1));
	/* sig(p): vid..tag strings sorted, joined by ',' */
#define SIG(p) ({ sv *m_ = sv_get(member, (p)); int n_; const char **k_ = sv_sorted_keys(m_, &n_); const char **s_ = ar_alloc(sizeof(char *) * (size_t)(n_ + 1)); \
	for (int i_ = 0; i_ < n_; i_++) s_[i_] = ar_printf("%s%s", k_[i_], sv_gets(m_, k_[i_])); sort_strings(s_, n_); sbuf b_ = { 0 }; \
	for (int i_ = 0; i_ < n_; i_++) { if (i_) sb_puts(&b_, ","); sb_puts(&b_, s_[i_]); } sb_done(&b_); })
	sv *out = sv_obj(), *hwl = sv_arr(), *report = sv_arr(), *lacp_vids = sv_arr(), *lacp_seen = sv_obj();
	sv_set(out, "hw", hwl); sv_set(out, "report", report); sv_set(out, "lacp_vids", lacp_vids);
	int used[16] = { 0 };
	for (int i = 0; i < sv_len(lags); i++) {
		sv *l = sv_at(lags, i);
		if (sv_getb(l, "enabled") && sv_has(l, "id")) used[(int)sv_n(sv_get(l, "id"), 0)] = 1;
	}
	sv *pending = sv_arr();
	for (int i = 0; i < sv_len(lags); i++) {
		sv *l = sv_at(lags, i);
		const char *lname = sv_gets(l, "name");
		sv *r = sv_obj();
		sv_set(r, "name", sv_copy(sv_get(l, "name")));
		sv_set(r, "ports", sorted_ports(sv_get(l, "ports")));
		sv_set(r, "mode", sv_copy(sv_get(l, "mode")));
		sv_set(r, "enabled", sv_copy(sv_get(l, "enabled")));
		sv_set(r, "reasons", sv_arr());
		sv_push(report, r);
		if (!sv_getb(l, "enabled")) { sv_set(r, "path", sv_str("disabled")); continue; }
		sv *asic = sv_arr(), *npu = sv_arr(), *rp = sv_get(r, "ports");
		for (int k = 0; k < sv_len(rp); k++) { const char *p = sv_s(sv_at(rp, k)); sv_push(bd_asic(BD, p) ? asic : npu, sv_str(p)); }
		CHK(sv_len(asic) == 0 || sv_len(npu) == 0, "lag %s mixes ASIC ports (%s) and NPU ports (%s); rejected: ASIC ports reach the host through the switch chip and its single NPU uplink while %s are separate NPU ports, so neither the chip trunk hash nor the NPU fast path can treat them as one link. Use only %s or only %s.",
		    lname, join(asic, ","), join(npu, ","), BD->ranges.npu, BD->ranges.asic, BD->ranges.npu);
		if (sv_len(npu) > 0) {
			bond_check(l, r, facts);
			if (val_is(sv_get(l, "mode"), "lacp")) sv_set(r, "lacp_delivery", sv_str("npu-direct"));
			continue;
		}
		const char *first = sv_s(sv_at(asic, 0));
		const char *sfirst = SIG(first);
		for (int k = 0; k < sv_len(asic); k++) {
			const char *p = sv_s(sv_at(asic, k));
			CHK(!sv_has(disabled, p), "lag %s: member %s is disabled in l2", lname, p);
			CHK(sv_nkeys(sv_get(member, p)) > 0, "lag %s: member %s is in no asic_vlan", lname, p);
			const char *sp = SIG(p);
			CHK(!strcmp(sp, sfirst), "lag %s members must have identical VLAN membership (%s=%s, %s=%s)", lname, first, sfirst, p, sp);
			CHK(sv_has(protected_, p) == sv_has(protected_, first), "lag %s: all members must have the same protected setting", lname);
			CHK(sv_n(sv_get(extra, "mirror_dest"), -1) != bd_asic(BD, p), "lag %s: member %s is the mirror destination", lname, p);
		}
		sv *sm = sv_get(extra, "static_macs");
		for (int j = 0; j < sv_len(sm); j++) {
			sv *m = sv_at(sm, j);
			for (int k = 0; k < sv_len(asic); k++)
				CHK(!streq(sv_gets(m, "port"), sv_s(sv_at(asic, k))), "lag %s: static_mac %s targets member %s (static entries on trunk members are not supported)", lname, sv_gets(m, "mac") ? sv_gets(m, "mac") : "nil", sv_s(sv_at(asic, k)));
		}
		sv *hw = sv_arr(), *cpu = sv_arr();
		sv *mf = sv_get(member, first);
		for (int k = 0; k < sv_nkeys(mf); k++) {
			const char *vid = sv_key(mf, k);
			sv_push(sv_getb(vlan_cpu, vid) ? cpu : hw, sv_num(atof(vid)));
		}
		sv_sort(hw, num_cmp, NULL); sv_sort(cpu, num_cmp, NULL);
		/* A chip trunk member reports frames to the CPU with the trunk ID in place of its port, and the NPU
		 * has no host port for that source: the router VLANs would receive nothing (LAG-DESIGN, mixed LAG). */
		CHK(sv_len(hw) == 0 || sv_len(cpu) == 0, "lag %s: hardware-only VLANs (%s) and local VLANs (%s) cannot share member ports",
		    lname, join(hw, ","), join(cpu, ","));
		if (sv_len(hw) > 0) {
			CHK(val_is(sv_get(l, "mode"), "static"), "lag %s: mode lacp needs the CPU domain; hardware-only ports are guarded (x86 never transmits on them), use mode static", lname);
			CHK(!sv_getb(facts, "bonds_unknown"), "lag %s: Linux bond membership unknown", lname);
			for (int k = 0; k < sv_len(asic); k++) {
				const char *p = sv_s(sv_at(asic, k));
				sv *d = sv_get(sv_get(facts, "devices"), p);
				CHK(!(d && sv_truthy(sv_get(d, "bond"))), "lag %s: %s is enslaved to Linux bond %s; hardware trunk members must not be configured in Linux", lname, p, d ? sv_gets(d, "bond") : "nil");
			}
			sv_set(r, "path", sv_str("asic-trunk"));
			sv_set(r, "vlans", hw);
			sv *numbers = sv_arr();
			double mask = 0;
			for (int k = 0; k < sv_len(asic); k++) { int a = bd_asic(BD, sv_s(sv_at(asic, k))); sv_push(numbers, sv_num(a)); mask += pow2(a); }
			sv *e = sv_obj();
			sv_set(e, "name", sv_copy(sv_get(l, "name")));
			if (sv_has(l, "id")) sv_set(e, "id", sv_copy(sv_get(l, "id")));
			sv_set(e, "ports", asic);
			sv_set(e, "numbers", numbers);
			sv_set(e, "mask", sv_num(mask));
			sv_set(e, "mode", sv_copy(sv_get(l, "mode")));
			sv_push(hwl, e);
			sv_set(r, "hw", e);
			if (!sv_has(l, "id")) sv_push(pending, e);
		} else {
			sv_set(r, "vlans", cpu);
			bond_check(l, r, facts);
			if (val_is(sv_get(l, "mode"), "lacp")) {
				/* The chip traps reserved multicast as TO_CPU, which the NPU drops. LACPDUs reach the host as
				 * FORWARD frames through an ATU entry to the CPU in the members' native VLAN. */
				const char *pvid = NULL;
				for (int k = 0; k < sv_nkeys(mf); k++) if (val_is(sv_get(mf, sv_key(mf, k)), "U")) pvid = sv_key(mf, k);
				CHK(pvid, "lag %s: lacp-needs-untagged-vlan: mode lacp needs an untagged VLAN on %s (LACPDUs are untagged); use mode static or add one",
				    lname, join(asic, ","));
				if (!sv_has(lacp_seen, pvid)) { sv_set(lacp_seen, pvid, sv_bool(1)); sv_push(lacp_vids, sv_num(atof(pvid))); }
				sv_set(r, "lacp_delivery", sv_str("forward-to-cpu"));
			}
		}
	}
#undef SIG
	for (int i = 0; i < sv_len(pending); i++) {
		int id = 0;
		while (id < 16 && used[id]) id++;
		CHK(id <= 15, "more than 16 hardware trunks");
		used[id] = 1;
		sv_set(sv_at(pending, i), "id", sv_num(id));
	}
	for (int i = 0; i < sv_len(report); i++) {
		sv *r = sv_at(report, i);
		sv *h = sv_get(r, "hw");
		if (h) { sv_set(r, "id", sv_copy(sv_get(h, "id"))); sv_set(r, "hw", NULL); }
	}
	sv_sort(hwl, hw_id_cmp, NULL);
	sv_sort(lacp_vids, num_cmp, NULL);
	sv_set(out, "plan", sv_str(lag_plan_text(hwl)));
	return out;
}

char *lag_plan_text(sv *hw)
{
	sv *t = sv_arr();
	for (int i = 0; i < sv_len(hw); i++) sv_push(t, sv_at(hw, i));
	sv_sort(t, hw_id_cmp, NULL);
	sbuf o = { 0 };
	sb_puts(&o, "XGS_LAG_PLAN_1");
	for (int i = 0; i < sv_len(t); i++) sb_printf(&o, "\nLAG %s %s", NUMTXT(sv_n(sv_get(sv_at(t, i), "id"), 0)), NUMTXT(sv_n(sv_get(sv_at(t, i), "mask"), 0)));
	sb_puts(&o, "\nEND\n");
	return sb_done(&o);
}
sv *lag_compile_input(sv *hw)
{
	sv *o = sv_arr();
	for (int i = 0; i < sv_len(hw); i++) {
		sv *e = sv_obj();
		sv_set(e, "id", sv_copy(sv_get(sv_at(hw, i), "id")));
		sv_set(e, "ports", sv_get(sv_at(hw, i), "ports"));
		sv_push(o, e);
	}
	return o;
}
