/* Read the L2 admission config. Read-only. Input is the section list ordered by .index (from ubus,
 * libuci or /etc/config/switchd). */
#include "l2.h"
#include <stdlib.h>
#include <math.h>
#include <ctype.h>

#define CHK(ok, ...) CHECKF(ok, "native L2 UCI: " __VA_ARGS__)

/* fields(section, allowed): the first unknown option in sorted key order */
static void fields(sv *s, sv *allowed, const char *pre)
{
	int n; const char **k = sv_sorted_keys(s, &n);
	for (int i = 0; i < n; i++)
		CHECKF(k[i][0] == '.' || sv_has(allowed, k[i]), "%sunknown option %s", pre, k[i]);
}
sv *uci_list(sv *value, const char *pre)
{
	if (sv_isnil(value)) return sv_arr();
	CHECKF(sv_istable(value), "%suse UCI list entries for port lists", pre);
	CHECKF(sv_is_seq(value), "%sinvalid port list", pre);
	for (int i = 0; i < sv_len(value); i++) CHECKF(sv_is(sv_at(value, i), SV_STR), "%sinvalid port list", pre);
	sv *out = sv_arr();
	for (int i = 0; i < sv_len(value); i++) sv_push(out, sv_at(value, i));
	return out;
}
static double idx_of(sv *s) { return sv_n(sv_get(s, ".index"), 0); }
static int idx_cmp(sv *a, sv *b, void *ud) { (void)ud; double x = idx_of(a), y = idx_of(b); return x < y ? -1 : x > y; }
sv *uci_sections(sv *reply, const char *pre)
{
	sv *values = sv_get(reply, "values");
	CHECKF(sv_istable(reply) && sv_istable(values), "%s", pre);
	sv *list = sv_arr();
	/* pairs(reply.values) then sorted by .index; pairs order = sorted keys */
	int n; const char **k = sv_sorted_keys(values, &n);
	for (int i = 0; i < n; i++) sv_push(list, sv_get(values, k[i]));
	sv_sort(list, idx_cmp, NULL);
	return list;
}

static int is_false(sv *v) { return sv_is(v, SV_BOOL) && !v->u.b; }

sv *l2uci_read(sv *sections)
{
	sv *out = sv_obj(), *config = sv_obj(), *ports = sv_obj(), *static_macs = sv_arr(), *vlan_meta = sv_arr(), *vlans = sv_arr();
	sv_set(out, "enabled", sv_bool(0));
	sv_set(out, "mode", sv_str("auto"));
	sv_set(config, "disabled", sv_arr());
	sv_set(config, "vlans", vlans);
	sv_set(out, "config", config);
	sv_set(out, "ports", ports);
	sv_set(out, "static_macs", static_macs);
	sv_set(out, "vlan_meta", vlan_meta);
	int found = 0;
	for (int i = 0; i < sv_len(sections); i++) {
		sv *s = sv_at(sections, i);
		const char *type = sv_gets(s, ".type");
		if (streq(type, "l2")) {
			CHK(!found, "multiple l2 sections");
			found = 1;
			sv *allow = sv_obj();
			static const char *base[] = { "enabled", "disabled", "cpu_hardware", "age", "mode", "router_hardware", "close_unassigned" };
			for (size_t k = 0; k < 7; k++) sv_set(allow, base[k], sv_bool(1));
			mc_allow(allow, 1); stp_allow(allow, 1); ctrl_allow(allow, 1);
			fields(s, allow, "native L2 UCI: ");
			sv *mode = sv_get(s, "mode");
			CHK(sv_isnil(mode) || val_is(mode, "auto") || val_is(mode, "manual"), "mode must be auto or manual");
			sv_set(out, "mode", sv_str(sv_isnil(mode) ? "auto" : sv_s(mode)));
			sv *rh = sv_get(s, "router_hardware");
			CHK(sv_isnil(rh) || is01(rh), "router_hardware must be 0 or 1");
			if (!sv_isnil(rh)) sv_set(out, "router_hardware_raw", sv_bool(val_is(rh, "1")));
			/* auto: front ports in no netifd device/bridge and no switch VLAN are closed unless 0 */
			sv *cu = sv_get(s, "close_unassigned");
			CHK(sv_isnil(cu) || is01(cu), "close_unassigned must be 0 or 1");
			sv_set(out, "close_unassigned", sv_bool(!val_is(cu, "0")));
			sv_set(config, "multicast", mc_read_l2(s));
			sv_set(config, "stp", stp_read_l2(s));
			if (ctrl_read_l2(s)) sv_set(config, "control_to_cpu_unverified", sv_bool(1));
			sv *age = sv_get(s, "age");
			if (!sv_isnil(age)) {
				const char *a = sv_s(age);
				CHK(a && m_digits(a) && tonum(a) >= 4 && tonum(a) <= 956, "age must be 4..956 seconds");
				sv_set(out, "age", sv_num(tonum(a)));
			}
			/* one switch for bridges and local switch VLANs; cpu_hardware is the older name */
			sv *ch = sv_get(s, "cpu_hardware");
			CHK(sv_isnil(ch) || is01(ch), "cpu_hardware must be 0 or 1");
			sv *hw = !sv_isnil(rh) ? rh : ch;
			sv_set(config, "cpu_hardware", sv_bool(sv_isnil(hw) || val_is(hw, "1")));
			if (sv_isnil(rh) && !sv_isnil(ch)) sv_set(out, "router_hardware_raw", sv_bool(val_is(ch, "1")));
			sv *en = sv_get(s, "enabled");
			CHK(is01(en), "enabled must be explicitly 0 or 1");
			sv_set(out, "enabled", sv_bool(val_is(en, "1")));
			sv_set(config, "disabled", uci_list(sv_get(s, "disabled"), "native L2 UCI: "));
		} else if (streq(type, "port")) {
			const char *name = sv_gets(s, ".name");
			CHK(name && bd_front(BD, name) >= 0, "port section must be named %s", BD->ranges.front_dots);
			CHK(!sv_has(ports, name), "duplicate port section");
			sv *allow = sv_obj();
			/* sfp_* belong to npud, which validates them on the SFP cages; switchd ignores them.
			 * led is retired (port lamps are LED class devices, /etc/config/system): ignored, cfg_switchd warns */
			static const char *base[] = { "enabled", "description", "protected", "storm_broadcast", "storm_multicast", "storm_unknown_unicast", "bpdu_filter", "poe",
				"sfp_serdes", "sfp_speed", "sfp_an", "sfp_tx_disable", "led" };
			for (size_t k = 0; k < sizeof base / sizeof *base; k++) sv_set(allow, base[k], sv_bool(1));
			qos_allow(allow);
			fields(s, allow, "native L2 UCI: ");
			const bd_port *bp = bd_port_of(BD, name);
			sv *poe = sv_get(s, "poe");
			CHK(sv_isnil(poe) || (is01(poe) && bp->poe_label), "poe must be 0 or 1 and only on PoE ports");
			sv *en = sv_get(s, "enabled");
			CHK(sv_isnil(en) || is01(en), "port enabled must be 0 or 1");
			sv *pr = sv_get(s, "protected");
			CHK(sv_isnil(pr) || is01(pr), "port protected must be 0 or 1");
			sv *ds = sv_get(s, "description");
			CHK(sv_isnil(ds) || (sv_s(ds) && strlen(sv_s(ds)) <= 64 && !m_has_cntrl(sv_s(ds))), "invalid description");
			sv *pe = sv_obj();
			sv_set(pe, "enabled", sv_bool(!val_is(en, "0")));
			sv_set(pe, "description", sv_s(ds) ? sv_copy(ds) : NULL);
			sv_set(pe, "protected", sv_bool(val_is(pr, "1")));
			sv_set(ports, name, pe);
			sv *bf = sv_get(s, "bpdu_filter");
			CHK(sv_isnil(bf) || is01(bf), "bpdu_filter must be 0 or 1");
			if (val_is(bf, "1")) {
				CHK(!bd_is_npu(BD, name), "bpdu_filter is only supported on ASIC ports (%s)", BD->ranges.asic);
				sv_set(pe, "bpdu_filter", sv_bool(1));
			}
			static const char *storm[] = { "storm_broadcast", "storm_multicast", "storm_unknown_unicast" };
			for (size_t k = 0; k < 3; k++) {
				sv *v = sv_get(s, storm[k]);
				if (sv_isnil(v)) continue;
				CHK(!bd_is_npu(BD, name), "%s is only supported on ASIC ports (%s)", storm[k], BD->ranges.asic);
				const char *t = sv_s(v);
				CHK(t && m_digits(t) && tonum(t) >= 64 && tonum(t) <= 2500000, "%s must be 64..2500000 kbit/s", storm[k]);
				sv_set(pe, storm[k], sv_num(tonum(t)));
			}
			if (val_is(pr, "1")) sv_push(sv_ensure_arr(config, "protected"), sv_str(name));
		} else if (streq(type, "mirror")) {
			CHK(!sv_has(out, "mirror"), "multiple mirror sections");
			sv *allow = sv_obj();
			static const char *base[] = { "enabled", "dest", "ingress", "egress" };
			for (size_t k = 0; k < 4; k++) sv_set(allow, base[k], sv_bool(1));
			fields(s, allow, "native L2 UCI: ");
			sv *en = sv_get(s, "enabled");
			CHK(sv_isnil(en) || is01(en), "mirror enabled must be 0 or 1");
			sv *m = sv_obj();
			sv_set(m, "enabled", sv_bool(!val_is(en, "0")));
			sv_set(m, "ingress", sv_arr());
			sv_set(m, "egress", sv_arr());
			if (!val_is(en, "0")) {
				const char *dest = sv_gets(s, "dest");
				int D = bd_asic(BD, dest);
				CHK(dest && D, "mirror dest must be an ASIC port (%s)", BD->ranges.asic);
				sv_set(m, "dest", sv_num(D));
				static const char *kk[] = { "ingress", "egress" };
				for (int k = 0; k < 2; k++) {
					sv *seen = sv_obj(), *l = uci_list(sv_get(s, kk[k]), "native L2 UCI: "), *dst = sv_get(m, kk[k]);
					for (int j = 0; j < sv_len(l); j++) {
						const char *n = sv_s(sv_at(l, j));
						int a = bd_asic(BD, n);
						CHK(a, "mirror %s source must be an ASIC port: %s", kk[k], n);
						CHK(a != D, "mirror source cannot be the destination");
						CHK(!sv_has(seen, n), "duplicate mirror source");
						sv_set(seen, n, sv_bool(1));
						sv_push(dst, sv_num(a));
					}
				}
				CHK(sv_len(sv_get(m, "ingress")) + sv_len(sv_get(m, "egress")) > 0, "mirror needs at least one source");
			}
			sv_set(out, "mirror", m);
		} else if (streq(type, "static_mac")) {
			sv *allow = sv_obj();
			sv_set(allow, "vid", sv_bool(1)); sv_set(allow, "mac", sv_bool(1)); sv_set(allow, "port", sv_bool(1));
			fields(s, allow, "native L2 UCI: ");
			const char *vid = sv_gets(s, "vid"), *mac = sv_gets(s, "mac"), *port = sv_gets(s, "port");
			CHK(vid && m_posint(vid) && tonum(vid) <= 4094, "static_mac vid");
			CHK(mac && m_mac(mac), "static_mac mac");
			int nib = mac[1] >= '0' && mac[1] <= '9' ? mac[1] - '0' : (mac[1] | 32) - 'a' + 10;
			CHK(nib % 2 == 0 && strcmp(mac, "00:00:00:00:00:00"), "static_mac must be unicast");
			CHK(port, "static_mac port");
			sv *e = sv_obj();
			sv_set(e, "vid", sv_num(tonum(vid))); sv_set(e, "mac", sv_str(lower(mac))); sv_set(e, "port", sv_str(port));
			sv_push(static_macs, e);
		} else if (streq(type, "asic_vlan")) {
			sv *allow = sv_obj();
			static const char *base[] = { "vid", "tagged", "untagged", "cpu", "cpu_hardware", "device", "locked" };
			for (size_t k = 0; k < 7; k++) sv_set(allow, base[k], sv_bool(1));
			mc_allow(allow, 0); stp_allow(allow, 0); ctrl_allow(allow, 0);
			fields(s, allow, "native L2 UCI: ");
			sv *dev = sv_get(s, "device");
			const char *d = sv_s(dev);
			int dok = d && *d && strlen(d) <= 15;
			for (const char *c = d; dok && *c; c++) if (!isalnum((unsigned char)*c) && *c != '_' && *c != '.' && *c != '-') dok = 0;
			CHK(sv_isnil(dev) || dok, "asic_vlan device must be a network device name");
			CHK(sv_isnil(dev) || !val_is(sv_get(s, "cpu"), "0"), "asic_vlan device applies only to CPU VLANs (cpu=1)");
			sv *cpu = sv_get(s, "cpu");
			CHK(sv_isnil(cpu) || is01(cpu), "cpu must be 0 or 1");
			sv *ch = sv_get(s, "cpu_hardware");
			CHK(sv_isnil(ch) || is01(ch), "asic_vlan cpu_hardware must be 0 or 1");
			CHK(sv_isnil(ch) || !val_is(cpu, "0"), "cpu_hardware applies only to CPU VLANs (cpu=1)");
			sv *lk = sv_get(s, "locked");
			CHK(sv_isnil(lk) || is01(lk), "asic_vlan locked must be 0 or 1");
			CHK(!val_is(lk, "1") || val_is(cpu, "0"), "locked applies only to hardware-only VLANs (cpu=0)");
			const char *vt = sv_gets(s, "vid");
			CHK(vt && m_posint(vt), "VID must be a decimal integer");
			double vid = tonum(vt);
			CHK(!isnan(vid) && vid <= 4094, "VID out of range");
			sv *e = sv_obj();
			sv_set(e, "vid", sv_num(vid));
			sv_set(e, "tagged", uci_list(sv_get(s, "tagged"), "native L2 UCI: "));
			sv_set(e, "untagged", uci_list(sv_get(s, "untagged"), "native L2 UCI: "));
			sv_set(e, "cpu", sv_bool(!val_is(cpu, "0")));
			if (!sv_isnil(ch)) sv_set(e, "cpu_hardware", sv_bool(val_is(ch, "1")));
			sv_set(e, "igmp_raw", mc_read_vlan(s));
			sv_set(e, "stp", stp_read_vlan(s));
			sv_set(e, "control_to_cpu", ctrl_read_vlan(s));
			sv_push(vlans, e);
			sv *meta = sv_obj();
			sv_set(meta, "section", sv_copy(sv_get(s, ".name")));
			sv_set(meta, "device", d ? sv_str(d) : NULL);
			if (val_is(lk, "1")) sv_set(meta, "locked", sv_bool(1));
			sv_push(vlan_meta, meta);
		}
	}
	CHK(found || sv_len(vlans) == 0, "asic_vlan requires an l2 section");
	if (sv_getb(out, "enabled") && val_is(sv_get(out, "mode"), "manual")) CHK(sv_len(vlans) > 0, "enabled L2 requires explicit VLAN admission");
	mc_finish(out);
	ctrl_finish(out);
	(void)is_false;
	return out;
}

sv *l2uci_from_ubus(sv *reply)
{
	CHK(sv_istable(reply) && sv_istable(sv_get(reply, "values")), "invalid native UCI reply");
	sv *values = sv_get(reply, "values");
	int nk; const char **ks = sv_sorted_keys(values, &nk);
	for (int i = 0; i < nk; i++) {
		sv *s = sv_get(values, ks[i]);
		CHK(sv_istable(s) && sv_gets(s, ".type"), "invalid native UCI section");
	}
	return l2uci_read(uci_sections(reply, "native L2 UCI: invalid native UCI reply"));
}
