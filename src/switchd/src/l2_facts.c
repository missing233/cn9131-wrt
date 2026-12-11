/* Runtime topology facts, normalised. Read-only; a failed sys read is unknown, never a guessed
 * default. */
#include "l2.h"
#include <stdlib.h>
#include <ctype.h>

static int name_ok(const char *n)
{
	if (!n) return 0;
	size_t l = strlen(n);
	if (l < 1 || l > 15 || !strcmp(n, ".") || !strcmp(n, "..")) return 0;
	for (; *n; n++) if (!isalnum((unsigned char)*n) && *n != '_' && *n != '.' && *n != ':' && *n != '-') return 0;
	return 1;
}
/* ^%s*(%d+)%s*$, at most 32 characters */
int facts_integer(const sysread *sys, const char *path, double *out)
{
	const char *s = sys->read(sys->ud, path);
	if (!s || strlen(s) > 32) return 0;
	while (isspace((unsigned char)*s)) s++;
	const char *d = s;
	while (isdigit((unsigned char)*s)) s++;
	if (s == d) return 0;
	const char *e = s;
	while (isspace((unsigned char)*s)) s++;
	if (*s) return 0;
	*out = atof(ar_strndup(d, (size_t)(e - d)));
	return 1;
}
/* 1 true / 0 false / -1 nil */
static int boolean(const sysread *sys, const char *path)
{
	double n;
	if (!facts_integer(sys, path, &n)) return -1;
	return n == 0 ? 0 : n == 1 ? 1 : -1;
}
static int owned(sv *s) { sv *e = sv_get(s, "external"); return sv_is(s, SV_OBJ) && sv_is(e, SV_BOOL) && !e->u.b && sv_getb(s, "present") && sv_getb(s, "up"); }
static sv *member_set(sv *t)
{
	if (!sv_istable(t) || !sv_is_seq(t)) return NULL;
	sv *seen = sv_obj();
	for (int i = 0; i < sv_len(t); i++) {
		const char *n = sv_s(sv_at(t, i));
		if (!name_ok(n) || sv_has(seen, n)) return NULL;
		sv_set(seen, n, sv_bool(1));
	}
	return seen;
}

static const char *const NF_FAM[] = { "ipv4", "ipv6", "arp" };
/* A rule reference: <family>:<table>/<chain>/<handle>/<element>, or .../policy (no spaces) */
static int where_ok(const char *w)
{
	static const char *const fam[] = { "inet:", "ip:", "ip6:", "arp:", "bridge:", "netdev:" };
	for (int i = 0; i < 6; i++)
		if (!strncmp(w, fam[i], strlen(fam[i]))) return strchr(w, '/') != NULL;
	return 0;
}
/* /proc/npu/brnf, the npu.ko verdict on bridged frames (lines in any order; other lines are ignored):
 *   gen <n>
 *   bridgefw clear | rules <where> | unknown <why>
 *   bridge <br> members <dev,dev,...>|-
 *   bridge <br> ipv4|ipv6|arp off|pass|filter <where>|unknown <why> [raw_ct]
 *   bridge <br> ipv4|ipv6 guard src <prefix> | guard dst <prefix> | guard dst-local
 *   port <dev> ipv4|ipv6 filter <where>
 * <where> as where_ok; bridgefw rules names the first rule of a bridge, netdev or inet ingress chain
 * (<family>:<table>/<chain>/<handle>) or a base chain policy.
 * {gen, bridgefw = {state, reason}, bridges = {br = {members = {dev}, ipv4 = {state, reason},
 * ipv4_guards = ["src <prefix>", ...], ...}}, ports = {dev = where}};
 * NULL without a gen line or with a bad member list. */
static sv *brnf_parse(const char *raw)
{
	sv *r = sv_obj(), *brs = sv_obj(), *ports = sv_obj();
	sv_set(r, "bridges", brs);
	sv_set(r, "ports", ports);
	for (const char *p = raw; *p; ) {
		size_t k = strcspn(p, "\n");
		char *line = ar_strndup(p, k), *t[8], *sp;
		p += k + (p[k] == '\n');
		int n = 0;
		for (char *s = strtok_r(line, " \t\r", &sp); s && n < 8; s = strtok_r(NULL, " \t\r", &sp)) t[n++] = s;
		if (n == 2 && streq(t[0], "gen")) {
			char *end;
			double g = strtod(t[1], &end);
			if (*end) return NULL;
			sv_set(r, "gen", sv_num(g));
		} else if (n >= 2 && streq(t[0], "bridgefw")) {
			int arg = streq(t[1], "rules") || streq(t[1], "unknown");
			if (n != 2 + arg || (!arg && !streq(t[1], "clear")) || (streq(t[1], "rules") && !where_ok(t[2]))) continue;
			sv *f = sv_obj();
			sv_set(f, "state", sv_str(t[1]));
			if (arg) sv_set(f, "reason", sv_str(t[2]));
			sv_set(r, "bridgefw", f);
		} else if (n == 5 && streq(t[0], "port") && name_ok(t[1]) && (streq(t[2], "ipv4") || streq(t[2], "ipv6")) && streq(t[3], "filter") && where_ok(t[4])) {
			if (!sv_has(ports, t[1])) sv_set(ports, t[1], sv_str(t[4]));
		} else if (n >= 3 && streq(t[0], "bridge") && name_ok(t[1])) {
			sv *br = sv_get(brs, t[1]);
			if (!br) { br = sv_obj(); sv_set(brs, t[1], br); }
			if (streq(t[2], "members") && n <= 4) {
				sv *m = sv_obj();
				for (char *d = n == 4 && !streq(t[3], "-") ? strtok_r(t[3], ",", &sp) : NULL; d; d = strtok_r(NULL, ",", &sp)) {
					if (!name_ok(d)) return NULL;
					sv_set(m, d, sv_bool(1));
				}
				sv_set(br, "members", m);
			} else if ((streq(t[2], "ipv4") || streq(t[2], "ipv6")) && n >= 5 && streq(t[3], "guard")) {
				int local = n == 5 && streq(t[4], "dst-local");
				if (!local && !(n == 6 && (streq(t[4], "src") || streq(t[4], "dst")) && strspn(t[5], "0123456789abcdefABCDEF:./") == strlen(t[5]))) continue;
				sv_push(sv_ensure_arr(br, ar_printf("%s_guards", t[2])), local ? sv_str(t[4]) : sv_strf("%s %s", t[4], t[5]));
			} else if ((streq(t[2], "ipv4") || streq(t[2], "ipv6") || streq(t[2], "arp")) && n >= 4) {
				int arg = streq(t[3], "filter") || streq(t[3], "unknown");
				if ((!arg && !streq(t[3], "off") && !streq(t[3], "pass")) || n < 4 + arg) continue;
				if (streq(t[3], "filter") && !where_ok(t[4])) continue;
				sv *f = sv_obj();
				sv_set(f, "state", sv_str(t[3]));
				if (arg) sv_set(f, "reason", sv_str(t[4]));
				sv_set(br, t[2], f);
			}
		}
	}
	return sv_has(r, "gen") ? r : NULL;
}
static sv *verdict(const char *state, const char *reason)
{
	sv *o = sv_obj();
	sv_set(o, "state", sv_str(state));
	if (reason) sv_set(o, "reason", sv_str(reason));
	return o;
}
/* one verdict for all three families */
static sv *all_families(const char *state, const char *reason)
{
	sv *o = sv_obj();
	for (int k = 0; k < 3; k++) sv_set(o, NF_FAM[k], verdict(state, reason));
	return o;
}
static int same_set(sv *a, sv *b)
{
	if (!sv_istable(a) || !sv_istable(b)) return 0;
	int na, nb;
	const char **ka = sv_sorted_keys(a, &na), **kb = sv_sorted_keys(b, &nb);
	if (na != nb) return 0;
	for (int i = 0; i < na; i++) if (strcmp(ka[i], kb[i])) return 0;
	return 1;
}
/* One bridge's verdict per family {ipv4, ipv6, arp = {state, reason}}.
 * nf NULL: no verdict file; why NULL then means br_netfilter is not loaded (off). */
static sv *ip_filter(sv *nf, const char *why, const char *bridge, sv *actual)
{
	if (!nf) return why ? all_families("unknown", why) : all_families("off", NULL);
	sv *br = sv_get(sv_get(nf, "bridges"), bridge);
	if (!br) return all_families("unknown", "no-verdict");
	/* a verdict holds for the members it was computed with; a port that joined since waits for the next one */
	if (!same_set(sv_get(br, "members"), actual)) return all_families("unknown", "stale");
	sv *o = sv_obj();
	for (int k = 0; k < 3; k++) {
		sv *f = sv_get(br, NF_FAM[k]), *g = sv_get(br, ar_printf("%s_guards", NF_FAM[k]));
		sv_set(o, NF_FAM[k], f ? sv_copy(f) : verdict("unknown", "no-verdict"));
		/* the prefixes whose frames must reach the host for a filter verdict to hold elsewhere */
		if (g && val_is(sv_get(f, "state"), "filter")) sv_set(sv_get(o, NF_FAM[k]), "guards", sv_copy(g));
	}
	return o;
}
static int nf_unknown(sv *ipf)
{
	for (int k = 0; k < 3; k++) if (val_is(sv_get(sv_get(ipf, NF_FAM[k]), "state"), "unknown")) return 1;
	return 0;
}
sv *facts_collect(sv *status, const sysread *sys)
{
	CHECKF(sv_istable(status) && sys, "native L2 facts: invalid source");
	sv *facts = sv_obj(), *devices = sv_obj(), *bridges = sv_obj();
	sv_set(facts, "devices", devices);
	sv_set(facts, "bridges", bridges);
	const char *en = sys->read(sys->ud, "/sys/module/npu/parameters/hwdom_enable");
	if (!en) sv_set(facts, "hwdom_module", sv_bool(0));
	else {
		const char *s = en;
		while (isspace((unsigned char)*s)) s++;
		sv_set(facts, "hwdom_module", (*s == 'Y' || *s == '1') ? sv_bool(1) : sv_str("disabled"));
	}
	/* /proc/sys/net/bridge exists only while br_netfilter is loaded; without it bridged frames never reach iptables */
	const char *nfraw = sys->read(sys->ud, "/proc/npu/brnf");
	sv *nf = nfraw ? brnf_parse(nfraw) : NULL;
	const char *nfwhy = nfraw ? "unreadable" : sv_istable(sys->list(sys->ud, "/proc/sys/net/bridge")) ? "no-verdict" : NULL;
	sv *dump = NULL; int dumped = 0;   /* kernel bridge VLAN table, read once for the filtering bridges */
	int nk; const char **ks = sv_sorted_keys(status, &nk);
	for (int i = 0; i < nk; i++) {
		if (!name_ok(ks[i])) continue;
		sv *d = sv_obj();
		sv_set(d, "owned", sv_bool(owned(sv_get(status, ks[i]))));
		sv_set(devices, ks[i], d);
	}
	for (int i = 0; i < nk; i++) {
		const char *bridge = ks[i];
		sv *s = sv_get(status, bridge);
		if (!name_ok(bridge) || !sv_is(s, SV_OBJ) || !val_is(sv_get(s, "type"), "bridge")) continue;
		const char *root = ar_printf("/sys/class/net/%s", bridge);
		sv *b = sv_obj();
		int vf = boolean(sys, ar_printf("%s/bridge/vlan_filtering", root)), ms = boolean(sys, ar_printf("%s/bridge/multicast_snooping", root));
		if (vf >= 0) sv_set(b, "vlan_filtering", sv_bool(vf));
		/* netifd cannot set it; only a filtering bridge tags with it */
		if (vf == 1 && streq(sys->read(sys->ud, ar_printf("%s/bridge/vlan_protocol", root)), "0x88a8\n")) sv_set(b, "vlan_8021ad", sv_bool(1));
		if (ms >= 0) sv_set(b, "multicast_snooping", sv_bool(ms));
		sv_set(b, "ports_safe", sv_bool(owned(s)));
		stp_bridge_facts(sys, root, b);
		sv_set(bridges, bridge, b);
		sv *declared = member_set(sv_get(s, "bridge-members"));
		sv *actual = member_set(sys->list(sys->ud, ar_printf("%s/brif", root)));
		if (!declared || !actual) sv_set(b, "ports_safe", sv_bool(0));
		/* The kernel's brif list is the membership fact. A declared port missing from it (ip link set ...
		 * nomaster, or not joined yet) is pending in the plan: in no chip group, not bridged by Linux.
		 * A port in it that netifd does not declare (ip link set ... master) is a member like any other.
		 * Each port's own policy is judged for that port alone (brport_ok); a failing port is kept on
		 * the CPU and does not take the other ports of the bridge with it. */
		if (declared && actual) {
			int na; const char **ak = sv_sorted_keys(actual, &na);
			for (int k = 0; k < na; k++) {
				const char *dev = ak[k];
				int ok = !sv_has(declared, dev) || owned(sv_get(status, dev));
				sv *d = sv_get(devices, dev);
				if (!d) { d = sv_obj(); sv_set(d, "owned", sv_bool(0)); sv_set(devices, dev, d); }
				const char *db = sv_gets(d, "bridge");
				if (db) { sv_set(b, "ports_safe", sv_bool(0)); sv_set(sv_get(bridges, db), "ports_safe", sv_bool(0)); }
				else sv_set(d, "bridge", sv_str(bridge));
				const char *path = ar_printf("%s/brif/%s/", root, dev);
				double st = 0, carrier = -1;
				int have = facts_integer(sys, ar_printf("%sstate", path), &st);
				int sp = stp_port_fact(b, dev, (int)st, have);
				if (sp == 0) ok = 0;
				else if (sp == -1 && !(have && (st == 3 || (st == 0 && facts_integer(sys, ar_printf("/sys/class/net/%s/carrier", dev), &carrier) && carrier == 0))))
					ok = 0;
				static const char *T[] = { "learning", "unicast_flood", "multicast_flood", "broadcast_flood" };
				for (int t = 0; t < 4; t++) if (boolean(sys, ar_printf("%s%s", path, T[t])) != 1) ok = 0;
				static const char *Fz[] = { "hairpin_mode", "bpdu_guard", "root_block", "proxyarp", "proxyarp_wifi", "multicast_to_unicast", "multicast_fast_leave" };
				for (int t = 0; t < 7; t++) if (boolean(sys, ar_printf("%s%s", path, Fz[t])) != 0) ok = 0;
				sv *flags = sys->list(sys->ud, path);
				if (!sv_istable(flags)) ok = 0;
				else for (int t = 0; t < sv_len(flags); t++) {
					const char *key = sv_s(sv_at(flags, t));
					if (streq(key, "isolated") || streq(key, "locked") || streq(key, "neigh_suppress"))
						if (boolean(sys, ar_printf("%s%s", path, key)) != 0) ok = 0;
				}
				sv_set(d, "brport_ok", sv_bool(ok));
			}
		}
		sv *ipf = ip_filter(nf, nfwhy, bridge, actual);
		sv_set(b, "ip_filter", ipf);
		int na; const char **ak = actual && !nf_unknown(ipf) ? sv_sorted_keys(actual, &na) : NULL;
		for (int k = 0; ak && k < na; k++) {
			const char *where = sv_gets(sv_get(nf, "ports"), ak[k]);
			if (!where) continue;
			sv *d = sv_get(devices, ak[k]);
			if (!d) { d = sv_obj(); sv_set(d, "owned", sv_bool(0)); sv_set(devices, ak[k], d); }
			sv_set(d, "ip_port_filter", sv_str(where));
		}
		/* the VLANs of a filtering bridge's ports (and of the bridge itself, "self") as the kernel has
		 * them; a failed or incomplete dump leaves the table unknown */
		if (vf == 1 && sys->vlans) {
			if (!dumped) { dump = sys->vlans(); dumped = 1; }
			sv *kv = sv_obj();
			int known = dump && actual && sv_get(dump, bridge);
			if (known) sv_set(kv, bridge, sv_copy(sv_get(dump, bridge)));
			int na; const char **ak = actual ? sv_sorted_keys(actual, &na) : NULL;
			for (int k = 0; known && k < na; k++) {
				sv *l = sv_get(dump, ak[k]);
				if (l) sv_set(kv, ak[k], sv_copy(l)); else known = 0;
			}
			if (known) sv_set(b, "kernel_vlans", kv); else sv_set(b, "kernel_vlans_unknown", sv_bool(1));
		}
	}
	/* read after the bridge members: a verdict published meanwhile leaves this one stale */
	double gen;
	int stale = nf && !(facts_integer(sys, "/sys/module/npu/parameters/brnf_gen", &gen) && gen == sv_n(sv_get(nf, "gen"), -1));
	/* The host bridge firewall (bridge, netdev and inet ingress chains): a switched frame meets none of
	 * them, so the switch may forward only when npu.ko found them empty. */
	sv *bf = sv_get(nf, "bridgefw");
	const char *bfs = sv_gets(bf, "state"), *bfr = sv_gets(bf, "reason");
	int clear = bfs && streq(bfs, "clear") && !stale;
	sv_set(facts, "host_filtering", sv_bool(!clear));
	if (!clear)
		sv_set(facts, "host_filtering_reason", sv_str(!nf || !bfs ? "unknown:no-verdict" : stale ? "unknown:stale" :
							       streq(bfs, "rules") ? bfr : ar_printf("unknown:%s", bfr)));
	if (stale)
		for (int i = 0; i < nk; i++) {
			sv *ipf = sv_get(sv_get(bridges, ks[i]), "ip_filter");
			for (int k = 0; ipf && k < 3; k++) {
				sv *f = sv_get(ipf, NF_FAM[k]);
				if (val_is(sv_get(f, "state"), "pass") || val_is(sv_get(f, "state"), "off")) sv_set(ipf, NF_FAM[k], verdict("unknown", "stale"));
				else sv_set(f, "guards", NULL);
			}
		}
	sv *all = sys->list(sys->ud, "/sys/class/net");
	if (!sv_istable(all)) sv_set(facts, "kernel_bridges_unknown", sv_bool(1));
	else for (int i = 0; i < sv_len(all); i++) {
		const char *br = sv_s(sv_at(all, i));
		sv *members = name_ok(br) ? sys->list(sys->ud, ar_printf("/sys/class/net/%s/brif", br)) : NULL;
		if (!sv_istable(members)) continue;
		for (int k = 0; k < sv_len(members); k++) {
			const char *dev = sv_s(sv_at(members, k));
			if (!name_ok(dev)) continue;
			sv *d = sv_get(devices, dev);
			if (!d) { d = sv_obj(); sv_set(d, "owned", sv_bool(0)); sv_set(devices, dev, d); }
			sv_set(d, "kernel_bridge", sv_str(br));
			if (sv_isnil(sv_get(d, "bridge"))) sv_set(d, "bridge", sv_str(br));
		}
	}
	return facts;
}
