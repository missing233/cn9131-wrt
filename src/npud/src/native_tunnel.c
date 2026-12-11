/* netifd IPv4-in-IPv6 tunnels. */
#include "npud.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

lt *tun_ip4(const lt *s)
{
	if (!lt_isstr(s)) return NULL;
	lt *c[4];
	if (!lp_matchv(s, "^(%d+)%.(%d+)%.(%d+)%.(%d+)$", c, 4)) return NULL;
	double v[4]; int ok = 1;
	for (int i = 0; i < 4; i++) { lt_str2num(lt_s(c[i]), lt_slen(c[i]), &v[i]); if (v[i] > 255) ok = 0; }
	lp_free(c, 4);
	if (!ok) return NULL;
	return lt_num(((v[0] * 256 + v[1]) * 256 + v[2]) * 256 + v[3]);
}

static lt *split6(const char *t, size_t len, int *bad)
{
	lt *r = lt_tab();
	if (len == 0) return r;
	lbuf b; lb_init(&b); lb_add(&b, t, len); lb_addc(&b, ':');
	lp_gm g; lp_gmatch_init(&g, b.p, b.len, "([^:]*):");
	lt *c[1];
	while (lp_gmatch_next(&g, c, 1)) {
		if (!lp_test(lt_s(c[0]), lt_slen(c[0]), "^%x%x?%x?%x?$")) { lt_unref(c[0]); *bad = 1; break; }
		lt_push(r, c[0]);
	}
	lb_free(&b);
	return r;
}

lt *tun_hex6(const lt *s)
{
	if (!lt_isstr(s) || !lp_test(lt_s(s), lt_slen(s), "^[%x:]+$") || lt_slen(s) < 2) return NULL;
	lt *c[2];
	lt *groups = NULL;
	int bad = 0;
	if (lp_matchv(s, "^(.-)::(.*)$", c, 2)) {
		lt *h = split6(lt_s(c[0]), lt_slen(c[0]), &bad), *t = split6(lt_s(c[1]), lt_slen(c[1]), &bad);
		lp_free(c, 2);
		if (bad || lt_len(h) + lt_len(t) > 7) { lt_unref(h); lt_unref(t); return NULL; }
		groups = lt_tab();
		for (size_t i = 1; i <= lt_len(h); i++) lt_push(groups, lt_ref(lt_geti(h, (double)i)));
		for (size_t i = 0; i < 8 - lt_len(h) - lt_len(t); i++) lt_pushs(groups, "0");
		for (size_t i = 1; i <= lt_len(t); i++) lt_push(groups, lt_ref(lt_geti(t, (double)i)));
		lt_unref(h); lt_unref(t);
	} else {
		groups = split6(lt_s(s), lt_slen(s), &bad);
		if (bad || lt_len(groups) != 8) { lt_unref(groups); return NULL; }
	}
	lbuf b; lb_init(&b);
	for (size_t i = 1; i <= lt_len(groups); i++) {
		lt *g = lt_geti(groups, (double)i);
		for (size_t z = lt_slen(g); z < 4; z++) lb_addc(&b, '0');
		for (const char *p = lt_s(g); *p; p++) lb_addc(&b, (char)((*p >= 'A' && *p <= 'Z') ? *p + 32 : *p));
	}
	lt_unref(groups);
	return lb_lt(&b);
}

static lt *mac(const lt *s)
{
	if (!lt_isstr(s) || !lp_test(lt_s(s), lt_slen(s), "^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$")) return NULL;
	char h[3] = { lt_s(s)[0], lt_s(s)[1], 0 };
	if (strtol(h, NULL, 16) % 2 != 0 || !strcmp(lt_s(s), "00:00:00:00:00:00")) return NULL;
	lbuf b; lb_init(&b);
	for (const char *p = lt_s(s); *p; p++) lb_addc(&b, (char)((*p >= 'A' && *p <= 'Z') ? *p + 32 : *p));
	return lb_lt(&b);
}

lt *tun_parse_link(const lt *text)
{
	if (!lt_isstr(text)) return NULL;
	lt *c[2];
	if (!lp_matchv(text, "ip6tnl ipip6 remote (%S+) local (%S+)", c, 2)) return NULL;
	lt *r = lt_tab();
	lt_set(r, "peer6", c[0]); lt_set(r, "local6", c[1]);
	lt_set(r, "link", lp_match1(lt_s(text), lt_slen(text), "ip6tnl ipip6 remote %S+ local %S+ dev (%S+)"));
	return r;
}

lt *tun_parse_addr4(const lt *text, lt **plen)
{
	*plen = NULL;
	const char *s = lt_isstr(text) ? lt_s(text) : "";
	size_t len = lt_isstr(text) ? lt_slen(text) : 0;
	lp_gm g; lp_gmatch_init(&g, s, len, "inet (%d+%.%d+%.%d+%.%d+)/?(%d*)");
	lt *c[2], *a = NULL; double p = 32; int n = 0;
	while (lp_gmatch_next(&g, c, 2)) {
		n++;
		if (n == 1) { a = lt_ref(c[0]); double d; p = lt_str2num(lt_s(c[1]), lt_slen(c[1]), &d) ? d : 32; }
		lp_free(c, 2);
	}
	if (n != 1) { lt_unref(a); return NULL; }
	*plen = lt_num(p);
	return a;
}

lt *tun_parse_route6(const lt *text, const lt *peer, lt **dev, lt **src)
{
	*dev = *src = NULL;
	const char *s = lt_isstr(text) ? lt_s(text) : "";
	lt *line = lp_match1(s, strlen(s), "^([^\n]+)");
	if (!line) return NULL;
	lt *via = lp_match1(lt_s(line), lt_slen(line), " via (%S+)");
	lt *d = lp_match1(lt_s(line), lt_slen(line), " dev (%S+)");
	lt *sr = lp_match1(lt_s(line), lt_slen(line), " src (%S+)");
	lt_unref(line);
	if (!d) { lt_unref(via); lt_unref(sr); return NULL; }
	*dev = d; *src = sr;
	return via ? via : lt_copy(peer);
}

static int usable(const char *st)
{
	static const char *u[] = { "REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT", "NOARP", NULL };
	for (int i = 0; u[i]; i++) if (!strcmp(st, u[i])) return 1;
	return 0;
}

lt *tun_parse_neigh(const lt *text, lt **state)
{
	*state = NULL;
	const char *s = lt_isstr(text) ? lt_s(text) : "";
	lp_gm g; lp_gmatch_init(&g, s, strlen(s), "[^\n]+");
	lt *ln[1];
	while (lp_gmatch_next(&g, ln, 1)) {
		lt *c[2];
		if (lp_matchv(ln[0], "lladdr (%S+).-%f[%w](%u+)%f[^%w]", c, 2)) {
			lt *m = mac(c[0]);
			if (usable(lt_s(c[1])) && m) { *state = lt_ref(c[1]); lp_free(c, 2); lt_unref(ln[0]); return m; }
			lt_unref(m);
			lp_free(c, 2);
		}
		lt_unref(ln[0]);
	}
	return NULL;
}

lt *tun_parse_fmr(const lt *text)
{
	lt *r = lt_tab(), *v = lt_tab();
	const char *s = lt_isstr(text) ? lt_s(text) : "";
	lp_gm g; lp_gmatch_init(&g, s, strlen(s), "RULE_(%d+_[%u%d]+)=([^\n]*)");
	lt *c[2];
	while (lp_gmatch_next(&g, c, 2)) {
		lt *a = lp_gsub(lt_s(c[1]), lt_slen(c[1]), "^'", "", -1, NULL);
		lt *b = lp_gsub(lt_s(a), lt_slen(a), "'$", "", -1, NULL);
		lt_unref(a);
		lt_setk(v, lt_ref(c[0]), b);
		lp_free(c, 2);
	}
	for (int i = 1; i <= 64; i++) {
		char k[32];
		snprintf(k, sizeof(k), "%d_FMR", i);
		const char *f = lt_gets(v, k);
		if (f && !strcmp(f, "1")) {
			snprintf(k, sizeof(k), "%d_IPV4PREFIX", i);
			lt *p = lt_get(v, k);
			snprintf(k, sizeof(k), "%d_PREFIX4LEN", i);
			lt *ln = lt_tonumber(lt_get(v, k));
			lt *n = tun_ip4(p);
			int ok = n && ln && lt_n(ln) >= 0 && lt_n(ln) <= 32;
			if (ok) { char nb[32]; lt_push(r, lt_strf("%s/%s", lt_s(p), lt_numfmt(lt_n(ln), nb))); }
			lt_unref(n); lt_unref(ln);
			if (!ok) { lt_unref(r); lt_unref(v); return NULL; }
		}
	}
	lt_unref(v);
	lt_sort_strings(r);
	return r;
}

/* BMR port set as "offset/psidlen/psid" (l3dev bind "psid ..."), NULL when the rule
 * leaves the CE the whole address. mapcalc prints the PSID only through PORTSETS: the
 * first range start carries it in bits offset..offset+psidlen-1. */
lt *tun_parse_psid(const lt *text)
{
	const char *s = lt_isstr(text) ? lt_s(text) : "";
	lt *k = lp_match1(s, strlen(s), "RULE_BMR=(%d+)");
	if (!k) return NULL;
	char pat[64]; lt *r = NULL;
	snprintf(pat, sizeof(pat), "RULE_%s_PSIDLEN=(%%d+)", lt_s(k));
	lt *lenv = lp_match1(s, strlen(s), pat);
	snprintf(pat, sizeof(pat), "RULE_%s_OFFSET=(%%d+)", lt_s(k));
	lt *offv = lp_match1(s, strlen(s), pat);
	snprintf(pat, sizeof(pat), "RULE_%s_PORTSETS='?(%%d+)%%-", lt_s(k));
	lt *first = lp_match1(s, strlen(s), pat);
	double len = 0, off = 0, p0 = 0;
	if (lenv) lt_str2num(lt_s(lenv), lt_slen(lenv), &len);
	if (offv) lt_str2num(lt_s(offv), lt_slen(offv), &off);
	if (first) lt_str2num(lt_s(first), lt_slen(first), &p0);
	if (len >= 1 && len <= 16 && off + len <= 16 && first) {
		unsigned psid = ((unsigned)p0 >> (16 - (unsigned)off - (unsigned)len)) & ((1u << (unsigned)len) - 1);
		r = lt_strf("%u/%u/%u", (unsigned)off, (unsigned)len, psid);
	}
	lt_unref(k); lt_unref(lenv); lt_unref(offv); lt_unref(first);
	return r;
}

lt *tun_hex32(double n) { return lt_strf("0x%04x%04x", (unsigned)floor(n / 65536), (unsigned)fmod(n, 65536)); }

static lt *no(const char *reason) { lt *r = lt_tab(); lt_set(r, "ready", LT_FALSE); lt_sets(r, "reason", reason); return r; }

lt *tun_observe(const lt *iface, const lt *s, const lt *k)
{
	if (!lt_istab(s) || lt_get(s, "up") != LT_TRUE || lt_get(s, "pending") == LT_TRUE) return no("interface-not-ready");
	const char *proto = lt_gets(s, "proto");
	if (!proto || (strcmp(proto, "ipip6") && strcmp(proto, "dslite") && strcmp(proto, "map"))) return no("unsupported-proto");
	lt *l3 = lt_get(s, "l3_device");
	if (!lt_isstr(l3) || !lp_test(lt_s(l3), lt_slen(l3), "^[%w_.%-]+$") || lt_slen(l3) > 15) return no("invalid-devices");
	lt *link = tun_parse_link(lt_get(k, "link"));
	if (!link) return no("tunnel-not-ip6tnl");
	lt *plen;
	lt *local4 = tun_parse_addr4(lt_get(k, "addr4"), &plen);
	lt *r = NULL;
	lt *nh = NULL, *under = NULL, *src = NULL, *l6 = NULL, *p6 = NULL, *peer_mac = NULL, *state = NULL, *own = NULL, *boot = NULL;
	lt *net = NULL, *fmr = NULL, *local6 = NULL, *psid = NULL;
	if (!local4) { r = no("ipv4-not-ready"); goto out; }
	nh = tun_parse_route6(lt_get(k, "route6"), lt_get(link, "peer6"), &under, &src);
	if (!under) { r = no("no-ipv6-route-to-peer"); goto out; }
	if (lt_get(link, "link") && !lt_eq(lt_get(link, "link"), under)) { r = no("tunnel-link-mismatch"); goto out; }
	local6 = lt_ref(lt_get(link, "local6"));
	if (lt_isstr(local6) && (!strcmp(lt_s(local6), "any") || !strcmp(lt_s(local6), "::"))) { lt_unref(local6); local6 = lt_ref(src); }
	l6 = tun_hex6(local6); p6 = tun_hex6(lt_get(link, "peer6"));
	if (!l6 || !p6) { r = no("invalid-ipv6"); goto out; }
	peer_mac = tun_parse_neigh(lt_get(k, "neigh"), &state);
	if (!peer_mac) {
		r = no("neighbor-unresolved");
		lt_set(r, "nexthop6", lt_ref(nh));
		lt_set(r, "probe_device", lt_ref(under));
		goto out;
	}
	{
		lt *mtu = lt_tonumber(lt_get(k, "mtu")), *index = lt_tonumber(lt_get(k, "l3_ifindex")), *uindex = lt_tonumber(lt_get(k, "under_ifindex"));
		own = mac(lt_get(k, "under_mac"));
		lt *bt = lt_get(k, "boot_id");
		boot = lp_match1(lt_isstr(bt) ? lt_s(bt) : "", lt_isstr(bt) ? lt_slen(bt) : 0, "^%s*([%x%-]+)%s*$");
		if (!mtu || lt_n(mtu) < 1280 || lt_n(mtu) > 1460 || !index || !uindex || !own || !boot || lt_slen(boot) != 36) {
			lt_unref(mtu); lt_unref(index); lt_unref(uindex);
			r = no("kernel-device-not-ready"); goto out;
		}
		net = tun_ip4(local4);
		if (!net) { lt_unref(mtu); lt_unref(index); lt_unref(uindex); r = no("invalid-ipv4"); goto out; }
		fmr = lt_tab();
		if (!strcmp(proto, "map")) {
			lt_unref(fmr);
			fmr = tun_parse_fmr(lt_get(k, "map_rules"));
			if (!fmr) { lt_unref(mtu); lt_unref(index); lt_unref(uindex); r = no("invalid-map-rules"); goto out; }
			psid = tun_parse_psid(lt_get(k, "map_rules"));
		}
		r = lt_tab();
		lt_set(r, "ready", LT_TRUE); lt_sets(r, "kind", "tunnel"); lt_sets(r, "proto", proto);
		lt_set(r, "interface", lt_copy(iface)); lt_set(r, "l3_device", lt_copy(l3)); lt_set(r, "device", lt_ref(under));
		lt_set(r, "ifindex", lt_ref(index)); lt_set(r, "underlay_ifindex", lt_ref(uindex)); lt_set(r, "mtu", lt_ref(mtu));
		lt_set(r, "local_mac", lt_ref(own)); lt_set(r, "peer_mac", lt_ref(peer_mac)); lt_set(r, "nexthop6", lt_ref(nh));
		lt_set(r, "local6", lt_ref(local6)); lt_set(r, "peer6", lt_copy(lt_get(link, "peer6")));
		lt_set(r, "local6_hex", lt_ref(l6)); lt_set(r, "peer6_hex", lt_ref(p6)); lt_set(r, "local4", lt_ref(local4));
		lt_sets(r, "peer4", "192.0.0.1");
		lt_set(r, "fmr", lt_ref(fmr)); lt_set(r, "boot_id", lt_ref(boot));
		if (psid) lt_set(r, "psid", lt_ref(psid));
		lt *idl = lt_tab();
		lt *parts[] = { boot, (lt *)iface, (lt *)lt_get(s, "proto"), l3, index, under, uindex, mtu, own, peer_mac, nh, local6, lt_get(link, "peer6"), local4 };
		for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); i++) { lt *cp = lt_copy(parts[i]); lt_push(idl, cp ? cp : lt_str("")); }
		lt_push(idl, lt_concat(fmr, ","));
		if (psid) lt_push(idl, lt_ref(psid));
		lt_set(r, "identity", lt_concat(idl, "|"));
		lt_unref(idl);
		lt_unref(mtu); lt_unref(index); lt_unref(uindex);
	}
out:
	lt_unref(link); lt_unref(local4); lt_unref(plen); lt_unref(nh); lt_unref(under); lt_unref(src); lt_unref(l6); lt_unref(p6);
	lt_unref(peer_mac); lt_unref(state); lt_unref(own); lt_unref(boot); lt_unref(net);
	lt_unref(fmr); lt_unref(local6); lt_unref(psid);
	return r;
}

lt *tun_stable(const lt *first, const lt *last)
{
	if (!lt_truthy(lt_get(first, "ready"))) return lt_ref((lt *)first);
	if (!lt_truthy(lt_get(last, "ready"))) return lt_ref((lt *)last);
	if (lt_eq(lt_get(first, "identity"), lt_get(last, "identity"))) return lt_ref((lt *)last);
	return no("binding-changed");
}
