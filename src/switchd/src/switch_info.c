/* Parse NPU tool output (asic info PORT/MIB/ATU lines) into tables. */
#include "l2.h"
#include "switch_info.h"
#include <stdlib.h>
#include <ctype.h>
#include <math.h>

/* kv: (%w[%w_]*)=(%S+), numeric values converted */
static sv *kv(const char *line)
{
	sv *t = sv_obj();
	const char *p = line;
	while (*p) {
		const char *eq = strchr(p, '=');
		if (!eq) break;
		const char *ks = eq;
		while (ks > p && (isalnum((unsigned char)ks[-1]) || ks[-1] == '_')) ks--;
		while (ks < eq && !isalnum((unsigned char)*ks)) ks++;   /* first character must be %w */
		const char *ve = eq + 1;
		while (*ve && !isspace((unsigned char)*ve)) ve++;
		if (ks < eq && ve > eq + 1) {
			char *k = ar_strndup(ks, (size_t)(eq - ks)), *v = ar_strndup(eq + 1, (size_t)(ve - eq - 1));
			double d = tonum(v);
			sv_set(t, k, isnan(d) ? sv_str(v) : sv_num(d));
		}
		p = ve;
	}
	return t;
}
sv *swi_vector(double v)
{
	sv *o = sv_arr();
	for (int i = 0; i <= 10; i++) if (bitset(v, i)) sv_push(o, i == 0 ? sv_str("cpu") : BD->asic_name[i] ? sv_str(BD->asic_name[i]) : sv_nil());
	return o;
}
static const char *iter_line(const char **p, char **line)
{
	while (**p == '\n') (*p)++;
	if (!**p) return NULL;
	const char *e = strchr(*p, '\n');
	size_t n = e ? (size_t)(e - *p) : strlen(*p);
	*line = ar_strndup(*p, n);
	*p += n;
	return *line;
}
sv *swi_atu(const char *text)
{
	sv *out = sv_arr();
	const char *p = text ? text : "";
	char *line;
	while (iter_line(&p, &line)) {
		if (strncmp(line, "ATU ", 4)) continue;
		sv *t = kv(line);
		int trunk = sv_n(sv_get(t, "trunk"), -1) == 1;
		const char *mac = sv_gets(t, "mac");
		int nib = mac && strlen(mac) >= 2 && isxdigit((unsigned char)mac[1]) ? (isdigit((unsigned char)mac[1]) ? mac[1] - '0' : (mac[1] | 32) - 'a' + 10) : -1;
		int mcast = nib >= 0 && nib % 2 == 1;
		double st = sv_n(sv_get(t, "state"), 0);
		const char *kind = mcast ? (st == 7 ? "mc-static" : ar_printf("mc-state-%s", NUMTXT(st))) : st == 14 ? "static" : (st >= 1 && st <= 7) ? "dynamic" : ar_printf("state-%s", NUMTXT(st));
		sv *e = sv_obj();
		sv_set(e, "vid", sv_copy(sv_get(t, "fid")));
		sv_set(e, "mac", sv_copy(sv_get(t, "mac")));
		if (trunk) { sv *a = sv_arr(); sv_push(a, sv_strf("trunk%s", NUMTXT(sv_n(sv_get(t, "ports"), 0)))); sv_set(e, "ports", a); sv_set(e, "trunk", sv_copy(sv_get(t, "ports"))); }
		else sv_set(e, "ports", swi_vector(sv_n(sv_get(t, "ports"), 0)));
		sv_set(e, "type", sv_str(kind));
		if (!mcast && st >= 1 && st <= 7) sv_set(e, "age", sv_num(st));
		sv_set(e, "source", sv_str("asic"));
		sv_push(out, e);
	}
	return out;
}
sv *swi_ports(const char *text)
{
	sv *out = sv_obj();
	const char *p = text ? text : "";
	char *line;
	while (iter_line(&p, &line)) {
		if (strncmp(line, "PORT ", 5)) continue;
		sv *t = kv(line);
		double port = sv_n(sv_get(t, "port"), -1);
		const char *n = port >= 1 && port <= 10 ? BD->asic_name[(int)port] : NULL;
		if (!n) continue;
		sv *e = sv_obj();
		sv_set(e, "link", sv_bool(sv_n(sv_get(t, "link"), -1) == 1));
		sv_set(e, "duplex", sv_copy(sv_get(t, "duplex")));
		sv_set(e, "speed", sv_copy(sv_get(t, "speed")));
		sv_set(e, "forwarding", sv_bool(sv_n(sv_get(t, "state"), -1) == 3));
		sv_set(e, "state", sv_copy(sv_get(t, "state")));
		sv_set(out, n, e);
	}
	return out;
}
sv *swi_mib(const char *text)
{
	sv *out = sv_obj();
	const char *p = text ? text : "";
	char *line;
	while (iter_line(&p, &line)) {
		if (strncmp(line, "MIB ", 4)) continue;
		sv *t = kv(line);
		double port = sv_n(sv_get(t, "port"), -1);
		const char *n = port >= 1 && port <= 10 ? BD->asic_name[(int)port] : NULL;
		if (!n) continue;
		sv_set(t, "port", NULL);
		sv_set(t, "in_octets", sv_num(sv_n(sv_get(t, "in_octets_hi"), 0) * 4294967296.0 + sv_n(sv_get(t, "in_octets_lo"), 0)));
		sv_set(t, "out_octets", sv_num(sv_n(sv_get(t, "out_octets_hi"), 0) * 4294967296.0 + sv_n(sv_get(t, "out_octets_lo"), 0)));
		sv_set(t, "in_octets_hi", NULL); sv_set(t, "in_octets_lo", NULL); sv_set(t, "out_octets_hi", NULL); sv_set(t, "out_octets_lo", NULL);
		sv_set(out, n, t);
	}
	return out;
}
