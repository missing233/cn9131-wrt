/* info, lag and qos tools. The LAG watcher loop is "lag tick": USFP's control thread must not loop,
 * switchd calls it on link events. */
#ifdef XGS_FREESTANDING
typedef unsigned long size_t;
typedef __builtin_va_list va_list;
#define va_start __builtin_va_start
#define va_end __builtin_va_end
extern int vsnprintf(char *, size_t, const char *, va_list);
extern int snprintf(char *, size_t, const char *, ...);
extern void *memset(void *, int, size_t), *memcpy(void *, const void *, size_t);
extern int strcmp(const char *, const char *);
extern size_t strlen(const char *);
extern unsigned long strtoul(const char *, char **, int);
extern double strtod(const char *, char **);
extern int strncmp(const char *, const char *, size_t), sscanf(const char *, const char *, ...);
extern char *strchr(const char *, int), *strcpy(char *, const char *);
#define NULL ((void *)0)
#else
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#endif
#include "asic_cmd.h"

static char E[512], herr[192];
static const asic_hw *H;
static int failf(const char *fmt, ...) { va_list ap; va_start(ap, fmt); vsnprintf(E, sizeof E, fmt, ap); va_end(ap); return -1; }
#define CK(c, msg) do { if (!(c)) return failf("%s", msg); } while (0)
#define TRY(x) do { if ((x) < 0) return -1; } while (0)
#define HW(call) do { herr[0] = 0; if (call) return failf("%s", herr); } while (0)
#define NOFN(f) do { if (!H->f) return failf("ASIC library lacks " #f); } while (0)

typedef struct { char *p; int n, len, overflow; } obuf;
static obuf O;
static void out(const char *fmt, ...)
{
	if (O.len >= O.n) return;
	va_list ap; va_start(ap, fmt);
	int k = vsnprintf(O.p + O.len, (size_t)(O.n - O.len), fmt, ap);
	va_end(ap);
	if (k > 0) O.len += k;
	if (O.len >= O.n) { O.len = O.n - 1; O.overflow = 1; }
}
/* tonumber (decimal, 0x hex, float); non-number -> 0 and *ok=0. Integer values only. */
static long num(const char *s, int *ok)
{
	*ok = 0;
	if (!s || !*s) return 0;
	char *e;
	double d;
	if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) d = (double)strtoul(s + 2, &e, 16);
	else d = strtod(s, &e);
	while (*e == ' ' || *e == '\t') e++;
	if (*e || e == s) return 0;
	if (d != (double)(long)d) return 0;
	*ok = 1;
	return (long)d;
}
static int rd(int p, int r, int *v) { HW(H->read(H->ud, p, r, v, herr)); return 0; }
static int wr(int p, int r, int v) { HW(H->write(H->ud, p, r, v, herr)); return 0; }

static const char *SPEED(int sp)
{
	switch (sp) { case 0: return "10"; case 1: return "100"; case 5: return "200"; case 2: return "1000"; case 3: return "10000"; case 6: return "2500"; case 7: return "5000"; }
	return "unknown";
}
static const struct { const char *n; int c; } MIB[] = {
	{ "in_octets_lo", 0 }, { "in_octets_hi", 1 }, { "in_bad_octets", 2 }, { "in_unicast", 4 }, { "in_broadcast", 6 }, { "in_multicast", 7 },
	{ "in_pause", 22 }, { "in_undersize", 24 }, { "in_fragments", 25 }, { "in_oversize", 26 }, { "in_jabber", 27 }, { "in_rx_err", 28 }, { "in_fcs_err", 29 },
	{ "out_octets_lo", 14 }, { "out_octets_hi", 15 }, { "out_unicast", 16 }, { "out_multicast", 18 }, { "out_broadcast", 19 }, { "out_pause", 21 },
	{ "out_fcs_err", 3 }, { "collisions", 30 }, { "late", 31 }, { "excessive", 17 },
	{ "in_discards", 0x20 }, { "in_filtered", 0x21 }, { "in_accepted", 0x22 }, { "in_da_unknown", 0x2e },
};
static int port_arg(const char *s, int *p) { int ok; long n = num(s, &ok); CK(ok && n >= 1 && n <= 10, "port 1..10"); *p = (int)n; return 0; }
static int hexv(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
static int mac_arg(const char *s, int m[3])
{
	int b[6];
	CK(s && strlen(s) == 17, "invalid MAC");
	for (int i = 0; i < 6; i++) {
		int h = hexv(s[3 * i]), l = hexv(s[3 * i + 1]);
		CK(h >= 0 && l >= 0 && (i == 5 || s[3 * i + 2] == ':'), "invalid MAC");
		b[i] = h * 16 + l;
	}
	m[0] = b[0] << 8 | b[1]; m[1] = b[2] << 8 | b[3]; m[2] = b[4] << 8 | b[5];
	return 0;
}
static int info_main(int argc, char **arg)
{
	const char *cmd = argc > 0 ? arg[0] : "";
#define A(i) (argc > (i) ? arg[i] : NULL)
#define IS(i, s) (A(i) && !strcmp(A(i), s))
	int ok;
	if (!strcmp(cmd, "ports")) {
		for (int p = 1; p <= 10; p++) {
			int s, st; TRY(rd(p, 0, &s)); TRY(rd(p, 4, &st));
			int sp = ((s & 0x2000) >> 11) | ((s & 0x300) >> 8);
			out("PORT port=%d link=%d duplex=%s speed=%s state=%d raw=%d\n", p, (s >> 11) & 1, ((s >> 10) & 1) ? "full" : "half", SPEED(sp), st & 3, s);
		}
	} else if (!strcmp(cmd, "mib")) {
		NOFN(stats_read);
		for (int i = 1; i < argc; i++) {
			int p; TRY(port_arg(arg[i], &p));
			out("MIB port=%d", p);
			for (size_t k = 0; k < sizeof MIB / sizeof *MIB; k++) { long long v; HW(H->stats_read(H->ud, p, MIB[k].c, &v, herr)); out("%s%s=%lld", k ? " " : " ", MIB[k].n, v); }
			out("\n");
		}
	} else if (!strcmp(cmd, "atu")) {
		NOFN(atu_next);
		for (int i = 1; i < argc; i++) {
			long fid = num(arg[i], &ok);
			CK(ok && fid >= 1 && fid <= 4094, "FID 1..4094");
			int m[3] = { 65535, 65535, 65535 };
			for (int k = 0; k < 4096; k++) {
				int state, ports, trunk, mac[3];
				HW(H->atu_next(H->ud, (int)fid, m, &state, &ports, &trunk, mac, herr));
				if (state == 0) break;
				out("ATU fid=%ld mac=%02x:%02x:%02x:%02x:%02x:%02x ports=%d state=%d trunk=%d\n", fid, mac[0] >> 8, mac[0] & 255, mac[1] >> 8, mac[1] & 255, mac[2] >> 8, mac[2] & 255, ports, state, trunk);
				m[0] = mac[0]; m[1] = mac[1]; m[2] = mac[2];
				if (m[0] == 65535 && m[1] == 65535 && m[2] == 65535) break;
			}
		}
	} else if (!strcmp(cmd, "age")) {
		NOFN(atu_age);
		int u;
		if (A(1)) { long x = num(A(1), &ok); HW(H->atu_age(H->ud, 1, (int)x, &u, herr)); }
		else HW(H->atu_age(H->ud, 0, 0, &u, herr));
		out("AGE units=%d\n", u);
	} else if (!strcmp(cmd, "mac")) {
		NOFN(atu_load);
		long fid = num(A(2), &ok);
		int m[3]; TRY(mac_arg(A(3), m));
		if (IS(1, "add")) {
			long vec = num(A(4), &ok); CK(ok && vec >= 1 && vec <= 2047, "port vector");
			long st = A(5) ? num(A(5), &ok) : 14; if (!A(5)) ok = 1;
			CK(ok && (st == 14 || (st >= 1 && st <= 7)), "entry state");
			HW(H->atu_load(H->ud, (int)fid, m, (int)vec, (int)st, herr));
		} else if (IS(1, "mcadd")) {
			long vec = num(A(4), &ok); CK(ok && vec >= 1 && vec <= 2047, "port vector");
			CK((m[0] & 0x0100) != 0, "multicast MAC required");
			HW(H->atu_load(H->ud, (int)fid, m, (int)vec, 7, herr));
		} else if (IS(1, "del")) HW(H->atu_load(H->ud, (int)fid, m, 0, 0, herr));
		else return failf("mac add|mcadd|del");
		out("MAC ok\n");
	} else if (!strcmp(cmd, "mcport")) {
		if (IS(1, "get")) {
			out("MCPORT ");
			for (int p = 1; p <= 10; p++) { int r; TRY(rd(p, 4, &r)); out(p > 1 ? ",%d" : "%d", ((r >> 10) & 1) * 2 + ((r >> 3) & 1)); }
			out("\n");
		} else if (IS(1, "set")) {
			CK(argc == 12, "mcport set V1..V10");
			for (int p = 1; p <= 10; p++) {
				long x = num(arg[1 + p], &ok); CK(ok && x >= 0 && x <= 3, "value 0..3");
				int r; TRY(rd(p, 4, &r));
				int nv = (r & ~0x0408) | (((x >> 1) & 1) << 10) | ((x & 1) << 3);
				if (nv != r) TRY(wr(p, 4, nv));
			}
			out("MCPORT ok\n");
		} else return failf("mcport get|set");
	} else if (!strcmp(cmd, "pirl")) {
		NOFN(pirl_read);
		int p; TRY(port_arg(A(2), &p));
		long r = num(A(3), &ok); CK(ok && r >= 0 && r <= 7, "resource 0..7");
		if (IS(1, "get")) {
			out("PIRL port=%d res=%ld words=", p, r);
			for (int i = 0; i <= 8; i++) { int w; HW(H->pirl_read(H->ud, p, (int)r, i, &w, herr)); out(i ? ",%d" : "%d", w); }
			out("\n");
		} else if (IS(1, "set")) {
			CK(argc == 13, "nine words required");
			int w[9];
			for (int i = 0; i <= 8; i++) { long v = num(arg[4 + i], &ok); CK(ok && v >= 0 && v <= 65535, "word"); w[i] = (int)v; }
			for (int i = 1; i <= 8; i++) HW(H->pirl_write(H->ud, p, (int)r, i, w[i], herr));
			HW(H->pirl_write(H->ud, p, (int)r, 0, w[0], herr));
			out("PIRL ok\n");
		} else if (IS(1, "clear")) {
			HW(H->pirl_write(H->ud, p, (int)r, 0, 0, herr));
			for (int i = 1; i <= 8; i++) HW(H->pirl_write(H->ud, p, (int)r, i, 0, herr));
			HW(H->pirl_init(H->ud, p, (int)r, herr));
			out("PIRL ok\n");
		} else if (IS(1, "init")) { HW(H->pirl_init(H->ud, p, (int)r, herr)); out("PIRL ok\n"); }
		else return failf("pirl get|set|clear|init");
	} else if (!strcmp(cmd, "rsvd")) {
		NOFN(policy_read);
		if (IS(1, "get")) {
			out("RSVD ");
			for (int p = 1; p <= 10; p++) { int v; HW(H->policy_read(H->ud, p, 0x20, &v, herr)); out(p > 1 ? ",%d" : "%d", v); }
			out("\n");
		} else if (IS(1, "set")) {
			CK(argc == 12, "rsvd set P1..P10");
			for (int p = 1; p <= 10; p++) {
				long x = num(arg[1 + p], &ok); CK(ok && x >= 0 && x <= 255, "bitmap");
				int v; HW(H->policy_read(H->ud, p, 0x20, &v, herr));
				if (v != x) HW(H->policy_write(H->ud, p, 0x20, (int)x, herr));
			}
			out("RSVD ok\n");
		} else return failf("rsvd get|set");
	} else if (!strcmp(cmd, "mirror")) {
		NOFN(egress_monitor);
#define SOURCES(inm, egm) do { for (int p = 1; p <= 10; p++) { int r; TRY(rd(p, 8, &r)); int nv = (r & ~0x30) | (((inm) >> p) & 1) * 0x10 | (((egm) >> p) & 1) * 0x20; if (nv != r) TRY(wr(p, 8, nv)); } } while (0)
#define DESTS(emd, imd) do { int o_; HW(H->egress_monitor(H->ud, 1, (emd), &o_, herr)); for (int p = 1; p <= 10; p++) HW(H->policy_write(H->ud, p, 0x30, (imd)[p], herr)); } while (0)
		if (IS(1, "get")) {
			int imd[11], inm = 0, egm = 0;
			for (int p = 1; p <= 10; p++) {
				HW(H->policy_read(H->ud, p, 0x30, &imd[p], herr));
				int r; TRY(rd(p, 8, &r));
				if (r & 0x10) inm |= 1 << p;
				if (r & 0x20) egm |= 1 << p;
			}
			int emd; HW(H->egress_monitor(H->ud, 0, 0, &emd, herr));
			out("MIRROR emd=%d imd=", emd);
			for (int p = 1; p <= 10; p++) out(p > 1 ? ",%d" : "%d", imd[p]);
			out(" in=%d eg=%d\n", inm, egm);
		} else if (IS(1, "set")) {
			int ok1, ok2, ok3;
			long d = num(A(2), &ok1), inm = num(A(3), &ok2), egm = num(A(4), &ok3);
			CK(ok1 && d >= 1 && d <= 10 && ok2 && ok3 && inm <= 2046 && egm <= 2046, "mirror set DEST INMASK EGMASK");
			CK(((inm | egm) & (1 << d)) == 0, "destination cannot be a source");
			SOURCES(0, 0);
			int imd[11]; for (int p = 1; p <= 10; p++) imd[p] = inm != 0 ? (int)d : 31;
			DESTS(egm != 0 ? (int)d : 31, imd);
			SOURCES((int)inm, (int)egm);
			out("MIRROR ok\n");
		} else if (IS(1, "restore")) {
			CK(argc == 15, "mirror restore EMD IMD1..IMD10 INMASK EGMASK");
			int imd[11]; for (int p = 1; p <= 10; p++) imd[p] = (int)num(arg[2 + p], &ok);
			SOURCES(0, 0);
			DESTS((int)num(arg[2], &ok), imd);
			int inm = (int)num(arg[13], &ok), egm = (int)num(arg[14], &ok);
			SOURCES(inm, egm);
			out("MIRROR ok\n");
		} else return failf("mirror get|set|restore");
#undef SOURCES
#undef DESTS
	} else if (!strcmp(cmd, "flush")) {
		int p; TRY(port_arg(A(1), &p));
		long fid = A(2) ? num(A(2), &ok) : 0; if (!A(2)) ok = 1;
		CK(ok && fid >= 0 && fid <= 4094, "FID 0..4094");
		NOFN(atu_flush_port);
		HW(H->atu_flush_port(H->ud, p, (int)fid, herr));
		out("FLUSH ok port=%d\n", p);
	} else if (!strcmp(cmd, "serdes")) return failf("serdes is maintenance-only (use xgs-asic-info.lua over ssh)");
	else return failf("usage: ports | mib PORT... | atu FID... | age [UNITS] | mac add|del ... | flush PORT [FID] | pirl get|set|init ... | batch CMD / CMD ...");
	return 0;
#undef A
#undef IS
}
static int info(int argc, char **arg)
{
	if (argc > 0 && !strcmp(arg[0], "batch")) {
		int s = 1;
		for (int i = 1; i <= argc; i++) {
			if (i == argc || !strcmp(arg[i], "/")) { if (i > s) TRY(info_main(i - s, arg + s)); s = i + 1; }
		}
		out("BATCH ok\n");
		return 0;
	}
	return info_main(argc, arg);
}

static const int LTABLE[8][8] = {
	{ 0xff }, { 0x0f, 0xf0 }, { 0x07, 0x38, 0xc0 }, { 0x03, 0x0c, 0x30, 0xc0 }, { 0x03, 0x0c, 0x30, 0x40, 0x80 },
	{ 0x03, 0x0c, 0x10, 0x20, 0x40, 0x80 }, { 0x03, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80 }, { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80 } };
typedef struct { int have[16], mask[16], members[16][10], nm[16], seen; } lplan;
static int lparse_line_digits(const char *s, long *v) { int ok = 1; *v = 0; if (!*s) return 0; for (; *s; s++) { if (*s < '0' || *s > '9') return 0; if (*v < 100000000) *v = *v * 10 + (*s - '0'); } return ok; }
static int lag_parse(const char *raw, lplan *pl)
{
	memset(pl, 0, sizeof *pl);
	CK(strlen(raw) <= 65536, "file too large");
	int first = 1, ended = 0;
	for (const char *p = raw; *p;) {
		while (*p == '\r' || *p == '\n') p++;
		if (!*p) break;
		const char *e = p; while (*e && *e != '\r' && *e != '\n') e++;
		char line[256]; size_t l = (size_t)(e - p); if (l > 255) l = 255; memcpy(line, p, l); line[l] = 0; p = e;
		CK(!ended, "data follows END");
		if (first) { CK(!strcmp(line, "XGS_LAG_PLAN_1"), "protocol version"); first = 0; continue; }
		if (!strcmp(line, "END")) { ended = 1; continue; }
		long id, m;
		char a[64] = "", b[64] = "";
		int ok = !strncmp(line, "LAG ", 4);
		if (ok) {
			const char *q = line + 4, *sp = strchr(q, ' ');
			ok = sp && (size_t)(sp - q) < sizeof a && strlen(sp + 1) < sizeof b;
			if (ok) { memcpy(a, q, (size_t)(sp - q)); a[sp - q] = 0; strcpy(b, sp + 1); ok = lparse_line_digits(a, &id) && lparse_line_digits(b, &m); }
		}
		CK(ok, "invalid record");
		CK(id <= 15 && m >= 2 && m <= 2046 && (m & 1) == 0 && !pl->have[id], "invalid LAG record");
		CK((pl->seen & m) == 0, "port in two LAGs");
		pl->seen |= (int)m;
		int n = 0;
		for (int q = 1; q <= 10; q++) if ((m >> q) & 1) pl->members[id][n++] = q;
		CK(n <= 8, "more than 8 members");
		pl->have[id] = 1; pl->mask[id] = (int)m; pl->nm[id] = n;
	}
	CK(ended, "incomplete plan");
	return 0;
}
static int links(int link[11], int st[11])
{
	for (int p = 1; p <= 10; p++) {
		int a, b; HW(H->lag_read(H->ud, p, 0, &a, herr)); link[p] = (a >> 11) & 1;
		HW(H->lag_read(H->ud, p, 4, &b, herr)); st[p] = b & 3;
	}
	return 0;
}
static void lmasks(const lplan *pl, const int link[11], const int st[11], int m[8])
{
	for (int i = 0; i < 8; i++) m[i] = 2047 & ~pl->seen;
	for (int id = 0; id < 16; id++) {
		if (!pl->have[id]) continue;
		int a[8], na = 0;
		for (int k = 0; k < pl->nm[id]; k++) { int p = pl->members[id][k]; if (link[p] == 1 && st[p] == 3) a[na++] = p; }
		int n = na < 8 ? na : 8;
		for (int nth = 0; nth < na; nth++) {
			int b = n > 0 ? LTABLE[n - 1][nth < 8 ? nth : 7] : 0;
			if (nth >= 8) b = 0;
			for (int i = 0; i < 8; i++) if ((b >> i) & 1) m[i] |= 1 << a[nth];
		}
	}
}
typedef struct { int ctl1[11], link[11], state[11], masks[8], maps[16], misc; } lstate;
static int lag_state(lstate *s)
{
	TRY(links(s->link, s->state));
	for (int p = 1; p <= 10; p++) HW(H->lag_ctl1(H->ud, p, 0, 0, 0, &s->ctl1[p], herr));
	for (int n = 0; n < 8; n++) HW(H->lag_mask(H->ud, n, 0, 0, 0, &s->masks[n], herr));
	for (int id = 0; id < 16; id++) HW(H->lag_map(H->ud, id, 0, 0, &s->maps[id], herr));
	HW(H->lag_read(H->ud, 28, 0x1d, &s->misc, herr));
	return 0;
}
static void lag_encode(const lstate *s)
{
	out("XGS_LAG_STATE_1\n");
	for (int p = 1; p <= 10; p++) out("PORT %d %d %d %d\n", p, s->ctl1[p], s->link[p], s->state[p]);
	for (int n = 0; n < 8; n++) out("MASK %d %d\n", n, s->masks[n]);
	for (int id = 0; id < 16; id++) out("MAP %d %d\n", id, s->maps[id]);
	out("MISC %d\nEND\n", s->misc);
}
static int lag_write_state(const lstate *s)
{
	int x;
	for (int p = 1; p <= 10; p++) HW(H->lag_ctl1(H->ud, p, 1, 0, 0, &x, herr));
	for (int n = 0; n < 8; n++) HW(H->lag_mask(H->ud, n, 1, (s->masks[n] >> 11) & 1, s->masks[n] & 2047, &x, herr));
	for (int id = 0; id < 16; id++) HW(H->lag_map(H->ud, id, 1, s->maps[id], &x, herr));
	for (int p = 1; p <= 10; p++) { int c = s->ctl1[p]; HW(H->lag_ctl1(H->ud, p, 1, (c >> 14) & 1, (c >> 8) & 15, &x, herr)); }
	return 0;
}
static int lag_parse_state(const char *raw, lstate *s)
{
	memset(s, 0, sizeof *s);
	size_t L = strlen(raw);
	CK(!strncmp(raw, "XGS_LAG_STATE_1\n", 16) && L >= 5 && !strcmp(raw + L - 5, "\nEND\n"), "invalid LAG state");
	int hp[11] = { 0 }, hm[8] = { 0 }, hmap[16] = { 0 };
	for (const char *p = raw; *p;) {
		while (*p == '\n') p++;
		if (!*p) break;
		const char *e = p; while (*e && *e != '\n') e++;
		char line[128]; size_t l = (size_t)(e - p); if (l > 127) l = 127; memcpy(line, p, l); line[l] = 0; p = e;
		unsigned a, b, c, d; char tail;
		if (sscanf(line, "PORT %u %u %1u %1u%c", &a, &b, &c, &d, &tail) == 4 && a <= 10) { s->ctl1[a] = (int)b; hp[a] = 1; }
		else if (sscanf(line, "MASK %u %u%c", &a, &b, &tail) == 2 && a < 8) { s->masks[a] = (int)b; hm[a] = 1; }
		else if (sscanf(line, "MAP %u %u%c", &a, &b, &tail) == 2 && a < 16) { s->maps[a] = (int)b; hmap[a] = 1; }
	}
	for (int p = 1; p <= 10; p++) CK(hp[p], "missing port");
	for (int n = 0; n < 8; n++) CK(hm[n] && s->masks[n] <= 4095, "missing mask");
	for (int id = 0; id < 16; id++) CK(hmap[id] && s->maps[id] <= 2047, "missing map");
	return 0;
}
static int lag_program(const lplan *pl)
{
	int x, link[11], st[11], m[8], lagof[11];
	for (int id = 0; id < 16; id++) HW(H->lag_map(H->ud, id, 1, pl->have[id] ? pl->mask[id] : 0, &x, herr));
	TRY(links(link, st));
	lmasks(pl, link, st, m);
	for (int n = 0; n < 8; n++) HW(H->lag_mask(H->ud, n, 1, 1, m[n], &x, herr));
	for (int p = 0; p <= 10; p++) lagof[p] = -1;
	for (int id = 0; id < 16; id++) for (int k = 0; k < pl->nm[id]; k++) lagof[pl->members[id][k]] = id;
	for (int p = 1; p <= 10; p++) {
		if (lagof[p] >= 0) HW(H->lag_ctl1(H->ud, p, 1, 1, lagof[p], &x, herr));
		else HW(H->lag_ctl1(H->ud, p, 1, 0, 0, &x, herr));
	}
	for (int p = 1; p <= 10; p++) {
		int c; HW(H->lag_ctl1(H->ud, p, 0, 0, 0, &c, herr));
		if (lagof[p] >= 0) { if (!(((c >> 14) & 1) == 1 && ((c >> 8) & 15) == lagof[p])) return failf("trunk bit readback mismatch on port %d", p); }
		else if ((c >> 14) & 1) return failf("port %d still in a trunk", p);
	}
	for (int id = 0; id < 16; id++) { int v; HW(H->lag_map(H->ud, id, 0, 0, &v, herr)); if (v != (pl->have[id] ? pl->mask[id] : 0)) return failf("trunk mapping readback mismatch %d", id); }
	return 0;
}
static int lag(int argc, char **arg, const char *text)
{
	CK(H->lag_read, "LAG library not available");
	const char *cmd = argc > 0 ? arg[0] : "";
	static lplan pl; static lstate st, saved;
	if (!strcmp(cmd, "get")) { TRY(lag_state(&st)); lag_encode(&st); return 0; }
	if (!strcmp(cmd, "apply")) {
		TRY(lag_parse(text, &pl));
		TRY(lag_state(&saved));
		if (lag_program(&pl) < 0) {
			char first[512]; memcpy(first, E, sizeof first);
			if (lag_write_state(&saved) < 0) { char re[512]; memcpy(re, E, sizeof re); return failf("LAG apply failed: %s; restore failed: %s", first, re); }
			return failf("LAG apply failed and restored: %s", first);
		}
		out("APPLIED\n");
		return 0;
	}
	if (!strcmp(cmd, "restore")) { TRY(lag_parse_state(text, &st)); TRY(lag_write_state(&st)); out("RESTORED\n"); return 0; }
	/* tick: one iteration of the watcher (member link/state -> recompute masks, repair). Prints ACTIVE/REPAIR like the watcher. */
	if (!strcmp(cmd, "tick")) {
		TRY(lag_parse(text, &pl));
		int link[11], s2[11], want[8], changed[8], nc = 0;
		TRY(links(link, s2));
		lmasks(&pl, link, s2, want);
		for (int n = 0; n < 8; n++) {
			int cur, x; HW(H->lag_mask(H->ud, n, 0, 0, 0, &cur, herr));
			if ((cur & 2047) != want[n]) { HW(H->lag_mask(H->ud, n, 1, 1, want[n], &x, herr)); changed[nc++] = n; }
		}
		out("ACTIVE");
		for (int id = 0; id < 16; id++) if (pl.have[id]) {
			out(" %d:", id); int first = 1;
			for (int k = 0; k < pl.nm[id]; k++) { int p = pl.members[id][k]; if (link[p] == 1 && s2[p] == 3) { out(first ? "%d" : ",%d", p); first = 0; } }
		}
		if (nc) { out(" masks="); for (int i = 0; i < nc; i++) out(i ? ",%d" : "%d", changed[i]); }
		out("\n");
		return 0;
	}
	return failf("usage: xgs-asic-lag.lua get | apply PLAN | restore STATE | watch PLAN [MS] | watch-start PLAN [MS] | watch-status | watch-stop");
}

static int qmask(int reg) { return reg == 4 ? 0x70 : reg == 7 ? 0xe000 : reg == 8 ? 0x7 : reg == 9 ? 0x7f : reg == 10 ? 0xffff : -1; }
typedef struct { int k, port, reg, table, ptr, mask, value; } qcell;   /* k: 0 field 1 ieee 2 qctrl 3 dscp */
static int qcell_rw(const qcell *c, int set, int value, int *got)
{
	int v;
	switch (c->k) {
	case 0: HW(H->qos_field(H->ud, c->port, c->reg, c->mask, set, value, &v, herr)); *got = v; break;
	case 1: HW(H->qos_ieee(H->ud, c->port, c->table, c->ptr, set, c->mask, value, &v, herr)); *got = v & c->mask; break;
	case 2: HW(H->qos_qctrl(H->ud, c->port, 0, set, c->mask, value, &v, herr)); *got = v & c->mask; break;
	default: HW(H->qos_ippmt(H->ud, c->port, c->ptr, set, c->mask, value, &v, herr)); *got = v & c->mask; break;
	}
	return 0;
}
static const char *KN[4] = { "field", "ieee", "qctrl", "dscp" };
static int qos(int argc, char **arg, const char *text)
{
	CK(H->qos_field, "QoS library not available");
	const char *cmd = argc > 0 ? arg[0] : "";
	int ok;
	if (!strcmp(cmd, "get")) {
		int ports[64], np = 0, dscp[11] = { 0 };
		for (int i = 1; i < argc;) {
			if (!strcmp(arg[i], "dscp")) {
				CK(i + 1 < argc, "dscp PORT,PORT");
				for (const char *s = arg[i + 1]; *s;) {
					while (*s && (*s < '0' || *s > '9')) s++;
					if (!*s) break;
					long p = 0; while (*s >= '0' && *s <= '9') p = p * 10 + (*s++ - '0');
					CK(p >= 1 && p <= 10, "port 1..10");
					dscp[p] = 1;
				}
				i += 2;
			} else { long p = num(arg[i], &ok); CK(ok && p >= 0 && p <= 10, "port 0..10"); if (np < 64) ports[np++] = (int)p; i++; }
		}
		if (!np) for (int p = 1; p <= 10; p++) ports[np++] = p;
		out("XGS_QOS_STATE_1\n");
		for (int i = 0; i < np; i++) {
			int p = ports[i], f4, f7, f8, f9, f10, qc;
			HW(H->qos_field(H->ud, p, 4, 0x70, 0, 0, &f4, herr)); HW(H->qos_field(H->ud, p, 7, 0xe000, 0, 0, &f7, herr));
			HW(H->qos_field(H->ud, p, 8, 0x7, 0, 0, &f8, herr)); HW(H->qos_field(H->ud, p, 9, 0x7f, 0, 0, &f9, herr));
			HW(H->qos_field(H->ud, p, 10, 0xffff, 0, 0, &f10, herr)); HW(H->qos_qctrl(H->ud, p, 0, 0, 0, 0, &qc, herr));
			out("PORT %d %d %d %d %d %d %d\n", p, f4, f7, f8, f9, f10, qc);
			static const int T[2] = { 0, 4 };
			for (int t = 0; t < 2; t++) {
				out("IEEE %d %d ", p, T[t]);
				for (int k = 0; k < 8; k++) { int v; HW(H->qos_ieee(H->ud, p, T[t], k, 0, 0, 0, &v, herr)); out(k ? " %d" : "%d", v); }
				out("\n");
			}
			if (p >= 1 && p <= 10 && dscp[p]) {
				out("DSCP %d ", p);
				for (int k = 0; k < 64; k++) { int v; HW(H->qos_ippmt(H->ud, p, k, 0, 0, 0, &v, herr)); out(k ? " %d" : "%d", v); }
				out("\n");
			}
		}
		out("END\n");
		return 0;
	}
	if (!strcmp(cmd, "apply")) {
		static qcell cells[4096]; static int before[4096];
		int nc = 0, first = 1, ended = 0;
		CK(strlen(text) <= 262144, "file too large");
		for (const char *p = text; *p;) {
			while (*p == '\r' || *p == '\n') p++;
			if (!*p) break;
			const char *e = p; while (*e && *e != '\r' && *e != '\n') e++;
			char line[256]; size_t l = (size_t)(e - p); if (l > 255) l = 255; memcpy(line, p, l); line[l] = 0; p = e;
			CK(!ended, "data follows END");
			if (first) { CK(!strcmp(line, "XGS_QOS_PLAN_1"), "protocol version"); first = 0; continue; }
			if (!strcmp(line, "END")) { ended = 1; continue; }
			char kind[16]; int kn = 0;
			while (line[kn] >= 'A' && line[kn] <= 'Z' && kn < 15) { kind[kn] = line[kn]; kn++; }
			kind[kn] = 0;
			int okr = kn > 0 && line[kn] == ' ' && line[kn + 1];
			for (int i = kn + 1; okr && line[i]; i++) if ((line[i] < '0' || line[i] > '9') && line[i] != ' ') okr = 0;
			CK(okr, "invalid record");
			long v[16]; int nv = 0;
			for (int i = kn + 1; line[i];) { if (line[i] >= '0' && line[i] <= '9') { long x = 0; while (line[i] >= '0' && line[i] <= '9') { if (x < 100000000) x = x * 10 + (line[i] - '0'); i++; } if (nv < 16) v[nv++] = x; } else i++; }
			CK(nv >= 1 && v[0] >= 1 && v[0] <= 10, "port 1..10");
			CK(nc < 4096, "plan too large");
			qcell *c = &cells[nc];
			memset(c, 0, sizeof *c);
			c->port = (int)v[0];
			if (!strcmp(kind, "FIELD")) {
				CK(nv == 4 && qmask((int)v[1]) >= 0 && (v[2] & ~qmask((int)v[1])) == 0 && (v[3] & ~v[2]) == 0, "invalid FIELD");
				c->k = 0; c->reg = (int)v[1]; c->mask = (int)v[2]; c->value = (int)v[3];
			} else if (!strcmp(kind, "IEEE")) {
				CK(nv == 5 && (v[1] == 0 || v[1] == 4) && v[2] <= 7 && v[3] <= 0x1ff && (v[4] & ~v[3]) == 0, "invalid IEEE");
				c->k = 1; c->table = (int)v[1]; c->ptr = (int)v[2]; c->mask = (int)v[3]; c->value = (int)v[4];
			} else if (!strcmp(kind, "QCTRL")) {
				CK(nv == 4 && v[1] == 0 && v[2] == 0xff && v[3] <= 7, "invalid QCTRL");
				c->k = 2; c->mask = 0xff; c->value = (int)v[3];
			} else if (!strcmp(kind, "DSCP")) {
				CK(nv == 4 && v[1] <= 63 && v[2] <= 0x1ff && (v[3] & ~v[2]) == 0, "invalid DSCP");
				c->k = 3; c->ptr = (int)v[1]; c->mask = (int)v[2]; c->value = (int)v[3];
			} else return failf("unsupported record");
			nc++;
		}
		CK(ended, "incomplete plan");
		for (int i = 0; i < nc; i++) TRY(qcell_rw(&cells[i], 0, 0, &before[i]));
		int done = 0, rc = 0;
		for (int i = 0; i < nc && !rc; i++) {
			int back;
			if (qcell_rw(&cells[i], 1, cells[i].value, &back) < 0) { rc = -1; break; }
			done = i + 1;
			if (back != cells[i].value) rc = failf("readback mismatch (%s port %d: %d != %d)", KN[cells[i].k], cells[i].port, back, cells[i].value);
		}
		for (int i = 0; i < nc && !rc; i++) { int got; if (qcell_rw(&cells[i], 0, 0, &got) < 0) { rc = -1; break; } if (got != cells[i].value) rc = failf("final readback mismatch (%s port %d)", KN[cells[i].k], cells[i].port); }
		if (rc) {
			char first_e[512]; memcpy(first_e, E, sizeof first_e);
			char rerr[512] = ""; int rl = 0;
			for (int i = (nc < done + 1 ? nc : done + 1); i >= 1; i--) {
				int got;
				if (qcell_rw(&cells[i - 1], 1, before[i - 1], &got) < 0) rl += snprintf(rerr + rl, sizeof rerr - (size_t)rl, "%s%s", rl ? "; " : "", E);
			}
			if (rl) return failf("QoS apply failed: %s; rollback failed: %s", first_e, rerr);
			return failf("QoS apply failed and rolled back: %s", first_e);
		}
		out("APPLIED %d\n", nc);
		return 0;
	}
	return failf("usage: xgs-asic-qos.lua get [P...] [dscp P,P] | apply PLAN");
}

int asic_tool(const asic_hw *hw, const char *tool, int argc, char **argv, const char *text, char *o, int n, char *err, int errn)
{
	H = hw; E[0] = 0;
	O.p = o; O.n = n; O.len = 0; O.overflow = 0; o[0] = 0;
	int rc = !strcmp(tool, "info") ? info(argc, argv) : !strcmp(tool, "lag") ? lag(argc, argv, text) : !strcmp(tool, "qos") ? qos(argc, argv, text) : failf("unknown tool");
	if (O.overflow && !rc) rc=failf("output buffer overflow");
	if (rc < 0 && err) snprintf(err, (size_t)errn, "%s", E);
	return rc;
}
