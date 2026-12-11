/* IGMP/MLD snooping core (mcsnoop.h). */
#include "mcsnoop.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <math.h>

int mc_ip4_bin(const char *t, unsigned char out[4]);
int mc_ip6_bin(const char *t, unsigned char out[16]);

static unsigned u16(const unsigned char *s) { return (unsigned)s[0] * 256 + s[1]; }
static void p16(unsigned char *o, double n) { long v = (long)floor(n) % 65536; if (v < 0) v += 65536; o[0] = (unsigned char)(v / 256); o[1] = (unsigned char)(v % 256); }
static unsigned csum(const unsigned char *s, size_t n)
{
	unsigned long sum = 0;
	for (size_t i = 0; i + 1 < n; i += 2) sum += u16(s + i);
	if (n % 2) sum += (unsigned)s[n - 1] * 256;
	while (sum > 65535) sum = sum % 65536 + sum / 65536;
	return (unsigned)(65535 - sum);
}
static const unsigned char ZERO4[4], ZERO6[16];
static const unsigned char ALL_HOSTS4[4] = { 224, 0, 0, 1 };
static const unsigned char ALL_NODES6[16] = { 0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
static const unsigned char LL_QUERIER6[16] = { 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe };
static void group_mac(int f, const unsigned char *a, unsigned char m[6])
{
	if (f == 4) { m[0] = 1; m[1] = 0; m[2] = 0x5e; m[3] = a[1] % 128; m[4] = a[2]; m[5] = a[3]; }
	else { m[0] = 0x33; m[1] = 0x33; memcpy(m + 2, a + 12, 4); }
}
static void mac_text(const unsigned char *m, char *o) { snprintf(o, 18, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]); }
static int mac_reserved(const unsigned char *m) { return (m[0] == 1 && m[1] == 0 && m[2] == 0x5e && m[3] == 0 && m[4] == 0) || (m[0] == 0x33 && m[1] == 0x33 && m[2] == 0 && m[3] == 0 && m[4] == 0); }
static int snoopable(int f, const unsigned char *a)
{
	if (f == 4) { if (a[0] < 224 || a[0] > 239) return 0; if (a[0] == 224 && a[1] == 0 && a[2] == 0) return 0; return 1; }
	if (a[0] != 255) return 0;
	if (a[1] % 16 <= 1) return 0;
	if (!memcmp(a, ALL_NODES6, 16)) return 0;
	return 1;
}
static void ip6_text(const unsigned char *b, char *out)
{
	unsigned w[8];
	for (int i = 0; i < 8; i++) w[i] = u16(b + 2 * i);
	int bs = 0, bl = 0, cs = 0, cl = 0;
	for (int i = 1; i <= 8; i++) {
		if (w[i - 1] == 0) { if (cl == 0) cs = i; cl++; if (cl > bl) { bs = cs; bl = cl; } } else cl = 0;
	}
	/* join the out list with ':' */
	char parts[10][8]; int np = 0;
	int i = 1;
	while (i <= 8) {
		if (bl > 1 && i == bs) { strcpy(parts[np++], i == 1 ? ":" : ""); i += bl; if (i > 8) strcpy(parts[np++], ""); }
		else { snprintf(parts[np++], 8, "%x", w[i - 1]); i++; }
	}
	out[0] = 0;
	for (int k = 0; k < np; k++) { if (k) strcat(out, ":"); strcat(out, parts[k]); }
	if (!out[0]) strcpy(out, "::");
}
static void group_text(int f, const unsigned char *a, char *o) { if (f == 4) snprintf(o, 16, "%d.%d.%d.%d", a[0], a[1], a[2], a[3]); else ip6_text(a, o); }
static double code_decode(int c) { if (c < 128) return c; int exp = (c - 128) / 16, mant = c % 16; return (mant + 16) * ldexp(1, exp + 3); }
static int code_encode(double v)
{
	v = floor(v);
	if (v < 128) return (int)v;
	for (int exp = 0; exp <= 7; exp++) {
		double mant = floor(v / ldexp(1, exp + 3)) - 16;
		if (mant <= 15) return 128 + exp * 16 + (int)(mant > 0 ? mant : 0);
	}
	return 255;
}

typedef struct { unsigned char group[16]; int join; } rec_t;
typedef struct {
	const unsigned char *dst_mac, *src_mac;
	int has_vid, vid, family, version, has_nsrc, nsrc;
	const char *type;
	unsigned char src[16], dst[16], group[16];
	double max_resp;
	const unsigned char *l3; size_t l3len;
	rec_t *rec; int nrec;
} ev_t;
static int v3_record(int rtype, unsigned nsrc) { if (rtype == 1 || rtype == 3) return nsrc > 0; if (rtype == 2 || rtype == 4) return 1; if (rtype == 5) return nsrc > 0 ? 1 : -1; return -1; }
static void addrec(ev_t *e, const unsigned char *g, int glen, int join) { e->rec = realloc(e->rec, sizeof(rec_t) * (size_t)(e->nrec + 1)); memset(e->rec[e->nrec].group, 0, 16); memcpy(e->rec[e->nrec].group, g, (size_t)glen); e->rec[e->nrec].join = join; e->nrec++; }
static const char *parse_igmp(ev_t *e, const unsigned char *ipsrc, const unsigned char *ipdst, const unsigned char *b, size_t n)
{
	if (n < 8) return "short-igmp";
	if (csum(b, n) != 0) return "igmp-checksum";
	int t = b[0];
	e->family = 4; memcpy(e->src, ipsrc, 4); memcpy(e->dst, ipdst, 4);
	if (t == 0x11) {
		e->type = "query"; memcpy(e->group, b + 4, 4);
		if (n >= 12) { e->version = 3; e->max_resp = code_decode(b[1]) / 10; e->has_nsrc = 1; e->nsrc = (int)u16(b + 10); }
		else if (b[1] == 0) { e->version = 1; e->max_resp = 10; }
		else { e->version = 2; e->max_resp = b[1] / 10.0; }
	} else if (t == 0x12 || t == 0x16) { e->type = "report"; e->version = t == 0x12 ? 1 : 2; addrec(e, b + 4, 4, 1); }
	else if (t == 0x17) { e->type = "leave"; e->version = 2; addrec(e, b + 4, 4, 0); }
	else if (t == 0x22) {
		e->type = "report"; e->version = 3;
		unsigned cnt = u16(b + 6); size_t off = 9;
		for (unsigned i = 0; i < cnt; i++) {
			if (off + 7 > n) return "short-igmpv3-record";
			int rtype = b[off - 1], aux = b[off]; unsigned nsrc = u16(b + off + 1);
			int j = v3_record(rtype, nsrc);
			if (j >= 0) addrec(e, b + off + 3, 4, j);
			off = off + 8 + 4 * nsrc + 4 * (size_t)aux;
			if (off - 1 > n) return "short-igmpv3-record";
		}
		int leaves = 1;
		for (int i = 0; i < e->nrec; i++) if (e->rec[i].join) leaves = 0;
		if (e->nrec > 0 && leaves) e->type = "leave";
	} else e->type = "other";
	return NULL;
}
static const char *parse_mld(ev_t *e, const unsigned char *ipsrc, const unsigned char *ipdst, const unsigned char *b, size_t n)
{
	if (n < 24) return "short-mld";
	unsigned char *ps = malloc(40 + n);
	memcpy(ps, ipsrc, 16); memcpy(ps + 16, ipdst, 16);
	ps[32] = (unsigned char)(n >> 24); ps[33] = (unsigned char)(n >> 16); ps[34] = (unsigned char)(n >> 8); ps[35] = (unsigned char)n;
	ps[36] = ps[37] = ps[38] = 0; ps[39] = 58;
	memcpy(ps + 40, b, n);
	unsigned c = csum(ps, 40 + n);
	free(ps);
	if (c != 0) return "mld-checksum";
	int t = b[0];
	e->family = 6; memcpy(e->src, ipsrc, 16); memcpy(e->dst, ipdst, 16);
	if (t == 130 || t == 131 || t == 132 || t == 143) {
		int ll = ipsrc[0] == 0xfe && ipsrc[1] >= 0x80 && ipsrc[1] < 0xc0;
		if (!ll && !(t != 130 && !memcmp(ipsrc, ZERO6, 16))) return "mld-source-not-link-local";
	}
	if (t == 130) {
		e->type = "query"; memcpy(e->group, b + 8, 16);
		double mrc = u16(b + 4);
		if (n >= 28) {
			e->version = 2;
			if (mrc >= 32768) { long m = (long)mrc; mrc = (double)((m % 4096) + 4096) * ldexp(1, (int)floor((m - 32768) / 4096.0) + 3); }
			e->has_nsrc = 1; e->nsrc = (int)u16(b + 26);
		} else e->version = 1;
		e->max_resp = mrc / 1000;
	} else if (t == 131) { e->type = "report"; e->version = 1; addrec(e, b + 8, 16, 1); }
	else if (t == 132) { e->type = "leave"; e->version = 1; addrec(e, b + 8, 16, 0); }
	else if (t == 143) {
		e->type = "report"; e->version = 2;
		unsigned cnt = u16(b + 6); size_t off = 9;
		for (unsigned i = 0; i < cnt; i++) {
			if (off + 19 > n) return "short-mldv2-record";
			int rtype = b[off - 1], aux = b[off]; unsigned nsrc = u16(b + off + 1);
			int j = v3_record(rtype, nsrc);
			if (j >= 0) addrec(e, b + off + 3, 16, j);
			off = off + 20 + 16 * nsrc + 4 * (size_t)aux;
			if (off - 1 > n) return "short-mldv2-record";
		}
		int leaves = 1;
		for (int i = 0; i < e->nrec; i++) if (e->rec[i].join) leaves = 0;
		if (e->nrec > 0 && leaves) e->type = "leave";
	} else return "not-mld";
	return NULL;
}
/* 1-based index to 0-based: frame:byte(i) = f[i-1] */
static const char *parse(ev_t *e, const unsigned char *f, size_t n, int has_tci, int tci)
{
	memset(e, 0, sizeof *e);
	if (n < 14) return "short-frame";
	e->dst_mac = f; e->src_mac = f + 6;
	unsigned et = u16(f + 12); size_t off = 15;
	if (has_tci && tci >= 0) { e->has_vid = 1; e->vid = tci % 4096; }
	if (et == 0x8100) {
		if (n < 18) return "short-frame";
		e->has_vid = 1; e->vid = (int)(u16(f + 14) % 4096); et = u16(f + 16); off = 19;
		if (et == 0x8100 || et == 0x88a8) return "double-tag";
	} else if (et == 0x88a8) return "double-tag";
	if (e->has_vid && e->vid == 0) e->has_vid = 0;
	e->l3 = f + off - 3; e->l3len = n - (off - 3);
	if (et == 0x0800) {
		if (n < off + 19) return "short-ipv4";
		int vihl = f[off - 1];
		if (vihl / 16 != 4) return "bad-ipv4";
		size_t ihl = (size_t)(vihl % 16) * 4;
		size_t total = u16(f + off + 1);
		if (ihl < 20 || total < ihl || off + total - 1 > n) return "bad-ipv4";
		if (f[off + 8] != 2) return "not-igmp";
		return parse_igmp(e, f + off + 11, f + off + 15, f + off - 1 + ihl, total - ihl);
	} else if (et == 0x86dd) {
		if (n < off + 39) return "short-ipv6";
		size_t plen = u16(f + off + 3);
		if (off + 39 + plen > n) return "bad-ipv6";
		int nh = f[off + 5];
		size_t p = off + 40, stop = off + 39 + plen;
		for (int k = 0; k < 4; k++) {
			if (nh == 0 || nh == 60) {
				if (p + 1 > stop) return "bad-ipv6-ext";
				int nnh = f[p - 1]; size_t len = ((size_t)f[p] + 1) * 8;
				nh = nnh; p += len;
			} else break;
		}
		if (nh != 58) return "not-icmpv6";
		if (p > stop) return "bad-ipv6-ext";
		return parse_mld(e, f + off + 7, f + off + 23, f + p - 1, stop - p + 1);
	}
	return "not-ip";
}

typedef struct { unsigned char b[1600]; size_t n; } fbuf;
static void fput(fbuf *o, const void *p, size_t n) { if (o->n + n <= sizeof o->b) { memcpy(o->b + o->n, p, n); o->n += n; } }
static void frame(fbuf *o, const unsigned char *dst, const unsigned char *src, int has_vid, int vid, unsigned et, const unsigned char *payload, size_t pn)
{
	o->n = 0;
	fput(o, dst, 6); fput(o, src, 6);
	if (has_vid) { unsigned char t[4] = { 0x81, 0 }; p16(t + 2, vid); fput(o, t, 4); }
	unsigned char e[2]; p16(e, et); fput(o, e, 2);
	fput(o, payload, pn);
}
typedef struct { const unsigned char *src_mac; int has_vid, vid; const unsigned char *src, *group; int version; double max_resp, qrv, qi; } qopt;
static void build_igmp_query(const qopt *o, fbuf *out)
{
	const unsigned char *group = o->group ? o->group : ZERO4;
	double mr = floor(o->max_resp * 10 + 0.5);
	unsigned char body[12]; size_t bn;
	body[0] = 17;
	if (o->version == 3) {
		body[1] = (unsigned char)code_encode(mr); body[2] = body[3] = 0; memcpy(body + 4, group, 4);
		body[8] = (unsigned char)((long)fmod(o->qrv, 8)); body[9] = (unsigned char)code_encode(o->qi); body[10] = body[11] = 0; bn = 12;
	} else { body[1] = (unsigned char)(mr < 255 ? mr : 255); body[2] = body[3] = 0; memcpy(body + 4, group, 4); bn = 8; }
	p16(body + 2, csum(body, bn));
	const unsigned char *dst = !memcmp(group, ZERO4, 4) ? ALL_HOSTS4 : group;
	unsigned char pl[24 + 12];
	unsigned char *h = pl;
	h[0] = 70; h[1] = 192; p16(h + 2, 24 + (double)bn); h[4] = h[5] = h[6] = h[7] = 0; h[8] = 1; h[9] = 2; h[10] = h[11] = 0;
	memcpy(h + 12, o->src, 4); memcpy(h + 16, dst, 4); h[20] = 148; h[21] = 4; h[22] = h[23] = 0;
	p16(h + 10, csum(h, 24));
	memcpy(pl + 24, body, bn);
	unsigned char m[6]; group_mac(4, dst, m);
	frame(out, m, o->src_mac, o->has_vid, o->vid, 0x0800, pl, 24 + bn);
}
static void build_mld_query(const qopt *o, fbuf *out)
{
	const unsigned char *group = o->group ? o->group : ZERO6;
	double mrc = floor(o->max_resp * 1000 + 0.5);
	if (mrc >= 32768) mrc = 32767;
	unsigned char body[28]; size_t bn = 24;
	body[0] = 130; body[1] = body[2] = body[3] = 0; p16(body + 4, mrc); body[6] = body[7] = 0; memcpy(body + 8, group, 16);
	if (o->version == 2) { body[24] = (unsigned char)((long)fmod(o->qrv, 8)); body[25] = (unsigned char)code_encode(o->qi); body[26] = body[27] = 0; bn = 28; }
	const unsigned char *dst = !memcmp(group, ZERO6, 16) ? ALL_NODES6 : group;
	unsigned char ps[40 + 28];
	memcpy(ps, o->src, 16); memcpy(ps + 16, dst, 16); ps[32] = ps[33] = 0; ps[34] = 0; ps[35] = (unsigned char)bn; ps[36] = ps[37] = ps[38] = 0; ps[39] = 58;
	memcpy(ps + 40, body, bn);
	p16(body + 2, csum(ps, 40 + bn));
	static const unsigned char hbh[8] = { 58, 0, 5, 2, 0, 0, 1, 0 };
	unsigned char pl[40 + 8 + 28];
	pl[0] = 96; pl[1] = pl[2] = pl[3] = 0; p16(pl + 4, 8 + (double)bn); pl[6] = 0; pl[7] = 1;
	memcpy(pl + 8, o->src, 16); memcpy(pl + 24, dst, 16); memcpy(pl + 40, hbh, 8); memcpy(pl + 48, body, bn);
	unsigned char m[6]; group_mac(6, dst, m);
	frame(out, m, o->src_mac, o->has_vid, o->vid, 0x86dd, pl, 48 + bn);
}

static int okdev(const char *d) { size_t n = strlen(d); if (n < 1 || n > 15) return 0; for (; *d; d++) if (!isalnum((unsigned char)*d) && *d != '_' && *d != '.' && *d != '-') return 0; return 1; }
static int mac_bin(const char *m, unsigned char o[6])
{
	if (strlen(m) != 17) return 0;
	for (int i = 0; i < 6; i++) {
		if (!isxdigit((unsigned char)m[3 * i]) || !isxdigit((unsigned char)m[3 * i + 1]) || (i < 5 && m[3 * i + 2] != ':')) return 0;
		char b[3] = { m[3 * i], m[3 * i + 1], 0 };
		o[i] = (unsigned char)strtol(b, NULL, 16);
	}
	return 1;
}
static int tonum(const char *s, double *v) { char *e; if (!*s) return 0; *v = strtod(s, &e); return *e == 0; }
static mcs_vlan *find_vl(mcs_cfg *c, int vid) { for (int i = 0; i < c->nvl; i++) if (c->vl[i].vid == vid) return &c->vl[i]; return NULL; }
static int vl_cmp(const void *a, const void *b) { return ((const mcs_vlan *)a)->vid - ((const mcs_vlan *)b)->vid; }
static int port_cmp(const void *a, const void *b) { return strcmp(((const mcs_port *)a)->dev, ((const mcs_port *)b)->dev); }
static int dev_cmp(const void *a, const void *b) { return strcmp(((const mcs_dev *)a)->dev, ((const mcs_dev *)b)->dev); }
void mcs_cfg_free(mcs_cfg *c)
{
	if (!c) return;
	for (int i = 0; i < c->nvl; i++) free(c->vl[i].ports);
	free(c->vl); free(c->devs); free(c);
}
#define FAIL(w) do { *why = (w); mcs_cfg_free(c); free(copy); return NULL; } while (0)
mcs_cfg *mcs_parse_config(const char *text, const char **why)
{
	if (!text) { *why = "no configuration"; return NULL; }
	mcs_cfg *c = calloc(1, sizeof *c);
	char *copy = strdup(text);
	int first = 1, ended = 0;
	for (char *line = strtok(copy, "\n"); line; line = strtok(NULL, "\n")) {
		if (ended) FAIL("data after END");
		if (first) { if (strcmp(line, "XGS_MCSNOOP_1")) FAIL("version"); first = 0; continue; }
		if (!strcmp(line, "END")) { ended = 1; continue; }
		size_t kl = 0; while (isupper((unsigned char)line[kl])) kl++;
		char kind[16] = "";
		if (kl && kl < sizeof kind && line[kl] == ' ') memcpy(kind, line, kl);
		if (!strcmp(kind, "VLAN")) {
			char *f[16]; int nf = 0;
			/* split on %S+ */
			char *buf = strdup(line), *p = buf;
			while (*p && nf < 16) {
				while (*p && isspace((unsigned char)*p)) p++;
				if (!*p) break;
				f[nf++] = p;
				while (*p && !isspace((unsigned char)*p)) p++;
				if (*p) *p++ = 0;
			}
			while (*p) { while (*p && isspace((unsigned char)*p)) p++; if (*p) { nf++; while (*p && !isspace((unsigned char)*p)) p++; } }
			if (nf != 13) { free(buf); FAIL("bad VLAN line"); }
			double vid;
			if (!tonum(f[1], &vid) || vid < 1 || vid > 4094 || vid != floor(vid) || find_vl(c, (int)vid)) { free(buf); FAIL("bad VID"); }
			double nn[12];
			for (int i = 3; i <= 11; i++) if (!tonum(f[i - 1], &nn[i])) { free(buf); FAIL("bad VLAN number"); }
			unsigned char q4[4], q6[16]; int h6 = 0;
			if (!mc_ip4_bin(f[11], q4)) { free(buf); FAIL("bad querier address"); }
			if (strcmp(f[12], "-")) { if (!mc_ip6_bin(f[12], q6)) { free(buf); FAIL("bad MLD querier address"); } h6 = 1; }
			if (nn[9] < 1 || nn[9] > 7 || nn[10] < 1 || nn[11] < 1 || nn[11] > 7 || nn[8] < 1) { free(buf); FAIL("bad intervals"); }
			c->vl = realloc(c->vl, sizeof(mcs_vlan) * (size_t)(c->nvl + 1));
			mcs_vlan *v = &c->vl[c->nvl++];
			memset(v, 0, sizeof *v);
			v->vid = (int)vid; v->querier = nn[3] == 1; v->fast_leave = nn[4] == 1; v->igmp_version = nn[5]; v->mld_version = nn[6];
			v->qi = nn[7]; v->qri = nn[8]; v->robustness = nn[9]; v->lmqi = nn[10]; v->lmqc = nn[11];
			memcpy(v->qaddr4, q4, 4); if (h6) { memcpy(v->qaddr6, q6, 16); v->has_q6 = 1; }
			free(buf);
			if (nn[8] >= nn[7]) FAIL("query response interval must be below the query interval");
		} else if (!strcmp(kind, "CTRL")) {
			const char *d = line + 5;
			mcs_vlan *v = NULL;
			if (*d && strspn(d, "0123456789") == strlen(d)) v = find_vl(c, atoi(d));
			if (!v || v->ctrl) FAIL("bad CTRL line");
			v->ctrl = 1;
		} else if (!strcmp(kind, "PORT")) {
			/* ^PORT (%d+) (%S+) (%d+) ([01]) (%a+)$ */
			char vid[16], dev[64], port[16], tg[4], mode[32]; int k = 0;
			int ok = sscanf(line, "PORT %15[0-9] %63s %15[0-9] %3[01] %31[a-zA-Z]%n", vid, dev, port, tg, mode, &k) == 5 && !line[k] && strlen(tg) == 1;
			/* sscanf accepts more whitespace: require single spaces */
			if (ok) { char chk[256]; snprintf(chk, sizeof chk, "PORT %s %s %s %s %s", vid, dev, port, tg, mode); ok = !strcmp(chk, line); }
			mcs_vlan *v = ok ? find_vl(c, atoi(vid)) : NULL;
			int m = !strcmp(mode, "snoop") ? MCS_SNOOP : !strcmp(mode, "unsnooped") ? MCS_UNSNOOPED : !strcmp(mode, "router") ? MCS_ROUTER : -1;
			int dup = 0;
			if (v) for (int i = 0; i < v->nports; i++) if (!strcmp(v->ports[i].dev, dev)) dup = 1;
			if (!v || !okdev(dev) || m < 0 || dup) FAIL("bad PORT line");
			long pn = strtol(port, NULL, 10);
			if (pn < 1 || pn > 10) FAIL("bad ASIC port");
			v->ports = realloc(v->ports, sizeof(mcs_port) * (size_t)(v->nports + 1));
			mcs_port *pp = &v->ports[v->nports++];
			snprintf(pp->dev, MCS_DEV, "%.15s", dev); pp->port = (int)pn; pp->tagged = tg[0] == '1'; pp->mode = m;
		} else if (!strcmp(kind, "DEV")) {
			char dev[64], pvid[32], mac[64]; int k = 0;
			int ok = sscanf(line, "DEV %63s %31[0-9] %63s%n", dev, pvid, mac, &k) == 3 && !line[k];
			if (ok) { char chk[256]; snprintf(chk, sizeof chk, "DEV %s %s %s", dev, pvid, mac); ok = !strcmp(chk, line); }
			int dup = 0;
			if (ok) for (int i = 0; i < c->ndev; i++) if (!strcmp(c->devs[i].dev, dev)) dup = 1;
			if (!ok || !okdev(dev) || dup) FAIL("bad DEV line");
			c->devs = realloc(c->devs, sizeof(mcs_dev) * (size_t)(c->ndev + 1));
			mcs_dev *d = &c->devs[c->ndev++];
			memset(d, 0, sizeof *d);
			snprintf(d->dev, MCS_DEV, "%.15s", dev); d->pvid = strtod(pvid, NULL);
			if (strcmp(mac, "-")) { if (!mac_bin(mac, d->mac)) FAIL("bad DEV mac"); d->has_mac = 1; }
		} else FAIL("unknown line");
	}
	if (!ended) FAIL("incomplete");
	free(copy);
	qsort(c->vl, (size_t)c->nvl, sizeof *c->vl, vl_cmp);
	for (int i = 0; i < c->nvl; i++) qsort(c->vl[i].ports, (size_t)c->vl[i].nports, sizeof(mcs_port), port_cmp);
	qsort(c->devs, (size_t)c->ndev, sizeof *c->devs, dev_cmp);
	*why = NULL;
	return c;
}
static int sstrcmp(const void *a, const void *b) { return strcmp(*(const char *const *)a, *(const char *const *)b); }
int mcs_listen_devs(const mcs_cfg *c, const char **names, int max)
{
	int n = 0;
	for (int i = 0; i < c->nvl; i++) for (int k = 0; k < c->vl[i].nports; k++) {
		const mcs_port *p = &c->vl[i].ports[k];
		if (p->mode == MCS_UNSNOOPED) continue;
		int seen = 0;
		for (int j = 0; j < n; j++) if (!strcmp(names[j], p->dev)) seen = 1;
		if (!seen && n < max) names[n++] = p->dev;
	}
	qsort(names, (size_t)n, sizeof *names, sstrcmp);
	return n;
}
char *mcs_hash(const char *text, char out[9])
{
	unsigned long long h = 5381;
	for (const unsigned char *p = (const unsigned char *)(text ? text : ""); *p; p++) h = (h * 33 + *p) % 4294967296ULL;
	snprintf(out, 9, "%04llx%04llx", h / 65536, h % 65536);
	return out;
}

typedef struct { char dev[MCS_DEV]; double t; } dt_t;
typedef struct { dt_t *v; int n; } dtmap;       /* sorted by name */
static double *dt_get(dtmap *m, const char *d) { for (int i = 0; i < m->n; i++) if (!strcmp(m->v[i].dev, d)) return &m->v[i].t; return NULL; }
static void dt_set(dtmap *m, const char *d, double t)
{
	double *x = dt_get(m, d);
	if (x) { *x = t; return; }
	m->v = realloc(m->v, sizeof(dt_t) * (size_t)(m->n + 1));
	int i = m->n++;
	while (i > 0 && strcmp(m->v[i - 1].dev, d) > 0) { m->v[i] = m->v[i - 1]; i--; }
	snprintf(m->v[i].dev, MCS_DEV, "%s", d); m->v[i].t = t;
}
static void dt_del(dtmap *m, int i) { memmove(m->v + i, m->v + i + 1, sizeof(dt_t) * (size_t)(m->n - i - 1)); m->n--; }
typedef struct { char key[40]; int family; unsigned char addr[16]; dtmap ports; } group_t;
typedef struct { int family; unsigned char group[16]; char dev[MCS_DEV]; double left, at; } gsq_t;
typedef struct {
	group_t *g; int ng;           /* sorted by key */
	dtmap routers;
	int has_oq[2], has_oqa[2], has_nq[2], has_qseen[2], has_oldq[2];
	double oq[2], next_query[2], startup[2], qseen[2], oldq[2];
	unsigned char oq_addr[2][16];
	int has_oq_addr_tab;          /* whether st.oq_addr exists (adopt copies it) */
	gsq_t *gsq; int ngsq;
} vst_t;
struct mcs {
	const mcs_cfg *cfg;
	vst_t *vl;                    /* same index as cfg->vl */
	double rx, bad, foreign, tx, dropped_groups;
	int max_groups;
};
static int FI(int f) { return f == 4 ? 0 : 1; }
mcs *mcs_new(const mcs_cfg *cfg, int max_groups)
{
	mcs *s = calloc(1, sizeof *s);
	s->cfg = cfg; s->max_groups = max_groups > 0 ? max_groups : 1024;
	s->vl = calloc((size_t)(cfg->nvl ? cfg->nvl : 1), sizeof(vst_t));
	for (int i = 0; i < cfg->nvl; i++) if (cfg->vl[i].querier) for (int f = 0; f < 2; f++) { s->vl[i].has_nq[f] = 1; s->vl[i].next_query[f] = 0; s->vl[i].startup[f] = cfg->vl[i].robustness; }
	return s;
}
void mcs_free(mcs *s)
{
	if (!s) return;
	for (int i = 0; i < s->cfg->nvl; i++) {
		vst_t *st = &s->vl[i];
		for (int k = 0; k < st->ng; k++) free(st->g[k].ports.v);
		free(st->g); free(st->routers.v); free(st->gsq);
	}
	free(s->vl); free(s);
}
void mcs_txlist_clear(mcs_txlist *l) { for (int i = 0; i < l->n; i++) free(l->v[i].frame); l->n = 0; }
static void txpush(mcs_txlist *l, const char *dev, const fbuf *f)
{
	if (l->n >= l->cap) { l->cap = l->cap ? l->cap * 2 : 16; l->v = realloc(l->v, sizeof(mcs_tx) * (size_t)l->cap); }
	mcs_tx *t = &l->v[l->n++];
	snprintf(t->dev, MCS_DEV, "%s", dev); t->frame = malloc(f->n); memcpy(t->frame, f->b, f->n); t->len = f->n;
}
static double gmi(const mcs_vlan *v) { return v->robustness * v->qi + v->qri; }
static double oqpi(const mcs_vlan *v) { return v->robustness * v->qi + v->qri / 2; }
static const mcs_port *vport(const mcs_vlan *v, const char *d) { for (int i = 0; i < v->nports; i++) if (!strcmp(v->ports[i].dev, d)) return &v->ports[i]; return NULL; }
static const mcs_dev *cdev(const mcs_cfg *c, const char *d) { for (int i = 0; i < c->ndev; i++) if (!strcmp(c->devs[i].dev, d)) return &c->devs[i]; return NULL; }
static void src_mac(const mcs_cfg *c, const char *dev, unsigned char m[6])
{
	const mcs_dev *d = cdev(c, dev);
	if (d && d->has_mac) memcpy(m, d->mac, 6);
	else { static const unsigned char z[6] = { 2, 0, 0, 0, 0, 0 }; memcpy(m, z, 6); }
}
static int querier_active(const mcs_vlan *v, const vst_t *st, int f, double now) { return v->querier && !(st->has_oq[FI(f)] && st->oq[FI(f)] > now); }
static const unsigned char *our_addr(const mcs_vlan *v, int f) { return f == 4 ? v->qaddr4 : (v->has_q6 ? v->qaddr6 : LL_QUERIER6); }
/* port set: flag array in name order (same index as v->ports) */
static void out_frames(mcs_txlist *tx, const mcs_vlan *v, const ev_t *e, const int *set, const char *exclude)
{
	for (int i = 0; i < v->nports; i++) {
		if (!set[i] || !strcmp(v->ports[i].dev, exclude)) continue;
		fbuf f;
		frame(&f, e->dst_mac, e->src_mac, v->ports[i].tagged, v->vid, u16(e->l3), e->l3 + 2, e->l3len - 2);
		txpush(tx, v->ports[i].dev, &f);
	}
}
static void router_set(const mcs_vlan *v, const vst_t *st, double now, int *set)
{
	for (int i = 0; i < v->nports; i++) {
		set[i] = v->ports[i].mode != MCS_SNOOP;
		double *t = dt_get((dtmap *)&st->routers, v->ports[i].dev);
		if (t && *t > now) set[i] = 1;
	}
}
static void query_frames(mcs *s, mcs_txlist *tx, const mcs_vlan *v, int f, const unsigned char *group, const char *dev_only, int has_mr, double max_resp)
{
	for (int i = 0; i < v->nports; i++) {
		if (dev_only && strcmp(dev_only, v->ports[i].dev)) continue;
		unsigned char sm[6]; src_mac(s->cfg, v->ports[i].dev, sm);
		qopt o = { sm, v->ports[i].tagged, v->vid, our_addr(v, f), group, 0, has_mr ? max_resp : v->qri, v->robustness, v->qi };
		fbuf fr;
		if (f == 4) { o.version = v->igmp_version == 3 ? 3 : 2; build_igmp_query(&o, &fr); }
		else { o.version = v->mld_version == 2 ? 2 : 1; build_mld_query(&o, &fr); }
		txpush(tx, v->ports[i].dev, &fr);
	}
}
static void gkey(int f, const unsigned char *a, char *k)
{
	int n = f == 4 ? 4 : 16;
	int p = snprintf(k, 40, "%d|", f);
	for (int i = 0; i < n; i++) p += snprintf(k + p, 40 - (size_t)p, "%02x", a[i]);
}
static group_t *gfind(vst_t *st, const char *k) { for (int i = 0; i < st->ng; i++) if (!strcmp(st->g[i].key, k)) return &st->g[i]; return NULL; }
static group_t *gadd(vst_t *st, const char *k, int f, const unsigned char *a)
{
	st->g = realloc(st->g, sizeof(group_t) * (size_t)(st->ng + 1));
	int i = st->ng++;
	while (i > 0 && strcmp(st->g[i - 1].key, k) > 0) { st->g[i] = st->g[i - 1]; i--; }
	group_t *g = &st->g[i];
	memset(g, 0, sizeof *g);
	snprintf(g->key, sizeof g->key, "%s", k); g->family = f; memcpy(g->addr, a, f == 4 ? 4 : 16);
	return g;
}
static int vidx(const mcs_cfg *c, int vid) { for (int i = 0; i < c->nvl; i++) if (c->vl[i].vid == vid) return i; return -1; }
static const unsigned char CAP4[6] = { 1, 0, 0x5e, 0, 0, 0x16 }, CAP6[6] = { 0x33, 0x33, 0, 0, 0, 0x16 };

int mcs_rx(mcs *s, const char *dev, int has_tci, int tci, const unsigned char *fr, size_t len, double now, mcs_txlist *tx, const char **kind)
{
	s->rx++;
	ev_t e;
	const char *why = parse(&e, fr, len, has_tci, tci);
	if (why) { free(e.rec); s->bad++; *kind = why; return 0; }
	const mcs_dev *dd = cdev(s->cfg, dev);
	int has_pvid = dd != NULL;
	double pvid = dd ? dd->pvid : 0;
	int has_vid = e.has_vid; double vid = e.vid;
	if (!has_vid && has_pvid) { has_vid = 1; vid = pvid; }
	int vi = has_vid && vid == floor(vid) ? vidx(s->cfg, (int)vid) : -1;
	const mcs_vlan *v = vi >= 0 ? &s->cfg->vl[vi] : NULL;
	const mcs_port *mp = v ? vport(v, dev) : NULL;
	if (!v || !mp || mp->mode == MCS_UNSNOOPED) { free(e.rec); s->foreign++; *kind = "not-a-snooped-member"; return 0; }
	if ((mp->tagged && !e.has_vid) || (!mp->tagged && e.has_vid && !(has_pvid && e.vid == pvid))) { free(e.rec); s->foreign++; *kind = "tagging-mismatch"; return 0; }
	vst_t *st = &s->vl[vi];
	int changed = 0, f = e.family, x = FI(f);
	int n0 = tx->n;
	int send = !(v->ctrl && memcmp(e.dst_mac, CAP4, 6) && memcmp(e.dst_mac, CAP6, 6));
	int set[256];
	if (!strcmp(e.type, "query")) {
		if (v->ctrl && e.version < (f == 4 ? 3 : 2)) { st->has_oldq[x] = 1; st->oldq[x] = now + oqpi(v); changed = 1; }
		int zero = f == 4 && !memcmp(e.src, ZERO4, 4);
		if (!zero) {
			dt_set(&st->routers, dev, now + oqpi(v)); changed = 1;
			const unsigned char *mine = our_addr(v, f);
			int n = f == 4 ? 4 : 16;
			if (!v->querier || (f == 4 && !memcmp(mine, ZERO4, 4)) || memcmp(e.src, mine, (size_t)n) < 0) {
				st->has_oq[x] = 1; st->oq[x] = now + oqpi(v);
				st->has_oq_addr_tab = 1; st->has_oqa[x] = 1; memcpy(st->oq_addr[x], e.src, 16);
			}
			if (!st->has_qseen[x]) { st->has_qseen[x] = 1; st->qseen[x] = now; }
		}
		int general = (f == 4 && !memcmp(e.group, ZERO4, 4)) || (f == 6 && !memcmp(e.group, ZERO6, 16));
		if (!general && (e.has_nsrc ? e.nsrc : 0) == 0 && snoopable(f, e.group)) {
			char k[40]; gkey(f, e.group, k);
			group_t *g = gfind(st, k);
			if (g) {
				double lim = now + v->lmqc * (e.max_resp > 0 ? e.max_resp : v->lmqi);
				for (int i = 0; i < g->ports.n; i++) if (g->ports.v[i].t > lim) g->ports.v[i].t = lim;
			}
		}
		for (int i = 0; i < v->nports; i++) set[i] = 1;
		if (send) out_frames(tx, v, &e, set, dev);
	} else if (!strcmp(e.type, "report") || !strcmp(e.type, "leave")) {
		for (int r = 0; r < e.nrec; r++) {
			const unsigned char *ga = e.rec[r].group;
			if (!snoopable(f, ga)) continue;
			char k[40]; gkey(f, ga, k);
			group_t *g = gfind(st, k);
			if (e.rec[r].join) {
				if (!g) {
					if (st->ng >= s->max_groups) s->dropped_groups++;
					else g = gadd(st, k, f, ga);
				}
				if (g) { if (!dt_get(&g->ports, dev)) changed = 1; dt_set(&g->ports, dev, now + gmi(v)); }
			} else if (g && dt_get(&g->ports, dev)) {
				if (v->fast_leave) { for (int i = 0; i < g->ports.n; i++) if (!strcmp(g->ports.v[i].dev, dev)) { dt_del(&g->ports, i); break; } changed = 1; }
				else {
					double lim = now + v->lmqc * v->lmqi;
					double *t = dt_get(&g->ports, dev);
					if (*t > lim) *t = lim;
					if (querier_active(v, st, f, now)) {
						st->gsq = realloc(st->gsq, sizeof(gsq_t) * (size_t)(st->ngsq + 1));
						gsq_t *q = &st->gsq[st->ngsq++];
						memset(q, 0, sizeof *q);
						q->family = f; memcpy(q->group, ga, 16); snprintf(q->dev, MCS_DEV, "%s", dev); q->left = v->lmqc; q->at = now;
					}
				}
			}
		}
		router_set(v, st, now, set);
		if (send) out_frames(tx, v, &e, set, dev);
	} else {
		for (int i = 0; i < v->nports; i++) set[i] = 1;
		if (send) out_frames(tx, v, &e, set, dev);
	}
	free(e.rec);
	s->tx += tx->n - n0;
	*kind = e.type;
	return changed;
}
int mcs_tick(mcs *s, double now, mcs_txlist *tx)
{
	int changed = 0, n0 = tx->n;
	for (int vi = 0; vi < s->cfg->nvl; vi++) {
		const mcs_vlan *v = &s->cfg->vl[vi];
		vst_t *st = &s->vl[vi];
		for (int k = 0; k < st->ng;) {
			group_t *g = &st->g[k];
			for (int i = 0; i < g->ports.n;) { if (g->ports.v[i].t <= now) { dt_del(&g->ports, i); changed = 1; } else i++; }
			if (g->ports.n == 0) { free(g->ports.v); memmove(st->g + k, st->g + k + 1, sizeof(group_t) * (size_t)(st->ng - k - 1)); st->ng--; }
			else k++;
		}
		for (int i = 0; i < st->routers.n;) { if (st->routers.v[i].t <= now) { dt_del(&st->routers, i); changed = 1; } else i++; }
		for (int fi = 0; fi < 2; fi++) {
			int f = fi ? 6 : 4;
			if (!querier_active(v, st, f, now) && !(st->has_oq[fi] && st->oq[fi] > now)) st->has_qseen[fi] = 0;
			if (querier_active(v, st, f, now) && st->has_nq[fi] && now >= st->next_query[fi]) {
				query_frames(s, tx, v, f, NULL, NULL, 0, 0);
				if (!st->has_qseen[fi]) { st->has_qseen[fi] = 1; st->qseen[fi] = now; }
				if (st->startup[fi] > 0) { st->startup[fi]--; st->next_query[fi] = now + floor(v->qi / 4); }
				else st->next_query[fi] = now + v->qi;
			}
		}
		int nk = 0;
		for (int i = 0; i < st->ngsq; i++) {
			gsq_t q = st->gsq[i];
			if (q.at <= now && querier_active(v, st, q.family, now)) {
				query_frames(s, tx, v, q.family, q.group, q.dev, 1, v->lmqi);
				q.left--; q.at = now + v->lmqi;
			}
			if (q.left > 0) st->gsq[nk++] = q;
		}
		st->ngsq = nk;
	}
	s->tx += tx->n - n0;
	return changed;
}
int mcs_adopt(mcs *s, const mcs *old)
{
	if (!old) return 0;
	int n = 0;
	for (int oi = 0; oi < old->cfg->nvl; oi++) {
		int vi = vidx(s->cfg, old->cfg->vl[oi].vid);
		if (vi < 0) continue;
		const mcs_vlan *v = &s->cfg->vl[vi];
		vst_t *st = &s->vl[vi];
		const vst_t *ost = &old->vl[oi];
#define KEEP(d) (vport(v, (d)) && vport(v, (d))->mode != MCS_UNSNOOPED)
		for (int k = 0; k < ost->ng; k++) {
			const group_t *g = &ost->g[k];
			int any = 0;
			for (int i = 0; i < g->ports.n; i++) if (KEEP(g->ports.v[i].dev)) any = 1;
			if (any && st->ng < s->max_groups) {
				/* st.groups[k]=ng: overwrite on the same key (absent in the new table), count +1 */
				group_t *ng = gfind(st, g->key);
				if (!ng) ng = gadd(st, g->key, g->family, g->addr);
				else { free(ng->ports.v); ng->ports.v = NULL; ng->ports.n = 0; st->ng++; }
				for (int i = 0; i < g->ports.n; i++) if (KEEP(g->ports.v[i].dev)) dt_set(&ng->ports, g->ports.v[i].dev, g->ports.v[i].t);
				n++;
			}
		}
		for (int i = 0; i < ost->routers.n; i++) if (KEEP(ost->routers.v[i].dev)) dt_set(&st->routers, ost->routers.v[i].dev, ost->routers.v[i].t);
#undef KEEP
		for (int f = 0; f < 2; f++) {
			if (ost->has_oq[f]) { st->has_oq[f] = 1; st->oq[f] = ost->oq[f]; }
			if (ost->has_oldq[f]) { st->has_oldq[f] = 1; st->oldq[f] = ost->oldq[f]; }
			if (ost->has_qseen[f]) { st->has_qseen[f] = 1; st->qseen[f] = ost->qseen[f]; }
		}
		if (ost->has_oq_addr_tab) {
			st->has_oq_addr_tab = 1;
			for (int f = 0; f < 2; f++) { st->has_oqa[f] = ost->has_oqa[f]; memcpy(st->oq_addr[f], ost->oq_addr[f], 16); }
		}
	}
	return n;
}

typedef struct { char *p; size_t n, cap; } tb;
static void tput(tb *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
#include <stdarg.h>
static void tput(tb *b, const char *fmt, ...)
{
	va_list ap; va_start(ap, fmt);
	char tmp[2048]; int k = vsnprintf(tmp, sizeof tmp, fmt, ap);
	va_end(ap);
	if (k < 0) return;
	if (b->n + (size_t)k + 1 > b->cap) { b->cap = (b->n + (size_t)k + 1) * 2; b->p = realloc(b->p, b->cap); }
	memcpy(b->p + b->n, tmp, (size_t)k + 1); b->n += (size_t)k;
}
char *mcs_state_text(mcs *s, double now, double wall, const char *config_hash)
{
	tb b = { 0 };
	tput(&b, "XGS_MCSNOOP_STATE_1 %.0f\n", floor(wall));
	if (config_hash) tput(&b, "CONFIG %s\n", config_hash);
	/* entries(now) */
	for (int vi = 0; vi < s->cfg->nvl; vi++) {
		const mcs_vlan *v = &s->cfg->vl[vi];
		vst_t *st = &s->vl[vi];
		int rset[256]; router_set(v, st, now, rset);
		/* by[mac]: sorted by mac text */
		struct ent { char mac[18]; int set[256]; char groups[2048]; int reserved; } *by = NULL;
		int nby = 0;
		for (int k = 0; k < st->ng; k++) {
			group_t *g = &st->g[k];
			unsigned char m[6]; group_mac(g->family, g->addr, m);
			char mt[18]; mac_text(m, mt);
			int any = 0;
			for (int i = 0; i < g->ports.n; i++) if (g->ports.v[i].t > now) any = 1;
			if (!any) continue;
			int bi = -1;
			for (int i = 0; i < nby; i++) if (!strcmp(by[i].mac, mt)) bi = i;
			if (bi < 0) { by = realloc(by, sizeof *by * (size_t)(nby + 1)); bi = nby++; memset(&by[bi], 0, sizeof *by); strcpy(by[bi].mac, mt); by[bi].reserved = mac_reserved(m); }
			char gt[48]; group_text(g->family, g->addr, gt);
			size_t gl = strlen(by[bi].groups);
			snprintf(by[bi].groups + gl, sizeof by[bi].groups - gl, "%s%s", gl ? "," : "", gt);
			for (int i = 0; i < g->ports.n; i++) if (g->ports.v[i].t > now) { for (int p = 0; p < v->nports; p++) if (!strcmp(v->ports[p].dev, g->ports.v[i].dev)) by[bi].set[p] = 1; }
			for (int p = 0; p < v->nports; p++) if (rset[p]) by[bi].set[p] = 1;
		}
		for (int a = 1; a < nby; a++) for (int c = a; c > 0 && strcmp(by[c - 1].mac, by[c].mac) > 0; c--) { struct ent t = by[c]; by[c] = by[c - 1]; by[c - 1] = t; }
		for (int i = 0; i < nby; i++) {
			double mask = 0;
			tb pl = { 0 }; tput(&pl, "%s", "");
			int first = 1;
			for (int p = 0; p < v->nports; p++) if (by[i].set[p]) { tput(&pl, "%s%s", first ? "" : ",", v->ports[p].dev); first = 0; mask += ldexp(1, v->ports[p].port); }
			tput(&b, "%s %d %s %.0f %s %s\n", by[i].reserved ? "RESERVED" : "ENTRY", v->vid, by[i].mac, mask, pl.p, by[i].groups);
			free(pl.p);
		}
		free(by);
	}
	for (int vi = 0; vi < s->cfg->nvl; vi++) {
		const mcs_vlan *v = &s->cfg->vl[vi];
		vst_t *st = &s->vl[vi];
		for (int i = 0; i < st->routers.n; i++) if (st->routers.v[i].t > now) {
			const mcs_port *p = vport(v, st->routers.v[i].dev);
			tput(&b, "ROUTER %d %s %d\n", v->vid, st->routers.v[i].dev, p ? p->port : 0);
		}
	}
	for (int vi = 0; vi < s->cfg->nvl; vi++) {
		const mcs_vlan *v = &s->cfg->vl[vi];
		vst_t *st = &s->vl[vi];
		for (int fi = 0; fi < 2; fi++) {
			int f = fi ? 6 : 4;
			int est = st->has_qseen[fi] && now - st->qseen[fi] >= v->qri + 1;
			if (v->ctrl && st->has_oldq[fi] && st->oldq[fi] > now) est = 0;
			char at[48];
			if (querier_active(v, st, f, now) && st->has_qseen[fi]) { group_text(f, our_addr(v, f), at); tput(&b, "QUERIER %d %d 1 %s %d\n", v->vid, f, at, est); }
			else if (st->has_oq[fi] && st->oq[fi] > now) { group_text(f, st->oq_addr[fi], at); tput(&b, "QUERIER %d %d 0 %s %d\n", v->vid, f, at, est); }
		}
	}
	tput(&b, "STAT %.0f %.0f %.0f %.0f %.0f\nEND\n", s->rx, s->bad, s->foreign, s->tx, s->dropped_groups);
	return b.p;
}
