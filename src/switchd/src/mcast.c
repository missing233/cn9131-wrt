/* Multicast address helpers and the snooping daemon config text. */
#include "l2.h"
#include <stdio.h>
#include <ctype.h>
#include <stdlib.h>

int mc_ip4_bin(const char *t, unsigned char out[4])
{
	if (!t) return 0;
	unsigned v[4]; char tail;
	const char *p = t;
	for (int i = 0; i < 4; i++) {
		if (!isdigit((unsigned char)*p)) return 0;
		char *e; unsigned long x = strtoul(p, &e, 10);
		if (x > 255) return 0;
		v[i] = (unsigned)x; p = e;
		if (i < 3) { if (*p != '.') return 0; p++; }
	}
	(void)tail;
	if (*p) return 0;
	for (int i = 0; i < 4; i++) out[i] = (unsigned char)v[i];
	return 1;
}

/* ^[%x:]+$, at most 39; at most one "::" (a second one leaves an empty word: failure) */
static int words(const char *s, size_t n, unsigned w[8], int *cnt)
{
	*cnt = 0;
	if (n == 0) return 1;
	size_t i = 0;
	for (;;) {
		size_t j = i;
		while (j < n && s[j] != ':') j++;
		if (j == i || j - i > 4 || *cnt >= 8) return 0;
		unsigned v = 0;
		for (size_t k = i; k < j; k++) { char c = s[k]; v = v * 16 + (unsigned)(isdigit((unsigned char)c) ? c - '0' : tolower((unsigned char)c) - 'a' + 10); }
		w[(*cnt)++] = v;
		if (j == n) return 1;
		i = j + 1;
		if (i == n) return 0;   /* a single trailing ':' gives an empty word */
	}
}
int mc_ip6_bin(const char *t, unsigned char out[16])
{
	if (!t || !*t || strlen(t) > 39) return 0;
	for (const char *p = t; *p; p++) if (!isxdigit((unsigned char)*p) && *p != ':') return 0;
	unsigned w[8] = { 0 };
	const char *dc = strstr(t, "::");
	if (dc) {
		unsigned h[8], tl[8]; int nh, nt;
		if (!words(t, (size_t)(dc - t), h, &nh) || !words(dc + 2, strlen(dc + 2), tl, &nt) || nh + nt > 7) return 0;
		int k = 0;
		for (int i = 0; i < nh; i++) w[k++] = h[i];
		for (int i = 0; i < 8 - nh - nt; i++) w[k++] = 0;
		for (int i = 0; i < nt; i++) w[k++] = tl[i];
	} else {
		int n;
		if (!words(t, strlen(t), w, &n) || n != 8) return 0;
	}
	for (int i = 0; i < 8; i++) { out[2 * i] = (unsigned char)(w[i] >> 8); out[2 * i + 1] = (unsigned char)(w[i] & 255); }
	return 1;
}
char *mc_ip6_text(const unsigned char b[16])
{
	unsigned w[8];
	for (int i = 0; i < 8; i++) w[i] = (unsigned)b[2 * i] * 256 + b[2 * i + 1];
	int bs = 0, bl = 0, cs = 0, cl = 0;
	for (int i = 1; i <= 8; i++) {
		if (w[i - 1] == 0) { if (cl == 0) cs = i; cl++; if (cl > bl) { bs = cs; bl = cl; } }
		else cl = 0;
	}
	/* collect the groups, then join with ':' */
	const char *seg[10]; int ns = 0;
	int i = 1;
	while (i <= 8) {
		if (bl > 1 && i == bs) { seg[ns++] = i == 1 ? ":" : ""; i += bl; if (i > 8) seg[ns++] = ""; }
		else { seg[ns++] = ar_printf("%x", w[i - 1]); i++; }
	}
	sbuf o = { 0 };
	for (int k = 0; k < ns; k++) { if (k) sb_puts(&o, ":"); sb_puts(&o, seg[k]); }
	char *s = sb_done(&o);
	return *s ? s : ar_strdup("::");
}
char *mc_group_mac(int family, const unsigned char *a)
{
	if (family == 4) return ar_printf("01:00:5e:%02x:%02x:%02x", a[1] % 128, a[2], a[3]);
	return ar_printf("33:33:%02x:%02x:%02x:%02x", a[12], a[13], a[14], a[15]);
}
int mc_mac_reserved(const char *mac)
{
	if (!mac || strlen(mac) != 17) return 0;
	if ((!strncmp(mac, "01:00:5e:00:00:", 15) || !strncmp(mac, "33:33:00:00:00:", 15)) && isxdigit((unsigned char)mac[15]) && isxdigit((unsigned char)mac[16])) return 1;
	return 0;
}
int mc_snoopable(int family, const unsigned char *a)
{
	if (family == 4) {
		if (a[0] < 224 || a[0] > 239) return 0;
		if (a[0] == 224 && a[1] == 0 && a[2] == 0) return 0;
		return 1;
	}
	if (a[0] != 255) return 0;
	if (a[1] % 16 <= 1) return 0;
	static const unsigned char all[16] = { 0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
	if (!memcmp(a, all, 16)) return 0;
	return 1;
}

/* XGS_MCSNOOP_1 config text. cfg = {vlans={[vid]=...}, devs={[dev]=...}}; vlans keys are decimal
 * strings. */
static int numkey_cmp(const void *a, const void *b, void *ud) { (void)ud; double x = atof(*(const char *const *)a), y = atof(*(const char *const *)b); return x < y ? -1 : x > y; }
char *mc_config_text(sv *cfg)
{
	sbuf o = { 0 };
	sb_puts(&o, "XGS_MCSNOOP_1");
	sv *vl = sv_get(cfg, "vlans");
	int n; const char **vids = sv_sorted_keys(vl, &n);
	ptr_sort((void **)vids, n, numkey_cmp, NULL);
	for (int i = 0; i < n; i++) {
		sv *v = sv_get(vl, vids[i]);
		sb_printf(&o, "\nVLAN %s %d %d %s %s %s %s %s %s %s %s %s", vids[i], sv_getb(v, "querier"), sv_getb(v, "fast_leave"),
		          NUMTXT(sv_n(sv_get(v, "igmp_version"), 2)), NUMTXT(sv_n(sv_get(v, "mld_version"), 1)), NUMTXT(sv_n(sv_get(v, "qi"), 125)),
		          NUMTXT(sv_n(sv_get(v, "qri"), 10)), NUMTXT(sv_n(sv_get(v, "robustness"), 2)), NUMTXT(sv_n(sv_get(v, "lmqi"), 1)),
		          NUMTXT(sv_n(sv_get(v, "lmqc"), 2)), sv_gets(v, "qaddr4") ? sv_gets(v, "qaddr4") : "0.0.0.0", sv_gets(v, "qaddr6") ? sv_gets(v, "qaddr6") : "-");
		if (sv_truthy(sv_get(v, "ctrl"))) sb_printf(&o, "\nCTRL %s", vids[i]);
		sv *ports = sv_get(v, "ports");
		int nd; const char **devs = sv_sorted_keys(ports, &nd);
		for (int k = 0; k < nd; k++) {
			sv *p = sv_get(ports, devs[k]);
			sb_printf(&o, "\nPORT %s %s %s %d %s", vids[i], devs[k], NUMTXT(sv_n(sv_get(p, "port"), 0)), sv_getb(p, "tagged"), sv_gets(p, "mode"));
		}
	}
	sv *dv = sv_get(cfg, "devs");
	int nd; const char **devs = sv_sorted_keys(dv, &nd);
	for (int k = 0; k < nd; k++) {
		sv *x = sv_get(dv, devs[k]);
		sb_printf(&o, "\nDEV %s %s %s", devs[k], NUMTXT(sv_n(sv_get(x, "pvid"), 0)), sv_gets(x, "mac") ? sv_gets(x, "mac") : "-");
	}
	sb_puts(&o, "\nEND\n");
	return sb_done(&o);
}
