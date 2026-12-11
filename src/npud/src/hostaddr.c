/* This box's own addresses -> agent host-local4/host-local6 (see hostaddr.h). */
#include "hostaddr.h"
#include "npud.h"
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int cmp4(const void *a, const void *b) { uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b; return x < y ? -1 : x > y; }
static int cmp6(const void *a, const void *b) { return memcmp(a, b, 16); }

static int keep4(uint32_t a) { return a && (a >> 24) != 127 && a < 0xe0000000U; }
static int keep6(const uint8_t *a)
{
	static const uint8_t z[16], one[16] = { [15] = 1 };
	return memcmp(a, z, 16) && memcmp(a, one, 16) && a[0] != 0xff && !(a[0] == 0xfe && (a[1] & 0xc0) == 0x80);
}

lt *hostaddr_plan(const lt *addrs)
{
	size_t na = lt_len(addrs), n4 = 0, n6 = 0;
	uint32_t *v4 = malloc((na + 1) * sizeof *v4);
	uint8_t (*v6)[16] = malloc((na + 1) * sizeof *v6);
	if (!v4 || !v6) { fputs("npud: out of memory\n", stderr); abort(); }
	for (size_t i = 1; i <= na; i++) {
		const char *s = lt_s(lt_geti(addrs, (double)i));
		struct in_addr a; struct in6_addr b;
		if (!s) continue;
		if (inet_pton(AF_INET, s, &a) == 1) { if (keep4(ntohl(a.s_addr))) v4[n4++] = ntohl(a.s_addr); }
		else if (inet_pton(AF_INET6, s, &b) == 1 && keep6(b.s6_addr)) memcpy(v6[n6++], b.s6_addr, 16);
	}
	qsort(v4, n4, sizeof *v4, cmp4);
	qsort(v6, n6, sizeof *v6, cmp6);
	size_t u4 = 0, u6 = 0;
	for (size_t i = 0; i < n4; i++) if (!u4 || v4[i] != v4[u4 - 1]) v4[u4++] = v4[i];
	for (size_t i = 0; i < n6; i++) if (!u6 || memcmp(v6[i], v6[u6 - 1], 16)) memmove(v6[u6++], v6[i], 16);
	size_t skipped = (u4 > HOSTADDR_N4 ? u4 - HOSTADDR_N4 : 0) + (u6 > HOSTADDR_N6 ? u6 - HOSTADDR_N6 : 0);
	if (u4 > HOSTADDR_N4) u4 = HOSTADDR_N4;
	if (u6 > HOSTADDR_N6) u6 = HOSTADDR_N6;
	lbuf lines; lb_init(&lines);
	lb_adds(&lines, "begin\nhost-reset\n");
	uint32_t h = 0x811c9dc5U;
	for (size_t i = 0; i < u4; i++) {
		lb_addf(&lines, "host-local4 %u\n", v4[i]);
		for (int b = 24; b >= 0; b -= 8) { h ^= (v4[i] >> b) & 0xff; h *= 0x01000193U; }
	}
	for (size_t i = 0; i < u6; i++) {
		lb_adds(&lines, "host-local6 ");
		for (int b = 0; b < 16; b++) { lb_addf(&lines, "%02x", v6[i][b]); h ^= v6[i][b]; h *= 0x01000193U; }
		lb_addc(&lines, '\n');
	}
	lb_adds(&lines, "commit\n");
	free(v4); free(v6);
	lt *P = lt_tab();
	lt_set(P, "lines", lb_lt(&lines));
	lt_set(P, "want", lt_strf("OK host n4=%zu n6=%zu sig=%08x", u4, u6, h));
	lt_set(P, "skipped", lt_num((double)skipped));
	return P;
}

static const char *line1(const lt *lines) { const char *s = lines ? lt_s(lt_geti(lines, 1)) : NULL; return s ? s : ""; }

int hostaddr_step(npud_ctx *x, const lt *addrs)
{
	static size_t skipped_logged;
	if (!addrs || !x->chan.up) return -1;   /* no dump, or the session recovery probes a down channel */
	lt *P = hostaddr_plan(addrs), *err = NULL;
	size_t skipped = (size_t)lt_getn(P, "skipped", 0);
	if (skipped != skipped_logged) {
		if (skipped) {
			char m[160]; snprintf(m, sizeof m, "hostaddr: %zu addresses past the NPU's host address table; traffic to them is not prioritised", skipped);
			x->syslog(x, 4, m);
		}
		skipped_logged = skipped;
	}
	lt *st = rss_batch(x, "host-status\n", &err);
	if (st && strcmp(line1(st), lt_gets(P, "want"))) {
		lt *r = rss_batch(x, lt_gets(P, "lines"), &err);
		for (size_t i = 1; r && i <= lt_len(r); i++)
			if (strcmp(lt_s(lt_geti(r, (double)i)), "OK 0")) { lt_unref(r); r = NULL; break; }
		lt_unref(st);
		st = r ? rss_batch(x, "host-status\n", &err) : NULL;
		lt_unref(r);
	}
	int rc = st && !strcmp(line1(st), lt_gets(P, "want")) ? 0 : -1;
	if (rc) {
		char m[160]; snprintf(m, sizeof m, "hostaddr: host address table not written: %s", err && lt_isstr(err) ? lt_s(err) : line1(st));
		x->syslog(x, 4, m);
	}
	lt_unref(st); lt_unref(err); lt_unref(P);
	return rc;
}
