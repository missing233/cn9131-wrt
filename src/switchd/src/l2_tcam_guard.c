/* TCAM guards (l2_tcam_guard.h). */
#include "l2_tcam_guard.h"
#include "board.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define TG_MAX 96               /* ASIC_TCAM_BANK of the chip library */
#define TG_KERNEL_MAX 4000      /* a module parameter write is one page */
static const char *const FAM[] = { "ipv4", "ipv6", "arp" };

/* "a.b.c.d/len" or "x:x::/len" -> masked address bytes */
static int prefix(const char *t, int v6, unsigned char a[16], int *plen)
{
	const char *sl = strchr(t, '/');
	int max = v6 ? 128 : 32, n = max;
	char *addr = sl ? ar_strndup(t, (size_t)(sl - t)) : ar_strdup(t);
	if (sl) {
		char *e; long x = strtol(sl + 1, &e, 10);
		if (!sl[1] || *e || x < 0 || x > max) return 0;
		n = (int)x;
	}
	memset(a, 0, 16);
	if (!(v6 ? mc_ip6_bin(addr, a) : mc_ip4_bin(addr, a))) return 0;
	for (int i = 0; i < max / 8; i++) {
		int bits = n - 8 * i;
		a[i] &= bits >= 8 ? 0xff : bits <= 0 ? 0 : (unsigned char)(0xff00 >> bits);
	}
	*plen = n;
	return 1;
}
static const char *addr_text(int v6, const unsigned char a[16])
{
	return v6 ? mc_ip6_text(a) : ar_printf("%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
}

typedef struct { int untagged; sv *tagged; } members;   /* chip port mask; {vid text = mask} */

static void add(sv *w, const char *br, const members *m, int v6, int dst, const unsigned char a[16], int plen)
{
	sv *entries = sv_get(w, "entries");
	char words[64] = "";
	for (int i = 0; i < 8; i++) snprintf(words + strlen(words), sizeof words - strlen(words), " %u", (unsigned)a[2 * i] << 8 | a[2 * i + 1]);
	int kind = (v6 ? 2 : 0) | (dst ? 4 : 0);
	if (m->untagged) sv_push(entries, sv_strf("%d %d 0 %d%s", m->untagged, kind, plen, words));
	int nv; const char **vids = sv_sorted_keys(m->tagged, &nv);
	for (int i = 0; i < nv; i++) sv_push(entries, sv_strf("%d %d %s %d%s", (int)sv_n(sv_get(m->tagged, vids[i]), 0), kind | 1, vids[i], plen, words));
	sv_push(sv_get(w, "kernel"), sv_strf("%s %c%c %s/%d", br, v6 ? '6' : '4', dst ? 'd' : 's', addr_text(v6, a), plen));
}

/* One bridge's guards {entries, kernel, mask}, or NULL with the reason it cannot be guarded. */
static sv *bridge_want(const char *br, sv *facts, sv *local4, const char **why)
{
	sv *ipf = sv_get(sv_get(sv_get(facts, "bridges"), br), "ip_filter"), *devices = sv_get(facts, "devices");
	members m = { 0, sv_obj() };
	int ports = 0, mask = 0, nd, any = 0;
	const char **dk = sv_sorted_keys(devices, &nd);
	for (int i = 0; i < nd; i++) {
		const char *b = sv_gets(sv_get(devices, dk[i]), "bridge"), *digits = NULL;
		if (!b || strcmp(b, br)) continue;
		int p = bd_asic(BD, dk[i]);
		if (p) m.untagged |= 1 << p;
		else {
			const char *base = bd_base_dot(BD, dk[i], &digits);
			p = base ? bd_asic(BD, base) : 0;
			if (!p) continue;
			sv_set(m.tagged, digits, sv_num((int)sv_n(sv_get(m.tagged, digits), 0) | 1 << p));
		}
		mask |= 1 << p;
		ports++;
	}
	*why = "fewer than two switch ports";
	if (ports < 2) return NULL;
	sv *w = sv_obj();
	sv_set(w, "entries", sv_arr());
	sv_set(w, "kernel", sv_arr());
	sv_set(w, "mask", sv_num(mask));
	for (int k = 0; k < 3; k++) {
		sv *f = sv_get(ipf, FAM[k]);
		const char *st = sv_gets(f, "state");
		if (st && (!strcmp(st, "off") || !strcmp(st, "pass"))) continue;
		sv *gl = sv_get(f, "guards");
		*why = "a rule that no address prefix covers";
		if (!st || strcmp(st, "filter") || k == 2 || sv_len(gl) == 0) return NULL;
		for (int i = 0; i < sv_len(gl); i++) {
			const char *g = sv_s(sv_at(gl, i));
			unsigned char a[16]; int plen;
			any = 1;
			if (!strcmp(g, "dst-local")) {
				*why = k ? "IPv6 destination guard" : "local addresses unknown";
				if (k || !local4) return NULL;
				for (int j = 0; j < sv_len(local4); j++) {
					if (!prefix(sv_s(sv_at(local4, j)), 0, a, &plen)) return NULL;
					add(w, br, &m, 0, 1, a, plen);
				}
				continue;
			}
			int dst = !strncmp(g, "dst ", 4);
			*why = "IPv6 destination guard";
			if (dst && k) return NULL;
			*why = "malformed guard";
			if ((!dst && strncmp(g, "src ", 4)) || !prefix(g + 4, k, a, &plen)) return NULL;
			add(w, br, &m, k, dst, a, plen);
		}
	}
	*why = "no guard needed";
	return any ? w : NULL;
}

sv *tguard_candidates(sv *facts)
{
	sv *out = sv_arr(), *bridges = sv_get(facts, "bridges");
	int n; const char **bk = sv_sorted_keys(bridges, &n);
	for (int i = 0; i < n; i++) {
		sv *ipf = sv_get(sv_get(bridges, bk[i]), "ip_filter");
		for (int k = 0; k < 2; k++) if (sv_len(sv_get(sv_get(ipf, FAM[k]), "guards"))) { sv_push(out, sv_str(bk[i])); break; }
	}
	return out;
}
static void mark(sv *facts, const char *br)
{
	sv *ipf = sv_get(sv_get(sv_get(facts, "bridges"), br), "ip_filter");
	for (int k = 0; k < 2; k++) {
		sv *f = sv_get(ipf, FAM[k]);
		if (sv_len(sv_get(f, "guards"))) sv_set(f, "guard_ok", sv_bool(1));
	}
}
void tguard_assume(sv *facts)
{
	sv *c = tguard_candidates(facts);
	for (int i = 0; i < sv_len(c); i++) mark(facts, sv_s(sv_at(c, i)));
}

sv *tguard_want(sv *facts, sv *bridges, sv *local4, sv *skipped)
{
	sv *w = sv_obj(), *per = sv_obj(), *entries = sv_arr(), *kernel = sv_arr();
	int mask = 0;
	for (int i = 0; i < sv_len(bridges); i++) {
		const char *br = sv_s(sv_at(bridges, i)), *why = NULL;
		sv *b = sv_has(per, br) ? NULL : bridge_want(br, facts, local4, &why);
		if (!b) { if (why && skipped) sv_set(skipped, br, sv_str(why)); continue; }
		sv_set(per, br, b);
	}
	int n; const char **bk = sv_sorted_keys(per, &n);
	for (int i = 0; i < n; i++) {
		sv *b = sv_get(per, bk[i]);
		for (int k = 0; k < sv_len(sv_get(b, "entries")); k++) sv_push(entries, sv_at(sv_get(b, "entries"), k));
		for (int k = 0; k < sv_len(sv_get(b, "kernel")); k++) sv_push(kernel, sv_at(sv_get(b, "kernel"), k));
		mask |= (int)sv_n(sv_get(b, "mask"), 0);
	}
	char *text = ar_strdup("");
	for (int k = 0; k < sv_len(kernel); k++) text = ar_printf("%s%s%s", text, k ? "\n" : "", sv_s(sv_at(kernel, k)));
	if (sv_len(entries) > TG_MAX || strlen(text) > TG_KERNEL_MAX) {
		for (int i = 0; i < n && skipped; i++) sv_set(skipped, bk[i], sv_str("too many guard entries"));
		per = sv_obj(); entries = sv_arr(); text = ar_strdup(""); mask = 0;
	}
	sv_set(w, "bridges", per);
	sv_set(w, "entries", entries);
	sv_set(w, "kernel", sv_str(text));
	sv_set(w, "mask", sv_num(mask));
	return w;
}

static const char *param(tguard *g) { return ar_printf("%s/sys/module/npu/parameters/hwdom_guards", g->root ? g->root : ""); }
static char *kernel_read(tguard *g)
{
	char buf[4200];
	int fd = open(param(g), O_RDONLY | O_CLOEXEC);
	if (fd < 0) return NULL;
	ssize_t n = read(fd, buf, sizeof buf - 1);
	close(fd);
	if (n < 0) return NULL;
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == ' ')) n--;
	return ar_strndup(buf, (size_t)n);
}
/* the kernel keeps the text as written; a read that differs means it refused or lacks the parameter */
static int kernel_write(tguard *g, const char *text)
{
	int fd = open(param(g), O_WRONLY | O_TRUNC | O_CLOEXEC);
	if (fd < 0) return -1;
	const char *line = ar_printf("%s\n", text);
	ssize_t w = write(fd, line, strlen(line));
	if (close(fd) || w != (ssize_t)strlen(line)) return -1;
	char *back = kernel_read(g);
	return back && !strcmp(back, text) ? 0 : -1;
}
/* lines of a that are also lines of b */
static const char *common_lines(const char *a, const char *b)
{
	char *out = ar_strdup("");
	for (const char *p = a; *p; ) {
		size_t k = strcspn(p, "\n");
		const char *line = ar_strndup(p, k), *q = b;
		p += k + (p[k] == '\n');
		for (; *q; q += strcspn(q, "\n") + (q[strcspn(q, "\n")] == '\n'))
			if (!strncmp(q, line, k) && (q[k] == '\n' || !q[k])) { out = ar_printf("%s%s%s", out, *out ? "\n" : "", line); break; }
	}
	return out;
}

static int chip_run(tguard *g, sv *lines)
{
	sv *r = npuctl_batch(g->chip, lines);
	if (!r) { snprintf(g->error, sizeof g->error, "channel: %s", g->chip->last_error); return -1; }
	for (int i = 0; i < sv_len(lines); i++) {
		sv *e = sv_at(r, i);
		if (e && sv_getb(e, "ok")) continue;
		snprintf(g->error, sizeof g->error, "%s: %s", sv_s(sv_at(lines, i)), e && sv_gets(e, "text") ? sv_gets(e, "text") : "no answer");
		return -1;
	}
	return 0;
}
static sv *chip_lines_of(sv *want)
{
	sv *l = sv_arr(), *entries = sv_get(want, "entries");
	sv_push(l, sv_str("asic tcam hold"));
	sv_push(l, sv_str("asic tcam begin"));
	for (int i = 0; i < sv_len(entries); i++) sv_push(l, sv_strf("asic tcam entry %d %s", i, sv_s(sv_at(entries, i))));
	sv_push(l, sv_strf("asic tcam commit %d", (int)sv_n(sv_get(want, "mask"), 0)));
	if (!sv_len(entries)) sv_push(l, sv_str("asic tcam release"));
	return l;
}
/* what the chip holds: 1 = this set, 0 = something else or nothing, -1 = no answer */
static int chip_holds(tguard *g, sv *want)
{
	char a[64];
	if (chip_cmd(g->chip, "tcam status", a, sizeof a)) return -1;
	return !strcmp(a, ar_printf("1 %d %d", sv_len(sv_get(want, "entries")), (int)sv_n(sv_get(want, "mask"), 0)));
}

static void forget(tguard *g) { free(g->applied); g->applied = NULL; }
/* exemptions first, then the chip; the state stays unknown while the chip cannot confirm */
void tguard_clear(tguard *g)
{
	sv *none = sv_obj();
	sv_set(none, "entries", sv_arr());
	sv_set(none, "mask", sv_num(0));
	kernel_write(g, "");
	char a[64];
	forget(g);
	if (chip_cmd(g->chip, "tcam status", a, sizeof a)) return;
	if (strcmp(a, "0 0 0") && chip_run(g, chip_lines_of(none))) return;
	g->applied = strdup("");
}

/* Kernel exemptions stay within what the chip traps: they shrink to the part both sets share
 * before the chip changes and grow to the new set after it. */
static int install(tguard *g, sv *want, const char *old_kernel)
{
	const char *kernel = sv_gets(want, "kernel");
	if (kernel_write(g, common_lines(old_kernel, kernel))) { snprintf(g->error, sizeof g->error, "kernel hwdom_guards parameter refused the list"); return -1; }
	if (chip_run(g, chip_lines_of(want))) return -1;
	if (kernel_write(g, kernel)) { snprintf(g->error, sizeof g->error, "kernel hwdom_guards parameter refused the list"); return -1; }
	return 0;
}

void tguard_sync(tguard *g, sv *facts, sv *bridges)
{
	sv *skipped = sv_obj();
	sv *want = tguard_want(facts, bridges, g->local4 ? g->local4() : NULL, skipped);
	const char *text = sv_json(want, SVJ_SORTED);
	g->addr_watch = sv_len(bridges) > 0;
	int empty = sv_len(sv_get(want, "entries")) == 0;
	if (!g->applied) {
		/* not known what an earlier switchd left: an empty set removes it, any other replaces it */
		if (empty) { tguard_clear(g); return; }
		g->applied = strdup("");
	}
	int same = !strcmp(g->applied, empty ? "" : text);
	if (same && !empty && chip_holds(g, want) != 1) same = 0;   /* NPU or UMSD restarted */
	if (!same) {
		char perr[64];
		sv *old = *g->applied ? sv_parse(g->applied, strlen(g->applied), perr, sizeof perr) : NULL;
		g->error[0] = 0;
		if (install(g, want, old ? sv_gets(old, "kernel") : "")) {
			g->failures++;
			tguard_clear(g);
			return;
		}
		g->installs++;
		forget(g);
		g->applied = strdup(empty ? "" : text);
	}
	tguard_mark(g, facts);
}

void tguard_mark(tguard *g, sv *facts)
{
	if (!g->applied || !*g->applied) return;
	char perr[64];
	sv *have = sv_get(sv_parse(g->applied, strlen(g->applied), perr, sizeof perr), "bridges");
	sv *local4 = NULL; int asked = 0;
	int n; const char **bk = sv_sorted_keys(have, &n);
	for (int i = 0; i < n; i++) {
		const char *why;
		if (!asked) { local4 = g->local4 ? g->local4() : NULL; asked = 1; }
		sv *now = bridge_want(bk[i], facts, local4, &why);
		if (now && sv_equal(now, sv_get(have, bk[i]))) mark(facts, bk[i]);
	}
}

sv *tguard_status(tguard *g)
{
	sv *o = sv_obj();
	char perr[64];
	sv *have = g->applied && *g->applied ? sv_parse(g->applied, strlen(g->applied), perr, sizeof perr) : NULL;
	sv_set(o, "entries", sv_num(sv_len(sv_get(have, "entries"))));
	sv_set(o, "bridges", sv_num(sv_nkeys(sv_get(have, "bridges"))));
	sv_set(o, "installs", sv_num((double)g->installs));
	sv_set(o, "failures", sv_num((double)g->failures));
	if (g->error[0]) sv_set(o, "last_error", sv_str(g->error));
	return o;
}
