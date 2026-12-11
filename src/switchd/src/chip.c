/* Chip transaction layer: NPU channel client and backends (CHIP-PROTOCOL.md). */
#include "chip.h"
#include <syslog.h>
#include "common.h"
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>

sv *npuctl_chunks(sv *lines, int max_lines, int max_bytes)
{
	sv *out = sv_arr();
	sbuf cur = { 0 };
	int n = 0, sz = 0;
	for (int i = 0; i < sv_len(lines); i++) {
		const char *l = sv_s(sv_at(lines, i));
		int len = (int)strlen(l);
		if (n > 0 && (n >= max_lines || sz + len + 1 > max_bytes)) { sv_push(out, sv_str(sb_done(&cur))); cur = (sbuf){ 0 }; n = sz = 0; }
		sb_puts(&cur, l); sb_puts(&cur, "\n");
		n++; sz += len + 1;
	}
	if (n > 0) sv_push(out, sv_str(sb_done(&cur)));
	return out;
}
sv *npuctl_parse(const char *out)
{
	sv *r = sv_arr();
	const char *p = out ? out : "";
	while (*p) {
		size_t k = strcspn(p, "\n");
		char *line = ar_strndup(p, k);
		p += k + (p[k] == '\n');
		sv *e = sv_obj();
		long v; int code; char text[256] = "";
		if (sscanf(line, "OK %ld", &v) == 1 && !strncmp(line, "OK ", 3)) {
			sv_set(e, "ok", sv_bool(1));
			sv_set(e, "value", sv_num((double)v));
			sv_set(e, "line", sv_str(line));
		} else if (sscanf(line, "ERR %d %255[^\n]", &code, text) >= 1 && !strncmp(line, "ERR ", 4)) {
			sv_set(e, "ok", sv_bool(0));
			sv_set(e, "code", sv_num(code));
			sv_set(e, "text", sv_str(text));
		} else if (!strncmp(line, "OK ", 3)) {
			sv_set(e, "ok", sv_bool(1));
			sv_set(e, "line", sv_str(line));
		} else continue;
		sv_push(r, e);
	}
	return r;
}

/* One batch through the transport hook (ML2; tests substitute the vendor channel). ML2 packs
 * the lines into frames itself (64 KiB per request). */
static sv *batch_n(chip *c, sv *lines, int max_lines)
{
	c->tx_batches++;
	if (!c->xfer_hook) {
		c->xfer_rc = -ENOTCONN;
		snprintf(c->last_error, sizeof c->last_error, "no NPU transport");
		c->tx_errors++;
		return NULL;
	}
	int ml2 = !strcmp(c->name, "ml2");
	sv *chunks = npuctl_chunks(lines, ml2 ? 1 << 20 : max_lines, ml2 ? 65536 : NPUCTL_MAX_BYTES);
	sbuf all = { 0 };
	for (int i = 0; i < sv_len(chunks); i++) {
		char *reply = c->xfer_hook(c->xfer_ud, sv_s(sv_at(chunks, i)));
		if (!reply) { if (c->seen) c->tx_errors++; return NULL; }
		/* what the wait for the NPU left behind is not a channel error */
		if (!c->seen) { c->seen = 1; c->last_error[0] = 0; }
		sb_puts(&all, reply);
	}
	return npuctl_parse(sb_done(&all));
}

sv *npuctl_batch(chip *c, sv *lines) { return batch_n(c, lines, NPUCTL_MAX_LINES); }
/* hello's lib= must equal the NPU firmware version of this image: the ASIC entries are those of that agent build */
static int version_ok(chip *c, const char *hello)
{
	char want[64] = "";
	FILE *f = c->version_file ? fopen(c->version_file, "r") : NULL;
	if (!f) return 1;
	if (!fgets(want, sizeof want, f)) want[0] = 0;
	fclose(f);
	want[strcspn(want, " \t\r\n")] = 0;
	const char *lib = strstr(hello, " lib=");
	size_t n = strlen(want);
	if (lib && !strncmp(lib + 5, want, n) && (lib[5 + n] == ' ' || !lib[5 + n])) return 1;
	snprintf(c->last_error, sizeof c->last_error, "npu agent version mismatch: %.*s, expected %s",
		lib ? (int)strcspn(lib + 5, " ") : 1, lib ? lib + 5 : "-", want);
	return 0;
}
static int np_hello(chip *c)
{
	sv *l = sv_arr();
	sv_push(l, sv_str("hello 1"));
	sv_push(l, sv_str("asic version"));   /* probe for the NPU-side asic text entry; an old agent answers ERR -5 unknown command */
	sv *r = npuctl_batch(c, l);
	if (!r) return c->xfer_rc;   /* every NULL exit of the batch records its errno */
	if (sv_len(r) < 1 || !sv_getb(sv_at(r, 0), "ok")) {
		snprintf(c->last_error, sizeof c->last_error, "hello: %s", sv_gets(sv_at(r, 0), "text") ? sv_gets(sv_at(r, 0), "text") : "no answer");
		return -EPROTO;
	}
	snprintf(c->identity, sizeof c->identity, "%s", sv_gets(sv_at(r, 0), "line") ? sv_gets(sv_at(r, 0), "line") : "");
	if (!version_ok(c, c->identity)) { c->asic_cmd = 0; return -EPROTO; }
	c->asic_cmd = sv_len(r) >= 2 && sv_getb(sv_at(r, 1), "ok");
	if (!c->asic_cmd)
		snprintf(c->last_error, sizeof c->last_error, "asic version: %s", sv_gets(sv_at(r, 1), "text") ? sv_gets(sv_at(r, 1), "text") : "no answer");
	return 0;
}
int chip_watch_step(chip_watch *w, const chip *c, const char *before, int rc)
{
	/* a contended sequence file, a full NPU job queue or an operation the NPU's schema table lacks
	 * says nothing about the channel */
	if (rc == -EBUSY || rc == -95) {   /* -95: ML2_UNSUPPORTED (typed.h) */
		if (!w->down) w->delay_ms = 10000;
		return 0;
	}
	if (rc) {
		int was = w->down;
		w->delay_ms = !was ? 1000 : w->delay_ms * 2 > 10000 ? 10000 : w->delay_ms * 2;
		w->down = 1;
		return was ? 0 : -1;
	}
	int full = w->down || strcmp(before, c->identity);
	w->down = 0;
	w->delay_ms = 10000;
	return full;
}
/* plan download: asic plan-begin <sha> / asic plan-line <text>... / asic plan-apply [repair] */
static int np_apply(chip *c, const char *plan, const char *sha, sv *report)
{
	if (!c->asic_cmd) { snprintf(c->last_error, sizeof c->last_error, "NPU agent.so has no ASIC text command entry (asic …); see CHIP-PROTOCOL.md"); return -ENOSYS; }
	sv *l = sv_arr();
	sv_push(l, sv_strf("asic plan-begin %s", sha));
	const char *p = plan;
	while (*p) {
		size_t k = strcspn(p, "\n");
		if (k) sv_push(l, sv_strf("asic plan-line %.*s", (int)k, p));
		p += k + (p[k] == '\n');
	}
	sv_push(l, sv_str("asic plan-apply"));
	sv *r = npuctl_batch(c, l);
	if (!r) return -EIO;
	for (int i = 0; i < sv_len(r); i++) if (!sv_getb(sv_at(r, i), "ok")) {
		snprintf(c->last_error, sizeof c->last_error, "asic: %s", sv_gets(sv_at(r, i), "text") ? sv_gets(sv_at(r, i), "text") : "error");
		if (report) sv_set(report, "error", sv_str(c->last_error));
		return -EIO;
	}
	if (report) sv_set(report, "replies", r);
	return 0;
}
static int np_atu(chip *c, sv *add, sv *del, sv *report)
{
	if (!c->asic_cmd) return -ENOSYS;
	sv *l = sv_arr();
	for (int i = 0; i < sv_len(del); i++) { sv *e = sv_at(del, i); sv_push(l, sv_strf("asic atu-del %s %s", NUMTXT(sv_n(sv_get(e, "vid"), 0)), sv_gets(e, "mac"))); }
	for (int i = 0; i < sv_len(add); i++) { sv *e = sv_at(add, i); sv_push(l, sv_strf("asic atu-add %s %s %s %s", NUMTXT(sv_n(sv_get(e, "vid"), 0)), sv_gets(e, "mac"), NUMTXT(sv_n(sv_get(e, "mask"), 0)), NUMTXT(sv_n(sv_get(e, "state"), 7)))); }
	if (!sv_len(l)) return 0;
	sv *r = npuctl_batch(c, l);
	if (!r) return -EIO;
	if (report) sv_set(report, "replies", r);
	return 0;
}
chip *chip_npuctl(void)
{
	chip *c = calloc(1, sizeof *c);
	c->name = "npuctl";
	c->version_file = "/opt/sophos/npu-fw/version";
	c->timeout_ms = 20000;
	c->hello = np_hello; c->apply_plan = np_apply; c->atu_sync = np_atu;
	return c;
}

static int sh_hello(chip *c) { snprintf(c->identity, sizeof c->identity, "shadow"); return 0; }
static int sh_apply(chip *c, const char *plan, const char *sha, sv *report) { if (report) sv_set(report, "shadow", sv_bool(1)); return 0; }
static int sh_atu(chip *c, sv *add, sv *del, sv *report) { if (report) { sv_set(report, "shadow", sv_bool(1)); sv_set(report, "add", sv_num(sv_len(add))); sv_set(report, "del", sv_num(sv_len(del))); } return 0; }
chip *chip_shadow(void)
{
	chip *c = calloc(1, sizeof *c);
	c->name = "shadow";
	c->hello = sh_hello; c->apply_plan = sh_apply; c->atu_sync = sh_atu;
	return c;
}

int chip_stage(chip *c, const char *text, const char *sha)
{
	sv *l = sv_arr();
	sv_push(l, sv_strf("asic plan-begin %s", sha));
	for (const char *p = text; *p;) {
		size_t k = strcspn(p, "\n");
		if (k) sv_push(l, sv_strf("asic plan-line %.*s", (int)k, p));
		p += k + (p[k] == '\n');
	}
	sv *r = npuctl_batch(c, l);
	if (!r) return -EIO;
	for (int i = 0; i < sv_len(r); i++) if (!sv_getb(sv_at(r, i), "ok")) {
		snprintf(c->last_error, sizeof c->last_error, "asic: %s", sv_gets(sv_at(r, i), "text") ? sv_gets(sv_at(r, i), "text") : "error");
		return -EIO;
	}
	if (sv_len(r) != sv_len(l)) { snprintf(c->last_error, sizeof c->last_error, "asic: short answer"); return -EIO; }
	return 0;
}
int chip_cmd(chip *c, const char *cmd, char *answer, int n)
{
	sv *l = sv_arr();
	sv_push(l, sv_strf("asic %s", cmd));
	sv *r = npuctl_batch(c, l);
	if (!r || sv_len(r) < 1) { if (r) snprintf(c->last_error, sizeof c->last_error, "asic %s: no answer", cmd); return -EIO; }
	sv *e = sv_at(r, 0);
	if (!sv_getb(e, "ok")) { snprintf(c->last_error, sizeof c->last_error, "%s", sv_gets(e, "text") ? sv_gets(e, "text") : "error"); return -EIO; }
	const char *line = sv_gets(e, "line");
	if (answer) snprintf(answer, (size_t)n, "%s", line && strlen(line) > 3 ? line + 3 : "");
	return 0;
}
/* "asic line N" requests are short: pack them by bytes (request <= 900 B); the reply stops at 1008 B */
#define LINE_REQ 64
sv *chip_lines(chip *c, const char *cmd)
{
	/* the command and its first output lines go in one transfer (each costs a ~0.4 s round trip);
	 * requests past the end of the output just answer ERR */
	sv *first = sv_arr();
	sv_push(first, sv_strf("asic %s", cmd));
	size_t used = strlen(cmd) + 6;
	for (int k = 0; k < LINE_REQ - 1; k++) { sv *x = sv_strf("asic line %d", k); used += strlen(sv_s(x)) + 1; if (used > NPUCTL_MAX_BYTES) break; sv_push(first, x); }
	sv *r0 = batch_n(c, first, LINE_REQ);
	if (!strcmp(c->name, "npuctl") && r0 && sv_len(r0) >= 1 && !sv_getb(sv_at(r0, 0), "ok")) {
		/* The vendor receiver can truncate requests; ML2 authenticates complete frames. */
		syslog(LOG_NOTICE, "asic %s: %s, resending", cmd, sv_gets(sv_at(r0, 0), "text") ? sv_gets(sv_at(r0, 0), "text") : "error");
		r0 = batch_n(c, first, LINE_REQ);
	}
	if (!r0 || sv_len(r0) < 1) { if (r0) snprintf(c->last_error, sizeof c->last_error, "asic %s: no answer", cmd); return NULL; }
	sv *e0 = sv_at(r0, 0);
	if (!sv_getb(e0, "ok")) { snprintf(c->last_error, sizeof c->last_error, "%s", sv_gets(e0, "text") ? sv_gets(e0, "text") : "error"); return NULL; }
	const char *a = sv_gets(e0, "line");
	int n = a && strlen(a) > 3 ? atoi(a + 3) : 0;
	sv *out = sv_arr();
	int i = 0;
	for (int k = 1; k < sv_len(r0) && i < n; k++, i++) {
		const char *t = sv_gets(sv_at(r0, k), "line");
		if (!sv_getb(sv_at(r0, k), "ok") || !t) { snprintf(c->last_error, sizeof c->last_error, "asic line %d failed", i); return NULL; }
		sv_push(out, sv_str(t + 3));
	}
	/* one channel reply holds at most 1008 bytes and the agent stops at a whole line when it is full:
	 * take what came and ask again from there */
	int per = LINE_REQ, empty = 0;
	while (i < n) {
		sv *l = sv_arr();
		size_t used = 0;
		for (int k = i; k < n && k < i + per; k++) { sv *x = sv_strf("asic line %d", k); used += strlen(sv_s(x)) + 1; if (used > NPUCTL_MAX_BYTES) break; sv_push(l, x); }
		sv *r = batch_n(c, l, LINE_REQ);
		int got = r ? sv_len(r) : 0;
		if (got > sv_len(l)) got = sv_len(l);
		for (int k = 0; k < got; k++) {
			const char *t = sv_gets(sv_at(r, k), "line");
			if (!sv_getb(sv_at(r, k), "ok") || !t) { snprintf(c->last_error, sizeof c->last_error, "asic line %d failed", i + k); return NULL; }
			sv_push(out, sv_str(t + 3));
		}
		if (got == 0) {
			if (!r || ++empty > 3 || per == 1) { snprintf(c->last_error, sizeof c->last_error, "asic line %d: short answer", i); return NULL; }
			per = per > 1 ? per / 2 : 1;
			continue;
		}
		empty = 0;
		i += got;
		if (got < sv_len(l)) per = got > 1 ? got : 1;
	}
	return out;
}
/* commands that print exactly one line: the command and "line 0" per pair, all pairs in few transfers */
static sv *lines1_once(chip *c, sv *req, int n)
{
	sv *r = batch_n(c, req, LINE_REQ);
	if (!r || sv_len(r) != sv_len(req)) { snprintf(c->last_error, sizeof c->last_error, "asic: short answer"); return NULL; }
	sv *out = sv_arr();
	for (int i = 0; i < n; i++) {
		sv *e = sv_at(r, 2 * i), *l = sv_at(r, 2 * i + 1);
		if (!sv_getb(e, "ok") || !sv_getb(l, "ok")) {
			sv *bad = sv_getb(e, "ok") ? l : e;
			snprintf(c->last_error, sizeof c->last_error, "%s", sv_gets(bad, "text") ? sv_gets(bad, "text") : "error");
			return NULL;
		}
		const char *t = sv_gets(l, "line");
		sv_push(out, sv_str(t && strlen(t) > 3 ? t + 3 : ""));
	}
	return out;
}
sv *chip_lines1(chip *c, sv *cmds)
{
	sv *req = sv_arr();
	for (int i = 0; i < sv_len(cmds); i++) {
		sv_push(req, sv_strf("asic %s", sv_s(sv_at(cmds, i))));
		sv_push(req, sv_str("asic line 0"));
	}
	sv *out = lines1_once(c, req, sv_len(cmds));
	if (!out && !strcmp(c->name, "npuctl")) {
		/* Retry only the vendor truncation path; these writes are idempotent. */
		syslog(LOG_NOTICE, "asic %s: %s, resending", sv_s(sv_at(cmds, 0)), c->last_error);
		out = lines1_once(c, req, sv_len(cmds));
	}
	return out;
}
