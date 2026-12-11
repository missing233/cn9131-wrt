/* npuchan — x86→NPU channel (see npuchan.h): hello framing, chunking and version check
 * over the transfer function npuchan_ml2() installs. */
#include "npuchan.h"
#include "lpat.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static long now_s(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (long)t.tv_sec; }
static void set_up(npuchan *c, int up)
{
	c->up = up;
	if (up) c->down_since = 0;
	else if (!c->down_since) c->down_since = now_s();
}

void npuchan_init(npuchan *c) { memset(c, 0, sizeof(*c)); c->down_since = now_s(); }

int npuchan_version(npuchan *c)
{
	char v[64];
	if (!c->version || c->version(c->xfer_ud, v, sizeof v)) return -1;
	v[strcspn(v, "\r\n ")] = 0;
	snprintf(c->running_version, sizeof c->running_version, "%s", v);
	return v[0] ? 0 : -1;
}

void npuchan_flash_record(npuchan *c, const char *rec, size_t len)
{
	lt *why = lp_match1(rec, len, "^([^\n]+)");
	lt *target = lp_match1(rec, len, "\ntarget=([^\n]+)");
	snprintf(c->flash_state, sizeof c->flash_state, "%s", why ? lt_s(why) : "");
	snprintf(c->flash_target, sizeof c->flash_target, "%s", target ? lt_s(target) : "");
	lt_unref(why); lt_unref(target);
}

int npuchan_flash_void(npuchan *c)
{
	if (!c->flash_state[0] || !c->flash_target[0] || strcmp(c->flash_target, c->running_version)) return 0;
	c->flash_state[0] = 0;
	c->flash_target[0] = 0;
	return 1;
}

void npuchan_close(npuchan *c) { if (c->xfer_close) { c->xfer_close(c->xfer_ud); c->xfer_close = NULL; c->xfer_ud = NULL; } }

lt *npuchan_chunks(const char *batch, int with_hello)
{
	lt *chunks = lt_tab();
	lbuf cur; lb_init(&cur);
	size_t sz = 0; int cnt = 0;
	if (with_hello) { lb_adds(&cur, "hello 1\n"); sz = 8; cnt = 1; }
	const char *p = batch ? batch : "";
	while (*p) {
		const char *nl = strchr(p, '\n');
		size_t n = nl ? (size_t)(nl - p) : strlen(p);
		size_t l = n + 1;
		if (cnt > 0 && (sz + l > NPUCHAN_CHUNK_BYTES || cnt >= NPUCHAN_CHUNK_LINES)) {
			lt_push(chunks, lb_lt(&cur));
			sz = 0; cnt = 0;
		}
		lb_add(&cur, p, n); lb_addc(&cur, '\n');
		sz += l; cnt++;
		p += nl ? n + 1 : n;
	}
	if (cnt > 0) lt_push(chunks, lb_lt(&cur));
	else lb_free(&cur);
	return chunks;
}

static int parse_hello(npuchan *c, const lt *line)
{
	if (!lt_isstr(line) || strncmp(lt_s(line), "OK proto=1 ", 11)) return 0;
	struct { const char *k; char *dst; size_t n; } f[] = {
		{ " pid=", c->pid, sizeof(c->pid) }, { " start=", c->start, sizeof(c->start) }, { " lib=", c->lib, sizeof(c->lib) },
		{ " boot=", c->boot, sizeof(c->boot) }, { " build=", c->build, sizeof(c->build) } };
	for (size_t i = 0; i < sizeof(f) / sizeof(f[0]); i++) {
		const char *s = strstr(lt_s(line), f[i].k);
		f[i].dst[0] = 0;
		if (!s) continue;
		s += strlen(f[i].k);
		size_t n = strcspn(s, " \n");
		if (n >= f[i].n) n = f[i].n - 1;
		memcpy(f[i].dst, s, n); f[i].dst[n] = 0;
	}
	if (!c->pid[0] || !c->start[0] || strspn(c->pid, "0123456789") != strlen(c->pid) || strspn(c->start, "0123456789") != strlen(c->start)) return 0;
	return c->lib[0] != 0;
}

static int some_err(const lt *s)
{
	const char *p = lt_s(s);
	return p && (!strncmp(p, "ERR", 3) || strstr(p, "\nERR"));
}

static lt *rstrip_nl(const lt *s)
{
	size_t n = lt_slen(s);
	while (n && lt_s(s)[n - 1] == '\n') n--;
	return lt_strn(lt_s(s), n);
}

static int fail(npuchan *c, int rc, lt **out, const char *fmt, ...) __attribute__((format(printf, 4, 5)));
static int fail(npuchan *c, int rc, lt **out, const char *fmt, ...)
{
	char buf[512];
	va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
	snprintf(c->last_error, sizeof(c->last_error), "%.*s", (int)sizeof(c->last_error) - 1, buf);
	c->errors++;
	set_up(c, 0);
	*out = lt_str(buf);
	return rc;
}

static const char *expect_text(const npuchan *c, char *b, size_t n)
{
	snprintf(b, n, "expected agent %s", c->expect_version[0] ? c->expect_version : "(unknown)");
	return b;
}

/* A line the NPU or the local schema table does not know: the request failed, not the channel. */
static int refused(lt **out, size_t chunk)
{
	*out = lt_strf("npu command not supported (chunk %zu, ML2 %d)", chunk, NPUCHAN_UNSUPPORTED);
	return NPUCHAN_RC_UNSUPPORTED;
}

int npuchan_run(npuchan *c, const char *mode, const char *batch, lt **out)
{
	char ex[200];
	int run = !strcmp(mode, "run");
	lt *chunks = npuchan_chunks(run ? batch : "", 1);
	lt *first = NULL;
	int e = c->xfer(c->xfer_ud, lt_s(lt_geti(chunks, 1)), lt_slen(lt_geti(chunks, 1)), &first);
	c->transfers++;
	if (e == NPUCHAN_UNSUPPORTED) {
		lt_unref(chunks);
		return refused(out, 1);
	}
	if (e) {
		int rc = fail(c, NPUCHAN_RC_TRANSPORT, out, "npu channel unavailable: ML2 NPU operation failed (%d) (current agent: no reply; %s)", e, expect_text(c, ex, sizeof(ex)));
		lt_unref(chunks);
		return rc;
	}
	const char *nl = strchr(lt_s(first), '\n');
	lt *h = nl ? lt_strn(lt_s(first), (size_t)(nl - lt_s(first))) : lt_ref(first);
	lt *rest = nl ? lt_str(nl + 1) : lt_str("");
	int ok = parse_hello(c, h);
	lt_unref(h);
	if (!ok) {
		lt *f = rstrip_nl(first);
		int rc = fail(c, NPUCHAN_RC_TRANSPORT, out, "npu channel: unexpected hello reply \"%.120s\" (%s)", lt_s(f), expect_text(c, ex, sizeof(ex)));
		lt_unref(f); lt_unref(first); lt_unref(rest); lt_unref(chunks);
		return rc;
	}
	lt_unref(first);
	if (c->expect_version[0] && strcmp(c->lib, c->expect_version)) {
		int rc = fail(c, NPUCHAN_RC_VERSION, out, "npu agent version mismatch: resident agent %s (USFP build %s, pid %s), %s; the NPU firmware must be reflashed",
			c->lib, c->build[0] ? c->build : "?", c->pid, expect_text(c, ex, sizeof(ex)));
		lt_unref(rest); lt_unref(chunks);
		return rc;
	}
	set_up(c, 1);
	c->last_error[0] = 0;
	lbuf o; lb_init(&o);
	lb_addf(&o, "IDENT=%s:%s CHANNEL=up LIB=%s BOOT=%s RPC=1", c->pid, c->start, c->lib, c->boot);
	int rc = 0;
	lt *r0 = rstrip_nl(rest);
	if (lt_slen(r0)) { lb_addc(&o, '\n'); lb_add(&o, lt_s(r0), lt_slen(r0)); if (some_err(r0)) rc = 1; }
	lt_unref(r0); lt_unref(rest);
	for (size_t i = 2; run && i <= lt_len(chunks); i++) {
		lt *ch = lt_geti(chunks, (double)i);
		lt *r = NULL;
		e = c->xfer(c->xfer_ud, lt_s(ch), lt_slen(ch), &r);
		c->transfers++;
		if (e) {
			lb_free(&o);
			lt_unref(chunks);
			if (e == NPUCHAN_UNSUPPORTED) return refused(out, i);
			return fail(c, NPUCHAN_RC_TRANSPORT, out, "npu channel failed in the middle of a batch (chunk %zu): ML2 NPU operation failed (%d)", i, e);
		}
		lt *rr = rstrip_nl(r);
		if (lt_slen(rr)) { lb_addc(&o, '\n'); lb_add(&o, lt_s(rr), lt_slen(rr)); if (some_err(rr)) rc = 1; }
		lt_unref(rr); lt_unref(r);
	}
	lt_unref(chunks);
	*out = lb_lt(&o);
	return rc;
}

lt *npuchan_status(const npuchan *c)
{
	lt *t = lt_tab();
	lt_sets(t, "path", c->path);
	lt_set(t, "up", lt_bool(c->up));
	if (c->pid[0]) lt_set(t, "ident", lt_strf("%s:%s", c->pid, c->start));
	if (c->lib[0]) lt_sets(t, "agent", c->lib);
	if (c->build[0]) lt_sets(t, "usfp_build", c->build);
	if (c->boot[0]) lt_sets(t, "npu_boot", c->boot);
	lt_sets(t, "expected_firmware", c->expect_version[0] ? c->expect_version : NULL);
	lt_sets(t, "firmware_flash", c->flash_state[0] ? c->flash_state : NULL);
	lt_sets(t, "running_firmware", c->running_version[0] ? c->running_version : NULL);
	if (!c->up) lt_setn(t, "down_s", (double)(now_s() - c->down_since));
	lt_setn(t, "transfers", (double)c->transfers);
	lt_setn(t, "errors", (double)c->errors);
	if (c->last_error[0]) lt_sets(t, "error", c->last_error);
	return t;
}
