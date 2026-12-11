/* Protocol acceleration control plane (multi-WAN) on top of npu.ko l3dev and the NPU agent. The NPU
 * is reached only through the channel; a channel failure is an error, never a fallback. */
#include "acio.h"
#include "npuchan.h"
#include "sqm_npu.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

#define NPU_CHECK 10
#define NPU_PROBE_TRIES 3   /* consecutive failed identity probes before treating the NPU as lost */
#define REFUSE_TTL 60

typedef struct {
	acio *io;
	const struct accel_paths *P;
	const char *action;
	char OWNER[256], STATUS[256], REFUSED[256], QOS_ST[256], TCGEN[256], PPP_CACHE[256];
	char MODE[128], EVENT[128];
	const char *TC;
	lt *snapshot;
	lt *qos_status;
	lt *kernel_status; int kernel_truncated;
	lt *rss_cache;
	lt *qos_refuse;
	lt *qos_id;             /* NPU identity read by this run's QoS step */
	int qos_lower;          /* qos_lower defined (dev → lower devices) */
	int qos_npu_mark;
	int have_qos_mark;
	int chan_lost;          /* a channel transfer failed in transport (npuchan rc 13) */
	char offload_cfg[4];    /* accel.offload as read by this run ("0"/"1") */
	int gate_present;       /* npu.ko ruleev parameters readable at init */
	int no_ifaces;          /* no interface to accelerate */
} AC;

void accel_paths_default(struct accel_paths *p)
{
	p->state = "/var/run/accel";
	p->failed = "/var/run/policy.failed";
	p->l3 = "/sys/kernel/npu/l3dev";
	p->l3proc = "/proc/npu/l3dev/status";
}

lt *io_q1(acio *io, const char *op, const char *a1, int *ok)
{
	lt *a = lt_tab(); lt_pushs(a, a1);
	lt *r = io->q(io, op, a, ok); lt_unref(a); return r;
}
lt *io_q2(acio *io, const char *op, const char *a1, const char *a2, int *ok)
{
	lt *a = lt_tab(); lt_pushs(a, a1); lt_pushs(a, a2);
	lt *r = io->q(io, op, a, ok); lt_unref(a); return r;
}
int io_act0(acio *io, const char *op, lt **err) { lt *a = lt_tab(); int r = io->act(io, op, a, err); lt_unref(a); return r; }
int io_act1(acio *io, const char *op, const char *a1, lt **err) { lt *a = lt_tab(); lt_pushs(a, a1); int r = io->act(io, op, a, err); lt_unref(a); return r; }
int io_act2(acio *io, const char *op, const char *a1, const char *a2, lt **err) { lt *a = lt_tab(); lt_pushs(a, a1); lt_pushs(a, a2); int r = io->act(io, op, a, err); lt_unref(a); return r; }
void io_logf(acio *io, const char *fmt, ...)
{
	char buf[4096];
	va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
	io->log(io, buf);
}

static lt *rd(AC *x, const char *path) { return x->io->read(x->io, path); }
static int wr(AC *x, const char *path, lt *s) { int r = x->io->write(x->io, path, s); lt_unref(s); return r; }
static void save(AC *x, const char *path, const lt *t)
{
	char *s = lt_json_str(t);
	lt *v = lt_str(s); free(s);
	if (wr(x, path, v)) lerr("cannot write %s", path);
}
static lt *jread(AC *x, const char *path)
{
	lt *s = rd(x, path);
	if (!lt_isstr(s)) { lt_unref(s); return NULL; }
	lt *j = lt_json_parse(lt_s(s), lt_slen(s));
	lt_unref(s);
	return j;
}
static void logm(AC *x, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void logm(AC *x, const char *fmt, ...)
{
	char buf[4096];
	va_list ap; va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
	x->io->log(x->io, buf);
}
static int act(AC *x, const char *op, lt *args)
{
	lt *err = NULL;
	int r = x->io->act(x->io, op, args, &err);
	lt_unref(args);
	if (r) { lerr("command failed: %s: %s", op, lt_s(err) ? lt_s(err) : "error"); lt_unref(err); return -1; }
	lt_unref(err);
	return 0;
}
static lt *L1(const char *a) { lt *t = lt_tab(); lt_pushs(t, a); return t; }
static lt *L2(const char *a, const char *b) { lt *t = lt_tab(); lt_pushs(t, a); lt_pushs(t, b); return t; }
static lt *trim(const lt *v) { return lt_isstr(v) ? lp_match1(lt_s(v), lt_slen(v), "^%s*(.-)%s*$") : NULL; }


/* uci(opt): npu.accel.<opt>, lists joined by ' ', trimmed, '' → nil */
static lt *uci(AC *x, const char *opt)
{
	lt *v = x->io->opt(x->io, "accel", opt);
	if (lt_istab(v)) { lt *c = lt_concat(v, " "); lt_unref(v); v = c; }
	lt *t = trim(v);
	lt_unref(v);
	if (t && lt_slen(t) == 0) { lt_unref(t); return NULL; }
	return t;
}
static int readable(AC *x, const char *p) { lt *v = x->io->read(x->io, p); int r = v != NULL; lt_unref(v); return r; }
static int uci_is(AC *x, const char *opt, const char *val) { lt *v = uci(x, opt); int r = v && !strcmp(lt_s(v), val); lt_unref(v); return r; }

struct cbx { lfn f; AC *x; };
static lt *cb_call(lfn *self, lt **a, int n)
{
	AC *x = ((struct cbx *)self)->x;
	if (n < 2) return NULL;
	lt *r = x->io->ubus(x->io, lt_s(a[0]), lt_s(a[1]));
	if (!r && lt_isstr(a[1]) && !strcmp(lt_s(a[1]), "dump")) { lerr("missing-netifd-dump"); return NULL; }
	return r;
}
static lt *cb_read(lfn *self, lt **a, int n) { AC *x = ((struct cbx *)self)->x; return n && lt_isstr(a[0]) ? rd(x, lt_s(a[0])) : NULL; }
static lt *cb_run(lfn *self, lt **a, int n)
{
	AC *x = ((struct cbx *)self)->x;
	if (!n || !lt_isstr(a[0])) return NULL;
	lt *pid = lp_match1(lt_s(a[0]), lt_slen(a[0]), "^/usr/lib/npu/npucmd pppoe%-sid (%d+)$");
	if (!pid) return NULL;
	int ok;
	lt *r = io_q1(x->io, "pppoe-sid", lt_s(pid), &ok);
	lt_unref(pid);
	if (!ok) { lt_unref(r); return NULL; }
	return r;
}

static int is_bond(AC *x, const char *dev);
static int is_bridge(AC *x, const char *dev);
static lt *cb_isbond(lfn *self, lt **a, int n)
{
	AC *x = ((struct cbx *)self)->x;
	if (!n || !lt_isstr(a[0]) || !valid_ifname(lt_s(a[0]))) return NULL;
	lt *base = accel_vlan_parent(a[0]);
	int r = is_bond(x, lt_s(base)) || is_bridge(x, lt_s(base));
	lt_unref(base);
	lt *lo = r ? NULL : accel_macvlan_lower(x->io, lt_s(a[0]));
	r = r || lo;
	lt_unref(lo);
	return lt_bool(r);
}

static lt *get_snapshot(AC *x)
{
	if (x->snapshot) return x->snapshot;
	lt *raw = rd(x, x->PPP_CACHE);
	lt *cache = lt_isstr(raw) ? lt_json_parse(lt_s(raw), lt_slen(raw)) : NULL;
	if (!lt_istab(cache) || !strcmp(x->action, "recover")) { lt_unref(cache); cache = lt_tab(); }
	struct cbx call = { { cb_call, NULL }, x }, read = { { cb_read, NULL }, x }, run = { { cb_run, NULL }, x };
	x->snapshot = accel_snapshot(&call.f, &read.f, &run.f, cache);
	if (!x->snapshot) { lt_unref(cache); lt_unref(raw); return NULL; }
	char *enc = lt_json_str(cache);
	if (!lt_isstr(raw) || strcmp(enc, lt_s(raw))) wr(x, x->PPP_CACHE, lt_str(enc));
	free(enc);
	lt_unref(cache); lt_unref(raw);
	return x->snapshot;
}

static lt *uci_ifaces(AC *x, int enabled, lt **bad)
{
	lt *t = lt_tab(), *b = lt_tab();
	lt *v = uci(x, "interface");
	if (!v) v = lt_str("auto");
	const char *s = lt_s(v);
	lp_gm g; lp_gmatch_init(&g, s, strlen(s), "%S+");
	lt *w[1];
	while (lp_gmatch_next(&g, w, 1)) {
		if (lt_slen(w[0]) <= 64 && lp_test(lt_s(w[0]), lt_slen(w[0]), "^[%w_]+$")) lt_push(t, w[0]); else lt_push(b, w[0]);
	}
	lt_unref(v);
	*bad = b;
	if (!enabled || lt_len(t) == 0) return t;
	lt *snap = get_snapshot(x);
	if (!snap) { lt_unref(t); return NULL; }
	int au;
	struct cbx isbond = { { cb_isbond, NULL }, x };
	lt *r = accel_select_ifaces(t, lt_get(snap, "dump"), &isbond.f, &au);
	lt_unref(t);
	return r;
}

static lt *owner(AC *x)
{
	lt *s = rd(x, x->OWNER);
	if (!lt_isstr(s)) { lt_unref(s); return NULL; }
	lt *j = lt_json_parse(lt_s(s), lt_slen(s));
	lt_unref(s);
	if (!j) lerr("assertion failed!");
	return j;
}

static void status_save(AC *x, lt *t)
{
	lt_setn(t, "updated", x->io->now(x->io));
	if (!lt_get(t, "qos") && x->qos_status) lt_set(t, "qos", lt_ref(x->qos_status));
	save(x, x->STATUS, t);
}

static int mode_set(AC *x, int n)
{
	char nb[8]; snprintf(nb, sizeof(nb), "%d", n);
	return act(x, "mode", L1(nb));
}
static lt *current_mode(AC *x)
{
	lt *s = rd(x, x->MODE);
	lt *m = lt_isstr(s) ? lp_match1(lt_s(s), lt_slen(s), "^(%d)") : NULL;
	lt_unref(s);
	return m;
}
/* Gate value applied last (-1 = unknown). The kernel is written only when the wanted value changes:
 * a direct sysctl write is a run-time override kept until the next boot or configuration change. */
static int gate_applied = -1, gate_force, gate_resync;
void accel_gate_reapply(void) { gate_applied = -1; gate_force = 1; }
void accel_gate_reset(void) { gate_applied = -1; gate_force = 0; gate_resync = 0; }
/* NPU restarted (identity changed): its side of the gate is lost whatever the x86 value says, so
 * the wanted value is pushed again through mode-resync; this is not a bypass override */
void accel_gate_resync(void) { gate_resync = 1; }
/* unknown applied value: adopt the live one (sysinit wrote the UCI value at boot; after a restart of
 * npud an override stays), unless a configuration change asked for the UCI value to be written again */
static void gate_adopt(AC *x)
{
	if (gate_applied >= 0 || gate_force) return;
	lt *m = current_mode(x);
	if (m) gate_applied = atoi(lt_s(m));
	lt_unref(m);
}
static int gate_is(AC *x, int n) { if (gate_resync) return 0; gate_adopt(x); return gate_applied == n; }
static int gate_set(AC *x, int n)
{
	if (gate_resync) {
		char nb[8]; snprintf(nb, sizeof(nb), "%d", n);
		if (act(x, "mode-resync", L1(nb))) return -1;
		gate_resync = 0;
		gate_applied = n;
		return 0;
	}
	gate_adopt(x);
	if (gate_applied == n && !gate_force) return 0;
	gate_force = 0;
	if (mode_set(x, n)) return -1;
	gate_applied = n;
	return 0;
}

/* One channel batch. Returns header table (*out text, *rc). */
static lt *ctl(AC *x, const char *mode, const char *batch, int timeout, lt **out, int *rc)
{
	lt *o = NULL;
	*rc = x->io->npu(x->io, mode, batch ? batch : "", timeout, &o);
	if (*rc == NPUCHAN_RC_TRANSPORT) x->chan_lost = 1;
	if (!o) o = lt_str("");
	*out = o;
	return npuctl_parse_header(o);
}
static lt *tail(const lt *s, size_t n) { size_t l = lt_slen(s); return l > n ? lt_strn(lt_s(s) + l - n, n) : lt_ref((lt *)s); }

static lt *npu_identity(AC *x, lt **hdr)
{
	lt *out; int rc;
	lt *h = ctl(x, "probe", NULL, 10000, &out, &rc);
	lt *id = lt_get(h, "IDENT");
	lt *c[2];
	if (!lp_matchv(id, "^(%d+):(%d+)$", c, 2)) {
		lt *t = tail(out, 300);
		lerr("invalid NPU identity (rc %d): %s", rc, lt_s(t));
		lt_unref(t); lt_unref(out); lt_unref(h);
		return NULL;
	}
	lt *r = lt_strf("%s:%s", lt_s(c[0]), lt_s(c[1]));
	lp_free(c, 2);
	lt_unref(out);
	if (hdr) *hdr = h; else lt_unref(h);
	return r;
}

/* Library identity: the resident agent named by hello (LIB=<version>). */
static int select_library(AC *x, const lt *h, lt **path, lt **digest)
{
	lt *lib = lt_get(h, "LIB");
	if (!lt_isstr(h ? lt_get(h, "CHANNEL") : NULL) || strcmp(lt_gets(h, "CHANNEL"), "up") || !lt_isstr(lib) || !lt_slen(lib)) {
		lerr("npu control channel unavailable: no resident agent (CHANNEL=%s LIB=%s)", lt_gets(h, "CHANNEL") ? lt_gets(h, "CHANNEL") : "-", lt_s(lib) ? lt_s(lib) : "-");
		return -1;
	}
	*digest = lt_copy(lib);
	*path = lt_strf("/tmp/accel-%.16s.so", lt_s(lib));
	return 0;
}

static int npu_step(AC *x, lt *o, lt *ops, const char *what)
{
	if (lt_len(ops) == 0) return 0;
	lt *expect;
	lt *text = npuctl_ctl_lines(ops, &expect);
	int ret = -1;
	for (int attempt = 1; attempt <= 2; attempt++) {
		lt *out; int rc;
		lt *h = ctl(x, "run", lt_s(text), 20000, &out, &rc);
		if (rc == 0 || rc == 1) {
			lt *bad;
			int ok = npuctl_ctl_ok(out, expect, &bad);
			if (ok) {
				lt_sets(o, "channel", "ctl");
				if (lt_gets(h, "CHANNEL") && !strcmp(lt_gets(h, "CHANNEL"), "injected")) logm(x, "control channel injected into USFP %s", lt_gets(h, "IDENT"));
				lt_unref(h); lt_unref(out);
				ret = 0;
				break;
			}
			if (!(attempt == 1 && npuctl_retryable(bad))) {
				lt *t = tail(out, 600);
				lt *bs = lt_tostring(bad);
				lerr("npu %s %s: %s", what, lt_s(bs), lt_s(t));
				lt_unref(t); lt_unref(bs); lt_unref(bad); lt_unref(h); lt_unref(out);
				break;
			}
			lt_unref(bad);
			act(x, "sleep", L1("0.2"));
			lt_unref(h); lt_unref(out);
		} else {
			lt *t = tail(out, 300);
			lt *t2 = lp_gsub(lt_s(t), lt_slen(t), "\n", " | ", -1, NULL);
			logm(x, "NPU control channel unavailable (rc %d); no fallback: %s", rc, lt_s(t2));
			lt_unref(t); lt_unref(t2); lt_unref(h); lt_unref(out);
			lerr("npu control channel unavailable");
			break;
		}
	}
	lt_unref(text); lt_unref(expect);
	return ret;
}
static int npu_program(AC *x, lt *o, const lt *dels, const lt *sets, const lt *ports, const lt *detach)
{
	lt *ops = accel_npu_ops(dels, sets, ports, detach);
	if (!ops) return -1;
	int r = npu_step(x, o, ops, "program");
	lt_unref(ops);
	return r;
}

static int kloaded(AC *x) { char p[256]; snprintf(p, sizeof(p), "%s/bind", x->P->l3); return x->io->access(x->io, p); }
static lt *kstatus(AC *x, int *trunc)
{
	if (!x->kernel_status) {
		lt *full = rd(x, x->P->l3proc);
		lt *txt = full;
		if (!full) { char p[256]; snprintf(p, sizeof(p), "%s/status", x->P->l3); txt = rd(x, p); }
		lt *e = NULL;
		if (!txt) txt = e = lt_str("");
		x->kernel_status = accel_parse_status(txt, full != NULL, &x->kernel_truncated);
		if (txt != full) lt_unref(txt);
		lt_unref(full);
		(void)e;
	}
	if (trunc) *trunc = x->kernel_truncated;
	return x->kernel_status;
}
static void kreset(AC *x) { lt_unref(x->kernel_status); x->kernel_status = NULL; }
static int kwrite(AC *x, const char *file, const char *line, lt **err)
{
	kreset(x);
	return x->io->kwrite(x->io, file, line, err);
}
/* npu.ko's tag set (brtag.h): a tag before its NPU context exists, its ports once programmed, gone
 * after the context. The kernel drops frames to a tag and accepts frames from one only where covered. */
static int ktags(AC *x, const lt *ctx, const lt *pending, int covered)
{
	lt *line = accel_tags_line(ctx, pending, covered), *err = NULL;
	int r = kwrite(x, "tags", lt_s(line), &err);
	if (r) { lt *e = lt_tostring(err); lerr("kernel tags: %s", lt_s(e)); lt_unref(e); }
	lt_unref(err); lt_unref(line);
	return r;
}

static int kunbind(AC *x, const char *name)
{
	if (!kloaded(x)) return 0;
	lt *err = NULL;
	if (kwrite(x, "unbind", name, &err)) {
		const char *e = lt_s(err) ? lt_s(err) : "nil";
		if (!strstr(e, "No such file")) { lerr("kernel unbind %s: %s", name, e); lt_unref(err); return -1; }
	}
	lt_unref(err);
	return 0;
}
static int kbind(AC *x, const lt *c, lt **why)
{
	*why = NULL;
	lt *w;
	lt *line = accel_bind_line(c, &w);
	if (!line) { *why = w; return 0; }
	lt *err = NULL;
	int r = kwrite(x, "bind", lt_s(line), &err);
	lt_unref(line);
	if (r) { *why = err ? err : lt_str("nil"); return 0; }
	lt_unref(err);
	lt *st = kstatus(x, NULL);
	lt *bad;
	if (!accel_bound(lt_getk(st, lt_get(c, "l3_device")), c, &bad)) {
		lt *ok_err = NULL;
		lt *ld = lt_tostring(lt_get(c, "l3_device"));
		if (kloaded(x)) { lt *e2 = NULL; if (kwrite(x, "unbind", lt_s(ld), &e2)) {} lt_unref(e2); }
		lt_unref(ld); lt_unref(ok_err);
		*why = lt_strf("status mismatch (%s)", lt_s(bad));
		lt_unref(bad);
		return 0;
	}
	return 1;
}

static lt *tun_snapshot(AC *x, const char *iface)
{
	char obj[128]; snprintf(obj, sizeof(obj), "network.interface.%s", iface);
	lt *s = x->io->ubus(x->io, obj, "status");
	if (!lt_istab(s)) { lt_unref(s); s = lt_tab(); }
	lt *l3 = lt_get(s, "l3_device");
	const char *l3s = (lt_isstr(l3) && lp_test(lt_s(l3), lt_slen(l3), "^[%w_.:%-]+$")) ? lt_s(l3) : NULL;
	lt *k = lt_tab();
	int ok;
	if (l3s) {
		lt_set(k, "link", io_q1(x->io, "ip-link", l3s, &ok));
		lt_set(k, "addr4", io_q1(x->io, "ip-addr4", l3s, &ok));
		lt *link = tun_parse_link(lt_get(k, "link"));
		lt *peer = lt_get(link, "peer6");
		if (link && lt_isstr(peer) && lp_test(lt_s(peer), lt_slen(peer), "^[%w_.:%-]+$")) {
			lt *l6 = lt_get(link, "local6");
			const char *from = (lt_isstr(l6) && strcmp(lt_s(l6), "any") && lp_test(lt_s(l6), lt_slen(l6), "^[%w_.:%-]+$")) ? lt_s(l6) : "";
			lt_set(k, "route6", io_q2(x->io, "ip-route6", lt_s(peer), from, &ok));
			lt *dev, *src;
			lt *nh = tun_parse_route6(lt_get(k, "route6"), peer, &dev, &src);
			if (lt_isstr(nh) && lp_test(lt_s(nh), lt_slen(nh), "^[%w_.:%-]+$") && lt_isstr(dev) && lp_test(lt_s(dev), lt_slen(dev), "^[%w_.:%-]+$")) {
				lt_set(k, "neigh", io_q2(x->io, "ip-neigh", lt_s(nh), lt_s(dev), &ok));
				char p[256];
				snprintf(p, sizeof(p), "/sys/class/net/%s/ifindex", lt_s(dev));
				lt_set(k, "under_ifindex", rd(x, p));
				snprintf(p, sizeof(p), "/sys/class/net/%s/address", lt_s(dev));
				lt *a = rd(x, p);
				lt *am = lt_isstr(a) ? lp_match1(lt_s(a), lt_slen(a), "%S+") : NULL;
				lt_unref(a);
				lt_set(k, "under_mac", am);
			}
			lt_unref(nh); lt_unref(dev); lt_unref(src);
		}
		lt_unref(link);
		char p[256];
		snprintf(p, sizeof(p), "/sys/class/net/%s/mtu", l3s); lt_set(k, "mtu", rd(x, p));
		snprintf(p, sizeof(p), "/sys/class/net/%s/ifindex", l3s); lt_set(k, "l3_ifindex", rd(x, p));
	}
	lt_set(k, "boot_id", rd(x, "/proc/sys/kernel/random/boot_id"));
	if (lt_gets(s, "proto") && !strcmp(lt_gets(s, "proto"), "map")) {
		char p[256]; snprintf(p, sizeof(p), "/tmp/map-%s.rules", iface); lt_set(k, "map_rules", rd(x, p));
	}
	lt *is = lt_str(iface);
	lt *r = tun_observe(is, s, k);
	lt_unref(is); lt_unref(k); lt_unref(s);
	return r;
}

static lt *binding(AC *x, const lt *iface)
{
	lt *snap = get_snapshot(x);
	if (!snap) return NULL;
	lt *st = lt_geti(lt_getk(lt_get(lt_get(snap, "index"), "by"), iface), 1);
	const char *proto = lt_gets(st, "proto");
	if (proto && !strcmp(proto, "pppoe")) return accel_ppp_binding(snap, iface);
	if (proto && (!strcmp(proto, "ipip6") || !strcmp(proto, "dslite") || !strcmp(proto, "map"))) {
		lt *is = lt_tostring(iface);
		lt *f = tun_snapshot(x, lt_s(is)), *l = tun_snapshot(x, lt_s(is));
		lt *b = tun_stable(f, l);
		lt_unref(f); lt_unref(l); lt_unref(is);
		if (!lt_truthy(lt_get(b, "ready")) && lt_gets(b, "reason") && !strcmp(lt_gets(b, "reason"), "neighbor-unresolved")) {
			lt *nh = lt_get(b, "nexthop6"), *pd = lt_get(b, "probe_device");
			if (lt_isstr(nh) && lt_isstr(pd) && lp_test(lt_s(nh), lt_slen(nh), "^[%x:]+$") && valid_ifname(lt_s(pd))) {
				lt *err = NULL;
				lt *a = L2(lt_s(pd), lt_s(nh));
				x->io->act(x->io, "probe6", a, &err);
				lt_unref(a); lt_unref(err);
			}
		}
		return b;
	}
	lt *b = lt_tab();
	lt_set(b, "ready", LT_FALSE);
	lt *ps = lt_tostring(lt_get(st, "proto"));
	lt_set(b, "reason", lt_strf("unsupported-proto-%s", lt_s(ps)));
	lt_unref(ps);
	return b;
}

static int rss_covers(AC *x, const lt *u, lt **seenstr)
{
	*seenstr = NULL;
	lt *ms = lt_get(u, "members");
	for (size_t i = 1; i <= lt_len(ms); i++)
		if (!rss_covers(x, lt_geti(ms, (double)i), seenstr)) return 0;
	if (lt_len(ms) > 0) return 1;
	lt *BD = board_active();
	double d = lt_getn(u, "dpdk", -1);
	char nb[32];
	if (lt_eq(lt_get(u, "dpdk"), lt_get(BD, "uplink_dpdk"))) {
		logm(x, "RSS single-queue on the ASIC uplink (DPDK port %s) is unverified", lt_numfmt(d, nb));
		return 1;
	}
	lt *c = lt_getk(x->rss_cache, lt_get(u, "dpdk"));
	if (c) return lt_truthy(c);
	lt *seen = lt_tab();
	int ok = 0;
	const char *tools[] = { "rssctl", "prsctl" };
	for (int i = 0; i < 2; i++) {
		int qok;
		lt *out = io_q1(x->io, "rss-status", tools[i], &qok);
		lt *m = lt_isstr(out) ? lp_match1(lt_s(out), lt_slen(out), "STATUS=(%d+)") : NULL;
		double mv = 0; int have = m && lt_str2num(lt_s(m), lt_slen(m), &mv);
		lt_unref(m); lt_unref(out);
		lt_push(seen, have ? lt_strf("%s=%s", tools[i], lt_numfmt(mv, nb)) : lt_strf("%s=nil", tools[i]));
		if (have && fmod(floor(mv / pow(2, d)), 2) == 1) { ok = 1; break; }
	}
	lt_setk(x->rss_cache, lt_copy(lt_get(u, "dpdk")), lt_bool(ok));
	*seenstr = lt_concat(seen, " ");
	lt_unref(seen);
	return ok;
}


static int is_bond(AC *x, const char *dev)
{
	char path[256];
	snprintf(path, sizeof(path), "/sys/class/net/%s/bonding", dev);
	return x->io->access(x->io, path);
}
static int is_bridge(AC *x, const char *dev)
{
	char path[256];
	snprintf(path, sizeof(path), "/sys/class/net/%s/bridge", dev);
	return x->io->access(x->io, path);
}

/* the slaves of a bond from sysfs; protos gets the kernel's TPID of each slave that is a VLAN device */
static lt *bond_slaves(AC *x, const char *bond, lt *protos)
{
	char p[256]; snprintf(p, sizeof(p), "/sys/class/net/%s/bonding/slaves", bond);
	lt *txt = rd(x, p), *slaves = lt_tab();
	if (lt_isstr(txt)) {
		lp_gm g; lp_gmatch_init(&g, lt_s(txt), lt_slen(txt), "%S+");
		lt *m[1];
		while (lp_gmatch_next(&g, m, 1)) lt_push(slaves, m[0]);
	}
	lt_unref(txt);
	for (size_t i = 1; i <= lt_len(slaves); i++) {
		lt *n = lt_geti(slaves, (double)i), *par = accel_vlan_parent(n);
		if (!lt_eq(par, n) && valid_ifname(lt_s(n))) {
			int ok;
			lt *pr = io_q1(x->io, "vlan-proto", lt_s(n), &ok);
			if (lt_isstr(pr)) lt_set(protos, lt_s(n), lt_ref(pr));
			lt_unref(pr);
		}
		lt_unref(par);
	}
	return slaves;
}

/* a bond, or one 802.1Q VLAN on a bond: the members from sysfs */
static lt *bond_underlay(AC *x, const lt *dev, lt **why)
{
	lt *base = accel_vlan_parent(dev);
	if (!lt_isstr(base) || !valid_ifname(lt_s(base)) || !is_bond(x, lt_s(base))) { lt_unref(base); return NULL; }
	lt *protos = lt_tab(), *slaves = bond_slaves(x, lt_s(base), protos);
	lt *u = accel_bond_underlay(dev, base, slaves, protos, why);
	lt_unref(slaves); lt_unref(protos); lt_unref(base);
	return u;
}

/* a bridge, or one 802.1Q VLAN on a bridge: its members and, with VLAN filtering, its VLAN table */
static lt *bridge_underlay(AC *x, const lt *dev, lt **why)
{
	lt *base = accel_vlan_parent(dev);
	if (!lt_isstr(base) || !valid_ifname(lt_s(base)) || !is_bridge(x, lt_s(base))) { lt_unref(base); return NULL; }
	char p[256]; snprintf(p, sizeof(p), "/sys/class/net/%s/brif", lt_s(base));
	int ok;
	lt *mem = io_q1(x->io, "dir", p, &ok), *vl = NULL, *u = NULL;
	if (!lt_istab(mem)) { lt_unref(mem); mem = lt_tab(); }
	lt_sort_strings(mem);
	snprintf(p, sizeof(p), "/sys/class/net/%s/bridge/vlan_filtering", lt_s(base));
	lt *f = rd(x, p);
	int filtering = lt_isstr(f) && lt_s(f)[0] == '1';
	lt_unref(f);
	if (filtering) vl = io_q1(x->io, "br-vlans", lt_s(base), &ok);
	if (filtering && !lt_istab(vl)) *why = lt_str("bridge-vlans-unreadable");
	else {
		/* a bond member's slaves are legs: bondnh follows the bond's own choice per flow */
		lt *bonds = lt_tab();
		for (size_t i = 1; i <= lt_len(mem); i++) {
			lt *b = accel_vlan_parent(lt_geti(mem, (double)i));
			if (lt_isstr(b) && valid_ifname(lt_s(b)) && !lt_get(bonds, lt_s(b)) && is_bond(x, lt_s(b))) {
				/* a bond with a slave bondnh cannot take stays an ordinary member: no leg */
				lt *bp = lt_tab(), *sl = bond_slaves(x, lt_s(b), bp);
				int ok = 1;
				for (size_t j = 1; ok && j <= lt_len(sl); j++) {
					lt *e = accel_bond_member(lt_geti(sl, (double)j), lt_gets(bp, lt_s(lt_geti(sl, (double)j))));
					ok = e != NULL;
					lt_unref(e);
				}
				if (ok) lt_set(bonds, lt_s(b), sl); else lt_unref(sl);
				lt_unref(bp);
			}
			lt_unref(b);
		}
		/* the TPIDs of the VLAN devices among dev and the members; a re-tagged wire needs pport tags */
		lt *protos = lt_tab(), *pports = NULL, *names = lt_tab();
		int vdev = 0;
		lt_push(names, lt_copy(dev));
		for (size_t i = 1; i <= lt_len(mem); i++) lt_push(names, lt_copy(lt_geti(mem, (double)i)));
		for (size_t i = 1; i <= lt_len(names); i++) {
			lt *n = lt_geti(names, (double)i), *par = accel_vlan_parent(n);
			if (!lt_eq(par, n) && valid_ifname(lt_s(n))) {
				lt *pr = io_q1(x->io, "vlan-proto", lt_s(n), &ok);
				if (lt_isstr(pr) && !strcmp(lt_s(pr), "88a8")) lt_sets(protos, lt_s(n), "88a8");
				vdev = 1;
				lt_unref(pr);
			}
			lt_unref(par);
		}
		lt_unref(names);
		if (vdev || lt_gets(lt_get(vl, lt_s(base)), "proto")) {
			pports = io_q1(x->io, "pport-ids", "config", &ok);
			if (!lt_istab(pports)) { lt_unref(pports); pports = lt_tab(); }
		}
		lt *flat = accel_bridge_flatten(mem, bonds, vl, protos);
		u = accel_bridge_underlay(dev, base, flat, vl, protos, pports, why);
		lt_unref(flat); lt_unref(bonds); lt_unref(protos); lt_unref(pports);
	}
	lt_unref(vl); lt_unref(mem); lt_unref(base);
	return u;
}

/* accel_qinq with the TPID the kernel reports for dev */
static void qinq_refuse(AC *x, const lt *dev, lt **why)
{
	int ok;
	*why = NULL;
	lt *par = accel_vlan_parent(dev);
	int vlan = !lt_eq(par, dev) && accel_front_panel(dev);
	lt_unref(par);
	if (!vlan) return;
	lt *pr = io_q1(x->io, "vlan-proto", lt_s(dev), &ok);
	if (accel_qinq(dev, lt_isstr(pr) ? lt_s(pr) : NULL)) *why = lt_str("qinq-or-802.1ad");
	lt_unref(pr);
}

int accel_underlay_enslaved(acio *io, const char *dev)
{
	char p[256]; snprintf(p, sizeof(p), "/sys/class/net/%s/brport", dev);
	if (io->access(io, p)) return 1;
	snprintf(p, sizeof(p), "/sys/class/net/%s/bonding_slave", dev);
	return io->access(io, p);
}

/* macvlan sets no device type, so its uevent has no DEVTYPE line: the rtnetlink link kind tells */
lt *accel_macvlan_lower(acio *io, const char *dev)
{
	int ok;
	lt *k = io_q1(io, "link-kind", dev, &ok);
	const char *kind = lt_istab(k) ? lt_gets(k, "kind") : NULL, *link = lt_istab(k) ? lt_gets(k, "link") : NULL;
	lt *lo = kind && link && !strcmp(kind, "macvlan") ? lt_str(link) : NULL;
	lt_unref(k);
	return lo;
}

/* a macvlan on a front port, a bond, or one 802.1Q VLAN on either */
static lt *macvlan_underlay(AC *x, const lt *dev, lt **why)
{
	if (!lt_isstr(dev) || !valid_ifname(lt_s(dev))) return NULL;
	lt *low = accel_macvlan_lower(x->io, lt_s(dev)), *w = NULL;
	if (!low) return NULL;
	lt *u = accel_underlay(low, &w);
	lt_unref(w); w = NULL;
	if (!u) u = bond_underlay(x, low, &w);
	if (u) u = accel_macvlan_underlay(dev, u, why);
	else *why = w ? w : lt_strf("macvlan-lower-unsupported:%s", lt_s(low));
	lt_unref(low);
	return u;
}

/* A front port, a bond or a bridge, or one 802.1Q VLAN on one of them, or a macvlan on a port or bond,
 * that is no bridge port or bond slave (a port's frames go to its master's rx_handler; a VRF member
 * keeps its frames). A bridge underlay is taken only while switchd sees no bridge firewall: its frames
 * are claimed before ebtables would see them. */
static lt *stack_underlay(AC *x, const lt *dev, lt **why)
{
	qinq_refuse(x, dev, why);
	if (*why) return NULL;
	lt *u = accel_underlay(dev, why);
	if (!u) {
		lt *sw = NULL;
		u = bond_underlay(x, dev, &sw);
		if (!u && !sw) u = bridge_underlay(x, dev, &sw);
		if (!u && !sw) u = macvlan_underlay(x, dev, &sw);
		if (u || sw) { lt_unref(*why); *why = sw; }
	}
	return u;
}
static lt *underlay_ok(AC *x, const lt *b, lt **why)
{
	lt *u = stack_underlay(x, lt_get(b, "device"), why);
	if (!u) return NULL;
	if (accel_underlay_enslaved(x->io, lt_gets(u, "device"))) { lt_unref(u); *why = lt_str("underlay-enslaved"); return NULL; }
	if (lt_get(u, "bridge") == LT_TRUE) {
		lt *sw = x->io->ubus(x->io, "switchd", "facts");
		const char *fw = accel_bridge_fw(sw);
		lt_unref(sw);
		if (fw) { lt_unref(u); *why = lt_str(fw); return NULL; }
	}
	return u;
}

static lt *sysnet(AC *x, const char *dev, const char *f) { char p[256]; snprintf(p, sizeof(p), "/sys/class/net/%s/%s", dev, f); return rd(x, p); }
static lt *ifindex(AC *x, const char *dev)
{
	lt *s = sysnet(x, dev, "ifindex");
	lt *m = lt_isstr(s) ? lp_match1(lt_s(s), lt_slen(s), "%d+") : NULL;
	lt_unref(s);
	lt *n = lt_tonumber(m);
	lt_unref(m);
	return n;
}
static lt *links(AC *x, const char *dev, const char *kind)
{
	lt *t = lt_tab();
	char p[256]; snprintf(p, sizeof(p), "/sys/class/net/%s", dev);
	int ok;
	lt *ents = io_q1(x->io, "dir", p, &ok);
	char pat[64]; snprintf(pat, sizeof(pat), "^%s_(.+)$", kind);
	for (size_t i = 1; i <= lt_len(ents); i++) {
		lt *e = lt_geti(ents, (double)i);
		lt *n = lt_isstr(e) ? lp_match1(lt_s(e), lt_slen(e), pat) : NULL;
		if (n) lt_push(t, n);
	}
	lt_unref(ents);
	lt_sort_strings(t);
	return t;
}
static int front(const lt *dev)
{
	lt *BD = board_active();
	if (lt_truthy(lt_getk(lt_get(BD, "front_set"), dev))) return 1;
	lt *base = lt_isstr(dev) ? lp_match1(lt_s(dev), lt_slen(dev), "^([%w]+)%.%d+$") : NULL;
	int r = base && lt_get(lt_get(BD, "front_set"), lt_s(base)) == LT_TRUE;
	lt_unref(base);
	return r;
}

struct qcb { lfn f; AC *x; int kind; };
static lt *qcb_call(lfn *self, lt **a, int n)
{
	struct qcb *c = (struct qcb *)self;
	AC *x = c->x;
	if (!n || !lt_isstr(a[0])) return c->kind == 2 || c->kind == 1 ? lt_bool(0) : NULL;
	const char *dev = lt_s(a[0]);
	switch (c->kind) {
	case 0: return ifindex(x, dev);
	case 1: return lt_bool(front(a[0]));
	case 2: { char p[256]; snprintf(p, sizeof(p), "/sys/class/net/%s/bridge", dev); return lt_bool(x->io->access(x->io, p)); }
	case 3: return links(x, dev, "upper");
	case 4: return links(x, dev, "lower");
	case 5: {
		char p[256]; snprintf(p, sizeof(p), "/sys/class/net/%s", dev);
		if (!x->io->access(x->io, p)) return NULL;
		int ok;
		lt *o = io_q1(x->io, "flag-get", dev, &ok);
		if (!ok) { lt_unref(o); return NULL; }
		lt *m = lt_isstr(o) ? lp_match1(lt_s(o), lt_slen(o), "^(%d)") : NULL;
		lt_unref(o);
		lt *v = lt_tonumber(m); lt_unref(m);
		return v;
	}
	}
	return NULL;
}
static lt *flag_get(AC *x, const char *dev) { struct qcb c = { { qcb_call, NULL }, x, 5 }; lt *d = lt_str(dev); lt *r = c.f.call(&c.f, &d, 1); lt_unref(d); return r; }

static lt *shaping(AC *x, lt *st, int *fresh)
{
	lt *g = rd(x, x->TCGEN);
	lt *gm = lt_isstr(g) ? lp_match1(lt_s(g), lt_slen(g), "^(%S+)") : NULL;
	lt_unref(g);
	lt *gen = gm ? gm : lt_str("none");
	lt *c = lt_get(st, "shaped_cache");
	struct qcb ifx = { { qcb_call, NULL }, x, 0 };
	if (wq_cache_ok(c, gen, &ifx.f)) { *fresh = 0; lt_unref(gen); return lt_ref(lt_get(c, "shaped")); }
	if (!x->io->access(x->io, x->TC)) {
		lt *sc = lt_tab(); lt_set(sc, "gen", gen); lt_set(sc, "shaped", lt_tab()); lt_set(sc, "ifindex", lt_tab());
		lt_set(st, "shaped_cache", sc);
		*fresh = 1;
		return lt_tab();
	}
	int ok;
	lt *ql = x->io->q(x->io, "tc-qdiscs", NULL, &ok);
	if (!ok) { lt_unref(ql); lt_unref(gen); lerr("command failed: tc qdisc show"); return NULL; }
	if (!lt_istab(ql)) { lt_unref(ql); ql = lt_tab(); }
	lt *by = wq_parse_qdiscs(ql);
	lt_unref(ql);
	lt *mir = lt_tab();
	size_t it = 0; lt *dev, *d;
	while (lt_next(by, &it, &dev, &d)) {
		if (lt_truthy(lt_get(d, "ingress")) && lt_isstr(dev) && valid_ifname(lt_s(dev))) {
			lt *fl = io_q1(x->io, "tc-mirred", lt_s(dev), &ok);
			if (!ok) { lt_unref(fl); lt_unref(by); lt_unref(mir); lt_unref(gen); lerr("command failed: tc filter show"); return NULL; }
			if (!lt_istab(fl)) { lt_unref(fl); fl = lt_tab(); }
			lt_setk(mir, lt_copy(dev), wq_parse_mirred(fl));
			lt_unref(fl);
		}
	}
	lt *sh = wq_shaped(by, mir);
	lt *idx = lt_tab();
	it = 0;
	while (lt_next(sh, &it, &dev, &d)) lt_setk(idx, lt_copy(dev), ifindex(x, lt_s(dev)));
	lt *sc = lt_tab();
	lt_set(sc, "gen", lt_ref(gen)); lt_set(sc, "shaped", lt_ref(sh)); lt_set(sc, "ifindex", idx);
	lt_set(st, "shaped_cache", sc);
	if (!strcmp(lt_s(gen), "none")) logm(x, "tc monitor not running (no %s): shaper changes are seen only on recover", x->TCGEN);
	lt_unref(gen); lt_unref(by); lt_unref(mir);
	*fresh = 1;
	return sh;
}

static lt *flag_key(AC *x, const lt *want, const lt *owned)
{
	lt *keys = lt_tab();
	size_t it = 0; lt *d, *o;
	while (lt_next(want, &it, &d, &o)) lt_push(keys, lt_strf("w:%s", lt_s(d)));
	it = 0;
	while (lt_next(owned, &it, &d, &o)) {
		lt *a = lt_tostring(lt_get(o, "ifindex")), *ix = ifindex(x, lt_s(d)), *b = lt_tostring(ix);
		lt_push(keys, lt_strf("o:%s:%s:%s", lt_s(d), lt_s(a), lt_s(b)));
		lt_unref(a); lt_unref(b); lt_unref(ix);
	}
	lt_sort_strings(keys);
	lt *k = lt_concat(keys, " ");
	lt_unref(keys);
	return k;
}

/* Logical bond/bridge shapers are bypassed by a physical NPU next-hop.
 * Reuse the existing physical-port offload flags and their owner journal. */
static void bond_shaper_targets(AC *x, const char *dev, const lt *origin,
                               lt *want, int bond, unsigned depth)
{
    char path[256];
    if (depth == 8) return; /* Same supported stack depth as bondnh. */
    snprintf(path, sizeof(path), "/sys/class/net/%s/bonding", dev);
    bond |= x->io->access(x->io, path);
    lt *d = lt_str(dev);
    if (bond && front(d)) lt_set(want, dev, lt_copy(origin));
    lt_unref(d);
    lt *lower = links(x, dev, "lower");
    for (size_t i = 1; i <= lt_len(lower); i++)
        bond_shaper_targets(x, lt_s(lt_geti(lower, i)), origin, want, bond, depth + 1);
    lt_unref(lower);
}

static int qos_shaping(AC *x, lt *st, lt *status_t)
{
	int fresh;
	lt *sh = shaping(x, st, &fresh);
	if (!sh) return -1;
	lt *sqms = x->io->sections(x->io, "sqm", "queue");
	lt *sqm = wq_sqm_sections(sqms);
	lt_unref(sqms);
	lt_unref(x->qos_refuse);
	x->qos_refuse = lt_tab();
	size_t it = 0; lt *dev, *xx;
	while (lt_next(sh, &it, &dev, &xx)) lt_setk(x->qos_refuse, lt_copy(dev), wq_reason(dev, xx, sqm));
	x->qos_lower = 1;
	struct qcb fr = { { qcb_call, NULL }, x, 1 }, br = { { qcb_call, NULL }, x, 2 }, up = { { qcb_call, NULL }, x, 3 };
	lt *warn;
	lt *want = wq_flag_targets(sh, &fr.f, &br.f, &up.f, &warn);
	it = 0;
	while (lt_next(sh, &it, &dev, &xx)) {
		bond_shaper_targets(x, lt_s(dev), dev, want, 0, 0);
	}
	lt *owned = lt_gett(st, "flags") ? lt_ref(lt_gett(st, "flags")) : lt_tab();
	lt *key = flag_key(x, want, owned);
	lt *set = lt_tab(), *clear = lt_tab(), *forget = lt_tab();
	if (fresh || !lt_eq(lt_get(st, "flag_key"), key)) {
		lt_unref(set); lt_unref(clear); lt_unref(forget);
		struct qcb cur = { { qcb_call, NULL }, x, 5 }, ifx = { { qcb_call, NULL }, x, 0 };
		set = wq_flag_plan(want, owned, &cur.f, &ifx.f, &clear, &forget);
	}
	lt_unref(key);
	int changed = 0, ret = -1;
	for (size_t i = 1; i <= lt_len(set); i++) {
		const char *d = lt_s(lt_geti(set, (double)i));
		lt *e = lt_tab();
		lt_set(e, "ifindex", ifindex(x, d));
		lt_set(e, "origin", lt_copy(lt_get(want, d)));
		lt_set(owned, d, e);
		lt_set(st, "flags", lt_ref(owned));
		save(x, x->QOS_ST, st);
		if (act(x, "flag-set", L2(d, "1"))) goto out;
		changed = 1;
		lt *rs = lt_get(x->qos_refuse, lt_gets(want, d));
		logm(x, "offload disabled on %s: %s", d, lt_s(rs) ? lt_s(rs) : "shaped");
	}
	for (size_t i = 1; i <= lt_len(clear); i++) {
		const char *d = lt_s(lt_geti(clear, (double)i));
		if (act(x, "flag-set", L2(d, "0"))) goto out;
		lt_set(owned, d, NULL);
		changed = 1;
		logm(x, "offload restored on %s", d);
	}
	for (size_t i = 1; i <= lt_len(forget); i++) lt_set(owned, lt_s(lt_geti(forget, (double)i)), NULL);
	lt_set(st, "flags", lt_ref(owned));
	lt_set(st, "flag_key", flag_key(x, want, owned));
	if (changed) { if (act(x, "event", lt_tab())) goto out; }
	lt *shaped = lt_tab();
	it = 0;
	while (lt_next(sh, &it, &dev, &xx)) {
		lt *e = lt_tab();
		lt_set(e, "egress", lt_copy(lt_get(xx, "egress"))); lt_set(e, "ingress", lt_copy(lt_get(xx, "ingress")));
		lt_set(e, "ifb", lt_copy(lt_get(xx, "ifb"))); lt_set(e, "reason", lt_copy(lt_getk(x->qos_refuse, dev)));
		if (lt_getk(want, dev)) lt_sets(e, "offload", "disabled");
		lt_setk(shaped, lt_copy(dev), e);
	}
	lt *fl = lt_tab();
	it = 0;
	while (lt_next(owned, &it, &dev, &xx)) lt_setk(fl, lt_copy(dev), lt_truthy(lt_get(xx, "origin")) ? lt_copy(lt_get(xx, "origin")) : LT_TRUE);
	lt_set(status_t, "shaped", shaped);
	lt_set(status_t, "offload_disabled", fl);
	lt_set(status_t, "warnings", lt_len(warn) > 0 ? lt_ref(warn) : NULL);
	ret = 0;
out:
	lt_unref(set); lt_unref(clear); lt_unref(forget); lt_unref(want); lt_unref(warn); lt_unref(owned); lt_unref(sqm); lt_unref(sh);
	return ret;
}

/* one identity probe serves both QoS steps of a run */
static lt *qos_identity(AC *x)
{
	if (!x->qos_id) x->qos_id = npu_identity(x, NULL);
	return lt_copy(x->qos_id);
}

static lt *npu_dpdk_ports(void)
{
	lt *t = lt_tab();
	size_t it = 0; lt *k, *d;
	while (lt_next(lt_get(board_active(), "npu"), &it, &k, &d)) lt_push(t, lt_copy(d));
	lt_sort_strings(t);
	return t;
}

static int has_num(const lt *list, double v) { for (size_t i = 1; i <= lt_len(list); i++) if (lt_n(lt_geti(list, (double)i)) == v) return 1; return 0; }

/* sqm_ports: NPU ports an NPU shaper (npu.qos) is on; their PP2 bucket is not set (one shaper per port) */
static int qos_npu(AC *x, lt *st, lt *status_t, const lt *sqm_ports)
{
	lt *secs = x->io->sections(x->io, "switchd", NULL);
	if (!secs) return 0;
	lerr_clear();
	lt *qr = nq_read(secs);
	lt_unref(secs);
	lt *qc = qr ? nq_compile(qr, NULL) : NULL;
	lt_unref(qr);
	if (!qc) { lt_sets(status_t, "error", lerr_msg()); lerr_clear(); return 0; }
	lt_set(status_t, "wan", lt_copy(lt_get(qc, "wan")));
	lt *want = lt_tab(), *superseded = lt_tab();
	int any = 0;
	size_t it = 0; lt *name, *xx;
	while (lt_next(lt_get(qc, "pp2"), &it, &name, &xx)) {
		if (has_num(sqm_ports, lt_getn(xx, "dpdk", -1))) {
			lt *e = lt_tab();
			lt_set(e, "dpdk", lt_copy(lt_get(xx, "dpdk"))); lt_set(e, "kbps", lt_copy(lt_get(xx, "kbps"))); lt_set(e, "cbs", lt_copy(lt_get(xx, "cbs")));
			lt_sets(e, "path", "superseded-by-npu-sqm");
			lt_setk(superseded, lt_copy(name), e);
			continue;
		}
		lt *e = lt_tab();
		lt_set(e, "kbps", lt_copy(lt_get(xx, "kbps"))); lt_set(e, "cbs", lt_copy(lt_get(xx, "cbs"))); lt_set(e, "port", lt_copy(name));
		lt_setk(want, lt_copy(lt_get(xx, "dpdk")), e);
		any = 1;
	}
	lt *have = lt_gett(st, "npu") ? lt_ref(lt_gett(st, "npu")) : lt_tab();
	lt *dscp = lt_get(qc, "dscp_pri");
	int ret = 0;
	if (!lt_empty(superseded)) {
		lt_set(status_t, "pp2", lt_ref(superseded));
		it = 0;
		while (lt_next(lt_get(status_t, "wan"), &it, &name, &xx))
			if (lt_gets(xx, "port") && lt_get(superseded, lt_gets(xx, "port")) && lt_get(xx, "notes")) lt_pushs(lt_get(xx, "notes"), "superseded-by-npu-sqm");
	}
	if (!any && !lt_truthy(dscp) && lt_empty(lt_get(have, "pp2")) && !lt_truthy(lt_get(have, "dscp"))) {
		lt_set(st, "npu", NULL); lt_set(st, "npu_retry", NULL);
		goto out;
	}
	{
		char *wj = lt_json_str(want);
		lt *ds = lt_tostring(dscp);
		lt_set(st, "npu_key", lt_strf("%s%s", wj, lt_s(ds)));
		free(wj); lt_unref(ds);
	}
	lt *retry = lt_gett(st, "npu_retry");
	double now = x->io->now(x->io);
	if (retry && now < lt_getn(retry, "at", 0) && lt_eq(lt_get(retry, "key"), lt_get(st, "npu_key"))) {
		lt *es = lt_tostring(lt_get(retry, "error"));
		char nb[32];
		lt_set(status_t, "error", lt_strf("npu: %s (retry in %s s)", lt_s(es), lt_numfmt(lt_getn(retry, "at", 0) - now, nb)));
		lt_unref(es);
		goto out;
	}
	int fresh = x->qos_npu_mark || !lt_truthy(lt_get(have, "identity"));
	lt *ports = npu_dpdk_ports();
	lt *expect, *nextj;
	lt *text = wq_npu_plan(want, lt_truthy(dscp) ? dscp : NULL, have, fresh, ports, &expect, &nextj);
	lt *id = lt_copy(lt_get(have, "identity"));
	if (lt_len(expect) > 0 || now - lt_getn(have, "checked", 0) >= NPU_CHECK) {
		lt_unref(id);
		id = qos_identity(x);
		if (!id) { ret = -1; lt_unref(text); lt_unref(expect); lt_unref(nextj); lt_unref(ports); goto out; }
		if (!lt_eq(id, lt_get(have, "identity")) && !fresh) {
			lt_unref(text); lt_unref(expect); lt_unref(nextj);
			text = wq_npu_plan(want, lt_truthy(dscp) ? dscp : NULL, have, 1, ports, &expect, &nextj);
		}
		lt_setn(nextj, "checked", now);
	} else lt_set(nextj, "checked", lt_copy(lt_get(have, "checked")));
	lt_unref(ports);
	if (lt_len(expect) > 0) {
		lt *out; int rc;
		lt *h = ctl(x, "run", lt_s(text), 20000, &out, &rc);
		lt_unref(h);
		int good = 0; lt *bad = lt_strf("rc %d", rc);
		if (rc == 0 || rc == 1) { lt_unref(bad); good = npuctl_ctl_ok(out, expect, &bad); }
		if (!good) {
			lt *t = tail(out, 300); lt *bs = lt_tostring(bad);
			lerr("NPU QoS: %s: %s", lt_s(bs), lt_s(t));
			lt_unref(t); lt_unref(bs); lt_unref(bad); lt_unref(out); lt_unref(text); lt_unref(expect); lt_unref(nextj); lt_unref(id);
			ret = -1; goto out;
		}
		lt_unref(bad); lt_unref(out);
		lt *t1 = lp_gsub(lt_s(text), lt_slen(text), "dscp%-pri %x+", "dscp-pri <table>", -1, NULL);
		lt *t2 = lp_gsub(lt_s(t1), lt_slen(t1), "\n", " | ", -1, NULL);
		logm(x, "NPU QoS applied: %s", lt_s(t2));
		lt_unref(t1); lt_unref(t2);
	}
	lt_set(nextj, "identity", id);
	lt_set(st, "npu", nextj);
	lt_set(st, "npu_retry", NULL);
	lt *pp = superseded;
	superseded = NULL;
	it = 0; lt *d;
	while (lt_next(want, &it, &d, &xx)) {
		lt *e = lt_tab();
		lt_set(e, "dpdk", lt_copy(d)); lt_set(e, "kbps", lt_copy(lt_get(xx, "kbps"))); lt_set(e, "cbs", lt_copy(lt_get(xx, "cbs")));
		lt_sets(e, "path", "npu-pp2-hw");
		lt_setk(pp, lt_copy(lt_get(xx, "port")), e);
	}
	lt_set(status_t, "pp2", pp);
	if (lt_truthy(dscp)) lt_sets(status_t, "dscp_pri", "npu-agent");
	lt_unref(text); lt_unref(expect);
out:
	lt_unref(want); lt_unref(superseded); lt_unref(have); lt_unref(qc);
	return ret;
}

/* Device facts of an sqm dev, as the acceleration contexts see the stack: the PPPoE session or
 * tunnel peer of its netifd interface, then the underlay. -> sqm_keys result or {why}, pending when
 * what is missing comes later (netifd state, session or tunnel not up, device not there yet) */
static lt *sqm_dev_keys(AC *x, const char *dev)
{
	lt *f = lt_tab(), *why = NULL, *b = NULL, *r = NULL;
	lt *snap = get_snapshot(x), *ifs = lt_get(lt_get(snap, "dump"), "interface");
	int pend = 0;
	if (!snap) { why = lt_str(lerr_msg()); lerr_clear(); pend = 1; }
	const lt *made = sqm_pick_iface(ifs, dev);
	const char *proto = lt_gets(made, "proto");
	lt *iface = lt_get(made, "interface");
	lt *under = lt_str(dev);
	if (proto && !strcmp(proto, "pppoe")) {
		b = accel_ppp_binding(snap, iface);
		lt_sets(f, "kind", "ppp"); lt_set(f, "sid", lt_copy(lt_get(b, "sid")));
	} else if (proto && (!strcmp(proto, "map") || !strcmp(proto, "dslite") || !strcmp(proto, "ipip6"))) {
		b = binding(x, iface);
		lt_sets(f, "kind", "tun"); lt_set(f, "tun", lt_copy(lt_get(b, "peer6_hex")));
	} else lt_sets(f, "kind", "eth");
	if (b) {
		lt_unref(under); under = lt_copy(lt_get(b, "device"));
		if (!lt_truthy(lt_get(b, "ready"))) { why = lt_copy(lt_get(b, "reason") ? lt_get(b, "reason") : lt_get(b, "ready")); pend = 1; }
	}
	lt *u = why ? NULL : stack_underlay(x, under, &why);
	pend |= !u && !why;
	if (u && lt_truthy(lt_get(u, "bridge"))) {
		char p[256]; snprintf(p, sizeof(p), "/sys/class/net/%s/brif", lt_gets(u, "base"));
		int ok;
		lt *mem = io_q1(x->io, "dir", p, &ok);
		lt_setn(f, "brif", (double)lt_len(mem));
		lt_unref(mem);
	}
	if (u) { lt_set(f, "u", u); r = sqm_keys(f, &why); }
	if (!r) { r = lt_tab(); lt_set(r, "why", why ? why : lt_str("not-ready")); if (pend) lt_set(r, "pending", LT_TRUE); }
	if (iface) lt_set(r, "iface", lt_copy(iface));
	lt_unref(f); lt_unref(b); lt_unref(under);
	return r;
}

/* npu.qos requests (sqm_set) on the NPU. Returns the NPU ports shaped there.
 * A batch the agent refuses changes nothing there (shape-commit puts the staged keys back). It is put on
 * the newest request it changes, which stays refused (journal sqm_fail) until its shapers or the USFP
 * change, and the others are planned again without it; a batch that only removes shapers is not sent
 * again while its text and the USFP stay the same. */
static lt *qos_sqm(AC *x, lt *st, lt *status_t)
{
	const lt *reqs = sqm_reqs();
	lt *have = lt_gett(st, "sqm"), *fail = lt_gett(st, "sqm_fail");
	if (lt_empty(reqs)) { lt_set(st, "sqm_fail", NULL); fail = NULL; }
	if (lt_empty(reqs) && !have) { sqm_view_set(NULL); sqm_switch_set(NULL); return NULL; }
	lt *keyres = lt_tab();
	size_t it = 0; lt *dev, *r;
	while (lt_next(reqs, &it, &dev, &r)) if (!lt_get(r, "err")) lt_setk(keyres, lt_copy(dev), sqm_dev_keys(x, lt_s(dev)));
	double now = x->io->now(x->io);
	lt *id = NULL, *err = NULL;
	int pend = 0;
	if (fail && now - lt_getn(fail, "checked", 0) >= NPU_CHECK && (id = qos_identity(x))) {
		/* a new USFP has forgotten what the old one refused */
		if (!lt_eq(id, lt_get(fail, "identity"))) { lt_set(st, "sqm_fail", NULL); fail = NULL; }
		else lt_setn(fail, "checked", now);
	}
	lerr_clear();
	lt *ev = sqm_eval(reqs, keyres), *fd = lt_get(fail, "devs"), *drop = lt_tab();
	int again = 0;
	it = 0;
	while (lt_next(fd, &it, &dev, &r)) {
		lt *sig = sqm_dev_sig(ev, lt_s(dev));
		if (!lt_get(reqs, lt_s(dev))) lt_push(drop, lt_copy(dev));
		else if (sig && lt_eq(sig, lt_get(r, "sig"))) { lt_set(lt_get(keyres, lt_s(dev)), "refused", lt_copy(lt_get(r, "error"))); again = 1; }
		else if (sig) lt_push(drop, lt_copy(dev));
		lt_unref(sig);
	}
	for (size_t i = 1; i <= lt_len(drop); i++) lt_set(fd, lt_s(lt_geti(drop, (double)i)), NULL);
	lt_unref(drop);
	if (again) { lt_unref(ev); ev = sqm_eval(reqs, keyres); }
	lt *want, *devs, *stats = lt_tab(), *expect = NULL, *text = NULL;
	const lt *old = lt_get(have, "identity") ? lt_get(have, "ids") : NULL;
	lt *now_on = NULL, *tent = lt_tab(), *trying = NULL;   /* applied in this tick; refused in this tick, in order; re-admitted */
	for (int tries = 0;; tries++) {
		want = lt_get(ev, "shapers"); devs = lt_get(ev, "devs");
		text = sqm_plan(want, old, &expect);
		if (!id && (lt_len(expect) > 0 || now - lt_getn(have, "checked", 0) >= NPU_CHECK)) {
			id = qos_identity(x);
			if (!id) { err = lt_strf("npu: %s", lerr_msg()); lerr_clear(); pend = 1; break; }
		}
		if (id && old && !lt_eq(id, lt_get(have, "identity"))) {
			/* a new USFP has none of them */
			old = NULL;
			lt_unref(text); lt_unref(expect);
			text = sqm_plan(want, NULL, &expect);
		}
		lt *fp = lt_get(fail, "plan");
		if (lt_len(expect) > 0 && fp && lt_eq(text, lt_get(fp, "text"))) { err = lt_copy(lt_get(fp, "error")); break; }
		/* counters on every run: status readers compare them over intervals shorter than NPU_CHECK */
		lbuf b; lb_init(&b);
		lb_add(&b, lt_s(text), lt_slen(text));
		it = 0;
		while (lt_next(want, &it, &dev, &r)) lb_addf(&b, "shape-get %s\n", lt_s(dev));
		int rc = 0;
		if (b.len) {
			lt *out;
			lt_unref(ctl(x, "run", lb_cstr(&b), 20000, &out, &rc));
			lt *bad = NULL;
			if (lt_len(expect) > 0) {
				if (rc == NPUCHAN_RC_UNSUPPORTED) err = lt_str("npu agent without shape support");
				else if (rc == NPUCHAN_RC_TRANSPORT) { err = lt_str("npu: channel down"); pend = 1; }
				else if (!npuctl_ctl_ok(out, expect, &bad)) err = sqm_reply_error(out, bad);
			}
			lt_unref(bad);
			/* the reply lines after those of the changes */
			size_t nline = 0;
			lp_gm g; lp_gmatch_init(&g, lt_s(out), lt_slen(out), "[^\n]+");
			lt *ln[1];
			while (!err && lp_gmatch_next(&g, ln, 1)) {
				if (lp_test(lt_s(ln[0]), lt_slen(ln[0]), "^OK ") || lp_test(lt_s(ln[0]), lt_slen(ln[0]), "^ERR ")) {
					if (++nline > lt_len(expect)) { lt *v = sqm_parse_get(ln[0]); lt_push(stats, v ? v : lt_tab()); }
				}
				lt_unref(ln[0]);
			}
			lt_unref(out);
		}
		lb_free(&b);
		if (!err) {
			if (fail) lt_set(fail, "plan", NULL);
			if (fail && trying) lt_set(lt_get(fail, "devs"), lt_s(trying), NULL);
			lt_unref(trying); trying = NULL;
			/* the ones refused before the last may have been refused for it: each again on what is on now */
			if (lt_len(tent) < 2 || tries >= 3 * SQM_IFACES) break;
			trying = lt_ref(lt_geti(tent, 1));
			lt *rest = lt_tab();
			for (size_t i = 2; i <= lt_len(tent); i++) lt_push(rest, lt_ref(lt_geti(tent, (double)i)));
			lt_unref(tent); tent = rest;
			lt_set(lt_get(keyres, lt_s(trying)), "refused", NULL);
			lt_unref(now_on); now_on = lt_copy(want); old = now_on;
			lt_unref(ev); ev = sqm_eval(reqs, keyres);
			lt_unref(text); lt_unref(expect); lt_unref(stats); stats = lt_tab();
			continue;
		}
		if (pend) break;
		const char *who = trying ? lt_s(trying) : rc == NPUCHAN_RC_UNSUPPORTED ? NULL : sqm_blame(ev, old);
		if (!fail) { fail = lt_tab(); lt_set(st, "sqm_fail", fail); }
		lt_set(fail, "identity", lt_copy(id)); lt_setn(fail, "checked", now);
		if (!who || tries >= 3 * SQM_IFACES) {
			lt *p = lt_tab();
			lt_set(p, "text", lt_ref(text)); lt_set(p, "error", lt_ref(err));
			lt_set(fail, "plan", p);
			break;
		}
		logm(x, "NPU shaping: %s refused: %s", who, lt_s(err));
		lt *f = lt_tab();
		lt_set(f, "sig", sqm_dev_sig(ev, who)); lt_set(f, "error", lt_ref(err));
		if (!lt_get(fail, "devs")) lt_set(fail, "devs", lt_tab());
		lt_set(lt_get(fail, "devs"), who, f);
		lt_set(lt_get(keyres, who), "refused", err);
		if (!trying) lt_pushs(tent, who);
		lt_unref(trying); trying = NULL;
		err = NULL;
		lt_unref(ev); ev = sqm_eval(reqs, keyres);
		lt_unref(text); lt_unref(expect); lt_unref(stats); stats = lt_tab();
	}
	lt_unref(keyres); lt_unref(tent); lt_unref(trying); lt_unref(now_on);
	lt *ports, *sw;
	if (err) {
		/* nothing changed on the NPU: what it has is the last journal */
		if (!lt_eq(err, lt_get(have, "error"))) logm(x, "NPU shaping: %s", lt_s(err));
		if (have) lt_set(have, "error", lt_ref(err));
		it = 0;
		while (lt_next(devs, &it, &dev, &r))
			if (!strcmp(lt_gets(r, "state"), "active")) { lt_sets(r, "state", pend ? "pending" : "refused"); lt_set(r, "reason", lt_ref(err)); lt_set(r, "ids", NULL); }
		ports = have ? lt_copy(lt_get(have, "ports")) : lt_tab();
		sw = have ? lt_copy(lt_get(have, "switch_ports")) : NULL;
	} else {
		if (lt_slen(text)) {
			lt *t1 = lp_gsub(lt_s(text), lt_slen(text), "\n", " | ", -1, NULL);
			logm(x, "NPU shaping applied: %s", lt_s(t1));
			lt_unref(t1);
		}
		ports = lt_copy(lt_get(ev, "ports"));
		sw = lt_empty(lt_get(ev, "switch_ports")) ? NULL : lt_copy(lt_get(ev, "switch_ports"));
		if (lt_empty(want)) lt_set(st, "sqm", NULL);
		else {
			lt *nj = lt_tab();
			lt_set(nj, "identity", id ? lt_ref(id) : lt_copy(lt_get(have, "identity")));
			if (id) lt_setn(nj, "checked", now); else lt_set(nj, "checked", lt_copy(lt_get(have, "checked")));
			lt_set(nj, "ids", lt_copy(want)); lt_set(nj, "ports", lt_copy(ports)); lt_set(nj, "switch_ports", lt_copy(sw));
			lt_set(st, "sqm", nj);
		}
		/* shape-get counters by shaper id, in the order sent */
		it = 0;
		size_t k = 0;
		while (lt_next(want, &it, &dev, &r)) {
			lt *v = lt_geti(stats, (double)++k);
			if (!v || lt_empty(v)) continue;
			size_t di = 0; lt *dn, *dv;
			while (lt_next(devs, &di, &dn, &dv))
				for (size_t j = 1; j <= lt_len(lt_get(dv, "ids")); j++)
					if (lt_n(lt_geti(lt_get(dv, "ids"), (double)j)) == atof(lt_s(dev))) {
						if (!lt_get(dv, "stats")) lt_set(dv, "stats", lt_tab());
						lt_set(lt_get(dv, "stats"), ((int)atof(lt_s(dev)) & 1) ? "down" : "up", lt_ref(v));   /* id = slot * 2 + dir */
					}
		}
		/* counters not read (channel down without changes to send): the last ones of the same shapers stay */
		const lt *last = sqm_view();
		size_t di = 0; lt *dn, *dv;
		while (last && lt_next(devs, &di, &dn, &dv)) {
			const lt *o = lt_get(last, lt_s(dn));
			if (!lt_get(dv, "stats") && o && lt_get(o, "stats") && lt_deq(lt_get(o, "ids"), lt_get(dv, "ids"))) lt_set(dv, "stats", lt_copy(lt_get(o, "stats")));
		}
	}
	if (!lt_empty(devs)) lt_set(status_t, "sqm_npu", lt_ref(devs));
	/* switch ports shaped here: switchd leaves out the chip shaping of a wan_qos on them */
	if (sw) lt_set(status_t, "sqm_ports", lt_ref(sw));
	sqm_view_set(lt_ref(devs));
	sqm_switch_set(sw);
	lt_unref(err); lt_unref(stats); lt_unref(text); lt_unref(expect); lt_unref(id); lt_unref(ev);
	return ports;
}

static lt *qos_step(AC *x)
{
	lt *st = jread(x, x->QOS_ST);
	if (!lt_istab(st)) { lt_unref(st); st = lt_tab(); }
	lt *t = lt_tab();
	lerr_clear();
	if (qos_shaping(x, st, t)) {
		lt_set(t, "error", lt_strf("shaping: %s", lerr_msg()));
		logm(x, "%s", lt_gets(t, "error"));
		lerr_clear();
	}
	if (lt_truthy(lt_get(board_active(), "npu_present"))) {
		lt *sp = qos_sqm(x, st, t);
		int bad = qos_npu(x, st, t, sp);
		lt_unref(sp);
		if (bad) {
			const char *e = lerr_msg();
			lt *prev = lt_get(t, "error");
			lt_set(t, "error", prev ? lt_strf("%s; npu: %s", lt_s(prev), e) : lt_strf("npu: %s", e));
			logm(x, "qos npu: %s", e);
			lt *r = lt_tab();
			lt_setn(r, "at", x->io->now(x->io) + 60);
			lt_set(r, "key", lt_copy(lt_get(st, "npu_key")));
			lt_set(r, "error", lt_strn(e, strlen(e) > 300 ? 300 : strlen(e)));
			lt_set(st, "npu_retry", r);
			lerr_clear();
		}
	}
	x->qos_npu_mark = 0;
	save(x, x->QOS_ST, st);
	char p[300]; snprintf(p, sizeof(p), "%s/qos-active", x->P->state);
	if (!lt_empty(lt_get(st, "flags")) || !lt_empty(lt_get(t, "shaped"))) wr(x, p, lt_str("1"));
	else x->io->remove(x->io, p);
	lt_unref(st);
	return t;
}

static int qos_off(AC *x, lt **errs_out)
{
	lt *st = jread(x, x->QOS_ST);
	if (!lt_istab(st)) { lt_unref(st); st = lt_tab(); }
	lt *errs = lt_tab();
	size_t it = 0; lt *dev, *o;
	while (lt_next(lt_get(st, "flags"), &it, &dev, &o)) {
		lt *fg = flag_get(x, lt_s(dev)), *ix = ifindex(x, lt_s(dev));
		if (lt_isnum(fg) && lt_n(fg) == 1 && lt_eq(ix, lt_get(o, "ifindex"))) {
			lerr_clear();
			if (act(x, "flag-set", L2(lt_s(dev), "0"))) { lt_pushs(errs, lerr_msg()); lerr_clear(); }
		}
		lt_unref(fg); lt_unref(ix);
	}
	if (!lt_empty(lt_get(st, "flags"))) { lerr_clear(); act(x, "event", lt_tab()); lerr_clear(); }
	if (lt_get(st, "sqm") && lt_truthy(lt_get(board_active(), "npu_present"))) {
		lt *expect, *text = sqm_plan(NULL, lt_get(lt_get(st, "sqm"), "ids"), &expect), *out, *bad;
		int rc;
		lt_unref(ctl(x, "run", lt_s(text), 20000, &out, &rc));
		if (!npuctl_ctl_ok(out, expect, &bad)) { lt *t = tail(out, 200); lt_push(errs, lt_strf("npu shaping: %s", lt_s(t))); lt_unref(t); }
		else sqm_switch_set(NULL);   /* nothing shaped on the NPU any more: switchd may shape the switch ports */
		lt_unref(bad); lt_unref(out); lt_unref(expect); lt_unref(text);
	}
	if (lt_get(st, "npu") && lt_truthy(lt_get(board_active(), "npu_present"))) {
		lt *ports = npu_dpdk_ports(), *expect, *nj, *empty = lt_tab();
		lt *text = wq_npu_plan(empty, NULL, lt_get(st, "npu"), 0, ports, &expect, &nj);
		if (lt_len(expect) > 0) {
			lt *out; int rc;
			lt *h = ctl(x, "run", lt_s(text), 20000, &out, &rc);
			lt *bad;
			if (!npuctl_ctl_ok(out, expect, &bad)) { lt *t = tail(out, 200); lt_push(errs, t); }
			lt_unref(bad); lt_unref(h); lt_unref(out);
		}
		lt_unref(ports); lt_unref(expect); lt_unref(nj); lt_unref(empty); lt_unref(text);
	}
	if (lt_len(errs) == 0) x->io->remove(x->io, x->QOS_ST);
	char p[300]; snprintf(p, sizeof(p), "%s/qos-active", x->P->state);
	x->io->remove(x->io, p);
	int ok = lt_len(errs) == 0;
	*errs_out = lt_concat(errs, "; ");
	lt_unref(errs); lt_unref(st);
	return ok;
}

static lt *shape(const lt *b, const lt *u, int v6on)
{
	lt *c = lt_tab();
	lt_set(c, "iface", lt_copy(lt_get(b, "interface"))); lt_set(c, "bid", lt_copy(lt_get(b, "identity")));
	lt_set(c, "l3_device", lt_copy(lt_get(b, "l3_device"))); lt_set(c, "ifindex", lt_copy(lt_get(b, "ifindex")));
	lt_set(c, "device", lt_copy(lt_get(u, "device"))); lt_set(c, "dpdk", lt_copy(lt_get(u, "dpdk")));
	lt_set(c, "dsa", lt_copy(lt_get(u, "dsa"))); lt_set(c, "vid", lt_copy(lt_get(u, "vid")));
	if (lt_get(u, "members")) lt_set(c, "members", lt_copy(lt_get(u, "members")));
	if (lt_get(u, "port")) lt_set(c, "port", lt_copy(lt_get(u, "port")));
	if (lt_get(u, "bridge")) lt_set(c, "bridge", LT_TRUE);
	lt_set(c, "peer_mac", lt_copy(lt_get(b, "peer_mac"))); lt_set(c, "local_mac", lt_copy(lt_get(b, "local_mac")));
	if (lt_gets(b, "kind") && !strcmp(lt_gets(b, "kind"), "tunnel")) {
		lt_sets(c, "kind", "tunnel"); lt_set(c, "proto", lt_copy(lt_get(b, "proto"))); lt_setn(c, "fam", 1);
		lt_set(c, "fmr", lt_get(b, "fmr") ? lt_copy(lt_get(b, "fmr")) : lt_tab());
		lt_set(c, "local6_hex", lt_copy(lt_get(b, "local6_hex"))); lt_set(c, "peer6_hex", lt_copy(lt_get(b, "peer6_hex")));
		lt_set(c, "local4", lt_copy(lt_get(b, "local4"))); lt_set(c, "psid", lt_copy(lt_get(b, "psid")));
	} else {
		lt_sets(c, "kind", "ppp"); lt_sets(c, "proto", "pppoe"); lt_set(c, "sid", lt_copy(lt_get(b, "sid")));
		lt_set(c, "local4", lt_copy(lt_get(b, "local4"))); lt_set(c, "fmr", lt_tab());
		int v6 = lt_len(lt_get(b, "prefixes6")) > 0;
		if (v6 && !v6on) { lt_sets(c, "ipv6_refused", "disabled by npu.accel.ipv6=0"); v6 = 0; }
		lt_setn(c, "fam", (lt_truthy(lt_get(b, "local4")) ? 1 : 0) + (v6 ? 2 : 0));
		if (v6) lt_set(c, "prefixes6", lt_copy(lt_get(b, "prefixes6")));
	}
	lt *idl = lt_tab();
	lt_push(idl, lt_copy(lt_get(b, "identity")));
	lt_push(idl, lt_copy(lt_get(c, "fam")));
	lt_push(idl, lt_concat(lt_get(c, "prefixes6"), ","));
	/* a member change reprograms the per-member contexts; a bridge member also by its wire tags and
	 * pport tag */
	for (size_t i = 1; i <= lt_len(lt_get(c, "members")); i++) {
		lt *m = lt_geti(lt_get(c, "members"), (double)i);
		lt_push(idl, lt_get(m, "pp") ? lt_strf("%s:%s:%s", lt_gets(m, "device"), lt_numfmt(lt_getn(m, "vid", 0), (char[32]){0}), lt_numfmt(lt_getn(m, "pp", 0), (char[32]){0}))
			: lt_get(m, "vid") ? lt_strf("%s:%s", lt_gets(m, "device"), lt_numfmt(lt_getn(m, "vid", 0), (char[32]){0})) : lt_copy(lt_get(m, "device")));
	}
	lt_set(c, "identity", lt_concat(idl, "|"));
	lt_unref(idl);
	return c;
}

static lt *desired(AC *x, const lt *ifaces, const lt *o, lt *memo, lt **why_out)
{
	lt *want = lt_tab(), *why = lt_tab();
	*why_out = why;
	if (!kloaded(x)) {
		for (size_t i = 1; i <= lt_len(ifaces); i++) lt_setk(why, lt_copy(lt_geti(ifaces, (double)i)), lt_str("l3dev-not-loaded"));
		return want;
	}
	lt *cand = lt_tab();
	int any6 = 0;
	for (size_t i = 1; i <= lt_len(ifaces); i++) {
		lt *iface = lt_geti(ifaces, (double)i);
		lt *b = binding(x, iface);
		if (!b) { lt_unref(cand); return want; }
		if (!lt_truthy(lt_get(b, "ready"))) lt_setk(why, lt_copy(iface), lt_get(b, "reason") ? lt_copy(lt_get(b, "reason")) : lt_str("not-ready"));
		else {
			lt *uw;
			lt *u = underlay_ok(x, b, &uw);
			if (!u) lt_setk(why, lt_copy(iface), uw);
			else {
				lt *e = lt_tab(); lt_set(e, "b", lt_ref(b)); lt_set(e, "u", u); lt_push(cand, e);
				if (!(lt_gets(b, "kind") && !strcmp(lt_gets(b, "kind"), "tunnel")) && lt_len(lt_get(b, "prefixes6")) > 0) any6 = 1;
			}
		}
		lt_unref(b);
	}
	int v6on = any6 && !uci_is(x, "ipv6", "0");
	double now = x->io->now(x->io);
	for (size_t i = 1; i <= lt_len(cand); i++) {
		lt *e = lt_geti(cand, (double)i), *b = lt_get(e, "b"), *u = lt_get(e, "u");
		lt *iface = lt_get(b, "interface");
		lt *w = shape(b, u, v6on);
		lt *m = lt_getk(memo, iface);
		lt *hit = NULL;
		if (!lt_empty(x->qos_refuse)) {
			struct qcb lo = { { qcb_call, NULL }, x, 4 };
			hit = wq_context_hit(w, x->qos_refuse, x->qos_lower ? &lo.f : NULL);
		}
		if (hit) lt_setk(why, lt_copy(iface), lt_copy(lt_getk(x->qos_refuse, hit)));
		else if (lt_getn(w, "fam", 0) == 0) lt_setk(why, lt_copy(iface), lt_get(w, "ipv6_refused") ? lt_copy(lt_get(w, "ipv6_refused")) : lt_str("no-address-family"));
		else if (m && lt_eq(lt_get(m, "identity"), lt_get(w, "identity")) && now - lt_getn(m, "at", 0) < (lt_truthy(lt_get(m, "ttl")) ? lt_getn(m, "ttl", 0) : REFUSE_TTL))
			lt_setk(why, lt_copy(iface), lt_copy(lt_get(m, "reason")));
		else {
			lt *cur = o ? lt_getk(lt_get(o, "ctx"), iface) : NULL;
			int steady = cur && lt_truthy(lt_get(cur, "programmed")) && lt_eq(lt_get(cur, "identity"), lt_get(w, "identity"));
			int ok = 1; lt *ms = NULL;
			if (!steady && !uci_is(x, "require_rss", "0")) ok = rss_covers(x, u, &ms);
			if (!ok) {
				char nb[32], nb2[32];
				lt *mss = lt_tostring(ms);
				double d = lt_getn(u, "dpdk", 0);
				lt *r = lt_strf("rss-single-queue-required: enable rssctl (mode queue or parser) with mask including %s (DPDK port %s), current %s",
					lt_numfmt(floor(pow(2, d)), nb), lt_numfmt(d, nb2), lt_s(mss));
				lt_unref(mss);
				lt_setk(why, lt_copy(iface), lt_ref(r));
				lt *mm = lt_tab();
				lt_set(mm, "identity", lt_copy(lt_get(w, "identity"))); lt_set(mm, "reason", r); lt_setn(mm, "at", now); lt_setn(mm, "ttl", 10);
				lt_setk(memo, lt_copy(iface), mm);
			} else lt_setk(want, lt_copy(iface), lt_ref(w));
			lt_unref(ms);
		}
		lt_unref(hit); lt_unref(w);
	}
	lt_unref(cand);
	return want;
}

static int withdraw(AC *x, lt *o, int final_mode, lt **err_out)
{
	lt *errors = lt_tab();
#define TRY(label, call) do { lerr_clear(); if (call) { lt_push(errors, lt_strf("%s: %s", label, lerr_msg())); logm(x, "%s failed: %s", label, lerr_msg()); lerr_clear(); } } while (0)
	x->qos_npu_mark = 1;
	TRY("unbind", kunbind(x, "all"));
	if (o && lt_truthy(lt_get(o, "npu")) && lt_truthy(lt_get(o, "lib"))) {
		lerr_clear();
		int bad = 0;
		lt *id = npu_identity(x, NULL);
		if (!id) bad = 1;
		else if (lt_eq(id, lt_get(o, "npu"))) {
			lt *out; int rc;
			/* no port is trusted for a tag from here on; the tags stay until their contexts are gone */
			if (ktags(x, lt_get(o, "ctx"), NULL, 0)) bad = 1;
			lt *h = ctl(x, "run", "detach\n", 20000, &out, &rc);
			lt *ex = lt_tab(), *e = lt_tab(); lt_sets(e, "label", "DETACH"); lt_setn(e, "want", 0); lt_push(ex, e);
			lt *b = NULL;
			int done = rc == 0 && npuctl_ctl_ok(out, ex, &b);
			if (!done) { lt *t = tail(out, 300); lerr("npu detach: %s", lt_s(t)); lt_unref(t); bad = 1; }
			lt_unref(b); lt_unref(ex); lt_unref(h); lt_unref(out);
		}
		/* detached, or another USFP that never had these contexts */
		if (!bad && ktags(x, NULL, NULL, 0)) bad = 1;
		lt_unref(id);
		if (bad) { lt_push(errors, lt_strf("npu: %s", lerr_msg())); logm(x, "npu failed: %s", lerr_msg()); lerr_clear(); }
	}
	if (lt_len(errors) == 0 && x->io->access(x->io, x->OWNER)) x->io->remove(x->io, x->OWNER);
	if (final_mode >= 0) TRY("mode", gate_set(x, final_mode));
#undef TRY
	int ok = lt_len(errors) == 0;
	*err_out = lt_concat(errors, "; ");
	lt_unref(errors);
	return ok;
}

/* the adapter slots of a context (ks with members, else k) and the NPU ports it needs */
static void push_slots(lt *dst, const lt *c)
{
	lt *ks = lt_get(c, "ks");
	if (lt_len(ks) == 0) { lt_push(dst, lt_copy(lt_get(c, "k"))); return; }
	for (size_t i = 1; i <= lt_len(ks); i++) lt_push(dst, lt_copy(lt_geti(ks, (double)i)));
}
static void need_ports(lt *need, const lt *c)
{
	lt *ms = lt_get(c, "members");
	if (lt_len(ms) == 0) { lt_setk(need, lt_copy(lt_get(c, "dpdk")), LT_TRUE); return; }
	for (size_t i = 1; i <= lt_len(ms); i++) lt_setk(need, lt_copy(lt_get(lt_geti(ms, (double)i), "dpdk")), LT_TRUE);
}

static void slots_full(AC *x, const lt *p, lt *why)
{
	lt *full = lt_get(p, "full");
	char nb[32];
	for (size_t i = 1; i <= lt_len(full); i++)
		lt_setk(why, lt_copy(lt_geti(full, (double)i)), lt_strf("adapter-contexts-exhausted: all %s NPU adapter contexts in use", lt_numfmt(ACCEL_SLOTS, nb)));
	if (lt_len(full) > 0) { lt *c = lt_concat(full, " "); logm(x, "%s interface(s) without a free adapter context: %s", lt_numfmt((double)lt_len(full), nb), lt_s(c)); lt_unref(c); }
}

static lt *reconcile(AC *x, lt *o, const lt *want, lt *why, lt *memo)
{
	lt *h = NULL;
	lt *id = npu_identity(x, &h);
	if (!id) { lt_unref(o); return NULL; }
	lt *path = NULL, *digest = NULL;
	if (select_library(x, h, &path, &digest)) { lt_unref(h); lt_unref(id); lt_unref(o); return NULL; }
	lt_unref(h);
	if (o && !(lt_isnum(lt_get(o, "v")) && lt_getn(o, "v", 0) == 3)) { lt_unref(o); o = NULL; }
	int fresh = !o || !lt_eq(lt_get(o, "npu"), id) || !lt_eq(lt_get(o, "digest"), digest);
	if (!o) { o = lt_tab(); lt_setn(o, "v", 3); lt_set(o, "ctx", lt_tab()); lt_set(o, "ports", lt_tab()); }
	if (fresh) {
		lt_set(o, "npu", lt_ref(id)); lt_set(o, "lib", lt_ref(path)); lt_set(o, "digest", lt_ref(digest)); lt_set(o, "ports", lt_tab());
		size_t it = 0; lt *k, *c;
		while (lt_next(lt_get(o, "ctx"), &it, &k, &c)) lt_set(c, "programmed", LT_FALSE);
	}
	lt_unref(path); lt_unref(digest);
	int trunc;
	lt *kst = kstatus(x, &trunc);
	lt *p = accel_plan(lt_get(o, "ctx"), want, trunc ? NULL : kst);
	slots_full(x, p, why);
	lt *drop = lt_get(p, "drop"), *add = lt_get(p, "add");
	lt *ctx = lt_get(o, "ctx");
	for (size_t i = 1; i <= lt_len(drop); i++) {
		lt *c = lt_geti(drop, (double)i);
		lt *ld = lt_tostring(lt_get(c, "l3_device"));
		int r = kunbind(x, lt_s(ld));
		lt_unref(ld);
		if (r) goto fail;
		lt_setk(ctx, lt_copy(lt_get(c, "iface")), NULL);
	}
	save(x, x->OWNER, o);
	lt *need = lt_tab();
	size_t it = 0; lt *k, *c;
	while (lt_next(lt_get(p, "keep"), &it, &k, &c)) need_ports(need, c);
	for (size_t i = 1; i <= lt_len(add); i++) need_ports(need, lt_geti(add, (double)i));
	lt *ports = lt_tab(), *detach = lt_tab();
	lt *oports = lt_get(o, "ports");
	it = 0;
	while (lt_next(need, &it, &k, &c)) { lt *ks = lt_tostring(k); if (!lt_truthy(lt_getk(oports, ks))) lt_push(ports, lt_copy(k)); lt_unref(ks); }
	it = 0;
	while (lt_next(oports, &it, &k, &c)) { lt *kn = lt_tonumber(k); if (!lt_truthy(lt_getk(need, kn))) lt_push(detach, lt_ref(kn)); lt_unref(kn); }
	lt_unref(need);
	lt_sort_strings(ports); lt_sort_strings(detach);
	/* the new and the leaving contexts' tags before the NPU changes; a fresh NPU has none programmed */
	lt *pend = lt_tab();
	for (size_t i = 1; i <= lt_len(add); i++) lt_push(pend, lt_ref(lt_geti(add, (double)i)));
	for (size_t i = 1; i <= lt_len(drop); i++) lt_push(pend, lt_ref(lt_geti(drop, (double)i)));
	int r0 = ktags(x, ctx, pend, 1);
	lt_unref(pend);
	if (r0) { lt_unref(ports); lt_unref(detach); goto fail; }
	lt *dels = lt_tab();
	for (size_t i = 1; i <= lt_len(drop); i++) push_slots(dels, lt_geti(drop, (double)i));
	lt *allv = lt_str("all");
	int r = npu_program(x, o, fresh ? allv : dels, add, ports, detach);
	lt_unref(allv); lt_unref(dels);
	if (r) { lt_unref(ports); lt_unref(detach); goto fail; }
	for (size_t i = 1; i <= lt_len(detach); i++) if (lt_eq(lt_geti(detach, (double)i), lt_get(board_active(), "uplink_dpdk"))) x->qos_npu_mark = 1;
	for (size_t i = 1; i <= lt_len(ports); i++) lt_setk(oports, lt_tostring(lt_geti(ports, (double)i)), LT_TRUE);
	for (size_t i = 1; i <= lt_len(detach); i++) lt_setk(oports, lt_tostring(lt_geti(detach, (double)i)), NULL);
	lt_unref(ports); lt_unref(detach);
	for (size_t i = 1; i <= lt_len(add); i++) {
		lt *a = lt_geti(add, (double)i);
		lt_set(a, "programmed", LT_TRUE);
		lt_setk(ctx, lt_copy(lt_get(a, "iface")), lt_ref(a));
	}
	save(x, x->OWNER, o);
	if (ktags(x, ctx, NULL, 1)) goto fail;
	lt *failed = lt_tab(), *failedc = lt_tab();
	for (size_t i = 1; i <= lt_len(add); i++) {
		lt *a = lt_geti(add, (double)i);
		lt *err;
		if (!kbind(x, a, &err)) {
			lt *es = lt_tostring(err);
			lt *w = lt_strf("kernel-bind-refused: %s", lt_s(es));
			lt_unref(es); lt_unref(err);
			lt_setk(why, lt_copy(lt_get(a, "iface")), lt_ref(w));
			lt *mm = lt_tab();
			lt_set(mm, "identity", lt_copy(lt_get(a, "identity"))); lt_set(mm, "reason", lt_ref(w)); lt_setn(mm, "at", x->io->now(x->io));
			lt_setk(memo, lt_copy(lt_get(a, "iface")), mm);
			lt_setk(ctx, lt_copy(lt_get(a, "iface")), NULL);
			push_slots(failed, a);
			lt_push(failedc, lt_ref(a));
			lt *is = lt_tostring(lt_get(a, "iface"));
			logm(x, "%s: %s", lt_s(is), lt_s(w));
			lt_unref(is); lt_unref(w);
		} else lt_setk(memo, lt_copy(lt_get(a, "iface")), NULL);
	}
	save(x, x->OWNER, o);
	if (lt_len(failed) > 0) {
		lt *e = lt_tab();
		r = ktags(x, ctx, failedc, 1);
		if (!r) r = npu_program(x, o, failed, e, e, e);
		if (!r) r = ktags(x, ctx, NULL, 1);
		lt_unref(e);
		if (r) { lt_unref(failed); lt_unref(failedc); goto fail; }
	}
	lt_unref(failed); lt_unref(failedc);
	lt *ppp_ifaces = lt_tab();
	for (size_t i = 1; i <= lt_len(add); i++) {
		lt *a = lt_geti(add, (double)i);
		if (lt_getk(ctx, lt_get(a, "iface")) && lt_gets(a, "kind") && !strcmp(lt_gets(a, "kind"), "ppp")) lt_push(ppp_ifaces, lt_copy(lt_get(a, "iface")));
	}
	lt *verified = NULL;
	if (lt_len(ppp_ifaces) > 0) {
		lt *snap = get_snapshot(x);
		struct cbx call = { { cb_call, NULL }, x }, read = { { cb_read, NULL }, x }, run = { { cb_run, NULL }, x };
		verified = snap ? accel_verify_ppp(snap, ppp_ifaces, &call.f, &read.f, &run.f) : NULL;
	}
	if (!verified) verified = lt_tab();
	lt_unref(ppp_ifaces);
	for (size_t i = 1; i <= lt_len(add); i++) {
		lt *a = lt_geti(add, (double)i);
		if (!lt_getk(ctx, lt_get(a, "iface"))) continue;
		lt *b2 = NULL;
		if (lt_gets(a, "kind") && !strcmp(lt_gets(a, "kind"), "ppp")) b2 = lt_ref(lt_getk(verified, lt_get(a, "iface")));
		if (!b2) b2 = binding(x, lt_get(a, "iface"));
		if (!b2 || !lt_truthy(lt_get(b2, "ready")) || !lt_eq(lt_get(b2, "identity"), lt_get(a, "bid"))) {
			lt *is = lt_tostring(lt_get(a, "iface"));
			lerr_clear();
			lerr("binding changed during activation: %s", lt_s(is));
			lt_unref(is); lt_unref(b2); lt_unref(verified);
			goto fail;
		}
		lt_unref(b2);
	}
	lt_unref(verified);
	lt *id2 = npu_identity(x, NULL);
	if (!id2) goto fail;
	if (!lt_eq(id2, id)) { lt_unref(id2); lerr("NPU restarted during activation"); goto fail; }
	lt_unref(id2);
	kreset(x);
	if (gate_set(x, 1)) goto fail;
	{
		char p2[300], nb[32]; snprintf(p2, sizeof(p2), "%s/npu-checked", x->P->state);
		wr(x, p2, lt_str(lt_numfmt(x->io->now(x->io), nb)));
	}
	save(x, x->OWNER, o);
	lt_unref(p); lt_unref(id);
	return o;
fail:
	lt_unref(p); lt_unref(id); lt_unref(o);
	return NULL;
}

/* What the WAN form means for IPsec SAs on this device. */
static lt *ipsec_hint(const lt *c)
{
	const char *proto = lt_gets(c, "proto");
	if (proto && !strcmp(proto, "dslite"))
		return lt_str("B4 endpoint; through a NAT44 AFTR this router can only initiate (no inbound mapping) and NAT-T keepalive must be shorter than the AFTR UDP mapping timeout");
	if (proto && !strcmp(proto, "map") && lt_get(c, "psid"))
		return lt_strf("offloaded only as NAT-T with the local UDP port in port set %s (strongSwan charon.port_nat_t); inbound reachable on those ports only", lt_s(lt_get(c, "psid")));
	return NULL;
}

static void report(AC *x, const char *phase, const lt *o, lt *why, lt *extra)
{
	lt *t = lt_tab();
	lt_sets(t, "phase", phase);
	lt *ctxs = lt_tab();
	lt_set(t, "contexts", ctxs);
	lt_set(t, "refused", lt_ref(why));
	lt_set(t, "offload", current_mode(x));
	lt_set(t, "kernel", lt_bool(kloaded(x)));
	lt *kst = kstatus(x, NULL), *vlif = NULL;
	int n = 0; lt *only = NULL;
	size_t it = 0; lt *iface, *c;
	while (lt_next(o ? lt_get(o, "ctx") : NULL, &it, &iface, &c)) {
		n++; only = c;
		lt *e = lt_getk(kst, lt_get(c, "l3_device"));
		char key[40];
		if (!vlif && lt_truthy(lt_get(c, "bridge")) && accel_leg_vlif(e, key, sizeof(key)))
			vlif = rd(x, "/proc/npu/vlif");
		lt *own_e = NULL;
		if (!e) e = own_e = lt_tab();
		lt *r = lt_tab();
		static const char *f[] = { "k", "ks", "members", "bridge", "tag", "proto", "device", "l3_device", "ifindex", "sid", "local4", "prefixes6", "ipv6_refused", "psid", NULL };
		for (int i = 0; f[i]; i++) lt_set(r, f[i], lt_copy(lt_get(c, f[i])));
		lt_set(r, "ipsec", ipsec_hint(c));
		lt_set(r, "fam", accel_fam_text(lt_get(c, "fam")));
		lt *w;
		lt_sets(r, "path", accel_ctx_path(e, c, vlif, &w));
		if (w) lt_set(r, "why", w);
		lt_set(r, "nhop4", lt_copy(lt_get(e, "nhop4"))); lt_set(r, "nhop6", lt_copy(lt_get(e, "nhop6"))); lt_set(r, "mtu", lt_copy(lt_get(e, "mtu")));
		if (lt_truthy(lt_get(c, "bridge"))) lt_set(r, "leg", lt_copy(lt_get(e, "leg")));
		lt_setk(ctxs, lt_copy(iface), r);
		lt_unref(own_e);
	}
	lt_unref(vlif);
	if (!n && !strcmp(phase, "active")) lt_sets(t, "phase", x->no_ifaces ? "disabled" : "waiting");
	if (n == 1) {
		lt_set(t, "interface", lt_copy(lt_get(only, "iface"))); lt_set(t, "device", lt_copy(lt_get(only, "device")));
		lt_set(t, "l3_device", lt_copy(lt_get(only, "l3_device"))); lt_set(t, "sid", lt_copy(lt_get(only, "sid")));
		lt_set(t, "ifindex", lt_copy(lt_get(only, "ifindex"))); lt_set(t, "tag", lt_copy(lt_get(only, "tag")));
	}
	if (o) { lt_set(t, "npu", lt_copy(lt_get(o, "npu"))); lt_set(t, "channel", lt_copy(lt_get(o, "channel"))); }
	lt *ev = rd(x, x->EVENT);
	lt_set(t, "revision", lt_isstr(ev) ? lp_match1(lt_s(ev), lt_slen(ev), "^(%d+)") : NULL);
	lt_unref(ev);
	if (extra) { it = 0; lt *k, *v; while (lt_next(extra, &it, &k, &v)) lt_setk(t, lt_copy(k), lt_copy(v)); }
	status_save(x, t);
	lt_unref(t);
}

static lt *simple(const char *phase) { lt *t = lt_tab(); lt_sets(t, "phase", phase); return t; }

static int run_main(AC *x)
{
	lt *o = owner(x);
	if (lerr_pending()) return -1;
	lt *BD = board_active();
	if (!lt_truthy(lt_get(BD, "npu_present"))) {
		lt *t = simple("board-unsupported");
		lt_set(t, "board", lt_copy(lt_get(BD, "model"))); lt_set(t, "reason", lt_copy(lt_get(BD, "reason")));
		status_save(x, t); lt_unref(t); lt_unref(o);
		return 0;
	}
	if (!strcmp(x->action, "off")) {
		lt *err;
		int ok = withdraw(x, o, 0, &err);
		lt *qerr;
		int qok = qos_off(x, &qerr);
		if (!qok) {
			lt *ne = lt_slen(err) ? lt_strf("%s; qos: %s", lt_s(err), lt_s(qerr)) : lt_strf("qos: %s", lt_s(qerr));
			lt_unref(err); err = ne; ok = 0;
		}
		lt_unref(qerr);
		lt *t = simple("off");
		lt_set(t, "ok", lt_bool(ok));
		lt_set(t, "error", lt_slen(err) ? lt_ref(err) : NULL);
		status_save(x, t); lt_unref(t);
		if (!ok) lerr("%s", lt_s(err));
		lt_unref(err); lt_unref(o);
		return ok ? 0 : -1;
	}
	if (!strcmp(x->action, "recover")) {
		lt *st = jread(x, x->QOS_ST);
		if (lt_istab(st)) { lt_set(st, "shaped_cache", NULL); save(x, x->QOS_ST, st); }
		lt_unref(st);
	}
	x->qos_status = qos_step(x);
	lt *memo = NULL;
	if (strcmp(x->action, "recover")) memo = jread(x, x->REFUSED);
	if (!lt_istab(memo)) { lt_unref(memo); memo = lt_tab(); }
	if (!strcmp(x->action, "recover")) { char p[300]; snprintf(p, sizeof(p), "%s/backoff", x->P->state); x->io->remove(x->io, p); gate_applied = -1; }
	int ret = 0;
	lt *err = NULL;
	{ lt *oc = uci(x, "offload"); snprintf(x->offload_cfg, sizeof(x->offload_cfg), "%s", oc && !strcmp(lt_s(oc), "0") ? "0" : "1"); lt_unref(oc); }
	if (!strcmp(x->offload_cfg, "0")) {
		if (o || !gate_is(x, 0)) { withdraw(x, o, 0, &err); lt_unref(err); }
		lt *t = simple("off-by-user"); status_save(x, t); lt_unref(t);
		goto out;
	}
	/* A failed policy commit (policy-transaction: switch plan, module settings) blocks every NPU offload,
	 * even with protocol acceleration disabled. */
	if (x->io->access(x->io, x->P->failed)) {
		if (o || !gate_is(x, 0)) { withdraw(x, o, 0, &err); lt_unref(err); }
		lt *t = simple("policy-blocked"); status_save(x, t); lt_unref(t);
		goto out;
	}
	lt *ev = uci(x, "enabled");
	int enabled = !ev || !strcmp(lt_s(ev), "1");
	lt_unref(ev);
	lt *bad;
	lt *ifaces = uci_ifaces(x, enabled, &bad);
	if (!ifaces) { lt_unref(bad); ret = -1; goto out; }
	x->no_ifaces = lt_len(ifaces) == 0;
	if (!enabled || x->no_ifaces) {
		if (o || !gate_is(x, 1)) { withdraw(x, o, 1, &err); lt_unref(err); }
		lt *t = simple("disabled");
		if (lt_len(bad) > 0) lt_set(t, "invalid", lt_ref(bad));
		status_save(x, t); lt_unref(t); lt_unref(bad); lt_unref(ifaces);
		goto out;
	}
	lt_unref(bad);
	lt *why;
	lt *want = desired(x, ifaces, o, memo, &why);
	if (lerr_pending()) { lt_unref(want); lt_unref(why); lt_unref(ifaces); ret = -1; goto out; }
	save(x, x->REFUSED, memo);
	if (o && lt_isnum(lt_get(o, "v")) && lt_getn(o, "v", 0) == 3 && !lt_empty(lt_get(o, "ctx"))) {
		int trunc;
		lt *kst = kstatus(x, &trunc);
		lt *p = accel_plan(lt_get(o, "ctx"), want, trunc ? NULL : kst);
		slots_full(x, p, why);
		if (lt_len(lt_get(p, "add")) == 0 && lt_len(lt_get(p, "drop")) == 0) {
			char cp[300]; snprintf(cp, sizeof(cp), "%s/npu-checked", x->P->state);
			lt *s = rd(x, cp);
			lt *sm = lt_isstr(s) ? lp_match1(lt_s(s), lt_slen(s), "%d+") : NULL;
			double stamp = 0; if (sm) lt_str2num(lt_s(sm), lt_slen(sm), &stamp);
			lt_unref(s); lt_unref(sm);
			int npu_ok = 1;
			double now = x->io->now(x->io);
			if (now - stamp >= NPU_CHECK) {
				/* Steady-state identity checks are sampled: NPU_PROBE_TRIES consecutive failures mean the NPU
				 * is lost. */
				lt *id = npu_identity(x, NULL);
				char fp[300]; snprintf(fp, sizeof(fp), "%s/npu-probe-fail", x->P->state);
				if (id) {
					npu_ok = lt_eq(id, lt_get(o, "npu"));
					lt_unref(id);
					x->io->remove(x->io, fp);
				} else {
					char *emsg = strdup(lerr_msg());
					lerr_clear();
					lt *fs_ = rd(x, fp);
					lt *fm = lt_isstr(fs_) ? lp_match1(lt_s(fs_), lt_slen(fs_), "%d+") : NULL;
					double nf = 0; if (fm) lt_str2num(lt_s(fm), lt_slen(fm), &nf);
					lt_unref(fs_); lt_unref(fm);
					nf += 1;
					char nb[32], nb2[32];
					if (nf < NPU_PROBE_TRIES) {
						wr(x, fp, lt_str(lt_numfmt(nf, nb)));
						wr(x, cp, lt_str(lt_numfmt(now, nb2)));
						logm(x, "NPU identity probe failed (%s/%d), contexts kept: %.200s", nb, NPU_PROBE_TRIES, emsg);
						report(x, "active", o, why, NULL);
						free(emsg);
						lt_unref(p); lt_unref(want); lt_unref(why); lt_unref(ifaces);
						goto out;
					}
					x->io->remove(x->io, fp);
					lerr("%s", emsg);
					free(emsg);
					lt_unref(p); lt_unref(want); lt_unref(why); lt_unref(ifaces); ret = -1; goto out;
				}
				char nb[32]; wr(x, cp, lt_str(lt_numfmt(now, nb)));
			}
			if (npu_ok) {
				if (!gate_is(x, 1)) { if (gate_set(x, 1)) { lt_unref(p); lt_unref(want); lt_unref(why); lt_unref(ifaces); ret = -1; goto out; } logm(x, "offload re-enabled"); }
				report(x, "active", o, why, NULL);
				lt_unref(p); lt_unref(want); lt_unref(why); lt_unref(ifaces);
				goto out;
			}
			logm(x, "NPU identity changed; re-programming every context");
			gate_resync = 1;
			lt_set(o, "npu", NULL);
		}
		lt_unref(p);
	}
	if (lt_empty(want) && !(o && !lt_empty(lt_get(o, "ctx")))) {
		if (gate_set(x, 1)) { lt_unref(want); lt_unref(why); lt_unref(ifaces); ret = -1; goto out; }
		lt *t = simple(x->no_ifaces ? "disabled" : "waiting");
		if (!x->no_ifaces) lt_set(t, "reason", lt_copy(lt_getk(why, lt_geti(ifaces, 1))));
		lt_set(t, "refused", lt_ref(why));
		lt_set(t, "kernel", lt_bool(kloaded(x)));
		status_save(x, t); lt_unref(t);
		lt_unref(want); lt_unref(why); lt_unref(ifaces);
		goto out;
	}
	char bp[300]; snprintf(bp, sizeof(bp), "%s/backoff", x->P->state);
	lt *back = jread(x, bp);
	if (lt_istab(back) && (lt_truthy(lt_get(back, "channel")) || x->io->now(x->io) < lt_getn(back, "next", 0))) {
		lt *t = simple("backoff");
		lt_set(t, "failures", lt_copy(lt_get(back, "failures"))); lt_set(t, "next", lt_copy(lt_get(back, "next"))); lt_set(t, "error", lt_copy(lt_get(back, "error")));
		lt_set(t, "channel", lt_copy(lt_get(back, "channel")));
		status_save(x, t); lt_unref(t); lt_unref(back);
		lt_unref(want); lt_unref(why); lt_unref(ifaces);
		goto out;
	}
	lt_unref(back);
	o = reconcile(x, o, want, why, memo);
	lt_unref(want); lt_unref(ifaces);
	if (!o) { lt_unref(why); ret = -1; goto out; }
	save(x, x->REFUSED, memo);
	x->io->remove(x->io, bp);
	report(x, "active", o, why, NULL);
	lt_unref(why);
out:
	lt_unref(o); lt_unref(memo);
	return ret;
}

static void ac_init(AC *x, acio *io, const struct accel_paths *P, const char *action)
{
	memset(x, 0, sizeof(*x));
	x->io = io; x->P = P; x->action = action;
	snprintf(x->OWNER, sizeof(x->OWNER), "%s/owner.json", P->state);
	snprintf(x->STATUS, sizeof(x->STATUS), "%s/status.json", P->state);
	snprintf(x->REFUSED, sizeof(x->REFUSED), "%s/refused.json", P->state);
	snprintf(x->QOS_ST, sizeof(x->QOS_ST), "%s/qos.json", P->state);
	snprintf(x->TCGEN, sizeof(x->TCGEN), "%s/tc.gen", P->state);
	snprintf(x->PPP_CACHE, sizeof(x->PPP_CACHE), "%s/ppp-records.json", P->state);
	/* Live offload gate and policy revision, read through npu.ko; absent without npu.ko. */
	snprintf(x->MODE, sizeof(x->MODE), "/sys/module/npu/parameters/ruleev_offload");
	snprintf(x->EVENT, sizeof(x->EVENT), "/sys/module/npu/parameters/ruleev_revision");
	{ int m = readable(x, x->MODE), e = readable(x, x->EVENT); x->gate_present = m && e; }
	x->TC = io->access(io, "/sbin/tc") ? "/sbin/tc" : "/usr/sbin/tc";
	x->rss_cache = lt_tab();
	x->qos_refuse = lt_tab();
}
static void ac_free(AC *x)
{
	lt_unref(x->snapshot); lt_unref(x->qos_status); lt_unref(x->qos_id); lt_unref(x->kernel_status); lt_unref(x->rss_cache); lt_unref(x->qos_refuse);
}

int accel_run(acio *io, const struct accel_paths *P, const char *action)
{
	AC x;
	ac_init(&x, io, P, action);
	lerr_clear();
	int r = run_main(&x);
	int retry = !strcmp(action, "tick") || !strcmp(action, "recover");
	int chan = r && retry && x.chan_lost;
	if (r) {
		char *err = strdup(lerr_msg());
		lerr_clear();
		/* fail closed: unbind everything, clear the adapter; journal stays on failure */
		lt *o = owner(&x);
		lerr_clear();
		lt *cerr = NULL;
		int cleaned = withdraw(&x, o, -1, &cerr);
		lt_unref(o);
		if (!cleaned) { lerr_clear(); mode_set(&x, 0); lerr_clear(); }
		lt *t = simple("error");
		lt_sets(t, "error", err);
		lt_set(t, "cleanup_ok", lt_bool(cleaned));
		if (!cleaned) lt_set(t, "cleanup_error", lt_ref(cerr));
		char bp[300]; snprintf(bp, sizeof(bp), "%s/backoff", P->state);
		lt *back = NULL;
		if (chan) {
			/* Retrying before the channel is back cannot succeed; npud recovers on its return. */
			back = lt_tab();
			lt_set(back, "channel", LT_TRUE);
			lt_sets(back, "error", err);
		} else if (retry) {
			back = jread(&x, bp);
			if (!lt_istab(back)) { lt_unref(back); back = lt_tab(); lt_setn(back, "failures", 0); }
			double f = lt_getn(back, "failures", 0) + 1;
			lt_setn(back, "failures", f);
			double d = pow(2, f); if (d > ACCEL_BACKOFF_MAX) d = ACCEL_BACKOFF_MAX;
			lt_setn(back, "next", io->now(io) + d);
			lt_sets(back, "error", err);
			lt_setn(t, "failures", f);
		}
		lerr_clear();
		status_save(&x, t); lt_unref(t); lt_unref(cerr);
		lerr_clear();
		if (back) { save(&x, bp, back); lt_unref(back); lerr_clear(); }
		logm(&x, "%s", err);
		free(err);
	}
	ac_free(&x);
	return chan ? 2 : r ? 1 : 0;
}

lt *accel_status(acio *io, const struct accel_paths *P)
{
	AC x;
	ac_init(&x, io, P, "status");
	lt *t = lt_tab();
	lt_set(t, "owner", owner(&x));
	lerr_clear();
	lt_set(t, "status", jread(&x, x.STATUS));
	lt_set(t, "offload", current_mode(&x));
	char p[256]; snprintf(p, sizeof(p), "%s/status", P->l3);
	lt_set(t, "kernel", rd(&x, p));
	ac_free(&x);
	return t;
}
