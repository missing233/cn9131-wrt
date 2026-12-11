/* l2-control: chip transaction orchestration. Every external fact and side effect goes through l2io
 * (l2_tx.h). Status files are JSON in /var/run/l2ctl. */
#include "l2_tx.h"
#include "l2_sync.h"
#include "l2_hwdom.h"
#include "switch_info.h"
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <ctype.h>

#define STATE "/var/run/l2ctl"
#define PERSIST "/etc/switchd"
#define BASELINE PERSIST "/asic-baseline.txt"
#define APPLIED STATE "/applied.json"
#define STATUS STATE "/status.json"
#define ADMIN STATE "/admin.json"
#define STATIC STATE "/static.json"
#define AGE_BASE PERSIST "/asic-age-baseline"
#define STORM STATE "/storm.json"
#define MIRROR_BASE PERSIST "/asic-mirror-baseline"
#define RSVD_BASE PERSIST "/asic-rsvd-baseline"
#define HWDOM STATE "/hwdom.json"
#define FDBSYNC STATE "/fdbsync.json"
#define HW_PARAM "/sys/module/npu/parameters/hwdom_"
#define FDB_MAX 1024
#define LAGST STATE "/lag.json"
#define LAG_BASE PERSIST "/asic-lag-baseline.txt"
#define HW_BACKOFF 300
#define STPST STATE "/stp.json"
#define LASTPLAN STATE "/lastplan.json"
#define L2PCLOSED STATE "/l2port-closed.json"
#define TOPO STATE "/topo.key"
#define HWLINKS STATE "/hwlinks.json"
#define MCPLAN STATE "/mcplan.json"
#define MCCONF STATE "/mcsnoop.conf"
#define MCSTATE STATE "/mcsnoop.state"
#define MCATU STATE "/mcatu.json"
#define MCREG STATE "/mcport.json"
#define MCSTATUS STATE "/mcstatus.json"
#define MCPRUNE STATE "/mcprune.json"
#define MCPORT_BASE PERSIST "/asic-mcport-baseline"
#define MC_MAX 512
#define MC_STALE 15
#define FDB_CHECK 10
#define QOS_BASE PERSIST "/asic-qos-baseline.txt"
#define QOS_ST STATE "/qos.json"
#define CUTF STATE "/stpcut.txt"
#define CUTDONE STATE "/stpcut.done"

static l2io *IO;
static const char *IPC = "/opt/sophos/bin/ip";

static char *readf(const char *p) { return IO->read(IO, p, NULL); }
static void writef(const char *p, const char *s) { IO->write(IO, p, s); }
static void rm(const char *p) { IO->remove(IO, p); }
static sv *jparse(const char *s) { return s ? sv_parse(s, strlen(s), NULL, 0) : NULL; }
static sv *load(const char *p) { return jparse(readf(p)); }
static void save(const char *p, sv *t) { writef(p, sv_json(t, SVJ_SORTED)); }
static double now(void) { return IO->time(IO); }
static double now_s(void) { return IO->clock(IO); }
static void slog(const char *prio, const char *s) { IO->slog(IO, prio, s); }
static int lfind(const char *low, const char *n) { return strstr(low, n) != NULL; }
static void lg(const char *s)
{
	IO->log(IO, s);
	if (strstr(s, L2_STP_ABORT)) return;   /* switchd logs these, once per burst */
	char *low = lower(s);
	if (lfind(low, "failed") || lfind(low, "mismatch")) slog("err", s);
	else if (lfind(low, "applying asic plan: asic-drift") || lfind(low, "applying asic plan: npu-restarted") || lfind(low, "fail-safe") || lfind(low, "withdraw") || lfind(low, "lag masks")) slog("warning", s);
}
#define LOGF(...) lg(ar_printf(__VA_ARGS__))
static char *opa(const char *name, sv *args)
{
	char *out = NULL;
	if (IO->op(IO, name, args ? args : sv_arr(), &out)) swd_fail("%s", out ? out : "op failed");
	return out ? out : ar_strdup("");
}
static sv *A1(const char *a) { sv *x = sv_arr(); sv_push(x, sv_str(a)); return x; }
static sv *A2(const char *a, const char *b) { sv *x = A1(a); sv_push(x, sv_str(b)); return x; }
static char *command(const char *s) { return opa("sh", A1(s)); }
static int pcommand(const char *s, char **out) { char *o = NULL; int rc = IO->op(IO, "sh", A1(s), &o); if (out) *out = o; return rc; }
static char *npu_tool(const char *tool, const char *args) { return opa("npu", A2(tool, args)); }
static char *info(const char *args) { return npu_tool("info", args); }
static char *asic(const char *args) { return npu_tool("asic", args); }
static char *put_npu(const char *text, const char *prefix) { return opa("put", A2(prefix, text)); }
static const char *NT(sv *v) { return NUMTXT(sv_n(v, 0)); }
static const char *tostr(sv *v) { if (!v || sv_isnil(v)) return "nil"; if (sv_s(v)) return sv_s(v); if (sv_is(v, SV_NUM)) return NUMTXT(v->u.n); if (sv_is(v, SV_BOOL)) return v->u.b ? "true" : "false"; return "table"; }
static sv *orarr(sv *v) { return v && !sv_isnil(v) ? v : sv_arr(); }
static sv *orobj(sv *v) { return v && !sv_isnil(v) ? v : sv_obj(); }
static int istable(sv *v) { return sv_istable(v); }
static int nextn(sv *t) { return sv_istable(t) && (sv_len(t) > 0 || sv_nkeys(t) > 0); }
static void status(sv *t) { sv_set(t, "updated", sv_num(now())); save(STATUS, t); }
static char *join(sv *a, const char *sep)
{
	sbuf b = { 0 };
	sb_puts(&b, "");
	for (int i = 0; i < sv_len(a); i++) { if (i) sb_puts(&b, sep); sb_puts(&b, tostr(sv_at(a, i))); }
	return sb_done(&b);
}
static int str_cmp(sv *a, sv *b, void *ud) { (void)ud; return strcmp(sv_s(a), sv_s(b)); }
/* hex text -> number; NAN on failure */
static double hexnum(const char *s, size_t n) { if (!n) return NAN; double v = 0; for (size_t i = 0; i < n; i++) { int c = s[i]; v = v * 16 + (isdigit(c) ? c - '0' : tolower(c) - 'a' + 10); } return v; }
/* (s or ''):match('0x(%x+)') as a number */
static double hex_after_0x(const char *s)
{
	for (const char *p = s ? strstr(s, "0x") : NULL; p; p = strstr(p + 1, "0x")) {
		size_t k = 0; while (isxdigit((unsigned char)p[2 + k])) k++;
		if (k) return hexnum(p + 2, k);
	}
	return NAN;
}
static const char *first_digit(const char *s) { static char b[2]; if (s && isdigit((unsigned char)s[0])) { b[0] = s[0]; b[1] = 0; return ar_strdup(b); } return NULL; }
static int lspace(int c) { return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r'; }
static const char *lead_digit(const char *s) { if (!s) return NULL; while (lspace((unsigned char)*s)) s++; return isdigit((unsigned char)*s) ? ar_strndup(s, 1) : NULL; }   /* ^%s*(%d) */

static sv *snapshot(void)
{
	char *s = asic("snapshot");
	size_t n = strlen(s);
	CHECKF(!strncmp(s, "XGS_ASIC_SNAPSHOT_2\n", 20) && n >= 5 && !strcmp(s + n - 5, "\nEND\n"), "invalid ASIC snapshot");
	return sv_str(s);
}
static const char *npu_identity(void)
{
	char *raw = opa("identity", NULL);
	size_t a = 0; while (isdigit((unsigned char)raw[a])) a++;
	size_t b = 0; if (a && raw[a] == ':') while (isdigit((unsigned char)raw[a + 1 + b])) b++;
	CHECKF(a && b, "invalid NPU identity");
	return ar_strndup(raw, a + 1 + b);
}

/* the failure that made l2port unusable in this run; l2c_main then closes the ports it guards */
static const char *l2p_fault;
static void l2p_fail(const char *msg) { l2p_fault = msg; swd_fail("%s", msg); }
static char *l2p_read(const char *param)
{
	char *o = NULL;
	if (IO->op(IO, "l2port-read", A1(param), &o)) l2p_fail(o ? o : ar_printf("l2port parameter %s unavailable", param));
	size_t n = strlen(o);
	while (n && lspace((unsigned char)o[n - 1])) o[--n] = 0;
	return o;
}
/* write only when the value differs, read back; 1 = changed. locked = inside the policy transaction
 * (a protected-set change must invalidate the NPU flows already established between the ports) */
static int l2p_set(const char *param, const char *value, int locked)
{
	if (streq(l2p_read(param), value)) return 0;
	char *o = NULL;
	if (IO->op(IO, locked ? "l2port-write-locked" : "l2port-write", A2(param, value), &o)) l2p_fail(o ? o : ar_printf("l2port %s write failed", param));
	if (!streq(l2p_read(param), value)) l2p_fail(ar_printf("l2port %s verification failed", param));
	return 1;
}
/* the applied state stores the slots unless they are the "isolated" ports, whole (no CPU VLAN on them) */
static int slots_are_isolated(sv *slots, sv *isolated)
{
	if (sv_nkeys(slots) != sv_len(isolated)) return 0;
	for (int i = 0; i < sv_nkeys(slots); i++) if (sv_len(sv_val(slots, i)) > 0 || !sv_arr_has(isolated, sv_key(slots, i))) return 0;
	return 1;
}
static sv *applied_slots(sv *a) { sv *h = sv_get(a, "hwonly"); return sv_is(h, SV_OBJ) ? h : svc_list(sv_get(a, "isolated")); }
static void l2p_hwonly(sv *ports, sv *modes)
{
	char *want = svc_l2port_hwonly(ports, modes);
	if (l2p_set("hwonly", want, 0)) LOGF("l2port hwonly: %s", *want ? want : "none");
}
/* the boot default ends once the chip plan (or the decision that there is none) is in place */
static void boot_done(void)
{
	swd_try t;
	SWD_TRY(t) { if (l2p_set("boot", "N", 0)) lg("l2port boot default off"); SWD_END(t); } else SWD_END(t);
}
/* hardware-only ports stay up: the vendor driver closes the ASIC port when its netdev is down */
static sv *ports_up(sv *isolated, sv *down)
{
	sv *up = sv_arr();
	for (int i = 0; i < sv_len(isolated); i++) {
		const char *dev = sv_s(sv_at(isolated, i));
		if (sv_truthy(sv_get(down, dev))) continue;
		double fl = hex_after_0x(readf(ar_printf("/sys/class/net/%s/flags", dev)));
		CHECKF(!isnan(fl), "cannot read flags of %s", dev);
		if (fmod(fl, 2) != 1) { command(ar_printf("%s link set %s up", IPC, dev)); sv_push(up, sv_str(dev)); }
	}
	return up;
}

static sv *lines_of(const char *s)
{
	sv *out = sv_arr();
	for (const char *p = s; *p;) {
		while (*p == '\n') p++;
		if (!*p) break;
		const char *e = strchr(p, '\n'); size_t n = e ? (size_t)(e - p) : strlen(p);
		sv_push(out, sv_strn(p, n)); p += n;
	}
	return out;
}
static sv *bridges_now(void)
{
	sv *out = sv_obj();
	sv *brs = lines_of(command("ls -d /sys/class/net/*/bridge 2>/dev/null | cut -d/ -f5 || true"));
	for (int i = 0; i < sv_len(brs); i++) {
		const char *br = sv_s(sv_at(brs, i));
		sv_set(out, br, lines_of(command(ar_printf("ls /sys/class/net/%s/brif 2>/dev/null || true", br))));
	}
	return out;
}
/* npu.ko l2fwd: unicast IP flows between members of a bridge are switched by the NPU. A member is a front
 * port, its 802.1Q VLAN device or a bond that bondnh can pin to a member port (/proc/npu/bondnh), with or
 * without VLAN filtering. Returns member device -> bridge, or {cpu: reason} for a member it leaves on the
 * CPU; a bond's slaves follow it. bn: bridges_now(), NULL to list the bridges only when l2fwd is on. */
static sv *l2fwd_map(sv *bn)
{
	sv *l2fwd = sv_obj();
	/* the connection offload gate (npu.accel.offload) also stops l2fwd's flows; l2fwd_enable is npu.l2fwd.enabled */
	if (!streq(readf("/sys/module/npu/parameters/l2fwd"), "1\n") || !streq(readf("/sys/module/npu/parameters/ruleev_offload"), "1\n") ||
	    !streq(readf("/sys/module/npu/parameters/l2fwd_enable"), "Y\n")) return l2fwd;
	char *bondnh = readf("/proc/npu/bondnh");
	if (!bn) bn = bridges_now();
	int n; const char **k = sv_sorted_keys(bn, &n);
	for (int i = 0; i < n; i++) {
		sv *mem = sv_get(bn, k[i]);
		for (int j = 0; j < sv_len(mem); j++) {
			const char *m = sv_s(sv_at(mem, j)), *dot = strchr(m, '.');
			char *base = dot ? ar_printf("%.*s", (int)(dot - m), m) : (char *)m;
			char *slaves = readf(ar_printf("/sys/class/net/%s/bonding/slaves", base));
			const char *bl = slaves && bondnh ? strstr(bondnh, ar_printf("bond %s ", base)) : NULL;
			const char *bp = bl ? strstr(bl, " path=") : NULL;   /* first on the bond's line */
			int bondok = bp && !strncmp(bp + 6, "npu-candidate", 13);
			const char *why = dot && strchr(dot + 1, '.') ? "l2fwd-vlan-device" : slaves && !bondok ? "l2fwd-bond" : NULL;
			sv_set(l2fwd, m, why ? sv_obj() : sv_str(k[i]));
			if (why) sv_set(sv_get(l2fwd, m), "cpu", sv_str(why));
			for (char *t = slaves ? strtok(slaves, " \n") : NULL; t; t = strtok(NULL, " \n")) sv_set(l2fwd, t, sv_copy(sv_get(l2fwd, m)));
		}
	}
	return l2fwd;
}
/* Without l2port nothing on the x86 side keeps router and switch VLAN traffic apart on the ports it
 * guards: hardware-only and protected ports, and before the first chip plan the raw front ports of
 * non-VLAN-filtering bridges (boot default). Those ports go administratively down; a down port carries
 * nothing in either direction. Bridge membership stays, so the next plan sees the same topology.
 * The ports closed here are kept in L2PCLOSED and brought up again once l2port works. */
static void l2p_guarded(sv *set, sv *list) { for (int i = 0; i < sv_len(list); i++) { const char *d = sv_s(sv_at(list, i)); if (d && bd_front(BD, d) >= 0) sv_set(set, d, sv_bool(1)); } }
static void l2p_close(const char *why)
{
	sv *res = orobj(load(LASTPLAN)), *applied = load(APPLIED), *want = sv_obj();
	l2p_guarded(want, svc_list(sv_get(res, "isolated")));
	l2p_guarded(want, istable(sv_get(res, "protected")) ? sv_get(res, "protected") : sv_arr());
	if (applied) l2p_guarded(want, svc_list(sv_get(applied, "isolated")));
	{ sv *sl = svc_guard_slots(orobj(sv_get(res, "config"))); for (int i = 0; i < sv_nkeys(sl); i++) if (bd_front(BD, sv_key(sl, i)) >= 0) sv_set(want, sv_key(sl, i), sv_bool(1)); }
	sv *bn = bridges_now();
	int nb; const char **bk = sv_sorted_keys(bn, &nb);
	if (!applied)
		for (int i = 0; i < nb; i++) {
			if (streq(readf(ar_printf("/sys/class/net/%s/bridge/vlan_filtering", bk[i])), "1\n")) continue;
			sv *m = sv_get(bn, bk[i]);
			for (int k = 0; k < sv_len(m); k++) { const char *d = sv_s(sv_at(m, k)); if (d && !strchr(d, '.') && bd_front(BD, d) >= 0) sv_set(want, d, sv_bool(1)); }
		}
	sv *closed = orobj(load(L2PCLOSED)), *fresh = sv_arr();
	int n; const char **k = sv_sorted_keys(want, &n);
	for (int i = 0; i < n; i++) {
		const char *dev = k[i];
		double fl = hex_after_0x(readf(ar_printf("/sys/class/net/%s/flags", dev)));
		if (isnan(fl) || fmod(fl, 2) != 1) continue;   /* absent or already down */
		swd_try t;
		SWD_TRY(t) { command(ar_printf("%s link set %s down", IPC, dev)); SWD_END(t); }
		else { SWD_END(t); LOGF("l2port unavailable: closing %s failed: %s", dev, t.msg); continue; }
		if (!sv_get(closed, dev)) { sv_set(closed, dev, sv_bool(1)); sv_push(fresh, sv_str(dev)); }
	}
	save(L2PCLOSED, closed);
	if (sv_len(fresh) > 0) LOGF("l2port unavailable (%s): closed %s", why, join(fresh, " "));
	sv *s = sv_obj(), *names = sv_arr();
	k = sv_sorted_keys(closed, &n);
	for (int i = 0; i < n; i++) sv_push(names, sv_str(k[i]));
	sv_set(s, "phase", sv_str("error")); sv_set(s, "error", sv_str(ar_printf("l2port-unavailable: %s", why)));
	sv_set(s, "l2port_closed", names);
	sv *s0 = load(STATUS);
	if (s0) sv_set(s, "mode", sv_copy(sv_get(s0, "mode")));
	status(s);
}
/* every guard readable again: the ports closed for it come back up; the reconcile goes on */
static void l2p_reopen(void)
{
	sv *closed = load(L2PCLOSED);
	if (!closed) return;
	l2p_read("hwonly"); l2p_read("protected"); l2p_read("boot");
	int n; const char **k = sv_sorted_keys(closed, &n);
	for (int i = 0; i < n; i++) command(ar_printf("%s link set %s up", IPC, k[i]));
	rm(L2PCLOSED);
	sv *names = sv_arr();
	for (int i = 0; i < n; i++) sv_push(names, sv_str(k[i]));
	LOGF("l2port available again: reopened %s", join(names, " "));
}
static const char *protect_apply(sv *protected_)
{
	char *want = svc_l2port_protected(protected_);
	if (!l2p_set("protected", want, 1)) return NULL;
	int n = 0;
	for (const char *p = want; *p; p++) if (*p == ',') n++;
	return *want ? ar_printf("installed:%d", n + 1) : "removed";
}

static sv *cut_watch;   /* stp.watch of the plan being reconciled */
/* STP port states the chip plan in force was compiled from (stp_facts_key, "br|dev=state;..."). */
static const char *plan_stp_key;
static sv *cut_ports(sv *watch)
{
	sv *t = sv_obj();
	for (int i = 0; i < sv_len(watch); i++) {
		sv *devs = sv_get(sv_at(watch, i), "devices");
		for (int k = 0; k < sv_len(devs); k++) {
			const char *d = sv_s(sv_at(devs, k)), *f = d ? svc_front_port(d) : NULL;
			if (f && bd_asic(BD, f)) sv_set(t, d, sv_num(bd_asic(BD, f)));
		}
	}
	return t;
}
static sv *cut_table(const char *plan) { return cut_watch && sv_len(cut_watch) > 0 ? stp_cut_table(plan, cut_watch, cut_ports(cut_watch)) : sv_arr(); }
/* (s or ''):match('^%s*(%d+)') */
static const char *lead_num(const char *s)
{
	if (!s) return NULL;
	while (lspace((unsigned char)*s)) s++;
	size_t k = 0; while (isdigit((unsigned char)s[k])) k++;
	return k ? ar_strndup(s, k) : NULL;
}
static const char *brport_state(const char *br, const char *dev) { return lead_num(readf(ar_printf("/sys/class/net/%s/brif/%s/state", br, dev))); }
/* port lines of the published table, "dev bridge port peers" each */
static sv *cut_published(void)
{
	sv *o = sv_arr();
	const char *t = readf(CUTF);
	for (const char *l = t ? strstr(t, "\nport ") : NULL; l; l = strstr(l + 1, "\nport ")) {
		char dev[64], br[64];
		int port, peers;
		if (sscanf(l + 6, "%63s %63s %d %d", dev, br, &port, &peers) != 4) continue;
		sv *e = sv_obj();
		sv_set(e, "dev", sv_str(dev)); sv_set(e, "bridge", sv_str(br)); sv_set(e, "port", sv_num(port)); sv_set(e, "peers", sv_num(peers));
		sv_push(o, e);
	}
	return o;
}
static void cut_write(sv *t)
{
	rm(CUTDONE);
	const char *tool = NULL, *lib = NULL;
	if (sv_len(t) == 0 || !IO->cut_names || !IO->cut_names(IO, &tool, &lib) || !tool || !lib) { rm(CUTF); return; }
	sbuf b = { 0 };
	sb_printf(&b, "XGS_STPCUT_1\ntool %s\nlib %s\n", tool, lib);
	for (int i = 0; i < sv_len(t); i++) {
		sv *e = sv_at(t, i);
		sb_printf(&b, "port %s %s %d %d\n", sv_gets(e, "dev"), tostr(sv_get(e, "bridge")), (int)sv_n(sv_get(e, "port"), 0), (int)sv_n(sv_get(e, "peers"), 0));
	}
	const char *txt = sb_done(&b);
	if (!streq(readf(CUTF), txt)) writef(CUTF, txt);
}
/* the table of the plan now in hardware, once the reconcile has settled */
static void cut_save(const char *plan) { cut_write(cut_table(plan)); }
/* Before armed-go: the ports this plan puts into hardware must be cuttable from the first
 * write on, and the old plan's ports stay listed in case the write fails or is restored.
 * A cut only withdraws a port Linux no longer forwards, so listing more is never wrong;
 * peers are merged for the same reason. cut_save narrows it after the reconcile. */
static void cut_publish(const char *plan)
{
	sv *t = cut_published(), *nw = cut_table(plan);
	for (int i = 0; i < sv_len(nw); i++) {
		sv *e = sv_at(nw, i), *hit = NULL;
		for (int k = 0; k < sv_len(t) && !hit; k++) if (streq(sv_gets(sv_at(t, k), "dev"), sv_gets(e, "dev"))) hit = sv_at(t, k);
		if (!hit) { sv_push(t, sv_copy(e)); continue; }
		sv_set(hit, "bridge", sv_copy(sv_get(e, "bridge"))); sv_set(hit, "port", sv_copy(sv_get(e, "port")));
		sv_set(hit, "peers", sv_num((double)((int)sv_n(sv_get(hit, "peers"), 0) | (int)sv_n(sv_get(e, "peers"), 0))));
	}
	cut_write(t);
}
/* a port this plan forwards in hardware that Linux STP no longer forwards */
static const char *cut_stale(const char *plan)
{
	sv *t = cut_table(plan);
	for (int i = 0; i < sv_len(t); i++) {
		sv *e = sv_at(t, i);
		if (!streq(brport_state(tostr(sv_get(e, "bridge")), sv_gets(e, "dev")), "3")) return sv_gets(e, "dev");
	}
	return NULL;
}
struct tm_ { double start, prepared, ready, go, done, after; int has_go, aborted; const char *mode, *why; double exit; int has_exit; };
static int has(const char *t, const char *p) { return t && strstr(t, p) != NULL; }
/* returns 1 when APPLIED was seen; *txt = final output; tm times it. Transport errors go through
 * swd_fail. */
static int armed_apply(const char *plan, int hooks, void *hctx, sv *groups, int repair, char **txt_out, struct tm_ *t)
{
	memset(t, 0, sizeof *t);
	t->start = now_s();
	const char *plan_path = put_npu(plan, "l2-plan");
	char *txt = opa("armed", A2(plan_path, repair ? "repair" : "-"));
	t->prepared = now_s();
	int hit = has(txt, "READY ");
	t->ready = now_s();
	if (!hit) {
		char *o; IO->op(IO, "armed-abort", sv_arr(), &o); IO->op(IO, "armed-close", sv_arr(), &o);
		size_t n = strlen(txt);
		swd_fail("ASIC apply: NPU never became ready: %s", n > 600 ? txt + n - 600 : txt);
	}
	const char *mode = NULL;
	{ const char *r = strstr(txt, "READY "); if (r) { r += 6; size_t k = 0; while (r[k] && !lspace((unsigned char)r[k])) k++; if (k) mode = ar_strndup(r, k); } }
	/* The NPU restores this armed plan if a cut interrupts its writes. */
	cut_publish(plan);
	const char *stale = cut_stale(plan);
	int go = 1;
	if (stale) { go = 0; t->why = ar_printf("STP state changed before the chip write (%s)", stale); }
	else if (hooks & HOOK_BEFORE) go = hwdom_hook_before(hctx);
	if (!go) {
		char *o; opa("armed-abort", NULL); o = opa("armed-close", NULL);
		t->aborted = 1;
		*txt_out = o;
		return 0;
	}
	txt = opa("armed-go", NULL);
	t->go = now_s(); t->has_go = 1;
	int applied = has(txt, "\nAPPLIED\n");
	/* wait for APPLIED, 'apply failed' or 'ABORTED', whichever comes first; only APPLIED counts */
	if (applied) {
		const char *a = strstr(txt, "\nAPPLIED\n"), *f = strstr(txt, "apply failed"), *b = strstr(txt, "ABORTED");
		(void)a; (void)f; (void)b;
	}
	t->done = now_s();
	/* NPU cuts after the arm invalidate the write there; a port that left forwarding without
	 * one (not in the live cut table yet) is still forwarded by this plan. */
	const char *late = cut_stale(plan);
	if (late) { applied = 0; t->why = ar_printf("STP state changed during the chip write (%s)", late); }
	if (applied && (hooks & HOOK_AFTER)) hwdom_hook_after(hctx, groups ? groups : sv_arr());
	t->after = now_s();
	txt = opa("armed-close", NULL);
	const char *m = strstr(txt, "\nMODE ");
	if (m) { m += 6; const char *e = strchr(m, '\n'); t->mode = e ? ar_strndup(m, (size_t)(e - m)) : ar_strdup(m); } else t->mode = mode;
	const char *x = strstr(txt, "TXN_EXIT ");
	if (x && isdigit((unsigned char)x[9])) { t->exit = strtod(x + 9, NULL); t->has_exit = 1; }
	double gt = t->has_go ? t->go : t->ready;
	LOGF("chip apply %s: prepare %.3f s, wait-ready %.3f s, marks %.3f s, npu write %.3f s, after %.3f s, txn exit %s, ready@%.3f go@%.3f done@%.3f",
	     t->mode ? t->mode : "nil", t->prepared - t->start, t->ready - t->prepared, gt - t->ready, t->done - gt, t->after - t->done,
	     t->has_exit ? NUMTXT(t->exit) : "nil", t->ready, gt, t->done);
	*txt_out = txt;
	return applied;
}

/* close the ports the plan closes; they join the owned set, so admin_apply reopens them when wanted again */
static sv *admin_close(sv *ports)
{
	sv *a = load(ADMIN), *owned = a ? orarr(sv_get(a, "owned")) : sv_arr();
	sv *down, *up, *keep;
	svc_admin_plan(orobj(ports), owned, &down, &up, &keep);
	sv *changed = sv_arr();
	for (int i = 0; i < sv_len(down); i++) {
		const char *dev = sv_s(sv_at(down, i));
		double fl = hex_after_0x(readf(ar_printf("/sys/class/net/%s/flags", dev)));
		if (isnan(fl)) fl = 0;
		if (fmod(fl, 2) == 1) { command(ar_printf("%s link set %s down", IPC, dev)); sv_push(changed, sv_strf("%s:down", dev)); }
	}
	sv *u = svc_union(owned, keep);
	if (!sv_equal(u, owned)) { sv *o = sv_obj(); sv_set(o, "owned", u); save(ADMIN, o); }
	return changed;
}
static sv *admin_apply(sv *ports)
{
	sv *changed = admin_close(ports);
	sv *down, *up, *keep;
	svc_admin_plan(orobj(ports), orarr(sv_get(load(ADMIN), "owned")), &down, &up, &keep);
	for (int i = 0; i < sv_len(up); i++) { const char *dev = sv_s(sv_at(up, i)); command(ar_printf("%s link set %s up", IPC, dev)); sv_push(changed, sv_strf("%s:up", dev)); }
	sv *o = sv_obj(); sv_set(o, "owned", keep); save(ADMIN, o);
	return changed;
}
static char *fid_list(sv *a, sv *b)
{
	sv *seen = sv_obj(), *fids = sv_arr();
	sv *ls[2] = { a, b };
	for (int l = 0; l < 2; l++) for (int i = 0; i < sv_len(ls[l]); i++) {
		const char *v = NT(sv_get(sv_at(ls[l], i), "vid"));
		if (!sv_has(seen, v)) { sv_set(seen, v, sv_bool(1)); sv_push(fids, sv_str(v)); }
	}
	return sv_len(fids) ? join(fids, " ") : NULL;
}
static sv *static_apply(sv *desired)
{
	sv *st = load(STATIC);
	sv *owned = orarr(st ? sv_get(st, "entries") : NULL);
	char *fids = fid_list(desired, owned);
	if (!fids) return sv_obj();
	sv *add, *del;
	svc_static_plan(desired, swi_atu(info(ar_printf("atu %s", fids))), owned, &add, &del);
	for (int i = 0; i < sv_len(del); i++) { sv *m = sv_at(del, i); info(ar_printf("mac del %s %s", NT(sv_get(m, "vid")), sv_gets(m, "mac"))); }
	for (int i = 0; i < sv_len(add); i++) { sv *m = sv_at(add, i); info(ar_printf("mac add %s %s %s", NT(sv_get(m, "vid")), sv_gets(m, "mac"), NUMTXT(floor(sv_n(sv_get(m, "vector"), 0))))); }
	if (sv_len(add) > 0) {
		sv *again, *d2;
		svc_static_plan(desired, swi_atu(info(ar_printf("atu %s", fids))), sv_arr(), &again, &d2);
		if (sv_len(again) > 0) swd_fail("static MAC readback mismatch");
	}
	sv *keep = sv_arr();
	for (int i = 0; i < sv_len(desired); i++) {
		sv *m = sv_at(desired, i), *k = sv_obj();
		sv_set(k, "vid", sv_copy(sv_get(m, "vid"))); sv_set(k, "mac", sv_copy(sv_get(m, "mac"))); sv_set(k, "port", sv_copy(sv_get(m, "port")));
		sv_push(keep, k);
	}
	sv *o = sv_obj(); sv_set(o, "entries", keep); save(STATIC, o);
	sv *r = sv_obj(); sv_set(r, "added", sv_num(sv_len(add))); sv_set(r, "removed", sv_num(sv_len(del)));
	return r;
}
static sv *units_of(const char *s)
{
	const char *p = s ? strstr(s, "units=") : NULL;
	while (p) { size_t k = 0; while (isdigit((unsigned char)p[6 + k])) k++; if (k) return sv_num(strtod(ar_strndup(p + 6, k), NULL)); p = strstr(p + 1, "units="); }
	return NULL;
}
static sv *age_apply(sv *seconds, sv **actual)
{
	sv *cur = units_of(info("age"));
	if (!readf(AGE_BASE)) writef(AGE_BASE, tostr(cur));
	sv *want;
	if (sv_truthy(seconds)) want = sv_num(svc_age_units(sv_n(seconds, 0)));
	else { double w = tonum(readf(AGE_BASE)); want = isnan(w) ? NULL : sv_num(w); }
	if (!sv_equal(cur, want) || (!cur) != (!want)) {
		CHECKF(want, "attempt to concatenate local 'want' (a nil value)");
		info(ar_printf("age %s", NT(want)));
		sv *rb = units_of(info("age"));
		CHECKF(rb && sv_equal(rb, want), "ATU age readback mismatch");
		*actual = want;
		return want;
	}
	*actual = cur;
	return NULL;
}

static sv *storm_apply(sv *ports)
{
	const char *why = NULL;
	sv *want = storm_desired(orobj(ports), &why);
	if (!want) swd_fail("storm control: %s", why);
	sv *st = load(STORM);
	sv *owned = st ? orobj(sv_get(st, "owned")) : sv_obj();
	sv *changed = sv_arr();
	int n; const char **k = sv_sorted_keys(want, &n);
	for (int i = 0; i < n; i++) {
		sv *d = sv_get(want, k[i]);
		sv *cur = storm_parse_words(info(ar_printf("pirl get %s %s", NT(sv_get(d, "port")), NT(sv_get(d, "res")))));
		if (!storm_same(cur, sv_get(d, "words"))) {
			if (!sv_truthy(sv_get(owned, k[i])) && !storm_zero(cur)) swd_fail("storm control: PIRL resource %s is in use by another owner", k[i]);
			sv_set(owned, k[i], sv_bool(1));
			sv *o = sv_obj(); sv_set(o, "owned", owned); save(STORM, o);
			info(ar_printf("pirl set %s %s %s", NT(sv_get(d, "port")), NT(sv_get(d, "res")), join(sv_get(d, "words"), " ")));
			sv_push(changed, sv_str(k[i]));
		}
	}
	int m; const char **ok = sv_sorted_keys(owned, &m);
	for (int i = 0; i < m; i++) {
		if (sv_get(want, ok[i])) continue;
		const char *key = ok[i], *c = strchr(key, ':');
		CHECKF(c, "attempt to concatenate local 'p' (a nil value)");
		const char *p = ar_strndup(key, (size_t)(c - key)), *r = c + 1;
		info(ar_printf("pirl clear %s %s", p, r));
		if (!storm_zero(storm_parse_words(info(ar_printf("pirl get %s %s", p, r))))) swd_fail("storm control: resource %s did not clear", key);
		sv_set(owned, key, NULL);
		sv_push(changed, sv_strf("%s:off", key));
	}
	sv *o = sv_obj(); sv_set(o, "owned", owned); save(STORM, o);
	return changed;
}
static void storm_restore(void)
{
	sv *st = load(STORM);
	if (!st) return;
	sv *owned = orobj(sv_get(st, "owned"));
	int n; const char **k = sv_sorted_keys(owned, &n);
	for (int i = 0; i < n; i++) {
		const char *c = strchr(k[i], ':');
		if (c && c > k[i] && isdigit((unsigned char)c[1])) info(ar_printf("pirl clear %.*s %s", (int)(c - k[i]), k[i], c + 1));
	}
	rm(STORM);
}

static sv *mirror_state(void)
{
	const char *s = info("mirror get");
	for (const char *p = strstr(s, "MIRROR emd="); p; p = strstr(p + 1, "MIRROR emd=")) {
		const char *q = p + 11; size_t a = 0; while (isdigit((unsigned char)q[a])) a++;
		if (!a || strncmp(q + a, " imd=", 5)) continue;
		const char *r = q + a + 5; size_t b = 0; while (isdigit((unsigned char)r[b]) || r[b] == ',') b++;
		if (!b || strncmp(r + b, " in=", 4)) continue;
		const char *u = r + b + 4; size_t c = 0; while (isdigit((unsigned char)u[c])) c++;
		if (!c || strncmp(u + c, " eg=", 4)) continue;
		const char *w = u + c + 4; size_t d = 0; while (isdigit((unsigned char)w[d])) d++;
		if (!d) continue;
		sv *o = sv_obj();
		sv_set(o, "emd", sv_num(strtod(ar_strndup(q, a), NULL))); sv_set(o, "imd", sv_strn(r, b));
		sv_set(o, "inm", sv_num(strtod(ar_strndup(u, c), NULL))); sv_set(o, "eg", sv_num(strtod(ar_strndup(w, d), NULL)));
		return o;
	}
	swd_fail("mirror state unreadable");
}
static char *commas_to_spaces(const char *s) { char *r = ar_strdup(s); for (char *p = r; *p; p++) if (*p == ',') *p = ' '; return r; }
static void mirror_restore(void)
{
	char *b = readf(MIRROR_BASE);
	if (!b) return;
	sv *st = jparse(b);
	info(ar_printf("mirror restore %s %s %s %s", tostr(sv_get(st, "emd")), commas_to_spaces(sv_gets(st, "imd")), tostr(sv_get(st, "inm")), tostr(sv_get(st, "eg"))));
	rm(MIRROR_BASE);
}
static const char *mirror_apply(sv *m)
{
	if (!(m && sv_truthy(sv_get(m, "enabled")))) { if (readf(MIRROR_BASE)) { mirror_restore(); return "off"; } return NULL; }
	sv *cur = mirror_state();
	if (!readf(MIRROR_BASE)) writef(MIRROR_BASE, sv_json(cur, SVJ_SORTED));
	double inm = 0, egm = 0;
	sv *ig = sv_get(m, "ingress"), *eg = sv_get(m, "egress");
	for (int i = 0; i < sv_len(ig); i++) inm += pow2((int)sv_n(sv_at(ig, i), 0));
	for (int i = 0; i < sv_len(eg); i++) egm += pow2((int)sv_n(sv_at(eg, i), 0));
	double dest = sv_n(sv_get(m, "dest"), 0);
	sbuf w = { 0 };
	for (int p = 1; p <= 10; p++) sb_printf(&w, "%s%s", p > 1 ? "," : "", inm != 0 ? NUMTXT(dest) : "31");
	if (sv_n(sv_get(cur, "inm"), -1) == inm && sv_n(sv_get(cur, "eg"), -1) == egm && streq(sv_gets(cur, "imd"), sb_done(&w)) && sv_n(sv_get(cur, "emd"), -1) == (egm != 0 ? dest : 31)) return NULL;
	info(ar_printf("mirror set %lld %lld %lld", (long long)dest, (long long)inm, (long long)egm));
	sv *after = mirror_state();
	if (sv_n(sv_get(after, "inm"), -1) != inm || sv_n(sv_get(after, "eg"), -1) != egm) swd_fail("mirror readback mismatch");
	return ar_printf("dest=%s in=%s eg=%s", NUMTXT(dest), NUMTXT(inm), NUMTXT(egm));
}

static sv *rsvd_get(void)
{
	const char *s = info("rsvd get");
	for (const char *p = strstr(s, "RSVD "); p; p = strstr(p + 1, "RSVD ")) {
		size_t k = 0; while (isdigit((unsigned char)p[5 + k]) || p[5 + k] == ',') k++;
		if (!k) continue;
		sv *t = sv_arr();
		const char *v = ar_strndup(p + 5, k);
		for (const char *q = v; *q;) { if (isdigit((unsigned char)*q)) { char *e; double x = strtod(q, &e); sv_push(t, sv_num(x)); q = e; } else q++; }
		return t;
	}
	swd_fail("rsvd unreadable");
}
static sv *nums_of(const char *s) { sv *t = sv_arr(); for (const char *q = s; *q;) { if (isdigit((unsigned char)*q)) { size_t k = 0; while (isdigit((unsigned char)q[k])) k++; sv_push(t, sv_num(strtod(ar_strndup(q, k), NULL))); q += k; } else q++; } return t; }
static void rsvd_restore(void)
{
	char *b = readf(RSVD_BASE);
	if (!b) return;
	info(ar_printf("rsvd set %s", commas_to_spaces(b)));
	rm(RSVD_BASE);
}
/* x86 sends no STP BPDU out of a filtered port (npu.ko egress hook); the rsvd trap below stops the ones
 * coming in, the multicast plan's bpdu_block ATU entries the ones the chip forwards from other members */
static void l2p_bpdu(const char *want)
{
	if (l2p_set("bpdu_filter", want, 0)) LOGF("l2port bpdu_filter: %s", *want ? want : "none");
}
static const char *bpdu_apply(sv *ports)
{
	sv *want = sv_obj();
	int any = 0;
	int n; const char **k = sv_sorted_keys(orobj(ports), &n);
	for (int i = 0; i < n; i++) if (sv_truthy(sv_get(sv_get(ports, k[i]), "bpdu_filter")) && bd_asic(BD, k[i])) { sv_seti(want, bd_asic(BD, k[i]), sv_bool(1)); any = 1; }
	if (!any) { if (readf(RSVD_BASE)) { rsvd_restore(); return "off"; } return NULL; }
	sv *cur = rsvd_get();
	if (!readf(RSVD_BASE)) writef(RSVD_BASE, join(cur, ","));
	sv *base = nums_of(readf(RSVD_BASE));
	sv *nw = bpdu_rsvd_want(base, want);
	int sm = 1;
	for (int p = 1; p <= 10; p++) if (!sv_equal(sv_geti(nw, p), sv_geti(cur, p))) sm = 0;
	if (sm) return NULL;
	info(ar_printf("rsvd set %s", join(nw, " ")));
	sv *after = rsvd_get();
	for (int p = 1; p <= 10; p++) if (!sv_equal(sv_geti(after, p), sv_geti(nw, p))) swd_fail("rsvd readback mismatch");
	return join(nw, ",");
}

static char *qos_npu(const char *args) { return npu_tool("qos", args); }
static sv *qos_get(sv *dscp)
{
	const char *args = "get";
	if (sv_len(dscp) > 0) args = ar_printf("get dscp %s", join(dscp, ","));
	char *raw = qos_npu(args);
	const char *why = NULL;
	sv *s = qos_parse_state(raw, &why);
	if (!s) swd_fail("QoS state unreadable: %s", why ? why : "nil");
	return s;
}
static int num_cmp(sv *a, sv *b, void *ud) { (void)ud; double x = sv_n(a, 0), y = sv_n(b, 0); return x < y ? -1 : x > y; }
static sv *dscp_ports(sv *cells)
{
	sv *seen = sv_obj(), *out = sv_arr();
	for (int i = 0; i < sv_len(cells); i++) {
		sv *c = sv_at(cells, i);
		if (val_is(sv_get(c, "k"), "dscp") && !sv_has(seen, NT(sv_get(c, "port")))) { sv_set(seen, NT(sv_get(c, "port")), sv_bool(1)); sv_push(out, sv_copy(sv_get(c, "port"))); }
	}
	sv_sort(out, num_cmp, NULL);
	return out;
}
static sv *qunion(sv *a, sv *b)
{
	sv *all = sv_arr();
	for (int i = 0; i < sv_len(a); i++) sv_push(all, sv_at(a, i));
	for (int i = 0; i < sv_len(b); i++) sv_push(all, sv_at(b, i));
	return qos_specs(all);
}
static sv *qpirl_apply(sv *want, sv *st)
{
	sv *owned = orobj(sv_get(st, "pirl"));
	sv *changed = sv_arr();
	want = orobj(want);
	int n; const char **k = sv_sorted_keys(want, &n);
	for (int i = 0; i < n; i++) {
		sv *d = sv_get(want, k[i]);
		const char *pr = ar_printf("%s %s", NT(sv_get(d, "port")), NT(sv_get(d, "res")));
		sv *cur = storm_parse_words(info(ar_printf("pirl get %s", pr)));
		if (!storm_same(cur, sv_get(d, "words"))) {
			if (!sv_truthy(sv_get(owned, k[i])) && !storm_zero(cur)) swd_fail("QoS ingress: PIRL resource %s is in use by another owner", k[i]);
			sv_set(owned, k[i], sv_bool(1)); sv_set(st, "pirl", owned); save(QOS_ST, st);
			info(ar_printf("pirl set %s %s", pr, join(sv_get(d, "words"), " ")));
			if (!storm_same(storm_parse_words(info(ar_printf("pirl get %s", pr))), sv_get(d, "words"))) swd_fail("QoS ingress: resource %s readback mismatch", k[i]);
			sv_push(changed, sv_strf("ingress:%s", k[i]));
		}
	}
	int m; const char **ok = sv_sorted_keys(owned, &m);
	for (int i = 0; i < m; i++) {
		if (sv_get(want, ok[i])) continue;
		const char *c = strchr(ok[i], ':');
		CHECKF(c, "attempt to concatenate local 'p' (a nil value)");
		const char *pr = ar_printf("%.*s %s", (int)(c - ok[i]), ok[i], c + 1);
		info(ar_printf("pirl clear %s", pr));
		if (!storm_zero(storm_parse_words(info(ar_printf("pirl get %s", pr))))) swd_fail("QoS ingress: resource %s did not clear", ok[i]);
		sv_set(owned, ok[i], NULL);
		sv_push(changed, sv_strf("ingress:%s:off", ok[i]));
	}
	sv_set(st, "pirl", owned);
	return changed;
}
static int qos_active(void) { return readf(QOS_BASE) != NULL || load(QOS_ST) != NULL; }
static int str_numcmp(const void *a, const void *b, void *ud) { (void)ud; double x = strtod(*(const char *const *)a, NULL), y = strtod(*(const char *const *)b, NULL); return x < y ? -1 : x > y; }
static sv *qos_apply(sv *plan, int *regs_out)
{
	plan = orobj(plan);
	sv *desired = orarr(sv_get(plan, "cells"));
	sv *st = orobj(load(QOS_ST));
	sv *owned = orarr(sv_get(st, "owned"));
	int any = sv_len(desired) > 0 || nextn(sv_get(plan, "pirl"));
	if (!any && sv_len(owned) == 0 && !nextn(sv_get(st, "pirl"))) {
		if (readf(QOS_BASE)) rm(QOS_BASE);
		if (load(QOS_ST)) rm(QOS_ST);
		return NULL;
	}
	sv *dscp = dscp_ports(qunion(desired, owned));
	sv *cur = qos_get(dscp);
	char *base_txt = readf(QOS_BASE);
	sv *base;
	if (!base_txt) { base = cur; writef(QOS_BASE, qos_encode_state(cur)); }
	else {
		const char *why;
		base = qos_parse_state(base_txt, &why);
		CHECKF(base, "QoS baseline unreadable");
		int missing = 0;
		for (int i = 0; i < sv_len(dscp); i++) {
			sv *bp = sv_get(sv_get(base, "ports"), NT(sv_at(dscp, i)));
			if (bp && !sv_get(bp, "dscp")) missing = 1;
		}
		if (missing) { base = qos_merge_dscp(base, cur); writef(QOS_BASE, qos_encode_state(base)); }
	}
	sv *target = qos_target(desired, owned, base);
	sv *diff = qos_diff(target, cur);
	sv *changed = sv_arr();
	int regs = 0;
	if (sv_len(diff) > 0) {
		sv_set(st, "owned", qunion(owned, desired)); save(QOS_ST, st);
		const char *path = put_npu(qos_plan_text(diff), "l2-qosplan");
		char *out = npu_tool("qos", ar_printf("apply %s", path));
		if (!strstr(out, "APPLIED")) swd_fail("QoS apply: %s", out);
		cur = qos_get(dscp);
		const char *why;
		if (!qos_verify(target, cur, &why)) swd_fail("QoS readback mismatch after apply: %s", why ? why : "nil");
		regs = qos_touches_snapshot(diff);
		sv *items = sv_obj();
		for (int i = 0; i < sv_len(diff); i++) { const char *it = sv_gets(sv_at(diff, i), "item"); sv_set(items, it ? it : "?", sv_bool(1)); }
		int n; const char **k = sv_sorted_keys(items, &n);
		for (int i = 0; i < n; i++) sv_push(changed, sv_str(k[i]));
		sv_sort(changed, str_cmp, NULL);
	}
	sv_set(st, "owned", qos_specs(desired));
	sv *pc = qpirl_apply(sv_get(plan, "pirl"), st);
	for (int i = 0; i < sv_len(pc); i++) sv_push(changed, sv_at(pc, i));
	if (sv_len(sv_get(st, "owned")) == 0 && !nextn(sv_get(st, "pirl"))) { rm(QOS_ST); rm(QOS_BASE); }
	else save(QOS_ST, st);
	sv *actual = sv_obj(), *ports = sv_obj();
	for (int i = 0; i < sv_len(desired); i++) sv_set(ports, NT(sv_get(sv_at(desired, i), "port")), sv_bool(1));
	{ int n; const char **k = sv_sorted_keys(orobj(sv_get(plan, "pirl")), &n);
	  for (int i = 0; i < n; i++) { size_t d = 0; while (isdigit((unsigned char)k[i][d])) d++; if (d) sv_set(ports, NUMTXT(strtod(ar_strndup(k[i], d), NULL)), sv_bool(1)); } }
	int n; const char **k = sv_sorted_keys(ports, &n);
	ptr_sort((void **)k, n, str_numcmp, NULL);
	for (int i = 0; i < n; i++) sv_set(actual, k[i], qos_decode(cur, strtod(k[i], NULL)));
	sv *r = sv_obj(), *s = sv_obj();
	sv_set(r, "changed", changed); sv_set(r, "regs", sv_bool(regs));
	sv_set(s, "ports", sv_copy(sv_get(plan, "report"))); sv_set(s, "refused", sv_copy(sv_get(plan, "refused"))); sv_set(s, "actual", actual);
	sv_set(s, "cells", sv_num(sv_len(desired))); sv_set(s, "ingress", sv_copy(sv_get(st, "pirl")));
	sv_set(r, "status", s);
	if (regs_out) *regs_out = regs;
	return r;
}
static void qos_restore(void)
{
	sv *st = load(QOS_ST);
	char *base_txt = readf(QOS_BASE);
	if (!st && !base_txt) return;
	st = orobj(st);
	if (base_txt && sv_len(sv_get(st, "owned")) > 0) {
		const char *why;
		sv *base = qos_parse_state(base_txt, &why);
		CHECKF(base, "QoS baseline unreadable");
		sv *owned = sv_get(st, "owned");
		sv *dscp = dscp_ports(owned);
		sv *cur = qos_get(dscp);
		sv *target = qos_target(sv_arr(), owned, base);
		sv *diff = qos_diff(target, cur);
		if (sv_len(diff) > 0) {
			char *out = npu_tool("qos", ar_printf("apply %s", put_npu(qos_plan_text(diff), "l2-qosbase")));
			if (!strstr(out, "APPLIED")) swd_fail("QoS restore: %s", out);
			if (!qos_verify(target, qos_get(dscp), &why)) swd_fail("QoS restore readback mismatch: %s", why ? why : "nil");
		}
		sv_set(st, "owned", sv_arr()); save(QOS_ST, st);
	}
	qpirl_apply(sv_obj(), st);
	rm(QOS_ST); rm(QOS_BASE);
}

#define TRY_ITEM(errs, label, body) do { swd_try t_; SWD_TRY(t_) { body; SWD_END(t_); } else { SWD_END(t_); sv_push(errs, sv_strf("%s: %s", label, t_.msg)); } } while (0)
static sv *management_restore(void)
{
	sv *errs = sv_arr();
	TRY_ITEM(errs, "static", {
		sv *st = load(STATIC);
		if (st) { sv *e = orarr(sv_get(st, "entries")); for (int i = 0; i < sv_len(e); i++) info(ar_printf("mac del %s %s", NT(sv_get(sv_at(e, i), "vid")), sv_gets(sv_at(e, i), "mac"))); rm(STATIC); }
	});
	TRY_ITEM(errs, "age", {
		double b = tonum(readf(AGE_BASE));
		if (!isnan(b)) { info(ar_printf("age %s", NUMTXT(b))); rm(AGE_BASE); }
	});
	TRY_ITEM(errs, "admin", {
		sv *a = load(ADMIN);
		if (a) { sv *o = orarr(sv_get(a, "owned")); for (int i = 0; i < sv_len(o); i++) pcommand(ar_printf("%s link set %s up", IPC, sv_s(sv_at(o, i))), NULL); rm(ADMIN); }
	});
	TRY_ITEM(errs, "storm", storm_restore());
	TRY_ITEM(errs, "qos", qos_restore());
	TRY_ITEM(errs, "mirror", mirror_restore());
	TRY_ITEM(errs, "bpdu", rsvd_restore());
	return errs;
}

static const char *hw_read(void)
{
	char *out = NULL;
	if (IO->op(IO, "members-read", sv_arr(), &out)) return NULL;
	return out ? out : "";
}
static const char *hw_read_cb(void *ud) { (void)ud; return hw_read(); }
static int hw_brport_cb(void *ud, const char *dev, const char *br)
{
	(void)ud;
	int in = br && IO->access(IO, ar_printf("/sys/class/net/%s/brif/%s", br, dev));
	if (!in) LOGF("hwdom: %s is not a port of %s, mark kept until the chip stops forwarding it", dev, br ? br : "nil");
	return in;
}
static int hw_write_cb(void *ud, const char *s, char *err)
{
	(void)ud;
	char *out = NULL;
	if (IO->op(IO, "members-write", A1(s), &out)) { snprintf(err, HWDOM_ERR, "%s", out ? out : "write failed"); return -1; }
	return 0;
}
static sv *hw_stats(void)
{
	sv *t = sv_obj();
	static const char *K[4] = { "enable", "stat_frames", "stat_marked", "stat_stale" };
	for (int i = 0; i < 4; i++) {
		const char *s = readf(ar_printf(HW_PARAM "%s", K[i]));
		if (s) { const char *p = s; while (lspace((unsigned char)*p)) p++; if (p == s && *p) { size_t k = 0; while (p[k] && !lspace((unsigned char)p[k])) k++; sv_set(t, K[i], sv_strn(p, k)); } }
	}
	return t;
}

/* A port forwards for the pin plan only if Linux forwards it now and the chip plan in force was
 * compiled with it forwarding. Linux can move a watched port between the STP check and this read. */
static int port_forwarding(const char *br, const char *dev)
{
	const char *state = brport_state(br, dev);
	if (state && !streq(state, "3")) return 0;   /* 3 = BR_STATE_FORWARDING */
	if (!plan_stp_key) return 1;
	const char *k = strstr(ar_printf(";%s;", plan_stp_key), ar_printf(";%s|%s=", br, dev));
	return !k || !strncmp(strchr(k, '=') + 1, "3;", 2);
}
static sv *fdb_desired(sv *groups, double *dropped, sv **linuxfdb)
{
	sv *fdb = sv_obj(), *pinnable = sv_obj(), *bridges = sv_obj();
	for (int i = 0; i < sv_len(groups); i++) { const char *b = sv_gets(sv_at(groups, i), "bridge"); if (b) sv_set(bridges, b, sv_bool(1)); }
	int nb; const char **bk = sv_sorted_keys(bridges, &nb);
	for (int i = 0; i < nb; i++) {
		const char *br = bk[i];
		sv *ports = sv_obj(), *held = sv_obj();
		sv *it = IO->dir(IO, ar_printf("/sys/class/net/%s/brif", br));
		if (!it) swd_fail("fdb sync: cannot list ports of %s", br);
		for (int k = 0; k < sv_len(it); k++) {
			const char *dev = sv_s(sv_at(it, k));
			double no = hex_after_0x(readf(ar_printf("/sys/class/net/%s/brif/%s/port_no", br, dev)));
			if (!isnan(no)) sv_set(ports, NUMTXT(no), sv_str(dev));
			if (!port_forwarding(br, dev)) sv_set(held, dev, sv_bool(1));
		}
		size_t len = 0;
		char *blob = IO->read(IO, ar_printf("/sys/class/net/%s/brforward", br), &len);
		const char *why = NULL;
		sv *list = swi_brforward(br, blob ? blob : "", blob ? len : 0, ports, 1, &why);
		if (!list) swd_fail("fdb sync: %s: %s", br, why ? why : "nil");
		char *a = readf(ar_printf("/sys/class/net/%s/address", br));
		if (a && strlen(a) >= 17 && m_mac(ar_strndup(a, 17))) {
			sv *x = sv_obj();
			sv_set(x, "bridge", sv_str(br)); sv_set(x, "mac", sv_str(lower(ar_strndup(a, 17)))); sv_set(x, "ports", sv_arr()); sv_set(x, "type", sv_str("local")); sv_set(x, "source", sv_str("linux"));
			sv_push(list, x);
		}
		sv_set(fdb, br, list);
		/* The bridge forwards nothing to a port outside forwarding, so the stations behind it get no
		 * pin; the chip also drops a CPU pin for a station whose frames keep arriving on such a port. */
		sv *usable = sv_arr();
		for (int k = 0; k < sv_len(list); k++) {
			sv *e = sv_at(list, k);
			if (val_is(sv_get(e, "type"), "dynamic") && sv_has(held, sv_s(sv_at(sv_get(e, "ports"), 0)))) continue;
			sv_push(usable, e);
		}
		sv_set(pinnable, br, usable);
	}
	sv *domains = sv_arr();
	for (int i = 0; i < sv_len(groups); i++) {
		sv *g = sv_at(groups, i), *d = sv_obj();
		sv_set(d, "bridge", sv_copy(sv_get(g, "bridge"))); sv_set(d, "vid", sv_copy(sv_get(g, "vid"))); sv_set(d, "asic", sv_copy(sv_get(g, "devices")));
		sv_push(domains, d);
	}
	sv *st = load(STATIC);
	sv *user = orarr(st ? sv_get(st, "entries") : NULL);
	if (linuxfdb) *linuxfdb = fdb;
	return svc_fdb_sync_filter(svc_fdb_sync_plan(domains, pinnable), user, FDB_MAX, 1, dropped);
}
static const char *vm(sv *m) { return ar_printf("%s|%s", NT(sv_get(m, "vid")), sv_gets(m, "mac")); }
static const char *pin_keys(sv *l) { sv *k = sv_arr(); for (int i = 0; i < sv_len(l); i++) sv_push(k, sv_str(vm(sv_at(l, i)))); return join(k, " "); }
static int m_devname(const char *s) { if (!s || !*s) return 0; for (; *s; s++) if (!isalnum((unsigned char)*s) && *s != '.' && *s != '-' && *s != '_') return 0; return 1; }
/* flush: array of chip port numbers or {port,fid} */
static sv *fdb_apply(sv *desired, int verify, sv *flush)
{
	flush = orarr(flush);
	sv *st = orobj(load(FDBSYNC));
	sv *owned = orarr(sv_get(st, "entries"));
	int dyn = 0;
	for (int i = 0; i < sv_len(owned); i++) if (!val_is(sv_get(sv_at(owned, i), "reason"), "bridge-local")) dyn = 1;
	int due = dyn && now() - sv_n(sv_get(st, "checked"), 0) >= FDB_CHECK;
	if (!verify && sv_len(flush) == 0 && !strcmp(svc_entry_keys(desired), svc_entry_keys(owned)) && !due) return NULL;
	char *fids = fid_list(desired, owned);
	sv *cmds = sv_arr();
	for (int i = 0; i < sv_len(flush); i++) {
		sv *p = sv_at(flush, i);
		if (istable(p)) sv_push(cmds, sv_strf("flush %s %s", NT(sv_get(p, "port")), NT(sv_get(p, "fid"))));
		else sv_push(cmds, sv_strf("flush %s", NT(p)));
	}
	if (!fids) {
		if (sv_len(cmds) > 0) info(ar_printf("batch %s", join(cmds, " / ")));
		rm(FDBSYNC);
		if (sv_len(cmds) > 0) { sv *r = sv_obj(); sv_set(r, "added", sv_num(0)); sv_set(r, "removed", sv_num(0)); sv_set(r, "moved", sv_num(0)); sv_set(r, "flushed", sv_num(sv_len(cmds))); return r; }
		return NULL;
	}
	sv *add, *del, *moved;
	sv *blind = (!verify && !due) ? svc_pin_additions(desired, owned) : NULL;
	if (blind) { add = blind; del = sv_arr(); moved = sv_arr(); }
	else svc_pin_plan(desired, swi_atu(info(ar_printf("atu %s", fids))), owned, &add, &del, &moved);
	{ sv *o = sv_obj(); sv_set(o, "entries", svc_entries_union(owned, add)); sv_set(o, "checked", sv_copy(sv_get(st, "checked"))); save(FDBSYNC, o); }
	sv *user = sv_obj();
	{ sv *s = load(STATIC); sv *e = orarr(s ? sv_get(s, "entries") : NULL); for (int i = 0; i < sv_len(e); i++) sv_set(user, vm(sv_at(e, i)), sv_bool(1)); }
	for (int i = 0; i < sv_len(del); i++) { sv *m = sv_at(del, i); if (!sv_has(user, vm(m))) sv_push(cmds, sv_strf("mac del %s %s", NT(sv_get(m, "vid")), sv_gets(m, "mac"))); }
	for (int i = 0; i < sv_len(add); i++) { sv *m = sv_at(add, i); sv_push(cmds, sv_strf("mac add %s %s 1%s", NT(sv_get(m, "vid")), sv_gets(m, "mac"), val_is(sv_get(m, "reason"), "bridge-local") ? "" : " 7")); }
	int readback = sv_len(add) > 0 || verify;
	if (readback) sv_push(cmds, sv_strf("atu %s", fids));
	char *out = sv_len(cmds) > 0 ? info(ar_printf("batch %s", join(cmds, " / "))) : "";
	sv *gone = sv_obj();
	for (int i = 0; i < sv_len(moved); i++) {
		sv *m = sv_at(moved, i);
		sv_set(gone, vm(m), sv_bool(1));
		const char *rs = tostr(sv_get(m, "reason"));
		if (sv_isnil(sv_get(m, "reason"))) rs = "";
		if (!strncmp(rs, "behind-", 7) && rs[7] && m_devname(rs + 7)) pcommand(ar_printf("bridge fdb del %s dev %s master 2>/dev/null || true", sv_gets(m, "mac"), rs + 7), NULL);
		LOGF("fdb sync: %s relearned on an ASIC port, unpinned (was %s)", sv_gets(m, "mac"), tostr(sv_get(m, "reason")));
	}
	/* After an ATU read every kept pin is checked. A batch that only adds checks what it loaded: an owned
	 * pin the chip relearned on an ASIC port is removed by this batch's flush or a concurrent STP cut,
	 * and the next full check re-pins it. */
	if (readback) {
		sv *chk = add, *again, *d2, *m2;
		if (!blind) { chk = sv_arr(); for (int i = 0; i < sv_len(desired); i++) if (!sv_has(gone, vm(sv_at(desired, i)))) sv_push(chk, sv_at(desired, i)); }
		svc_pin_plan(chk, swi_atu(out), chk, &again, &d2, &m2);
		if (sv_len(again) > 0) swd_fail("fdb sync readback mismatch (%d entries): %s", sv_len(again), pin_keys(again));
	}
	sv *keep = sv_arr();
	for (int i = 0; i < sv_len(desired); i++) {
		sv *m = sv_at(desired, i);
		if (sv_has(gone, vm(m))) continue;
		sv *k = sv_obj();
		sv_set(k, "vid", sv_copy(sv_get(m, "vid"))); sv_set(k, "mac", sv_copy(sv_get(m, "mac"))); sv_set(k, "port", sv_str("cpu")); sv_set(k, "reason", sv_copy(sv_get(m, "reason")));
		sv_push(keep, k);
	}
	sv *checked = !blind ? sv_num(now()) : sv_copy(sv_get(st, "checked"));
	if (sv_len(keep) == 0) rm(FDBSYNC);
	else { sv *o = sv_obj(); sv_set(o, "entries", keep); sv_set(o, "at", sv_num(now())); sv_set(o, "checked", checked); save(FDBSYNC, o); }
	if (sv_len(add) + sv_len(del) + sv_len(moved) + sv_len(flush) > 0) {
		sv *r = sv_obj();
		sv_set(r, "added", sv_num(sv_len(add))); sv_set(r, "removed", sv_num(sv_len(del))); sv_set(r, "moved", sv_num(sv_len(moved))); sv_set(r, "flushed", sv_num(sv_len(flush)));
		return r;
	}
	return NULL;
}
static sv *carrier_tab(sv *groups)
{
	sv *t = sv_obj();
	for (int i = 0; i < sv_len(groups); i++) {
		sv *devs = sv_get(sv_at(groups, i), "devices");
		for (int k = 0; k < sv_len(devs); k++) {
			const char *f = svc_front_port(sv_s(sv_at(devs, k)));
			if (!f || !bd_asic(BD, f) || sv_has(t, f) || sv_get(t, ar_printf("~%s", f))) continue;
			const char *c = first_digit(readf(ar_printf("/sys/class/net/%s/carrier", f)));
			if (c) sv_set(t, f, sv_num(c[0] - '0')); else sv_set(t, ar_printf("~%s", f), sv_bool(1));
		}
	}
	return t;
}
static sv *fdb_converge(sv *groups, int verify)
{
	double dropped;
	sv *linuxfdb = NULL;
	sv *desired = fdb_desired(groups, &dropped, &linuxfdb);
	if (dropped > 0) LOGF("fdb sync: %s entries over the %d limit not pinned", NUMTXT(dropped), FDB_MAX);
	sv *prev = orobj(load(HWLINKS));
	sv *fports, *nw;
	svc_link_flush_plan(groups, carrier_tab(groups), sv_get(prev, "links"), &fports, &nw);
	sv *chipports = sv_arr();
	for (int i = 0; i < sv_len(fports); i++) sv_push(chipports, sv_num(bd_asic(BD, sv_s(sv_at(fports, i)))));
	sv *st = load(STPST);
	sv *tcf = sv_arr(), *tcnow = NULL;
	int stdirty = 0;
	if (st && sv_is(sv_get(st, "bridges"), SV_OBJ) && nextn(sv_get(st, "bridges"))) {
		sv *tg = groups;
		sv *ho = sv_get(st, "hwonly");
		if (istable(ho) && sv_len(ho) > 0) { tg = sv_arr(); for (int i = 0; i < sv_len(groups); i++) sv_push(tg, sv_at(groups, i)); for (int i = 0; i < sv_len(ho); i++) sv_push(tg, sv_at(ho, i)); }
		/* callback results: flag(br), chip_port(dev) */
		sv *flags = sv_obj(), *cps = sv_obj(), *brs = sv_get(st, "bridges");
		for (int i = 0; i < sv_len(tg); i++) {
			sv *g = sv_at(tg, i);
			const char *br = sv_gets(g, "bridge");
			if (br && sv_truthy(sv_get(brs, br)) && !sv_get(flags, br) && !sv_get(flags, ar_printf("~%s", br))) {
				const char *a = lead_digit(readf(ar_printf("/sys/class/net/%s/bridge/topology_change", br)));
				const char *b = lead_digit(readf(ar_printf("/sys/class/net/%s/bridge/topology_change_detected", br)));
				if (!a && !b) sv_set(flags, ar_printf("~%s", br), sv_bool(1));
				else sv_set(flags, br, sv_bool(streq(a, "1") || streq(b, "1")));
			}
			sv *devs = sv_get(g, "devices");
			for (int k = 0; k < sv_len(devs); k++) {
				const char *d = sv_s(sv_at(devs, k)), *f = svc_front_port(d);
				if (d && f && bd_asic(BD, f)) sv_set(cps, d, sv_num(bd_asic(BD, f)));
			}
		}
		stp_tc_flush_plan(tg, brs, flags, cps, sv_get(st, "tc"), &tcf, &tcnow);
		for (int i = 0; i < sv_len(tcf); i++) sv_push(chipports, sv_at(tcf, i));
		/* user-space STP (ustp/RSTP): topology changes do not reach sysfs; follow the port flush events
		 * recorded by the fdbdel log */
		if (istable(sv_get(st, "umode")) && nextn(sv_get(st, "umode"))) {
			sv *dels = sv_obj();
			const char *tmp = STATE "/fdbdel.taking";
			if (IO->rename(IO, STATE "/fdbdel", tmp)) {
				const char *txt = readf(tmp);
				if (!txt) txt = "";
				for (const char *p = txt; *p; ) {
					const char *e = strchr(p, '\n');
					size_t l = e ? (size_t)(e - p) : strlen(p);
					if (l) { char *k = ar_strndup(p, l); sv_set(dels, k, sv_num(sv_n(sv_get(dels, k), 0) + 1)); }
					p += l + (e ? 1 : 0);
				}
				rm(tmp);
			}
			sv *n = sv_obj();
			int nbk; const char **bks = sv_sorted_keys(linuxfdb, &nbk);
			for (int bi = 0; bi < nbk; bi++) {
				sv *list = sv_get(linuxfdb, bks[bi]);
				for (int li = 0; li < sv_len(list); li++) {
					sv *e = sv_at(list, li);
					sv *p1 = sv_at(sv_get(e, "ports"), 0);
					if (val_is(sv_get(e, "type"), "dynamic") && p1 && sv_is(p1, SV_STR)) sv_set(n, sv_s(p1), sv_num(sv_n(sv_get(n, sv_s(p1)), 0) + 1));
				}
			}
			sv *uf = stp_user_flush_plan(tg, sv_get(st, "umode"), dels, orobj(sv_get(st, "fdbn")), cps);
			for (int i = 0; i < sv_len(uf); i++) { sv_push(chipports, sv_at(uf, i)); sv_push(tcf, sv_at(uf, i)); }
			if (strcmp(sv_canon(n), sv_canon(orobj(sv_get(st, "fdbn"))))) { sv_set(st, "fdbn", n); stdirty = 1; }
		}
	}
	/* without a user-space STP bridge nobody consumes the delete records: drop them so the file does
	 * not grow to its limit */
	if (!(st && istable(sv_get(st, "umode")) && nextn(sv_get(st, "umode")))) rm(STATE "/fdbdel");
	sv *r = fdb_apply(desired, verify, chipports);
	if (sv_len(fports) > 0) LOGF("fdb sync: link down, ATU fast-aged on %s", join(fports, " "));
	if (sv_len(tcf) > 0) {
		sv *t = sv_arr();
		for (int i = 0; i < sv_len(tcf); i++) sv_push(t, sv_strf("%s/%s", NT(sv_get(sv_at(tcf, i), "port")), NT(sv_get(sv_at(tcf, i), "fid"))));
		LOGF("stp: topology change, ATU fast-aged on chip port/FID %s", join(t, " "));
	}
	if (tcnow) {
		sv *old = orobj(sv_get(st, "tc"));
		if (strcmp(sv_canon(tcnow), sv_canon(old))) { sv_set(st, "tc", tcnow); stdirty = 1; }
	}
	if (stdirty) save(STPST, st);
	if (nextn(nw)) { sv *o = sv_obj(); sv_set(o, "links", nw); save(HWLINKS, o); } else rm(HWLINKS);
	if (r) sv_set(r, "dropped", sv_num(dropped));
	return r;
}

static char *lag_npu(const char *args) { return npu_tool("lag", args); }
static sv *lag_state(char **raw_out)
{
	char *raw = lag_npu("get");
	sv *s = lag_parse_state(raw);
	CHECKF(s, "LAG state unreadable");
	if (raw_out) *raw_out = raw;
	return s;
}
static void lag_watch_stop(void)
{
	char *out = lag_npu("watch-stop");
	if (!strstr(out, "STOPPED")) swd_fail("LAG watcher did not stop: %s", out);
}
static const char *lag_withdraw(void)
{
	char *base = readf(LAG_BASE);
	if (!base && !load(LAGST)) return NULL;
	lag_watch_stop();
	if (base) {
		char *out = lag_npu(ar_printf("restore %s", put_npu(base, "l2-lagbase")));
		if (!strstr(out, "RESTORED")) swd_fail("LAG restore: %s", out);
		sv *st = lag_state(NULL);
		sv *want = lag_parse_state(base);
		CHECKF(want, "assertion failed!");
		for (int p = 1; p <= 10; p++)
			if (!sv_equal(sv_get(sv_geti(sv_get(st, "ports"), p), "ctl1"), sv_get(sv_geti(sv_get(want, "ports"), p), "ctl1"))) swd_fail("LAG restore readback mismatch on port %d", p);
		rm(LAG_BASE);
	}
	rm(LAGST);
	return "withdrawn";
}
static const char *lag_apply(sv *lag, const char *id, sv **cur_out, sv **active_out)
{
	sv *hw = istable(lag) && istable(sv_get(lag, "hw")) ? sv_get(lag, "hw") : sv_arr();
	*cur_out = NULL; *active_out = NULL;
	if (sv_len(hw) == 0) return lag_withdraw();
	if (!readf(LAG_BASE)) { char *raw; lag_state(&raw); writef(LAG_BASE, raw); }
	sv *st = orobj(load(LAGST));
	sv *cur = lag_state(NULL);
	int okm; const char *why;
	int okc = lag_verify(hw, cur, &okm, &why);
	const char *wst = lag_npu("watch-status");
	const char *watching = NULL;
	for (const char *p = strstr(wst, "WATCH "); p; p = strstr(p + 1, "WATCH ")) {
		size_t k = 0; while (isdigit((unsigned char)p[6 + k])) k++;
		if (!k || p[6 + k] != ' ') continue;
		const char *q = p + 7 + k; size_t m = 0; while (q[m] && !lspace((unsigned char)q[m])) m++;
		if (m) { watching = ar_strndup(q, m); break; }
	}
	const char *reason = NULL;
	if (!sv_equal(sv_get(st, "plan"), sv_get(lag, "plan")) || (!sv_get(st, "plan")) != (!sv_get(lag, "plan"))) reason = "lag-changed";
	else if (!streq(sv_gets(st, "npu"), id)) reason = "npu-restarted";
	else if (!okc) reason = ar_printf("lag-drift: %s", why ? why : "nil");
	else if (!(watching ? streq(watching, sv_gets(st, "path")) : !sv_gets(st, "path"))) reason = "lag-watcher-missing";
	else if (!okm) LOGF("LAG masks lag behind links (%s); watcher repairs", why ? why : "nil");
	if (reason) {
		lag_watch_stop();
		const char *path = put_npu(sv_gets(lag, "plan"), "l2-lagplan");
		char *out = lag_npu(ar_printf("apply %s", path));
		if (!strstr(out, "APPLIED")) swd_fail("LAG apply: %s", out);
		cur = lag_state(NULL);
		int m2; const char *w2;
		int c2 = lag_verify(hw, cur, &m2, &w2);
		if (!c2 || !m2) swd_fail("LAG readback mismatch after apply: %s", w2 ? w2 : "nil");
		char *started = lag_npu(ar_printf("watch-start %s", path));
		if (!strstr(started, "STARTED")) swd_fail("LAG watcher did not start: %s", started);
		sv *o = sv_obj();
		sv_set(o, "plan", sv_copy(sv_get(lag, "plan"))); sv_set(o, "npu", sv_str(id)); sv_set(o, "path", sv_str(path)); sv_set(o, "at", sv_num(now())); sv_set(o, "reason", sv_str(reason));
		save(LAGST, o);
	}
	*cur_out = cur;
	*active_out = lag_active(hw, cur);
	return reason;
}

/* own: bridges that are their own querier -> {ifindex, v6} (mc_prune) */
static void mc_mdb(sv *domains, sv **mdb_out, sv **q_out, sv **own_out, int *ok)
{
	*mdb_out = sv_obj(); *q_out = sv_obj(); *own_out = sv_obj(); *ok = 0;
	if (sv_len(domains) == 0) return;
	char *raw = command("/usr/sbin/bridge -j -d mdb show");
	int ns = 0; for (const char *p = raw; *p; p++) if (!lspace((unsigned char)*p)) { ns = 1; break; }
	sv *m = ns ? mc_mdb_parse(jparse(raw)) : NULL;
	*mdb_out = m ? m : sv_obj();
	*ok = m != NULL;
	const char *inet6 = NULL;
	for (int i = 0; i < sv_len(domains); i++) {
		const char *br = sv_gets(sv_at(domains, i), "bridge");
		const char *s = readf(ar_printf("/sys/class/net/%s/bridge/multicast_querier", br));
		const char *p = s ? s : ""; while (lspace((unsigned char)*p)) p++;
		sv_set(*q_out, br, sv_bool(*p == '1'));
		const char *ix = *p == '1' && !sv_has(*own_out, br) ? readf(ar_printf("/sys/class/net/%s/ifindex", br)) : NULL;
		if (ix && atoi(ix) > 0) {
			if (!inet6) inet6 = readf("/proc/net/if_inet6") ?: "";
			sv *o = sv_obj();
			sv_set(o, "ifindex", sv_num(atoi(ix))); sv_set(o, "v6", sv_bool(mc_inet6_usable(inet6, br)));
			sv_set(*own_out, br, o);
		}
	}
}
static const char *mc_regs(sv *bits, int verify)
{
	int want = nextn(bits);
	char *base_txt = readf(MCPORT_BASE);
	if (!want && !base_txt) return NULL;
	sv *cache = load(MCREG);
	sv *cur = (!verify && cache && sv_truthy(sv_get(cache, "values"))) ? sv_get(cache, "values") : mc_mcport_parse(info("mcport get"));
	if (!cur) swd_fail("mcport state unreadable");
	if (!base_txt) { base_txt = join(cur, ","); writef(MCPORT_BASE, base_txt); }
	sv *base = nums_of(base_txt);
	sv *nw = mc_mcport_target(cur, base, bits);
	int changed = 0;
	for (int q = 1; q <= 10; q++) if (!sv_equal(sv_geti(nw, q), sv_geti(cur, q)) || (!sv_geti(nw, q)) != (!sv_geti(cur, q))) changed = 1;
	if (changed) {
		info(ar_printf("mcport set %s", join(nw, " ")));
		sv *after = mc_mcport_parse(info("mcport get"));
		for (int q = 1; q <= 10; q++) if (!after || !sv_equal(sv_geti(after, q), sv_geti(nw, q))) swd_fail("mcport readback mismatch");
		sv *a2 = load(APPLIED);
		if (a2) { const char *e = sv_gets(a2, "expected"); if (e) sv_set(a2, "expected", sv_str(mc_expected_patch(e, nw))); save(APPLIED, a2); }
	}
	if (want) { sv *o = sv_obj(); sv_set(o, "values", nw); save(MCREG, o); } else { rm(MCREG); rm(MCPORT_BASE); }
	return changed ? join(nw, ",") : NULL;
}
static sv *mc_atu(sv *desired, int verify)
{
	sv *m = load(MCATU);
	sv *owned = orarr(m ? sv_get(m, "entries") : NULL);
	if (!verify && !strcmp(mc_keys(desired), mc_keys(owned))) return NULL;
	char *fids = fid_list(desired, owned);
	if (!fids) { rm(MCATU); return NULL; }
	sv *add, *del;
	mc_atu_plan(desired, swi_atu(info(ar_printf("atu %s", fids))), owned, &add, &del);
	{ sv *ls = sv_arr(); sv_push(ls, owned); sv_push(ls, add); double d; sv *o = sv_obj(); sv_set(o, "entries", mc_merge(ls, 0, 0, &d)); save(MCATU, o); }
	for (int i = 0; i < sv_len(del); i++) { sv *e = sv_at(del, i); info(ar_printf("mac del %s %s", NT(sv_get(e, "vid")), sv_gets(e, "mac"))); }
	for (int i = 0; i < sv_len(add); i++) { sv *e = sv_at(add, i); info(ar_printf("mac mcadd %s %s %s", NT(sv_get(e, "vid")), sv_gets(e, "mac"), NT(sv_get(e, "mask")))); }
	if (sv_len(add) > 0 || verify) {
		sv *again, *d2;
		mc_atu_plan(desired, swi_atu(info(ar_printf("atu %s", fids))), sv_arr(), &again, &d2);
		if (sv_len(again) > 0) swd_fail("multicast ATU readback mismatch (%d entries)", sv_len(again));
	}
	if (sv_len(desired) == 0) rm(MCATU);
	else { sv *o = sv_obj(); sv_set(o, "entries", desired); sv_set(o, "at", sv_num(now())); save(MCATU, o); }
	if (sv_len(add) + sv_len(del) > 0) { sv *r = sv_obj(); sv_set(r, "added", sv_num(sv_len(add))); sv_set(r, "removed", sv_num(sv_len(del))); return r; }
	return NULL;
}
static sv *mc_converge(int verify)
{
	sv *plan = load(MCPLAN);
	if (!plan && !load(MCATU) && !readf(MCPORT_BASE)) return NULL;
	plan = orobj(plan);
	sv *regs = orobj(sv_get(plan, "regs"));
	sv *st = NULL;
	int daemon_ok = 1;
	const char *daemon = sv_gets(plan, "daemon");
	if (sv_truthy(sv_get(plan, "daemon"))) {
		st = mcast_parse_state(readf(MCSTATE));
		daemon_ok = st && streq(sv_gets(st, "config"), mcast_hash(daemon)) && fabs(now() - sv_n(sv_get(st, "at"), 0)) <= MC_STALE;
		if (!daemon_ok) {
			sv *r2 = sv_obj();
			int n; const char **k = sv_sorted_keys(regs, &n);
			for (int i = 0; i < n; i++) { sv *x = sv_obj(); sv_set(x, "port", sv_copy(sv_get(sv_get(regs, k[i]), "port"))); sv_set(x, "snoop", sv_bool(0)); sv_set(x, "flood", sv_bool(1)); sv_set(r2, k[i], x); }
			regs = r2;
		}
	}
	sv *mdb, *q, *own;
	int mdb_ok;
	mc_mdb(orarr(sv_get(plan, "mdb")), &mdb, &q, &own, &mdb_ok);
	sv *mentries, *notes;
	mc_mdb_entries(orarr(sv_get(plan, "mdb")), mdb, q, &mentries, &notes);
	sv *lists = sv_arr();
	sv_push(lists, mentries);
	if (sv_truthy(sv_get(plan, "daemon")) && daemon_ok) {
		sv_push(lists, mc_daemon_entries(st));
		sv *est = mc_established(st), *al = sv_arr(), *always = orarr(sv_get(plan, "always"));
		for (int i = 0; i < sv_len(always); i++) {
			sv *e = sv_at(always, i);
			const char *v = NT(sv_get(e, "vid"));
			if (sv_has(est, ar_printf("%s|4", v)) && sv_has(est, ar_printf("%s|6", v))) sv_push(al, e);
		}
		sv_push(lists, al);
	}
	sv_push(lists, stp_guard_entries(orarr(sv_get(plan, "stp_guard"))));
	sv_push(lists, orarr(sv_get(plan, "bpdu_block")));
	sv *ctrl = sv_get(plan, "ctrl");
	sv *cs = sv_truthy(ctrl) ? orarr(sv_get(ctrl, "static")) : sv_arr();
	sv *cap = (sv_truthy(ctrl) && sv_truthy(sv_get(plan, "daemon")) && daemon_ok) ? orarr(sv_get(ctrl, "capture")) : sv_arr();
	double dropped;
	sv *desired = mc_merge(lists, MC_MAX - sv_len(cs) - sv_len(cap), 1, &dropped);
	sv *pruned, *pst = mc_prune(orarr(sv_get(plan, "mdb")), mdb_ok ? mdb : NULL, own, load(MCPRUNE), now(), MC_MAX - sv_len(cs) - sv_len(cap) - sv_len(desired), &pruned);
	if (sv_nkeys(pst)) { if (!streq(readf(MCPRUNE), sv_json(pst, SVJ_SORTED))) save(MCPRUNE, pst); }
	else rm(MCPRUNE);
	if (sv_len(pruned) > 0) { sv *l = sv_arr(); sv_push(l, desired); sv_push(l, pruned); double d; desired = mc_merge(l, 0, 0, &d); }
	if (sv_len(cs) + sv_len(cap) > 0) { sv *l2 = sv_arr(); sv_push(l2, desired); sv_push(l2, cs); sv_push(l2, cap); double d2; desired = ctrl_override(mc_merge(l2, 0, 0, &d2), cap); }
	if (dropped > 0) LOGF("multicast: %s entries over the %d limit flood instead", NUMTXT(dropped), MC_MAX);
	sv *dst = daemon_ok ? st : NULL;
	const char *reg = mc_regs(mc_port_bits(regs, (daemon_ok && st) ? orarr(sv_get(st, "routers")) : sv_arr(), mc_established(dst)), verify);
	sv *atu = mc_atu(desired, verify);
	sv *ms = sv_obj();
	sv_set(ms, "at", sv_num(now()));
	if (sv_truthy(sv_get(plan, "daemon"))) sv_set(ms, "daemon", sv_str(daemon_ok ? "running" : "not-running-fail-safe"));
	sv_set(ms, "entries", sv_num(sv_len(desired))); sv_set(ms, "dropped", sv_num(dropped)); sv_set(ms, "notes", notes);
	if (st) { sv_set(ms, "queriers", sv_copy(sv_get(st, "queriers"))); sv_set(ms, "stats", sv_copy(sv_get(st, "stats"))); }
	if (reg) sv_set(ms, "regs", sv_str(reg));
	save(MCSTATUS, ms);
	if (reg || atu) {
		sv *r = sv_obj();
		if (reg) sv_set(r, "regs", sv_str(reg));
		sv_set(r, "added", sv_num(atu ? sv_n(sv_get(atu, "added"), 0) : 0)); sv_set(r, "removed", sv_num(atu ? sv_n(sv_get(atu, "removed"), 0) : 0));
		return r;
	}
	return NULL;
}
static sv *mc_reconcile(sv *plan, sv *vlans)
{
	if (!plan) plan = sv_obj();
	sv *hw = sv_obj();
	for (int i = 0; i < sv_len(vlans); i++) { sv *v = sv_at(vlans, i); if (val_is(sv_get(v, "path"), "asic-hardware+cpu")) sv_set(hw, NT(sv_get(v, "vid")), sv_bool(1)); }
	sv *mdb = sv_arr(), *pm = orarr(sv_get(plan, "mdb"));
	for (int i = 0; i < sv_len(pm); i++) if (sv_has(hw, NT(sv_get(sv_at(pm, i), "vid")))) sv_push(mdb, sv_at(pm, i));
	sv_set(plan, "mdb", mdb);
	int any = sv_truthy(sv_get(plan, "daemon")) || sv_len(mdb) > 0 || nextn(sv_get(plan, "regs")) || sv_len(sv_get(plan, "stp_guard")) > 0 || sv_len(sv_get(plan, "bpdu_block")) > 0 || (sv_get(plan, "ctrl") && !sv_isnil(sv_get(plan, "ctrl")));
	if (any) save(MCPLAN, plan); else rm(MCPLAN);
	const char *d = sv_gets(plan, "daemon");
	if (sv_truthy(sv_get(plan, "daemon"))) { char *c = readf(MCCONF); if (!streq(c, d)) writef(MCCONF, d); } else rm(MCCONF);
	return mc_converge(1);
}
/* keep_plan (mc-failsafe, switchd stop): the hardware domains keep forwarding, so the entries that do not
 * depend on the snooper stay: control-to-CPU, STP guard and BPDU block (a bpdu_filter port must not see
 * one BPDU until switchd is back). The snooped groups go, the chip floods them. */
static void mc_restore(int keep_plan)
{
	sv *keep = sv_obj();
	if (keep_plan) {
		sv *pl = orobj(load(MCPLAN)), *ls = sv_arr();
		sv_push(ls, sv_truthy(sv_get(pl, "ctrl")) ? orarr(sv_get(sv_get(pl, "ctrl"), "static")) : sv_arr());
		sv_push(ls, stp_guard_entries(orarr(sv_get(pl, "stp_guard"))));
		sv_push(ls, orarr(sv_get(pl, "bpdu_block")));
		for (int j = 0; j < sv_len(ls); j++) for (int i = 0; i < sv_len(sv_at(ls, j)); i++) sv_set(keep, vm(sv_at(sv_at(ls, j), i)), sv_bool(1));
	} else { rm(MCPLAN); rm(MCCONF); }
	sv *m = load(MCATU);
	sv *owned = orarr(m ? sv_get(m, "entries") : NULL), *left = sv_arr(), *cmds = sv_arr();
	for (int i = 0; i < sv_len(owned); i++) {
		sv *e = sv_at(owned, i);
		if (sv_has(keep, vm(e))) sv_push(left, e);
		else sv_push(cmds, sv_strf("mac del %s %s", NT(sv_get(e, "vid")), sv_gets(e, "mac")));
	}
	/* one batch: each channel transfer costs ~0.5 s and the stop path waits for it */
	if (sv_len(cmds) > 0) info(ar_printf("batch %s", join(cmds, " / ")));
	if (sv_len(left) > 0) { sv *o = sv_obj(); sv_set(o, "entries", left); sv_set(o, "at", sv_num(now())); save(MCATU, o); } else rm(MCATU);
	if (readf(MCPORT_BASE)) mc_regs(sv_obj(), 1);
	/* MCPRUNE stays: the next converge reinstalls the pruned entries if the bridge and its querier are unchanged */
	rm(MCREG); rm(MCSTATUS);
}

/* target: the guard slots that stay (idle keeps the ports of hardware-only VLANs left out of the chip);
 * ports: the port table of the plan that follows (idle), whose closed ports close before the guard narrows */
static void restore(sv *target, sv *ports)
{
	rm(CUTF);
	sv *applied = load(APPLIED);
	sv *merrs = sv_arr();
	TRY_ITEM(merrs, "lag", lag_withdraw());
	if (applied && readf(BASELINE)) {
		/* management_restore opens the ports this service closed; one the target guards is guarded first */
		sv *pre = sv_arr();
		TRY_ITEM(pre, "l2port", l2p_hwonly(svc_guard_union(applied_slots(applied), target), orobj(sv_get(applied, "guard_modes"))));
		merrs = management_restore();
		for (int i = 0; i < sv_len(pre); i++) sv_push(merrs, sv_at(pre, i));
		opa("restore-locked", NULL);
		sv *after = snapshot();
		const char *a = svc_normalize(sv_s(after), sv_arr()), *b = svc_normalize(readf(BASELINE), sv_arr());
		if (!(a ? (b && !strcmp(a, b)) : !b)) swd_fail("baseline restore readback mismatch");
	}
	hwdom_ops hops = { hw_read_cb, hw_write_cb, hw_brport_cb, NULL, NULL, NULL, NULL, NULL, 0, NULL };
	sv *hbad; const char *hwhy;
	if (!svc_hwdom_set(&hops, sv_arr(), &hbad, &hwhy)) sv_push(merrs, sv_strf("hwdom: %s %s", hwhy ? hwhy : "nil", join(orarr(hbad), ",")));
	else rm(HWDOM);
	if (load(FDBSYNC)) TRY_ITEM(merrs, "fdb", fdb_apply(sv_arr(), 1, NULL));
	rm(HWLINKS); rm(STPST); rm(LASTPLAN);
	if (load(MCATU) || readf(MCPORT_BASE) || load(MCPLAN)) TRY_ITEM(merrs, "multicast", mc_restore(0));
	if (qos_active()) TRY_ITEM(merrs, "qos", qos_restore());
	if (ports) TRY_ITEM(merrs, "admin", { sv *c = admin_close(ports); if (sv_len(c) > 0) LOGF("admin state (unassigned ports): %s", join(c, " ")); });
	TRY_ITEM(merrs, "l2port", { l2p_hwonly(target, sv_obj()); l2p_set("protected", "", 1); l2p_set("boot", "N", 0); });
	if (applied) rm(APPLIED);
	if (sv_len(merrs) > 0) swd_fail("restore incomplete (ASIC baseline restored): %s", join(merrs, "; "));
	sv *s = sv_obj(); sv_set(s, "phase", sv_str("disabled")); status(s);
}

static int sstr_cmp(const void *a, const void *b, void *ud) { (void)ud; return strcmp(*(const char *const *)a, *(const char *const *)b); }
static const char **sorted_names(sv *l, int *n)
{
	*n = sv_len(l);
	const char **k = ar_alloc(sizeof(char *) * (size_t)(*n + 1));
	for (int i = 0; i < *n; i++) k[i] = sv_s(sv_at(l, i));
	ptr_sort((void **)k, *n, sstr_cmp, NULL);
	return k;
}
static char *own_key(void)
{
	sv *it = IO->dir(IO, "/sys/class/net");
	if (!it) return "";
	int n; const char **names = sorted_names(it, &n);
	sv *t = sv_arr();
	for (int i = 0; i < n; i++) {
		sv *bi = IO->dir(IO, ar_printf("/sys/class/net/%s/brif", names[i]));
		if (bi) {
			int m; const char **mm = sorted_names(bi, &m);
			sbuf b = { 0 };
			sb_printf(&b, "%s=", names[i]);
			for (int k = 0; k < m; k++) sb_printf(&b, "%s%s", k ? "," : "", mm[k]);
			sv_push(t, sv_str(sb_done(&b)));
		} else {
			const char *base = bd_base(BD, names[i]);
			if (base && names[i][strlen(base)] == '.') sv_push(t, sv_str(names[i]));
		}
	}
	return join(t, ";");
}
static void own_save(sv *res, const char *key) { if (val_is(sv_get(res, "mode"), "auto")) writef(TOPO, key); else rm(TOPO); }

struct rc {
	sv *res, *eff, *hw, *applied, *isolated, *slots, *down, *exact, *pre_modes, *new_modes;
	const char *id, *reason, *orig_sha, *plan_sha, *post_err;
	int stage_applied;
	sv *fdb_change, *target;
	sv *closed;		/* ports closed before the guard narrowed, logged with the admin pass */
};
static struct rc *R;
static sv *force_of(sv *extra, const char *why)
{
	sv *f = sv_obj();
	sv *failed = sv_get(R->hw, "failed");
	if (sv_truthy(failed)) {
		sv *v = orarr(sv_get(failed, "vids"));
		const char *w = sv_gets(failed, "why");
		for (int i = 0; i < sv_len(v); i++) sv_set(f, NT(sv_at(v, i)), sv_str(w ? w : "hwdom-verify-failed"));
	}
	for (int i = 0; i < sv_len(extra); i++) { const char *k = NT(sv_at(extra, i)); if (!sv_get(f, k)) sv_set(f, k, sv_str(why)); }
	return f;
}
static sv *variant(sv *force)
{
	sv *cfg = sv_copy(sv_get(R->res, "config"));
	sv *f = sv_get(cfg, "force_cpu");
	if (!sv_truthy(f)) f = sv_obj();
	int n; const char **k = sv_sorted_keys(force, &n);
	for (int i = 0; i < n; i++) sv_set(f, k[i], sv_copy(sv_get(force, k[i])));
	sv_set(cfg, "force_cpu", f);
	l2plan *p = l2_compile(cfg, sv_get(R->res, "facts"));
	sv *o = sv_obj();
	sv_set(o, "plan", sv_str(p->text)); sv_set(o, "hwdom", p->hwdom);
	sv_set(o, "vlans", auto_annotate(l2_report(p), sv_get(R->res, "ownership")));
	sv_set(o, "isolated", p->isolated);
	return o;
}
static const char *sha_of(const char *text)
{
	char *o = opa("sha", A1(text));
	size_t k = 0; while (isxdigit((unsigned char)o[k])) k++;
	CHECKF(k, "assertion failed!");
	return ar_strndup(o, k);
}
/* The guard narrows to the target once the chip carries the plan (or needs no write). A port leaving for
 * unassigned closes first: up and unguarded, the frames x86 sends there reach its wire. */
static void guard_narrow(void)
{
	R->closed = admin_close(sv_get(R->res, "ports"));
	l2p_hwonly(R->slots, R->new_modes);
}
static sv *chip_cb(void *ud, const char *kind, sv *force, int hooks, void *hctx, char *err, int *rolled)
{
	(void)ud;
	sv *p = R->eff;
	if (!strcmp(kind, "stage") && sv_len(force) > 0) p = variant(force_of(force, "hwdom-transition-stage"));
	int final = p == R->eff;
	sv *pre = snapshot();
	char *txt = NULL; struct tm_ tm; int wrote = 0;
	swd_try t;
	int ok;
	SWD_TRY(t) { wrote = armed_apply(sv_gets(p, "plan"), hooks, hctx, sv_get(p, "hwdom"), final && streq(R->reason, "asic-drift"), &txt, &tm); SWD_END(t); ok = 1; }
	else { SWD_END(t); ok = 0; }
	if (ok && tm.aborted) { snprintf(err, HWDOM_ERR, "aborted before the chip write%s", tm.why ? ar_printf(": %s", tm.why) : ""); *rolled = 1; return NULL; }
	if (ok && wrote && !(tm.has_exit && tm.exit == 0)) R->post_err = ar_printf("policy transaction status %s after ASIC apply", tm.has_exit ? NUMTXT(tm.exit) : "nil");
	else if (!ok || !wrote) {
		if (ok) { size_t n = strlen(txt); snprintf(err, HWDOM_ERR, "ASIC apply: %s%s", tm.why ? ar_printf("%s: ", tm.why) : "", n > 600 ? txt + n - 600 : txt); }
		else snprintf(err, HWDOM_ERR, "%s", t.msg);
		int rb = 0;
		swd_try t2;
		SWD_TRY(t2) {
			const char *a = svc_normalize(sv_s(snapshot()), sv_arr()), *b = svc_normalize(sv_s(pre), sv_arr());
			/* an apply interrupted by STP cuts is restored with the cut ports kept cut */
			rb = a ? (b && (!strcmp(a, b) || (has(txt, "apply failed and restored") && svc_withdrawn_only(a, b)))) : !b;
			SWD_END(t2);
		} else { SWD_END(t2); rb = 0; }
		*rolled = rb;
		return NULL;
	}
	const char *expected = svc_normalize(sv_s(snapshot()), R->exact);
	for (int i = 0; i < sv_len(R->exact); i++) {
		const char *dev = sv_s(sv_at(R->exact, i));
		if (svc_port_state(expected, dev) != 3) R->post_err = ar_printf("isolated port %s is not forwarding after apply", dev);
	}
	if (final && !R->post_err) {
		sv *a = sv_obj();
		sv_set(a, "plan_sha", sv_str(R->plan_sha)); sv_set(a, "npu", sv_str(R->id)); sv_set(a, "expected", expected ? sv_str(expected) : NULL);
		sv_set(a, "isolated", R->isolated); sv_set(a, "vlans", sv_copy(sv_get(R->eff, "vlans"))); sv_set(a, "hwdom", R->target);
		sv_set(a, "at", sv_num(now())); sv_set(a, "reason", sv_str(R->reason));
		if (nextn(R->new_modes)) sv_set(a, "guard_modes", R->new_modes);
		if (!slots_are_isolated(R->slots, R->isolated)) sv_set(a, "hwonly", R->slots);
		save(APPLIED, a);
		/* narrow to the target set; the bpdu mode opens only now that the chip delivers BPDUs to the CPU */
		swd_try t3;
		SWD_TRY(t3) { guard_narrow(); SWD_END(t3); }
		else { SWD_END(t3); R->post_err = ar_printf("control-to-CPU guard after apply: %s", t3.msg); }
	} else R->stage_applied = 1;
	return sv_truthy(sv_get(p, "hwdom")) ? sv_get(p, "hwdom") : sv_arr();
}
static void save_chip_cb(void *ud, sv *g) { (void)ud; sv_set(R->hw, "chip", g); save(HWDOM, R->hw); }
static int fdb_cb(void *ud, sv *g, char *err) { (void)ud; (void)err; R->fdb_change = fdb_converge(g, 1); return 0; }
static void prefdb_cb(void *ud, sv *g)
{
	(void)ud;
	swd_try t;
	SWD_TRY(t) {
		sv *r = fdb_converge(g, 1);
		if (r) LOGF("fdb sync (before chip): +%s -%s", NT(sv_get(r, "added")), NT(sv_get(r, "removed")));
		SWD_END(t);
	} else SWD_END(t);
}
static sv *stp_dir(void *ud, const char *path)
{
	(void)ud;
	sv *l = IO->dir(IO, path);
	if (!l) return NULL;
	sv_sort(l, str_cmp, NULL);
	return l;
}
static const char *stp_read(void *ud, const char *path) { (void)ud; return readf(path); }

/* Configuration read by the storm/QoS/BPDU/mirror/age steps; a chip plan write leaves their registers alone. */
static const char *side_key(sv *res)
{
	sv *k = sv_obj();
	sv_set(k, "ports", sv_get(res, "ports")); sv_set(k, "qos", sv_get(res, "qos")); sv_set(k, "mirror", sv_get(res, "mirror"));
	sv_set(k, "age", sv_get(res, "age"));
	return sv_canon(k);
}
static void reconcile(void)
{
	struct rc rc_; memset(&rc_, 0, sizeof rc_); R = &rc_; R->closed = sv_arr();
	int ok = 0; sv *res = NULL; char *rerr = NULL;
	const char *topo = own_key();
	sv *prev_plan = load(LASTPLAN), *prev_st = load(STATUS);
	for (int try_ = 1; try_ <= 3; try_++) {
		swd_try t;
		SWD_TRY(t) {
			char *o = opa("plan", NULL);
			res = jparse(o);
			CHECKF(res && !sv_isnil(res), "assertion failed!");
			SWD_END(t); ok = 1;
		} else { SWD_END(t); ok = 0; rerr = ar_strdup(t.msg); }
		if (ok || !strstr(rerr, "changed during read")) break;
		IO->sleep(IO, 0.3);
	}
	sv *applied = load(APPLIED);
	R->applied = applied;
	const char *stp_failsafe = NULL;
	sysread sys = { stp_read, stp_dir, NULL };
	if (!ok) {
		sv *st = load(STPST), *lp = load(LASTPLAN);
		sv *w = st ? sv_get(st, "watch") : NULL;
		if (applied && st && lp && istable(w) && sv_len(w) > 0 && !streq(stp_live_key(w, &sys), sv_gets(st, "key"))) {
			stp_failsafe = rerr;
			LOGF("stp fail-safe: plan failed (%.200s) while Linux STP states changed; STP VLANs %s forced to cpu", stp_failsafe, join(stp_watch_vids(w), ","));
			sv_set(st, "key", sv_str(stp_live_key(w, &sys))); sv_set(st, "failsafe", sv_num(now())); save(STPST, st);
			res = lp; sv_set(res, "stp_force", stp_watch_vids(w));
		} else {
			if (applied) { swd_try t; SWD_TRY(t) { l2p_hwonly(applied_slots(applied), orobj(sv_get(applied, "guard_modes"))); SWD_END(t); } else SWD_END(t); }
			sv *s0 = load(STATUS);
			if (s0 && val_is(sv_get(s0, "mode"), "auto")) writef(TOPO, topo);
			sv *s = sv_obj();
			sv_set(s, "phase", sv_str("config-error")); sv_set(s, "error", sv_str(rerr)); sv_set(s, "kept_applied", sv_bool(applied != NULL));
			sv *s1 = load(STATUS);
			if (s1) sv_set(s, "mode", sv_copy(sv_get(s1, "mode")));
			status(s);
			return;
		}
	}
	R->res = res;
	l2p_reopen();
	/* A port property: follows the configuration alone, also while idle or disabled. Waiting for the chip
	 * transaction leaves the port open while netifd rebuilds its bridge and STP starts sending. */
	l2p_bpdu(svc_l2port_bpdu(orobj(sv_get(res, "ports"))));
	/* No NPU answer yet: the chip steps belong to the reconcile its first answer schedules. A port the
	 * plan leaves unassigned closes now. */
	if (IO->chip_wait) {
		if (sv_truthy(sv_get(res, "enabled"))) {
			sv *c = admin_close(sv_get(res, "ports"));
			if (sv_len(c) > 0) LOGF("admin state (unassigned ports): %s", join(c, " "));
		}
		return;
	}
	if (!sv_truthy(sv_get(res, "enabled"))) {
		if (applied || load(LASTPLAN) || load(HWDOM) || load(FDBSYNC) || load(LAGST) || readf(LAG_BASE) || load(MCATU) || readf(MCPORT_BASE) || qos_active()) restore(sv_obj(), NULL);
		else { swd_try t; SWD_TRY(t) { l2p_set("hwonly", "", 0); l2p_set("protected", "", 1); SWD_END(t); } else SWD_END(t); }
		boot_done();
		/* disabled: hand back the unassigned ports this service closed */
		{ swd_try t; SWD_TRY(t) { admin_apply(sv_obj()); SWD_END(t); } else SWD_END(t); }
		sv *s = sv_obj();
		sv_set(s, "phase", sv_str("disabled")); sv_set(s, "mode", sv_copy(sv_get(res, "mode"))); sv_set(s, "ownership", sv_copy(sv_get(res, "ownership")));
		status(s);
		rm(TOPO); rm(CUTF);
		return;
	}
	/* idle (auto, no ASIC port in use): vendor baseline, no plan; unassigned ports closed. topo.key reruns on change */
	if (sv_getb(res, "idle")) {
		sv *target = svc_guard_slots(orobj(sv_get(res, "config")));
		if (applied || load(LASTPLAN) || load(HWDOM) || load(FDBSYNC) || load(LAGST) || readf(LAG_BASE) || load(MCATU) || readf(MCPORT_BASE) || qos_active()) restore(target, sv_get(res, "ports"));
		else { swd_try t; SWD_TRY(t) { l2p_hwonly(target, sv_obj()); l2p_set("protected", "", 1); SWD_END(t); } else SWD_END(t); }
		boot_done();
		sv *admin = admin_apply(sv_get(res, "ports"));
		if (sv_len(admin) > 0) LOGF("admin state (unassigned ports): %s", join(admin, " "));
		sv *closed = sv_arr(), *ports = orobj(sv_get(res, "ports"));
		int n; const char **k = sv_sorted_keys(ports, &n);
		for (int i = 0; i < n; i++) { sv *en = sv_get(sv_get(ports, k[i]), "enabled"); if (sv_is(en, SV_BOOL) && !en->u.b) sv_push(closed, sv_str(k[i])); }
		own_save(res, topo); rm(CUTF);
		sv *s = sv_obj();
		sv_set(s, "phase", sv_str("idle")); sv_set(s, "mode", sv_copy(sv_get(res, "mode"))); sv_set(s, "ownership", sv_copy(sv_get(res, "ownership")));
		sv_set(s, "admin_down", closed); sv_set(s, "unassigned", sv_copy(sv_get(res, "unassigned")));
		/* the chip is idle but npu.ko l2fwd still switches between NPU ports of a bridge */
		sv_set(s, "port_paths", svc_port_paths(sv_arr(), l2fwd_map(NULL)));
		status(s);
		return;
	}
	if (!stp_failsafe) {
		sv *sp = sv_get(res, "stp");
		sv *w = istable(sp) && istable(sv_get(sp, "watch")) ? sv_get(sp, "watch") : sv_arr();
		if (sv_len(w) > 0) {
			sv *old = orobj(load(STPST));
			sv *brs = sv_obj(), *um = sv_obj();
			for (int i = 0; i < sv_len(w); i++) {
				const char *b = sv_gets(sv_at(w, i), "bridge");
				if (b) {
					sv_set(brs, b, sv_bool(1));
					sv *fb = sv_get(sv_get(sv_get(res, "facts"), "bridges"), b);
					if (fb && val_is(sv_get(fb, "stp_mode"), "user")) sv_set(um, b, sv_bool(1));
				}
			}
			sv *o = sv_obj();
			sv_set(o, "watch", w); sv_set(o, "key", sv_str(stp_facts_key(w, sv_get(res, "facts")))); sv_set(o, "bridges", brs); sv_set(o, "umode", um);
			sv_set(o, "tc", sv_copy(sv_get(old, "tc"))); sv_set(o, "fdbn", sv_copy(sv_get(old, "fdbn"))); sv_set(o, "at", sv_num(now())); sv_set(o, "hwonly", sv_copy(sv_get(sp, "hwonly")));
			save(STPST, o);
		} else rm(STPST);
		save(LASTPLAN, res);
	}
	{ sv *sp = sv_get(res, "stp"); cut_watch = istable(sp) && istable(sv_get(sp, "watch")) ? sv_get(sp, "watch") : sv_arr(); }
	plan_stp_key = sv_len(cut_watch) > 0 ? stp_facts_key(cut_watch, sv_get(res, "facts")) : NULL;
	sv *isolated = svc_list(sv_get(res, "isolated"));
	sv *down = sv_obj(), *down_list = sv_arr();
	{ sv *ports = orobj(sv_get(res, "ports")); int n; const char **k = sv_sorted_keys(ports, &n);
	  for (int i = 0; i < n; i++) { sv *en = sv_get(sv_get(ports, k[i]), "enabled"); if (sv_is(en, SV_BOOL) && !en->u.b) { sv_set(down, k[i], sv_bool(1)); sv_push(down_list, sv_str(k[i])); } } }
	sv *exact = svc_exact_ports(isolated, down_list);
	R->isolated = isolated; R->down = down; R->exact = exact;
	R->slots = svc_guard_slots(orobj(sv_get(res, "config")));
	const char *id = npu_identity();
	R->id = id;
	if (!readf(BASELINE)) writef(BASELINE, sv_s(snapshot()));
	sv *ctrl = sv_get(res, "ctrl");
	sv *new_modes = (istable(ctrl) && istable(sv_get(ctrl, "guard"))) ? sv_get(ctrl, "guard") : sv_obj();
	sv *old_modes = applied ? orobj(sv_get(applied, "guard_modes")) : sv_obj();
	/* until the chip plan is written: old and new ports together, a changed mode falls back to the stricter plain drop */
	sv *pre_modes = sv_obj();
	{ sv *ts[2] = { old_modes, new_modes };
	  for (int j = 0; j < 2; j++) { int n; const char **k = sv_sorted_keys(ts[j], &n);
	    for (int i = 0; i < n; i++) { sv *o = sv_get(old_modes, k[i]), *nm = sv_get(new_modes, k[i]);
	      int eq = (!o && !nm) || (o && nm && sv_equal(o, nm));
	      sv_set(pre_modes, k[i], eq ? (nm ? sv_copy(nm) : NULL) : sv_str("ctrl")); } } }
	R->pre_modes = pre_modes; R->new_modes = new_modes;
	l2p_hwonly(svc_guard_union(applied ? applied_slots(applied) : sv_arr(), R->slots), pre_modes);
	sv *repaired = ports_up(isolated, down);
	if (sv_len(repaired) > 0) LOGF("ports up: %s", join(repaired, " "));
	const char *orig_sha = sha_of(sv_gets(res, "plan"));
	R->orig_sha = orig_sha;
	hwdom_ops hwops = { hw_read_cb, hw_write_cb, hw_brport_cb, chip_cb, save_chip_cb, fdb_cb, prefdb_cb, NULL, 1, NULL };
	sv *hw = orobj(load(HWDOM));
	R->hw = hw;
	if (!sv_truthy(sv_get(hw, "chip"))) sv_set(hw, "chip", sv_arr());
	sv *failed = sv_get(hw, "failed");
	if (sv_truthy(failed) && (!streq(sv_gets(failed, "sha"), orig_sha) || now() - sv_n(sv_get(failed, "at"), 0) >= HW_BACKOFF)) sv_set(hw, "failed", NULL);
	if (sv_len(sv_get(hw, "chip")) > 0) {
		sv *bad; const char *why;
		if (!svc_hwdom_set(&hwops, sv_get(hw, "chip"), &bad, &why)) {
			LOGF("hwdom readback mismatch (%s): withdrawing VLAN %s", why ? why : "nil", join(bad, ","));
			sv *f = sv_obj();
			sv_set(f, "sha", sv_str(orig_sha)); sv_set(f, "vids", bad); sv_set(f, "at", sv_num(now()));
			sv_set(f, "why", sv_str(streq(why, "hwdom-module-missing") ? why : "hwdom-readback-mismatch"));
			sv_set(hw, "failed", f);
		}
	}
	save(HWDOM, hw);
	sv *eff = res;
	if ((sv_truthy(sv_get(hw, "failed")) || sv_truthy(sv_get(res, "stp_force"))) && sv_truthy(sv_get(res, "config"))) eff = variant(force_of(orarr(sv_get(res, "stp_force")), "stp-unsynced-failsafe"));
	R->eff = eff;
	sv *target = sv_truthy(sv_get(eff, "hwdom")) ? sv_get(eff, "hwdom") : sv_arr();
	R->target = target;
	const char *plan_sha = eff == res ? orig_sha : sha_of(sv_gets(eff, "plan"));
	R->plan_sha = plan_sha;
	const char *reason = NULL;
	if (!applied) reason = "first-apply";
	else if (!streq(sv_gets(applied, "plan_sha"), plan_sha)) reason = "configuration-changed";
	else if (!streq(sv_gets(applied, "npu"), id)) reason = "npu-restarted";
	else {
		const char *nw = svc_normalize(sv_s(snapshot()), exact);
		const char *ex = sv_gets(applied, "expected");
		if (!(nw ? streq(nw, ex) : !ex)) reason = "asic-drift";
	}
	if (!reason && strcmp(svc_hwdom_key(sv_get(hw, "chip")), svc_hwdom_key(target))) reason = "hwdom-changed";
	R->reason = reason;
	/* A chip plan or hwdom change (STP following, VLAN edits) with the other chip settings unchanged since a
	 * completed reconcile: their read-back finds nothing new; periodic and NPU-restart rounds still check them. */
	int side_same = (streq(reason, "configuration-changed") || streq(reason, "hwdom-changed")) && prev_plan && prev_st &&
	                val_is(sv_get(prev_st, "phase"), "active") && streq(side_key(prev_plan), side_key(res));
	sv *lagres = istable(sv_get(res, "lag")) ? sv_get(res, "lag") : sv_obj();
	sv *stp = sv_get(res, "stp");
	sv *want_guard = istable(stp) && istable(sv_get(stp, "guard")) ? sv_get(stp, "guard") : sv_arr();
	sv *old_mc = orobj(load(MCPLAN));
	sv *mcast = sv_get(res, "multicast");
	sv *want_ctrl = istable(mcast) ? sv_get(mcast, "ctrl") : NULL;
	if (want_ctrl && sv_isnil(want_ctrl)) want_ctrl = NULL;
	sv *old_ctrl = sv_truthy(sv_get(old_mc, "ctrl")) ? sv_get(old_mc, "ctrl") : NULL;
	int ctrl_new = want_ctrl && sv_len(sv_get(want_ctrl, "static")) > 0 && strcmp(mc_keys(sv_get(want_ctrl, "static")), mc_keys(old_ctrl ? sv_get(old_ctrl, "static") : NULL));
	/* a member joining a filtered VLAN must not see BPDUs between the chip plan and the ATU write */
	int bpdu_new = strcmp(mc_keys(orarr(istable(mcast) ? sv_get(mcast, "bpdu_block") : NULL)), mc_keys(orarr(sv_get(old_mc, "bpdu_block"))));
	if ((sv_len(want_guard) > 0 && strcmp(join(want_guard, ","), join(orarr(sv_get(old_mc, "stp_guard")), ","))) || ctrl_new || bpdu_new) {
		sv *early = sv_copy(orobj(mcast));
		sv_set(early, "stp_guard", sv_len(want_guard) > 0 ? sv_copy(want_guard) : sv_copy(sv_get(old_mc, "stp_guard")));
		if (want_ctrl || old_ctrl) {
			sv *ec = sv_obj();
			sv_set(ec, "static", ctrl_union(old_ctrl ? sv_get(old_ctrl, "static") : NULL, want_ctrl ? sv_get(want_ctrl, "static") : NULL));
			sv_set(ec, "capture", old_ctrl && sv_truthy(sv_get(old_ctrl, "capture")) ? sv_copy(sv_get(old_ctrl, "capture")) : sv_arr());
			sv_set(early, "ctrl", ec);
		}
		mc_reconcile(early, applied ? orarr(sv_get(applied, "vlans")) : sv_arr());
		if (sv_len(want_guard) > 0) LOGF("stp: BPDU-to-CPU ATU guard for VLAN %s", join(want_guard, ","));
		if (ctrl_new) lg("control-to-CPU: ATU entries installed before the chip plan");
	}
	if (reason) {
		sv *lst = load(LAGST);
		if (lst && !sv_equal(sv_get(lst, "plan"), sv_get(lagres, "plan"))) { if (lag_withdraw()) lg("LAG trunks withdrawn before chip apply"); }
		LOGF("applying ASIC plan: %s", reason);
		sv *r = svc_hwdom_txn(&hwops, sv_get(hw, "chip"), target, 1);
		if (R->post_err) swd_fail("%s", R->post_err);
		if (!sv_getb(r, "ok")) {
			sv *bad = sv_get(r, "bad");
			if (bad) { sv *f = sv_obj(); sv_set(f, "sha", sv_str(orig_sha)); sv_set(f, "vids", bad); sv_set(f, "at", sv_num(now())); sv_set(f, "why", sv_copy(sv_get(r, "error"))); sv_set(hw, "failed", f); save(HWDOM, hw); }
			swd_fail("asic-hardware+cpu transaction: %s%s%s", tostr(sv_get(r, "error")), bad ? ar_printf(" VLAN %s", join(bad, ",")) : "", R->stage_applied ? " (staged plan active)" : "");
		}
		sv *tr = sv_get(r, "transition");
		if (sv_len(sv_get(tr, "added")) + sv_len(sv_get(tr, "removed")) > 0)
			LOGF("hwdom: +%s -%s members=%s", join(sv_get(tr, "added"), ","), join(sv_get(tr, "removed"), ","), svc_hwdom_members(target));
	} else {
		R->fdb_change = fdb_converge(target, 1);
		if (applied && strcmp(sv_canon(orobj(sv_get(applied, "vlans"))), sv_canon(orobj(sv_get(eff, "vlans"))))) { sv_set(applied, "vlans", sv_copy(sv_get(eff, "vlans"))); save(APPLIED, applied); }
		/* a hardware-only VLAN with one port changes the guard without a chip write */
		sv *h = slots_are_isolated(R->slots, R->isolated) ? NULL : R->slots;
		if (!sv_equal(sv_get(applied, "hwonly"), h)) { sv_set(applied, "hwonly", h); save(APPLIED, applied); guard_narrow(); }
	}
	sv *fc = R->fdb_change;
	if (fc) LOGF("fdb sync: +%s -%s%s", NT(sv_get(fc, "added")), NT(sv_get(fc, "removed")), sv_n(sv_get(fc, "moved"), 0) > 0 ? ar_printf(" moved %s", NT(sv_get(fc, "moved"))) : "");
	sv *lag_cur, *lag_active_;
	const char *lag_reason = lag_apply(lagres, id, &lag_cur, &lag_active_);
	if (lag_reason) LOGF("LAG: %s", lag_reason);
	const char *prot = protect_apply(istable(sv_get(res, "protected")) ? sv_get(res, "protected") : sv_arr());
	if (prot) LOGF("protected ports: %s", prot);
	int qregs = 0;
	sv *qosr = NULL;
	const char *mirror = NULL;
	if (!side_same) {
		sv *storm = storm_apply(sv_get(res, "ports"));
		if (sv_len(storm) > 0) LOGF("storm control: %s", join(storm, " "));
		qosr = qos_apply(sv_get(res, "qos"), &qregs);
		if (qosr && sv_len(sv_get(qosr, "changed")) > 0) LOGF("qos: %s", join(sv_get(qosr, "changed"), " "));
		const char *bpdu = bpdu_apply(sv_get(res, "ports"));
		if (bpdu) LOGF("bpdu filter: %s", bpdu);
		mirror = mirror_apply(sv_get(res, "mirror"));
		if (mirror) LOGF("mirror: %s", mirror);
	}
	sv *mcplan = istable(mcast) ? mcast : sv_obj();
	if (!istable(mcast)) sv_set(res, "multicast", NULL);
	sv_set(mcplan, "stp_guard", sv_len(want_guard) > 0 ? want_guard : NULL);
	sv *mc = mc_reconcile(mcplan, orarr(sv_get(eff, "vlans")));
	if (mc) LOGF("multicast: regs=%s +%s -%s", tostr(sv_get(mc, "regs")), NT(sv_get(mc, "added")), NT(sv_get(mc, "removed")));
	sv *admin = admin_apply(sv_get(res, "ports"));
	for (int i = 0; i < sv_len(admin); i++) sv_push(R->closed, sv_at(admin, i));
	admin = R->closed;
	sv *stat = static_apply(istable(sv_get(res, "static_macs")) ? sv_get(res, "static_macs") : sv_arr());
	sv *age_actual = NULL, *age = NULL;
	if (!side_same) age = age_apply(sv_get(res, "age"), &age_actual);
	if (sv_len(admin) > 0) LOGF("admin state: %s", join(admin, " "));
	if (age) LOGF("ATU age units set to %s", NT(age));
	if (sv_len(admin) > 0 || mirror || (qosr && qregs)) {
		sv *a2 = load(APPLIED);
		if (a2) { const char *e = svc_normalize(sv_s(snapshot()), exact); sv_set(a2, "expected", e ? sv_str(e) : NULL); save(APPLIED, a2); }
	}
	sv *a = load(APPLIED);
	sv *vl = a ? sv_get(a, "vlans") : NULL;
	sv *fs_ = orobj(load(FDBSYNC));
	sv *bn = bridges_now(), *brs = sv_arr(), *l2fwd = l2fwd_map(bn);
	{ int n; const char **k = sv_sorted_keys(bn, &n); for (int i = 0; i < n; i++) sv_push(brs, sv_str(k[i])); }
	sv *live = stp_live(&sys, brs);
	sv *stst = orobj(load(STPST));
	sv *stp_status = sv_obj();
	sv_set(stp_status, "bridges", sv_copy(sv_get(live, "bridges"))); sv_set(stp_status, "watched", stp_watch_vids(orarr(sv_get(stst, "watch"))));
	sv_set(stp_status, "guard", sv_copy(want_guard));
	if (stp_failsafe) sv_set(stp_status, "failsafe", sv_str(stp_failsafe));
	sv_set(stp_status, "min_forward_delay", sv_num(STP_MIN_FORWARD_DELAY)); sv_set(stp_status, "trap_to_cpu", sv_bool(STP_CAPS_trap_to_cpu));
	if (sv_len(want_guard) > 0) sv_set(stp_status, "guard_delivery", sv_str("forward-to-cpu"));
	sv *npu = sv_arr();
	for (int i = 0; i < BD->nnpu; i++) sv_push(npu, sv_str(BD->npu_list[i]));
	sv *paths = stp_annotate(lag_annotate(svc_port_paths(orarr(vl), l2fwd), orarr(sv_get(lagres, "report"))), orarr(vl), live, sv_get(res, "ports"), npu);
	own_save(res, topo);
	cut_save(sv_gets(R->eff, "plan"));
	boot_done();
	sv *s = sv_obj();
	sv_set(s, "phase", sv_str("active")); sv_set(s, "mode", sv_copy(sv_get(res, "mode"))); sv_set(s, "ownership", sv_copy(sv_get(res, "ownership")));
	if (reason) sv_set(s, "reason", sv_str(reason));
	if (side_same) sv_set(s, "age_seconds", sv_copy(sv_get(prev_st, "age_seconds")));
	else {
		CHECKF(age_actual, "attempt to perform arithmetic on local 'age_actual' (a nil value)");
		sv_set(s, "age_seconds", sv_num(sv_n(age_actual, 0) * 3.75));
	}
	sv_set(s, "isolated", isolated); sv_set(s, "admin_down", down_list); sv_set(s, "static", stat); sv_set(s, "vlans", sv_copy(vl));
	sv_set(s, "port_paths", paths); sv_set(s, "stp", stp_status); sv_set(s, "npu", sv_str(id)); sv_set(s, "repaired", repaired);
	sv_set(s, "protected", istable(sv_get(res, "protected")) ? sv_copy(sv_get(res, "protected")) : sv_arr());
	if (prot) sv_set(s, "protect_change", sv_str(prot));
	{ sv *so = load(STORM); sv_set(s, "storm", so ? sv_copy(sv_get(so, "owned")) : sv_obj()); }
	sv_set(s, "mirror", sv_copy(sv_get(res, "mirror")));
	if (qosr) sv_set(s, "qos", sv_get(qosr, "status"));
	else if (side_same) sv_set(s, "qos", sv_copy(sv_get(prev_st, "qos")));
	{
		sv *h = sv_obj();
		sv_set(h, "groups", sv_copy(sv_get(hw, "chip")));
		const char *m1 = hw_read();
		if (m1) sv_set(h, "members", sv_str(m1));
		sv_set(h, "module", sv_bool(hw_read() != NULL));
		sv_set(h, "stats", hw_stats()); sv_set(h, "failed", sv_copy(sv_get(hw, "failed")));
		sv_set(s, "hwdom", h);
	}
	{ sv *f = sv_obj(); sv_set(f, "entries", sv_num(sv_len(sv_get(fs_, "entries")))); sv_set(f, "at", sv_copy(sv_get(fs_, "at"))); sv_set(s, "fdb_sync", f); }
	{ sv *m = sv_obj(); if (istable(sv_get(res, "multicast"))) sv_set(m, "plan", sv_copy(sv_get(sv_get(res, "multicast"), "vlans"))); sv_set(m, "sync", load(MCSTATUS)); sv_set(s, "multicast", m); }
	if (istable(ctrl)) {
		sv *c = sv_obj();
		sv_set(c, "vlans", sv_copy(sv_get(ctrl, "vlans"))); sv_set(c, "cpu_flood_off", sv_copy(sv_get(ctrl, "cpuflood"))); sv_set(c, "guards", sv_copy(sv_get(ctrl, "guard")));
		sv_set(c, "lacp_vids", sv_copy(sv_get(ctrl, "lacp_vids")));
		sv *caps = sv_obj(); sv_set(caps, "hwonly_flood_block", sv_bool(CTRL_CAPS_hwonly_flood_block)); sv_set(c, "caps", caps);
		if (istable(sv_get(res, "multicast"))) sv_set(c, "entries", sv_copy(sv_get(sv_get(res, "multicast"), "ctrl")));
		sv_set(s, "control_to_cpu", c);
	}
	{
		sv *l = sv_obj();
		sv_set(l, "lags", sv_copy(orarr(sv_get(lagres, "report"))));
		if (lag_reason) sv_set(l, "change", sv_str(lag_reason));
		sv_set(l, "active", lag_active_); sv_set(l, "applied", load(LAGST));
		if (lag_cur) { sv *t = sv_arr(); for (int p = 1; p <= 10; p++) sv_push(t, sv_copy(sv_get(sv_geti(sv_get(lag_cur, "ports"), p), "link"))); sv_set(l, "links", t); }
		sv_set(s, "lag", l);
	}
	status(s);
}

int l2c_main(l2io *io, const char *action)
{
	IO = io;
	cut_watch = NULL;
	plan_stp_key = NULL;
	l2p_fault = NULL;
	static const char *ACT[] = { "reconcile", "apply-locked", "restore", "restore-locked", "status", "fdb-sync", "mc-failsafe" };
	int known = 0;
	for (size_t i = 0; i < sizeof ACT / sizeof *ACT; i++) if (!strcmp(action, ACT[i])) known = 1;
	if (!known) { snprintf(IO->error, sizeof IO->error, "unknown action %s", action); lg("usage: l2-control reconcile|restore|status|fdb-sync|mc-failsafe"); return 1; }
	swd_try t;
	SWD_TRY(t) {
		if (!strcmp(action, "fdb-sync")) {
			char *tk = readf(TOPO);
			if (tk && strcmp(own_key(), tk)) { lg("auto: router topology changed, reconciling now"); reconcile(); }
			else {
				sv *st = load(STPST);
				sv *w = st ? sv_get(st, "watch") : NULL;
				sysread sys = { stp_read, stp_dir, NULL };
				if (st && istable(w) && sv_len(w) > 0 && !streq(stp_live_key(w, &sys), sv_gets(st, "key"))) { lg("stp: Linux port state changed, reconciling now"); reconcile(); }
				else {
					plan_stp_key = st ? sv_gets(st, "key") : NULL;
					sv *hw = load(HWDOM);
					sv *ho = st ? sv_get(st, "hwonly") : NULL;
					int hwonly = istable(ho) && sv_len(ho) > 0;
					if ((hw && sv_truthy(sv_get(hw, "chip")) && sv_len(sv_get(hw, "chip")) > 0) || hwonly) {
						sv *r = fdb_converge(hw && sv_truthy(sv_get(hw, "chip")) ? sv_get(hw, "chip") : sv_arr(), 0);
						if (r) LOGF("fdb sync: +%s -%s%s", NT(sv_get(r, "added")), NT(sv_get(r, "removed")), sv_n(sv_get(r, "moved"), 0) > 0 ? ar_printf(" moved %s", NT(sv_get(r, "moved"))) : "");
					}
					sv *r = mc_converge(0);
					if (r) LOGF("multicast sync: regs=%s +%s -%s", tostr(sv_get(r, "regs")), NT(sv_get(r, "added")), NT(sv_get(r, "removed")));
				}
			}
		} else if (!strcmp(action, "status")) {
			sv *o = sv_obj();
			sv_set(o, "status", load(STATUS));
			sv *a = load(APPLIED);
			if (a) { sv *x = sv_obj(); sv_set(x, "isolated", sv_get(a, "isolated")); sv_set(x, "vlans", sv_get(a, "vlans")); sv_set(x, "reason", sv_get(a, "reason")); sv_set(x, "at", sv_get(a, "at")); sv_set(o, "applied", x); }
			{ sv *lp = sv_obj(); static const char *P3[] = { "hwonly", "protected", "bpdu_filter", "boot" };
			  for (int i = 0; i < 4; i++) { char *v = NULL; if (!IO->op(IO, "l2port-read", A1(P3[i]), &v)) { size_t n = strlen(v); while (n && lspace((unsigned char)v[n - 1])) v[--n] = 0; sv_set(lp, P3[i], sv_str(v)); } }
			  sv_set(o, "l2port", lp); }
			sv_set(o, "baseline", sv_bool(readf(BASELINE) != NULL));
			IO->out(IO, ar_printf("%s\n", sv_json(o, SVJ_SORTED)));
		} else if (!strcmp(action, "restore")) restore(sv_obj(), NULL);
		else if (!strcmp(action, "mc-failsafe")) mc_restore(1);
		else if (!strcmp(action, "apply-locked") || !strcmp(action, "restore-locked")) swd_fail("%s: Lua-only subprocess entry (switchd uses the restore-locked op)", action);
		else {
			/* a chip write aborted because Linux STP moved a port meanwhile: recompile now */
			for (int try = 1; try <= 3; try++) {
				swd_try r;
				SWD_TRY(r) { reconcile(); SWD_END(r); break; }
				SWD_END(r);
				const char *m = strstr(r.msg, "STP state changed before the chip write");
				if (try == 3 || !m) swd_fail("%s", r.msg);
				const char *e = strchr(m, '\n');
				LOGF("stp: %s, reconciling again", e ? ar_strndup(m, (size_t)(e - m)) : m);
			}
		}
		SWD_END(t);
	} else {
		SWD_END(t);
		const char *msg = t.msg;
		if (l2p_fault && strcmp(action, "status")) {
			msg = ar_printf("l2port-unavailable: %s", l2p_fault);
			swd_try t2;
			SWD_TRY(t2) { l2p_close(l2p_fault); SWD_END(t2); } else { SWD_END(t2); LOGF("l2port unavailable: close failed: %s", t2.msg); }
		} else if (strcmp(action, "status")) {
			swd_try t2;
			SWD_TRY(t2) { sv *s = sv_obj(); sv_set(s, "phase", sv_str("error")); sv_set(s, "error", sv_str(t.msg)); status(s); SWD_END(t2); } else SWD_END(t2);
		}
		lg(msg);
		snprintf(IO->error, sizeof IO->error, "%s", msg);
		return 1;
	}
	return 0;
}

static int fdb_valid(const unsigned char *b, size_t n, size_t stride)
{
	if (n == 0 || n % stride) return 0;
	for (size_t i = 0; i < n; i += stride) if (b[i + 7] > 1 || b[i + 12] != 0) return 0;
	return 1;
}
sv *swi_brforward(const char *bridge, const char *blob, size_t len, sv *ports, int include_local, const char **why)
{
	sv *out = sv_arr();
	*why = NULL;
	if (!blob || len == 0) return out;
	const unsigned char *b = (const unsigned char *)blob;
	int s20 = fdb_valid(b, len, 20), s16 = fdb_valid(b, len, 16);
	size_t stride = (s20 && !s16) ? 20 : (s16 && !s20) ? 16 : 0;
	if (!stride) { *why = "unrecognised-fdb-layout"; return NULL; }
	for (size_t i = 0; i < len; i += stride) {
		if (!(b[i + 7] == 0 || include_local)) continue;
		double no = b[i + 6] + b[i + 12] * 256.0;
		double age = b[i + 8] + b[i + 9] * 256.0 + b[i + 10] * 65536.0 + b[i + 11] * 16777216.0;
		sv *e = sv_obj(), *ps = sv_arr();
		sv *pn = sv_get(ports, NUMTXT(no));
		sv_push(ps, sv_s(pn) ? sv_str(sv_s(pn)) : sv_strf("port%s", NUMTXT(no)));
		sv_set(e, "bridge", sv_str(bridge));
		sv_set(e, "mac", sv_strf("%02x:%02x:%02x:%02x:%02x:%02x", b[i], b[i + 1], b[i + 2], b[i + 3], b[i + 4], b[i + 5]));
		sv_set(e, "ports", ps); sv_set(e, "type", sv_str(b[i + 7] == 0 ? "dynamic" : "local"));
		sv_set(e, "age_seconds", sv_num(age / 100)); sv_set(e, "source", sv_str("linux"));
		sv_push(out, e);
	}
	return out;
}
