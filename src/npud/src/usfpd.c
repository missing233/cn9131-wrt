/* USFP watchdog runner. The USFP pid and NPU boot id come from the channel hello; when the channel
 * is silent, reachability comes from npu_link(). Never-seen-running only alerts; vendor keep-alive
 * timeouts in the kernel log are required. An NPU that resets on its own is mv_giu_drv's: it
 * reboots the machine itself. */
#include "daemon.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>

static void logx(npud_ctx *x, int prio, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void logx(npud_ctx *x, int prio, const char *fmt, ...)
{
	char b[1024]; va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof(b), fmt, ap); va_end(ap);
	if (x->syslog) x->syslog(x, prio, b);
}

lt *usfpd_config(npud_ctx *x)
{
	static const char *keys[] = { "enabled", "usfp_reboot", "interval", "threshold", "boot_grace", "npu_grace", "require_kmsg", "cooldown", "max_reboots", "window", NULL };
	lt *raw = lt_tab();
	for (int i = 0; keys[i]; i++) { lt *v = conf_get(x->cf, "watchdog", keys[i]); if (lt_isstr(v)) lt_set(raw, keys[i], lt_copy(v)); }
	lt *c = uw_config(raw);
	lt_unref(raw);
	return c;
}

static lt *records(npud_ctx *x) { lt *t = npud_read(x, x->usfp_log); lt *r = uw_parse_records(t); lt_unref(t); return r; }

static void append(npud_ctx *x, lt *rec)
{
	lt *txt = npud_read(x, x->usfp_log);
	lt *lines = lt_tab();
	if (lt_isstr(txt)) {
		lp_gm g; lp_gmatch_init(&g, lt_s(txt), lt_slen(txt), "[^\n]+");
		lt *l[1];
		while (lp_gmatch_next(&g, l, 1)) lt_push(lines, l[0]);
	}
	lt_unref(txt);
	lt_push(lines, uw_format_record(rec));
	while (lt_len(lines) > 100) lt_unref(lt_remove(lines, 1));
	lt *cat = lt_concat(lines, "\n");
	char *s = malloc(lt_slen(cat) + 2);
	memcpy(s, lt_s(cat), lt_slen(cat)); s[lt_slen(cat)] = '\n'; s[lt_slen(cat) + 1] = 0;
	npud_write(x, x->usfp_log, s);
	free(s); lt_unref(cat); lt_unref(lines); lt_unref(rec);
}

static char *state_path(npud_ctx *x, char *b, size_t n) { snprintf(b, n, "%s/state", x->usfp_run); return b; }

static lt *load_state(npud_ctx *x, int *existed)
{
	char p[300];
	lt *t = npud_read(x, state_path(x, p, sizeof(p)));
	*existed = t != NULL;
	lt *s = lt_tab();
	if (lt_isstr(t)) {
		lp_gm g; lp_gmatch_init(&g, lt_s(t), lt_slen(t), "([%w_]+)=([^\n]*)");
		lt *kv[2];
		while (lp_gmatch_next(&g, kv, 2)) lt_setk(s, kv[0], kv[1]);
	}
	lt_unref(t);
	lt *c = lt_tonumber(lt_get(s, "count"));
	lt_set(s, "count", c ? c : lt_num(0));
	lt_set(s, "healthy_up", lt_tonumber(lt_get(s, "healthy_up")));
	const char *cp = lt_gets(s, "crash_pending");
	lt_set(s, "crash_pending", cp && !strcmp(cp, "1") ? LT_TRUE : NULL);
	if (lt_gets(s, "alerted") && !*lt_gets(s, "alerted")) lt_set(s, "alerted", NULL);
	if (lt_gets(s, "seen_boot") && !*lt_gets(s, "seen_boot")) lt_set(s, "seen_boot", NULL);
	return s;
}

static void save_state(npud_ctx *x, const lt *s)
{
	char p[300], b[1024], hu[32] = "";
	if (lt_isnum(lt_get(s, "healthy_up"))) lt_numfmt(lt_getn(s, "healthy_up", 0), hu);
	snprintf(b, sizeof(b), "count=%d\nhealthy_up=%s\nseen_boot=%s\nalerted=%s\ncrash_pending=%s\nstate=%s\n",
		(int)lt_getn(s, "count", 0), hu, lt_gets(s, "seen_boot") ? lt_gets(s, "seen_boot") : "",
		lt_gets(s, "alerted") ? lt_gets(s, "alerted") : "", lt_truthy(lt_get(s, "crash_pending")) ? "1" : "0",
		lt_gets(s, "state") ? lt_gets(s, "state") : "");
	npud_write(x, state_path(x, p, sizeof(p)), b);
}

static void fault_led(npud_ctx *x, int on) { if (x->led_fault[0]) npud_write(x, x->led_fault, on ? "1" : "0"); }

static lt *stamp(double t)
{
	time_t tt = (time_t)t; struct tm tm; char b[32];
	localtime_r(&tt, &tm);
	strftime(b, sizeof(b), "%Y-%m-%dT%H:%M:%S", &tm);
	return lt_str(b);
}

static lt *observe(npud_ctx *x, const lt *cfg, const lt *st)
{
	lt *ob = lt_tab();
	double up = x->uptime ? x->uptime(x) : 0;
	lt_setn(ob, "up", up);
	lt_setn(ob, "now", x->io->now(x->io));
	lt *out = NULL;
	int rc = npuchan_run(&x->chan, "probe", NULL, &out);
	lt *npu = lt_tab();
	if (rc == 0) {
		lt_set(npu, "reachable", LT_TRUE);
		lt_sets(npu, "pid", x->chan.pid);
		lt_sets(npu, "boot", x->chan.boot);
		lt_setn(npu, "uptime", up);
	} else {
		int link = x->npu_link ? x->npu_link(x) : 0;
		lt_set(npu, "reachable", lt_bool(link));
		lt *sb = lt_get(st, "seen_boot");
		lt_set(npu, "boot", sb ? lt_copy(sb) : lt_str("unseen"));
		lt_setn(npu, "uptime", up);
	}
	lt_unref(out);
	lt_set(ob, "npu", npu);
	lt *k = x->kmsg && lt_truthy(lt_get(cfg, "require_kmsg")) ? x->kmsg(x) : NULL;
	lt_set(ob, "kmsg", uw_kmsg_hits(k));
	lt_unref(k);
	lt *r = records(x);
	lt_set(ob, "reboots", uw_reboot_epochs(r));
	lt_unref(r);
	return ob;
}

static void rec_common(lt *rec, const lt *ob, const lt *i, const char *event)
{
	lt_set(rec, "time", stamp(lt_getn(ob, "now", 0)));
	lt_setn(rec, "epoch", lt_getn(ob, "now", 0));
	lt_sets(rec, "event", event);
	lt_setn(rec, "x86_up", (double)(long)lt_getn(ob, "up", 0));
	lt_set(rec, "npu_boot", lt_copy(lt_get(i, "npu_boot")));
	lt_set(rec, "npu_up", lt_copy(lt_get(i, "npu_up")));
}

/* The status lamp MCU comes back from an x86 reset with its power-on pattern, so the latch of a reboot
 * or alert that nobody acknowledged is re-applied from the records once per start. */
static void restore_fault(npud_ctx *x)
{
	lt *r = records(x);
	lt *sum = uw_summary(r, x->io->now(x->io), NULL);
	const lt *c = lt_get(sum, "last_crash");
	if (c) {
		const char *why = lt_gets(c, "reason") ? lt_gets(c, "reason") : lt_gets(c, "event");
		logx(x, LOG_WARNING, "status LED: fault indication restored (%s at %s not acknowledged)", why ? why : "?", lt_gets(c, "time") ? lt_gets(c, "time") : "?");
		fault_led(x, 1);
	}
	lt_unref(sum); lt_unref(r);
}

int usfpd_tick(npud_ctx *x)
{
	if (!x->fault_restored) { x->fault_restored = 1; restore_fault(x); }
	lt *cfg = usfpd_config(x);
	int interval = (int)lt_getn(cfg, "interval", 15);
	if (!lt_truthy(lt_get(cfg, "enabled"))) { lt_unref(cfg); return interval; }
	int existed;
	if (!x->uw) {
		x->uw = load_state(x, &existed);
		if (!existed) {
			lt *r = records(x), *last = NULL;
			for (size_t i = 1; i <= lt_len(r); i++) {
				const char *e = lt_gets(lt_geti(r, (double)i), "event");
				if (e && (!strcmp(e, "reboot") || !strcmp(e, "recovered"))) last = lt_geti(r, (double)i);
			}
			if (last && !strcmp(lt_gets(last, "event"), "reboot")) lt_set(x->uw, "crash_pending", LT_TRUE);
			lt_unref(r);
		}
		logx(x, LOG_INFO, "USFP watchdog: interval %d s, %d probes, boot grace %d s, npu grace %d s, kmsg %s, auto reboot %s (max %d per %d s, cooldown %d s)",
			interval, (int)lt_getn(cfg, "threshold", 0), (int)lt_getn(cfg, "boot_grace", 0), (int)lt_getn(cfg, "npu_grace", 0),
			lt_truthy(lt_get(cfg, "require_kmsg")) ? "required" : "not required", lt_truthy(lt_get(cfg, "usfp_reboot")) ? "on" : "off",
			(int)lt_getn(cfg, "max_reboots", 0), (int)lt_getn(cfg, "window", 0), (int)lt_getn(cfg, "cooldown", 0));
	}
	lt *ob = observe(x, cfg, x->uw);
	lt *action, *i;
	lt *s = uw_step(cfg, x->uw, ob, &action, &i);
	const char *a = lt_s(action);
	if (a && !strcmp(a, "reboot")) {
		lt *rec = lt_tab();
		rec_common(rec, ob, i, "reboot");
		lt_set(rec, "reason", lt_copy(lt_get(i, "reason")));
		lt_set(rec, "probes", lt_copy(lt_get(i, "count"))); lt_setn(rec, "interval", interval);
		lt_set(rec, "kmsg_n", lt_copy(lt_get(i, "kmsg_n"))); lt_set(rec, "kmsg", lt_copy(lt_get(i, "kmsg")));
		lt_set(rec, "reboots_window", lt_copy(lt_get(i, "reboots")));
		append(x, rec);
		logx(x, LOG_CRIT, "USFP on the NPU is gone (%d probes, %d vendor FW/keep-alive timeouts in dmesg): all front-panel ports are down; rebooting the whole system to reset the NPU",
			(int)lt_getn(i, "count", 0), (int)lt_getn(i, "kmsg_n", 0));
		save_state(x, s);
		fault_led(x, 1);
		if (x->reboot) x->reboot(x);
	} else if (a && !strcmp(a, "alert")) {
		lt *rec = lt_tab();
		rec_common(rec, ob, i, "alert");
		lt_set(rec, "reason", lt_copy(lt_get(i, "reason")));
		lt_set(rec, "probes", lt_copy(lt_get(i, "count")));
		lt_set(rec, "kmsg_n", lt_copy(lt_get(i, "kmsg_n"))); lt_set(rec, "kmsg", lt_copy(lt_get(i, "kmsg")));
		lt_set(rec, "reboots_window", lt_copy(lt_get(i, "reboots")));
		append(x, rec);
		const char *rs = lt_gets(i, "reason") ? lt_gets(i, "reason") : "";
		if (!strcmp(rs, "usfp-never-started")) logx(x, LOG_CRIT, "USFP is not running on the NPU and was never seen running since the NPU booted: front-panel ports are down; not rebooting automatically");
		else if (!strcmp(rs, "usfp-crash-reboot-disabled")) logx(x, LOG_CRIT, "USFP on the NPU is gone: front-panel ports are down; automatic reboot is disabled (watchdog.usfp_reboot=0) - reboot manually");
		else if (!strcmp(rs, "usfp-crash-reboot-limit")) logx(x, LOG_CRIT, "USFP on the NPU is gone again: %d watchdog reboots within %d s - not rebooting again, reboot manually / power-cycle",
			(int)lt_getn(i, "reboots", 0), (int)lt_getn(cfg, "window", 0));
		else logx(x, LOG_CRIT, "USFP watchdog alert: %s", rs);
		fault_led(x, 1);
	} else if (a && !strcmp(a, "recovered")) {
		lt *rec = lt_tab();
		rec_common(rec, ob, i, "recovered");
		lt_set(rec, "pid", lt_copy(lt_get(i, "pid")));
		append(x, rec);
		logx(x, LOG_NOTICE, "USFP is running again on the NPU (pid %s) after the watchdog reboot", lt_gets(i, "pid") ? lt_gets(i, "pid") : "?");
	}
	save_state(x, s);
	lt_unref(x->uw);
	x->uw = s;
	lt_unref(action); lt_unref(i); lt_unref(ob); lt_unref(cfg);
	return interval;
}

lt *usfpd_status(npud_ctx *x)
{
	lt *cfg = usfpd_config(x);
	int existed;
	lt *st = load_state(x, &existed);
	lt *r = records(x);
	lt *sum = uw_summary(r, x->io->now(x->io), cfg);
	lt_set(sum, "enabled", lt_copy(lt_get(cfg, "enabled")));
	lt_set(sum, "usfp_reboot", lt_copy(lt_get(cfg, "usfp_reboot")));
	const char *state = lt_gets(st, "state");
	lt_sets(sum, "state", x->npu_missing ? NPUMOD_STATE : state && *state ? state : NULL);
	lt_set(sum, "count", lt_copy(lt_get(st, "count")));
	lt_sets(sum, "log", x->usfp_log);
	lt_unref(r); lt_unref(st); lt_unref(cfg);
	return sum;
}

void usfpd_ack(npud_ctx *x)
{
	lt *rec = lt_tab();
	double now = x->io->now(x->io);
	lt_set(rec, "time", stamp(now)); lt_setn(rec, "epoch", now); lt_sets(rec, "event", "ack");
	append(x, rec);
	fault_led(x, 0);
}
