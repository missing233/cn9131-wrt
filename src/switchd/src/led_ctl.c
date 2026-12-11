/* switchd executes the front panel lamps: port lamp requests come from their LED class devices
 * (npu.ko portleds), the night schedule from the switchd led section; NPU calls are typed ML2
 * operations. */
#include "led_ctl.h"
#include "led.h"
#include "engine.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <syslog.h>

#define PARAMS "/sys/module/npu/parameters/leds_"
#define CLASS "/sys/class/leds/"
#define CRONTAB "/etc/crontabs/root"

static char *rd(const char *p) { return read_file(p, 1 << 20, NULL); }
static int wr(const char *p, const char *s) { FILE *f = fopen(p, "w"); if (!f) return 0; fputs(s, f); return fclose(f) == 0; }
static double now_min(void) { time_t t = time(NULL); struct tm m; localtime_r(&t, &m); return m.tm_hour * 60 + m.tm_min; }
static long long mono_ms(void) { return (long long)(now_mono() * 1000); }
static char *trim(const char *s) { if (!s) return NULL; while (*s == ' ' || *s == '\n' || *s == '\t') s++; char *r = ar_strdup(s); size_t n = strlen(r); while (n && (r[n - 1] == ' ' || r[n - 1] == '\n' || r[n - 1] == '\t')) r[--n] = 0; return r; }
/* the selected entry of a trigger file ("none [netdev] timer") */
static const char *selected(const char *t)
{
	const char *a = t ? strchr(t, '[') : NULL, *c = a ? strchr(a, ']') : NULL;
	return a && c && c > a + 1 ? ar_strndup(a + 1, (size_t)(c - a - 1)) : NULL;
}

sv *ledctl_config(ledctl *l, const char **why)
{
	sv *reply = l->sections ? l->sections(l->ud) : NULL;
	return led_config(reply ? reply : sv_arr(), why);
}
/* one batch of calls -> replies (judge format); NULL + *err */
static sv *npu_calls(ledctl *l, sv *calls, const char **err)
{
	if (sv_len(calls) == 0) return sv_arr();
	sv *lines = sv_arr();
	for (int i = 0; i < sv_len(calls); i++) {
		const char *c = sv_s(sv_at(calls, i));   /* NPU cage lamps are complete agent lines (led.c) */
		sv_push(lines, !strncmp(c, "sfp ", 4) ? sv_str(c) : sv_strf("call %s %s", LED_SYMBOL, c));
	}
	sv *r = npuctl_batch(l->chip, lines);
	if (!r) { *err = ar_printf("control channel transfer failed: %s", l->chip->last_error); return NULL; }
	sv *p = sv_obj(), *rep = sv_arr();
	for (int i = 0; i < sv_len(r); i++) {
		sv *x = sv_at(r, i), *y = sv_obj();
		if (sv_getb(x, "ok")) { sv_set(y, "ok", sv_bool(1)); sv_set(y, "value", sv_copy(sv_get(x, "value"))); }
		else { sv_set(y, "ok", sv_bool(0)); sv_set(y, "code", sv_copy(sv_get(x, "code"))); sv_set(y, "text", sv_copy(sv_get(x, "text"))); }
		sv_push(rep, y);
	}
	sv_set(p, "replies", rep);
	const char *detail;
	const char *v = led_judge(p, sv_len(calls), 0, &detail);
	if (!strcmp(v, "ok")) return rep;
	*err = !strcmp(v, "not-allowed") ? "resident NPU agent does not accept xgsasic_ calls (update the agent)" : detail;
	return NULL;
}
/* boot id and USFP pid from the identity the channel watch keeps current; a new one means the NPU lost the
 * lamps (a restarted USFP also lost the NPU cage lamps its agent drives) */
static const char *ident_field(const char *id, const char *key)
{
	const char *b = strstr(id, key);
	if (!b) return "";
	b += strlen(key);
	size_t k = 0; while (b[k] && (isalnum((unsigned char)b[k]) || b[k] == '-')) k++;
	return ar_strndup(b, k);
}
static const char *npu_boot(ledctl *l)
{
	if (!l->chip->identity[0] && l->chip->hello(l->chip)) return "";
	const char *b = ident_field(l->chip->identity, "boot=");
	return *b ? ar_printf("%s/%s", b, ident_field(l->chip->identity, " pid=")) : "";
}
static void status_led_apply(sv *cfg, int night)
{
	sv *P = led_status_params(cfg, night);
	if (!rd(PARAMS "night")) return;
	wr(PARAMS "night_fault", sv_gets(P, "night_fault")); wr(PARAMS "night", sv_gets(P, "night"));
}
/* the daemon owns the LED schedule; older firmware left crontab lines */
void ledctl_cron_drop(int (*restart)(const char *service))
{
	char *cur = rd(CRONTAB);
	if (!cur) return;
	char *nw = led_merge_crontab(cur, sv_arr());
	if (strcmp(nw, cur)) { wr(CRONTAB, nw); if (restart) restart("cron"); }
}
static int flag(const char *dir, const char *attr) { char *v = rd(ar_printf("%s%s", dir, attr)); return v && atoi(v) > 0; }
static const char *FLAGS[] = { "link", "link_10", "link_100", "link_1000", "half_duplex", "full_duplex", "rx", "tx" };
#define NFLAGS 8
/* the LED class attributes of a lamp (led_class_mode / led_speed_request input) */
static sv *lamp_attrs(const char *cls)
{
	const char *dir = ar_printf(CLASS "%s/", cls);
	sv *a = sv_obj();
	const char *t = selected(rd(ar_printf("%strigger", dir)));
	sv_set(a, "present", sv_bool(t != NULL));
	if (!t) return a;
	sv_set(a, "trigger", sv_str(t));
	sv_set(a, "brightness", sv_num(flag(dir, "brightness")));
	if (!strcmp(t, "netdev")) {
		sv_set(a, "offloaded", sv_bool(flag(dir, "offloaded")));
		for (int k = 0; k < NFLAGS; k++) sv_set(a, FLAGS[k], sv_bool(flag(dir, FLAGS[k])));
		char *dev = trim(rd(ar_printf("%sdevice_name", dir)));
		if (dev && *dev) sv_set(a, "device", sv_str(dev));
	}
	return a;
}
static sv *class_attrs(const char *port) { return lamp_attrs(led_class_of(port)); }
/* ledset right value of a port: dark with the left lamp off on ports without a speed lamp (the vendor
 * value of old), else from its two colours; *follows = it depends on the link speed */
static int right_of(const char *port, int left_off, int *follows)
{
	*follows = 0;
	if (!led_has_speed(port)) return left_off ? 0 : 3;
	const char *s1, *s2, *g = led_speed_request(lamp_attrs(led_speed_class_of(port, 0)), 0, &s1);
	const char *a = led_speed_request(lamp_attrs(led_speed_class_of(port, 1)), 1, &s2);
	char *c = rd(ar_printf("/sys/class/net/%s/carrier", port)), *sp = rd(ar_printf("/sys/class/net/%s/speed", port));
	return led_right(g, a, c && atoi(c) > 0, sp ? atof(sp) : 0, follows);
}
static sv *applied_of(const ledctl *l)
{
	sv *o = sv_obj();
	for (int i = 0; i < BD->nled; i++) if (l->applied[i][0]) sv_set(o, BD->led_list[i], sv_str(l->applied[i]));
	return o;
}
static void record(ledctl *l, const char *err)
{
	l->failed = err != NULL;
	snprintf(l->error, sizeof l->error, "%s", err ? err : "");
	l->at = (double)time(NULL);
}
static sv *result(int ok, const char *k, sv *v)
{
	sv *o = sv_obj();
	sv_set(o, "ok", sv_bool(ok));
	if (k) sv_set(o, k, v);
	return o;
}
sv *ledctl_apply(ledctl *l, sv *cfg, int force, int boot)
{
	int night = led_night_active(cfg, 1, now_min());
	l->night = night;
	status_led_apply(cfg, night);
	if (BD->nled == 0) return result(1, "skipped", sv_str("board-has-no-port-leds"));
	const char *nb = npu_boot(l);
	if (force || strcmp(nb, l->boot)) {
		memset(l->applied, 0, sizeof l->applied);
		snprintf(l->boot, sizeof l->boot, "%s", nb);
	}
	sv *want = sv_obj();
	int vendor = !night;
	l->follow = 0;
	for (int i = 0; i < BD->nled; i++) {
		if (l->identify_until[i]) continue;
		if (led_is_npu_gpio(BD->led_list[i])) {
			/* the agent lights NPU cages from their link; only the night state goes there ("auto" is its default) */
			sv_set(want, BD->led_list[i], sv_str(night ? "night" : "auto"));
			if (night || l->applied[i][0]) vendor = 0;
			continue;
		}
		const char *n = BD->led_list[i], *src, *m = night ? "off" : led_class_mode(class_attrs(n), &src);
		int follows, r = night ? 0 : right_of(n, !strcmp(m, "off"), &follows);
		if (!night && follows) l->follow = 1;
		sv_set(want, n, sv_strf("%s/%d", m, r));
		if (strcmp(m, "linkact") || r != 3 || l->applied[i][0]) vendor = 0;
	}
	sv *o;
	if (boot && vendor) {
		/* first start and every lamp at the chips' power-on mode: the vendor's state stays untouched */
		for (int i = 0; i < BD->nled; i++) if (sv_get(want, BD->led_list[i])) snprintf(l->applied[i], sizeof l->applied[i], "linkact/3");
		o = result(1, "skipped", sv_str("vendor-default"));
	} else {
		sv *calls = led_plan(want, applied_of(l));
		const char *err = NULL;
		if (sv_len(calls) == 0) o = result(1, "skipped", sv_str("unchanged"));
		else if (!npu_calls(l, calls, &err)) {
			for (int i = 0; i < BD->nled; i++) if (sv_get(want, BD->led_list[i])) l->applied[i][0] = 0;
			record(l, err);
			syslog(LOG_WARNING, "led: port LED apply failed: %s", err);
			return result(0, "error", sv_str(err));
		} else {
			for (int i = 0; i < BD->nled; i++) { const char *m = sv_gets(want, BD->led_list[i]); if (m) snprintf(l->applied[i], sizeof l->applied[i], "%s", m); }
			record(l, NULL);
			o = result(1, "calls", sv_num(sv_len(calls)));
		}
	}
	sv_set(o, "night", sv_bool(night)); sv_set(o, "desired", want);
	return o;
}
sv *ledctl_check(ledctl *l, sv *cfg)
{
	if (BD->nled == 0) return ledctl_apply(l, cfg, 0, 0);
	if (l->failed || strcmp(npu_boot(l), l->boot)) { sv *r = ledctl_apply(l, cfg, 1, 0); sv_set(r, "reason", sv_str("npu-boot-changed-or-last-failed")); return r; }
	sv *have = applied_of(l);
	for (int i = 0; i < BD->nled; i++) if (l->identify_until[i]) sv_set(have, BD->led_list[i], NULL);
	sv *V = led_verify_plan(have), *calls = sv_arr();
	for (int i = 0; i < sv_len(V); i++) sv_push(calls, sv_get(sv_at(V, i), "call"));
	const char *err = NULL;
	sv *r = npu_calls(l, calls, &err);
	if (!r) return result(0, "error", sv_str(err));
	sv *drift = sv_arr(), *read = sv_obj();
	sbuf b = { 0 };
	for (int i = 0; i < sv_len(V); i++) {
		sv *v = sv_at(V, i), *g = sv_get(sv_at(r, i), "value");
		double mask = sv_n(sv_get(v, "mask"), 0);
		const char *port = sv_gets(v, "port");
		if (g) sv_set(read, port, sv_copy(g));
		if (g && g->u.n >= 0 && fmod(g->u.n, mask + 1) == sv_n(sv_get(v, "expect"), -1)) continue;
		sv_push(drift, sv_strf("%s=%s", port, g ? NUMTXT(g->u.n) : "nil"));
		sb_printf(&b, "%s%s", sv_len(drift) > 1 ? " " : "", sv_s(sv_at(drift, sv_len(drift) - 1)));
		for (int k = 0; k < BD->nled; k++) if (!strcmp(BD->led_list[k], port)) l->applied[k][0] = 0;
	}
	if (sv_len(drift) == 0) { status_led_apply(cfg, led_night_active(cfg, 1, now_min())); sv *o = result(1, "drift", drift); sv_set(o, "read", read); return o; }
	syslog(LOG_NOTICE, "led: port LED drift (%s), replaying", sb_done(&b));
	sv *a = ledctl_apply(l, cfg, 0, 0); sv_set(a, "drift", drift); sv_set(a, "read", read);
	return a;
}
sv *ledctl_identify(ledctl *l, sv *cfg, const char *who, double secs, const char **why)
{
	if (!who || secs != floor(secs) || secs < 0 || secs > LED_IDENTIFY_MAX) { *why = ar_printf("usage: identify <Port|all> [0..%d seconds]", LED_IDENTIFY_MAX); return NULL; }
	sv *ports = sv_arr();
	const bd_port *p = bd_port_of(BD, who);
	if (!strcmp(who, "all")) for (int i = 0; i < BD->nled; i++) sv_push(ports, sv_str(BD->led_list[i]));
	else if (p && p->has_led) sv_push(ports, sv_str(who));
	else { *why = ar_printf("port %s has no controllable LED", who); return NULL; }
	sv *calls = led_identify_plan(applied_of(l), ports, secs, why);
	if (!calls) return NULL;
	const char *err = NULL;
	if (!npu_calls(l, calls, &err)) { *why = err; return NULL; }
	long long until = secs > 0 ? mono_ms() + (long long)secs * 1000 : 0;
	for (int i = 0; i < BD->nled; i++)
		for (int k = 0; k < sv_len(ports); k++)
			if (!strcmp(BD->led_list[i], sv_s(sv_at(ports, k)))) {
				l->identify_until[i] = until;
				l->applied[i][0] = 0;   /* the vendor restores its own cached value afterwards */
			}
	if (secs == 0) {
		sv *r = ledctl_apply(l, cfg, 0, 0);
		if (!sv_getb(r, "ok")) { *why = sv_gets(r, "error"); return NULL; }
	}
	sv *o = result(1, "ports", ports); sv_set(o, "seconds", sv_num(secs));
	*why = NULL;
	return o;
}
long long ledctl_identify_next(const ledctl *l)
{
	long long next = 0;
	for (int i = 0; i < BD->nled; i++) if (l->identify_until[i] && (!next || l->identify_until[i] < next)) next = l->identify_until[i];
	return next;
}
sv *ledctl_identify_expire(ledctl *l, sv *cfg, long long now_ms)
{
	int any = 0;
	for (int i = 0; i < BD->nled; i++) if (l->identify_until[i] && l->identify_until[i] <= now_ms) { l->identify_until[i] = 0; any = 1; }
	if (!any || !cfg) return NULL;
	sv *r = ledctl_apply(l, cfg, 0, 0);
	if (!sv_getb(r, "ok")) syslog(LOG_WARNING, "led: restore after identify failed: %s", sv_gets(r, "error"));
	return r;
}
sv *ledctl_fault(int on, const char **why)
{
	if (!wr(PARAMS "fault", on ? "1" : "0")) { *why = "status LED module (leds) not loaded"; return NULL; }
	syslog(LOG_NOTICE, "led: status LED fault indication %s", on ? "latched" : "cleared");
	sv *o = result(1, "fault", sv_bool(on));
	*why = NULL;
	return o;
}
/* one lamp back to netdev on port with exactly the flags in want (bit k = FLAGS[k]); 1 = written.
 * Flags go off before on: the trigger refuses link together with a link_<speed> flag. */
static int lamp_default(sv *system_sections, const char *cls, const char *port, unsigned want)
{
	for (int k = 0; k < sv_len(system_sections); k++) {
		sv *s = sv_at(system_sections, k);
		if (streq(sv_gets(s, ".type"), "led") && streq(sv_gets(s, "sysfs"), cls)) return 0;
	}
	sv *a = lamp_attrs(cls);
	if (!sv_getb(a, "present")) return 0;
	const char *t = sv_gets(a, "trigger");
	unsigned have = 0;
	for (int k = 0; k < NFLAGS; k++) if (sv_getb(a, FLAGS[k])) have |= 1u << k;
	if (streq(t, "netdev") && sv_getb(a, "offloaded") && have == want && streq(sv_gets(a, "device"), port)) return 0;
	const char *d = ar_printf(CLASS "%s/", cls);
	if (!streq(t, "netdev")) { wr(ar_printf("%strigger", d), "netdev"); have = 0; }
	wr(ar_printf("%sdevice_name", d), port);
	wr(ar_printf("%sinterval", d), "50");   /* refused (EINVAL) while offloaded, which is fine */
	for (int k = 0; k < NFLAGS; k++) if ((have & ~want) >> k & 1) wr(ar_printf("%s%s", d, FLAGS[k]), "0");
	for (int k = 0; k < NFLAGS; k++) if (want >> k & 1) wr(ar_printf("%s%s", d, FLAGS[k]), "1");
	syslog(LOG_NOTICE, "led: %s back to its default on %s (no system led section)", cls, port);
	return 1;
}
int ledctl_port_defaults(sv *system_sections)
{
	int n = 0;
	for (int i = 0; i < BD->nled; i++) {
		const char *port = BD->led_list[i];
		n += lamp_default(system_sections, led_class_of(port), port, 1u << 0 | 1u << 6 | 1u << 7);   /* link rx tx */
		if (!led_has_speed(port)) continue;
		n += lamp_default(system_sections, led_speed_class_of(port, 0), port, 1u << 2);   /* link_100 */
		n += lamp_default(system_sections, led_speed_class_of(port, 1), port, 1u << 3);   /* link_1000 */
	}
	return n;
}
int ledctl_owners(ledctl *l, sv *owners)
{
	static const char *C[2] = { "green", "red" };
	int changed = 0;
	for (int i = 0; i < 2; i++) {
		const char *s = sv_gets(owners, C[i]);
		if (strcmp(l->owner[i], s ? s : "")) { snprintf(l->owner[i], sizeof l->owner[i], "%s", s ? s : ""); changed = 1; }
	}
	return changed;
}
static sv *lamp(const char *name, const char *owner)
{
	sv *o = sv_obj();
	sv_set(o, "name", sv_str(name));
	char *b = rd(ar_printf(CLASS "%s/brightness", name));
	sv_set(o, "owner", owner[0] ? sv_strf("system.%s", owner) : sv_str("switchd"));
	if (!b) { sv_set(o, "present", sv_bool(0)); return o; }
	sv_set(o, "present", sv_bool(1)); sv_set(o, "brightness", sv_num(atof(trim(b))));
	const char *t = selected(rd(ar_printf(CLASS "%s/trigger", name)));
	if (t) sv_set(o, "trigger", sv_str(t));
	return o;
}
sv *ledctl_status(ledctl *l, sv *cfg)
{
	int night = led_night_active(cfg, 1, now_min());
	sv *o = sv_obj(), *ports = sv_arr();
	for (int i = 0; i < BD->nled; i++) {
		const char *n = BD->led_list[i], *src;
		const bd_port *L = bd_port_of(BD, n);
		sv *a = class_attrs(n), *p = sv_obj();
		const char *m = led_class_mode(a, &src);
		sv_set(p, "port", sv_str(n)); sv_set(p, "led", sv_str(led_class_of(n)));
		sv_set(p, "present", sv_copy(sv_get(a, "present")));
		if (sv_get(a, "trigger")) sv_set(p, "trigger", sv_copy(sv_get(a, "trigger")));
		if (sv_get(a, "device")) sv_set(p, "device", sv_copy(sv_get(a, "device")));
		sv_set(p, "mode", sv_str(m)); sv_set(p, "source", sv_str(src));
		sv_set(p, "effective", sv_str(l->identify_until[i] ? "identify" : night ? "off" : m));
		if (l->applied[i][0]) sv_set(p, "applied", sv_str(l->applied[i]));
		sv_set(p, "chip", sv_str(L->led_chip));
		if (led_has_speed(n)) {
			sv *sp = sv_obj();
			for (int c = 0; c < 2; c++) {
				const char *cls = led_speed_class_of(n, c), *ss;
				sv *sa = lamp_attrs(cls), *x = sv_obj();
				sv_set(x, "led", sv_str(cls));
				if (sv_get(sa, "trigger")) sv_set(x, "trigger", sv_copy(sv_get(sa, "trigger")));
				sv_set(x, "request", sv_str(led_speed_request(sa, c, &ss))); sv_set(x, "source", sv_str(ss));
				sv_set(sp, c ? "amber" : "green", x);
			}
			sv_set(p, "speed_led", sp);
		}
		sv_push(ports, p);
	}
	sv *sl = BD->status_led;
	if (sl && sv_gets(sl, "green")) {
		sv *s = sv_obj();
		sv_set(s, "green", lamp(sv_gets(sl, "green"), l->owner[0])); sv_set(s, "red", lamp(sv_gets(sl, "red"), l->owner[1]));
		sv_set(s, "module", sv_bool(rd(PARAMS "fault") != NULL));
		const char *f = trim(rd(PARAMS "fault")), *nt = trim(rd(PARAMS "night")), *nf = trim(rd(PARAMS "night_fault")), *bus = trim(rd(PARAMS "i2c_bus"));
		sv_set(s, "fault", sv_bool(streq(f, "Y"))); sv_set(s, "night", sv_bool(streq(nt, "Y"))); sv_set(s, "night_fault", sv_bool(streq(nf, "Y")));
		if (bus) sv_set(s, "bus", sv_num(atof(bus)));
		sv_set(o, "status_led", s);
	}
	sv *last = sv_obj();
	sv_set(last, "ok", sv_bool(!l->failed)); sv_set(last, "boot", sv_str(l->boot));
	if (l->failed) sv_set(last, "error", sv_str(l->error));
	if (l->at) sv_set(last, "time", sv_num(l->at));
	sv_set(o, "ok", sv_bool(1)); sv_set(o, "night", sv_bool(night)); sv_set(o, "night_mode", sv_copy(sv_get(cfg, "night_mode")));
	sv_set(o, "night_start", sv_copy(sv_get(cfg, "night_start"))); sv_set(o, "night_end", sv_copy(sv_get(cfg, "night_end")));
	sv_set(o, "night_status", sv_copy(sv_get(cfg, "night_status"))); sv_set(o, "ports", ports); sv_set(o, "last", last);
	sv_set(o, "owner", sv_str("switchd"));
	return o;
}
/* Once a minute: apply on a night window change, check every tenth call.
 * Identify expiry has its own timer in switchd.c. */
void ledctl_minute(ledctl *l, sv *cfg)
{
	int night = led_night_active(cfg, 1, now_min());
	if (night != l->night) { ledctl_apply(l, cfg, 0, 0); return; }
	if (++l->minutes % 10 == 0) ledctl_check(l, cfg);
}
