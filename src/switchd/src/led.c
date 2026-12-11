/* Port and status lamp logic for the active board. The driver is led_ctl.c. */
#include "led.h"
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <ctype.h>

static const char *ERRS[7] = { NULL, "invalid-argument", "mdio-open-failed", "io-error", "vendor-queue-busy", "vendor-daemon-missing", "readback-mismatch" };
double led_arg(double t, double op, double value, double extra) { return t + op * 256 + value * 65536 + extra * 4294967296.0; }
const char *led_argstr(double t, double op, double value, double extra) { return ar_printf("%.0f", led_arg(t, op, value, extra)); }
/* 88E6193X port register 0x16 pointer 0, LED0 nibble: 8 link, 0xe forced off, 0xf forced on */
double led_sw_value(double def, const char *mode)
{
	double hi = def - fmod(def, 16);
	return streq(mode, "link") ? hi + 8 : streq(mode, "on") ? hi + 15 : streq(mode, "soft-off") ? hi + 14 : def;
}
int led_hhmm(const char *s)
{
	if (!s) return -1;
	size_t n = strlen(s);
	/* ^(%d%d?):(%d%d)$ */
	if (!(n == 4 || n == 5)) return -1;
	size_t c = n - 3;
	if (s[c] != ':' || !isdigit((unsigned char)s[0]) || (c == 2 && !isdigit((unsigned char)s[1])) || !isdigit((unsigned char)s[c + 1]) || !isdigit((unsigned char)s[c + 2])) return -1;
	int h = atoi(s), m = atoi(s + c + 1);
	if (h > 23 || m > 59) return -1;
	return h * 60 + m;
}
static const char *lowered(char *s) { for (char *c = s; *c; c++) *c = (char)tolower((unsigned char)*c); return s; }
const char *led_class_of(const char *port) { return lowered(ar_printf("green:lan-%s", port + strlen(BD->prefix))); }
/* function "speed-lan" = LED_FUNCTION_SPEED_LAN of mainline dt-bindings/leds/common.h (not in 6.6) */
const char *led_speed_class_of(const char *port, int amber)
{
	return lowered(ar_printf("%s:speed-lan-%s", amber ? "amber" : "green", port + strlen(BD->prefix)));
}
int led_has_speed(const char *port) { const bd_port *L = bd_port_of(BD, port); return L && L->has_led && streq(sv_gets(L->raw, "media"), "rj45"); }
sv *led_config(sv *sections, const char **why)
{
	sv *cfg = sv_obj();
	sv_set(cfg, "night_mode", sv_bool(0)); sv_set(cfg, "night_status", sv_str("fault"));
	int seen = 0;
	for (int i = 0; i < sv_len(sections); i++) {
		sv *s = sv_at(sections, i);
		if (!streq(sv_gets(s, ".type"), "led")) continue;
		if (seen) { *why = "multiple led sections"; return NULL; }
		seen = 1;
		sv *nm = sv_get(s, "night_mode");
		if (nm && !val_is(nm, "0") && !val_is(nm, "1")) { *why = "night_mode must be 0 or 1"; return NULL; }
		sv_set(cfg, "night_mode", sv_bool(val_is(nm, "1")));
		static const char *K[2] = { "night_start", "night_end" };
		for (int k = 0; k < 2; k++) {
			sv *v = sv_get(s, K[k]);
			if (v && !val_is(v, "")) {
				if (led_hhmm(sv_s(v)) < 0) { *why = ar_printf("%s must be HH:MM", K[k]); return NULL; }
				sv_set(cfg, K[k], sv_copy(v));
			}
		}
		if ((sv_get(cfg, "night_start") == NULL) != (sv_get(cfg, "night_end") == NULL)) { *why = "night_start and night_end must be set together"; return NULL; }
		if (sv_get(cfg, "night_start") && sv_equal(sv_get(cfg, "night_start"), sv_get(cfg, "night_end"))) { *why = "night_start and night_end must differ"; return NULL; }
		sv *ns = sv_get(s, "night_status");
		if (ns) { if (!val_is(ns, "fault") && !val_is(ns, "off")) { *why = "night_status must be fault or off"; return NULL; } sv_set(cfg, "night_status", sv_copy(ns)); }
	}
	*why = NULL;
	return cfg;
}
/* night_mode on: inside night_start..night_end when both are set (the window may cross midnight),
 * all day when they are not; off: never */
int led_night_active(sv *cfg, int has_now, double now_min)
{
	if (!sv_getb(cfg, "night_mode")) return 0;
	int a = led_hhmm(sv_gets(cfg, "night_start")), b = led_hhmm(sv_gets(cfg, "night_end"));
	if (a < 0 || b < 0) return 1;
	if (!has_now) return 0;
	if (a < b) return now_min >= a && now_min < b;
	return now_min >= a || now_min < b;
}
/* The chips have two lamp modes the netdev trigger can hand over (link, link+rx+tx); any other
 * trigger runs in the kernel and only its brightness reaches the lamp. */
const char *led_class_mode(sv *a, const char **source)
{
	if (!sv_getb(a, "present")) { *source = "absent"; return "linkact"; }
	const char *t = sv_gets(a, "trigger");
	int on = sv_n(sv_get(a, "brightness"), 0) > 0;
	if (streq(t, "netdev") && sv_getb(a, "offloaded")) {
		int link = sv_getb(a, "link"), rx = sv_getb(a, "rx"), tx = sv_getb(a, "tx");
		*source = "hardware";
		return link && rx && tx ? "linkact" : link && !rx && !tx ? "link" : "off";
	}
	if (!t || streq(t, "none")) { *source = "static"; return on ? "on" : "off"; }
	*source = "software trigger, rate limited";
	return on ? "on" : "soft-off";
}
const char *led_speed_request(sv *a, int amber, const char **source)
{
	if (!sv_getb(a, "present")) { *source = "absent"; return "hw"; }
	const char *t = sv_gets(a, "trigger");
	int on = sv_n(sv_get(a, "brightness"), 0) > 0;
	if (streq(t, "netdev") && sv_getb(a, "offloaded")) { *source = "hardware"; return sv_getb(a, amber ? "link_1000" : "link_100") ? "hw" : "off"; }
	if (!t || streq(t, "none")) { *source = "static"; return on ? "on" : "off"; }
	*source = "software trigger, rate limited";
	return on ? "on" : "off";
}
/* ledset right lamp value: 3 both colours by the vendor daemon, else 1 green, 2 amber, 4 both, 0 dark.
 * A colour left at its hardware mode while the other is set follows the link speed here. */
int led_right(const char *green, const char *amber, int carrier, double speed, int *follows)
{
	*follows = 0;
	if (streq(green, "hw") && streq(amber, "hw")) return 3;
	*follows = streq(green, "hw") || streq(amber, "hw");
	int g = streq(green, "on") || (streq(green, "hw") && carrier && speed == 100);
	int a = streq(amber, "on") || (streq(amber, "hw") && carrier && speed >= 1000);
	return g && a ? 4 : g ? 1 : a ? 2 : 0;
}
int led_is_npu_gpio(const char *port) { const bd_port *L = bd_port_of(BD, port); return L && L->has_led && streq(L->led_chip, "npu-gpio"); }
/* NPU cage lamps follow their NPU link in USFP's SFP service; switchd passes on only the night state and identify,
 * as agent lines (not xgsasic_led calls). A cage port's want/applied value is "night" or "auto". */
static const char *cage(const char *port) { return port + strlen(BD->prefix); }
static const char *mode_of(const char *w, int *right)
{
	const char *s = w ? strchr(w, '/') : NULL;
	*right = s ? atoi(s + 1) : -1;
	return s ? ar_strndup(w, (size_t)(s - w)) : w;
}
/* direct register value of a lamp mode other than off */
static double hw_value(const bd_port *L, const char *m)
{
	if (streq(L->led_chip, "88e6193x")) return led_sw_value(L->led_default, m);
	return streq(m, "link") ? LED_AQR_LINK : streq(m, "on") ? LED_AQR_ON : streq(m, "soft-off") ? 0 : LED_AQR_LINKACT;
}
/* A port's lamps are "<left mode>/<right>". The vendor's ledset <phy> <left> <right> sets both: left 0
 * holds the link/activity lamp dark, 3 hands it back (then the direct write); right is led_right().
 * ledset is sent when the port was unknown, its right value changes or the left lamp goes to or from
 * off; a left mode change between direct modes is only the register write. */
sv *led_plan(sv *want, sv *have)
{
	sv *vendor = sv_arr(), *direct = sv_arr();
	int restored = 0;
	for (int i = 0; i < BD->nled; i++) {
		const char *n = BD->led_list[i], *w = sv_gets(want, n), *h = sv_gets(have, n);
		if (!w || streq(w, h)) continue;
		int r, hr;
		const char *m = mode_of(w, &r), *hm = mode_of(h, &hr);
		const bd_port *L = bd_port_of(BD, n);
		if (streq(L->led_chip, "npu-gpio")) {
			/* one night state for both cages */
			const char *c = streq(w, "night") ? "sfp night on" : "sfp night off";
			int dup = 0;
			for (int k = 0; k < sv_len(vendor); k++) dup |= streq(sv_s(sv_at(vendor, k)), c);
			if (!dup) sv_push(vendor, sv_str(c));
			continue;
		}
		int vend = !h || r != hr || !strcmp(m, "off") != !strcmp(hm, "off");
		if (!strcmp(m, "off")) { if (vend) sv_push(vendor, sv_str(led_argstr(L->led_phy, LED_OP_VENDOR_SET, r * 16, 0))); continue; }
		if (vend) { sv_push(vendor, sv_str(led_argstr(L->led_phy, LED_OP_VENDOR_SET, 3 + r * 16, 0))); restored = 1; }
		if (streq(L->led_chip, "88e6193x")) sv_push(direct, sv_str(led_argstr(L->asic, LED_OP_SW_WRITE, hw_value(L, m), 0)));
		else sv_push(direct, sv_str(led_argstr(L->led_mdio, LED_OP_AQR_WRITE, hw_value(L, m), LED_AQR_LEFT)));
	}
	sv *calls = sv_arr();
	for (int i = 0; i < sv_len(vendor); i++) sv_push(calls, sv_at(vendor, i));
	if (restored) sv_push(calls, sv_str(led_argstr(0, LED_OP_SLEEP, LED_SETTLE_MS, 0)));
	for (int i = 0; i < sv_len(direct); i++) sv_push(calls, sv_at(direct, i));
	return calls;
}
sv *led_verify_plan(sv *applied)
{
	sv *out = sv_arr();
	for (int i = 0; i < BD->nled; i++) {
		const char *n = BD->led_list[i];
		int r;
		const char *m = mode_of(sv_gets(applied, n), &r);
		if (!m) continue;
		const bd_port *L = bd_port_of(BD, n);
		if (streq(L->led_chip, "npu-gpio")) continue;   /* the agent keeps the night state; a restarted USFP gets it again */
		int off = !strcmp(m, "off");
		sv *e = sv_obj();
		sv_set(e, "port", sv_str(n));
		if (streq(L->led_chip, "88e6193x")) {
			sv_set(e, "call", sv_str(led_argstr(L->asic, LED_OP_SW_READ, 0, 0)));
			sv_set(e, "expect", sv_num(off ? LED_SW_OFF : hw_value(L, m))); sv_set(e, "mask", sv_num(0xff));
		} else {
			sv_set(e, "call", sv_str(led_argstr(L->led_mdio, LED_OP_AQR_READ, 0, LED_AQR_LEFT)));
			sv_set(e, "expect", sv_num(off ? 0 : hw_value(L, m))); sv_set(e, "mask", sv_num(0xffff));
		}
		sv_push(out, e);
	}
	return out;
}
/* the vendor ignores ledidentify on a port it holds off (ledset 0 0) */
sv *led_identify_plan(sv *have, sv *ports, double secs, const char **why)
{
	sv *calls = sv_arr();
	for (int i = 0; i < sv_len(ports); i++) {
		int r;
		const char *n = sv_s(sv_at(ports, i)), *h = n ? mode_of(sv_gets(have, n), &r) : NULL;
		const bd_port *L = n ? bd_port_of(BD, n) : NULL;
		if (!L || !L->has_led) { *why = ar_printf("port %s has no controllable LED", n ? n : "nil"); return NULL; }
		if (streq(L->led_chip, "npu-gpio")) { sv_push(calls, sv_strf("sfp identify %s %.0f", cage(n), secs)); continue; }
		if (secs > 0 && (!h || !strcmp(h, "off"))) sv_push(calls, sv_str(led_argstr(L->led_phy, LED_OP_VENDOR_SET, 3 + 3 * 16, 0)));
		sv_push(calls, sv_str(led_argstr(L->led_phy, LED_OP_IDENTIFY, secs, 0)));
	}
	*why = NULL;
	return calls;
}
/* the system package's led sections that drive a status lamp colour: {green|red = section name} */
sv *led_status_owners(sv *system_sections, const char *green, const char *red)
{
	sv *o = sv_obj();
	for (int i = 0; i < sv_len(system_sections); i++) {
		sv *s = sv_at(system_sections, i);
		const char *f = sv_gets(s, "sysfs");
		if (!streq(sv_gets(s, ".type"), "led") || !f) continue;
		if (streq(f, green) && !sv_get(o, "green")) sv_set(o, "green", sv_copy(sv_get(s, ".name")));
		if (streq(f, red) && !sv_get(o, "red")) sv_set(o, "red", sv_copy(sv_get(s, ".name")));
	}
	return o;
}
char *led_batch(const char *path, const char *sha, sv *calls)
{
	sbuf b = { 0 };
	sb_printf(&b, "load %s %s\n", path, sha);
	for (int i = 0; i < sv_len(calls); i++) {
		const char *c = sv_s(sv_at(calls, i));
		if (!strncmp(c, "sfp ", 4)) sb_printf(&b, "%s\n", c); else sb_printf(&b, "call %s %s\n", LED_SYMBOL, c);
	}
	return sb_done(&b);
}
sv *led_chunks(sv *lines, int max_lines, int max_bytes)
{
	sv *out = sv_arr();
	sbuf cur = { 0 }; int n = 0, sz = 0;
	for (int i = 0; i < sv_len(lines); i++) {
		const char *l = sv_s(sv_at(lines, i)); int len = (int)strlen(l);
		if (n > 0 && (n >= max_lines || sz + len + 1 > max_bytes)) { sv_push(out, sv_str(sb_done(&cur))); cur = (sbuf){ 0 }; n = sz = 0; }
		sb_puts(&cur, l); sb_puts(&cur, "\n"); n++; sz += len + 1;
	}
	if (n > 0) sv_push(out, sv_str(sb_done(&cur)));
	return out;
}
static int is_upper_word(const char *s, size_t n) { if (!n) return 0; for (size_t i = 0; i < n; i++) if (!isupper((unsigned char)s[i])) return 0; return 1; }
sv *led_parse(const char *out)
{
	sv *r = sv_obj(), *hdr = sv_obj(), *rep = sv_arr();
	sv_set(r, "header", hdr); sv_set(r, "replies", rep);
	for (const char *p = out ? out : ""; *p;) {
		const char *e = strchr(p, '\n'); size_t len = e ? (size_t)(e - p) : strlen(p);
		char *line = ar_strndup(p, len);
		p += len + (e ? 1 : 0);
		if (!len) continue;
		if (!strncmp(line, "IDENT=", 6) || !strncmp(line, "CLIENT=", 7)) {
			/* (%u+)=(%S+) */
			for (char *q = line; *q;) {
				char *eq = strchr(q, '=');
				if (!eq) break;
				char *k = eq; while (k > q && isupper((unsigned char)k[-1])) k--;
				char *v = eq + 1; size_t vl = 0; while (v[vl] && !isspace((unsigned char)v[vl])) vl++;
				if (is_upper_word(k, (size_t)(eq - k)) && vl) sv_set(hdr, ar_strndup(k, (size_t)(eq - k)), sv_strn(v, vl));
				q = v + (vl ? vl : 1);
			}
			continue;
		}
		/* ^OK (%-?%d+)$ */
		if (!strncmp(line, "OK ", 3)) {
			const char *d = line + 3; const char *q = d; if (*q == '-') q++;
			if (*q && strspn(q, "0123456789") == strlen(q)) { sv *x = sv_obj(); sv_set(x, "ok", sv_bool(1)); sv_set(x, "value", sv_num(strtod(d, NULL))); sv_push(rep, x); continue; }
		}
		/* ^ERR (%-?%d+) ?(.*)$ */
		if (!strncmp(line, "ERR ", 4)) {
			const char *d = line + 4; const char *q = d; if (*q == '-') q++;
			size_t k = strspn(q, "0123456789");
			if (k) {
				const char *t = q + k; if (*t == ' ') t++;
				sv *x = sv_obj(); sv_set(x, "ok", sv_bool(0)); sv_set(x, "code", sv_num(strtod(d, NULL))); sv_set(x, "text", sv_str(t)); sv_push(rep, x);
			}
		}
	}
	return r;
}
const char *led_judge(sv *parsed, int ncalls, int nload, const char **detail)
{
	sv *R = sv_get(parsed, "replies");
	*detail = NULL;
	if (sv_len(R) != ncalls + nload) { *detail = ar_printf("reply-count %d expected %d", sv_len(R), ncalls + nload); return "error"; }
	if (nload == 1 && !sv_getb(sv_at(R, 0), "ok")) {
		sv *r0 = sv_at(R, 0);
		if (sv_n(sv_get(r0, "code"), 0) == -8) { *detail = sv_gets(r0, "text"); return "need-file"; }
		*detail = ar_printf("load: %s %s", NUMTXT(sv_n(sv_get(r0, "code"), 0)), sv_gets(r0, "text") ? sv_gets(r0, "text") : "nil");
		return "error";
	}
	sbuf e = { 0 }; int ne = 0;
	for (int i = nload; i < sv_len(R); i++) {
		sv *x = sv_at(R, i);
		if (!sv_getb(x, "ok")) {
			const char *t = sv_gets(x, "text");
			if (sv_n(sv_get(x, "code"), 0) == -1 && t && strstr(t, "not allowed")) { *detail = t; return "not-allowed"; }
			sb_printf(&e, "%scall %d: ERR %s %s", ne++ ? "; " : "", i - nload + 1, NUMTXT(sv_n(sv_get(x, "code"), 0)), t ? t : "nil");
		} else {
			double v = sv_n(sv_get(x, "value"), 0);
			if (v < 0) { int k = (int)-v; sb_printf(&e, "%scall %d: %s", ne++ ? "; " : "", i - nload + 1, (v == floor(v) && k >= 1 && k <= 6) ? ERRS[k] : NUMTXT(v)); }
		}
	}
	if (ne) { *detail = sb_done(&e); return "error"; }
	return "ok";
}
sv *led_cron_lines(sv *cfg, const char *cmd)
{
	sv *L = sv_arr();
	sv_push(L, sv_strf("*/10 * * * * %s check %s", cmd, LED_CRON_TAG));
	int a = led_hhmm(sv_gets(cfg, "night_start")), b = led_hhmm(sv_gets(cfg, "night_end"));
	if (a >= 0 && b >= 0) {
		sv_push(L, sv_strf("%d %d * * * %s apply %s", a % 60, (a - a % 60) / 60, cmd, LED_CRON_TAG));
		sv_push(L, sv_strf("%d %d * * * %s apply %s", b % 60, (b - b % 60) / 60, cmd, LED_CRON_TAG));
	}
	return L;
}
char *led_merge_crontab(const char *text, sv *lines)
{
	sbuf b = { 0 }; int n = 0;
	sb_puts(&b, "");
	for (const char *p = text ? text : ""; *p;) {
		const char *e = strchr(p, '\n'); size_t len = e ? (size_t)(e - p) : strlen(p);
		char *l = ar_strndup(p, len);
		p += len + (e ? 1 : 0);
		if (!len || strstr(l, LED_CRON_TAG)) continue;
		sb_printf(&b, "%s%s", n++ ? "\n" : "", l);
	}
	for (int i = 0; i < sv_len(lines); i++) sb_printf(&b, "%s%s", n++ ? "\n" : "", sv_s(sv_at(lines, i)));
	if (n) sb_puts(&b, "\n");
	return sb_done(&b);
}
sv *led_status_params(sv *cfg, int night)
{
	sv *o = sv_obj();
	sv_set(o, "night", sv_str(night ? "1" : "0"));
	sv_set(o, "night_fault", sv_str(val_is(sv_get(cfg, "night_status"), "fault") ? "1" : "0"));
	return o;
}
