/* Boot status lamp: green blink while booting, steady green once the
 * management channel, the chip plan and npud are all up, red blink on a failure or when they are still
 * missing after BL_TIMEOUT. Pending netifd interfaces and WANs npud refuses to accelerate only delay "ready"
 * until the timeout: a WAN that cannot connect or forwards in software is not a device fault. A latched fault (leds fault) owns the lamp and is not touched. */
#include "boot_led.h"
#include <stdio.h>
#include <string.h>
#include <dirent.h>

int bl_step(bl_state *s, const bl_signals *in)
{
	int was = s->state;
	int plan = (s->reached && in->plan == BL_FAIL) ? BL_OK : in->plan;   /* a configuration error after boot keeps the lamp */
	int fail = in->chan == BL_FAIL || in->npud == BL_FAIL || plan == BL_FAIL || plan == BL_DEVFAIL;
	int ok = in->chan == BL_OK && in->npud == BL_OK && plan == BL_OK;
	int late = in->since >= BL_TIMEOUT;
	int next;

	if (fail) next = BLS_FAULT;
	else if (ok) next = (in->ifaces || s->reached || late) ? BLS_READY : BLS_BOOTING;
	/* after boot a pending signal is a reload or a recompute settling: npud and the channel watch report
	 * a lasting failure as BL_FAIL, so only that turns the lamp red */
	else next = s->reached ? BLS_READY : late ? BLS_FAULT : BLS_BOOTING;
	if (next == BLS_READY) s->reached = 1;
	if (late && !s->timed_out) s->timed_out = 1;
	s->state = next;
	return next != was;
}

static int ends(const char *s, const char *t) { size_t a = strlen(s), b = strlen(t); return a > b && !strcmp(s + a - b, t); }
int bl_npud_items(const char *const *items, int n, int *wan)
{
	int r = BL_OK;
	*wan = 0;
	for (int i = 0; i < n; i++) {
		if (ends(items[i], ":failed")) r = BL_FAIL;
		else if (ends(items[i], ":wan")) *wan = 1;
		else if (r == BL_OK) r = BL_WAIT;
	}
	return r;
}

int bl_pattern(int state)
{
	return state == BLS_READY ? BLP_GREEN_ON : state == BLS_FAULT ? BLP_RED_BLINK : BLP_GREEN_BLINK;
}

static int set(const char *led, const char *attr, const char *val, bl_writer wr, void *ud)
{
	char p[128];
	if (!led) return 0;
	snprintf(p, sizeof p, "/sys/class/leds/%s/%s", led, attr);
	return wr(p, val, ud);
}

int bl_apply(int pattern, int fault_latched, const char *green, const char *red, bl_writer wr, void *ud)
{
	if (fault_latched) return 0;
	const char *on = pattern == BLP_RED_BLINK ? red : green, *off = pattern == BLP_RED_BLINK ? green : red;
	int n = 0;
	/* the other colour goes dark first: the lamp never shows red and green together */
	n += set(off, "trigger", "none", wr, ud);
	n += set(off, "brightness", "0", wr, ud);
	if (pattern == BLP_GREEN_ON) {
		n += set(on, "trigger", "none", wr, ud);
		n += set(on, "brightness", "1", wr, ud);
	} else {
		n += set(on, "trigger", "timer", wr, ud);   /* default delays = the MCU hardware blink */
	}
	return n;
}

int bl_find_status(const char *dir, char *green, char *red, size_t n)
{
	DIR *d = opendir(dir);
	if (!d) return 0;
	green[0] = red[0] = 0;
	struct dirent *e;
	while ((e = readdir(d))) {
		if (!green[0] && ends(e->d_name, ":green:status")) snprintf(green, n, "%s", e->d_name);
		if (!red[0] && ends(e->d_name, ":red:status")) snprintf(red, n, "%s", e->d_name);
	}
	closedir(d);
	return green[0] && red[0];
}
