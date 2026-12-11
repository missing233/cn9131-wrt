/* Passthrough runner: plans every rule kind from /etc/config/passthrough and keeps the agent in step. */
#include "passthrough.h"
#include "pppoe_pt.h"
#include "t4_pt.h"
#include <stdio.h>
#include <string.h>

static const pt_kind *const kinds[] = { &ppt_pppoe, &ppt_t4, &ppt_relay };
#define NKIND (sizeof kinds / sizeof *kinds)
/* Known to be off in the agent; until then (npud start: the agent may carry a table) each kind is checked. */
static int known_off[NKIND];

/* Interfaces from the configuration, not netifd's dump: a PPPoE interface that is down or
 * redialling has no device there, and its passthrough must not stop with it. */
lt *passthrough_ifaces(npud_ctx *x)
{
	conf_forget(x->cf, "network");
	lt *net = conf_sections(x->cf, "network", "interface"), *t = lt_tab(), *ifs = lt_tab();
	lt_set(t, "interface", ifs);
	for (size_t i = 1; i <= lt_len(net); i++) {
		lt *s = lt_geti(net, (double)i), *e = lt_tab();
		lt_set(e, "interface", lt_copy(lt_get(s, ".name"))); lt_set(e, "device", lt_copy(lt_get(s, "device")));
		lt_push(ifs, e);
	}
	lt_unref(net);
	lt *devs = conf_sections(x->cf, "network", "device");
	lt_set(t, "device", devs ? devs : lt_tab());
	return t;
}

static const char *line_of(const lt *lines, size_t i) { const char *s = lt_s(lt_geti(lines, (double)i)); return s ? s : "missing reply"; }

/* pre: the status reply when the caller has read it already (taken over) */
static void run_kind(npud_ctx *x, const pt_kind *K, lt *P, int *off, const ppt_facts *f, lt *pre)
{
	int on = lt_truthy(lt_get(P, "on"));
	if (!on && *off) { lt_unref(pre); return; }
	/* a down channel is the session recovery's to probe */
	if (!x->chan.up) { lt_unref(pre); lt_sets(P, "error", "npu channel down"); return; }
	lt *err = NULL, *lines = pre ? pre : rss_batch(x, K->status_cmd, &err);
	lt *st = lines ? K->state(lt_geti(lines, 1)) : NULL;
	if (lines && !st) err = lt_strf("%s: %s", K->type, line_of(lines, 1));
	if (st && strcmp(lt_s(st), lt_gets(P, "want"))) {
		lt *r = rss_batch(x, lt_gets(P, "lines"), &err);
		for (size_t i = 1; r && i <= lt_len(r); i++)
			if (strncmp(line_of(r, i), "OK ", 3) || !strncmp(line_of(r, i), "OK -", 4)) {
				err = lt_strf("%s passthrough programming failed: %s", K->type, line_of(r, i));
				break;
			}
		if (r && !err) {
			char m[96]; snprintf(m, sizeof m, "%s passthrough: %s", K->type, on ? "programmed" : "off");
			x->syslog(x, 5, m);
			lt_unref(lines); lines = rss_batch(x, K->status_cmd, &err);
		}
		lt_unref(r);
	}
	lt_unref(st);
	if (!err) *off = !on;
	if (lines) lt_set(P, "status", lt_copy(lt_geti(lines, 1)));
	lt_unref(lines);
	if (err) { lt_set(P, "error", err); return; }
	if (K->refresh) K->refresh(x, P, f);
}

/* An NPU line port passes only frames for its own MAC up to the agent unless its device is promiscuous: the
 * PP2 parser follows the device's receive mode. Passthrough frames are addressed to the clients and the BRAS,
 * so each device a plan lists holds one promiscuity reference, whatever the agent's state. A deleted device
 * took its reference with it; one created again under the name has a new index. held: device -> index. */
static lt *held;
static void promisc_hold(const lt *plans, const ppt_facts *f)
{
	lt *want = lt_tab(), *gone = lt_tab(), *k, *v;
	size_t it = 0;
	while (lt_next(plans, &it, &k, &v)) {
		lt *l = lt_get(v, "promisc");
		for (size_t i = 1; i <= lt_len(l); i++) lt_setk(want, lt_copy(lt_geti(l, (double)i)), LT_TRUE);
	}
	if (!held) held = lt_tab();
	it = 0;
	while (lt_next(held, &it, &k, &v)) if (!lt_getk(want, k) || f->ifindex(f->ud, lt_s(k)) != (int)lt_n(v)) lt_push(gone, lt_copy(k));
	for (size_t i = 1; i <= lt_len(gone); i++) {
		lt *n = lt_geti(gone, (double)i);
		f->promisc(f->ud, (int)lt_n(lt_getk(held, n)), 0);
		lt_setk(held, lt_copy(n), NULL);
	}
	it = 0;
	while (lt_next(want, &it, &k, &v)) {
		int idx = lt_getk(held, k) ? 0 : f->ifindex(f->ud, lt_s(k));
		if (idx && !f->promisc(f->ud, idx, 1)) lt_setk(held, lt_copy(k), lt_num(idx));
	}
	lt_unref(want); lt_unref(gone);
}

lt *passthrough_step(npud_ctx *x, const ppt_facts *f)
{
	lt *ifaces = passthrough_ifaces(x), *out = lt_tab();
	for (size_t k = 0; k < NKIND; k++) {
		lt *secs = kinds[k]->source ? kinds[k]->source(x) : conf_sections(x->cf, "passthrough", kinds[k]->type);
		lt *P = kinds[k]->plan(secs, ifaces, f), *pre = NULL;
		/* t4-ppp and t4-dleg only for an agent that takes them (an older npucmdd refuses the whole batch and
		 * the channel with it): without v=2 in its t4-status those instances are planned as unsupported */
		if (kinds[k] == &ppt_t4 && lt_truthy(lt_get(P, "v2")) && x->chan.up) {
			lt *err = NULL;
			pre = rss_batch(x, kinds[k]->status_cmd, &err);
			if (!pre) { lt_set(P, "error", err ? err : lt_str("t4 status unavailable")); lt_unref(secs); lt_set(out, kinds[k]->type, P); continue; }
			lt_unref(err);
			if (!t4_v2(lt_geti(pre, 1))) { ppt_facts o = *f; o.t4_v1 = 1; lt_unref(P); P = kinds[k]->plan(secs, ifaces, &o); }
		}
		lt_unref(secs);
		run_kind(x, kinds[k], P, &known_off[k], f, pre);
		lt_set(out, kinds[k]->type, P);
	}
	promisc_hold(out, f);
	lt_unref(ifaces);
	return out;
}

void passthrough_strip(lt *plan)
{
	static const char *const internal[] = { "lines", "want", "attach", "downstream", "dbridge", "dwan", "wbridge", "promisc" };
	for (size_t i = 0; i < sizeof internal / sizeof *internal; i++) lt_set(plan, internal[i], NULL);
}
