/* npud owns SFP configuration and the kernel EEPROM cache. The SFP service is part of the
 * agent, reached through the channel (whose hello checks the agent version). */
#include "daemon.h"
#include "sfp_eeprom.h"
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#define SFP_TTL 5

static lt *channel(npud_ctx *x, const char *b, int *rc)
{
	lt *out = NULL;
	*rc = npuchan_run(&x->chan, "run", b, &out);
	return out;
}

static int eeprom_exchange(void *ud, const char *request, char **reply)
{
	int rc;
	lt *out = channel(ud, request, &rc);
	const char *line = lt_isstr(out) ? strchr(lt_s(out), '\n') : NULL;
	*reply = line ? strdup(line + 1) : NULL;
	lt_unref(out);
	return rc || !*reply ? -EIO : 0;
}
static lt *eeprom_of(npud_ctx *x, const char *cage, unsigned expected, lt **a2)
{
	unsigned char bytes[512];
	unsigned generation = 0;
	*a2 = NULL;
	if (ml2_sfp_eeprom(eeprom_exchange, x, cage, bytes, &generation) || generation != expected)
		return NULL;
	*a2 = lt_strn((const char *)bytes + 256, 256);
	return lt_strn((const char *)bytes, 256);
}

/* ethtool -m provider: give the kernel the EEPROM when the module changed */
static void feed_kernel(npud_ctx *x, const lt *views)
{
	if (!x->sfp_proc[0] || !x->io->access(x->io, x->sfp_proc)) return;
	char sp[300]; snprintf(sp, sizeof(sp), "%s/sfp-kernel.json", x->state_dir);
	lt *raw = npud_read(x, sp);
	lt *seen = lt_isstr(raw) ? lt_json_parse(lt_s(raw), lt_slen(raw)) : NULL;
	lt_unref(raw);
	if (!lt_istab(seen)) { lt_unref(seen); seen = lt_tab(); }
	for (size_t i = 1; i <= lt_len(views); i++) {
		lt *v = lt_geti(views, (double)i);
		int present = lt_truthy(lt_get(v, "present"));
		lt *key = present ? lt_tostring(lt_get(v, "gen")) : lt_str("absent");
		char pp[300]; snprintf(pp, sizeof(pp), "%s/%s", x->sfp_proc, lt_gets(v, "port"));
		if (x->io->access(x->io, pp) && !lt_eq(lt_get(seen, lt_gets(v, "port")), key)) {
			lt *blob = NULL;
			if (present) {
				lt *a2; lt *a0 = eeprom_of(x, lt_gets(v, "cage"), (unsigned)strtoul(lt_s(key), NULL, 10), &a2);
				if (a0) blob = sfp_blob(1, a0, lt_truthy(lt_get(v, "ddm")) ? a2 : NULL);
				else {
					lt *absent = sfp_blob(0, NULL, NULL);
					x->io->write(x->io, pp, absent);
					lt_unref(absent);
					lt_sets(v, "eeprom_error", "read-failed-or-module-changed");
				}
				lt_unref(a0); lt_unref(a2);
			} else blob = sfp_blob(0, NULL, NULL);
			if (blob && !x->io->write(x->io, pp, blob)) lt_set(seen, lt_gets(v, "port"), lt_ref(key));
			lt_unref(blob);
		}
		lt_unref(key);
	}
	char *js = lt_json_str(seen);
	npud_write(x, sp, js);
	free(js); lt_unref(seen);
}

lt *sfpd_status(npud_ctx *x, int fresh)
{
	double now = x->io->now(x->io);
	if (!fresh && x->sfp && lt_hasn(x->sfp, "updated") && now - lt_getn(x->sfp, "updated", 0) < SFP_TTL && now >= lt_getn(x->sfp, "updated", 0))
		return lt_ref(x->sfp);
	lt *BD = board_active();
	lt *all = sfp_cages(BD), *cages = lt_tab();
	/* switch cages need the chip driver; NPU cages do not */
	int chip = lt_truthy(lt_get(BD, "asic_driver"));
	for (size_t i = 1; i <= lt_len(all); i++) { lt *g = lt_geti(all, (double)i); if (chip || lt_truthy(lt_get(g, "npu"))) lt_push(cages, lt_ref(g)); }
	lt_unref(all);
	lt *r = lt_tab();
	if (lt_len(cages) == 0) {
		lt_set(r, "ok", LT_TRUE); lt_set(r, "ports", lt_tab()); lt_sets(r, "reason", "board-without-sfp-cages");
		lt_unref(cages);
		return r;
	}
	lt *configs = lt_tab(), *warn = lt_tab();
	for (size_t i = 1; i <= lt_len(cages); i++) {
		const char *port = lt_gets(lt_geti(cages, (double)i), "port");
		lt *sec = lt_tab();
		static const char *o[] = { "sfp_serdes", "sfp_an", "sfp_tx_disable", NULL };
		for (int k = 0; o[k]; k++) lt_set(sec, o[k], lt_copy(conf_get(x->cf, port, o[k])));
		lt *w, *c = sfp_port_config(sec, &w);
		const lt *g = lt_geti(cages, (double)i);
		if (lt_truthy(lt_get(g, "npu"))) {
			/* NPU cages have no chip SERDES; sfp_speed/sfp_an set the host side (sfpd_speed), not the agent */
			if (strcmp(lt_gets(c, "serdes"), "auto")) lt_pushs(w, "sfp_serdes applies to switch cages only, using auto");
			lt_sets(c, "serdes", "auto"); lt_sets(c, "an", "auto");
			int sp, an;
			sfp_manual(x, g, port, &sp, &an, w);
		} else if (conf_get(x->cf, port, "sfp_speed")) lt_pushs(w, "sfp_speed applies to NPU cages only");
		lt_set(configs, port, c);
		for (size_t j = 1; j <= lt_len(w); j++) lt_push(warn, lt_strf("%s: %s", port, lt_s(lt_geti(w, (double)j))));
		lt_unref(w); lt_unref(sec);
	}
	lt *b = sfp_batch(cages, configs);
	int rc;
	lt *outp = channel(x, lt_s(b), &rc);
	lt_unref(b);
	lt *e2;
	lt *recs = sfp_collect(outp, &e2);
	if (lt_empty(recs)) {
		lt_set(r, "ok", LT_FALSE);
		if (rc == NPUCHAN_RC_TRANSPORT || rc == NPUCHAN_RC_VERSION || rc == NPUCHAN_RC_UNSUPPORTED) lt_set(r, "error", lt_ref(outp));
		else lt_set(r, "error", e2 ? lt_ref(e2) : lt_strf("channel failed (rc %d)", rc));
		lt_setn(r, "updated", now);
		lt_unref(e2); lt_unref(recs); lt_unref(outp);
		goto out;
	}
	lt_unref(e2); lt_unref(outp);
	lt *views = lt_tab();
	for (size_t i = 1; i <= lt_len(cages); i++) {
		lt *g = lt_geti(cages, (double)i);
		lt *t = lt_get(recs, lt_gets(g, "cage"));
		if (!t) continue;
		lt *v = sfp_view_cage(t, lt_get(g, "port"), lt_truthy(lt_get(g, "npu")));
		lt_set(v, "gen", lt_copy(lt_get(t, "gen")));
		lt_set(v, "speed", lt_copy(lt_get(x->spd_view, lt_gets(g, "port"))));
		lt_push(views, v);
	}
	lt_unref(recs);
	for (size_t i = 1; i <= lt_len(views); i++) {
		const char *na = lt_gets(lt_geti(views, (double)i), "netagent_2500");
		if (!na) continue;
		lt_sets(r, "netagent_2500", na);
		if (strcmp(na, x->na2500) && strcmp(na, "pending") && x->syslog) {
			char b[120];
			if (!strcmp(na, "applied")) snprintf(b, sizeof b, "sfp: NetAgent takes 2500 on the SFP+ ports");
			else snprintf(b, sizeof b, "sfp: NetAgent 2500 fix not applied (%s): SFP+ ports up to 1000/10000", na);
			x->syslog(x, strcmp(na, "applied") ? LOG_WARNING : LOG_INFO, b);
		}
		snprintf(x->na2500, sizeof x->na2500, "%s", na);
		break;
	}
	lt_set(r, "ok", LT_TRUE);
	lt_set(r, "ports", lt_ref(views));
	lt_sets(r, "channel", "rpc");
	lt_set(r, "config_warnings", lt_ref(warn));
	lt_setn(r, "updated", now);
	feed_kernel(x, views);
	lt_unref(views);
out:
	lt_unref(cages); lt_unref(configs); lt_unref(warn);
	if (lt_truthy(lt_get(r, "ok"))) { lt_unref(x->sfp); x->sfp = lt_ref(r); }   /* sfpctl caches successes only */
	return r;
}

int sfpd_apply(npud_ctx *x)
{
	lt *r = sfpd_status(x, 1);
	int ok = lt_truthy(lt_get(r, "ok"));
	if (!ok && x->syslog) { char b[600]; snprintf(b, sizeof(b), "sfp apply failed: %s", lt_gets(r, "error") ? lt_gets(r, "error") : "?"); x->syslog(x, LOG_ERR, b); }
	lt_unref(r);
	return ok ? 0 : -1;
}

/* ---- host-side speed of the NPU SFP+ cages (sfp_speed.c) ---- */

#define MODULE_POLL_S 10   /* a module change is seen only in the agent's status */

static int is1(lt *v) { int r = lt_isstr(v) && lt_s(v)[0] == '1'; lt_unref(v); return r; }

/* switchd <port> sfp_speed / sfp_an of an NPU cage, as far as the board lists them for the cage.
 * Returns 1 when either is set (manual). */
int sfp_manual(npud_ctx *x, const lt *cage, const char *port, int *speed, int *an, lt *warn)
{
	const lt *caps = lt_get(cage, "sfp");
	*speed = 0; *an = 0;
	lt *v = conf_get(x->cf, port, "sfp_speed");
	const char *s = lt_isstr(v) ? lt_s(v) : NULL;
	if (s && *s && strcmp(s, "auto")) {
		const lt *l = lt_get(caps, "speeds");
		for (size_t i = 1; i <= lt_len(l); i++) if (atoi(s) > 0 && lt_n(lt_geti(l, (double)i)) == atoi(s)) *speed = atoi(s);
		if (!*speed && warn) lt_push(warn, lt_strf("sfp_speed=%s not supported by this cage, using auto", s));
	}
	v = conf_get(x->cf, port, "sfp_an");
	s = lt_isstr(v) ? lt_s(v) : NULL;
	if (s && *s && strcmp(s, "auto")) {
		const lt *l = lt_get(caps, "an");
		int ok = 0;
		for (size_t i = 1; i <= lt_len(l); i++) if (lt_isstr(lt_geti(l, (double)i)) && !strcmp(lt_s(lt_geti(l, (double)i)), s)) ok = 1;
		if (ok && !strcmp(s, "on")) *an = 1;
		else if (ok && !strcmp(s, "off")) *an = 2;
		else if (warn) lt_push(warn, lt_strf("sfp_an=%s not supported by this cage, using auto", s));
	}
	return *speed || *an;
}

/* speed and autoneg of the port's OpenWrt device section, the speed as far as the board lists it for the
 * cage. netifd's own request is one message; a speed change needs the two steps of sfp_speed.c apply().
 * Returns 1 when either is set. */
static int net_manual(const lt *devs, const lt *cage, const char *port, int *speed, int *an)
{
	const lt *l = lt_get(lt_get(cage, "sfp"), "speeds");
	*speed = 0; *an = 0;
	for (size_t i = 1; i <= lt_len(devs); i++) {
		const lt *d = lt_geti(devs, (double)i);
		const char *n = lt_gets(d, "name"), *s = lt_gets(d, "speed"), *a = lt_gets(d, "autoneg");
		if (!n || strcmp(n, port)) continue;
		for (size_t k = 1; s && k <= lt_len(l); k++) if (lt_n(lt_geti(l, (double)k)) == atoi(s)) *speed = atoi(s);
		if (a && *a) *an = !strcmp(a, "1") || !strcmp(a, "true") || !strcmp(a, "on") || !strcmp(a, "yes") || !strcmp(a, "enabled") ? 1 : 2;
	}
	return *speed || *an;
}

static lt *port_view(const lt *sfp, const char *port)
{
	lt *ps = lt_get(sfp, "ports");
	for (size_t i = 1; i <= lt_len(ps); i++) {
		const char *p = lt_gets(lt_geti(ps, (double)i), "port");
		if (p && !strcmp(p, port)) return lt_geti(ps, (double)i);
	}
	return NULL;
}

static const char *if_name(unsigned i)
{
	static const char *const n[] = { "25gbase-r", "10gbase-r", "5gbase-r", "2500base-x", "sgmii", "1000base-x", "100base-x" };
	for (int k = 0; k < 7; k++) if (i == 1u << k) return n[k];
	return "?";
}

static lt *speed_view(const spd_cage *c, const spd_in *in, int net)
{
	lt *v = lt_tab(), *w = lt_tab();
	lt_sets(v, "source", net ? "forced" : in->man_speed || in->man_an ? "manual" : "auto");
	if (c->state) lt_sets(v, "state", c->state);
	if (c->module[0]) {
		lt *l = lt_tab();
		for (unsigned i = 1; i <= SPD_IF_100BASEX; i <<= 1) if (c->mod.ifaces & i) lt_pushs(l, if_name(i));
		lt_set(v, "module_interfaces", l);
		if (c->mod.quirk) lt_sets(v, "quirk", spd_quirk_name(c->mod.quirk));
		if (c->ncand) { lt_setn(v, "target", c->cand[c->idx].speed); lt_set(v, "target_autoneg", lt_bool(c->cand[c->idx].an)); }
		lt_setn(v, "switches", c->switches);
		if (c->capped) lt_pushs(w, "2500base-x-unavailable");
		else if (c->unsupported) lt_pushs(w, "module-not-supported");
	}
	if (c->applied.speed) { lt_setn(v, "speed", c->applied.speed); lt_set(v, "autoneg", lt_bool(c->applied.an)); }
	if (in->carrier && in->link.speed) {
		lt_setn(v, "link_speed", in->link.speed); lt_set(v, "link_autoneg", lt_bool(in->link.an));
		if (c->ncand && in->link.speed != c->cand[c->idx].speed) lt_pushs(w, "speed-mismatch");
	}
	lt_set(v, "warnings", w);
	return v;
}

static void slog(npud_ctx *x, int prio, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void slog(npud_ctx *x, int prio, const char *fmt, ...)
{
	char b[300];
	va_list ap;
	va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
	if (x->syslog) x->syslog(x, prio, b);
}

static const char *s_or(const lt *t, const char *k) { const char *s = lt_gets(t, k); return s ? s : ""; }

double sfpd_speed(npud_ctx *x)
{
	lt *all = sfp_cages(board_active()), *cages = lt_tab();
	for (size_t i = 1; i <= lt_len(all); i++) if (lt_truthy(lt_get(lt_geti(all, (double)i), "npu"))) lt_push(cages, lt_ref(lt_geti(all, (double)i)));
	lt_unref(all);
	size_t n = lt_len(cages) < 4 ? lt_len(cages) : 4;
	if (!n) { lt_unref(cages); return 0; }
	double now = x->io->now(x->io), mono = x->uptime(x), wake = 0;   /* probe timing on the monotonic clock */
	conf_forget(x->cf, "network");
	lt *devs = conf_sections(x->cf, "network", "device");
	spd_in in[4];
	int net[4] = { 0 };
	memset(in, 0, sizeof in);
	int up = 0;
	for (size_t i = 0; i < n; i++) {
		const char *port = lt_gets(lt_geti(cages, (double)(i + 1)), "port");
		char p[96];
		const lt *g = lt_geti(cages, (double)(i + 1));
		/* the cage's own options (switchd) come first, then the port's device section */
		net[i] = !sfp_manual(x, g, port, &in[i].man_speed, &in[i].man_an, NULL) && net_manual(devs, g, port, &in[i].man_speed, &in[i].man_an);
		snprintf(p, sizeof p, "/sys/class/net/%s/flags", port);
		lt *fl = npud_read(x, p);
		in[i].admin_up = lt_isstr(fl) && (strtol(lt_s(fl), NULL, 16) & 1);
		lt_unref(fl);
		snprintf(p, sizeof p, "/sys/class/net/%s/carrier", port);
		in[i].carrier = in[i].admin_up && is1(npud_read(x, p));
		up |= in[i].admin_up;
	}
	/* the module matters only on a port that is up */
	int pending = !strcmp(x->na2500, "pending");
	if (up && (!x->sfp || pending || now - lt_getn(x->sfp, "updated", 0) >= MODULE_POLL_S)) lt_unref(sfpd_status(x, pending));
	if (!x->spd_view) x->spd_view = lt_tab();
	for (size_t i = 0; i < n; i++) {
		const char *port = lt_gets(lt_geti(cages, (double)(i + 1)), "port");
		lt *v = port_view(x->sfp, port);
		spd_cage *c = &x->spd[i];
		char module[96];
		snprintf(module, sizeof module, "%s/%s/%s/%s", s_or(v, "vendor"), s_or(v, "pn"), s_or(v, "sn"), s_or(v, "gen"));
		in[i].present = v && lt_truthy(lt_get(v, "present"));
		in[i].module = module;
		const char *na = lt_gets(v, "netagent_2500");
		in[i].avail2500 = na && !strcmp(na, "applied");
		/* the agent has not looked at NetAgent yet: the choice waits for it */
		if (na && !strcmp(na, "pending") && in[i].present) { if (!wake || wake > 1) wake = 1; continue; }
		if (in[i].carrier && x->link_get(x, port, &in[i].link)) in[i].link.speed = 0;
		/* no module facts yet (NPU channel not up): nothing to decide */
		if (!v) { if (in[i].admin_up) wake = MODULE_POLL_S; continue; }
		/* the EEPROM once per module, as the kernel reads it at insertion; a failed read (module changed,
		 * EEPROM not read by the agent yet) is retried with the next status */
		if (in[i].present && in[i].admin_up && strcmp(x->spd_ee[i].module, module)) {
			lt *g = lt_tostring(lt_get(v, "gen")), *a2;
			lt *a0 = eeprom_of(x, lt_gets(v, "cage"), (unsigned)strtoul(lt_s(g), NULL, 10), &a2);
			lt_unref(g);
			if (a0) { memcpy(x->spd_ee[i].a0, lt_s(a0), 128); snprintf(x->spd_ee[i].module, sizeof x->spd_ee[i].module, "%s", module); }
			lt_unref(a0); lt_unref(a2);
		}
		in[i].a0 = !strcmp(x->spd_ee[i].module, module) ? x->spd_ee[i].a0 : NULL;
		const char *was = c->state;
		spd_mode m;
		double w;
		if (spd_step(c, &in[i], mono, &m, &w)) {
			if (x->link_set(x, port, m)) slog(x, LOG_ERR, "sfp: %s speed %d autoneg %s request failed", port, m.speed, m.an ? "on" : "off");
			else slog(x, LOG_INFO, "sfp: %s speed %d autoneg %s (%s)", port, m.speed, m.an ? "on" : "off",
			          c->man_speed || c->man_an ? "manual" : c->mod.quirk ? spd_quirk_name(c->mod.quirk) : "module eeprom");
		}
		if (was != c->state && !strcmp(c->state, "linked"))
			slog(x, LOG_NOTICE, "sfp: %s link up at %d autoneg %s", port, in[i].link.speed, in[i].link.an ? "on" : "off");
		else if (was != c->state && !strcmp(c->state, "no-link"))
			slog(x, LOG_WARNING, "sfp: %s no link at %d autoneg %s", port, c->applied.speed, c->applied.an ? "on" : "off");
		else if (was != c->state && !strcmp(c->state, "unsupported"))
			slog(x, LOG_WARNING, "sfp: %s module %s %s has no interface mode in common with the port", port, s_or(v, "vendor"), s_or(v, "pn"));
		if (w > 0 && (!wake || w < wake)) wake = w;
		if (in[i].admin_up && (!wake || wake > MODULE_POLL_S)) wake = MODULE_POLL_S;
		lt_set(x->spd_view, port, speed_view(c, &in[i], net[i]));
		if (v) lt_set(v, "speed", lt_copy(lt_get(x->spd_view, port)));
	}
	lt_unref(devs); lt_unref(cages);
	return wake;
}
