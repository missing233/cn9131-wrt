/* Configuration layer (see config.h). Backend-independent; the product backend is config_uci.c. */
#include "config.h"
#include "common.h"
#include <stdio.h>
#include <stdlib.h>

static const char *TYPES[] = { "daemon", "l2", "port", "asic_vlan", "mirror", "static_mac", "lag", "qos", "wan_qos", "led", NULL };

sv *cfg_switchd(cfg_loader *l, sv *warnings)
{
	int missing = 0;
	sv *r = l->load(l, "switchd", &missing);
	if (!r) swd_fail("switchd: /etc/config/switchd missing");
	sv *v = sv_get(r, "values");
	int n; const char **k = sv_sorted_keys(v, &n);
	for (int i = 0; warnings && i < n; i++) {
		const char *type = sv_gets(sv_get(v, k[i]), ".type");
		int known = 0;
		for (int t = 0; TYPES[t] && !known; t++) known = streq(type, TYPES[t]);
		if (!known) sv_push(warnings, sv_strf("switchd.%s: unknown section type %s (ignored)", k[i], type ? type : "nil"));
		else if (streq(type, "port") && sv_get(sv_get(v, k[i]), "led"))
			sv_push(warnings, sv_strf("switchd.%s: option led is retired, set port lamps in /etc/config/system (ignored)", k[i]));
	}
	return r;
}

/* Replies that crossed ubus may carry an empty object as an empty array. */
static sv *as_obj(sv *v) { return sv_is(v, SV_ARR) && sv_len(v) == 0 ? sv_obj() : v; }

sv *cfg_reply(sv *reply, const char *what)
{
	if (!sv_istable(reply) || !sv_istable(sv_get(reply, "values")) || (sv_is(sv_get(reply, "values"), SV_ARR) && sv_len(sv_get(reply, "values"))))
		swd_fail("plan: %s must be a uci get reply {values={...}}", what);
	sv *r = sv_obj(), *values = sv_obj(), *in = sv_get(reply, "values");
	for (int i = 0; i < sv_nkeys(in); i++) {
		sv *s = as_obj(sv_val(in, i));
		if (!sv_is(s, SV_OBJ)) swd_fail("plan: %s section %s is not a table", what, sv_key(in, i));
		sv_set(values, sv_key(in, i), sv_copy(s));
	}
	sv_set(r, "values", values);
	return r;
}

sv *cfg_overlay(sv *reply, sv *changes, const char *what)
{
	sv *r = reply ? cfg_reply(reply, what) : NULL;
	if (sv_isnil(changes)) return r;
	changes = as_obj(changes);
	if (!sv_is(changes, SV_OBJ)) swd_fail("plan: changes.%s must be a table of sections", what);
	if (!r) { r = sv_obj(); sv_set(r, "values", sv_obj()); }
	sv *values = sv_get(r, "values");
	int next = 0;
	for (int i = 0; i < sv_nkeys(values); i++) { int x = (int)sv_n(sv_get(sv_val(values, i), ".index"), -1); if (x >= next) next = x + 1; }
	int n; const char **k = sv_sorted_keys(changes, &n);
	for (int i = 0; i < n; i++) {
		const char *name = k[i];
		sv *c = as_obj(sv_get(changes, name));
		if (sv_is(c, SV_BOOL) && !c->u.b) { sv_set(values, name, NULL); continue; }
		if (!sv_is(c, SV_OBJ)) swd_fail("plan: changes.%s.%s must be false or a table of options", what, name);
		sv *s = sv_get(values, name);
		if (!s) {
			const char *type = sv_gets(c, ".type");
			if (!type || !*type) swd_fail("plan: changes.%s.%s: new section needs .type", what, name);
			s = sv_obj();
			sv_set(s, ".anonymous", sv_bool(0));
			sv_set(s, ".type", sv_str(type));
			sv_set(s, ".name", sv_str(name));
			sv_set(s, ".index", sv_num(next++));
			sv_set(values, name, s);
		}
		for (int j = 0; j < sv_nkeys(c); j++) {
			const char *opt = sv_key(c, j);
			sv *v = sv_val(c, j);
			if (opt[0] == '.') continue;
			/* uci semantics: an empty value deletes the option */
			if ((sv_is(v, SV_BOOL) && !v->u.b) || (sv_is(v, SV_STR) && !*sv_s(v)) || (sv_is(v, SV_ARR) && sv_len(v) == 0)) { sv_set(s, opt, NULL); continue; }
			if (sv_is(v, SV_NUM)) v = sv_str(NUMTXT(v->u.n));
			if (!sv_is(v, SV_STR) && !sv_is(v, SV_ARR)) swd_fail("plan: changes.%s.%s.%s must be a string or a list", what, name, opt);
			if (sv_is(v, SV_ARR)) for (int x = 0; x < sv_len(v); x++) if (!sv_is(sv_at(v, x), SV_STR)) swd_fail("plan: changes.%s.%s.%s: list items must be strings", what, name, opt);
			sv_set(s, opt, sv_copy(v));
		}
	}
	return r;
}
