/* libuci backend of the configuration layer: a package as a uci get reply {values={...}}. */
#include "config.h"
#include "common.h"
#include <stdio.h>
#include <stdlib.h>
#include <uci.h>

static sv *uci_load_pkg(cfg_loader *l, const char *package, int *missing)
{
	struct uci_context *ctx = uci_alloc_context();
	if (!ctx) swd_fail("uci: out of memory");
	if (l->confdir) uci_set_confdir(ctx, l->confdir);
	struct uci_package *p = NULL;
	/* uci_load of a missing package is an error; switchd treats a missing package as absent */
	char *path = ar_printf("%s/%s", l->confdir ? l->confdir : "/etc/config", package);
	FILE *f = fopen(path, "r");
	if (!f) { uci_free_context(ctx); *missing = 1; return NULL; }
	fclose(f);
	*missing = 0;
	if (uci_load(ctx, package, &p) != UCI_OK || !p) {
		char *err = NULL;
		uci_get_errorstr(ctx, &err, "");
		char *m = ar_strdup(err ? err : "");
		free(err);
		uci_free_context(ctx);
		swd_fail("uci: cannot load %s%s", package, m);
	}
	sv *values = sv_obj();
	int idx = 0;
	struct uci_element *e, *oe;
	uci_foreach_element(&p->sections, e) {
		struct uci_section *s = uci_to_section(e);
		sv *sec = sv_obj();
		sv_set(sec, ".anonymous", sv_bool(s->anonymous));
		sv_set(sec, ".type", sv_str(s->type));
		sv_set(sec, ".name", sv_str(e->name));
		sv_set(sec, ".index", sv_num(idx++));
		uci_foreach_element(&s->options, oe) {
			struct uci_option *o = uci_to_option(oe);
			if (o->type == UCI_TYPE_STRING) sv_set(sec, oe->name, sv_str(o->v.string));
			else {
				sv *lst = sv_arr();
				struct uci_element *le;
				uci_foreach_element(&o->v.list, le) sv_push(lst, sv_str(le->name));
				sv_set(sec, oe->name, lst);
			}
		}
		sv_set(values, e->name, sec);
	}
	uci_unload(ctx, p);
	uci_free_context(ctx);
	sv *r = sv_obj();
	sv_set(r, "values", values);
	return r;
}
void cfg_uci_loader(cfg_loader *l, const char *confdir) { l->load = uci_load_pkg; l->confdir = confdir; l->ud = NULL; }
