#include "io_sys.h"
#include <stdio.h>
#include <string.h>
#include <uci.h>

static lt *uci_load_all(void *ud, const char *config)
{
	struct uci_context *ctx = uci_alloc_context();
	if (!ctx) return NULL;
	struct uci_package *p = NULL;
	if (uci_load(ctx, config, &p) || !p) { uci_free_context(ctx); return NULL; }
	lt *list = lt_tab();
	struct uci_element *se;
	double idx = 0;
	uci_foreach_element(&p->sections, se) {
		struct uci_section *s = uci_to_section(se);
		lt *t = lt_tab();
		lt_sets(t, ".name", se->name);
		lt_sets(t, ".type", s->type);
		lt_set(t, ".anonymous", lt_bool(s->anonymous));
		lt_setn(t, ".index", idx++);
		struct uci_element *oe;
		uci_foreach_element(&s->options, oe) {
			struct uci_option *o = uci_to_option(oe);
			if (o->type == UCI_TYPE_STRING) lt_sets(t, oe->name, o->v.string);
			else if (o->type == UCI_TYPE_LIST) {
				lt *l = lt_tab();
				struct uci_element *le;
				uci_foreach_element(&o->v.list, le) lt_pushs(l, le->name);
				lt_set(t, oe->name, l);
			}
		}
		lt_push(list, t);
	}
	uci_unload(ctx, p);
	uci_free_context(ctx);
	return list;
}

conf_backend conf_uci_backend(void) { conf_backend b = { NULL, uci_load_all }; return b; }
