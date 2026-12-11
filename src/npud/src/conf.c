#include "conf.h"
#include <stdlib.h>
#include <string.h>

struct conf {
	conf_backend b;
	lt *cache;            /* config → list (or false = missing) */
};

static const char *const NPU_SECTIONS[] = { "accel", "rss", "watchdog", "channel", "npud", NULL };

conf *conf_new(const conf_backend *b)
{
	conf *c = calloc(1, sizeof(*c));
	c->b = *b;
	c->cache = lt_tab();
	return c;
}
void conf_free(conf *c) { if (!c) return; lt_unref(c->cache); free(c); }
void conf_reload(conf *c) { lt_unref(c->cache); c->cache = lt_tab(); }
void conf_forget(conf *c, const char *config) { lt_set(c->cache, config, NULL); }

static lt *file(conf *c, const char *config)
{
	lt *v = lt_get(c->cache, config);
	if (!v) {
		v = c->b.load(c->b.ud, config);
		lt_set(c->cache, config, v ? v : LT_FALSE);
		v = lt_get(c->cache, config);
	}
	return v == LT_FALSE ? NULL : v;
}

static lt *section_in(conf *c, const char *config, const char *name)
{
	lt *l = file(c, config);
	for (size_t i = 1; i <= lt_len(l); i++) {
		lt *s = lt_geti(l, (double)i);
		if (lt_gets(s, ".name") && !strcmp(lt_gets(s, ".name"), name)) return s;
	}
	return NULL;
}

static const char *config_of(const char *section)
{
	for (int i = 0; NPU_SECTIONS[i]; i++) if (!strcmp(NPU_SECTIONS[i], section)) return "npu";
	return "switchd";
}

static lt *resolve(conf *c, const char *section, const char **from)
{
	const char *config = config_of(section);
	lt *s = section_in(c, config, section);
	*from = s ? config : "default";
	return s;
}

lt *conf_get(conf *c, const char *section, const char *option)
{
	const char *from;
	lt *s = resolve(c, section, &from);
	return s ? lt_get(s, option) : NULL;
}

const char *conf_gets(conf *c, const char *section, const char *option, const char *def)
{
	lt *v = conf_get(c, section, option);
	return lt_isstr(v) ? lt_s(v) : def;
}

lt *conf_sections(conf *c, const char *config, const char *type)
{
	lt *l = file(c, config);
	if (!l) return NULL;
	lt *out = lt_tab();
	for (size_t i = 1; i <= lt_len(l); i++) {
		lt *s = lt_geti(l, (double)i);
		if (!type || !*type || (lt_gets(s, ".type") && !strcmp(lt_gets(s, ".type"), type))) lt_push(out, lt_copy(s));
	}
	return out;
}

const char *conf_source(conf *c, const char *section)
{
	const char *from;
	resolve(c, section, &from);
	return from;
}

lt *conf_describe(conf *c)
{
	lt *t = lt_tab();
	lt *m = lt_tab();
	for (int i = 0; NPU_SECTIONS[i]; i++) lt_sets(m, NPU_SECTIONS[i], conf_source(c, NPU_SECTIONS[i]));
	lt_set(t, "sections", m);
	return t;
}

