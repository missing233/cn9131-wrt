/* Logical configuration: accel, rss, watchdog, channel and npud are sections of /etc/config/npu;
 * any other name is a port section of /etc/config/switchd (sfp_* options). */
#ifndef NPUD_CONF_H
#define NPUD_CONF_H
#include "npud.h"

typedef struct conf_backend {
	void *ud;
	/* all sections of a config file, in file order: list of tables with ".name",
	 * ".type" and options (lists as tables); NULL when the file does not exist */
	lt *(*load)(void *ud, const char *config);
} conf_backend;

typedef struct conf conf;
conf *conf_new(const conf_backend *b);
void conf_free(conf *c);
void conf_reload(conf *c);                       /* drop cached files (config change) */
void conf_forget(conf *c, const char *config);  /* drop one cached package */
lt *conf_get(conf *c, const char *section, const char *option);  /* borrowed string/list or NULL */
const char *conf_gets(conf *c, const char *section, const char *option, const char *def);
lt *conf_sections(conf *c, const char *config, const char *type);  /* new ref list or NULL */
const char *conf_source(conf *c, const char *section);           /* "npu" | "switchd" | "default" */
lt *conf_describe(conf *c);                                      /* for ubus status */

#endif
