/* Configuration layer: /etc/config/switchd in the uci get reply shape
 * {values={name={.type,.name,.index,...}}}. Sections of other types are ignored with a warning. */
#ifndef SWITCHD_CONFIG_H
#define SWITCHD_CONFIG_H
#include "sv.h"

typedef struct cfg_loader {
	/* returns {values=...}; NULL with *missing=1 when the package does not exist; other failures swd_fail */
	sv *(*load)(struct cfg_loader *l, const char *package, int *missing);
	const char *confdir;   /* NULL = /etc/config */
	void *ud;
} cfg_loader;

/* the switchd package; unknown section types go to warnings when given */
sv *cfg_switchd(cfg_loader *l, sv *warnings);
/* validated copy of a reply received from a client (empty tables may arrive as arrays) */
sv *cfg_reply(sv *reply, const char *what);
/* reply with changes applied: {section = false (delete) | {.type=t (new section), option = value | "" (delete)}} */
sv *cfg_overlay(sv *reply, sv *changes, const char *what);
/* libuci backend (config_uci.c, daemon only) */
void cfg_uci_loader(cfg_loader *l, const char *confdir);
#endif
