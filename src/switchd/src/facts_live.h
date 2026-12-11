#ifndef SWITCHD_FACTS_LIVE_H
#define SWITCHD_FACTS_LIVE_H
#include "l2.h"
sysread facts_sysfs(const char *root);                 /* root NULL/"" = real / */
sv *facts_collect_live(sv *status, const char *sysroot, sv *(*vlans)(void));   /* vlans: kernel bridge VLAN dump */
#endif
