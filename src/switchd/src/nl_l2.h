#ifndef SWITCHD_NL_L2_H
#define SWITCHD_NL_L2_H
#include "sv.h"
/* Runs a recognised ip/bridge/echo command in process (Linux only). rc, or -2 = not handled. */
int l2nl_exec(const char *cmd, char **out);
/* Kernel bridge VLAN table (brvlan_parse form); NULL when the dump fails (logged). */
sv *l2nl_brvlans(void);
/* IPv4 prefixes of route type local ("a.b.c.d/len", sorted): what addrtype LOCAL matches. NULL when the dump fails. */
sv *l2nl_local4(void);
#endif
