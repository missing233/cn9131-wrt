#ifndef NPUD_IO_SYS_H
#define NPUD_IO_SYS_H
#include "daemon.h"
acio *io_sys_new(npud_ctx *x);
void io_sys_set_action(acio *io, const char *action);
void io_sys_tc_event(void);                              /* netlink TC event: new tc generation */
void io_sys_tc_monitor(int ok);                          /* 0: no TC events (tc.gen absent, as without tc monitor) */
conf_backend conf_uci_backend(void);
lt *npud_ubus_call(const char *obj, const char *method);   /* main.c: run on the uloop thread */
#endif
