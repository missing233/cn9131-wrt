/* IGMP/MLD snooping daemon (AF_PACKET + uloop, mcsnoop_io.c). Target only (Linux + libubox). */
#ifndef SWITCHD_MCSNOOP_IO_H
#define SWITCHD_MCSNOOP_IO_H
#include "mcsnoop.h"
#include <time.h>
#include <libubox/uloop.h>
#include <libubox/utils.h>

#define MCSD_MAXRX 16
typedef struct mcsd mcsd;
typedef struct { struct uloop_fd u; mcsd *d; char dev[16]; unsigned count, dropped; } mcsd_rx;
struct mcsd {
	mcs_cfg *cfg, *prev_cfg;
	mcs *s, *prev;
	char *text;
	char hash[9];
	mcsd_rx rx[MCSD_MAXRX]; int nrx;
	int txfd;
	struct uloop_timeout tick;
	long ticks;
	time_t last_write;
	int dirty;
	void (*changed)(void *ud);      /* group table / router port change: the daemon runs fdb-sync at once */
	void *ud;
};
int mcsd_start(mcsd *d);
void mcsd_check(mcsd *d);           /* after an l2-control run: adopt mcsnoop.conf when it changed */
void mcsd_stop(mcsd *d);
#endif
