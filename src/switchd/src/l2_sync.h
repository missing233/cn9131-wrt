/* Sync pure functions for the event layer: FDB pins (l2_service.c), MDB -> ATU (l2_mc.c), STP fast
 * ageing (l2_stp.c). Callback arguments arrive as result tables. */
#ifndef SWITCHD_L2_SYNC_H
#define SWITCHD_L2_SYNC_H
#include "l2.h"
#include <ctype.h>

const char *svc_front_port(const char *dev);
sv *svc_fdb_sync_plan(sv *domains, sv *fdb);
void svc_pin_plan(sv *desired, sv *atu, sv *owned, sv **add, sv **del, sv **moved);
sv *svc_pin_additions(sv *desired, sv *owned);
void svc_link_flush_plan(sv *groups, sv *carrier, sv *prev, sv **flush, sv **now);
sv *svc_fdb_sync_filter(sv *plan, sv *user_static, double max, int has_max, double *dropped);
char *svc_entry_keys(sv *list);
sv *svc_entries_union(sv *a, sv *b);
sv *svc_exact_ports(sv *isolated, sv *admin_down);
void svc_admin_plan(sv *ports, sv *owned, sv **down, sv **up, sv **keep);
double svc_age_units(double seconds);
void svc_static_plan(sv *desired, sv *atu, sv *owned, sv **add, sv **del);
sv *svc_port_paths(sv *vlans, sv *l2fwd);   /* l2fwd: member device -> bridge where npu.ko l2fwd applies, or {cpu: reason} */

sv *mc_mdb_parse(sv *j);
const char *mc_group_to_mac(const char *g);
void mc_mdb_entries(sv *domains, sv *mdb, sv *querier, sv **entries, sv **notes);
sv *mc_merge(sv *lists, double cap, int has_cap, double *dropped);
sv *mc_prune(sv *domains, sv *mdb, sv *own, sv *prev, double at, double budget, sv **entries);
int mc_inet6_usable(const char *if_inet6, const char *dev);
sv *mc_established(sv *state);
sv *mc_daemon_entries(sv *state);
double mc_mask_of(sv *names);
void mc_atu_plan(sv *desired, sv *atu, sv *owned, sv **add, sv **del);
char *mc_keys(sv *list);
sv *mc_port_bits(sv *regs, sv *routers, sv *est);

const char *stp_role(sv *bi, sv *pi);
sv *stp_live(const sysread *sys, sv *bridges);
sv *stp_annotate(sv *paths, sv *vlans, sv *live, sv *ports, sv *npu);
/* ustp: the reply of ubus ustp status, {bridge: {bridge_id, root_id, root_path_cost, ports: {dev: {role, state}}}} */
void stp_user_roles(sv *status, sv *ustp);
void stp_tc_flush_plan(sv *groups, sv *stp_bridges, sv *flags, sv *chip_ports, sv *prev, sv **out, sv **now);
sv *stp_user_flush_plan(sv *groups, sv *umode, sv *dels, sv *prevn, sv *chip_ports);
sv *stp_cut_table(const char *text, sv *watch, sv *chip_ports);
#endif
