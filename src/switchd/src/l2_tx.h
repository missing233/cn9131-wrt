/* Pure functions of the chip transaction layer, and l2-control itself (l2_control.c, through the
 * l2io seam). */
#ifndef SWITCHD_L2_TX_H
#define SWITCHD_L2_TX_H
/* A chip write l2-control does not start because Linux STP moved a port after the plan was compiled:
 * expected while STP converges or flaps, the next reconcile follows (logged by switchd, not as an error) */
#define L2_STP_ABORT "STP state changed before the chip write"
#include "l2.h"

sv *svc_list(sv *t);
char *svc_normalize(const char *snapshot, sv *isolated);           /* NULL = nil */
int svc_port_state(const char *snapshot, const char *name);        /* -1 = nil */
/* 1 = after equals before except port map/learning bits withdrawn (STP cuts) */
int svc_withdrawn_only(const char *after, const char *before);
/* l2port parameter texts: hwonly "Port6,Port7=bpdu" (ctrl-stp mode = bpdu), protected "Port3,Port6" */
/* slots: {port = [wire VIDs x86 may use]} (svc_guard_slots), or a list of whole ports */
char *svc_l2port_hwonly(sv *slots, sv *modes);
sv *svc_guard_slots(sv *config);
sv *svc_guard_union(sv *a, sv *b);
char *svc_l2port_protected(sv *protected_);
/* bpdu_filter "Port3,Port6": the ASIC ports of the plan's ports table with bpdu_filter set */
char *svc_l2port_bpdu(sv *ports);
sv *svc_union(sv *a, sv *b);

/* x86 guard levels */
sv *ctrl_override(sv *desired, sv *capture);
sv *ctrl_union(sv *a, sv *b);

char *stp_facts_key(sv *watch, sv *facts);
char *stp_live_key(sv *watch, const sysread *sys);
sv *stp_watch_vids(sv *watch);
sv *stp_guard_entries(sv *vids);

sv *mc_mcport_parse(const char *text);
sv *mc_mcport_target(sv *cur, sv *base, sv *bits);
char *mc_expected_patch(const char *expected, sv *values);
char *mcast_hash(const char *text);
sv *mcast_parse_state(const char *text);

sv *storm_desired(sv *ports, const char **why);                    /* NULL + why */
sv *storm_parse_words(const char *text);
int storm_same(sv *a, sv *b);
int storm_zero(sv *w);

sv *lag_parse_state(const char *text);
sv *lag_active(sv *hw, sv *st);
sv *lag_masks(sv *hw, sv *active);
int lag_verify(sv *hw, sv *st, int *ok_masks, const char **why);
sv *bpdu_rsvd_want(sv *base, sv *bpdu);
sv *lag_annotate(sv *paths, sv *report);

double qos_band(double a, double b);
double qos_egress_kbps(double dec, double word);
char *qos_cell_key(sv *c);
sv *qos_parse_state(const char *raw, const char **why);
char *qos_encode_state(sv *s);
sv *qos_cell_value(sv *s, sv *c);
sv *qos_merge_dscp(sv *base, sv *extra);
sv *qos_target(sv *desired, sv *owned, sv *base);
sv *qos_diff(sv *target, sv *cur);
int qos_verify(sv *target, sv *cur, const char **why);
char *qos_plan_text(sv *cells);
sv *qos_specs(sv *cells);
int qos_touches_snapshot(sv *cells);
sv *qos_decode(sv *s, double chip);

/* brforward (/sys/class/net/<br>/brforward, binary) */
sv *swi_brforward(const char *bridge, const char *blob, size_t len, sv *ports, int include_local, const char **why);

/* l2io: the I/O seam of l2-control; io_l2.c on the device, a recorded tape in tests.
 * ops (args are string arrays): plan, sh <cmd>, sha <text>, identity, put <prefix> <text>, npu
 * <tool> <args>, restore-locked, armed <plan> <repair|->, members-read, members-write <text>,
 * l2port-read <param>, l2port-write <param> <value>, l2port-write-locked <param> <value>.
 * op returns 0 on success (*out = output), non-zero on failure (*out = error text). */
typedef struct l2io l2io;
struct l2io {
	void *ud;
	char *(*read)(l2io *io, const char *path, size_t *len);      /* NULL = does not exist */
	void (*write)(l2io *io, const char *path, const char *data);  /* atomic replace; swd_fail on failure */
	void (*remove)(l2io *io, const char *path);
	sv *(*dir)(l2io *io, const char *path);                       /* name array (unsorted); NULL = not a directory */
	int (*access)(l2io *io, const char *path);
	int (*op)(l2io *io, const char *name, sv *args, char **out);
	double (*time)(l2io *io);                                     /* os.time() */
	double (*clock)(l2io *io);                                    /* now_s() (timing logs) */
	void (*sleep)(l2io *io, double sec);
	void (*log)(l2io *io, const char *line);                      /* one stderr line (without the "l2ctl: " prefix and newline) */
	void (*slog)(l2io *io, const char *prio, const char *msg);    /* syslog daemon.<prio> -t l2ctl */
	void (*out)(l2io *io, const char *text);
	int (*rename)(l2io *io, const char *from, const char *to);    /* 1 = renamed, 0 = failed */
	/* remote NPU tool/library names for the tool/lib lines of stpcut.txt; 0 = unknown (no cut table) */
	int (*cut_names)(l2io *io, const char **tool, const char **lib);
	char error[512];                                              /* why the last l2c_main returned 1 */
	int chip_wait;                                                /* no NPU answer yet: reconcile does its kernel side only */
};
/* action: reconcile | restore | status | fdb-sync | mc-failsafe. Returns the process exit code (0 /
 * 1). */
int l2c_main(l2io *io, const char *action);
#endif
