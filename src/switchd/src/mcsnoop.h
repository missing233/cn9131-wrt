/* IGMP/MLD snooping core: frame parse/build, daemon config, state machine, status text. Pure, own
 * memory, no I/O.
 * Iteration order: VLANs by VID, ports/devices by name, groups by "f|hex(addr)". */
#ifndef SWITCHD_MCSNOOP_H
#define SWITCHD_MCSNOOP_H
#include <stddef.h>

#define MCS_DEV 16
enum { MCS_SNOOP = 0, MCS_UNSNOOPED = 1, MCS_ROUTER = 2 };
typedef struct { char dev[MCS_DEV]; int port, tagged, mode; } mcs_port;
typedef struct {
	int vid, querier, fast_leave, ctrl;
	double igmp_version, mld_version, qi, qri, robustness, lmqi, lmqc;
	unsigned char qaddr4[4], qaddr6[16];
	int has_q6;
	mcs_port *ports; int nports;          /* sorted by name */
} mcs_vlan;
typedef struct { char dev[MCS_DEV]; double pvid; int has_mac; unsigned char mac[6]; } mcs_dev;
typedef struct { mcs_vlan *vl; int nvl; mcs_dev *devs; int ndev; } mcs_cfg;   /* vl by VID, devs by name */

/* parse XGS_MCSNOOP_1; NULL on failure with *why set */
mcs_cfg *mcs_parse_config(const char *text, const char **why);
void mcs_cfg_free(mcs_cfg *c);
/* listen_devs: snooped port devices, sorted and unique; returns the count, names[i] point into cfg */
int mcs_listen_devs(const mcs_cfg *c, const char **names, int max);
char *mcs_hash(const char *text, char out[9]);

typedef struct { char dev[MCS_DEV]; unsigned char *frame; size_t len; } mcs_tx;
typedef struct { mcs_tx *v; int n, cap; } mcs_txlist;
void mcs_txlist_clear(mcs_txlist *l);

typedef struct mcs mcs;
mcs *mcs_new(const mcs_cfg *cfg, int max_groups);          /* cfg must outlive the snooper */
void mcs_free(mcs *s);
/* rx: returns changed; *kind = event type or drop reason (static string) */
int mcs_rx(mcs *s, const char *dev, int has_tci, int tci, const unsigned char *frame, size_t len, double now, mcs_txlist *tx, const char **kind);
int mcs_tick(mcs *s, double now, mcs_txlist *tx);
int mcs_adopt(mcs *s, const mcs *old);
/* daemon status text; config_hash may be NULL; returns a malloc'd string */
char *mcs_state_text(mcs *s, double now, double wall, const char *config_hash);
#endif
