/* L2 plan compile chain. Input and output are sv values; errors go through swd_fail. */
#ifndef SWITCHD_L2_H
#define SWITCHD_L2_H
#include "common.h"

#define NA 10        /* ASIC ports 1..10 (88E6193X; CPU = 0); those without a board port stay disabled */
#define MAXVID 4094

typedef struct l2port {
	const char *name;
	int nv;               /* member VLANs, ascending VID */
	int vid[MAXVID + 1];
	unsigned char tag[MAXVID + 1];
	int pvid;             /* 0 = none */
	int tagged, state, needs_cpu, ctrl_cpu, learning;
	int dot1q;             /* 802.1Q mode: 1 secure, 0 disabled (tagged frames pass as in the Linux bridge), 2 fallback */
	double map;
} l2port;

typedef struct l2vlan {
	int vid;
	int members[NA + 1];          /* 0 / 1 untagged / 2 tagged */
	const char *devices[NA + 1];
	int hardware, cpu;
	sv *reasons, *reason_set;
	int cpu_hardware;             /* -1 = nil */
	sv *igmp;                     /* result of mc finish */
	const char *stp_note;
	sv *ctrl_req;                 /* {lacp=,igmp=,stp=} or NULL */
	int ctrl, ctrl_mask, ctrl_igmp, ctrl_stp;
	int ctrl_cpu_lacp;
	const char *ctrl_note;
	sv *stp;                      /* bridge facts (STP sync) */
	const char *bridge;
	int active[NA + 1];
	const char *cut_why[NA + 1];  /* CPU-only member cut by an IP rule (cpu_only text); NULL = port policy */
	int stp_failsafe;
	unsigned char guarded[NA + 1];  /* member slot Linux may also configure: the x86 guard keeps it apart */
	const char *ctrl_auto;        /* kind enabled without control_to_cpu: igmp (snooping), lacp (LACP LAG) */
	const char *igmp_note;
} l2vlan;

typedef struct l2plan {
	char *text;
	sv *guards, *isolated, *protected_, *hwdom, *lags, *stp, *ctrl;
	l2vlan *vlans;                /* ascending VID */
	int nvlans;
	l2port *ports;
	l2vlan **by_vid;
} l2plan;

l2plan *l2_compile(sv *config, sv *facts);
/* the port pair that made the last failed l2_compile fail: a hardware-only VLAN (hw_vid) sharing ports
 * p/q with a VLAN the CPU must see (cpu_vid); 0 when the last failure was something else */
typedef struct { int hw_vid, cpu_vid; const char *p, *q; } l2_peer_clash;
int l2_last_clash(l2_peer_clash *out);
sv *l2_report(l2plan *p);
sv *l2_plan_sv(l2plan *p);        /* exported fields: text guards isolated protected hwdom lags stp ctrl */
int l2_logical_members(const int *members, const int *lagof);

sv *l2uci_read(sv *sections);     /* sections ordered by .index */
sv *l2uci_from_ubus(sv *reply);
sv *uci_sections(sv *reply, const char *pre);   /* stable section order by .index */
sv *uci_list(sv *value, const char *pre);

void mc_allow(sv *t, int l2);
sv *mc_read_l2(sv *s);
sv *mc_read_vlan(sv *s);
void mc_finish(sv *out);
sv *mc_plan(l2plan *p, sv *facts);
sv *mc_bpdu_block(l2plan *p, sv *ports, sv *guard);
int mc_ip4_bin(const char *t, unsigned char out[4]);
int mc_ip6_bin(const char *t, unsigned char out[16]);
char *mc_ip6_text(const unsigned char b[16]);
char *mc_group_mac(int family, const unsigned char *a);
int mc_mac_reserved(const char *mac);
int mc_snoopable(int family, const unsigned char *a);
char *mc_config_text(sv *cfg);
extern int MC_CAPS_trap_to_cpu;

extern int STP_CAPS_trap_to_cpu;
#define STP_MIN_FORWARD_DELAY 8
const char *stp_state_name(int st);   /* 0..4, else NULL */
void stp_allow(sv *t, int l2);
sv *stp_read_l2(sv *s);
sv *stp_read_vlan(sv *s);             /* nil / bool */
const char *stp_admit(sv *cfg, sv *b, const char *const *devices, int ndev);
sv *stp_watch(l2plan *p);
/* fact layer hooks */
typedef struct sysread {
	/* read a whole file; NULL on failure or when empty */
	const char *(*read)(void *ud, const char *path);
	/* list a directory; NULL on failure (sv string array) */
	sv *(*list)(void *ud, const char *path);
	void *ud;
	/* kernel bridge VLAN table (brvlan_parse form); NULL = no such fact source (replay, preview) */
	sv *(*vlans)(void);
} sysread;
void stp_bridge_facts(const sysread *sys, const char *root, sv *b);
int stp_port_fact(sv *b, const char *dev, int st, int have_st);   /* 1 true / 0 false / -1 nil */

extern int CTRL_CAPS_hwonly_flood_block;
void ctrl_allow(sv *t, int l2);
int ctrl_read_l2(sv *s);
sv *ctrl_read_vlan(sv *s);
void ctrl_finish(sv *out);
void ctrl_admit(l2plan *p, sv *config);
void ctrl_stp_bridge(l2vlan *v, sv *facts, sv *stp_cfg, const int *lagof);
sv *ctrl_summary(l2plan *p);
sv *ctrl_report(l2vlan *v);
sv *ctrl_entries(l2plan *p);

sv *lag_read(sv *sections);
sv *lag_from_ubus(sv *reply);
void lag_collect_bonds(const sysread *sys, sv *facts);
sv *lag_resolve(sv *lags, sv *cfg, sv *facts, sv *extra);
sv *lag_compile_input(sv *hw);
char *lag_plan_text(sv *hw);

void qos_allow(sv *t);
sv *qos_read(sv *sections);
sv *qos_from_ubus(sv *reply);
sv *qos_compile(sv *q);
sv *qos_npu_wanted(sv *sections);
void qos_supersede(sv *q, sv *shaped, sv *net);
int qos_egress_words(double kbps, double *dec, double *word, const char **why);
typedef struct { double inc, brf, cbs, delta; } storm_setup;
int storm_custom_setup(double rate, double burst, int mode, storm_setup *out, const char **why);
sv *storm_resource_words(double mask, const storm_setup *s, int mode);

sv *facts_collect(sv *status, const sysread *sys);

#define AUTO_INTERNAL_LO 3000
#define AUTO_INTERNAL_HI 4093
void auto_derive(sv *adm, sv *net, sv *facts, int opt_manual, sv **cfg_out, sv **ownership);
sv *auto_annotate(sv *report, sv *R);
sv *auto_close_ports(sv *ports, sv *R);
int auto_resolve_clash(sv *cfg, sv *R, const l2_peer_clash *c);
sv *auto_conflict_lines(sv *R);

typedef struct plan_input {
	sv *hardware;      /* uci get reply shape {values=...} */
	sv *network;       /* same shape, may be NULL */
	sv *facts;         /* runtime facts including bonds; caller may pass projected facts */
} plan_input;
sv *plan_build(const plan_input *in);
#endif
