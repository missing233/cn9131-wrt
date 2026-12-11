/* ASIC text commands (agent "asic ..." -> xgsasic_cmd). Hardware goes through the asic_hw table
 * (MDIO in asic_hw.c, a simulator in tests); tests compare write traces. Protocol:
 * src/switchd/CHIP-PROTOCOL.md. */
#ifndef XGS_ASIC_CMD_H
#define XGS_ASIC_CMD_H

typedef struct { int valid, vid, fid, sid, data1, data2, vid_word, fid_word, sid_word; } asic_vtu;

typedef struct asic_hw {
	/* 0 ok; otherwise non-zero with the reason in err (<= 160 bytes) */
	int (*read)(void *ud, int port, int reg, int *value, char *err);
	int (*write)(void *ud, int port, int reg, int value, char *err);
	int (*vtu_next)(void *ud, int key, asic_vtu *out, char *err);
	int (*stu_next)(void *ud, int key, asic_vtu *out, char *err);
	int (*vtu_load)(void *ud, int vid, int valid, int d1, int d2, int fid, int sid, int fw, int sw, char *err);
	int (*stu_load)(void *ud, int sid, int valid, int d1, int d2, char *err);
	int (*atu_flush_dynamic)(void *ud, int fid, char *err);
	int (*atu_flush_port)(void *ud, int port, int fid, char *err);   /* NULL: unsupported, flush per FID */
	void *ud;
	/* Primitives for asic_tools.c (info/lag/qos). */
	int (*stats_read)(void *ud, int port, int counter, long long *v, char *err);
	/* atu_next: state/ports/trunk and mac[3]; all-ones key starts from the beginning */
	int (*atu_next)(void *ud, int fid, const int key[3], int *state, int *ports, int *trunk, int mac[3], char *err);
	int (*atu_load)(void *ud, int fid, const int mac[3], int vec, int state, char *err);
	int (*atu_age)(void *ud, int set, int units, int *out, char *err);          /* set=0: read only */
	int (*pirl_read)(void *ud, int port, int res, int reg, int *v, char *err);
	int (*pirl_write)(void *ud, int port, int res, int reg, int v, char *err);
	int (*pirl_init)(void *ud, int port, int res, char *err);
	int (*policy_read)(void *ud, int port, int ptr, int *v, char *err);
	int (*policy_write)(void *ud, int port, int ptr, int v, char *err);
	int (*egress_monitor)(void *ud, int set, int v, int *out, char *err);
	/* lag.c */
	int (*lag_read)(void *ud, int dev, int reg, int *v, char *err);
	int (*lag_ctl1)(void *ud, int port, int set, int trunk, int id, int *raw, char *err);
	int (*lag_mask)(void *ud, int n, int set, int hash, int m, int *raw, char *err);
	int (*lag_map)(void *ud, int id, int set, int m, int *raw, char *err);
	/* Return values: field: masked value, others: raw. */
	int (*qos_field)(void *ud, int port, int reg, int mask, int set, int value, int *out, char *err);
	int (*qos_ieee)(void *ud, int port, int table, int ptr, int set, int mask, int value, int *out, char *err);
	int (*qos_qctrl)(void *ud, int port, int ptr, int set, int mask, int value, int *out, char *err);
	int (*qos_ippmt)(void *ud, int port, int ptr, int set, int mask, int value, int *out, char *err);
	unsigned (*cut_epoch)(void *ud);
	/* bits of port register 6 or 11 cleared by STP cuts after epoch since */
	int (*cut_mask)(void *ud, unsigned since, int port, int reg);
} asic_hw;
/* tool = "info" | "lag" | "qos", args as the tool's command line (files passed as text); output
 * appended to out */
int asic_tool(const asic_hw *hw, const char *tool, int argc, char **argv, const char *text, char *out, int n, char *err, int errn);

/* One command; writes a single '\n'-terminated answer line, returns its length. */
int asic_cmd(const asic_hw *hw, int argc, char **argv, char *out, int n);
/* text in, multi-line output appended to out */
int asic_config_tool(const asic_hw *hw, const char *action, const char *text, int armed_go, int repair, char *out, int n, char *err, int errn);
void asic_cmd_reset(void);
/* Called with the cut lock held before a port register write: refuses writes of a plan
 * invalidated by a cut and keeps cut bits clear in restore writes. 0 = write *value. */
int asic_plan_admit(int port, int reg, int *value, char *err);
int asic_stp_cut_valid(unsigned port, unsigned peers);
/* 0 ok, -1 failed (reason in err); changed[i] = registers whose bits pair i withdrew */
int asic_stp_cut_batch(const asic_hw *hw, unsigned n, const unsigned *port, const unsigned *peers, int *changed, char err[160]);
#endif
