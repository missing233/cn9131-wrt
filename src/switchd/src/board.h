/* Board tables, loaded from JSON (tools/board2json.lua generates them from boards/<model>.lua). */
#ifndef SWITCHD_BOARD_H
#define SWITCHD_BOARD_H
#include "sv.h"

#define BD_MAXP 64
enum { BD_ASIC = 1, BD_NPU = 2 };

typedef struct {
	const char *name;
	int kind;               /* BD_ASIC / BD_NPU */
	int asic;               /* ASIC port number, else 0 */
	int dpdk;               /* NPU DPDK port, else -1 */
	int max_mbps;           /* 0 = not given */
	const char *poe_label;  /* NULL = not a PoE port */
	int has_led, led_phy, led_default, led_mdio;
	const char *led_chip;
	sv *raw;
} bd_port;

typedef struct board {
	const char *model, *reason, *method, *description, *prefix;
	int known;
	bd_port ports[BD_MAXP];
	int nports;
	const char *asic_name[BD_MAXP];   /* ASIC port number -> name */
	const char *asic_list[BD_MAXP];   /* sorted by ASIC port number */
	int nasic;
	const char *npu_list[BD_MAXP];
	int nnpu;
	const char *poe_list[BD_MAXP];
	int npoe;
	const char *led_list[BD_MAXP];
	int nled;
	int asic_driver, npu_present, cpu_port, uplink_dpdk, dpdk_max;
	const char *asic_reason, *asic_chip;
	double rss_max_mask, rss_default_mask;
	const char *base_class;           /* characters allowed in a port name suffix, e.g. "0123456789F" */
	struct { const char *asic, *npu, *front, *front_dots; } ranges;
	sv *defaults;
	sv *status_led, *sensors, *raw;
	const char *board_name, *model_name;   /* OpenWrt sysinfo names (optional) */
	sv *facts;                        /* identification facts (live detection only) */
} board;

/* identification inputs; variables so tests can point them at a scratch tree */
typedef struct { const char *dmi, *dmi_raw, *platform, *cache, *sysinfo_dir; } bd_paths_t;
extern bd_paths_t BD_PATHS;
extern int bd_no_npu;                 /* identify from DMI only (early boot, NPU not up) */
sv *bd_parse_smbios(const char *blob, size_t n);
sv *bd_facts(void);
const char *bd_detect(sv *facts, sv *boards, const char **how);   /* model + method, or NULL + reason */
const board *bd_detect_live(int write_cache);
int bd_sysinfo(int early, const char **a, const char **b);       /* 0: names written; -1: *b = reason */

/* active board; resident, allocated in its own arena */
extern const board *BD;

const char *bd_dir(void);
void bd_set_dir(const char *dir);
const board *bd_use(const char *model);        /* tests and tools; unknown board on failure */
const board *bd_active(void);                  /* boot-time identification cache, else live identification */
void bd_reset(void);
const board *bd_from_table(sv *t, const char *method);   /* validate and derive */
const char *bd_validate(sv *b);                /* NULL = valid, else the reason */
char *bd_range(const char **names, int n, const char *style, const char *prefix);

const bd_port *bd_port_of(const board *b, const char *name);
int bd_asic(const board *b, const char *name); /* ASIC port number, 0 for a non-ASIC port */
int bd_is_npu(const board *b, const char *name);
int bd_npu_dpdk(const board *b, const char *name);  /* -1 = not an NPU port */
int bd_front(const board *b, const char *name);
/* dev of the form <front port>.<number>: port name (arena) and vid text, else NULL. The tail is not
 * anchored. */
const char *bd_base_dot(const board *b, const char *dev, const char **digits);
/* dev starting with base_pattern: the longest matching port name prefix (arena), else NULL */
const char *bd_base(const board *b, const char *dev);
#endif
