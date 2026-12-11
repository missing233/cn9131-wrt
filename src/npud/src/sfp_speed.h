/* Host-side mode of an NPU SFP+ cage. Automatic: chosen once per module from its EEPROM the way
 * Linux 6.6 sfp/phylink choose it for a PHY-less module. Manual: the speed asked for. Pure. */
#ifndef SFP_SPEED_H
#define SFP_SPEED_H

typedef struct { int speed, an; } spd_mode;

/* phy_interface_t modes an SFP module can offer */
enum { SPD_IF_25GBASER = 1, SPD_IF_10GBASER = 2, SPD_IF_5GBASER = 4, SPD_IF_2500BASEX = 8,
       SPD_IF_SGMII = 16, SPD_IF_1000BASEX = 32, SPD_IF_100BASEX = 64 };

/* what sfp_parse_support and the quirk table make of an EEPROM */
typedef struct {
	unsigned ifaces;            /* SPD_IF_* */
	unsigned speeds;            /* link modes, as SPD_IF_* bits of their speed; SPD_LM_OTHER for 40G/100G */
	int an;                     /* Autoneg link mode left set */
	double t_start_up;          /* s: SFF-8431 t_start_up, longer for some PON sticks */
	int quirk;                  /* index into the quirk table + 1, 0 none */
} spd_module;
#define SPD_LM_OTHER 128

void spd_parse(const unsigned char a0[128], spd_module *m);
/* phylink_sfp_config_optical against the cage: 0 and *out, or -1 when no common mode validates */
int spd_select(const spd_module *m, int avail2500, spd_mode *out);
const char *spd_quirk_name(int quirk);

typedef struct {
	int present;
	const char *module;         /* vendor/pn/sn/gen: a new value is a new module */
	const unsigned char *a0;    /* A0 bytes 0-127 of that module, NULL until read */
	int avail2500;              /* NetAgent takes 2500: 1 yes, 0 no */
	int man_speed;              /* switchd sfp_speed or the device section's speed: 0 automatic */
	int man_an;                 /* switchd sfp_an or the device section's autoneg: 0 automatic, 1 on, 2 off */
	int admin_up, carrier;
	spd_mode link;              /* x86 readback while the carrier is up (from the NPU), speed 0 otherwise */
} spd_in;

typedef struct {
	char module[96];
	int avail2500, man_speed, man_an;   /* as when the mode was chosen */
	spd_module mod;
	int unsupported;            /* no common interface: nothing sent */
	int capped;                 /* 2500BASE-X chosen or asked for, NetAgent without the fix */
	int ncand, idx, rounds, switches, linked, down;
	spd_mode cand[2];           /* automatic: one; manual speed with automatic AN: AN on, AN off */
	spd_mode applied;           /* last request sent, speed 0 = unknown */
	double t;                   /* start of the current dwell, or end of a wait */
	double t_req;               /* last request */
	double t_ready;             /* end of the module start-up */
	const char *state;          /* absent | reading | unsupported | unavailable | port-down | starting | probing | linked | no-link */
} spd_cage;

/* One step. Returns 1 when *out must be requested on the port. *wake: seconds until the next
 * step is due, 0 when only an event (link, module, config) can change anything. */
int spd_step(spd_cage *c, const spd_in *in, double now, spd_mode *out, double *wake);

#endif
