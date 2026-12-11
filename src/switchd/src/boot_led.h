/* Boot status lamp state machine (boot_led.c). Pure: the daemon feeds the signals and writes the LED class files. */
#ifndef SWITCHD_BOOT_LED_H
#define SWITCHD_BOOT_LED_H
#include <stddef.h>

enum { BL_DEVFAIL = -2, BL_FAIL = -1, BL_WAIT = 0, BL_OK = 1 };   /* BL_DEVFAIL: device fault, shown after boot too */
enum { BLS_BOOTING, BLS_READY, BLS_FAULT };
enum { BLP_GREEN_BLINK, BLP_GREEN_ON, BLP_RED_BLINK };
/* switchd starts about 20 s before the first chip plan on a normal boot; an ASIC reset recovers in 12 s and a
 * USFP restart in 30 s: three times two recoveries plus a plan. */
#define BL_TIMEOUT 180.0

typedef struct {
	int chan;        /* C1: ML2 channel with identity (BL_FAIL after a 10 s outage) */
	int plan;        /* C2: chip plan written (or none needed) and l2port boot default off; BL_FAIL = error, BL_DEVFAIL = l2port unusable */
	int npud;        /* C3: npud boot_ready; BL_FAIL when it reports a :failed item */
	int ifaces;      /* C4: 1 = no autostart interface still pending and npud waits on no WAN */
	double since;    /* seconds since switchd started */
} bl_signals;

typedef struct {
	int state;       /* BLS_* */
	int reached;     /* ready was shown once: later waits are degradations, config errors are ignored */
	int timed_out;
} bl_state;

/* C3 from npud's boot pending list: BL_FAIL with a ":failed" item, BL_WAIT with a bare one, else BL_OK.
 * ":wan" items (every WAN refused, forwarding in software): *wan = 1, they count with the pending interfaces (C4). */
int bl_npud_items(const char *const *items, int n, int *wan);
/* 1 = state changed */
int bl_step(bl_state *s, const bl_signals *in);
int bl_pattern(int state);
typedef int (*bl_writer)(const char *path, const char *text, void *ud);   /* 1 = written */
/* writes the pattern through wr; nothing while a fault is latched, nothing to a colour given as NULL
 * (a system led section drives it). Returns the number of writes. */
int bl_apply(int pattern, int fault_latched, const char *green, const char *red, bl_writer wr, void *ud);
/* status lamp found by LED function (<prefix>:green:status, <prefix>:red:status) under dir, for a board
 * without a table; 1 = both found */
int bl_find_status(const char *dir, char *green, char *red, size_t n);
#endif
