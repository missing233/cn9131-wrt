/* Chip transaction layer over ML2 typed messages to npucmdd (chip_ml2.c); answers are "OK <n>" or "ERR
 * <code> <text>" per line. Backends: npuctl (plan/rollback over a transport hook) and shadow
 * (records, never writes). */
#ifndef SWITCHD_CHIP_H
#define SWITCHD_CHIP_H
#include "sv.h"

#define NPUCTL_MAX_LINES 12
#define NPUCTL_MAX_BYTES 900

typedef struct chip chip;
struct chip {
	const char *name;
	const char *version_file;     /* NPU firmware version the agent must report in hello (lib=); NULL = any */
	int timeout_ms;
	char identity[256];           /* hello answer (pid/start/boot); a change means an NPU/USFP restart and a full replay */
	int asic_cmd;                /* whether the NPU side supports asic text commands (from hello/probe) */
	long long tx_batches, tx_errors;   /* tx_errors: failed transfers once the NPU has answered (seen) */
	int seen;                          /* the NPU has answered a transfer; before that a failure is the wait for it */
	char last_error[256];
	int xfer_rc;                 /* negative errno of the failed transfer behind a NULL batch */
	/* backend ops: 0 success, <0 failure (reason in last_error) */
	int (*hello)(chip *c);
	int (*apply_plan)(chip *c, const char *plan_text, const char *sha, sv *report);
	int (*atu_sync)(chip *c, sv *add, sv *del, sv *report);      /* FDB/MDB -> ATU delta */
	void *ud;
	/* ML2 transport or vendor-channel test substitute; name selects backend semantics. */
	char *(*xfer_hook)(void *ud, const char *req);   /* NULL on failure, with xfer_rc and last_error set */
	void *xfer_ud;
};

/* active-mode channel operations (CHIP-PROTOCOL.md): 0 success, <0 failure
 * (c->last_error) */
int chip_stage(chip *c, const char *text, const char *sha);              /* plan-begin + plan-line… */
int chip_cmd(chip *c, const char *cmd, char *answer, int n);             /* one asic command; answer = "OK ..." without "OK " */
sv *chip_lines(chip *c, const char *cmd);                                /* multi-line output: lines after OK <n>, as a string array */
sv *chip_lines1(chip *c, sv *cmds);                                      /* commands that print exactly one line: all sent in few transfers */
/* one batch: lines (string array) -> per-line answers {ok,value|code,text}; NULL on transport
 * failure */
sv *npuctl_batch(chip *c, sv *lines);
chip *chip_npuctl(void);
chip *chip_ml2(void);
chip *chip_shadow(void);
/* Periodic hello in active mode. Returns 1 when the channel came back or the NPU identity changed
 * (full reconcile due), -1 when the channel went down, 0 otherwise; delay_ms is the time to the
 * next hello: 10 s while up, 1, 2, 4, 8, 10 s while down. -EBUSY is no verdict either way. */
typedef struct { int down, delay_ms; } chip_watch;
int chip_watch_step(chip_watch *w, const chip *c, const char *before, int rc);
sv *npuctl_chunks(sv *lines, int max_lines, int max_bytes);
sv *npuctl_parse(const char *out);
#endif
