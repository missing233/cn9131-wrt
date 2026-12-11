/* x86->NPU control channel over ML2 typed messages on mvmgmt0. Batches split at line boundaries
 * (<=12 lines, <=900 bytes); rc 0 all OK, 1 some ERR line, 13 transport failure, 14 agent version mismatch,
 * 15 a line the NPU (or the local schema table) does not know: that batch failed, the channel stays up. */
#ifndef NPUD_NPUCHAN_H
#define NPUD_NPUCHAN_H
#include "npud.h"

#define NPUCHAN_MAXREQ 1007
#define NPUCHAN_CHUNK_BYTES 900
#define NPUCHAN_CHUNK_LINES 12
#define NPUCHAN_RC_TRANSPORT 13
#define NPUCHAN_RC_VERSION 14
#define NPUCHAN_RC_UNSUPPORTED 15
/* a channel down this long is a failure, not a step still to come (boot summary channel:failed) */
#define NPUCHAN_DOWN_FAILED_S 180

/* ML2 status of a typed operation missing from a schema table (typed.c; Linux -EOPNOTSUPP) */
#define NPUCHAN_UNSUPPORTED (-95)

/* transfer function: request → 0 and *reply (new lt string), or a negative ML2 status;
 * NPUCHAN_UNSUPPORTED means a request line was refused, not that the transport failed */
typedef int (*npuchan_xfer_fn)(void *ud, const char *req, size_t len, lt **reply);

typedef struct npuchan {
	char path[256];           /* transport name for status */
	char expect_version[64];  /* NPU firmware pack version (npu-fw/version): the agent reports it in hello; '' = any */
	char flash_state[256];    /* why the last NPU flash failed (/etc/npu/npu-flash-failed), '' = none */
	char flash_target[64];    /* the version that flash was for (its target= line), '' = not recorded */
	char running_version[64]; /* NPU firmware version ML2 reads (once per USFP identity), '' = not read */
	long down_since;          /* monotonic s the channel has been down since (npud start counts), 0 = up */
	npuchan_xfer_fn xfer;     /* npuchan_ml2(); tests inject a fake */
	int (*version)(void *ud, char *out, size_t n);   /* the NPU firmware version over the transport */
	void *xfer_ud;
	void (*xfer_close)(void *);
	int (*rss_lock)(void *);
	void (*rss_unlock)(void *);
	char pid[16], start[24], lib[64], boot[48], build[16];   /* lib: the agent's version */
	int up;
	unsigned long transfers, errors;
	char last_error[256];
} npuchan;

int npuchan_ml2(npuchan *);
void npuchan_init(npuchan *c);
/* read the running NPU firmware version into running_version; 0 ok */
int npuchan_version(npuchan *c);
void npuchan_close(npuchan *c);
/* load a failed-flash record (first line = reason, optional "target=<version>" line) */
void npuchan_flash_record(npuchan *c, const char *rec, size_t len);
/* 1 when the NPU runs the version the failed flash was for: the record is cleared and void */
int npuchan_flash_void(npuchan *c);
/* mode: probe | inject | run; returns rc, *out = header + replies (new ref) */
int npuchan_run(npuchan *c, const char *mode, const char *batch, lt **out);
/* status table for ubus (path, up, ident, lib, expected, transfers, errors, last_error) */
lt *npuchan_status(const npuchan *c);
/* split a batch the way npu-ctl-run does: list of chunk strings */
lt *npuchan_chunks(const char *batch, int with_hello);
#endif
