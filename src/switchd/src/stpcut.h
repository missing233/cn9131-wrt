/* Thread-safe, arena-free transport for the independent STP cut thread.
 * ML2 carries fixed operation IDs and parameters; no SSH fallback. */
#ifndef SWITCHD_STPCUT_H
#define SWITCHD_STPCUT_H
#include <stddef.h>

typedef struct cut_xport cut_xport;
struct cut_xport {
	const char *name;
	/* remote tool/library names written into stpcut.txt (copied out); 0 = transport unusable */
	int (*names)(cut_xport *x, char *tool, size_t tn, char *lib, size_t ln);
	/* pairs: "PORT PEERS [PORT PEERS ...]". Always answers: via = path used, out = NPU reply
	 * or error text. Returns 0 when the reply is a CUT line. */
	int (*cut)(cut_xport *x, const char *pairs, char *via, size_t vn, char *out, size_t on);
	/* called about once a second from the main loop: want = a cut table exists */
	void (*tick)(cut_xport *x, int want);
	void (*close)(cut_xport *x);
	void *ud;
};

cut_xport *cut_xport_ml2(void);

/* One frame cuts all listed devices still outside forwarding. Returns the
 * number of devices the NPU confirmed cut; only those enter the done list. */
int stpcut_batch(cut_xport *x, const char *const *devs, unsigned count,
                 const char *state_dir, const char *sysfs, const char *logpath);
/* Every port of the published table that left forwarding and is not cut yet, in one frame. */
int stpcut_all(cut_xport *x, const char *state_dir, const char *sysfs, const char *logpath);
/* Waits on the npu.ko l2port STP event file (fd) and runs stpcut_all whenever a read returns a line
 * (events not read yet; a fresh open has one, so ports blocked before the thread listened are cut too).
 * Any number of events since the last read is one pass; a read of 0 is nothing new. Ports cut are
 * added to *cuts. Returns when the file fails (removed by an l2port stop: read error; hang-up); the
 * caller reopens it. */
void stpcut_serve(cut_xport *x, int fd, const char *state_dir, const char *sysfs, const char *logpath, long *cuts);
#endif
