/* acio: the I/O seam of the control plane. io_sys.c implements it on the device; tests replay a
 * recorded tape. */
#ifndef NPUD_ACIO_H
#define NPUD_ACIO_H
#include "npud.h"

typedef struct acio acio;
struct acio {
	void *ud;
	lt *(*read)(acio *io, const char *path);                    /* content or NULL */
	int (*write)(acio *io, const char *path, const lt *data);   /* atomic replace; 0 ok */
	int (*remove)(acio *io, const char *path);
	int (*access)(acio *io, const char *path);                  /* exists */
	int (*kwrite)(acio *io, const char *file, const char *line, lt **err);  /* /sys/kernel/npu/l3dev/<file>; 0 ok */
	lt *(*ubus)(acio *io, const char *obj, const char *method); /* reply table or NULL */
	lt *(*opt)(acio *io, const char *section, const char *option);   /* logical config option (string/list) */
	lt *(*sections)(acio *io, const char *config, const char *type); /* UCI sections list, NULL = no config */
	int (*npu)(acio *io, const char *mode, const char *batch, int timeout_ms, lt **out); /* channel: rc, header+reply text */
	lt *(*q)(acio *io, const char *op, const lt *args, int *ok);
	int (*act)(acio *io, const char *op, const lt *args, lt **err);
	double (*now)(acio *io);
	void (*log)(acio *io, const char *msg);
};

lt *io_q1(acio *io, const char *op, const char *a1, int *ok);
lt *io_q2(acio *io, const char *op, const char *a1, const char *a2, int *ok);
int io_act0(acio *io, const char *op, lt **err);
int io_act1(acio *io, const char *op, const char *a1, lt **err);
int io_act2(acio *io, const char *op, const char *a1, const char *a2, lt **err);
void io_logf(acio *io, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

struct accel_paths {
	const char *state;     /* journals: owner.json, status.json, refused.json, qos.json, … */
	const char *failed;    /* policy commit failure marker */
	const char *l3;
	const char *l3proc;
};
void accel_paths_default(struct accel_paths *p);
/* action: "tick" | "recover" | "off"; returns 0 ok, 1 failed (status written, fail-closed),
 * 2 a tick/recover failed on the channel transport: no further reconcile until a "recover" */
int accel_run(acio *io, const struct accel_paths *p, const char *action);
/* dev is a bridge port or a bond slave (its frames go to the master's rx_handler); a VRF member is not */
int accel_underlay_enslaved(acio *io, const char *dev);
/* the lower device of a macvlan (rtnetlink IFLA_INFO_KIND, IFLA_LINK), NULL for any other device */
lt *accel_macvlan_lower(acio *io, const char *dev);
/* Retry spacing after a failed tick/recover: 2^failures s, capped at ACCEL_BACKOFF_MAX. A failure
 * is persistent once the cap is reached; status.json "error" carries the count. */
#define ACCEL_BACKOFF_MAX 60
#define ACCEL_FAILED_AFTER 6
/* forget the gate value applied last: the next run writes the wanted value again (start-up, configuration change) */
void accel_gate_reapply(void);
void accel_gate_reset(void);
void accel_gate_resync(void);   /* NPU identity changed: push the wanted gate value to the NPU again */
/* "status" action: {owner, status, offload, kernel} (xgs-accel status JSON) */
lt *accel_status(acio *io, const struct accel_paths *p);
#endif
