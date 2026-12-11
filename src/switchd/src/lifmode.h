/* NPU LIF forwarding mode fallback (lifmode.c). */
#ifndef SWITCHD_LIFMODE_H
#define SWITCHD_LIFMODE_H
#include <stddef.h>
#define LIFM_INTERVAL 10
#define LIFM_SETTLE 2
#define LIFM_HOLD 30
#define LIFM_MAXTRY 3
typedef struct { int lif; char mode[8]; } lifm_entry;
typedef struct { int has, tries; double last; char wtag[4]; } lifm_key;
int lifm_parse(const char *text, lifm_entry *out, int max);
const char *lifm_have(const lifm_entry *t, int n, int lif);
int lifm_decide(lifm_key *k, const char *port, int lif, const char *want, const char *have, int admin_up, double now, int hold, int maxtry, char *log, size_t logn);
#endif
