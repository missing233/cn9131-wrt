#ifndef XGS_ML2IO_H
#define XGS_ML2IO_H
#include "ml2proto.h"
typedef struct { int fd, ifindex; uint8_t local[6], peer[6]; } ml2_link;
int ml2_open(ml2_link *, const char *, const uint8_t [6]);
int ml2_local_mac(const char *, uint8_t [6]);
int ml2_send(ml2_link *, const uint8_t [ML2_SIZE]);
int ml2_receive(ml2_link *, uint8_t [ML2_SIZE], int);
int ml2_bootstrap(void);
int ml2_key_read(const char *, ml2_keys *);
int ml2_state_read(int, uint32_t, uint64_t *);
int ml2_state_write(int, uint32_t, uint64_t);
int ml2_state_open(const char *);
int ml2_state_valid(const char *, uint32_t);
void ml2_state_encode(uint8_t [48], uint32_t, uint64_t);
int ml2_mac(const char *, uint8_t [6]);
long long ml2_millis(void);
/* The caller locks state; the call unlocks it after allocating and sending. */
int ml2_call(ml2_link *, const ml2_keys *, int, ml2_msg *, ml2_msg *, int);
#endif
