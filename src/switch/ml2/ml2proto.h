/* Management-only Ethernet protocol. All multi-byte fields are big endian. */
#ifndef XGS_ML2PROTO_H
#define XGS_ML2PROTO_H
#include <stdint.h>
#include <stddef.h>
#define ML2_ETHERTYPE 0x88b5
#define ML2_HDR 32
#define ML2_ARGS 512
#define ML2_TAG 16
#define ML2_SIZE (ML2_HDR + ML2_ARGS + ML2_TAG)
#define ML2_VERSION 6
enum { ML2_REQ = 1, ML2_RSP = 2 };
enum { ML2_HELLO = 1, ML2_STP_CUT = 2, ML2_AGENT_READY = 16, ML2_WORK = 32, ML2_RESULT = 33, ML2_RELEASE = 34, ML2_TYPED = 35, ML2_STP_BATCH = 36, ML2_TYPED_MULTI = 37 };
enum { ML2_POE_STATUS=1, ML2_POE_SET, ML2_SENSORS, ML2_PROBE, ML2_VERSION_READ, ML2_PORTS, ML2_MIB, ML2_ATU };
typedef struct { uint32_t session; uint8_t req[32], rsp[32]; } ml2_keys;
typedef struct {
	uint8_t type;
	uint16_t op;
	uint32_t session;
	uint64_t seq;
	int32_t status;
	uint8_t args[ML2_ARGS];
} ml2_msg;
void ml2_sha256(const void *, size_t, uint8_t [32]);
void ml2_hmac(const uint8_t *, size_t, const void *, size_t, const void *, size_t, uint8_t [32]);
void ml2_derive(ml2_keys *, uint32_t, const uint8_t [32]);
void ml2_stp_keys(ml2_keys *, const ml2_keys *);
void ml2_wipe(void *, size_t);
int ml2_ct_equal(const void *, const void *, size_t);
void ml2_put16(uint8_t *, uint16_t);
uint16_t ml2_get16(const uint8_t *);
void ml2_put32(uint8_t *, uint32_t);
uint32_t ml2_get32(const uint8_t *);
void ml2_put64(uint8_t *, uint64_t);
uint64_t ml2_get64(const uint8_t *);
int ml2_encode(uint8_t [ML2_SIZE], const ml2_msg *, const ml2_keys *);
int ml2_decode(ml2_msg *, const uint8_t *, size_t, const ml2_keys *, int);
int ml2_validate(const ml2_msg *);
#define ML2_WINDOW 128
typedef struct {
    uint64_t seq;
    uint8_t request[ML2_SIZE], response[ML2_SIZE];
} ml2_cached;
typedef struct {
    ml2_keys keys;
    uint64_t hi, floor;
    int initialized;
    ml2_cached cache[ML2_WINDOW];
} ml2_server;
/* persist runs before dispatch. An uncertain operation is never retried after
 * restart. A fresh sequence can repeat only idempotent operations. */
int ml2_process(ml2_server *, const uint8_t *, size_t, uint8_t [ML2_SIZE],
	int (*persist)(void *, uint64_t), int (*dispatch)(void *, const ml2_msg *, ml2_msg *), void *);
#endif
