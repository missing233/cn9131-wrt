#ifndef ML2_TYPED_H
#define ML2_TYPED_H
#include "ml2proto.h"
#define ML2_TEXT_MAX 1024
#define ML2_AGENT 1
#define ML2_ASIC 2
/* status of an operation missing from a schema table (Linux -EOPNOTSUPP, fixed on the wire) */
#define ML2_UNSUPPORTED (-95)
/* Local adapter syntax only. Ethernet carries only the schema ID and binary fields.
 * prefer_asic selects the daemon identity for chip's hello; all other IDs are unique. */
int ml2_text_encode(const char *,size_t,int prefer_asic,uint8_t [ML2_ARGS]);
int ml2_text_decode(const uint8_t [ML2_ARGS],char *,size_t,int *target,int *multiline);
/* One TYPED_MULTI entry (schema ID and fields, no padding): its encoded size or an error. */
int ml2_typed_entry(const uint8_t *,size_t avail,int *multiline,int *target);
#endif
