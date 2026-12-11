#ifndef ML2_AGENT_H
#define ML2_AGENT_H
#include "ml2proto.h"
/* ud is a LOCAL Unix socket path, never supplied over Ethernet. */
int ml2_agent_call(void *ud,const uint8_t args[ML2_ARGS],char *out,size_t n);
#endif
