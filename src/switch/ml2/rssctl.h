#ifndef ML2_RSSCTL_H
#define ML2_RSSCTL_H
#include "client.h"
int ml2_client_rss(ml2_client *, int parser, const char *action, unsigned mask, char *output,
                   size_t capacity);
/* steer-dump: the resident library writes its read-only register snapshot on the NPU;
 * *bytes receives the file size. */
int ml2_client_steer_dump(ml2_client *, long *bytes);
#endif
