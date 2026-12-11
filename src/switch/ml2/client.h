#ifndef ML2_CLIENT_H
#define ML2_CLIENT_H
#include "ml2io.h"
typedef struct {
 ml2_link link;ml2_keys keys;int opened,asic,rss_fd,stp;
 const char *peer,*key_path,*seq_path;
 uint64_t key_inode;
 const char *expected_agent; /* agent version (npuchan.expect_version); checked before batch writes */
 char *lines; /* immutable multiline snapshot, owned by this client */
} ml2_client;
void ml2_client_init(ml2_client *,int asic);
void ml2_client_init_stp(ml2_client *);
void ml2_client_close(ml2_client *);
int ml2_client_rss_lock(ml2_client *);
void ml2_client_rss_unlock(ml2_client *);
int ml2_client_call(ml2_client *,ml2_msg *,ml2_msg *,int budget_ms);
int ml2_client_job(ml2_client *,ml2_msg *,char **out);
/* The daemon's existing local syntax is translated before sending. Unknown
 * operations/paths/symbols fail before any part of the batch is executed. */
int ml2_client_text(ml2_client *,const char *,size_t,char **out);
#endif
