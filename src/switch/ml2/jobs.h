#ifndef ML2_JOBS_H
#define ML2_JOBS_H
#include "ml2proto.h"
#include <pthread.h>
#define ML2_JOBS 8
#define ML2_OUTPUT 524288
/* One worker handles slow hardware/filesystem operations. The Ethernet thread
 * remains available for STP and bounded result reads. No command strings enter. */
typedef struct { uint64_t id; ml2_msg request; int state,rc; size_t len; long long touched; char text[ML2_OUTPUT]; } ml2_job;
typedef struct {
 pthread_mutex_t mutex; pthread_cond_t wake; pthread_t thread; int stop;
 int (*run)(void *,const ml2_msg *,char *,size_t); void *ud;
 ml2_job slots[ML2_JOBS];
} ml2_jobs;
int ml2_jobs_init(ml2_jobs *,int (*)(void *,const ml2_msg *,char *,size_t),void *);
int ml2_jobs_request(ml2_jobs *,const ml2_msg *,ml2_msg *);
void ml2_jobs_stop(ml2_jobs *);
#endif
