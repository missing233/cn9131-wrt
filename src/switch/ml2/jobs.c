#include "jobs.h"
#include <errno.h>
#include <signal.h>
#include <string.h>
#include <time.h>
static long long millis(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static void *worker(void *arg) {
    ml2_jobs *j = arg;
    /* Vendor MDIO semaphores are not robust: complete the current library call. */
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, NULL);
    pthread_mutex_lock(&j->mutex);
    for (;;) {
        int at = -1;
        uint64_t first = UINT64_MAX;
        for (int i = 0; i < ML2_JOBS; i++)
            if (j->slots[i].state == 1 && j->slots[i].id < first) {
                at = i;
                first = j->slots[i].id;
            }
        if (at < 0) {
            if (j->stop)
                break;
            pthread_cond_wait(&j->wake, &j->mutex);
            continue;
        }
        ml2_job *s = &j->slots[at];
        s->state = 2;
        pthread_mutex_unlock(&j->mutex);
        int rc = j->run(j->ud, &s->request, s->text, sizeof s->text);
        size_t len = strnlen(s->text, sizeof s->text);
        pthread_mutex_lock(&j->mutex);
        s->rc = len == sizeof s->text ? -EOVERFLOW : rc;
        s->len = len;
        s->touched = millis();
        s->state = 3;
    }
    pthread_mutex_unlock(&j->mutex);
    return NULL;
}
int ml2_jobs_init(ml2_jobs *j, int (*run)(void *, const ml2_msg *, char *, size_t), void *ud) {
    memset(j, 0, sizeof *j);
    j->run = run;
    j->ud = ud;
    int rc = pthread_mutex_init(&j->mutex, NULL);
    if (rc)
        return -rc;
    rc = pthread_cond_init(&j->wake, NULL);
    if (rc) {
        pthread_mutex_destroy(&j->mutex);
        return -rc;
    }
    rc = pthread_create(&j->thread, NULL, worker, j);
    if (rc) {
        pthread_cond_destroy(&j->wake);
        pthread_mutex_destroy(&j->mutex);
    }
    return -rc;
}
int ml2_jobs_request(ml2_jobs *j, const ml2_msg *q, ml2_msg *r) {
    int rc = 0;
    pthread_mutex_lock(&j->mutex);
    int submit = q->op == ML2_WORK || q->op == ML2_TYPED || q->op == ML2_TYPED_MULTI;
    if (!submit && q->op != ML2_RESULT && q->op != ML2_RELEASE) {
        rc = -EINVAL;
        goto done;
    }
    if (submit) {
        for (int i = 0; i < ML2_JOBS; i++)
            if (j->slots[i].state == 3 && millis() - j->slots[i].touched > 60000)
                memset(&j->slots[i], 0, sizeof j->slots[i]);
        int at = -1;
        for (int i = 0; i < ML2_JOBS; i++)
            if (!j->slots[i].state) {
                at = i;
                break;
            }
        if (at < 0) {
            rc = -EBUSY;
            goto done;
        }
        ml2_job *s = &j->slots[at];
        memset(s, 0, sizeof *s);
        s->id = q->seq;
        s->request = *q;
        s->state = 1;
        ml2_put64(r->args, s->id);
        pthread_cond_signal(&j->wake);
    } else {
        uint64_t id = ml2_get64(q->args);
        ml2_job *s = NULL;
        for (int i = 0; i < ML2_JOBS; i++)
            if (j->slots[i].state && j->slots[i].id == id) {
                s = &j->slots[i];
                break;
            }
        if (!s) {
            rc = -ESTALE;
            goto done;
        }
        s->touched = millis();
        /* A timed-out caller may cancel work that has not started. Hardware calls
         * already in progress must finish: never interrupt a vendor semaphore owner. */
        if (q->op == ML2_RELEASE && s->state == 1) {
            memset(s, 0, sizeof *s);
            goto done;
        }
        if (q->op == ML2_RELEASE && s->state == 2) {
            rc = -EINPROGRESS;
            goto done;
        }
        if (s->state != 3) {
            rc = -EAGAIN;
            goto done;
        }
        if (q->op == ML2_RELEASE) {
            memset(s, 0, sizeof *s);
            goto done;
        }
        /* The last chunk (or the job's error) frees the slot when the caller asks, so
         * the usual job needs no RELEASE frame; the cached reply still serves a retransmission. */
        int release = ml2_get16(q->args + 12);
        if (s->rc)
            rc = s->rc;
        else {
            size_t off = ml2_get32(q->args + 8);
            if (off > s->len) {
                rc = -EINVAL;
                goto done;
            }
            size_t n = s->len - off;
            if (n > ML2_ARGS - 8)
                n = ML2_ARGS - 8;
            ml2_put32(r->args, (uint32_t)s->len);
            ml2_put16(r->args + 4, (uint16_t)n);
            memcpy(r->args + 8, s->text + off, n);
            if (off + n < s->len)
                release = 0;
        }
        if (release)
            memset(s, 0, sizeof *s);
    }
done:
    pthread_mutex_unlock(&j->mutex);
    return rc;
}
void ml2_jobs_stop(ml2_jobs *j) {
    pthread_mutex_lock(&j->mutex);
    j->stop = 1;
    pthread_cond_signal(&j->wake);
    pthread_mutex_unlock(&j->mutex);
    pthread_join(j->thread, NULL);
    pthread_cond_destroy(&j->wake);
    pthread_mutex_destroy(&j->mutex);
}
