/* No arena calls here: the same vtable is safe on the independent cut thread.
 * One frame carries the entire cut independently of normal plan writes. */
#include "fast_stp.h"
#include "client.h"
#include "io_l2.h"
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static struct {
    cut_xport x;
    ml2_client client;
    int initialized, ready;
} fast;
static int connect_locked(void) {
    if (!fast.initialized) {
        ml2_client_init_stp(&fast.client);
        fast.initialized = 1;
    }
    if (fast.ready)
        return 0;
    ml2_msg q = {.op = ML2_HELLO}, r = {0};
    int rc = ml2_client_call(&fast.client, &q, &r, 90);
    if (!rc && (ml2_get32(r.args) != ML2_VERSION || !(ml2_get32(r.args + 4) & 1u)))
        rc = -EPROTO;
    fast.ready = !rc;
    return rc;
}
static int names(cut_xport *x, char *tool, size_t tn, char *lib, size_t ln) {
    (void)x;
    pthread_mutex_lock(&mutex);
    int ok = fast.ready;
    if (tn)
        snprintf(tool, tn, "ml2-stp-cut");
    if (ln)
        snprintf(lib, ln, "ml2-v5");
    pthread_mutex_unlock(&mutex);
    return ok;
}
static int cut(cut_xport *x, const char *pairs, char *via, size_t vn, char *out, size_t on) {
    (void)x;
    if (vn)
        snprintf(via, vn, "ml2");
    if (on)
        snprintf(out, on, "ML2 cut unavailable");
    unsigned ports[10], masks[10], n = 0;
    const char *p = pairs;
    if (!p)
        return -EINVAL;
    while (*p) {
        while (*p == ' ')
            p++;
        if (!*p)
            break;
        if (n == 10)
            return -EINVAL;
        unsigned values[2];
        for (int j = 0; j < 2; j++) {
            while (*p == ' ')
                p++;
            if (*p < '0' || *p > '9')
                return -EINVAL;
            unsigned v = 0;
            while (*p >= '0' && *p <= '9') {
                if (v > 2046)
                    return -EINVAL;
                v = v * 10 + (unsigned)(*p++ - '0');
            }
            if (*p && *p != ' ')
                return -EINVAL;
            values[j] = v;
        }
        ports[n] = values[0];
        masks[n] = values[1];
        n++;
    }
    ml2_msg q = {.type = ML2_REQ, .op = ML2_STP_BATCH}, r = {0};
    ml2_put16(q.args, n);
    for (unsigned i = 0; i < n; i++) {
        ml2_put16(q.args + 2 + i * 4, ports[i]);
        ml2_put16(q.args + 4 + i * 4, masks[i]);
    }
    if (ml2_validate(&q))
        return -EINVAL;
    /* trylock fails promptly if another cut is still executing; no heap/arena state. */
    if (pthread_mutex_trylock(&mutex))
        return -EBUSY;
    int rc = connect_locked();
    if (!rc)
        rc = ml2_client_call(&fast.client, &q, &r, 90);
    if (rc) {
        /* Anything but a busy peer may mean a restarted or downgraded NPU: HELLO again. */
        if (rc != -EBUSY)
            fast.ready = 0;
        if (on)
            snprintf(out, on, "ML2 cut failed: %d", rc);
    } else {
        char text[256];
        size_t used = 3;
        memcpy(text, "CUT", 4);
        for (unsigned i = 0; i < n; i++) {
            int k = snprintf(text + used, sizeof text - used, " %u/%u:%u", ports[i], masks[i],
                             ml2_get32(r.args + 4 * i));
            if (k < 0 || (size_t)k >= sizeof text - used) {
                rc = -EOVERFLOW;
                break;
            }
            used += (size_t)k;
        }
        if (!rc && used + 1 > on)
            rc = -EOVERFLOW;
        if (!rc)
            memcpy(out, text, used + 1);
    }
    pthread_mutex_unlock(&mutex);
    return rc;
}
static void tick(cut_xport *x, int want) {
    (void)x;
    if (want && !pthread_mutex_trylock(&mutex)) {
        (void)connect_locked();
        pthread_mutex_unlock(&mutex);
    }
}
static void stop(cut_xport *x) {
    (void)x;
    pthread_mutex_lock(&mutex);
    ml2_client_close(&fast.client);
    fast.ready = 0;
    pthread_mutex_unlock(&mutex);
}
cut_xport *cut_xport_ml2(void) {
    fast.x = (cut_xport){.name = "ml2", .names = names, .cut = cut, .tick = tick, .close = stop};
    return &fast.x;
}
int fast_stp_start(engine *e) {
    if (!e->l2)
        return -1;
    if (e->l2->cut)
        e->l2->cut->close(e->l2->cut);
    e->l2->cut = cut_xport_ml2();
    e->l2->cut->tick(e->l2->cut, 1);
    char t[32], l[32];
    return e->l2->cut->names(e->l2->cut, t, sizeof t, l, sizeof l) ? 0 : -1;
}
