#include "client.h"
#include "npuchan.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int transfer(void *ud, const char *request, size_t len, lt **reply) {
    char *text = NULL;
    int rc = ml2_client_text(ud, request, len, &text);
    if (rc)
        return rc;
    *reply = lt_str(text);
    free(text);
    return 0;
}
static void destroy(void *ud) {
    ml2_client_close(ud);
    free(ud);
}
static int version(void *ud, char *out, size_t n) {
    ml2_msg q = {.op = ML2_WORK, .type = ML2_REQ};
    ml2_put16(q.args, ML2_VERSION_READ);
    char *text = NULL;
    int rc = ml2_client_job(ud, &q, &text);
    if (!rc) snprintf(out, n, "%s", text);
    free(text);
    return rc;
}
static int rss_lock(void *ud) { return ml2_client_rss_lock(ud); }
static void rss_unlock(void *ud) { ml2_client_rss_unlock(ud); }
int npuchan_ml2(npuchan *c) {
    ml2_client *m = calloc(1, sizeof *m);
    if (!m)
        return -1;
    ml2_client_init(m, 0);
    m->expected_agent = c->expect_version;
    c->xfer = transfer;
    c->xfer_ud = m;
    c->xfer_close = destroy;
    c->rss_lock = rss_lock;
    c->rss_unlock = rss_unlock;
    c->version = version;
    snprintf(c->path, sizeof c->path, "mvmgmt0/ml2");
    return 0;
}
