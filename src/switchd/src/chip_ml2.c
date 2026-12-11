/* Keep chip.c's plan/rollback semantics; replace its transport at one seam. */
#include "chip.h"
#include "client.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifndef NPU_MODULE_DIR
#define NPU_MODULE_DIR "/sys/module/npu"
#endif
static int atu(chip *c, sv *add, sv *del, sv *report) {
    if (!c->asic_cmd)
        return -ENOSYS;
    sv *results = sv_arr();
    for (int phase = 0; phase < 2; phase++) {
        sv *entries = phase ? add : del;
        for (int i = 0; i < sv_len(entries); i++) {
            sv *e = sv_at(entries, i);
            const char *mac = sv_gets(e, "mac");
            if (!mac)
                return -EINVAL;
            const char *command =
                phase
                    ? ar_printf("info mac add %s %s %s %s", sv_num_text(sv_n(sv_get(e, "vid"), 0)),
                                mac, sv_num_text(sv_n(sv_get(e, "mask"), 0)),
                                sv_num_text(sv_n(sv_get(e, "state"), 7)))
                    : ar_printf("info mac del %s %s", sv_num_text(sv_n(sv_get(e, "vid"), 0)), mac);
            sv *r = chip_lines(c, command);
            if (!r)
                return -EIO;
            sv_push(results, r);
        }
    }
    if (report)
        sv_set(report, "replies", results);
    return 0;
}
static char *transfer(void *ud, const char *request) {
    chip *c = ud;
    char *text = NULL;
    int rc = ml2_client_text(c->ud, request, strlen(request), &text);
    if (rc) {
        /* without npu.ko there is no management interface: say that, not the transport errno */
        if (access(NPU_MODULE_DIR, F_OK))
            snprintf(c->last_error, sizeof c->last_error, "npu.ko not loaded (%s missing)", NPU_MODULE_DIR);
        else
            snprintf(c->last_error, sizeof c->last_error, "ML2 chip operation failed (%d)", rc);
        c->xfer_rc = rc;
        return NULL;
    }
    char *answer = ar_strdup(text);
    free(text);
    return answer;
}
chip *chip_ml2(void) {
    chip *c = chip_npuctl();
    if (!c)
        return NULL;
    ml2_client *m = calloc(1, sizeof *m);
    if (!m) {
        free(c);
        return NULL;
    }
    ml2_client_init(m, 1);
    c->name = "ml2";
    c->ud = m;
    c->xfer_hook = transfer;
    c->xfer_ud = c;
    c->atu_sync = atu;
    return c;
}
