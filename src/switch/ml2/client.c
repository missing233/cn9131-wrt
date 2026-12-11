#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "client.h"
#include "typed.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define MAX_RESULT 524288
void ml2_client_init(ml2_client *c, int asic) {
    memset(c, 0, sizeof *c);
    c->asic = asic;
    c->link.fd = -1;
    c->rss_fd = -1;
    c->key_path = "/var/run/npucmd-key";
    c->seq_path = "/var/run/npucmd-seq";
}
void ml2_client_init_stp(ml2_client *c) {
    ml2_client_init(c, 1);
    c->stp = 1;
    c->seq_path = "/var/run/npucmd-seq.stp";
}
/* Only RSS/PRS transactions share this lock. STP and other ML2 clients
 * retain their independent wire scheduling. The resident PP2 gate still
 * serializes each hardware operation against the vendor threads. */
int ml2_client_rss_lock(ml2_client *c) {
    int fd = open("/var/lock/rss.lock", O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return -errno;
    if (flock(fd, LOCK_EX | LOCK_NB)) {
        int rc = -errno;
        close(fd);
        return rc;
    }
    c->rss_fd = fd;
    return 0;
}
void ml2_client_rss_unlock(ml2_client *c) {
    if (c->rss_fd >= 0) close(c->rss_fd);
    c->rss_fd = -1;
}
void ml2_client_close(ml2_client *c) {
    ml2_client_rss_unlock(c);
    if (c->opened)
        close(c->link.fd);
    c->opened = 0;
    c->link.fd = -1;
    free(c->lines);
    c->lines = NULL;
    ml2_wipe(&c->keys, sizeof c->keys);
}
static int ready(ml2_client *c) {
    struct stat st;
    if (stat(c->key_path, &st)) return -errno;
    if (c->opened && c->key_inode == (uint64_t)st.st_ino)
        return 0;
    if (c->opened) close(c->link.fd);
    c->opened = 0;
    free(c->lines);
    c->lines = NULL;
    char file[32];
    const char *peer = c->peer ? c->peer : getenv("XGS_ML2_PEER");
    if (!peer) {
        FILE *f = fopen("/var/run/npucmd-peer", "r");
        if (f) {
            if (fgets(file, sizeof file, f)) {
                file[strcspn(file, "\r\n")] = 0;
                peer = file;
            }
            fclose(f);
        }
    }
    uint8_t mac[6];
    if (!peer || ml2_mac(peer, mac))
        return -ENOTCONN;
    if (ml2_key_read(c->key_path, &c->keys))
        return -EACCES;
    if (c->stp) {
        ml2_keys base = c->keys;
        ml2_stp_keys(&c->keys, &base);
        ml2_wipe(&base, sizeof base);
    }
    if (ml2_open(&c->link, "mvmgmt0", mac))
        return -errno;
    c->key_inode = (uint64_t)st.st_ino;
    c->opened = 1;
    return 0;
}
int ml2_client_call(ml2_client *c, ml2_msg *q, ml2_msg *r, int budget) {
    int rc = ready(c);
    if (rc)
        return rc;
    if (q->session && q->session != c->keys.session)
        return -ESTALE;
    long long end = ml2_millis() + budget;
    char seq_path[512];
    if (snprintf(seq_path, sizeof seq_path, "%s.%08x", c->seq_path, c->keys.session) >= (int)sizeof seq_path)
        return -ENAMETOOLONG;
    int fd;
    while ((fd = ml2_state_open(seq_path)) < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK)
            return -errno;
        if (ml2_millis() >= end)
            return -EBUSY;
        usleep(1000);
    }
    int left = (int)(end - ml2_millis());
    rc = left > 0 ? ml2_call(&c->link, &c->keys, fd, q, r, left) : -EBUSY;
    close(fd);
    return rc;
}
int ml2_client_job(ml2_client *c, ml2_msg *q, char **out) {
    *out = NULL;
    ml2_msg r = {0};
    int rc = ml2_client_call(c, q, &r, 90);
    if (rc)
        return rc;
    uint32_t session = q->session;
    uint64_t id = ml2_get64(r.args);
    if (!id)
        return -EPROTO;
    char *text = malloc(MAX_RESULT + 1);
    if (!text)
        return -ENOMEM;
    size_t off = 0, total = 0;
    int freed = 0;
    long long end = ml2_millis() + 25000;
    for (;;) {
        memset(q, 0, sizeof *q);
        q->op = ML2_RESULT;
        q->session = session;
        ml2_put64(q->args, id);
        ml2_put32(q->args + 8, (uint32_t)off);
        ml2_put16(q->args + 12, 1);
        memset(&r, 0, sizeof r);
        rc = ml2_client_call(c, q, &r, 90);
        if (rc == -EAGAIN || rc == -EBUSY) {
            if (ml2_millis() >= end) {
                rc = -ETIMEDOUT;
                break;
            }
            usleep(2000);
            continue;
        }
        if (rc) {
            /* the job's own error: the daemon answered RESULT and freed the slot */
            freed = r.op == ML2_RESULT && r.seq == q->seq && r.status == rc;
            break;
        }
        size_t size = ml2_get32(r.args), n = ml2_get16(r.args + 4);
        if (size > MAX_RESULT || n > ML2_ARGS - 8 || off + n > size || (off && size != total) ||
            (!n && off < size) || r.args[6] || r.args[7]) {
            rc = -EPROTO;
            break;
        }
        total = size;
        memcpy(text + off, r.args + 8, n);
        off += n;
        if (off == total)
            break;
    }
    /* The daemon freed the slot with the last chunk or the job's error. After a timeout or a
     * malformed chunk it may still hold queued or finished work: cancel it, -ESTALE is fine. */
    if (rc) {
        if (!freed) {
            memset(q, 0, sizeof *q);
            q->op = ML2_RELEASE;
            q->session = session;
            ml2_put64(q->args, id);
            (void)ml2_client_call(c, q, &r, 90);
        }
        free(text);
        return rc;
    }
    text[total] = 0;
    if (memchr(text, 0, total)) {
        free(text);
        return -EPROTO;
    }
    *out = text;
    return 0;
}
static int line_index(const char *s, unsigned *i) {
    if (strncmp(s, "asic line ", 10))
        return 0;
    const char *p = s + 10;
    unsigned n = 0;
    if (!*p)
        return -1;
    for (; *p; p++) {
        if (*p < '0' || *p > '9' || n > 8192)
            return -1;
        n = n * 10 + (unsigned)(*p - '0');
    }
    if (n >= 8192)
        return -1;
    *i = n;
    return 1;
}
static int add(char **out, size_t *used, const char *s) {
    size_t n = strlen(s);
    if (*used + n > MAX_RESULT)
        return -EOVERFLOW;
    char *p = realloc(*out, *used + n + 1);
    if (!p)
        return -ENOMEM;
    memcpy(p + *used, s, n + 1);
    *used += n;
    *out = p;
    return 0;
}
static int one(ml2_client *c, const char *line, int execute, char **answer);
static int info_batch(ml2_client *c, const char *s, int execute, char **answer) {
    char *buf = strdup(s + 16);
    if (!buf)
        return -ENOMEM;
    char *p = buf, *all = NULL;
    size_t size = 0;
    int rc = 0, count = 0;
    for (;;) {
        char *e = strstr(p, " / ");
        if (e)
            *e = 0;
        char command[ML2_TEXT_MAX];
        if (snprintf(command, sizeof command, "asic info %s", p) >= (int)sizeof command) {
            rc = -E2BIG;
            break;
        }
        char *a = NULL;
        if ((rc = one(c, command, execute, &a)))
            break;
        if (execute) {
            if (strncmp(a, "OK ", 3)) {
                *answer = a;
                free(all);
                free(buf);
                return 0;
            }
            free(a);
            if (!c->lines) {
                rc = -EPROTO;
                break;
            }
            for (const char *z = c->lines; *z; z++)
                if (*z == '\n')
                    count++;
            if ((rc = add(&all, &size, c->lines)))
                break;
        }
        if (!e)
            break;
        p = e + 3;
    }
    free(buf);
    if (!rc && execute) {
        rc = add(&all, &size, "OK BATCH ok\n");
        if (!rc) {
            free(c->lines);
            c->lines = all;
            all = NULL;
            char b[32];
            snprintf(b, sizeof b, "OK %d\n", count + 1);
            *answer = strdup(b);
            if (!*answer)
                rc = -ENOMEM;
        }
    }
    free(all);
    return rc;
}
static int one(ml2_client *c, const char *line, int execute, char **answer) {
    unsigned index;
    int is_line = line_index(line, &index);
    if (is_line < 0)
        return -EINVAL;
    if (is_line) {
        if (!execute)
            return 0;
        const char *p = c->lines;
        for (unsigned i = 0; p && i < index; i++) {
            p = strchr(p, '\n');
            if (p)
                p++;
        }
        const char *e = p ? strchr(p, '\n') : NULL;
        /* chip_lines prefetches past EOF on purpose: keep per-line ERR answers so one missing line
         * does not discard the valid prefix. */
        *answer = e ? strndup(p, (size_t)(e + 1 - p)) : strdup("ERR -4 output line unavailable\n");
        return *answer ? 0 : -ENOMEM;
    }
    if (!strncmp(line, "asic info batch ", 16))
        return info_batch(c, line, execute, answer);
    ml2_msg q = {.op = ML2_TYPED};
    int rc = ml2_text_encode(line, strlen(line), c->asic, q.args);
    if (rc)
        return rc;
    if (!execute)
        return 0;
    char canonical[ML2_TEXT_MAX];
    int multi, target;
    rc = ml2_text_decode(q.args, canonical, sizeof canonical, &target, &multi);
    if (rc)
        return rc;
    if (multi) {
        free(c->lines);
        c->lines = NULL;
    }
    char *raw = NULL;
    if ((rc = ml2_client_job(c, &q, &raw)))
        return rc;
    char *e = strchr(raw, '\n');
    if (!e || (strncmp(raw, "OK ", 3) && strncmp(raw, "ERR ", 4))) {
        free(raw);
        return -EPROTO;
    }
    if (multi) {
        if (!strncmp(raw, "OK ", 3)) {
            char *end;
            long count = strtol(raw + 3, &end, 10);
            if (end != e || count < 0 || count > 8192) {
                free(raw);
                return -EPROTO;
            }
            long got = 0;
            for (char *p = e + 1; *p;) {
                char *next = strchr(p, '\n');
                if (!next || strncmp(p, "OK ", 3)) {
                    free(raw);
                    return -EPROTO;
                }
                got++;
                p = next + 1;
            }
            if (got != count) {
                free(raw);
                return -EPROTO;
            }
            c->lines = strdup(e + 1);
            if (!c->lines) {
                free(raw);
                return -ENOMEM;
            }
        }
        e[1] = 0;
    } else if (e[1]) {
        free(raw);
        return -EPROTO;
    }
    *answer = raw;
    return 0;
}
/* Consecutive single-answer lines travel in one TYPED_MULTI frame (at most 255 packed entries in
 * the 512-byte parameter block), answered one line each. Snapshot operations, local "asic line"
 * reads and info batches go alone. */
typedef struct {
    uint8_t args[ML2_ARGS];
    size_t at;
    unsigned n;
    const char *line[255];
} batch;
/* A line whose answer decides whether anything after it may be sent at all. */
static int gate(const char *line) { return !strcmp(line, "hello 1"); }
/* Agent operations (USFP, RSS/PRS) may each take up to npucmdd's 20 s agent budget, which a
 * batch would share under one 25 s result wait: they go as their own job. */
static int entry(ml2_client *c, const char *line, uint8_t out[ML2_ARGS]) {
    unsigned index;
    if (line_index(line, &index) || !strncmp(line, "asic info batch ", 16) ||
        ml2_text_encode(line, strlen(line), c->asic, out))
        return 0;
    int multi, target, size = ml2_typed_entry(out, ML2_ARGS, &multi, &target);
    return multi || target == ML2_AGENT ? 0 : size;
}
static int flush(ml2_client *c, batch *b, char **out, size_t *used) {
    char *raw = NULL;
    int rc;
    if (b->n == 1)
        rc = one(c, b->line[0], 1, &raw);
    else {
        ml2_msg q = {.op = ML2_TYPED_MULTI};
        ml2_put16(b->args, (uint16_t)b->n);
        memcpy(q.args, b->args, b->at);
        rc = ml2_client_job(c, &q, &raw);
        /* A peer refuses the whole frame, before running any of it, when its schema table lacks one
         * entry (older peers answer that with EINVAL): the lines go singly, so the refused one
         * answers for itself and the caller sees an unsupported operation, not a broken channel. */
        if (rc == -EINVAL || rc == ML2_UNSUPPORTED) {
            rc = 0;
            for (unsigned i = 0; !rc && i < b->n; i++) {
                char *answer = NULL;
                rc = one(c, b->line[i], 1, &answer);
                if (!rc)
                    rc = add(out, used, answer);
                free(answer);
            }
            b->at = 2;
            b->n = 0;
            return rc;
        }
    }
    unsigned lines = 0;
    for (char *p = raw; !rc && *p; lines++) {
        char *e = strchr(p, '\n');
        if (!e || (strncmp(p, "OK ", 3) && strncmp(p, "ERR ", 4))) {
            rc = -EPROTO;
            break;
        }
        p = e + 1;
    }
    if (!rc && lines != b->n)
        rc = -EPROTO;
    if (!rc)
        rc = add(out, used, raw);
    free(raw);
    b->at = 2;
    b->n = 0;
    return rc;
}
int ml2_client_text(ml2_client *c, const char *request, size_t n, char **out) {
    *out = NULL;
    if (!n || n > 65536 || memchr(request, 0, n))
        return -EINVAL;
    char *buf = malloc(n + 1);
    if (!buf)
        return -ENOMEM;
    memcpy(buf, request, n);
    buf[n] = 0;
    for (char *p = buf; *p; p++)
        if (*p == '\n')
            *p = 0;
    int rc = 0;
    /* Validate the entire batch first; never send a valid prefix of unknown input. */
    for (const char *p = buf; !rc && p < buf + n; p += strlen(p) + 1)
        rc = *p ? one(c, p, 0, NULL) : -EINVAL;
    size_t used = 0;
    batch b = {.at = 2};
    for (const char *p = buf; !rc && p < buf + n; p += strlen(p) + 1) {
        uint8_t args[ML2_ARGS];
        int size = entry(c, p, args);
        if (size && b.at + (size_t)size > ML2_ARGS && (rc = flush(c, &b, out, &used)))
            break;
        if (size) {
            memcpy(b.args + b.at, args, (size_t)size);
            b.at += (size_t)size;
            b.line[b.n++] = p;
            if (!gate(p))
                continue;
        }
        if (b.n && (rc = flush(c, &b, out, &used)))
            break;
        if (!size) {
            char *answer = NULL;
            rc = one(c, p, 1, &answer);
            if (!rc)
                rc = add(out, &used, answer);
            free(answer);
            if (rc || !gate(p))
                continue;
        }
        const char *answer = *out + used - 1;
        while (answer > *out && answer[-1] != '\n')
            answer--;
        if (!strcmp(p, "hello 1") && c->expected_agent && *c->expected_agent) {
            const char *lib = strstr(answer, " lib=");
            size_t k = strlen(c->expected_agent);
            if (!lib || strncmp(lib + 5, c->expected_agent, k) || lib[5 + k] != ' ')
                break; /* npuchan reports its existing version error; no writes sent */
        }
    }
    if (!rc && b.n)
        rc = flush(c, &b, out, &used);
    free(buf);
    if (rc) {
        free(*out);
        *out = NULL;
    }
    return rc;
}
