#include "ml2proto.h"
#include "typed.h"
#include <errno.h>
#include <string.h>
void ml2_put16(uint8_t *p, uint16_t v) {
    p[0] = v >> 8;
    p[1] = v;
}
uint16_t ml2_get16(const uint8_t *p) { return (uint16_t)p[0] << 8 | p[1]; }
void ml2_put32(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++)
        p[i] = v >> (24 - i * 8);
}
uint32_t ml2_get32(const uint8_t *p) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++)
        v = v << 8 | p[i];
    return v;
}
void ml2_put64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++)
        p[i] = v >> (56 - i * 8);
}
uint64_t ml2_get64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = v << 8 | p[i];
    return v;
}
static int zero(const uint8_t *p, size_t n) {
    uint8_t v = 0;
    while (n--)
        v |= *p++;
    return !v;
}
int ml2_encode(uint8_t b[ML2_SIZE], const ml2_msg *m, const ml2_keys *k) {
    uint8_t tag[32];
    if (!m->seq || !k->session || m->session != k->session ||
        (m->type != ML2_REQ && m->type != ML2_RSP))
        return -EINVAL;
    memset(b, 0, ML2_SIZE);
    memcpy(b, "XGM2", 4);
    b[4] = ML2_VERSION;
    b[5] = m->type;
    ml2_put16(b + 6, m->op);
    ml2_put32(b + 8, m->session);
    ml2_put64(b + 12, m->seq);
    ml2_put32(b + 20, (uint32_t)m->status);
    memcpy(b + ML2_HDR, m->args, ML2_ARGS);
    ml2_hmac(m->type == ML2_REQ ? k->req : k->rsp, 32, b, ML2_HDR + ML2_ARGS, 0, 0, tag);
    memcpy(b + ML2_HDR + ML2_ARGS, tag, ML2_TAG);
    ml2_wipe(tag, sizeof tag);
    return 0;
}
int ml2_decode(ml2_msg *m, const uint8_t *b, size_t n, const ml2_keys *k, int type) {
    uint8_t tag[32];
    if (n != ML2_SIZE || memcmp(b, "XGM2", 4) || b[4] != ML2_VERSION || b[5] != type ||
        !zero(b + 24, 8))
        return -EINVAL;
    if (type != ML2_REQ && type != ML2_RSP)
        return -EINVAL;
    if (!k->session || ml2_get32(b + 8) != k->session || !ml2_get64(b + 12))
        return -EACCES;
    ml2_hmac(type == ML2_REQ ? k->req : k->rsp, 32, b, ML2_HDR + ML2_ARGS, 0, 0, tag);
    int valid = ml2_ct_equal(tag, b + ML2_HDR + ML2_ARGS, ML2_TAG);
    ml2_wipe(tag, sizeof tag);
    if (!valid)
        return -EACCES;
    memset(m, 0, sizeof *m);
    m->type = type;
    m->op = ml2_get16(b + 6);
    m->session = k->session;
    m->seq = ml2_get64(b + 12);
    m->status = (int32_t)ml2_get32(b + 20);
    memcpy(m->args, b + ML2_HDR, ML2_ARGS);
    return 0;
}
int ml2_validate(const ml2_msg *m) {
    if (m->type != ML2_REQ || m->status)
        return -EINVAL;
    switch (m->op) {
    case ML2_HELLO:
    case ML2_AGENT_READY:
        return zero(m->args, ML2_ARGS) ? 0 : -EINVAL;
    case ML2_STP_CUT: {
        unsigned p = ml2_get16(m->args), peers = ml2_get16(m->args + 2);
        return p >= 1 && p <= 10 && peers && !(peers & ~2046u) && !(peers & (1u << p)) &&
                       zero(m->args + 4, ML2_ARGS - 4)
                   ? 0
                   : -EINVAL;
    }
    case ML2_TYPED: {
        char text[ML2_TEXT_MAX];
        return ml2_text_decode(m->args, text, sizeof text, 0, 0);
    }
    case ML2_TYPED_MULTI: {
        unsigned n = ml2_get16(m->args);
        size_t at = 2;
        if (!n)
            return -EINVAL;
        /* Each entry answers with one line; a multi-line result could not be split per entry. */
        for (unsigned i = 0; i < n; i++) {
            int multi, size = ml2_typed_entry(m->args + at, ML2_ARGS - at,&multi,NULL);
            /* an entry missing from this schema table: the same status a single TYPED gets */
            if (size == ML2_UNSUPPORTED)
                return size;
            if (size < 0 || multi)
                return -EINVAL;
            at += (size_t)size;
        }
        return zero(m->args + at, ML2_ARGS - at) ? 0 : -EINVAL;
    }
    case ML2_STP_BATCH: {
        unsigned n = ml2_get16(m->args);
        if (n < 1 || n > 10 || !zero(m->args + 2 + 4 * n, ML2_ARGS - 2 - 4 * n))
            return -EINVAL;
        for (unsigned i = 0; i < n; i++) {
            unsigned p = ml2_get16(m->args + 2 + 4 * i), mask = ml2_get16(m->args + 4 + 4 * i);
            if (p < 1 || p > 10 || !mask || (mask & ~2046u) || (mask & (1u << p)))
                return -EINVAL;
        }
        return 0;
    }
    case ML2_WORK: {
        unsigned kind = ml2_get16(m->args), a = ml2_get16(m->args + 2), b = ml2_get16(m->args + 4);
        if (!zero(m->args + 6, ML2_ARGS - 6))
            return -EINVAL;
        switch (kind) {
        case ML2_POE_STATUS:
        case ML2_PROBE:
        case ML2_VERSION_READ:
        case ML2_PORTS:
            return !a && !b ? 0 : -EINVAL;
        case ML2_POE_SET:
            return (a == 11 || a == 12) && b <= 1 ? 0 : -EINVAL;
        case ML2_SENSORS:
            return a <= 1 && !b ? 0 : -EINVAL;
        case ML2_MIB:
            return a >= 1 && a <= 10 && !b ? 0 : -EINVAL;
        case ML2_ATU:
            return a >= 1 && a <= 4094 && !b ? 0 : -EINVAL;
        default:
            return -EOPNOTSUPP;
        }
    }
    case ML2_RESULT:
        return ml2_get64(m->args) && ml2_get32(m->args + 8) <= 524288 &&
                       ml2_get16(m->args + 12) <= 1 && zero(m->args + 14, ML2_ARGS - 14)
                   ? 0
                   : -EINVAL;
    case ML2_RELEASE:
        return ml2_get64(m->args) && zero(m->args + 8, ML2_ARGS - 8) ? 0 : -EINVAL;
    default:
        return -EOPNOTSUPP;
    }
}
int ml2_process(ml2_server *s, const uint8_t *in, size_t n, uint8_t out[ML2_SIZE],
                int (*persist)(void *, uint64_t),
                int (*dispatch)(void *, const ml2_msg *, ml2_msg *), void *ud) {
    ml2_msg req, rsp;
    int r = ml2_decode(&req, in, n, &s->keys, ML2_REQ);
    if (r)
        return r;
    if (!s->initialized) {
        /* After a restart every sequence through the durable high water is spent. */
        s->floor = s->hi;
        s->initialized = 1;
    }
    if (req.seq <= s->floor || (req.seq <= s->hi && s->hi - req.seq >= ML2_WINDOW))
        return -EALREADY;
    ml2_cached *entry = &s->cache[req.seq % ML2_WINDOW];
    if (entry->seq == req.seq) {
        if (!ml2_ct_equal(in, entry->request, ML2_SIZE))
            return -EALREADY;
        memcpy(out, entry->response, ML2_SIZE);
        return 1;
    }
    memset(&rsp, 0, sizeof rsp);
    rsp.type = ML2_RSP;
    rsp.op = req.op;
    rsp.seq = req.seq;
    rsp.session = req.session;
    r = ml2_validate(&req);
    if (req.seq > s->hi) {
        if (!persist || persist(ud, req.seq))
            return -EIO;
        s->hi = req.seq;
    }
    rsp.status = r ? r : dispatch(ud, &req, &rsp);
    ml2_encode(out, &rsp, &s->keys);
    memcpy(entry->request, in, ML2_SIZE);
    memcpy(entry->response, out, ML2_SIZE);
    entry->seq = req.seq;
    return 0;
}
