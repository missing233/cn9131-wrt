/* Fixed operation schemas shared by the client, independent daemon and agent.
 * Decoding never accepts executable names, library paths, symbols or free text.
 * The existing C library parsers are called with locally reconstructed literals. */
#include "typed.h"
#ifdef XGS_FREESTANDING
extern int snprintf(char *, size_t, const char *, ...);
extern size_t strlen(const char *);
extern int strcmp(const char *, const char *);
extern void *memcpy(void *, const void *, size_t), *memset(void *, int, size_t);
#else
#include <stdio.h>
#include <string.h>
#endif
/* Use fixed error values so the same freestanding source builds without errno.h. */
#define INVALID (-22)
#define UNSUPPORTED ML2_UNSUPPORTED
typedef struct {
    unsigned id, target, multi;
    const char *pattern;
} schema;
static const schema schemas[] = {
#define ML2_SCHEMA(i, t, m, p) {i, t, m, p},
#include "typed.def"
#undef ML2_SCHEMA
};
static unsigned mt_get16(const uint8_t *p) { return (unsigned)p[0] * 256 + p[1]; }
static void mt_put16(uint8_t *p, unsigned v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}
static uint64_t mt_get64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = (v << 8) | p[i];
    return v;
}
static void mt_put64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)v;
        v >>= 8;
    }
}
static int mt_zeros(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (p[i])
            return 0;
    return 1;
}
static int mt_hex(char c) {
    return c >= '0' && c <= '9'   ? c - '0'
           : c >= 'a' && c <= 'f' ? c - 'a' + 10
           : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                  : -1;
}
static int mt_tokens(const char *s, size_t n, char b[ML2_TEXT_MAX], char *v[64]) {
    if (!n || n >= ML2_TEXT_MAX)
        return -1;
    memcpy(b, s, n);
    b[n] = 0;
    unsigned k = 0;
    int word = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)b[i];
        if (c < ' ' || c > 126)
            return -1;
        if (c == ' ') {
            b[i] = 0;
            word = 0;
        } else if (!word) {
            if (k == 64)
                return -1;
            v[k++] = b + i;
            word = 1;
        }
    }
    return (int)k;
}
static int mt_number(const char *s, uint64_t max, uint64_t *v) {
    if (!*s)
        return -1;
    uint64_t x = 0;
    int base = 10;
    if (s[0] == '0' && s[1] == 'x') {
        base = 16;
        s += 2;
        if (!*s)
            return -1;
    }
    for (; *s; s++) {
        int d = mt_hex(*s);
        if (d < 0 || d >= base || (unsigned)d > max || x > (max - (unsigned)d) / (unsigned)base)
            return -1;
        x = x * (unsigned)base + (unsigned)d;
    }
    *v = x;
    return 0;
}
static uint64_t mt_maximum(const char *t) {
    if (!strcmp(t, "b"))
        return 1;
    if (!strcmp(t, "c"))
        return 3;
    if (!strcmp(t, "r"))
        return 7;
    if (!strcmp(t, "p") || !strcmp(t, "z"))
        return 10;
    if (!strcmp(t, "b8"))
        return 255;
    if (!strcmp(t, "v"))
        return 4094;
    if (!strcmp(t, "w"))
        return 65535;
    if (!strcmp(t, "u"))
        return UINT32_MAX;
    return INT64_MAX;
}
static unsigned mt_minimum(const char *t) { return !strcmp(t, "p") ? 1 : 0; }
static int mt_enum_value(const char *spec, const char *s, char *out, size_t cap, unsigned *idx,
                         int decode) {
    unsigned i = 0;
    const char *p = spec + 1;
    while (*p && *p != '}') {
        char value[64];
        size_t n = 0;
        while (*p && *p != ',' && *p != '}') {
            if (n + 1 >= sizeof value)
                return -1;
            value[n++] = *p++;
        }
        value[n] = 0;
        i++;
        if ((decode && i == *idx) || (!decode && !strcmp(value, s))) {
            if (decode) {
                if (n + 1 > cap)
                    return -1;
                memcpy(out, value, n + 1);
            } else
                *idx = i;
            return 0;
        }
        if (*p == ',')
            p++;
    }
    return -1;
}
/* Each schema determines its full binary layout, including fixed-capacity lists. */
static int mt_field(const char *spec, const char *s, uint8_t *b, size_t available, int decode,
                    char *out, size_t cap, size_t *used) {
    if (spec[0] == '{') {
        if (available < 2)
            return -1;
        unsigned i = decode ? mt_get16(b) : 0;
        if (mt_enum_value(spec, s, out, cap, &i, decode))
            return -1;
        if (!decode)
            mt_put16(b, i);
        *used = 2;
        return 0;
    }
    const char *t = spec + 1;
    int bytes = !strcmp(t, "h")   ? 32
                : !strcmp(t, "x") ? 16
                : !strcmp(t, "t") ? 64
                : !strcmp(t, "m") ? 6
                                  : 0;
    if (bytes) {
        if (available < (size_t)bytes)
            return -1;
        if (decode) {
            size_t need = (size_t)bytes * 2 + (bytes == 6 ? 5 : 0) + 1;
            if (cap < need)
                return -1;
            size_t pos = 0;
            for (int i = 0; i < bytes; i++) {
                if (bytes == 6 && i)
                    out[pos++] = ':';
                snprintf(out + pos, cap - pos, "%02x", b[i]);
                pos += 2;
            }
        } else {
            size_t pos = 0;
            for (int i = 0; i < bytes; i++) {
                if (bytes == 6 && i && s[pos++] != ':')
                    return -1;
                int a = mt_hex(s[pos]);
                if (a < 0)
                    return -1;
                pos++;
                int z = mt_hex(s[pos]);
                if (z < 0)
                    return -1;
                pos++;
                b[i] = (uint8_t)(a * 16 + z);
            }
            if (s[pos])
                return -1;
        }
        *used = (size_t)bytes;
        return 0;
    }
    if (!strcmp(t, "L")) {
        /* LED ABI: target:u8, op:u8, value:u16, extra:u8. */
        if (available < 5)
            return -1;
        uint64_t v;
        if (decode)
            v = b[0] | (uint64_t)b[1] << 8 | (uint64_t)mt_get16(b + 2) << 16 |
                (uint64_t)b[4] << 32;
        else if (mt_number(s, UINT64_C(0xffffffffff), &v))
            return -1;
        unsigned target = v & 255, op = (v >> 8) & 255, value = (v >> 16) & 65535,
                 extra = (v >> 32) & 255;
        if (decode) {
            if (snprintf(out, cap, "%llu", (unsigned long long)v) >= (int)cap)
                return -1;
        } else {
            b[0] = (uint8_t)target;
            b[1] = (uint8_t)op;
            mt_put16(b + 2, value);
            b[4] = (uint8_t)extra;
        }
        *used = 5;
        return 0;
    }
    if (!strcmp(t, "P")) {
        if (available < 22)
            return -1;
        unsigned n = decode ? mt_get16(b) : 0;
        if (decode) {
            if (!n || n > 10 || !mt_zeros(b + 2 + n * 2, 20 - n * 2))
                return -1;
            size_t pos = 0;
            for (unsigned i = 0; i < n; i++) {
                unsigned v = mt_get16(b + 2 + 2 * i);
                if (v < 1 || v > 10)
                    return -1;
                int k = snprintf(out + pos, cap - pos, "%s%u", i ? "," : "", v);
                if (k < 0 || (size_t)k >= cap - pos)
                    return -1;
                pos += (size_t)k;
            }
        } else {
            const char *p = s;
            while (*p) {
                char token[24];
                size_t k = 0;
                while (*p && *p != ',') {
                    if (k + 1 >= sizeof token)
                        return -1;
                    token[k++] = *p++;
                }
                token[k] = 0;
                uint64_t v;
                if (n == 10 || mt_number(token, 10, &v) || !v)
                    return -1;
                mt_put16(b + 2 + 2 * n++, (unsigned)v);
                if (*p == ',' && !*++p)
                    return -1;
            }
            if (!n)
                return -1;
            mt_put16(b, n);
        }
        *used = 22;
        return 0;
    }
    if (!strcmp(t, "i")) {
        if (available < 8)
            return -1;
        uint64_t v;
        if (decode) {
            v = mt_get64(b);
            int64_t z = (int64_t)v;
            if (z < INT32_MIN || z > INT32_MAX)
                return -1;
            if (snprintf(out, cap, "%lld", (long long)z) >= (int)cap)
                return -1;
        } else {
            int neg = *s == '-';
            if (mt_number(s + neg, neg ? 2147483648u : 2147483647u, &v))
                return -1;
            mt_put64(b, neg ? 0 - v : v);
        }
        *used = 8;
        return 0;
    }
    if (available < 8)
        return -1;
    uint64_t v;
    if (decode) {
        v = mt_get64(b);
        if (v < mt_minimum(t) || v > mt_maximum(t))
            return -1;
        if (snprintf(out, cap, "%llu", (unsigned long long)v) >= (int)cap)
            return -1;
    } else {
        if (mt_number(s, mt_maximum(t), &v) || v < mt_minimum(t))
            return -1;
        mt_put64(b, v);
    }
    *used = 8;
    return 0;
}
static int mt_encode_schema(const schema *d, char **in, int ni, uint8_t out[ML2_ARGS]) {
    char buf[ML2_TEXT_MAX], *pat[64];
    int np = mt_tokens(d->pattern, strlen(d->pattern), buf, pat);
    if (np < 0)
        return -1;
    size_t at = 2;
    int k = 0;
    memset(out, 0, ML2_ARGS);
    mt_put16(out, d->id);
    for (int i = 0; i < np; i++) {
        if (pat[i][0] != '%' && pat[i][0] != '{') {
            if (k == ni || strcmp(pat[i], in[k++]))
                return -1;
            continue;
        }
        if (pat[i][0] == '%' && pat[i][1] == '*') {
            if (at + 258 > ML2_ARGS)
                return -1;
            unsigned n = 0;
            char spec[8] = "%";
            size_t z = strlen(pat[i] + 2);
            if (z > 5)
                return -1;
            memcpy(spec + 1, pat[i] + 2, z + 1);
            while (k < ni && n < 32) {
                size_t used;
                if (mt_field(spec, in[k], out + at + 2 + 8 * n, 8, 0, 0, 0, &used))
                    break;
                n++;
                k++;
            }
            mt_put16(out + at, n);
            at += 258;
            continue;
        }
        size_t used;
        if (k == ni || mt_field(pat[i], in[k++], out + at, ML2_ARGS - at, 0, 0, 0, &used))
            return -1;
        at += used;
    }
    return k == ni ? 0 : -1;
}
int ml2_text_encode(const char *s, size_t n, int prefer_asic, uint8_t out[ML2_ARGS]) {
    char b[ML2_TEXT_MAX], *v[64];
    int nv = mt_tokens(s, n, b, v);
    if (nv <= 0)
        return INVALID;
    for (unsigned i = 0; i < sizeof schemas / sizeof *schemas; i++) {
        const schema *d = &schemas[i];
        if (d->id == (prefer_asic ? 100u : 200u))
            continue;
        if (!mt_encode_schema(d, v, nv, out))
            return 0;
    }
    memset(out, 0, ML2_ARGS);
    return UNSUPPORTED;
}
static int mt_append(char *out, size_t cap, size_t *at, const char *s) {
    size_t n = strlen(s);
    if (*at + n + (*at ? 1 : 0) + 1 > cap)
        return -1;
    if (*at)
        out[(*at)++] = ' ';
    memcpy(out + *at, s, n + 1);
    *at += n;
    return 0;
}
static int mt_decode(const uint8_t *in, size_t avail, char *out, size_t cap, int *target,
                     int *multiline, size_t *used) {
    if (avail < 2)
        return INVALID;
    unsigned id = mt_get16(in);
    const schema *d = 0;
    for (unsigned i = 0; i < sizeof schemas / sizeof *schemas; i++)
        if (schemas[i].id == id) {
            d = &schemas[i];
            break;
        }
    if (!d || !cap)
        return UNSUPPORTED;
    char b[ML2_TEXT_MAX], *pat[64];
    int np = mt_tokens(d->pattern, strlen(d->pattern), b, pat);
    if (np < 0)
        return INVALID;
    size_t pos = 2, at = 0;
    out[0] = 0;
    for (int i = 0; i < np; i++) {
        if (pat[i][0] != '%' && pat[i][0] != '{') {
            if (mt_append(out, cap, &at, pat[i]))
                return INVALID;
            continue;
        }
        if (pat[i][0] == '%' && pat[i][1] == '*') {
            if (pos + 258 > avail)
                return INVALID;
            unsigned n = mt_get16(in + pos);
            if (n > 32 || !mt_zeros(in + pos + 2 + 8 * n, 256 - 8 * n))
                return INVALID;
            char spec[8] = "%";
            size_t z = strlen(pat[i] + 2);
            if (z > 5)
                return INVALID;
            memcpy(spec + 1, pat[i] + 2, z + 1);
            for (unsigned j = 0; j < n; j++) {
                char v[160];
                size_t w;
                if (mt_field(spec, 0, (uint8_t *)in + pos + 2 + 8 * j, 8, 1, v, sizeof v, &w) ||
                    mt_append(out, cap, &at, v))
                    return INVALID;
            }
            pos += 258;
            continue;
        }
        char v[160];
        size_t w;
        if (mt_field(pat[i], 0, (uint8_t *)in + pos, avail - pos, 1, v, sizeof v, &w) ||
            mt_append(out, cap, &at, v))
            return INVALID;
        pos += w;
    }
    if (target)
        *target = (int)d->target;
    if (multiline)
        *multiline = (int)d->multi;
    *used = pos;
    return 0;
}
int ml2_text_decode(const uint8_t in[ML2_ARGS], char *out, size_t cap, int *target,
                    int *multiline) {
    size_t used;
    int rc = mt_decode(in, ML2_ARGS, out, cap, target, multiline, &used);
    if (rc)
        return rc;
    return mt_zeros(in + used, ML2_ARGS - used) ? 0 : INVALID;
}
int ml2_typed_entry(const uint8_t *in, size_t avail, int *multiline, int *target) {
    char text[ML2_TEXT_MAX];
    size_t used;
    int rc = mt_decode(in, avail, text, sizeof text, target, multiline, &used);
    return rc ? rc : (int)used;
}
