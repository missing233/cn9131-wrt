/* switchd value type and arena (sv.h). */
#include "sv.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <stdint.h>

struct ablock { struct ablock *next; size_t used, cap; char data[]; };
struct arena { struct ablock *head; };
static arena *cur;

arena *arena_new(void) { arena *a = calloc(1, sizeof *a); if (!a) abort(); return a; }
void arena_free(arena *a)
{
	if (!a) return;
	struct ablock *b = a->head;
	while (b) { struct ablock *n = b->next; free(b); b = n; }
	free(a);
}
arena *arena_use(arena *a) { arena *o = cur; cur = a; return o; }
void *ar_alloc(size_t n)
{
	if (!cur) { fprintf(stderr, "switchd: no arena\n"); abort(); }
	n = (n + 15) & ~(size_t)15;
	struct ablock *b = cur->head;
	if (!b || b->cap - b->used < n) {
		size_t cap = n > 65536 ? n : 65536;
		struct ablock *nb = malloc(sizeof *nb + cap);
		if (!nb) abort();
		nb->used = 0; nb->cap = cap;
		if (n > 65536 && b) { nb->next = b->next; b->next = nb; b = nb; }
		else { nb->next = b; cur->head = nb; b = nb; }
	}
	void *p = b->data + b->used;
	b->used += n;
	memset(p, 0, n);
	return p;
}
char *ar_strndup(const char *s, size_t n) { char *p = ar_alloc(n + 1); memcpy(p, s, n); p[n] = 0; return p; }
char *ar_strdup(const char *s) { return s ? ar_strndup(s, strlen(s)) : NULL; }
char *ar_vprintf(const char *fmt, va_list ap)
{
	va_list c; va_copy(c, ap);
	int n = vsnprintf(NULL, 0, fmt, c);
	va_end(c);
	char *p = ar_alloc((size_t)n + 1);
	vsnprintf(p, (size_t)n + 1, fmt, ap);
	return p;
}
char *ar_printf(const char *fmt, ...) { va_list ap; va_start(ap, fmt); char *p = ar_vprintf(fmt, ap); va_end(ap); return p; }

swd_try *swd_cur;
void swd_fail(const char *fmt, ...)
{
	va_list ap; va_start(ap, fmt);
	if (!swd_cur) { vfprintf(stderr, fmt, ap); fputc('\n', stderr); abort(); }
	vsnprintf(swd_cur->msg, sizeof swd_cur->msg, fmt, ap);
	va_end(ap);
	longjmp(swd_cur->jb, 1);
}

static sv NILV = { SV_NIL, { 0 } };
sv *sv_nil(void) { return &NILV; }
sv *sv_bool(int b) { sv *v = ar_alloc(sizeof *v); v->t = SV_BOOL; v->u.b = !!b; return v; }
sv *sv_num(double n) { sv *v = ar_alloc(sizeof *v); v->t = SV_NUM; v->u.n = n; return v; }
sv *sv_strn(const char *s, size_t n) { sv *v = ar_alloc(sizeof *v); v->t = SV_STR; v->u.s.p = ar_strndup(s, n); v->u.s.len = n; return v; }
sv *sv_str(const char *s) { return s ? sv_strn(s, strlen(s)) : &NILV; }
sv *sv_strf(const char *fmt, ...) { va_list ap; va_start(ap, fmt); char *p = ar_vprintf(fmt, ap); va_end(ap); return sv_str(p); }
sv *sv_arr(void) { sv *v = ar_alloc(sizeof *v); v->t = SV_ARR; return v; }
sv *sv_obj(void) { sv *v = ar_alloc(sizeof *v); v->t = SV_OBJ; return v; }

int sv_isnil(const sv *v) { return !v || v->t == SV_NIL; }
int sv_truthy(const sv *v) { return v && v->t != SV_NIL && !(v->t == SV_BOOL && !v->u.b); }
int sv_istable(const sv *v) { return v && (v->t == SV_ARR || v->t == SV_OBJ); }
const char *sv_s(const sv *v) { return v && v->t == SV_STR ? v->u.s.p : NULL; }
double sv_n(const sv *v, double d) { return v && v->t == SV_NUM ? v->u.n : d; }
int sv_isint(const sv *v) { return v && v->t == SV_NUM && floor(v->u.n) == v->u.n && isfinite(v->u.n); }
int sv_len(const sv *v) { return v && v->t == SV_ARR ? v->u.a.n : 0; }
sv *sv_at(const sv *v, int i) { return v && v->t == SV_ARR && i >= 0 && i < v->u.a.n ? v->u.a.v[i] : NULL; }
int sv_is_seq(const sv *v) { return v && (v->t == SV_ARR || (v->t == SV_OBJ && v->u.o.n == 0)); }

static int findk(const sv *o, const char *k)
{
	for (int i = 0; i < o->u.o.n; i++) if (!strcmp(o->u.o.k[i], k)) return i;
	return -1;
}
sv *sv_get(const sv *o, const char *k)
{
	if (!o || o->t != SV_OBJ) return NULL;
	int i = findk(o, k);
	return i < 0 ? NULL : o->u.o.v[i];
}
/* t[k]: arrays by 1-based index, objects by decimal string key */
sv *sv_geti(const sv *o, long k)
{
	if (o && o->t == SV_ARR) return k >= 1 && k <= o->u.a.n ? o->u.a.v[k - 1] : NULL;
	char b[32]; snprintf(b, sizeof b, "%ld", k); return sv_get(o, b);
}
int sv_has(const sv *o, const char *k) { return !sv_isnil(sv_get(o, k)); }
static void grow(void ***v, int n, int *cap, size_t sz)
{
	if (n < *cap) return;
	int nc = *cap ? *cap * 2 : 8;
	void **nv = ar_alloc(sz * (size_t)nc);
	if (*v) memcpy(nv, *v, sz * (size_t)n);
	*v = nv; *cap = nc;
}
void sv_set(sv *o, const char *k, sv *v)
{
	if (o->t == SV_ARR && o->u.a.n == 0) o->t = SV_OBJ;
	if (o->t != SV_OBJ) swd_fail("internal: sv_set on non-object");
	int i = findk(o, k);
	if (sv_isnil(v)) {
		if (i < 0) return;
		memmove(&o->u.o.k[i], &o->u.o.k[i + 1], sizeof(char *) * (size_t)(o->u.o.n - i - 1));
		memmove(&o->u.o.v[i], &o->u.o.v[i + 1], sizeof(sv *) * (size_t)(o->u.o.n - i - 1));
		o->u.o.n--;
		return;
	}
	if (i >= 0) { o->u.o.v[i] = v; return; }
	int cap = o->u.o.cap;
	grow((void ***)&o->u.o.k, o->u.o.n, &cap, sizeof(char *));
	cap = o->u.o.cap;
	grow((void ***)&o->u.o.v, o->u.o.n, &cap, sizeof(sv *));
	o->u.o.cap = cap;
	o->u.o.k[o->u.o.n] = ar_strdup(k);
	o->u.o.v[o->u.o.n++] = v;
}
void sv_seti(sv *o, long k, sv *v) { char b[32]; snprintf(b, sizeof b, "%ld", k); sv_set(o, b, v); }
void sv_push(sv *a, sv *v)
{
	if (a->t == SV_OBJ && a->u.o.n == 0) { a->t = SV_ARR; a->u.a.v = NULL; a->u.a.n = a->u.a.cap = 0; }
	if (a->t != SV_ARR) swd_fail("internal: sv_push on non-array");
	grow((void ***)&a->u.a.v, a->u.a.n, &a->u.a.cap, sizeof(sv *));
	a->u.a.v[a->u.a.n++] = v ? v : &NILV;
}
void sv_insert(sv *a, int pos, sv *v)
{
	sv_push(a, v);
	memmove(&a->u.a.v[pos + 1], &a->u.a.v[pos], sizeof(sv *) * (size_t)(a->u.a.n - 1 - pos));
	a->u.a.v[pos] = v;
}
int sv_nkeys(const sv *o) { return o && o->t == SV_OBJ ? o->u.o.n : 0; }
const char *sv_key(const sv *o, int i) { return o->u.o.k[i]; }
sv *sv_val(const sv *o, int i) { return o->u.o.v[i]; }
static int strp_cmp(const void *a, const void *b, void *ud) { (void)ud; return strcmp(*(const char *const *)a, *(const char *const *)b); }
const char **sv_sorted_keys(const sv *o, int *n)
{
	int c = sv_nkeys(o);
	const char **k = ar_alloc(sizeof(char *) * (size_t)(c + 1));
	for (int i = 0; i < c; i++) k[i] = o->u.o.k[i];
	ptr_sort((void **)k, c, strp_cmp, NULL);
	*n = c;
	return k;
}
const char *sv_gets(const sv *o, const char *k) { return sv_s(sv_get(o, k)); }
int sv_getb(const sv *o, const char *k) { sv *v = sv_get(o, k); return v && v->t == SV_BOOL && v->u.b; }
sv *sv_ensure_obj(sv *o, const char *k) { sv *v = sv_get(o, k); if (!sv_istable(v)) { v = sv_obj(); sv_set(o, k, v); } return v; }
sv *sv_ensure_arr(sv *o, const char *k) { sv *v = sv_get(o, k); if (!sv_istable(v)) { v = sv_arr(); sv_set(o, k, v); } return v; }

sv *sv_copy(const sv *v)
{
	if (!v) return NULL;
	switch (v->t) {
	case SV_NIL: return &NILV;
	case SV_BOOL: return sv_bool(v->u.b);
	case SV_NUM: return sv_num(v->u.n);
	case SV_STR: return sv_strn(v->u.s.p, v->u.s.len);
	case SV_ARR: { sv *r = sv_arr(); for (int i = 0; i < v->u.a.n; i++) sv_push(r, sv_copy(v->u.a.v[i])); return r; }
	case SV_OBJ: { sv *r = sv_obj(); for (int i = 0; i < v->u.o.n; i++) sv_set(r, v->u.o.k[i], sv_copy(v->u.o.v[i])); return r; }
	}
	return NULL;
}
int sv_equal(const sv *a, const sv *b)
{
	if (sv_isnil(a) || sv_isnil(b)) return sv_isnil(a) && sv_isnil(b);
	if (sv_is_seq(a) && sv_is_seq(b) && sv_len(a) == 0 && sv_len(b) == 0 && sv_nkeys(a) == 0 && sv_nkeys(b) == 0) return 1;
	if (a->t != b->t) return 0;
	switch (a->t) {
	case SV_BOOL: return a->u.b == b->u.b;
	case SV_NUM: return a->u.n == b->u.n;
	case SV_STR: return a->u.s.len == b->u.s.len && !memcmp(a->u.s.p, b->u.s.p, a->u.s.len);
	case SV_ARR:
		if (a->u.a.n != b->u.a.n) return 0;
		for (int i = 0; i < a->u.a.n; i++) if (!sv_equal(a->u.a.v[i], b->u.a.v[i])) return 0;
		return 1;
	case SV_OBJ: {
		int na = 0, nb = 0;
		for (int i = 0; i < a->u.o.n; i++) if (!sv_isnil(a->u.o.v[i])) { na++; if (!sv_equal(a->u.o.v[i], sv_get(b, a->u.o.k[i]))) return 0; }
		for (int i = 0; i < b->u.o.n; i++) if (!sv_isnil(b->u.o.v[i])) nb++;
		return na == nb;
	}
	default: return 1;
	}
}

static void msort(void **v, void **tmp, int n, int (*cmp)(const void *, const void *, void *), void *ud)
{
	if (n < 2) return;
	int m = n / 2;
	msort(v, tmp, m, cmp, ud);
	msort(v + m, tmp, n - m, cmp, ud);
	int i = 0, j = m, k = 0;
	while (i < m && j < n) tmp[k++] = cmp(&v[j], &v[i], ud) < 0 ? v[j++] : v[i++];
	while (i < m) tmp[k++] = v[i++];
	while (j < n) tmp[k++] = v[j++];
	memcpy(v, tmp, sizeof(void *) * (size_t)n);
}
void ptr_sort(void **v, int n, int (*cmp)(const void *, const void *, void *), void *ud)
{
	if (n < 2) return;
	void **tmp = malloc(sizeof(void *) * (size_t)n);
	if (!tmp) abort();
	msort(v, tmp, n, cmp, ud);
	free(tmp);
}
struct svcmp { sv_cmp f; void *ud; };
static int svc(const void *a, const void *b, void *ud) { struct svcmp *c = ud; return c->f(*(sv *const *)a, *(sv *const *)b, c->ud); }
void sv_sort(sv *arr, sv_cmp cmp, void *ud)
{
	if (!arr || arr->t != SV_ARR) return;
	struct svcmp c = { cmp, ud };
	ptr_sort((void **)arr->u.a.v, arr->u.a.n, svc, &c);
}
void sort_strings(const char **v, int n) { ptr_sort((void **)v, n, strp_cmp, NULL); }
static int lcmp(const void *a, const void *b) { long x = *(const long *)a, y = *(const long *)b; return x < y ? -1 : x > y; }
void sort_ints(long *v, int n) { qsort(v, (size_t)n, sizeof *v, lcmp); }

void sb_add(sbuf *b, const char *s, size_t n)
{
	if (b->n + n + 1 > b->cap) {
		size_t nc = b->cap ? b->cap : 256;
		while (nc < b->n + n + 1) nc *= 2;
		char *np = ar_alloc(nc);
		if (b->p) memcpy(np, b->p, b->n);
		b->p = np; b->cap = nc;
	}
	memcpy(b->p + b->n, s, n);
	b->n += n;
	b->p[b->n] = 0;
}
void sb_puts(sbuf *b, const char *s) { sb_add(b, s, strlen(s)); }
void sb_printf(sbuf *b, const char *fmt, ...) { va_list ap; va_start(ap, fmt); char *p = ar_vprintf(fmt, ap); va_end(ap); sb_puts(b, p); }
char *sb_done(sbuf *b) { if (!b->p) return ar_strdup(""); return b->p; }

char *sv_num_text(double n)
{
	if (floor(n) == n && fabs(n) < 1e15) return ar_printf("%.0f", n);
	return ar_printf("%.14g", n);
}
struct jp { const char *s, *e; char *err; size_t errn; int depth; };
static void ws(struct jp *p) { while (p->s < p->e && (*p->s == ' ' || *p->s == '\t' || *p->s == '\n' || *p->s == '\r')) p->s++; }
static sv *jfail(struct jp *p, const char *m) { if (p->err && !p->err[0]) snprintf(p->err, p->errn, "%s", m); return NULL; }
static void utf8(sbuf *b, unsigned c)
{
	char t[4]; int n;
	if (c < 0x80) { t[0] = (char)c; n = 1; }
	else if (c < 0x800) { t[0] = (char)(0xC0 | c >> 6); t[1] = (char)(0x80 | (c & 63)); n = 2; }
	else if (c < 0x10000) { t[0] = (char)(0xE0 | c >> 12); t[1] = (char)(0x80 | (c >> 6 & 63)); t[2] = (char)(0x80 | (c & 63)); n = 3; }
	else { t[0] = (char)(0xF0 | c >> 18); t[1] = (char)(0x80 | (c >> 12 & 63)); t[2] = (char)(0x80 | (c >> 6 & 63)); t[3] = (char)(0x80 | (c & 63)); n = 4; }
	sb_add(b, t, (size_t)n);
}
static int hex4(const char *s, unsigned *o)
{
	unsigned v = 0;
	for (int i = 0; i < 4; i++) {
		char c = s[i]; v <<= 4;
		if (c >= '0' && c <= '9') v |= (unsigned)(c - '0');
		else if (c >= 'a' && c <= 'f') v |= (unsigned)(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F') v |= (unsigned)(c - 'A' + 10);
		else return 0;
	}
	*o = v; return 1;
}
static sv *jstr(struct jp *p)
{
	sbuf b = { 0 };
	p->s++;
	while (p->s < p->e && *p->s != '"') {
		char c = *p->s++;
		if (c == '\\') {
			if (p->s >= p->e) return jfail(p, "bad escape");
			c = *p->s++;
			switch (c) {
			case 'n': sb_add(&b, "\n", 1); break;
			case 't': sb_add(&b, "\t", 1); break;
			case 'r': sb_add(&b, "\r", 1); break;
			case 'b': sb_add(&b, "\b", 1); break;
			case 'f': sb_add(&b, "\f", 1); break;
			case 'u': {
				unsigned u;
				if (p->e - p->s < 4 || !hex4(p->s, &u)) return jfail(p, "bad \\u");
				p->s += 4;
				if (u >= 0xD800 && u < 0xDC00 && p->e - p->s >= 6 && p->s[0] == '\\' && p->s[1] == 'u') {
					unsigned l;
					if (hex4(p->s + 2, &l) && l >= 0xDC00 && l < 0xE000) { p->s += 6; u = 0x10000 + ((u - 0xD800) << 10) + (l - 0xDC00); }
				}
				utf8(&b, u);
				break;
			}
			default: sb_add(&b, &c, 1);
			}
		} else sb_add(&b, &c, 1);
	}
	if (p->s >= p->e) return jfail(p, "unterminated string");
	p->s++;
	return sv_strn(b.p ? b.p : "", b.n);
}
static sv *jval(struct jp *p)
{
	ws(p);
	if (p->s >= p->e) return jfail(p, "unexpected end");
	if (++p->depth > 200) return jfail(p, "too deep");
	sv *r = NULL;
	char c = *p->s;
	if (c == '{') {
		r = sv_obj(); p->s++; ws(p);
		if (p->s < p->e && *p->s == '}') { p->s++; goto out; }
		for (;;) {
			ws(p);
			if (p->s >= p->e || *p->s != '"') return jfail(p, "expected key");
			sv *k = jstr(p); if (!k) return NULL;
			ws(p);
			if (p->s >= p->e || *p->s != ':') return jfail(p, "expected :");
			p->s++;
			sv *v = jval(p); if (!v) return NULL;
			if (v->t != SV_NIL) sv_set(r, k->u.s.p, v);
			ws(p);
			if (p->s < p->e && *p->s == ',') { p->s++; continue; }
			if (p->s < p->e && *p->s == '}') { p->s++; break; }
			return jfail(p, "expected , or }");
		}
	} else if (c == '[') {
		r = sv_arr(); p->s++; ws(p);
		if (p->s < p->e && *p->s == ']') { p->s++; goto out; }
		for (;;) {
			sv *v = jval(p); if (!v) return NULL;
			sv_push(r, v);
			ws(p);
			if (p->s < p->e && *p->s == ',') { p->s++; continue; }
			if (p->s < p->e && *p->s == ']') { p->s++; break; }
			return jfail(p, "expected , or ]");
		}
	} else if (c == '"') r = jstr(p);
	else if (!strncmp(p->s, "true", 4)) { p->s += 4; r = sv_bool(1); }
	else if (!strncmp(p->s, "false", 5)) { p->s += 5; r = sv_bool(0); }
	else if (!strncmp(p->s, "null", 4)) { p->s += 4; r = sv_nil(); }
	else {
		char *end; char tmp[64]; size_t n = 0;
		while (p->s + n < p->e && n < sizeof tmp - 1 && strchr("+-0123456789.eE", p->s[n])) { tmp[n] = p->s[n]; n++; }
		tmp[n] = 0;
		double d = strtod(tmp, &end);
		if (end == tmp) return jfail(p, "bad value");
		p->s += end - tmp;
		r = sv_num(d);
	}
out:
	p->depth--;
	return r;
}
sv *sv_parse(const char *s, size_t n, char *err, size_t errn)
{
	struct jp p = { s, s + n, err, errn, 0 };
	if (err && errn) err[0] = 0;
	sv *v = jval(&p);
	if (!v) return NULL;
	ws(&p);
	if (p.s != p.e) return jfail(&p, "trailing data");
	return v;
}
static void jesc(sbuf *b, const char *s, size_t n)
{
	sb_add(b, "\"", 1);
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c == '"') sb_add(b, "\\\"", 2);
		else if (c == '\\') sb_add(b, "\\\\", 2);
		else if (c == '\n') sb_add(b, "\\n", 2);
		else if (c == '\t') sb_add(b, "\\t", 2);
		else if (c == '\r') sb_add(b, "\\r", 2);
		else if (c < 0x20 || c == 0x7f) sb_printf(b, "\\u%04x", c);
		else sb_add(b, (const char *)&c, 1);
	}
	sb_add(b, "\"", 1);
}
static void jemit(sbuf *b, const sv *v, int flags, int ind)
{
	if (!v) { sb_puts(b, "null"); return; }
	switch (v->t) {
	case SV_NIL: sb_puts(b, "null"); break;
	case SV_BOOL: sb_puts(b, v->u.b ? "true" : "false"); break;
	case SV_NUM:
		if (!isfinite(v->u.n)) sb_puts(b, "null");
		else if (floor(v->u.n) == v->u.n && fabs(v->u.n) < 9007199254740992.0) sb_printf(b, "%.0f", v->u.n);
		else sb_printf(b, "%.17g", v->u.n);
		break;
	case SV_STR: jesc(b, v->u.s.p, v->u.s.len); break;
	case SV_ARR:
		sb_puts(b, "[");
		for (int i = 0; i < v->u.a.n; i++) {
			if (i) sb_puts(b, ",");
			jemit(b, v->u.a.v[i], flags, ind + 1);
		}
		sb_puts(b, "]");
		break;
	case SV_OBJ: {
		int n; const char **k;
		if (flags & SVJ_SORTED) k = sv_sorted_keys(v, &n);
		else { n = v->u.o.n; k = (const char **)v->u.o.k; }
		sb_puts(b, "{");
		int first = 1;
		for (int i = 0; i < n; i++) {
			sv *x = sv_get(v, k[i]);
			if (sv_isnil(x)) continue;
			if (!first) sb_puts(b, ",");
			first = 0;
			jesc(b, k[i], strlen(k[i]));
			sb_puts(b, ":");
			jemit(b, x, flags, ind + 1);
		}
		sb_puts(b, "}");
		break;
	}
	}
}
char *sv_json(const sv *v, int flags) { sbuf b = { 0 }; jemit(&b, v, flags, 0); return sb_done(&b); }

char *read_file(const char *path, size_t max, size_t *len)
{
	FILE *f = fopen(path, "rb");
	if (!f) return NULL;
	sbuf b = { 0 };
	char tmp[8192];
	size_t n;
	while ((n = fread(tmp, 1, sizeof tmp, f)) > 0) {
		if (b.n + n > max) n = max - b.n;
		sb_add(&b, tmp, n);
		if (b.n >= max) break;
	}
	fclose(f);
	if (len) *len = b.n;
	return b.p ? b.p : ar_strdup("");
}

/* canonical form (tools/json.lua rules): nil dropped, empty array = empty object, an object with
 * keys "1".."n" = array */
sv *sv_norm_lua(sv *v)
{
	if (!v) return sv_nil();
	if (v->t == SV_ARR) {
		if (v->u.a.n == 0) return sv_obj();
		sv *r = sv_arr();
		for (int i = 0; i < v->u.a.n; i++) sv_push(r, sv_norm_lua(v->u.a.v[i]));
		return r;
	}
	if (v->t == SV_OBJ) {
		/* keys are exactly "1".."n": encoded as an array */
		int n = 0, seq = 1;
		for (int i = 0; i < v->u.o.n; i++) if (!sv_isnil(v->u.o.v[i])) n++;
		for (int k = 1; k <= n && seq; k++) if (sv_isnil(sv_geti(v, k))) seq = 0;
		if (n > 0 && seq) {
			sv *r = sv_arr();
			for (int k = 1; k <= n; k++) sv_push(r, sv_norm_lua(sv_geti(v, k)));
			return r;
		}
		sv *r = sv_obj();
		for (int i = 0; i < v->u.o.n; i++) if (!sv_isnil(v->u.o.v[i])) sv_set(r, v->u.o.k[i], sv_norm_lua(v->u.o.v[i]));
		return r;
	}
	return v;
}
char *sv_canon(sv *v) { return sv_json(sv_norm_lua(v), SVJ_SORTED); }
