#include "lt.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <ctype.h>
#include <stdint.h>

lt lt_true_v = { .rc = -1, .t = LT_BOOL, .u.b = 1 };
lt lt_false_v = { .rc = -1, .t = LT_BOOL, .u.b = 0 };

static void *xrealloc(void *p, size_t n)
{
	void *q = realloc(p, n ? n : 1);
	if (!q) { fputs("npud: out of memory\n", stderr); abort(); }
	return q;
}

static long g_live;   /* live heap values (leak checks in tests; not thread-exact) */
long lt_live(void) { return g_live; }
long lt_nodes(const lt *v)
{
	if (!v || v->rc < 0) return 0;
	if (v->t != LT_TAB) return 1;
	long n = 1;
	const struct lt_tab *t = &v->u.tab;
	for (size_t i = 0; i < t->n; i++) n += lt_nodes(t->arr[i]);
	for (size_t i = 0; i < t->hn; i++) n += lt_nodes(t->h[i].k) + lt_nodes(t->h[i].v);
	return n;
}

static lt *alloc(int t)
{
	g_live++;
	lt *v = xrealloc(NULL, sizeof(*v));
	memset(v, 0, sizeof(*v));
	v->rc = 1;
	v->t = (unsigned char)t;
	return v;
}

lt *lt_bool(int b) { return b ? LT_TRUE : LT_FALSE; }
lt *lt_num(double n) { lt *v = alloc(LT_NUM); v->u.n = n; return v; }
lt *lt_strn(const char *s, size_t len)
{
	lt *v = alloc(LT_STR);
	v->u.s.p = xrealloc(NULL, len + 1);
	if (len) memcpy(v->u.s.p, s, len);
	v->u.s.p[len] = 0;
	v->u.s.len = len;
	return v;
}
lt *lt_str(const char *s) { return s ? lt_strn(s, strlen(s)) : NULL; }
lt *lt_strf(const char *fmt, ...)
{
	lbuf b; lb_init(&b);
	va_list ap; va_start(ap, fmt);
	char tmp[512];
	va_list aq; va_copy(aq, ap);
	int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
	if (n >= 0 && (size_t)n < sizeof(tmp)) lb_add(&b, tmp, (size_t)n);
	else if (n >= 0) {
		char *big = xrealloc(NULL, (size_t)n + 1);
		vsnprintf(big, (size_t)n + 1, fmt, aq);
		lb_add(&b, big, (size_t)n);
		free(big);
	}
	va_end(aq); va_end(ap);
	return lb_lt(&b);
}
lt *lt_tab(void) { return alloc(LT_TAB); }
/* rc -2: cached array-part key of a table (lt_next); owned by the table, so a reference
 * taken by a caller is a fresh number */
lt *lt_ref(lt *v) { if (v && v->rc == -2) return lt_num(v->u.n); if (v && v->rc > 0) v->rc++; return v; }

void lt_unref(lt *v)
{
	if (!v || v->rc < 0) return;
	if (--v->rc > 0) return;
	if (v->t == LT_STR) free(v->u.s.p);
	else if (v->t == LT_TAB) {
		struct lt_tab *t = &v->u.tab;
		for (size_t i = 0; i < t->n; i++) lt_unref(t->arr[i]);
		for (size_t i = 0; i < t->hn; i++) { lt_unref(t->h[i].k); lt_unref(t->h[i].v); }
		for (size_t i = 0; i < t->akn; i++) free(t->ak[i]);
		free(t->arr); free(t->h); free(t->ak);
	}
	g_live--;
	free(v);
}

int lt_keycmp(const lt *a, const lt *b)
{
	int ta = lt_type(a), tb = lt_type(b);
	/* type order: boolean < number < string < table */
	static const int rank[] = { [LT_NIL] = 0, [LT_BOOL] = 1, [LT_NUM] = 2, [LT_STR] = 3, [LT_TAB] = 4 };
	if (ta != tb) return rank[ta] < rank[tb] ? -1 : 1;
	switch (ta) {
	case LT_BOOL: return a->u.b - b->u.b;
	case LT_NUM: return a->u.n < b->u.n ? -1 : a->u.n > b->u.n ? 1 : 0;
	case LT_STR: {
		size_t n = a->u.s.len < b->u.s.len ? a->u.s.len : b->u.s.len;
		int c = memcmp(a->u.s.p, b->u.s.p, n);
		if (c) return c < 0 ? -1 : 1;
		return a->u.s.len < b->u.s.len ? -1 : a->u.s.len > b->u.s.len ? 1 : 0;
	}
	case LT_TAB: return a < b ? -1 : a > b ? 1 : 0;
	}
	return 0;
}

static int arr_index(const lt *k, size_t *idx)
{
	if (!lt_isnum(k)) return 0;
	double d = k->u.n;
	if (d < 1 || d != floor(d) || d > 1e15) return 0;
	*idx = (size_t)d;
	return 1;
}

/* binary search in the sorted hash part; returns position, *found */
static size_t hfind(const struct lt_tab *t, const lt *k, int *found)
{
	size_t lo = 0, hi = t->hn;
	while (lo < hi) {
		size_t mid = (lo + hi) / 2;
		int c = lt_keycmp(t->h[mid].k, k);
		if (c == 0) { *found = 1; return mid; }
		if (c < 0) lo = mid + 1; else hi = mid;
	}
	*found = 0;
	return lo;
}

lt *lt_getk(const lt *t, const lt *k)
{
	if (!lt_istab(t) || !k) return NULL;
	size_t i;
	if (arr_index(k, &i) && i <= t->u.tab.n) return t->u.tab.arr[i - 1];
	int f; size_t p = hfind(&t->u.tab, k, &f);
	return f ? t->u.tab.h[p].v : NULL;
}

lt *lt_get(const lt *t, const char *key)
{
	if (!lt_istab(t)) return NULL;
	lt k = { .rc = -1, .t = LT_STR, .u.s = { (char *)key, strlen(key) } };
	int f; size_t p = hfind(&t->u.tab, &k, &f);
	return f ? t->u.tab.h[p].v : NULL;
}

lt *lt_geti(const lt *t, double i)
{
	lt k = { .rc = -1, .t = LT_NUM, .u.n = i };
	return lt_getk(t, &k);
}

const char *lt_gets(const lt *t, const char *key) { return lt_s(lt_get(t, key)); }
double lt_getn(const lt *t, const char *key, double def) { lt *v = lt_get(t, key); return lt_isnum(v) ? v->u.n : def; }
int lt_hasn(const lt *t, const char *key) { return lt_isnum(lt_get(t, key)); }
lt *lt_gett(const lt *t, const char *key) { lt *v = lt_get(t, key); return lt_istab(v) ? v : NULL; }

static void hdel(struct lt_tab *t, size_t p)
{
	lt_unref(t->h[p].k); lt_unref(t->h[p].v);
	memmove(&t->h[p], &t->h[p + 1], (t->hn - p - 1) * sizeof(t->h[0]));
	t->hn--;
}

static void hput(struct lt_tab *t, lt *k, lt *v)
{
	int f; size_t p = hfind(t, k, &f);
	if (f) {
		if (!v) { lt_unref(k); hdel(t, p); return; }
		lt_unref(t->h[p].v); t->h[p].v = v; lt_unref(k);
		return;
	}
	if (!v) { lt_unref(k); return; }
	if (t->hn == t->hcap) { t->hcap = t->hcap ? t->hcap * 2 : 8; t->h = xrealloc(t->h, t->hcap * sizeof(t->h[0])); }
	memmove(&t->h[p + 1], &t->h[p], (t->hn - p) * sizeof(t->h[0]));
	t->h[p].k = k; t->h[p].v = v; t->hn++;
}

static void arr_trim(struct lt_tab *t) { while (t->n > 0 && !t->arr[t->n - 1]) t->n--; }

static void arr_append(struct lt_tab *t, lt *v)
{
	if (t->n == t->cap) { t->cap = t->cap ? t->cap * 2 : 8; t->arr = xrealloc(t->arr, t->cap * sizeof(lt *)); }
	t->arr[t->n++] = v;
	/* migrate following integer keys from the hash part */
	for (;;) {
		lt k = { .rc = -1, .t = LT_NUM, .u.n = (double)(t->n + 1) };
		int f; size_t p = hfind(t, &k, &f);
		if (!f) break;
		lt *mv = t->h[p].v; t->h[p].v = NULL;
		hdel(t, p);
		if (t->n == t->cap) { t->cap *= 2; t->arr = xrealloc(t->arr, t->cap * sizeof(lt *)); }
		t->arr[t->n++] = mv;
	}
}

void lt_setk(lt *tv, lt *k, lt *v)
{
	if (!lt_istab(tv) || !k) { lt_unref(k); lt_unref(v); return; }
	struct lt_tab *t = &tv->u.tab;
	size_t i;
	if (arr_index(k, &i)) {
		if (i <= t->n) { lt_unref(t->arr[i - 1]); t->arr[i - 1] = v; if (!v) arr_trim(t); lt_unref(k); return; }
		if (i == t->n + 1) { if (v) arr_append(t, v); lt_unref(k); return; }
	}
	hput(t, k, v);
}

void lt_set(lt *t, const char *key, lt *v) { lt_setk(t, lt_str(key), v); }
void lt_seti(lt *t, double i, lt *v) { lt_setk(t, lt_num(i), v); }
void lt_sets(lt *t, const char *key, const char *s) { lt_set(t, key, s ? lt_str(s) : NULL); }
void lt_setn(lt *t, const char *key, double n) { lt_set(t, key, lt_num(n)); }
void lt_push(lt *t, lt *v) { if (!v) return; lt_seti(t, (double)lt_len(t) + 1, v); }
void lt_pushs(lt *t, const char *s) { lt_push(t, lt_str(s)); }
size_t lt_len(const lt *t) { return lt_istab(t) ? t->u.tab.n : 0; }
int lt_empty(const lt *t) { return !lt_istab(t) || (t->u.tab.n == 0 && t->u.tab.hn == 0); }
size_t lt_count(const lt *t)
{
	if (!lt_istab(t)) return 0;
	size_t c = t->u.tab.hn;
	for (size_t i = 0; i < t->u.tab.n; i++) if (t->u.tab.arr[i]) c++;
	return c;
}

lt *lt_remove(lt *tv, size_t pos)
{
	if (!lt_istab(tv)) return NULL;
	struct lt_tab *t = &tv->u.tab;
	if (pos < 1 || pos > t->n) return NULL;
	lt *v = t->arr[pos - 1];
	memmove(&t->arr[pos - 1], &t->arr[pos], (t->n - pos) * sizeof(lt *));
	t->n--;
	return v;
}

/* split = first hash entry not a number < 1 */
static size_t hsplit(const struct lt_tab *t)
{
	size_t i = 0;
	while (i < t->hn && lt_isnum(t->h[i].k) && t->h[i].k->u.n < 1) i++;
	return i;
}

int lt_next(const lt *tv, size_t *it, lt **k, lt **v)
{
	if (!lt_istab(tv)) return 0;
	const struct lt_tab *t = &tv->u.tab;
	size_t sp = hsplit(t);
	for (;;) {
		size_t i = *it;
		if (i < sp) { *it = i + 1; *k = t->h[i].k; *v = t->h[i].v; return 1; }
		i -= sp;
		if (i < t->n) {
			(*it)++;
			if (!t->arr[i]) continue;
			struct lt_tab *mt = (struct lt_tab *)t;
			if (mt->akn <= i) {
				size_t nn = t->n > i + 1 ? t->n : i + 1;
				mt->ak = xrealloc(mt->ak, nn * sizeof(lt *));
				for (size_t z = mt->akn; z < nn; z++) mt->ak[z] = NULL;
				mt->akn = nn;
			}
			if (!mt->ak[i]) {
				lt *kn = xrealloc(NULL, sizeof(lt));
				memset(kn, 0, sizeof(*kn));
				kn->rc = -2; kn->t = LT_NUM; kn->u.n = (double)(i + 1);
				mt->ak[i] = kn;
			}
			lt *kk = mt->ak[i];
			*k = kk; *v = t->arr[i];
			return 1;
		}
		i -= t->n;
		if (sp + i < t->hn) { (*it)++; *k = t->h[sp + i].k; *v = t->h[sp + i].v; return 1; }
		return 0;
	}
}

int lt_eq(const lt *a, const lt *b)
{
	if (a == b) return 1;
	if (!a || !b || a->t != b->t) return 0;
	switch (a->t) {
	case LT_BOOL: return a->u.b == b->u.b;
	case LT_NUM: return a->u.n == b->u.n;
	case LT_STR: return a->u.s.len == b->u.s.len && !memcmp(a->u.s.p, b->u.s.p, a->u.s.len);
	}
	return 0;
}

int lt_deq(const lt *a, const lt *b)
{
	if (!lt_istab(a) || !lt_istab(b)) return lt_eq(a, b);
	if (lt_count(a) != lt_count(b)) return 0;
	size_t it = 0; lt *k, *v;
	while (lt_next(a, &it, &k, &v)) if (!lt_deq(v, lt_getk(b, k))) return 0;
	return 1;
}

lt *lt_copy(const lt *v)
{
	if (!v) return NULL;
	switch (v->t) {
	case LT_BOOL: return (lt *)v;
	case LT_NUM: return lt_num(v->u.n);
	case LT_STR: return lt_strn(v->u.s.p, v->u.s.len);
	}
	lt *t = lt_tab();
	size_t it = 0; lt *k, *x;
	while (lt_next(v, &it, &k, &x)) lt_setk(t, lt_copy(k), lt_copy(x));
	return t;
}

lt *lt_shallow(const lt *v)
{
	if (!lt_istab(v)) return lt_ref((lt *)v);
	lt *t = lt_tab();
	size_t it = 0; lt *k, *x;
	while (lt_next(v, &it, &k, &x)) lt_setk(t, lt_copy(k), lt_ref(x));
	return t;
}

int lt_str2num(const char *s, size_t len, double *out)
{
	char buf[128];
	if (len >= sizeof(buf)) return 0;
	memcpy(buf, s, len); buf[len] = 0;
	if (strlen(buf) != len) return 0;
	char *end;
	double d = strtod(buf, &end);
	if (end == buf) return 0;
	if (*end == 'x' || *end == 'X') d = (double)strtoul(buf, &end, 16);
	if (end == buf) return 0;
	while (*end && isspace((unsigned char)*end)) end++;
	if (*end) return 0;
	*out = d;
	return 1;
}

lt *lt_tonumber(const lt *v)
{
	if (lt_isnum(v)) return lt_num(v->u.n);
	double d;
	if (lt_isstr(v) && lt_str2num(v->u.s.p, v->u.s.len, &d)) return lt_num(d);
	return NULL;
}

char *lt_numfmt(double n, char buf[32])
{
	snprintf(buf, 32, "%.14g", n);
	return buf;
}

lt *lt_tostring(const lt *v)
{
	char b[32];
	switch (lt_type(v)) {
	case LT_NIL: return lt_str("nil");
	case LT_BOOL: return lt_str(v->u.b ? "true" : "false");
	case LT_NUM: return lt_str(lt_numfmt(v->u.n, b));
	case LT_STR: return lt_ref((lt *)v);
	}
	return lt_strf("table: %p", (void *)v);
}

void lb_init(lbuf *b) { b->p = NULL; b->len = b->cap = 0; }
static void lb_grow(lbuf *b, size_t n)
{
	if (b->len + n + 1 <= b->cap) return;
	size_t c = b->cap ? b->cap : 64;
	while (c < b->len + n + 1) c *= 2;
	b->p = xrealloc(b->p, c); b->cap = c;
}
void lb_add(lbuf *b, const char *s, size_t n) { lb_grow(b, n); if (n) memcpy(b->p + b->len, s, n); b->len += n; b->p[b->len] = 0; }
void lb_adds(lbuf *b, const char *s) { lb_add(b, s, strlen(s)); }
void lb_addc(lbuf *b, char c) { lb_add(b, &c, 1); }
void lb_addf(lbuf *b, const char *fmt, ...)
{
	va_list ap, aq; va_start(ap, fmt); va_copy(aq, ap);
	char tmp[256];
	int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
	if (n >= 0 && (size_t)n < sizeof(tmp)) lb_add(b, tmp, (size_t)n);
	else if (n >= 0) { lb_grow(b, (size_t)n); vsnprintf(b->p + b->len, (size_t)n + 1, fmt, aq); b->len += (size_t)n; }
	va_end(aq); va_end(ap);
}
void lb_addnum(lbuf *b, double n) { char t[32]; lb_adds(b, lt_numfmt(n, t)); }
lt *lb_lt(lbuf *b)
{
	lt *v = alloc(LT_STR);
	if (!b->p) { lb_grow(b, 0); b->p[0] = 0; }
	v->u.s.p = b->p; v->u.s.len = b->len;
	lb_init(b);
	return v;
}
char *lb_cstr(lbuf *b) { if (!b->p) { lb_grow(b, 0); b->p[0] = 0; } return b->p; }
void lb_free(lbuf *b) { free(b->p); lb_init(b); }

static void ser_str(lbuf *b, const char *s, size_t n)
{
	lb_addc(b, '"');
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c == '"' || c == '\\') { lb_addc(b, '\\'); lb_addc(b, (char)c); }
		else if (c == '\n') lb_adds(b, "\\n");
		else if (c == '\r') lb_adds(b, "\\r");
		else if (c == 0) lb_adds(b, "\\000");
		else lb_addc(b, (char)c);
	}
	lb_addc(b, '"');
}

void lt_ser(lbuf *b, const lt *v)
{
	switch (lt_type(v)) {
	case LT_NIL: lb_adds(b, "nil"); return;
	case LT_BOOL: lb_adds(b, v->u.b ? "true" : "false"); return;
	case LT_NUM: {
		double d = v->u.n;
		if (fmod(d, 1) == 0 && d > -9007199254740992.0 && d < 9007199254740992.0) lb_addf(b, "%lld", (long long)d);
		else lb_addf(b, "%.17g", d);
		return;
	}
	case LT_STR: ser_str(b, v->u.s.p, v->u.s.len); return;
	}
	lb_addc(b, '{');
	size_t it = 0; lt *k, *x; int first = 1;
	while (lt_next(v, &it, &k, &x)) {
		if (!first) lb_addc(b, ',');
		first = 0;
		lb_addc(b, '['); lt_ser(b, k); lb_adds(b, "]="); lt_ser(b, x);
	}
	lb_addc(b, '}');
}

char *lt_ser_str(const lt *v) { lbuf b; lb_init(&b); lt_ser(&b, v); return lb_cstr(&b); }

typedef struct { const char *s, *e; int depth; } jp;
static void jws(jp *p) { while (p->s < p->e && (*p->s == ' ' || *p->s == '\t' || *p->s == '\n' || *p->s == '\r')) p->s++; }
static lt *jval(jp *p);
static int hexv(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
static void utf8(lbuf *b, unsigned u)
{
	if (u < 0x80) lb_addc(b, (char)u);
	else if (u < 0x800) { lb_addc(b, (char)(0xc0 | (u >> 6))); lb_addc(b, (char)(0x80 | (u & 0x3f))); }
	else if (u < 0x10000) { lb_addc(b, (char)(0xe0 | (u >> 12))); lb_addc(b, (char)(0x80 | ((u >> 6) & 0x3f))); lb_addc(b, (char)(0x80 | (u & 0x3f))); }
	else { lb_addc(b, (char)(0xf0 | (u >> 18))); lb_addc(b, (char)(0x80 | ((u >> 12) & 0x3f))); lb_addc(b, (char)(0x80 | ((u >> 6) & 0x3f))); lb_addc(b, (char)(0x80 | (u & 0x3f))); }
}
static lt *jstr(jp *p, int *ok)
{
	lbuf b; lb_init(&b);
	p->s++;
	while (p->s < p->e && *p->s != '"') {
		char c = *p->s++;
		if (c != '\\') { lb_addc(&b, c); continue; }
		if (p->s >= p->e) goto bad;
		c = *p->s++;
		switch (c) {
		case 'n': lb_addc(&b, '\n'); break; case 't': lb_addc(&b, '\t'); break;
		case 'r': lb_addc(&b, '\r'); break; case 'b': lb_addc(&b, '\b'); break;
		case 'f': lb_addc(&b, '\f'); break;
		case 'u': {
			if (p->e - p->s < 4) goto bad;
			unsigned u = 0;
			for (int i = 0; i < 4; i++) { int h = hexv(p->s[i]); if (h < 0) goto bad; u = u * 16 + (unsigned)h; }
			p->s += 4;
			if (u >= 0xd800 && u < 0xdc00 && p->e - p->s >= 6 && p->s[0] == '\\' && p->s[1] == 'u') {
				unsigned l = 0; int okk = 1;
				for (int i = 0; i < 4; i++) { int h = hexv(p->s[2 + i]); if (h < 0) okk = 0; else l = l * 16 + (unsigned)h; }
				if (okk && l >= 0xdc00 && l < 0xe000) { u = 0x10000 + ((u - 0xd800) << 10) + (l - 0xdc00); p->s += 6; }
			}
			utf8(&b, u);
			break;
		}
		default: lb_addc(&b, c);
		}
	}
	if (p->s >= p->e) goto bad;
	p->s++;
	*ok = 1;
	return lb_lt(&b);
bad:
	lb_free(&b); *ok = 0; return NULL;
}
static __thread int jfail;
static lt *jval(jp *p)
{
	jws(p);
	if (p->s >= p->e || ++p->depth > 64) { jfail = 1; return NULL; }
	lt *r = NULL;
	char c = *p->s;
	if (c == '{') {
		p->s++; r = lt_tab();
		jws(p);
		if (p->s < p->e && *p->s == '}') { p->s++; goto out; }
		for (;;) {
			jws(p);
			if (p->s >= p->e || *p->s != '"') { jfail = 1; break; }
			int ok; lt *k = jstr(p, &ok);
			if (!ok) { jfail = 1; break; }
			jws(p);
			if (p->s >= p->e || *p->s != ':') { lt_unref(k); jfail = 1; break; }
			p->s++;
			lt *v = jval(p);
			if (jfail) { lt_unref(k); lt_unref(v); break; }
			lt_setk(r, k, v);
			jws(p);
			if (p->s < p->e && *p->s == ',') { p->s++; continue; }
			if (p->s < p->e && *p->s == '}') { p->s++; break; }
			jfail = 1; break;
		}
	} else if (c == '[') {
		p->s++; r = lt_tab();
		jws(p);
		if (p->s < p->e && *p->s == ']') { p->s++; goto out; }
		double i = 1;
		for (;;) {
			lt *v = jval(p);
			if (jfail) { lt_unref(v); break; }
			lt_seti(r, i++, v);
			jws(p);
			if (p->s < p->e && *p->s == ',') { p->s++; continue; }
			if (p->s < p->e && *p->s == ']') { p->s++; break; }
			jfail = 1; break;
		}
	} else if (c == '"') {
		int ok; r = jstr(p, &ok); if (!ok) jfail = 1;
	} else if (!strncmp(p->s, "true", (size_t)(p->e - p->s) < 4 ? (size_t)(p->e - p->s) : 4) && p->e - p->s >= 4) { p->s += 4; r = LT_TRUE; }
	else if (p->e - p->s >= 5 && !strncmp(p->s, "false", 5)) { p->s += 5; r = LT_FALSE; }
	else if (p->e - p->s >= 4 && !strncmp(p->s, "null", 4)) { p->s += 4; r = NULL; }
	else if (c == '-' || (c >= '0' && c <= '9')) {
		const char *st = p->s;
		while (p->s < p->e && (isdigit((unsigned char)*p->s) || *p->s == '-' || *p->s == '+' || *p->s == '.' || *p->s == 'e' || *p->s == 'E')) p->s++;
		char nb[64]; size_t n = (size_t)(p->s - st);
		if (n >= sizeof(nb)) { jfail = 1; goto out; }
		memcpy(nb, st, n); nb[n] = 0;
		char *end; double d = strtod(nb, &end);
		if (*end) jfail = 1; else r = lt_num(d);
	} else jfail = 1;
out:
	p->depth--;
	if (jfail) { lt_unref(r); return NULL; }
	return r;
}

lt *lt_json_parse(const char *s, size_t len)
{
	if (!s) return NULL;
	jp p = { s, s + len, 0 };
	jfail = 0;
	lt *v = jval(&p);
	jws(&p);
	if (jfail || p.s != p.e) { lt_unref(v); return NULL; }
	return v;
}

static void json_str(lbuf *b, const char *s, size_t n)
{
	lb_addc(b, '"');
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		switch (c) {
		case '"': lb_adds(b, "\\\""); break;
		case '\\': lb_adds(b, "\\\\"); break;
		case '/': lb_adds(b, "\\/"); break;
		case '\b': lb_adds(b, "\\b"); break;
		case '\f': lb_adds(b, "\\f"); break;
		case '\n': lb_adds(b, "\\n"); break;
		case '\r': lb_adds(b, "\\r"); break;
		case '\t': lb_adds(b, "\\t"); break;
		default:
			if (c < 0x20) lb_addf(b, "\\u%04x", c);
			else lb_addc(b, (char)c);
		}
	}
	lb_addc(b, '"');
}

/* luci.jsonc _lua_test_array: max positive integer key, or -1 */
static long arraylen(const lt *v)
{
	long max = 0;
	size_t it = 0; lt *k, *x;
	while (lt_next(v, &it, &k, &x)) {
		size_t i;
		if (!arr_index(k, &i)) return -1;
		if ((long)i > max) max = (long)i;
	}
	return max;
}

void lt_json(lbuf *b, const lt *v)
{
	switch (lt_type(v)) {
	case LT_NIL: lb_adds(b, "null"); return;
	case LT_BOOL: lb_adds(b, v->u.b ? "true" : "false"); return;
	case LT_NUM: {
		double d = v->u.n;
		if (d == (double)(int64_t)d && fabs(d) < 9.2e18) lb_addf(b, "%lld", (long long)d);
		else {
			char t[64]; snprintf(t, sizeof(t), "%.17g", d);
			lb_adds(b, t);
			if (!strpbrk(t, ".eE") && isdigit((unsigned char)t[strlen(t) - 1])) lb_adds(b, ".0");
		}
		return;
	}
	case LT_STR: json_str(b, v->u.s.p, v->u.s.len); return;
	}
	long n = arraylen(v);
	if (n >= 0) {
		lb_addc(b, '[');
		for (long i = 1; i <= n; i++) { if (i > 1) lb_addc(b, ','); lt_json(b, lt_geti(v, (double)i)); }
		lb_addc(b, ']');
		return;
	}
	lb_addc(b, '{');
	size_t it = 0; lt *k, *x; int first = 1;
	while (lt_next(v, &it, &k, &x)) {
		if (!first) lb_addc(b, ',');
		first = 0;
		lt *ks = lt_tostring(k);
		json_str(b, ks->u.s.p, ks->u.s.len);
		lt_unref(ks);
		lb_addc(b, ':');
		lt_json(b, x);
	}
	lb_addc(b, '}');
}

char *lt_json_str(const lt *v) { lbuf b; lb_init(&b); lt_json(&b, v); return lb_cstr(&b); }

lt *lt_concat(const lt *list, const char *sep)
{
	lbuf b; lb_init(&b);
	size_t n = lt_len(list), sl = sep ? strlen(sep) : 0;
	for (size_t i = 1; i <= n; i++) {
		lt *x = lt_geti(list, (double)i);
		if (i > 1 && sl) lb_add(&b, sep, sl);
		if (lt_isstr(x)) lb_add(&b, x->u.s.p, x->u.s.len);
		else if (lt_isnum(x)) lb_addnum(&b, x->u.n);
	}
	return lb_lt(&b);
}

static void msort(lt **a, lt **tmp, size_t n, int (*cmp)(const lt *, const lt *, void *), void *ud)
{
	if (n < 2) return;
	size_t m = n / 2;
	msort(a, tmp, m, cmp, ud); msort(a + m, tmp, n - m, cmp, ud);
	size_t i = 0, j = m, k = 0;
	while (i < m && j < n) tmp[k++] = cmp(a[j], a[i], ud) < 0 ? a[j++] : a[i++];
	while (i < m) tmp[k++] = a[i++];
	while (j < n) tmp[k++] = a[j++];
	memcpy(a, tmp, n * sizeof(lt *));
}

void lt_sort(lt *list, int (*cmp)(const lt *, const lt *, void *), void *ud)
{
	if (!lt_istab(list) || list->u.tab.n < 2) return;
	lt **tmp = xrealloc(NULL, list->u.tab.n * sizeof(lt *));
	msort(list->u.tab.arr, tmp, list->u.tab.n, cmp, ud);
	free(tmp);
}

static int strcmp_lt(const lt *a, const lt *b, void *ud) { (void)ud; return lt_keycmp(a, b); }
void lt_sort_strings(lt *list) { lt_sort(list, strcmp_lt, NULL); }
