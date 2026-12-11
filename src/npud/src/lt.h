/* lt: a small Lua-table value model. nil = NULL, numbers are doubles, strings carry a length,
 * tables have an array part and a sorted hash part so iteration is deterministic.
 * Ownership: constructors return a new reference; lt_set and lt_push steal; lt_get borrows;
 * lt_unref(NULL) is a no-op. */
#ifndef NPUD_LT_H
#define NPUD_LT_H
#include <stddef.h>
#include <stdarg.h>

typedef struct lt lt;
enum { LT_NIL = 0, LT_BOOL, LT_NUM, LT_STR, LT_TAB };

struct lt_ent { lt *k; lt *v; };
struct lt_tab {
	lt **arr; size_t n, cap;           /* array part t[1..n] */
	struct lt_ent *h; size_t hn, hcap; /* hash part, sorted by key */
	lt **ak; size_t akn;               /* cached number keys of the array part (iteration) */
};
struct lt {
	int rc;
	unsigned char t;
	union {
		int b;
		double n;
		struct { char *p; size_t len; } s;
		struct lt_tab tab;
	} u;
};

extern lt lt_true_v, lt_false_v;
#define LT_TRUE (&lt_true_v)
#define LT_FALSE (&lt_false_v)

lt *lt_bool(int b);
lt *lt_num(double n);
lt *lt_str(const char *s);
lt *lt_strn(const char *s, size_t len);
lt *lt_strf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
lt *lt_tab(void);
lt *lt_ref(lt *v);
void lt_unref(lt *v);

static inline int lt_type(const lt *v) { return v ? v->t : LT_NIL; }
static inline int lt_isnum(const lt *v) { return v && v->t == LT_NUM; }
static inline int lt_isstr(const lt *v) { return v && v->t == LT_STR; }
static inline int lt_istab(const lt *v) { return v && v->t == LT_TAB; }
static inline int lt_isbool(const lt *v) { return v && v->t == LT_BOOL; }
/* Lua truthiness: everything except nil and false */
static inline int lt_truthy(const lt *v) { return v && !(v->t == LT_BOOL && !v->u.b); }
static inline const char *lt_s(const lt *v) { return lt_isstr(v) ? v->u.s.p : NULL; }
static inline size_t lt_slen(const lt *v) { return lt_isstr(v) ? v->u.s.len : 0; }
static inline double lt_n(const lt *v) { return lt_isnum(v) ? v->u.n : 0; }

lt *lt_get(const lt *t, const char *key);
lt *lt_geti(const lt *t, double i);
lt *lt_getk(const lt *t, const lt *key);
/* typed getters: NULL / def when absent or of another type */
const char *lt_gets(const lt *t, const char *key);
double lt_getn(const lt *t, const char *key, double def);
int lt_hasn(const lt *t, const char *key);
lt *lt_gett(const lt *t, const char *key);  /* table or NULL */

/* table update (steal v and k; v NULL deletes) */
void lt_set(lt *t, const char *key, lt *v);
void lt_seti(lt *t, double i, lt *v);
void lt_setk(lt *t, lt *k, lt *v);
void lt_sets(lt *t, const char *key, const char *s);   /* s NULL → delete */
void lt_setn(lt *t, const char *key, double n);
void lt_push(lt *t, lt *v);                              /* t[#t+1]=v */
void lt_pushs(lt *t, const char *s);
lt *lt_remove(lt *t, size_t pos);                        /* table.remove(t,pos) → owned value */
size_t lt_len(const lt *t);                              /* #t (array part) */
int lt_empty(const lt *t);                               /* next(t)==nil */
size_t lt_count(const lt *t);                            /* number of keys */

/* sorted iteration (array part, then numeric hash keys ascending, then strings).
 * it starts at 0; returns 0 at the end. k/v are borrowed. */
int lt_next(const lt *t, size_t *it, lt **k, lt **v);

int lt_eq(const lt *a, const lt *b);          /* Lua == (tables by identity) */
int lt_deq(const lt *a, const lt *b);         /* deep equality */
int lt_keycmp(const lt *a, const lt *b);      /* canonical key order */
lt *lt_copy(const lt *v);                     /* deep copy */
lt *lt_shallow(const lt *v);                  /* shallow copy of a table */

lt *lt_tonumber(const lt *v);                 /* tonumber(v) (base 10, Lua 5.1) */
int lt_str2num(const char *s, size_t len, double *out);
char *lt_numfmt(double n, char buf[32]);      /* tostring(number): "%.14g" */
lt *lt_tostring(const lt *v);                 /* tostring(v) for primitives */

typedef struct { char *p; size_t len, cap; } lbuf;
void lb_init(lbuf *b);
void lb_add(lbuf *b, const char *s, size_t n);
void lb_adds(lbuf *b, const char *s);
void lb_addc(lbuf *b, char c);
void lb_addf(lbuf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void lb_addnum(lbuf *b, double n);
lt *lb_lt(lbuf *b);        /* moves buffer into a string value */
char *lb_cstr(lbuf *b);    /* NUL-terminated pointer (owned by b) */
void lb_free(lbuf *b);

long lt_live(void);            /* live heap values (tests) */
long lt_nodes(const lt *v);    /* heap values in a tree (tests; shared nodes counted per reference) */

/* canonical serialisation (compare_board_refactor.lua ser(), Lua 5.1 %q) */
void lt_ser(lbuf *b, const lt *v);
char *lt_ser_str(const lt *v);  /* malloc'd */

/* JSON in the style of luci.jsonc (parse: objects → string keys, arrays → 1..n;
 * stringify: tables whose keys are all positive integers → arrays (empty → []),
 * otherwise objects with sorted keys; json-c PLAIN escaping incl. "\/"). */
lt *lt_json_parse(const char *s, size_t len);   /* NULL on error */
void lt_json(lbuf *b, const lt *v);
char *lt_json_str(const lt *v);                 /* malloc'd */

/* table.concat(list, sep) of strings/numbers */
lt *lt_concat(const lt *list, const char *sep);
/* table.sort for string lists (byte order) */
void lt_sort_strings(lt *list);
void lt_sort(lt *list, int (*cmp)(const lt *a, const lt *b, void *ud), void *ud);  /* stable */
#endif
