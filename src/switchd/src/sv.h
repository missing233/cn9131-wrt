/* switchd value type: arena-allocated tables (nil/bool/number/string/array/object) with JSON in and
 * out.
 * Iteration is always by sorted keys (numbers ascending, strings by byte order); sorting is stable;
 * an empty table is both an empty array and an empty object; numbers are doubles. One compile
 * allocates in one arena, freed as a whole at the end or on error (longjmp). */
#ifndef SWITCHD_SV_H
#define SWITCHD_SV_H
#include <stddef.h>
#include <stdarg.h>
#include <setjmp.h>

typedef enum { SV_NIL = 0, SV_BOOL, SV_NUM, SV_STR, SV_ARR, SV_OBJ } sv_type;

typedef struct sv sv;
struct sv {
	sv_type t;
	union {
		int b;
		double n;
		struct { const char *p; size_t len; } s;
		struct { sv **v; int n, cap; } a;
		struct { const char **k; sv **v; int n, cap; } o;
	} u;
};

typedef struct arena arena;
arena *arena_new(void);
void arena_free(arena *a);
arena *arena_use(arena *a);           /* makes it current, returns the previous one */
void *ar_alloc(size_t n);             /* zeroed */
char *ar_strdup(const char *s);
char *ar_strndup(const char *s, size_t n);
char *ar_printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
char *ar_vprintf(const char *fmt, va_list ap);

/* errors (assert/error text) */
typedef struct swd_try {
	jmp_buf jb;
	struct swd_try *prev;
	char msg[2048];
} swd_try;
extern swd_try *swd_cur;
void swd_fail(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
#define SWD_TRY(t) do { (t).prev = swd_cur; swd_cur = &(t); (t).msg[0] = 0; } while (0); if (setjmp((t).jb) == 0)
#define SWD_END(t) (swd_cur = (t).prev)
/* usage: swd_try t; SWD_TRY(t) { ...; SWD_END(t); } else { SWD_END(t); use t.msg; } */

sv *sv_nil(void);
sv *sv_bool(int b);
sv *sv_num(double n);
sv *sv_str(const char *s);
sv *sv_strn(const char *s, size_t n);
sv *sv_strf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
sv *sv_arr(void);
sv *sv_obj(void);

static inline int sv_is(const sv *v, sv_type t) { return v && v->t == t; }
int sv_isnil(const sv *v);            /* NULL or nil */
int sv_truthy(const sv *v);           /* truthy: not nil, not false */
int sv_istable(const sv *v);          /* array or object */
const char *sv_s(const sv *v);        /* string or NULL */
double sv_n(const sv *v, double dflt);
int sv_isint(const sv *v);            /* an integral number */
int sv_len(const sv *v);              /* array length; 0 for an empty object and anything else */
sv *sv_at(const sv *v, int i);        /* 0-based; NULL out of range */
sv *sv_get(const sv *o, const char *k);
sv *sv_geti(const sv *o, long k);     /* object key tostring(k) */
int sv_has(const sv *o, const char *k);
void sv_set(sv *o, const char *k, sv *v);  /* v NULL or nil deletes */
void sv_seti(sv *o, long k, sv *v);
void sv_push(sv *a, sv *v);
void sv_insert(sv *a, int pos, sv *v);
int sv_nkeys(const sv *o);
const char *sv_key(const sv *o, int i);
sv *sv_val(const sv *o, int i);
const char **sv_sorted_keys(const sv *o, int *n);   /* byte order */
int sv_is_seq(const sv *v);           /* array, or empty object */

const char *sv_gets(const sv *o, const char *k);    /* the field if it is a string */
int sv_getb(const sv *o, const char *k);            /* field == true */
sv *sv_ensure_obj(sv *o, const char *k);
sv *sv_ensure_arr(sv *o, const char *k);

sv *sv_copy(const sv *v);
int sv_equal(const sv *a, const sv *b);  /* deep compare; empty array == empty object */

typedef int (*sv_cmp)(sv *a, sv *b, void *ud);
void sv_sort(sv *arr, sv_cmp cmp, void *ud);
void ptr_sort(void **v, int n, int (*cmp)(const void *a, const void *b, void *ud), void *ud);
void sort_strings(const char **v, int n);
void sort_ints(long *v, int n);

sv *sv_parse(const char *s, size_t n, char *err, size_t errn);
enum { SVJ_SORTED = 1, SVJ_PRETTY = 2 };
char *sv_json(const sv *v, int flags);   /* arena string */
char *sv_num_text(double n);
sv *sv_norm_lua(sv *v);                 /* canonical table (empty array = empty object, keys 1..n = array, nil dropped) */
char *sv_canon(sv *v);                  /* canonical JSON (for comparisons) */             /* tostring semantics (5.1: integers without a decimal point, %.14g) */

typedef struct { char *p; size_t n, cap; } sbuf;
void sb_add(sbuf *b, const char *s, size_t n);
void sb_puts(sbuf *b, const char *s);
void sb_printf(sbuf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
char *sb_done(sbuf *b);                  /* arena string */

char *read_file(const char *path, size_t max, size_t *len);  /* arena; NULL on failure */
#endif
