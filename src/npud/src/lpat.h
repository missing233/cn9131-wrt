/* Lua 5.1 pattern matching (string.match/find/gmatch/gsub), algorithm of lstrlib.c (MIT). */
#ifndef NPUD_LPAT_H
#define NPUD_LPAT_H
#include <stddef.h>
#include "lt.h"

#define LP_MAXCAP 16
typedef struct {
	const char *src, *src_end;
	int level;
	struct { const char *init; ptrdiff_t len; } cap[LP_MAXCAP];
} lp_state;

/* Low level: try to match pat at s; returns end pointer or NULL. */
const char *lp_do(lp_state *ms, const char *s, const char *p);
/* string.find(s, pat, init, plain=false): returns 1 and start/end (0-based, end exclusive) */
int lp_find(const char *s, size_t len, const char *pat, size_t init, size_t *st, size_t *en, lp_state *ms);

/* string.match(s, pat): returns number of captures (≥1) or 0 when no match.
 * caps[i] are new references (strings, or numbers for position captures);
 * a pattern without captures yields the whole match as caps[0]. */
int lp_match(const char *s, size_t len, const char *pat, lt **caps, int maxcaps);
/* convenience on lt strings (non-string → no match) */
int lp_matchv(const lt *s, const char *pat, lt **caps, int maxcaps);
/* boolean: does s match pat */
int lp_test(const char *s, size_t len, const char *pat);
int lp_tests(const char *s, const char *pat);
/* first capture as malloc-free lt (NULL when no match) */
lt *lp_match1(const char *s, size_t len, const char *pat);
lt *lp_match1s(const char *s, const char *pat);

/* gmatch iterator */
typedef struct { const char *s; size_t len; const char *pat; size_t pos; } lp_gm;
void lp_gmatch_init(lp_gm *g, const char *s, size_t len, const char *pat);
int lp_gmatch_next(lp_gm *g, lt **caps, int maxcaps);   /* like lp_match; 0 at the end */

/* gsub with a replacement string (%0..%9, %%); n = max replacements (-1 all) */
lt *lp_gsub(const char *s, size_t len, const char *pat, const char *repl, int n, int *count);
/* gsub with a callback: returns new ref string or NULL (keep the match) */
lt *lp_gsubf(const char *s, size_t len, const char *pat, lt *(*fn)(lt **caps, int ncap, void *ud), void *ud, int *count);

void lp_free(lt **caps, int n);
#endif
