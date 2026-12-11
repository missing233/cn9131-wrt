/* lpat — Lua 5.1 pattern matching, algorithm of lstrlib.c (Lua 5.1.5, MIT licence). */
#include "lpat.h"
#include <ctype.h>
#include <string.h>
#include <stdlib.h>

#define L_ESC '%'
#define SPECIALS "^$*+?.([%-"
#define CAP_UNFINISHED (-1)
#define CAP_POSITION (-2)

static int class_end(const char *p, const char **out)
{
	if (*p == 0) return 0;
	if (*p++ == L_ESC) {
		if (*p == 0) return 0;   /* malformed: ends with '%' */
		*out = p + 1; return 1;
	}
	if (p[-1] == '[') {
		if (*p == '^') p++;
		do {
			if (*p == 0) return 0;
			if (*(p++) == L_ESC && *p) p++;
		} while (*p != ']');
		*out = p + 1; return 1;
	}
	*out = p; return 1;
}

static int match_class(int c, int cl)
{
	int res;
	switch (tolower(cl)) {
	case 'a': res = isalpha(c); break;
	case 'c': res = iscntrl(c); break;
	case 'd': res = isdigit(c); break;
	case 'l': res = islower(c); break;
	case 'p': res = ispunct(c); break;
	case 's': res = isspace(c); break;
	case 'u': res = isupper(c); break;
	case 'w': res = isalnum(c); break;
	case 'x': res = isxdigit(c); break;
	case 'z': res = (c == 0); break;
	default: return (cl == c);
	}
	if (isupper(cl)) res = !res;
	return res;
}

static int match_bracket(int c, const char *p, const char *ec)
{
	int sig = 1;
	if (*(p + 1) == '^') { sig = 0; p++; }
	while (++p < ec) {
		if (*p == L_ESC) { p++; if (match_class(c, (unsigned char)*p)) return sig; }
		else if (*(p + 1) == '-' && (p + 2 < ec)) {
			p += 2;
			if ((unsigned char)*(p - 2) <= c && c <= (unsigned char)*p) return sig;
		} else if ((unsigned char)*p == c) return sig;
	}
	return !sig;
}

static int single_match(int c, const char *p, const char *ep)
{
	switch (*p) {
	case '.': return 1;
	case L_ESC: return match_class(c, (unsigned char)*(p + 1));
	case '[': return match_bracket(c, p, ep - 1);
	default: return ((unsigned char)*p == c);
	}
}

static const char *match(lp_state *ms, const char *s, const char *p);

static const char *matchbalance(lp_state *ms, const char *s, const char *p)
{
	if (*p == 0 || *(p + 1) == 0) return NULL;
	if (*s != *p) return NULL;
	int b = *p, e = *(p + 1), cont = 1;
	while (++s < ms->src_end) {
		if (*s == e) { if (--cont == 0) return s + 1; }
		else if (*s == b) cont++;
	}
	return NULL;
}

static const char *max_expand(lp_state *ms, const char *s, const char *p, const char *ep)
{
	ptrdiff_t i = 0;
	while ((s + i) < ms->src_end && single_match((unsigned char)*(s + i), p, ep)) i++;
	while (i >= 0) {
		const char *res = match(ms, (s + i), ep + 1);
		if (res) return res;
		i--;
	}
	return NULL;
}

static const char *min_expand(lp_state *ms, const char *s, const char *p, const char *ep)
{
	for (;;) {
		const char *res = match(ms, s, ep + 1);
		if (res != NULL) return res;
		else if (s < ms->src_end && single_match((unsigned char)*s, p, ep)) s++;
		else return NULL;
	}
}

static const char *start_capture(lp_state *ms, const char *s, const char *p, int what)
{
	if (ms->level >= LP_MAXCAP) return NULL;
	int level = ms->level;
	ms->cap[level].init = s;
	ms->cap[level].len = what;
	ms->level = level + 1;
	const char *res = match(ms, s, p);
	if (res == NULL) ms->level--;
	return res;
}

static int capture_to_close(lp_state *ms)
{
	int level = ms->level;
	for (level--; level >= 0; level--)
		if (ms->cap[level].len == CAP_UNFINISHED) return level;
	return -1;
}

static const char *end_capture(lp_state *ms, const char *s, const char *p)
{
	int l = capture_to_close(ms);
	if (l < 0) return NULL;
	ms->cap[l].len = s - ms->cap[l].init;
	const char *res = match(ms, s, p);
	if (res == NULL) ms->cap[l].len = CAP_UNFINISHED;
	return res;
}

static const char *match_capture(lp_state *ms, const char *s, int l)
{
	l -= '1';
	if (l < 0 || l >= ms->level || ms->cap[l].len == CAP_UNFINISHED) return NULL;
	size_t len = (size_t)ms->cap[l].len;
	if ((size_t)(ms->src_end - s) >= len && memcmp(ms->cap[l].init, s, len) == 0) return s + len;
	return NULL;
}

static const char *match(lp_state *ms, const char *s, const char *p)
{
init:
	switch (*p) {
	case '(':
		if (*(p + 1) == ')') return start_capture(ms, s, p + 2, CAP_POSITION);
		return start_capture(ms, s, p + 1, CAP_UNFINISHED);
	case ')':
		return end_capture(ms, s, p + 1);
	case L_ESC:
		switch (*(p + 1)) {
		case 'b':
			s = matchbalance(ms, s, p + 2);
			if (s == NULL) return NULL;
			p += 4; goto init;
		case 'f': {
			p += 2;
			if (*p != '[') return NULL;
			const char *ep;
			if (!class_end(p, &ep)) return NULL;
			int previous = (s == ms->src) ? 0 : (unsigned char)*(s - 1);
			int cur = (s < ms->src_end) ? (unsigned char)*s : 0;
			if (match_bracket(previous, p, ep - 1) || !match_bracket(cur, p, ep - 1)) return NULL;
			p = ep; goto init;
		}
		default:
			if (isdigit((unsigned char)*(p + 1))) {
				s = match_capture(ms, s, (unsigned char)*(p + 1));
				if (s == NULL) return NULL;
				p += 2; goto init;
			}
			goto dflt;
		}
	case 0:
		return s;
	case '$':
		if (*(p + 1) == 0) return (s == ms->src_end) ? s : NULL;
		goto dflt;
	default:
	dflt: {
		const char *ep;
		if (!class_end(p, &ep)) return NULL;
		int m = s < ms->src_end && single_match((unsigned char)*s, p, ep);
		switch (*ep) {
		case '?': {
			const char *res;
			if (m && ((res = match(ms, s + 1, ep + 1)) != NULL)) return res;
			p = ep + 1; goto init;
		}
		case '*': return max_expand(ms, s, p, ep);
		case '+': return (m ? max_expand(ms, s + 1, p, ep) : NULL);
		case '-': return min_expand(ms, s, p, ep);
		default:
			if (!m) return NULL;
			s++; p = ep; goto init;
		}
	}
	}
}

const char *lp_do(lp_state *ms, const char *s, const char *p) { return match(ms, s, p); }

static lt *get_cap(lp_state *ms, int i, const char *s, const char *e)
{
	if (i >= ms->level) {
		if (i == 0) return lt_strn(s, (size_t)(e - s));
		return NULL;
	}
	ptrdiff_t l = ms->cap[i].len;
	if (l == CAP_POSITION) return lt_num((double)(ms->cap[i].init - ms->src + 1));
	if (l == CAP_UNFINISHED) return NULL;
	return lt_strn(ms->cap[i].init, (size_t)l);
}

static int push_caps(lp_state *ms, const char *s, const char *e, lt **caps, int maxcaps)
{
	int n = (ms->level == 0 && s) ? 1 : ms->level;
	for (int i = 0; i < n && i < maxcaps; i++) caps[i] = get_cap(ms, i, s, e);
	for (int i = n; i < maxcaps; i++) caps[i] = NULL;
	return n;
}

int lp_find(const char *s, size_t len, const char *pat, size_t init, size_t *st, size_t *en, lp_state *ms)
{
	if (init > len) return 0;
	int anchor = (*pat == '^');
	const char *p = pat + anchor;
	const char *s1 = s + init;
	ms->src = s; ms->src_end = s + len;
	do {
		const char *res;
		ms->level = 0;
		if ((res = match(ms, s1, p)) != NULL) {
			*st = (size_t)(s1 - s); *en = (size_t)(res - s);
			return 1;
		}
	} while (s1++ < ms->src_end && !anchor);
	return 0;
}

int lp_match(const char *s, size_t len, const char *pat, lt **caps, int maxcaps)
{
	lp_state ms; size_t a, b;
	if (!s) return 0;
	if (!lp_find(s, len, pat, 0, &a, &b, &ms)) { for (int i = 0; i < maxcaps; i++) caps[i] = NULL; return 0; }
	return push_caps(&ms, s + a, s + b, caps, maxcaps);
}

int lp_matchv(const lt *s, const char *pat, lt **caps, int maxcaps)
{
	if (!lt_isstr(s)) { for (int i = 0; i < maxcaps; i++) caps[i] = NULL; return 0; }
	return lp_match(s->u.s.p, s->u.s.len, pat, caps, maxcaps);
}

int lp_test(const char *s, size_t len, const char *pat)
{
	lp_state ms; size_t a, b;
	return s && lp_find(s, len, pat, 0, &a, &b, &ms);
}
int lp_tests(const char *s, const char *pat) { return s && lp_test(s, strlen(s), pat); }

lt *lp_match1(const char *s, size_t len, const char *pat)
{
	lt *c[LP_MAXCAP];
	int n = lp_match(s, len, pat, c, LP_MAXCAP);
	if (!n) return NULL;
	for (int i = 1; i < n && i < LP_MAXCAP; i++) lt_unref(c[i]);
	return c[0];
}
lt *lp_match1s(const char *s, const char *pat) { return s ? lp_match1(s, strlen(s), pat) : NULL; }

void lp_gmatch_init(lp_gm *g, const char *s, size_t len, const char *pat) { g->s = s; g->len = len; g->pat = pat; g->pos = 0; }

int lp_gmatch_next(lp_gm *g, lt **caps, int maxcaps)
{
	lp_state ms;
	if (!g->s) return 0;
	ms.src = g->s; ms.src_end = g->s + g->len;
	for (const char *src = g->s + g->pos; src <= ms.src_end; src++) {
		ms.level = 0;
		const char *e = match(&ms, src, g->pat);
		if (e != NULL) {
			size_t newstart = (size_t)(e - g->s);
			if (e == src) newstart++;   /* empty match: go at least one position */
			g->pos = newstart;
			return push_caps(&ms, src, e, caps, maxcaps);
		}
	}
	g->pos = g->len + 1;
	return 0;
}

static void add_value(lp_state *ms, lbuf *b, const char *s, const char *e, const char *repl)
{
	size_t l = strlen(repl);
	for (size_t i = 0; i < l; i++) {
		if (repl[i] != L_ESC) lb_addc(b, repl[i]);
		else {
			i++;
			if (!isdigit((unsigned char)repl[i])) lb_addc(b, repl[i]);
			else if (repl[i] == '0') lb_add(b, s, (size_t)(e - s));
			else {
				lt *c = get_cap(ms, repl[i] - '1', s, e);
				if (lt_isstr(c)) lb_add(b, c->u.s.p, c->u.s.len);
				else if (lt_isnum(c)) lb_addnum(b, c->u.n);
				lt_unref(c);
			}
		}
	}
}

static lt *gsub_impl(const char *src, size_t srcl, const char *p, const char *repl,
	lt *(*fn)(lt **, int, void *), void *ud, int max_s, int *count)
{
	int anchor = (*p == '^') ? (p++, 1) : 0;
	int n = 0;
	lp_state ms;
	lbuf b; lb_init(&b);
	const char *s = src;
	ms.src = src; ms.src_end = src + srcl;
	while (max_s < 0 || n < max_s) {
		ms.level = 0;
		const char *e = match(&ms, s, p);
		if (e) {
			n++;
			if (repl) add_value(&ms, &b, s, e, repl);
			else {
				lt *caps[LP_MAXCAP];
				int nc = push_caps(&ms, s, e, caps, LP_MAXCAP);
				lt *r = fn(caps, nc, ud);
				lp_free(caps, nc < LP_MAXCAP ? nc : LP_MAXCAP);
				if (lt_isstr(r)) lb_add(&b, r->u.s.p, r->u.s.len);
				else if (lt_isnum(r)) lb_addnum(&b, r->u.n);
				else lb_add(&b, s, (size_t)(e - s));
				lt_unref(r);
			}
		}
		if (e && e > s) s = e;
		else if (s < ms.src_end) lb_addc(&b, *s++);
		else break;
		if (anchor) break;
	}
	lb_add(&b, s, (size_t)(ms.src_end - s));
	if (count) *count = n;
	return lb_lt(&b);
}

lt *lp_gsub(const char *s, size_t len, const char *pat, const char *repl, int n, int *count)
{ return gsub_impl(s, len, pat, repl, NULL, NULL, n, count); }
lt *lp_gsubf(const char *s, size_t len, const char *pat, lt *(*fn)(lt **, int, void *), void *ud, int *count)
{ return gsub_impl(s, len, pat, NULL, fn, ud, -1, count); }

void lp_free(lt **caps, int n) { for (int i = 0; i < n; i++) { lt_unref(caps[i]); caps[i] = NULL; } }
