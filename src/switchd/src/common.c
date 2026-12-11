#include "common.h"
#include <ctype.h>
#include <math.h>
#include <stdlib.h>

int m_digits(const char *s) { if (!s || !*s) return 0; for (; *s; s++) if (!isdigit((unsigned char)*s)) return 0; return 1; }
int m_posint(const char *s) { return s && *s >= '1' && *s <= '9' && (s[1] == 0 || m_digits(s + 1)); }
int m_netdev(const char *s)
{
	if (!s) return 0;
	size_t n = strlen(s);
	if (n < 1 || n > 15) return 0;
	for (; *s; s++) if (!isalnum((unsigned char)*s) && *s != '_' && *s != '.' && *s != ':' && *s != '-') return 0;
	return 1;
}
int m_word(const char *s) { if (!s || !*s) return 0; for (; *s; s++) if (!isalnum((unsigned char)*s) && *s != '_') return 0; return 1; }
int m_mac(const char *s)
{
	if (!s || strlen(s) != 17) return 0;
	for (int i = 0; i < 17; i++) {
		if (i % 3 == 2) { if (s[i] != ':') return 0; }
		else if (!isxdigit((unsigned char)s[i])) return 0;
	}
	return 1;
}
int m_has_cntrl(const char *s) { for (; s && *s; s++) if (iscntrl((unsigned char)*s)) return 1; return 0; }
double tonum(const char *s)
{
	if (!s || !*s) return NAN;
	char *e;
	double d = strtod(s, &e);
	while (*e && isspace((unsigned char)*e)) e++;
	return *e ? NAN : d;
}
char *lower(const char *s) { char *r = ar_strdup(s); for (char *p = r; *p; p++) *p = (char)tolower((unsigned char)*p); return r; }
int streq(const char *a, const char *b) { return a && b && !strcmp(a, b); }
double pow2(int p) { return ldexp(1.0, p); }
int bitset(double mask, int i) { return fmod(floor(mask / ldexp(1.0, i)), 2.0) == 1.0; }
double bor_d(double a, double b) { double r = 0; for (int i = 0; i < 16; i++) if (bitset(a, i) || bitset(b, i)) r += ldexp(1.0, i); return r; }
int is01(const sv *v) { const char *s = sv_s(v); return s && (!strcmp(s, "0") || !strcmp(s, "1")); }
int val_is(const sv *v, const char *s) { return sv_s(v) && !strcmp(sv_s(v), s); }
int sv_arr_has(const sv *a, const char *s) { for (int i = 0; i < sv_len(a); i++) if (streq(sv_s(sv_at(a, i)), s)) return 1; return 0; }
static int asic_cmp(const void *a, const void *b, void *ud)
{
	(void)ud;
	int x = bd_asic(BD, *(const char *const *)a), y = bd_asic(BD, *(const char *const *)b);
	if (!x) x = 99;
	if (!y) y = 99;
	return x - y;
}
void sort_by_asic(const char **v, int n) { ptr_sort((void **)v, n, asic_cmp, NULL); }
