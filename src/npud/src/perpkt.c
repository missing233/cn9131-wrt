#include "perpkt.h"
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

static bool number(const char *s, unsigned long long max, unsigned long long *v)
{
	if (!*s || strspn(s, "0123456789") != strlen(s)) return false;
	errno = 0;
	*v = strtoull(s, NULL, 10);
	return !errno && *v <= max;
}

bool perpkt_parse(const char *l, size_t len, struct perpkt_line *o)
{
	char rule[21], conn[11];
	char *const f[6] = { o->family, o->table, o->chain, rule, o->element, conn };
	static const size_t cap[6] = { sizeof(o->family), sizeof(o->table), sizeof(o->chain), sizeof(rule), sizeof(o->element), sizeof(conn) };
	size_t i = 0;
	for (int k = 0; k < 6; k++) {
		size_t s = i;
		while (i < len && l[i] != ' ') i++;
		if (i == s || i - s >= cap[k]) return false;
		memcpy(f[k], l + s, i - s);
		f[k][i - s] = 0;
		if (k < 5 && (i == len || l[i++] != ' ')) return false;
	}
	unsigned long long n;
	if (i != len || !number(rule, ULLONG_MAX, &o->rule) || !number(conn, UINT_MAX, &n)) return false;
	o->connections = (unsigned int)n;
	return true;
}
