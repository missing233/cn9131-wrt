/* Shared helpers: callbacks and error raising. */
#include "npud.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

lt *lfn_call(lfn *f, int n, ...)
{
	if (!f || !f->call) return NULL;
	lt *args[8];
	va_list ap; va_start(ap, n);
	for (int i = 0; i < n && i < 8; i++) args[i] = va_arg(ap, lt *);
	va_end(ap);
	return f->call(f, args, n);
}

static __thread char *g_err;   /* per thread: the worker runs the control code, the uloop thread only reads status */
void lerr(const char *fmt, ...)
{
	if (g_err) return;   /* first error wins (like a raised error) */
	char buf[2048];
	va_list ap; va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	g_err = strdup(buf);
}
const char *lerr_msg(void) { return g_err ? g_err : ""; }
int lerr_pending(void) { return g_err != NULL; }
void lerr_clear(void) { free(g_err); g_err = NULL; }

/* accel.valid_name: interface names (≤15, [%w_.%-], not . or ..) */
int valid_ifname(const char *s)
{
	if (!s) return 0;
	size_t n = strlen(s);
	if (n == 0 || n > 15 || !strcmp(s, ".") || !strcmp(s, "..")) return 0;
	return lp_tests(s, "^[%w_.%-]+$");
}

lt *lt_strs(const lt *v) { return lt_tostring(v); }
