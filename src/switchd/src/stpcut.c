/* Mainline STP fast path; transport implementation lives in fast_stp.c. */
#include "stpcut.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <errno.h>
#include <poll.h>
#include <unistd.h>
static long now_ms(void) { struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1000L+t.tv_nsec/1000000; }

static char *slurp(const char *path, size_t max)
{
	FILE *f = fopen(path, "r");
	if (!f) return NULL;
	char *b = malloc(max + 1);
	size_t n = b ? fread(b, 1, max, f) : 0;
	fclose(f);
	if (b) b[n] = 0;
	return b;
}
int stpcut_batch(cut_xport *x, const char *const *devs, unsigned count,
				 const char *state_dir, const char *sysfs, const char *logpath)
{
	long t0 = now_ms();
	char p[400], key[96], pairs[480];
	const char *names[10];
	unsigned n = 0, cut = 0;
	size_t used = 0;
	if (!x) return 0;
	snprintf(p, sizeof p, "%s/stpcut.txt", state_dir);
	char *tab = slurp(p, 65536);
	if (!tab) return 0;
	snprintf(p, sizeof p, "%s/stpcut.done", state_dir);
	char *done = slurp(p, 65536);
	int empty = !done || !done[0];
	if (!strstr(tab, "\ntool ") || !strstr(tab, "\nlib ")) goto out;
	for (unsigned i = 0; i < count && n < 10; i++) {
		const char *dev = devs[i];
		if (!dev || strlen(dev) > 32) continue;
		unsigned j;
		for (j = 0; j < n && strcmp(names[j], dev); j++) {}
		if (j < n) continue;
		snprintf(key, sizeof key, "\nport %s ", dev);
		char *l = strstr(tab, key), br[64];
		long port, peers;
		if (!l || sscanf(l + strlen(key), "%63s %ld %ld", br, &port, &peers) != 3) continue;
		snprintf(key, sizeof key, "\n%s\n", dev);
		if (done && strstr(done, key)) continue;
		snprintf(p, sizeof p, "%s/class/net/%s/brif/%s/state", sysfs, br, dev);
		char *st = slurp(p, 32);
		const char *q = st ? st : "";
		while (*q && isspace((unsigned char)*q)) q++;
		int fwd = q[0] == '3' && !isdigit((unsigned char)q[1]);
		free(st);
		if (fwd) continue;
		int k = snprintf(pairs + used, sizeof pairs - used, "%s%ld %ld", n ? " " : "", port, peers);
		if (k < 0 || (size_t)k >= sizeof pairs - used) break;
		used += (size_t)k;
		names[n++] = dev;
	}
	if (n) {
		char via[32], reply[512];
		int rc = x->cut(x, pairs, via, sizeof via, reply, sizeof reply);
		char *c = rc == 0 ? strstr(reply, "CUT ") : NULL;
		if (c) {
			cut = n;
			char *e = strchr(c, '\n'); if (e) *e = 0;
			snprintf(p, sizeof p, "%s/stpcut.done", state_dir);
			FILE *f = fopen(p, "a");
			if (f) {
				if (empty) fputc('\n', f);
				for (unsigned i = 0; i < n; i++) fprintf(f, "%s\n", names[i]);
				fclose(f);
			}
		}
		FILE *g = logpath ? fopen(logpath, "a") : NULL;
		if (g) {
			size_t on = strlen(reply);
			for (unsigned i = 0; i < n; i++) {
				if (c) fprintf(g, "l2ctl: stp: %s out of forwarding, chip cut %s (%s, %.3f s)\n", names[i], c + 4, via, (now_ms() - t0) / 1000.0);
				else fprintf(g, "l2ctl: stp: %s out of forwarding, chip cut failed: %s (%s, %.3f s)\n", names[i], on > 200 ? reply + on - 200 : reply, via, (now_ms() - t0) / 1000.0);
			}
			fclose(g);
		}
	}
out:
	free(done);
	free(tab);
	return (int)cut;
}
int stpcut_all(cut_xport *x, const char *state_dir, const char *sysfs, const char *logpath)
{
	char p[400], names[10][33];
	const char *devs[10];
	unsigned n = 0;
	snprintf(p, sizeof p, "%s/stpcut.txt", state_dir);
	char *tab = slurp(p, 65536);
	for (const char *l = tab ? strstr(tab, "\nport ") : NULL; l && n < 10; l = strstr(l + 1, "\nport "))
		if (sscanf(l + 6, "%32s", names[n]) == 1) { devs[n] = names[n]; n++; }
	free(tab);
	return n ? stpcut_batch(x, devs, n, state_dir, sysfs, logpath) : 0;
}
void stpcut_serve(cut_xport *x, int fd, const char *state_dir, const char *sysfs, const char *logpath, long *cuts)
{
	char b[32];
	for (;;) {
		struct pollfd pf = { .fd = fd, .events = POLLIN };
		if (poll(&pf, 1, -1) < 0) { if (errno == EINTR) continue; return; }
		ssize_t n = pf.revents & POLLIN ? read(fd, b, sizeof b) : 0;
		if (n < 0) return;   /* the entry was removed (l2port stopped) */
		if (n > 0) __atomic_fetch_add(cuts, stpcut_all(x, state_dir, sysfs, logpath), __ATOMIC_RELAXED);
		else if (pf.revents & (POLLHUP | POLLERR | POLLNVAL)) return;
	}
}
