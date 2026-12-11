/* Inbound SA lookup map of bond slaves and bridge ports: npu.ko l3dev lists the port each port, or each
 * (port, VID), looks inbound SAs up on (/sys/kernel/npu/l3dev/espmap). The agent keeps the map in its table
 * (em-*, written into USFP: src/usfp-patches/esp_key.S). npu.ko installs the inbound SAs of a bond or
 * bridge only after npud writes back the hash of a map the agent holds. */
#include "espmap.h"
#include "npud.h"
#include <stdio.h>
#include <string.h>

lt *espmap_plan(const char *text)
{
	unsigned h, port, vid, canon;
	char acked[9];
	int at = 0, n = 0;
	if (!text || sscanf(text, "hash=%8x\n%n", &h, &at) != 1 || !at) return NULL;
	if (sscanf(text + at, "acked=%8[-0-9a-f]\n%n", acked, &n) != 1 || !n) return NULL;
	at += n;
	lbuf lines, want; lb_init(&lines); lb_init(&want);
	lb_adds(&lines, "begin\nem-reset\n");
	lb_adds(&want, "OK em=");
	/* "<port> <lookup>" in port order, then "<port>.<vid> <lookup>" in (port, VID) order; lookup ports
	 * are below 127 (the agent's byte is 1 + port, bit 7 taken) */
	long last = -1, ok = 1;
	for (const char *p = text + at; *p; p += n) {
		long key;
		n = 0;
		if (sscanf(p, "%u.%u %u\n%n", &port, &vid, &canon, &n) == 3 && n) {
			key = 4096L * ESPMAP_PORTS + 4096L * port + vid;
			if (!vid || vid > 4095) { ok = 0; break; }
			lb_addf(&lines, "em-vid %u %u %u\n", port, vid, canon);
			lb_addf(&want, "%u.%u:%u,", port, vid, canon);
		} else if (n = 0, sscanf(p, "%u %u\n%n", &port, &canon, &n) == 2 && n && port != canon) {
			key = port;
			lb_addf(&lines, "em-set %u %u\n", port, canon);
			lb_addf(&want, "%u:%u,", port, canon);
		} else { ok = 0; break; }
		if (port >= ESPMAP_PORTS || canon >= ESPMAP_PORTS - 1 || key <= last) { ok = 0; break; }
		last = key;
	}
	lb_adds(&lines, "commit\n");
	if (!ok) { lb_free(&lines); lb_free(&want); return NULL; }
	lt *P = lt_tab();
	lt_set(P, "hash", lt_strf("%08x", h));
	lt_sets(P, "acked", acked);
	lt_set(P, "lines", lb_lt(&lines));
	lt_set(P, "want", lb_lt(&want));
	return P;
}

static const char *line1(const lt *lines) { const char *s = lines ? lt_s(lt_geti(lines, 1)) : NULL; return s ? s : ""; }

static int put(const char *path, const char *v)
{
	FILE *f = fopen(path, "w");
	if (!f) return -1;
	int rc = fprintf(f, "%s\n", v) > 0 ? 0 : -1;
	if (fclose(f)) rc = -1;
	return rc;
}

int bridge_esp_step(const char *path, const lt *switchd_facts)
{
	char cur[8] = "";
	FILE *f = fopen(path, "r");
	if (!f) return 0;
	if (!fgets(cur, sizeof cur, f)) cur[0] = 0;
	fclose(f);
	const char *want = accel_bridge_fw(switchd_facts) ? "0" : "1";
	return cur[0] == want[0] ? 0 : put(path, want);
}

int espmap_step(npud_ctx *x, const char *path)
{
	char text[4096];
	FILE *f = fopen(path, "r");
	if (!f) return 0;   /* npu.ko without l3dev: no binding, nothing to map */
	size_t n = fread(text, 1, sizeof(text) - 1, f);
	fclose(f);
	text[n] = 0;
	lt *P = espmap_plan(text);
	if (!P) { x->syslog(x, 3, "espmap: unreadable map from npu.ko"); return -1; }
	if (!x->chan.up) { lt_unref(P); return -1; }   /* the session recovery probes a down channel */
	lt *err = NULL, *st = rss_batch(x, "em-status\n", &err);
	int rc = -1;
	if (st && strcmp(line1(st), lt_gets(P, "want"))) {
		/* The agent no longer holds the map npu.ko still relies on (a new USFP process starts with an
		 * empty table): npu.ko takes those SAs back to the host before the table is written again. */
		if (!strcmp(lt_gets(P, "acked"), lt_gets(P, "hash"))) {
			if (put(path, "-")) { lt_unref(st); st = NULL; err = err ? err : lt_strf("withdrawal refused by npu.ko"); }
			else x->syslog(x, 5, "espmap: the agent lost the bond member map: inbound SAs of those bonds decrypted by the host until it holds the map again");
		}
		lt *r = st ? rss_batch(x, lt_gets(P, "lines"), &err) : NULL;
		for (size_t i = 1; r && i <= lt_len(r); i++)
			if (strcmp(lt_s(lt_geti(r, (double)i)), "OK 0")) { lt_unref(r); r = NULL; break; }
		lt_unref(st);
		st = r ? rss_batch(x, "em-status\n", &err) : NULL;
		lt_unref(r);
	}
	/* only a map the agent holds is confirmed: npu.ko then installs the SAs that wait for it */
	if (st && !strcmp(line1(st), lt_gets(P, "want"))) rc = put(path, lt_gets(P, "hash"));
	if (rc) {
		char m[160]; snprintf(m, sizeof m, "espmap: bond member map not confirmed: %s", err && lt_isstr(err) ? lt_s(err) : line1(st));
		x->syslog(x, 4, m);
	}
	lt_unref(st); lt_unref(err); lt_unref(P);
	return rc;
}
