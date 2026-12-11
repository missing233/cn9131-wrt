/* NPU LIF forwarding mode fallback when npu.ko lifmode is absent: on a mismatch an admin-up port is
 * bounced (sp2fp recomputes the mode on NETDEV_UP), at most every HOLD s and MAXTRY times. */
#include "lifmode.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* LIF ID: take N of "iface_id: N, vlan: 0)"; the next FWD mode: line gives the 3rd field */
int lifm_parse(const char *text, lifm_entry *out, int max)
{
	int n = 0;
	char id[16] = "";
	for (const char *p = text ? text : ""; *p;) {
		const char *e = strchr(p, '\n');
		size_t len = e ? (size_t)(e - p) : strlen(p);
		char line[512];
		snprintf(line, sizeof line, "%.*s", (int)(len < sizeof line ? len : sizeof line - 1), p);
		if (!strncmp(line, "LIF ID:", 7)) {
			id[0] = 0;
			const char *m = strstr(line, "iface_id: ");
			while (m) {
				const char *d = m + 10; size_t k = 0;
				while (isdigit((unsigned char)d[k])) k++;
				if (k && !strncmp(d + k, ", vlan: 0)", 10)) { snprintf(id, sizeof id, "%.*s", (int)k, d); break; }
				m = strstr(m + 1, "iface_id: ");
			}
		} else if (!strncmp(line, "FWD mode:", 9) && id[0]) {
			char f1[32], f2[32], f3[32];
			if (sscanf(line, "%31s %31s %31s", f1, f2, f3) == 3 && n < max) { out[n].lif = atoi(id); snprintf(out[n].mode, sizeof out[n].mode, "%s", f3); n++; }
			id[0] = 0;
		}
		p += len + (e ? 1 : 0);
	}
	return n;
}
const char *lifm_have(const lifm_entry *t, int n, int lif) { for (int i = 0; i < n; i++) if (t[i].lif == lif) return t[i].mode; return NULL; }
/* decision for one port; returns 1 = bounce it, *log = the line to log (or NULL) */
int lifm_decide(lifm_key *k, const char *port, int lif, const char *want, const char *have, int admin_up, double now, int hold, int maxtry, char *log, size_t logn)
{
	log[0] = 0;
	if (!have) return 0;
	if (!strcmp(have, want)) { k->has = 0; return 0; }
	if (!admin_up) return 0;
	double last = k->has ? k->last : 0; int tries = k->has ? k->tries : 0;
	if (!k->has || strcmp(k->wtag, want)) tries = 0;
	if (now - last < hold) return 0;
	if (tries >= maxtry) {
		if (tries == maxtry) {
			snprintf(log, logn, "%s: LIF %d still %s (want %s) after %d down/up, giving up", port, lif, have, want, maxtry);
			k->has = 1; k->last = now; k->tries = tries + 1; snprintf(k->wtag, sizeof k->wtag, "%s", want);
		}
		return 0;
	}
	snprintf(log, logn, "%s: LIF %d is %s, port wants %s -> link down/up", port, lif, have, want);
	k->has = 1; k->last = now; k->tries = tries + 1; snprintf(k->wtag, sizeof k->wtag, "%s", want);
	return 1;
}
