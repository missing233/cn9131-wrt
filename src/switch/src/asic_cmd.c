/* Plan validate/snapshot/apply/repair/restore (asic_cmd.h). Iteration is by ascending keys.
 * Freestanding on the NPU; host tests use the libc headers. */
#ifdef XGS_FREESTANDING
typedef unsigned long size_t;
typedef __builtin_va_list va_list;
#define va_start __builtin_va_start
#define va_end __builtin_va_end
extern int vsnprintf(char *, size_t, const char *, va_list);
extern int snprintf(char *, size_t, const char *, ...);
extern void *memset(void *, int, size_t), *memcpy(void *, const void *, size_t);
extern int strcmp(const char *, const char *), strncmp(const char *, const char *, size_t);
extern size_t strlen(const char *);
extern unsigned long strtoul(const char *, char **, int);
#define NULL ((void *)0)
#else
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#endif
#include "asic_cmd.h"
#include "asic_sha256.h"
#include "asic_tcam.h"

static const int REGS[6] = { 4, 6, 7, 8, 11, 13 };
#define NREG 6
#define REPAIR_TABLE_MAX 4

static char E[512];
static int failf(const char *fmt, ...)
{
	va_list ap; va_start(ap, fmt); vsnprintf(E, sizeof E, fmt, ap); va_end(ap);
	return -1;
}
#define CK(c, msg) do { if (!(c)) return failf("%s", msg); } while (0)
#define TRY(x) do { if ((x) < 0) return -1; } while (0)

static const asic_hw *H;
static char herr[192];
static int rd(int p, int r, int *v) { herr[0] = 0; if (H->read(H->ud, p, r, v, herr)) return failf("%s", herr); return 0; }
static int wr(int p, int r, int v) { herr[0] = 0; if (H->write(H->ud, p, r, v, herr)) return failf("%s", herr); return 0; }
static int vnext(int stu, int key, asic_vtu *o) { herr[0] = 0; if ((stu ? H->stu_next : H->vtu_next)(H->ud, key, o, herr)) return failf("%s", herr); return 0; }
static int vload(int k, int valid, int d1, int d2, int fid, int sid, int fw, int sw) { herr[0] = 0; if (H->vtu_load(H->ud, k, valid, d1, d2, fid, sid, fw, sw, herr)) return failf("%s", herr); return 0; }
static int sload(int k, int valid, int d1, int d2) { herr[0] = 0; if (H->stu_load(H->ud, k, valid, d1, d2, herr)) return failf("%s", herr); return 0; }
static int flushd(int fid) { herr[0] = 0; if (H->atu_flush_dynamic(H->ud, fid, herr)) return failf("%s", herr); return 0; }
static int flushp(int p, int fid) { herr[0] = 0; if (H->atu_flush_port(H->ud, p, fid, herr)) return failf("%s", herr); return 0; }

typedef struct { int present, fid, sid, data1, data2, fid_word, sid_word; } vent;
typedef struct { int present, data1, data2; } sent;
typedef struct {
	int reg[11][NREG]; int have[11][NREG];       /* snapshot: port registers */
	int fidhi[11], have_fidhi;                    /* reg 5 bits 7:0; not in the text form */
	vent vlan[4096]; sent stu[64];
} snap_t;
/* dot1q: 1 secure; 0 802.1Q disabled, the port forwards by its map only; 2 fallback, a VID missing from the VTU
 * forwards by the map. Modes 0 and 2 use default FID = pvid. */
typedef struct { int present, state, map, pvid, dot1q, learning, du, dt; } pent;
typedef struct {
	pent ports[11];
	vent vlan[4096]; sent stu[64];
	int forward[4096];        /* -1 = none */
	int protect;              /* -1 = none */
	int lags[16];             /* 0 = none */
	int stp[4096];            /* 0 = none */
	int ctrl[4096];           /* 0 = none */
	int cpuflood;             /* -1 = none */
	int cpu_map;              /* -1 = none */
	int native;
} plan_t;

static int regidx(int r) { for (int i = 0; i < NREG; i++) if (REGS[i] == r) return i; return -1; }
static int tag_of(const vent *v, int p) { return p < 8 ? (v->data1 >> (2 * p)) & 3 : (v->data2 >> (2 * (p - 8))) & 3; }

/* table_entries(stu) */
static int table_entries(int stu, vent *vl, sent *sl)
{
	int key = stu ? 63 : 0, previous = -1;
	for (int i = 0; i < (stu ? 65 : 4096); i++) {
		asic_vtu v;
		TRY(vnext(stu, key, &v));
		int k = stu ? v.sid : v.vid;
		if (!v.valid) return 0;
		if (!stu) CK(k >= 1 && k <= 4094 && (v.vid_word & 0x2000) == 0, "unsupported VTU VID/page; configuration unchanged");
		if (previous >= 0 && k <= previous) return 0;
		if (stu) { sl[k].present = 1; sl[k].data1 = v.data1; sl[k].data2 = v.data2; }
		else { vent *e = &vl[k]; e->present = 1; e->fid = v.fid; e->sid = v.sid; e->data1 = v.data1; e->data2 = v.data2; e->fid_word = v.fid_word; e->sid_word = v.sid_word; }
		key = k; previous = k;
	}
	return failf("ASIC table enumeration did not terminate");
}
static int snapshot(snap_t *s)
{
	memset(s, 0, sizeof *s);
	TRY(table_entries(0, s->vlan, NULL));
	TRY(table_entries(1, NULL, s->stu));
	for (int p = 0; p <= 10; p++) for (int i = 0; i < NREG; i++) { TRY(rd(p, REGS[i], &s->reg[p][i])); s->have[p][i] = 1; }
	for (int p = 1; p <= 10; p++) { int v; TRY(rd(p, 5, &v)); s->fidhi[p] = v & 0xff; }
	s->have_fidhi = 1;
	return 0;
}
/* multi-line output buffer */
typedef struct { char *p; int n, len; } obuf;
static void oput(obuf *o, const char *fmt, ...)
{
	if (o->len >= o->n) return;
	va_list ap; va_start(ap, fmt);
	int k = vsnprintf(o->p + o->len, (size_t)(o->n - o->len), fmt, ap);
	va_end(ap);
	if (k > 0) o->len += k;
	if (o->len >= o->n) o->len = o->n - 1;
}
static void encode(const snap_t *s, obuf *o)
{
	oput(o, "XGS_ASIC_SNAPSHOT_2\n");
	for (int p = 0; p <= 10; p++) for (int i = 0; i < NREG; i++) oput(o, "REG %d %d %d\n", p, REGS[i], s->reg[p][i]);
	for (int k = 0; k < 4096; k++) if (s->vlan[k].present) { const vent *v = &s->vlan[k]; oput(o, "VLAN %d %d %d %d %d %d %d\n", k, v->fid, v->sid, v->data1, v->data2, v->fid_word, v->sid_word); }
	for (int k = 0; k < 64; k++) if (s->stu[k].present) oput(o, "STU %d %d %d\n", k, s->stu[k].data1, s->stu[k].data2);
	oput(o, "END\n");
}

static int is_upper(char c) { return c >= 'A' && c <= 'Z'; }
static int is_digit(char c) { return c >= '0' && c <= '9'; }
/* parse(raw, is_snapshot): result goes to plan or snap */
static int parse(const char *raw, int is_snapshot, plan_t *s, snap_t *ss)
{
	CK(raw && strlen(raw) <= 262144, "configuration file too large");
	if (s) {
		memset(s, 0, sizeof *s);
		for (int i = 0; i < 4096; i++) s->forward[i] = -1;
		s->protect = -1; s->cpuflood = -1; s->cpu_map = -1;
	}
	if (ss) memset(ss, 0, sizeof *ss);
	int first = 1, ended = 0, legacy = 0, native = 0, have_lags = 0, have_ctrl = 0;
	const char *p = raw;
	while (*p) {
		while (*p == '\r' || *p == '\n') p++;
		if (!*p) break;
		const char *e = p;
		while (*e && *e != '\r' && *e != '\n') e++;
		char line[1100];
		size_t ln = (size_t)(e - p);
		if (ln >= sizeof line) ln = sizeof line - 1;
		memcpy(line, p, ln); line[ln] = 0;
		p = e;
		CK(!ended, "data follows END");
		if (first) {
			legacy = is_snapshot && !strcmp(line, "XGS_ASIC_SNAPSHOT_1");
			native = !is_snapshot && !strcmp(line, "XGS_ASIC_PLAN_2");
			CK(legacy || native || !strcmp(line, is_snapshot ? "XGS_ASIC_SNAPSHOT_2" : "XGS_ASIC_PLAN_1"), "protocol version");
			first = 0;
			continue;
		}
		if (!strcmp(line, "END")) { ended = 1; continue; }
		/* ^(%u+) ([%d ]+)$ */
		char kind[32]; int kn = 0;
		while (is_upper(line[kn]) && kn < 31) { kind[kn] = line[kn]; kn++; }
		kind[kn] = 0;
		int ok = kn > 0 && line[kn] == ' ' && line[kn + 1];
		for (int i = kn + 1; ok && line[i]; i++) if (!is_digit(line[i]) && line[i] != ' ') ok = 0;
		CK(ok, "invalid record");
		long v[64]; int nv = 0;
		for (int i = kn + 1; line[i];) {
			if (is_digit(line[i])) {
				long x = 0; int big = 0;
				while (is_digit(line[i])) { if (x < 100000000) x = x * 10 + (line[i] - '0'); else big = 1; i++; }
				if (nv < 64) v[nv++] = big ? 99999999 : x;
				CK(!big && x <= 65535, "integer out of range");
			} else i++;
		}
#define V(i) (nv > (i) - 1 ? v[(i) - 1] : -1)
		if (!strcmp(kind, "VLAN")) {
			int want = is_snapshot && !legacy ? 7 : 5;
			vent *dst = s ? &s->vlan[0] : &ss->vlan[0];
			CK(nv == want && V(1) >= 1 && V(1) <= 4094 && V(2) <= 4095 && V(3) >= (is_snapshot ? 0 : 1) && V(3) <= 63 && (is_snapshot || V(5) <= 63) && !dst[V(1)].present, "invalid VLAN");
			int fw = nv >= 6 ? (int)V(6) : (int)V(2), sw = nv >= 7 ? (int)V(7) : (int)V(3);
			CK((fw & 4095) == V(2) && (sw & 63) == V(3), "VTU raw controls disagree with FID/SID");
			vent *x = &dst[V(1)];
			x->present = 1; x->fid = (int)V(2); x->sid = (int)V(3); x->data1 = (int)V(4); x->data2 = (int)V(5); x->fid_word = fw; x->sid_word = sw;
		} else if (!strcmp(kind, "STU")) {
			sent *dst = s ? s->stu : ss->stu;
			CK(nv == 3 && V(1) >= (is_snapshot ? 0 : 1) && V(1) <= 63 && V(3) <= 63 && !dst[V(1)].present, "invalid STU");
			dst[V(1)].present = 1; dst[V(1)].data1 = (int)V(2); dst[V(1)].data2 = (int)V(3);
		} else if (!strcmp(kind, "REG") && is_snapshot) {
			CK(nv == 3 && V(1) <= 10, "invalid port snapshot");
			int ri = regidx((int)V(2));
			CK(ri >= 0, "invalid register");
			CK(!ss->have[V(1)][ri], "duplicate register");
			ss->have[V(1)][ri] = 1; ss->reg[V(1)][ri] = (int)V(3);
		} else if (!strcmp(kind, "FORWARD") && native) {
			CK(nv == 2 && V(1) >= 1 && V(1) <= 4094 && V(2) <= 2 && s->forward[V(1)] < 0, "invalid forwarding domain");
			s->forward[V(1)] = (int)V(2);
		} else if (!strcmp(kind, "PROTECT") && native) {
			CK(nv == 1 && V(1) <= 2046 && V(1) % 2 == 0 && s->protect < 0, "invalid protected port mask");
			s->protect = (int)V(1);
		} else if (!strcmp(kind, "LAG") && native) {
			CK(nv == 2 && V(1) <= 15 && V(2) >= 2 && V(2) <= 2046 && V(2) % 2 == 0, "invalid LAG record");
			have_lags = 1;
			CK(!s->lags[V(1)], "duplicate LAG id");
			s->lags[V(1)] = (int)V(2);
		} else if (!strcmp(kind, "STP") && native) {
			CK(nv == 2 && V(1) >= 1 && V(1) <= 4094 && V(2) >= 2 && V(2) <= 2046 && V(2) % 2 == 0, "invalid STP record");
			CK(!s->stp[V(1)], "duplicate STP record");
			s->stp[V(1)] = (int)V(2);
		} else if (!strcmp(kind, "CTRL") && native) {
			CK(nv == 2 && V(1) >= 1 && V(1) <= 4094 && V(2) >= 1 && V(2) <= 7, "invalid CTRL record");
			have_ctrl = 1;
			CK(!s->ctrl[V(1)], "duplicate CTRL record");
			s->ctrl[V(1)] = (int)V(2);
		} else if (!strcmp(kind, "CPUFLOOD") && native) {
			CK(nv == 1 && V(1) == 0 && s->cpuflood < 0, "invalid CPUFLOOD record");
			s->cpuflood = 0;
		} else if (!strcmp(kind, "CPU") && !is_snapshot) {
			CK(nv == 1 && V(1) <= 2046 && V(1) % 2 == 0 && s->cpu_map < 0, "invalid CPU map");
			s->cpu_map = (int)V(1);
		} else if (!strcmp(kind, "PORT") && !is_snapshot) {
			CK(nv == 8 && V(1) >= 1 && V(1) <= 10 && !s->ports[V(1)].present, "invalid port");
			CK((V(2) == 0 || V(2) == 3) && V(3) <= 2047 && V(4) >= 1 && V(4) <= 4094, "invalid port forwarding values");
			for (int i = 5; i <= 8; i++) CK(V(i) <= (i == 5 ? 2 : 1), "invalid port flag");
			pent *x = &s->ports[V(1)];
			x->present = 1; x->state = (int)V(2); x->map = (int)V(3); x->pvid = (int)V(4); x->dot1q = (int)V(5); x->learning = (int)V(6); x->du = (int)V(7); x->dt = (int)V(8);
		} else return failf("unsupported record");
#undef V
	}
	CK(ended, "incomplete configuration");
	for (int q = is_snapshot ? 0 : 1; q <= 10; q++) {
		if (is_snapshot) {
			int any = 0; for (int i = 0; i < NREG; i++) any |= ss->have[q][i];
			CK(any, "missing port");
			for (int i = 0; i < NREG; i++) CK(ss->have[q][i], "missing port register");
		} else CK(s->ports[q].present, "missing port");
	}
	if (is_snapshot) return 0;
	s->native = native;
	CK(s->cpu_map >= 0, "missing CPU map");
	if (native) CK(s->protect >= 0, "missing protected port mask");
	static int fids[4096], sids[64];
	memset(fids, 0, sizeof fids); memset(sids, 0, sizeof sids);
	int nvl = 0;
	for (int k = 0; k < 4096; k++) {
		vent *v = &s->vlan[k];
		if (!v->present) continue;
		nvl++;
		CK(v->fid == k && s->stu[v->sid].present && !fids[v->fid] && (native || !sids[v->sid]), "VLAN requires VID-based FID and valid STU");
		if (native) CK(s->forward[k] >= 0, "missing forwarding domain");
		fids[v->fid] = 1; sids[v->sid] = 1;
		if (native && s->forward[k] == 2 && !s->ctrl[k]) CK(v->data1 % 4 == 3, "hardware-only VLAN must exclude the CPU");
		else CK(v->data1 % 4 == 2, "CPU must be tagged VLAN member");
		int d1 = 3, d2 = 0;
		for (int q = 1; q <= 10; q++) {
			int tag = tag_of(v, q);
			CK(tag != 0, "VLAN members require explicit tagging mode");
			if (tag != 3) {
				CK(s->ports[q].state == 3, "disabled port is a VLAN member");
				if (q < 8) d1 |= 3 << (2 * q); else d2 |= 3 << (2 * (q - 8));
			}
		}
		CK(s->stu[v->sid].data1 == d1 && s->stu[v->sid].data2 == d2, "STU membership disagrees with VLAN");
	}
	CK(nvl > 0, "empty VLAN configuration");
	for (int sid = 0; sid < 64; sid++) if (s->stu[sid].present) CK(sids[sid], "unreferenced STU");
	for (int vid = 0; vid < 4096; vid++) if (s->forward[vid] >= 0) CK(s->vlan[vid].present, "unreferenced forwarding domain");
	for (int vid = 0; vid < 4096; vid++) if (s->ctrl[vid]) {
		CK(s->vlan[vid].present && s->forward[vid] == 2, "CTRL record needs a hardware-only VLAN");
		CK(s->cpuflood == 0, "CTRL record requires CPUFLOOD 0");
	}
	if (s->cpuflood >= 0) {
		CK(have_ctrl, "CPUFLOOD without a CTRL record");
		for (int vid = 0; vid < 4096; vid++) if (s->forward[vid] >= 0 && s->forward[vid] != 2) return failf("CPU egress floods off forbid CPU VLAN %d", vid);
	}
	for (int vid = 0; vid < 4096; vid++) {
		int m = s->stp[vid];
		if (!m) continue;
		vent *v = &s->vlan[vid];
		CK(v->present && (s->forward[vid] == 1 || (s->forward[vid] == 2 && s->ctrl[vid] && (s->ctrl[vid] & 4) == 4)), "STP record needs an asic-hardware+cpu VLAN or a control-to-CPU STP VLAN");
		for (int q = 1; q <= 10; q++) if ((m >> q) & 1) CK(tag_of(v, q) != 3, "STP record names a non-member");
	}
	int lagof[11];
	for (int q = 0; q <= 10; q++) lagof[q] = -1;
	(void)have_lags;
	for (int id = 0; id < 16; id++) {
		int m = s->lags[id], n = 0;
		if (!m) continue;
		for (int q = 1; q <= 10; q++) if ((m >> q) & 1) {
			CK(lagof[q] < 0, "port in two LAGs");
			lagof[q] = id; n++;
			CK(s->ports[q].state == 3, "disabled port is a LAG member");
		}
		CK(n <= 8, "more than 8 LAG members");
	}
	for (int q = 1; q <= 10; q++) {
		if (lagof[q] < 0) continue;
		for (int k = 0; k < 4096; k++) {
			vent *v = &s->vlan[k];
			if (!v->present) continue;
			int tag = tag_of(v, q);
			if (tag != 3) CK(s->forward[k] == 2, "LAG member in a CPU VLAN");
			for (int r = 1; r <= 10; r++) if (lagof[r] == lagof[q]) CK(tag_of(v, r) == tag, "LAG members differ in VLAN membership");
		}
		for (int r = 1; r <= 10; r++) if (lagof[r] == lagof[q]) {
			pent *a = &s->ports[q], *b = &s->ports[r];
			CK(a->pvid == b->pvid && a->du == b->du && a->dt == b->dt, "LAG members differ in port admission");
		}
	}
	int cpu = 0;
	for (int q = 1; q <= 10; q++) {
		pent *port = &s->ports[q];
		int untagged = 0, member = 0, needs_cpu = 0;
		for (int k = 0; k < 4096; k++) {
			vent *v = &s->vlan[k];
			if (!v->present) continue;
			if (tag_of(v, q) != 3 && (!(native && s->forward[k] == 2) || s->ctrl[k])) needs_cpu = 1;
		}
		int peers = (port->state == 3 && needs_cpu) ? 1 : 0;
		if (port->state == 3 && needs_cpu) cpu |= 1 << q;
		for (int k = 0; k < 4096; k++) {
			vent *v = &s->vlan[k];
			if (!v->present) continue;
			int tag = tag_of(v, q);
			if (tag == 3) continue;
			member = 1;
			if (tag == 1) { CK(!untagged && k == port->pvid, "native VLAN/PVID mismatch"); untagged = 1; }
			if (tag == 2) CK(port->dt == 0, "tagged member rejects tagged ingress");
			int sm = native ? s->stp[k] : 0;
			if ((!native || s->forward[k] >= 1) && ((sm >> q) & 1) == 0) {
				for (int r = 1; r <= 10; r++) {
					int t = tag_of(v, r);
					int prot = s->protect < 0 ? 0 : s->protect;
					int both = ((prot >> q) & 1) && ((prot >> r) & 1);
					int trunk = lagof[q] >= 0 && lagof[q] == lagof[r];
					if ((sm >> r) & 1) CK((port->map & (1 << r)) == 0, "hardware peer of an STP-blocked member");
					else if (r != q && t != 3 && !both && !trunk) peers |= 1 << r;
				}
			} else if ((sm >> q) & 1) {
				for (int r = 1; r <= 10; r++) CK(r == q || tag_of(v, r) == 3 || (port->map & (1 << r)) == 0, "STP-blocked member gains a hardware peer through another VLAN");
			} else {
				for (int r = 1; r <= 10; r++) CK(r == q || tag_of(v, r) == 3 || (port->map & (1 << r)) == 0, "CPU-only domain gains a hardware peer through another VLAN");
			}
		}
		CK(peers == port->map && (port->state == 3) == member, "port map disagrees with VLANs");
		if (!port->dot1q) {
			int n = 0, cpuvlan = 0;
			for (int k = 0; k < 4096; k++) if (s->vlan[k].present && tag_of(&s->vlan[k], q) != 3) { n++; cpuvlan = tag_of(&s->vlan[k], q) == 1 && s->vlan[k].data1 % 4 == 2 && (!native || s->forward[k] != 2); }
			CK(port->state == 3 && n == 1 && cpuvlan && lagof[q] < 0 && port->dt == 0, "VLAN-transparent port must be an untagged-only CPU VLAN member");
		}
		/* fallback forwards member violations by the VLAN's members and learns them in its FID */
		if (port->dot1q == 2) CK(port->state == 3 && port->map == 1 && !port->learning && untagged && lagof[q] < 0, "VLAN-fallback port must reach only the CPU and have a native VLAN");
		CK((port->du == 0) == untagged, "untagged admission disagrees with native VLAN");
		CK(port->learning == (((native && port->map > 1) || (!native && port->state == 3)) ? 1 : 0), "learning disagrees with forwarding state");
	}
	CK(cpu == s->cpu_map, "CPU map disagrees with administrative state");
	return 0;
}

/* Port Control 2 bits 11:10: 0 disabled, 1 fallback, 3 secure */
static int want8(const pent *v) { return (v->dot1q == 1 ? 0xc00 : v->dot1q ? 0x400 : 0) | (v->du << 8) | (v->dt << 9); }
/* default FID: reg 6 bits 15:12 = FID 3:0, reg 5 bits 7:0 = FID 11:4; secure ports never use it */
static int fid_same(const snap_t *saved, const pent *v, int p)
{
	return v->dot1q == 1 || ((saved->reg[p][regidx(6)] >> 12) == (v->pvid & 15) && saved->fidhi[p] == v->pvid >> 4);
}
static int map6(const pent *v, int x) { return (v->dot1q == 1 ? x & 0xf800 : (x & 0x0800) | (v->pvid & 15) << 12) | v->map; }
static int fid_hi(const pent *v, int p)
{
	int x;
	if (v->dot1q == 1) return 0;
	TRY(rd(p, 5, &x)); TRY(wr(p, 5, (x & 0xff00) | v->pvid >> 4));
	return 0;
}
static int freeze(void)
{
	for (int p = 1; p <= 10; p++) { int v; TRY(rd(p, 4, &v)); TRY(wr(p, 4, v & 0xfffc)); }
	return 0;
}
static int tables(const vent *vlan, const sent *stu)
{
	static vent oldv[4096]; static sent olds[64];
	memset(oldv, 0, sizeof oldv); memset(olds, 0, sizeof olds);
	TRY(table_entries(0, oldv, NULL));
	TRY(table_entries(1, NULL, olds));
	for (int k = 0; k < 64; k++) if (stu[k].present) TRY(sload(k, 1, stu[k].data1, stu[k].data2));
	for (int k = 0; k < 4096; k++) if (vlan[k].present) { const vent *v = &vlan[k]; TRY(vload(k, 1, v->data1, v->data2, v->fid, v->sid, v->fid_word, v->sid_word)); }
	for (int k = 0; k < 4096; k++) if (oldv[k].present && !vlan[k].present) TRY(vload(k, 0, 0, 0, 0, 0, 0, 0));
	for (int k = 0; k < 64; k++) if (olds[k].present && !stu[k].present) TRY(sload(k, 0, 0, 0));
	for (int k = 0; k < 4096; k++) if (vlan[k].present) {
		const vent *v = &vlan[k]; asic_vtu x;
		TRY(vnext(0, k - 1, &x));
		CK(x.valid == 1 && x.vid == k && x.fid == v->fid && x.sid == v->sid && x.data1 == v->data1 && x.data2 == v->data2 && x.fid_word == v->fid_word && x.sid_word == v->sid_word, "VTU readback mismatch");
	}
	for (int k = 0; k < 64; k++) if (stu[k].present) {
		asic_vtu x;
		TRY(vnext(1, k - 1, &x));
		CK(x.valid == 1 && x.sid == k && x.data1 == stu[k].data1 && x.data2 == stu[k].data2, "STU readback mismatch");
	}
	static int fids[4096];
	memset(fids, 0, sizeof fids);
	for (int k = 0; k < 4096; k++) { if (oldv[k].present) fids[oldv[k].fid] = 1; if (vlan[k].present) fids[vlan[k].fid] = 1; }
	for (int f = 1; f <= 4094; f++) if (fids[f]) TRY(flushd(f));
	return 0;
}
static int restore(const snap_t *s)
{
	TRY(freeze());
	TRY(tables(s->vlan, s->stu));
	static const int R2[5] = { 6, 7, 8, 11, 13 };
	for (int p = 0; p <= 10; p++) for (int i = 0; i < 5; i++) TRY(wr(p, R2[i], s->reg[p][regidx(R2[i])]));
	if (s->have_fidhi) for (int p = 1; p <= 10; p++) { int x; TRY(rd(p, 5, &x)); if ((x & 0xff) != s->fidhi[p]) TRY(wr(p, 5, (x & 0xff00) | s->fidhi[p])); }
	for (int p = 0; p <= 10; p++) TRY(wr(p, 4, s->reg[p][0]));
	return 0;
}
static int cpu_floods(const plan_t *s)
{
	int r; TRY(rd(0, 4, &r));
	int want = s->cpuflood >= 0 ? (r & ~0xc) : (r | 0xc);
	if (want != r) TRY(wr(0, 4, want));
	return 0;
}
static int apply_full(const plan_t *s)
{
	int x;
	TRY(freeze()); TRY(cpu_floods(s)); TRY(tables(s->vlan, s->stu));
	TRY(rd(0, 6, &x)); TRY(wr(0, 6, (x & 0xf800) | s->cpu_map));
	for (int p = 1; p <= 10; p++) {
		const pent *v = &s->ports[p];
		TRY(fid_hi(v, p));
		TRY(rd(p, 6, &x)); TRY(wr(p, 6, map6(v, x)));
		TRY(rd(p, 7, &x)); TRY(wr(p, 7, (x & 0xf000) | v->pvid));
		TRY(rd(p, 8, &x)); TRY(wr(p, 8, (x & 0xf0ff) | want8(v)));
		TRY(rd(p, 11, &x)); TRY(wr(p, 11, (x & 0xf800) | (v->learning == 1 ? (1 << p) : 0)));
		TRY(rd(p, 13, &x)); TRY(wr(p, 13, (x & 0xfffc) | asic_tcam_mode(p)));
	}
	for (int p = 1; p <= 10; p++) { TRY(rd(p, 4, &x)); TRY(wr(p, 4, (x & 0xfffc) | s->ports[p].state)); }
	return 0;
}
#define SREG(sv, p, r) ((sv)->reg[p][regidx(r)])
static int vt_same(const vent *x, const vent *v)
{
	return x->present && x->fid == v->fid && x->sid == v->sid && x->data1 == v->data1 && x->data2 == v->data2 && x->fid_word == v->fid_word && x->sid_word == v->sid_word;
}
static int same_tables(const snap_t *saved, const plan_t *s)
{
	for (int k = 0; k < 4096; k++) if (s->vlan[k].present && !vt_same(&saved->vlan[k], &s->vlan[k])) return 0;
	for (int k = 0; k < 4096; k++) if (saved->vlan[k].present && !s->vlan[k].present) return 0;
	for (int k = 0; k < 64; k++) if (s->stu[k].present && (!saved->stu[k].present || saved->stu[k].data1 != s->stu[k].data1 || saved->stu[k].data2 != s->stu[k].data2)) return 0;
	for (int k = 0; k < 64; k++) if (saved->stu[k].present && !s->stu[k].present) return 0;
	return 1;
}
/* 0 = none (full), 1 = grow, 2 = shrink */
static int fast_kind(const snap_t *saved, const plan_t *s)
{
	if (!same_tables(saved, s) || (SREG(saved, 0, 6) & 0x7ff) != s->cpu_map) return 0;
	if ((SREG(saved, 0, 4) & 0xc) != (s->cpuflood >= 0 ? 0 : 0xc)) return 0;
	int grow = 0, shrink = 0;
	for (int p = 1; p <= 10; p++) {
		const pent *v = &s->ports[p];
		if ((SREG(saved, p, 7) & 0xfff) != v->pvid || (SREG(saved, p, 8) & 0x0f00) != want8(v) || (SREG(saved, p, 13) & 3) != asic_tcam_mode(p) || !fid_same(saved, v, p)) return 0;
		int old = SREG(saved, p, 6) & 0x7ff, nw = v->map;
		if (nw & ~old) grow = 1;
		if (old & ~nw) shrink = 1;
		int lold = (SREG(saved, p, 11) >> p) & 1, lnew = v->learning;
		if (lnew > lold) grow = 1; else if (lnew < lold) shrink = 1;
	}
	if (grow && shrink) return 0;
	return shrink ? 2 : 1;
}
static int flush_all_fids(const plan_t *s) { for (int k = 0; k < 4096; k++) if (s->vlan[k].present) TRY(flushd(s->vlan[k].fid)); return 0; }
static int chip_path(const vent *v, const int *map)
{
	for (int p = 1; p <= 10; p++) if (tag_of(v, p) != 3)
		for (int r = 1; r <= 10; r++) if (r != p && tag_of(v, r) != 3 && (map[p] >> r & 1)) return 1;
	return 0;
}
/* While a VLAN's members reach each other only through the CPU, the frames the NPU forwards
 * between them are learned on CPU port 0. Once the chip forwards between the members, those
 * entries keep sending their traffic to the CPU and the NPU's forwarded copies refresh them. */
static int flush_cpu_learned(const snap_t *saved, const plan_t *s, const int *flushed)
{
	int old[11], nw[11];
	for (int p = 1; p <= 10; p++) { old[p] = SREG(saved, p, 6) & 0x7ff; nw[p] = s->ports[p].map; }
	for (int k = 1; k <= 4094; k++) {
		const vent *v = &s->vlan[k];
		if (!v->present || (flushed && flushed[v->fid]) || !chip_path(v, nw)) continue;
		if (saved->vlan[k].present && chip_path(&saved->vlan[k], old)) continue;
		TRY(H->atu_flush_port ? flushp(0, v->fid) : flushd(v->fid));
	}
	return 0;
}
static int apply_fast(const plan_t *s, const snap_t *saved, int kind)
{
	int x;
#define LEARN(p) do { TRY(rd(p, 11, &x)); TRY(wr(p, 11, (x & 0xf800) | (s->ports[p].learning == 1 ? (1 << (p)) : 0))); } while (0)
#define MAP(p) do { TRY(rd(p, 6, &x)); TRY(wr(p, 6, (x & 0xf800) | s->ports[p].map)); } while (0)
	if (kind == 1) {
		for (int p = 1; p <= 10; p++) if ((SREG(saved, p, 6) & 0x7ff) != s->ports[p].map) MAP(p);
		for (int p = 1; p <= 10; p++) if (((SREG(saved, p, 11) >> p) & 1) != s->ports[p].learning) LEARN(p);
		TRY(flush_cpu_learned(saved, s, NULL));
	} else {
		for (int p = 1; p <= 10; p++) if (((SREG(saved, p, 11) >> p) & 1) != s->ports[p].learning) LEARN(p);
		int shrunk[11], ns = 0;
		for (int p = 1; p <= 10; p++) if ((SREG(saved, p, 6) & 0x7ff) != s->ports[p].map) { MAP(p); shrunk[ns++] = p; }
		if (H->atu_flush_port) { for (int i = 0; i < ns; i++) TRY(flushp(shrunk[i], 0)); }
		else TRY(flush_all_fids(s));
	}
	for (int p = 1; p <= 10; p++) { TRY(rd(p, 4, &x)); if ((x & 3) != s->ports[p].state) TRY(wr(p, 4, (x & 0xfffc) | s->ports[p].state)); }
#undef LEARN
#undef MAP
	return 0;
}
typedef struct { int map, pvid, mode, fid, learn, r13, state, any; } pdiff;
typedef struct {
	int vtu[4096], nv, vdel[4096], nvd, stu[64], ns, sdel[64], nsd, fids[4096];
	pdiff ports[11];
	int cpu_map, cpu_flood, count, tables;
} repair_t;
static const char *repair_plan(const snap_t *saved, const plan_t *s, repair_t *r)
{
	memset(r, 0, sizeof *r);
	for (int k = 0; k < 64; k++) if (s->stu[k].present && (!saved->stu[k].present || saved->stu[k].data1 != s->stu[k].data1 || saved->stu[k].data2 != s->stu[k].data2)) r->stu[r->ns++] = k;
	for (int k = 0; k < 64; k++) if (saved->stu[k].present && !s->stu[k].present) r->sdel[r->nsd++] = k;
	for (int k = 0; k < 4096; k++) if (s->vlan[k].present && !vt_same(&saved->vlan[k], &s->vlan[k])) {
		r->vtu[r->nv++] = k; r->fids[s->vlan[k].fid] = 1;
		if (saved->vlan[k].present) r->fids[saved->vlan[k].fid] = 1;
	}
	for (int k = 0; k < 4096; k++) if (saved->vlan[k].present && !s->vlan[k].present) { r->vdel[r->nvd++] = k; r->fids[saved->vlan[k].fid] = 1; }
	int t = r->nv + r->nvd + r->ns + r->nsd;
	if (t > REPAIR_TABLE_MAX) return "tables";
	int n = t;
	r->cpu_map = (SREG(saved, 0, 6) & 0x7ff) != s->cpu_map;
	r->cpu_flood = (SREG(saved, 0, 4) & 0xc) != (s->cpuflood >= 0 ? 0 : 0xc);
	n += r->cpu_map + r->cpu_flood;
	for (int p = 1; p <= 10; p++) {
		const pent *v = &s->ports[p];
		pdiff *d = &r->ports[p];
		d->map = (SREG(saved, p, 6) & 0x7ff) != v->map;
		d->pvid = (SREG(saved, p, 7) & 0xfff) != v->pvid;
		d->mode = (SREG(saved, p, 8) & 0x0f00) != want8(v);
		d->fid = !fid_same(saved, v, p);
		d->learn = (SREG(saved, p, 11) & 0x7ff) != (v->learning == 1 ? (1 << p) : 0);
		d->r13 = (SREG(saved, p, 13) & 3) != asic_tcam_mode(p);
		d->state = (SREG(saved, p, 4) & 3) != v->state;
		int c = d->map + d->pvid + d->mode + d->fid + d->learn + d->r13 + d->state;
		d->any = c > 0;
		n += c;
	}
	if (n == 0) return "nothing";
	r->count = n; r->tables = t;
	return NULL;
}
static int apply_repair(const plan_t *s, const snap_t *saved, const repair_t *r)
{
	int cur;
	for (int p = 1; p <= 10; p++) if (r->ports[p].any && r->ports[p].state) {
		TRY(rd(p, 4, &cur)); if ((cur & 3) > s->ports[p].state) TRY(wr(p, 4, (cur & 0xfffc) | s->ports[p].state));
	}
	for (int p = 1; p <= 10; p++) {
		const pdiff *d = &r->ports[p];
		if (!d->any) continue;
		const pent *v = &s->ports[p];
		if (d->map) { TRY(rd(p, 6, &cur)); int m = (cur & 0x7ff) & v->map; if (m != (cur & 0x7ff)) TRY(wr(p, 6, (cur & 0xf800) | m)); }
		if (d->learn) { TRY(rd(p, 11, &cur)); int l = (cur & 0x7ff) & (v->learning == 1 ? (1 << p) : 0); if (l != (cur & 0x7ff)) TRY(wr(p, 11, (cur & 0xf800) | l)); }
	}
	if (r->cpu_map) { TRY(rd(0, 6, &cur)); int m = (cur & 0x7ff) & s->cpu_map; if (m != (cur & 0x7ff)) TRY(wr(0, 6, (cur & 0xf800) | m)); }
	for (int i = 0; i < r->ns; i++) { int k = r->stu[i]; TRY(sload(k, 1, s->stu[k].data1, s->stu[k].data2)); }
	for (int i = 0; i < r->nv; i++) { int k = r->vtu[i]; const vent *v = &s->vlan[k]; TRY(vload(k, 1, v->data1, v->data2, v->fid, v->sid, v->fid_word, v->sid_word)); }
	for (int i = 0; i < r->nvd; i++) TRY(vload(r->vdel[i], 0, 0, 0, 0, 0, 0, 0));
	for (int i = 0; i < r->nsd; i++) TRY(sload(r->sdel[i], 0, 0, 0));
	for (int i = 0; i < r->nv; i++) {
		int k = r->vtu[i]; asic_vtu x; vent xv;
		TRY(vnext(0, k - 1, &x));
		xv.present = 1; xv.fid = x.fid; xv.sid = x.sid; xv.data1 = x.data1; xv.data2 = x.data2; xv.fid_word = x.fid_word; xv.sid_word = x.sid_word;
		CK(x.valid == 1 && x.vid == k && vt_same(&xv, &s->vlan[k]), "VTU readback mismatch");
	}
	for (int i = 0; i < r->ns; i++) {
		int k = r->stu[i]; asic_vtu x;
		TRY(vnext(1, k - 1, &x));
		CK(x.valid == 1 && x.sid == k && x.data1 == s->stu[k].data1 && x.data2 == s->stu[k].data2, "STU readback mismatch");
	}
	if (r->cpu_flood) TRY(cpu_floods(s));
	for (int p = 1; p <= 10; p++) {
		const pdiff *d = &r->ports[p];
		if (!d->any) continue;
		const pent *v = &s->ports[p];
		if (d->fid) { TRY(fid_hi(v, p)); TRY(rd(p, 6, &cur)); TRY(wr(p, 6, (cur & 0x0fff) | (v->pvid & 15) << 12)); }
		if (d->pvid) { TRY(rd(p, 7, &cur)); TRY(wr(p, 7, (cur & 0xf000) | v->pvid)); }
		if (d->mode) { TRY(rd(p, 8, &cur)); TRY(wr(p, 8, (cur & 0xf0ff) | want8(v))); }
		if (d->r13) { TRY(rd(p, 13, &cur)); TRY(wr(p, 13, (cur & 0xfffc) | asic_tcam_mode(p))); }
	}
	int shrunk[11], nsh = 0;
	for (int p = 1; p <= 10; p++) {
		const pdiff *d = &r->ports[p];
		if (!d->any || !d->map) continue;
		TRY(rd(p, 6, &cur));
		if ((SREG(saved, p, 6) & 0x7ff) & ~s->ports[p].map) shrunk[nsh++] = p;
		if ((cur & 0x7ff) != s->ports[p].map) TRY(wr(p, 6, (cur & 0xf800) | s->ports[p].map));
	}
	if (r->cpu_map) { TRY(rd(0, 6, &cur)); if ((cur & 0x7ff) != s->cpu_map) TRY(wr(0, 6, (cur & 0xf800) | s->cpu_map)); }
	for (int p = 1; p <= 10; p++) {
		const pdiff *d = &r->ports[p];
		if (!d->any || !d->learn) continue;
		TRY(rd(p, 11, &cur)); int l = s->ports[p].learning == 1 ? (1 << p) : 0;
		if ((cur & 0x7ff) != l) TRY(wr(p, 11, (cur & 0xf800) | l));
	}
	for (int p = 1; p <= 10; p++) {
		const pdiff *d = &r->ports[p];
		if (!d->any || !d->state) continue;
		TRY(rd(p, 4, &cur)); if ((cur & 3) != s->ports[p].state) TRY(wr(p, 4, (cur & 0xfffc) | s->ports[p].state));
	}
	for (int f = 1; f <= 4094; f++) if (r->fids[f]) TRY(flushd(f));
	TRY(flush_cpu_learned(saved, s, r->fids));
	if (H->atu_flush_port) { for (int i = 0; i < nsh; i++) TRY(flushp(shrunk[i], 0)); }
	else if (nsh > 0) TRY(flush_all_fids(s));
	return 0;
}

static snap_t g_saved, g_backup;
static plan_t g_plan, g_applied;
static repair_t g_rp;
static int g_kind, g_armed, g_have_backup, g_have_applied;
static enum { IDLE, PLAN, RESTORE } g_writing;
static unsigned g_epoch;
static int stale(void) { return H->cut_epoch && H->cut_epoch(H->ud) != g_epoch; }
int asic_plan_admit(int port, int reg, int *value, char *err)
{
	if (g_writing == IDLE || !stale()) return 0;
	if (g_writing == PLAN) { snprintf(err, 160, "STP cut invalidated prepared plan"); return -1; }
	if (reg == 6 || reg == 11) *value &= ~H->cut_mask(H->ud, g_epoch, port, reg);
	return 0;
}
static const char *kind_name(int kind) { return kind == 3 ? "repair" : kind == 1 ? "fast-grow" : kind == 2 ? "fast-shrink" : "full"; }
/* First half of apply_with_backup: snapshot and pick the mode; arm_out gets READY/REPAIR */
static int prepare(const plan_t *s, int repair, obuf *o)
{
	g_epoch = H->cut_epoch ? H->cut_epoch(H->ud) : 0;
	TRY(snapshot(&g_saved));
	g_backup = g_saved; g_have_backup = 1;
	g_kind = fast_kind(&g_saved, s);
	if (repair) {
		const char *why = repair_plan(&g_saved, s, &g_rp);
		if (!why) g_kind = 3; else oput(o, "REPAIR not used: %s\n", why);
	}
	return 0;
}
/* Every admitted plan write precedes every cut since g_epoch, and the plan's other
 * operations touch nothing a cut writes: rc == 0 means the new plan plus the cuts. */
static int go_body(const plan_t *s, obuf *o)
{
	int rc = g_kind == 3 ? apply_repair(s, &g_saved, &g_rp) : g_kind ? apply_fast(s, &g_saved, g_kind) : apply_full(s);
	if (rc < 0) {
		char first[512];
		memcpy(first, E, sizeof first);
		if (stale()) snprintf(first, sizeof first, "STP cut interrupted the plan");
		g_writing = RESTORE;
		if (restore(&g_saved) < 0) {
			char re[512]; memcpy(re, E, sizeof re);
			freeze();
			return failf("apply failed: %s; restore failed: %s", first, re);
		}
		return failf("apply failed and restored: %s", first);
	}
	if (g_kind == 3) oput(o, "MODE repair fields=%d tables=%d\n", g_rp.count, g_rp.tables);
	else oput(o, "MODE %s\n", kind_name(g_kind));
	g_applied = *s; g_have_applied = 1;
	return 0;
}

static int go(const plan_t *s, obuf *o)
{
	g_writing = PLAN;
	int rc = go_body(s, o);
	g_writing = IDLE;
	return rc;
}

/* Test entry: <action> ... (backup kept in memory) */
int asic_config_tool(const asic_hw *hw, const char *action, const char *text, int armed_go, int repair, char *out, int n, char *err, int errn)
{
	H = hw; E[0] = 0;
	obuf o = { out, n, 0 };
	out[0] = 0;
	int rc = 0;
	if (!strcmp(action, "validate")) { rc = parse(text, 0, &g_plan, NULL); if (!rc) oput(&o, "VALID\n"); }
	else if (!strcmp(action, "snapshot")) { rc = snapshot(&g_saved); if (!rc) encode(&g_saved, &o); }
	else if (!strcmp(action, "restore")) { rc = parse(text, 1, NULL, &g_backup); if (!rc) rc = restore(&g_backup); if (!rc) oput(&o, "RESTORED\n"); }
	else if (!strcmp(action, "apply") || !strcmp(action, "apply-armed")) {
		rc = parse(text, 0, &g_plan, NULL);
		if (!rc) rc = prepare(&g_plan, repair, &o);
		if (!rc && !strcmp(action, "apply-armed")) {
			oput(&o, "READY %s\n", g_kind == 3 ? "repair" : g_kind ? (g_kind == 1 ? "fast-grow" : "fast-shrink") : "full");
			if (!armed_go) { oput(&o, "ABORTED\n"); goto done; }
		}
		if (!rc) rc = go(&g_plan, &o);
		if (!rc) oput(&o, "APPLIED\n");
	} else rc = failf("usage");
done:
	if (rc < 0 && err) snprintf(err, (size_t)errn, "%s", E);
	return rc;
}

#define STAGE_MAX 65536
static char stage[STAGE_MAX + 1]; static int stage_len, stage_bad;
static char stage_sha[65];
static char sbuf_out[262144], lines_buf[262144]; static int lines_n; static const char *lines_at[8192];
static void split_lines(void)
{
	lines_n = 0;
	memcpy(lines_buf, sbuf_out, sizeof lines_buf);
	char *p = lines_buf;
	while (*p && lines_n < 8192) {
		lines_at[lines_n++] = p;
		while (*p && *p != '\n') p++;
		if (*p) *p++ = 0;
	}
}
void asic_cmd_reset(void) { stage_len = 0; stage_bad = 0; stage_sha[0] = 0; g_armed = 0; g_have_backup = 0; g_have_applied = 0; lines_n = 0; }
static int ok_line(char *out, int n, const char *fmt, ...)
{
	int k = snprintf(out, (size_t)n, "OK ");
	va_list ap; va_start(ap, fmt); k += vsnprintf(out + k, (size_t)(n - k), fmt, ap); va_end(ap);
	if (k >= n - 1) k = n - 2;
	out[k++] = '\n'; out[k] = 0;
	return k;
}
static int err_line(char *out, int n, int code, const char *msg)
{
	int k = snprintf(out, (size_t)n, "ERR %d ", code);
	for (const char *m = msg; *m && k < n - 2; m++) out[k++] = (*m == '\n') ? ' ' : *m;
	out[k++] = '\n'; out[k] = 0;
	return k;
}
/* the last line of a multi-line result (MODE ...) is the answer */
static const char *last_line(const char *buf)
{
	const char *l = buf, *p = buf;
	while (*p) { if (*p == '\n' && p[1]) l = p + 1; p++; }
	static char one[512]; int i = 0;
	while (l[i] && l[i] != '\n' && i < 511) { one[i] = l[i]; i++; }
	one[i] = 0;
	return one;
}
int asic_cmd(const asic_hw *hw, int argc, char **argv, char *out, int n)
{
	H = hw; E[0] = 0;
	if (argc < 1) return err_line(out, n, -4, "usage: asic <command>");
	const char *c = argv[0];
	obuf o = { sbuf_out, (int)sizeof sbuf_out, 0 };
	sbuf_out[0] = 0;
	if (!strcmp(c, "version")) return ok_line(out, n, "1");
	if (!strcmp(c, "plan-begin")) {
		if (argc != 2 || strlen(argv[1]) != 64) return err_line(out, n, -4, "usage: plan-begin sha256");
		memcpy(stage_sha, argv[1], 65); stage_len = 0; stage_bad = 0; stage[0] = 0; g_armed = 0;
		return ok_line(out, n, "0");
	}
	if (!strcmp(c, "plan-line")) {
		/* the agent split the line on spaces; join with single spaces */
		int need = 0;
		for (int i = 1; i < argc; i++) need += (int)strlen(argv[i]) + 1;
		if (!stage_sha[0]) return err_line(out, n, -4, "plan-line without plan-begin");
		if (stage_len + need + 1 > STAGE_MAX) { stage_bad = 1; return err_line(out, n, -4, "plan too large"); }
		for (int i = 1; i < argc; i++) {
			if (i > 1) stage[stage_len++] = ' ';
			int l = (int)strlen(argv[i]); memcpy(stage + stage_len, argv[i], (size_t)l); stage_len += l;
		}
		stage[stage_len++] = '\n'; stage[stage_len] = 0;
		return ok_line(out, n, "%d", stage_len);
	}
	if (!strcmp(c, "plan-validate") || !strcmp(c, "plan-apply") || !strcmp(c, "plan-arm")) {
		int repair = argc >= 2 && !strcmp(argv[1], "repair");
		char sha[65];
		if (!stage_sha[0] || stage_bad) return err_line(out, n, -4, "no complete staged plan");
		asic_sha256_hex(stage, (size_t)stage_len, sha);
		if (strcmp(sha, stage_sha)) return err_line(out, n, -4, "staged plan sha256 mismatch");
		if (parse(stage, 0, &g_plan, NULL) < 0) return err_line(out, n, -4, E);
		if (!strcmp(c, "plan-validate")) return ok_line(out, n, "0 VALID");
		if (prepare(&g_plan, repair, &o) < 0) return err_line(out, n, -4, E);
		if (!strcmp(c, "plan-arm")) { g_armed = 1; return ok_line(out, n, "0 READY %s", g_kind == 3 ? "repair" : g_kind ? kind_name(g_kind) : "full"); }
		if (go(&g_plan, &o) < 0) return err_line(out, n, -4, E);
		return ok_line(out, n, "0 %s", last_line(sbuf_out));
	}
	if (!strcmp(c, "plan-go")) {
		if (!g_armed) return err_line(out, n, -4, "plan-go without plan-arm");
		g_armed = 0;
		if (go(&g_plan, &o) < 0) return err_line(out, n, -4, E);
		return ok_line(out, n, "0 %s", last_line(sbuf_out));
	}
	if (!strcmp(c, "plan-abort")) { g_armed = 0; return ok_line(out, n, "0 ABORTED"); }
	/* drift: compare chip and last applied plan per field (repair_plan count); OK 0 = in sync */
	if (!strcmp(c, "verify")) {
		if (!g_have_applied) return err_line(out, n, -4, "no applied plan");
		static snap_t now; static repair_t r;
		if (snapshot(&now) < 0) return err_line(out, n, -4, E);
		const char *why = repair_plan(&now, &g_applied, &r);
		if (why && !strcmp(why, "nothing")) return ok_line(out, n, "0");
		return ok_line(out, n, "%d%s", why ? 99 : r.count, why ? " tables" : "");
	}
	/* snapshot | backup -> OK <lines>; line <i> -> OK <text> */
	if (!strcmp(c, "snapshot") || !strcmp(c, "backup")) {
		if (!strcmp(c, "snapshot")) { if (snapshot(&g_saved) < 0) return err_line(out, n, -4, E); encode(&g_saved, &o); }
		else { if (!g_have_backup) return err_line(out, n, -4, "no backup"); encode(&g_backup, &o); }
		split_lines();
		return ok_line(out, n, "%d", lines_n);
	}
	if (!strcmp(c, "line")) {
		unsigned long i = argc == 2 ? strtoul(argv[1], NULL, 10) : 0;
		if (argc != 2 || i >= (unsigned long)lines_n) return err_line(out, n, -4, "line out of range");
		return ok_line(out, n, "%s", lines_at[i]);
	}
	/* restore-begin / restore-line <line>... / restore-apply; restore-backup = snapshot taken before the last apply */
	if (!strcmp(c, "restore-begin")) { stage_sha[0] = 0; stage_len = 0; stage_bad = 0; memcpy(stage_sha, "restore", 8); return ok_line(out, n, "0"); }
	if (!strcmp(c, "restore-line")) {
		char *argv2[64]; int a2 = argc < 64 ? argc : 64;
		for (int i = 0; i < a2; i++) argv2[i] = argv[i];
		argv2[0] = "plan-line";
		return asic_cmd(hw, a2, argv2, out, n);
	}
	if (!strcmp(c, "restore-apply") || !strcmp(c, "restore-backup")) {
		if (!strcmp(c, "restore-apply")) {
			if (strcmp(stage_sha, "restore") || stage_bad) return err_line(out, n, -4, "no staged snapshot");
			if (parse(stage, 1, NULL, &g_backup) < 0) return err_line(out, n, -4, E);
			g_epoch = H->cut_epoch ? H->cut_epoch(H->ud) : 0;
		} else if (!g_have_backup) return err_line(out, n, -4, "no backup");
		/* ports cut since the backup was taken stay cut */
		g_writing = RESTORE;
		int rc = restore(&g_backup);
		g_writing = IDLE;
		if (rc < 0) return err_line(out, n, -4, E);
		g_have_applied = 0;
		return ok_line(out, n, "0 RESTORED");
	}
	/* asic info <args> | lag get|apply|restore|tick | qos get ...|apply. Subcommands that take a file
	 * use the text staged by plan-begin/plan-line (sha256-checked). Output: OK <lines>, then line <i>. */
	if (!strcmp(c, "info") || !strcmp(c, "lag") || !strcmp(c, "qos")) {
		const char *sub = argc > 1 ? argv[1] : "";
		int needs = (!strcmp(c, "lag") && (!strcmp(sub, "apply") || !strcmp(sub, "restore") || !strcmp(sub, "tick"))) || (!strcmp(c, "qos") && !strcmp(sub, "apply"));
		const char *text = "";
		if (needs) {
			char sha[65];
			if (!stage_sha[0] || stage_bad || !strcmp(stage_sha, "restore")) return err_line(out, n, -4, "no complete staged text (plan-begin/plan-line)");
			asic_sha256_hex(stage, (size_t)stage_len, sha);
			if (strcmp(sha, stage_sha)) return err_line(out, n, -4, "staged plan sha256 mismatch");
			text = stage;
		}
		char err[512];
		if (asic_tool(hw, c, argc - 1, argv + 1, text, sbuf_out, (int)sizeof sbuf_out, err, sizeof err) < 0) return err_line(out, n, -4, err);
		split_lines();
		return ok_line(out, n, "%d", lines_n);
	}
	if (!strcmp(c, "tcam")) {
		char msg[400];
		if (asic_tcam_cmd(argc - 1, argv + 1, msg, sizeof msg) < 0) return err_line(out, n, -4, msg);
		return ok_line(out, n, "%s", msg);
	}
	return err_line(out, n, -5, "unknown asic command");
}
