/* 88E6193X ingress TCAM guard entries ("asic tcam ..."). The table belongs to the vendor UMSD_NPU
 * receive filter and is touched only between "hold" and "release" (umsd_tcam_shim.c keeps UMSD off
 * it meanwhile). The vendor entries are flushed before the first guard entry is loaded. Every entry
 * sends its frames to the CPU port only; two banks, so a new set is complete before the old one is
 * flushed. Runs in npucmdd's worker thread. */
#ifdef XGS_FREESTANDING
typedef unsigned long size_t;
extern int snprintf(char *, size_t, const char *, ...);
extern void *memset(void *, int, size_t);
extern int memcmp(const void *, const void *, size_t);
extern int strcmp(const char *, const char *);
extern unsigned long strtoul(const char *, char **, int);
extern int open(const char *, int, ...), close(int), unlink(const char *), rename(const char *, const char *), access(const char *, int);
extern long read(int, void *, size_t), write(int, const void *, size_t);
extern int usleep(unsigned int);
#define NULL ((void *)0)
#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT 0100
#define O_TRUNC 01000
#else
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#endif
#include "asic_tcam.h"

typedef unsigned short u16;
int smi_read(int dev, int reg, u16 *v), smi_write(int dev, int reg, u16 v);
void asic_cut_yield(void);

#define TCAM 0x1f
#define OP_FLUSH_ALL 1
#define OP_FLUSH 2
#define OP_LOAD 3
#define OP_READ 5
#define CPU_VEC 1               /* chip port 0 */
#define PORTS 0x7fe             /* chip ports 1..10 */

static const char *DIR = "/tmp";
static char P_HOLD[96], P_HELD[96], P_REL[96], P_TMP[96];
static void paths(void)
{
	snprintf(P_HOLD, sizeof P_HOLD, "%s/umsd-tcam-hold", DIR);
	snprintf(P_HELD, sizeof P_HELD, "%s/umsd-tcam-held", DIR);
	snprintf(P_REL, sizeof P_REL, "%s/umsd-tcam-release", DIR);
	snprintf(P_TMP, sizeof P_TMP, "%s/umsd-tcam-tmp", DIR);
}

typedef struct { u16 pg0[26], pg1[26], pg2[8]; } image;   /* pg2: registers 2..8 and 0x1b */
static image staged[ASIC_TCAM_BANK];
static int n_staged;
/* hi: indexes below it were written in this hold (0, or 256 once the vendor table is flushed);
 * mask: ports whose TCAM mode may be 1; n, bank: the set in force */
static struct { int hi, mask, n, bank; } st;

static char *E; static int EN;
static int fail(const char *m) { snprintf(E, (size_t)EN, "%s", m); return -1; }
#define TRY(x) do { if ((x) < 0) return -1; } while (0)

static int rd(int dev, int reg, u16 *v) { asic_cut_yield(); return smi_read(dev, reg, v) ? fail("MDIO read failed") : 0; }
static int wr(int dev, int reg, int v) { asic_cut_yield(); return smi_write(dev, reg, (u16)v) ? fail("MDIO write failed") : 0; }

static int put_file(const char *path, const char *text)
{
	int fd = open(P_TMP, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0) return fail("cannot write the TCAM hold state");
	size_t k = 0; while (text[k]) k++;
	long w = write(fd, text, k);
	close(fd);
	if (w != (long)k || rename(P_TMP, path)) return fail("cannot write the TCAM hold state");
	return 0;
}
static int save(void)
{
	char b[64];
	snprintf(b, sizeof b, "%d %d %d %d\n", st.hi, st.mask, st.n, st.bank);
	return put_file(P_HOLD, b);
}
/* The hold file carries the state across an npucmdd restart; without the file nothing is held. */
static void load(void)
{
	char b[64]; int v[4] = { 0, 0, 0, 0 };
	paths();
	memset(&st, 0, sizeof st);
	int fd = open(P_HOLD, O_RDONLY);
	if (fd < 0) return;
	long k = read(fd, b, sizeof b - 1);
	close(fd);
	if (k <= 0) return;
	b[k] = 0;
	char *p = b;
	for (int i = 0; i < 4; i++) v[i] = (int)strtoul(p, &p, 10);
	if (v[0] > 256 || v[2] > ASIC_TCAM_BANK || v[3] > 1 || (v[1] & ~PORTS)) { st.hi = 256; st.mask = PORTS; return; }
	st.hi = v[0]; st.mask = v[1]; st.n = v[2]; st.bank = v[3];
}
static int held(void) { return !access(P_HOLD, 0) && !access(P_HELD, 0); }

int asic_tcam_mode(int port)
{
	load();
	return !access(P_HOLD, 0) && (st.mask >> port & 1);
}

static int wait_gone(const char *path, int ms)
{
	for (int t = 0; !access(path, 0); t += 20) { if (t >= ms) return -1; usleep(20000); }
	return 0;
}

static int idle(void)
{
	u16 v;
	for (int i = 0; i < 200; i++) {
		TRY(rd(TCAM, 0, &v));
		if (!(v & 0x8000)) return 0;
		if (i >= 2) usleep(200);
	}
	return fail("TCAM operation timed out");
}
static int op(int code, int page, int idx)
{
	TRY(idle());
	TRY(wr(TCAM, 0, 0x8000 | code << 12 | page << 10 | idx));
	return idle();
}
/* same order as the vendor driver: action page, second key page, then the page that validates */
static int load_entry(int idx, const image *m)
{
	TRY(idle());
	TRY(wr(TCAM, 1, 0));
	for (int i = 0; i < 7; i++) TRY(wr(TCAM, 2 + i, m->pg2[i]));
	TRY(wr(TCAM, 0x1b, m->pg2[7]));
	TRY(op(OP_LOAD, 2, idx));
	for (int i = 0; i < 26; i++) TRY(wr(TCAM, 2 + i, m->pg1[i]));
	TRY(op(OP_LOAD, 1, idx));
	for (int i = 0; i < 26; i++) TRY(wr(TCAM, 2 + i, m->pg0[i]));
	return op(OP_LOAD, 0, idx);
}
static int read_entry(int idx, image *m)
{
	TRY(op(OP_READ, 0, idx));
	for (int i = 0; i < 26; i++) TRY(rd(TCAM, 2 + i, &m->pg0[i]));
	TRY(op(OP_READ, 1, idx));
	for (int i = 0; i < 26; i++) TRY(rd(TCAM, 2 + i, &m->pg1[i]));
	TRY(idle());
	TRY(wr(TCAM, 1, 0));
	TRY(op(OP_READ, 2, idx));
	for (int i = 0; i < 7; i++) TRY(rd(TCAM, 2 + i, &m->pg2[i]));
	return rd(TCAM, 0x1b, &m->pg2[7]);
}
static int port_mode(int port, int on)
{
	u16 v;
	TRY(rd(port, 13, &v));
	if ((v & 3) != on) TRY(wr(port, 13, (v & ~3) | on));
	return 0;
}

/* kind: bit 0 = 802.1Q tagged member (vid in the tag), bit 1 = IPv6, bit 2 = destination address */
static int build(image *m, int spv, int kind, int vid, int plen, const int *a)
{
	unsigned char d[48], k[48];
	int tagged = kind & 1, v6 = kind >> 1 & 1, dst = kind >> 2 & 1, alen = v6 ? 16 : 4;
	if (!spv || (spv & ~PORTS)) return fail("tcam entry: source ports outside 1..10");
	if (kind > 7 || (v6 && dst)) return fail("tcam entry: unsupported kind");
	if (plen < 0 || plen > alen * 8) return fail("tcam entry: prefix length");
	if (tagged ? (vid < 1 || vid > 4094) : vid != 0) return fail("tcam entry: VLAN");
	memset(d, 0, sizeof d); memset(k, 0, sizeof k);
	/* Octets 12-15 of the key are the 802.1Q tag. For an untagged frame the switch puts 00 00
	 * and the port's default VID there, so the EtherType is at 16 either way. */
	if (tagged) {
		d[12] = 0x81; d[14] = (unsigned char)(vid >> 8); d[15] = (unsigned char)vid;
		k[14] = 0x0f; k[15] = 0xff;
	}
	k[12] = k[13] = 0xff;
	int at = 16;
	d[at] = v6 ? 0x86 : 0x08; d[at + 1] = v6 ? 0xdd : 0x00;
	k[at] = k[at + 1] = 0xff;
	at += 2 + (v6 ? 8 : dst ? 16 : 12);
	for (int i = 0; i < alen; i++) {
		int bits = plen - 8 * i, mask = bits >= 8 ? 0xff : bits <= 0 ? 0 : 0xff00 >> bits & 0xff;
		k[at + i] = (unsigned char)mask;
		d[at + i] = (unsigned char)((a[i / 2] >> (i & 1 ? 0 : 8)) & mask);
	}
	memset(m, 0, sizeof *m);
	int nspv = ~spv & 0x7ff;                       /* frames from a port outside spv do not match */
	m->pg0[0] = (u16)(3 << 14 | (nspv >> 8) << 8);
	m->pg0[1] = (u16)((nspv & 0xff) << 8);
	for (int i = 0; i < 22; i++) m->pg0[4 + i] = (u16)(k[i] << 8 | d[i]);
	for (int i = 0; i < 26; i++) m->pg1[i] = (u16)(k[22 + i] << 8 | d[22 + i]);
	m->pg2[2] = CPU_VEC;
	m->pg2[4] = 3 << 14;                           /* replace the destination port vector */
	return 0;
}

static int num(const char *s, int max, int *v)
{
	char *e; unsigned long x = strtoul(s, &e, 0);
	if (!*s || *e || x > (unsigned long)max) return fail("tcam: bad argument");
	*v = (int)x; return 0;
}

static int do_hold(void)
{
	if (held()) return 0;
	if (!access(P_REL, 0) && wait_gone(P_HELD, 8000)) return fail("UMSD is still restoring the TCAM");
	if (access(P_HOLD, 0)) { memset(&st, 0, sizeof st); TRY(save()); }
	for (int t = 0; access(P_HELD, 0); t += 20) {
		if (t >= 3000) { unlink(P_HOLD); return fail("UMSD does not yield the TCAM"); }
		usleep(20000);
	}
	return 0;
}
static int do_release(void)
{
	char b[16];
	if (access(P_HOLD, 0)) return 0;
	if (access(P_HELD, 0)) { unlink(P_HOLD); return 0; }
	for (int p = 1; p <= 10; p++) if (st.mask >> p & 1) TRY(port_mode(p, 0));
	snprintf(b, sizeof b, "%d\n", st.hi);
	TRY(put_file(P_REL, b));
	unlink(P_HOLD);
	memset(&st, 0, sizeof st);
	if (wait_gone(P_HELD, 8000)) return fail("UMSD did not restore the TCAM");
	return 0;
}
static int do_commit(int mask)
{
	int base = st.n ? (1 - st.bank) * ASIC_TCAM_BANK : 0, old = st.bank * ASIC_TCAM_BANK, n_old = st.n, m_old = st.mask;
	image got;
	if (mask & ~PORTS) return fail("tcam commit: ports outside 1..10");
	/* no port is in TCAM mode yet; release has UMSD load all 256 entries again */
	if ((n_staged || mask) && st.hi < 256) {
		st.hi = 256;
		TRY(save());
		TRY(op(OP_FLUSH_ALL, 0, 0));
	}
	st.mask |= mask;
	TRY(save());
	for (int i = 0; i < n_staged; i++) {
		TRY(load_entry(base + i, &staged[i]));
		TRY(read_entry(base + i, &got));
		if (memcmp(got.pg0, staged[i].pg0, sizeof got.pg0) || memcmp(got.pg1, staged[i].pg1, sizeof got.pg1) || memcmp(got.pg2, staged[i].pg2, 7 * sizeof(u16))) {
			for (int k = 0; k <= i; k++) op(OP_FLUSH, 0, base + k);
			return fail("TCAM entry read back differs");
		}
	}
	for (int p = 1; p <= 10; p++) if (mask >> p & 1) TRY(port_mode(p, 1));
	for (int p = 1; p <= 10; p++) if ((m_old & ~mask) >> p & 1) TRY(port_mode(p, 0));
	if (base != old || !n_staged) for (int i = 0; i < n_old; i++) TRY(op(OP_FLUSH, 0, old + i));
	st.mask = mask; st.n = n_staged; st.bank = base / ASIC_TCAM_BANK;
	n_staged = 0;
	return save();
}

int asic_tcam_cmd(int argc, char **argv, char *msg, int n)
{
	const char *c = argc > 0 ? argv[0] : "";
	int v[13];
	E = msg; EN = n; msg[0] = 0;
	load();
	if (!strcmp(c, "status") && argc == 1) { snprintf(msg, (size_t)n, "%d %d %d", held(), st.n, st.mask); return 0; }
	if (!strcmp(c, "hold") && argc == 1) { TRY(do_hold()); snprintf(msg, (size_t)n, "0"); return 0; }
	if (!strcmp(c, "release") && argc == 1) { TRY(do_release()); snprintf(msg, (size_t)n, "0"); return 0; }
	if (!strcmp(c, "begin") && argc == 1) { n_staged = 0; snprintf(msg, (size_t)n, "0"); return 0; }
	if (!strcmp(c, "entry") && argc == 14) {
		static const int MAX[13] = { ASIC_TCAM_BANK - 1, PORTS, 7, 4094, 128, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535 };
		for (int i = 0; i < 13; i++) TRY(num(argv[1 + i], MAX[i], &v[i]));
		if (v[0] != n_staged) return fail("tcam entry: out of sequence");
		TRY(build(&staged[n_staged], v[1], v[2], v[3], v[4], &v[5]));
		n_staged++;
		snprintf(msg, (size_t)n, "%d", n_staged);
		return 0;
	}
	if (!held()) return fail("TCAM not held");
	if (!strcmp(c, "read") && argc == 2) {
		image m; int k;
		TRY(num(argv[1], 255, &v[0]));
		TRY(read_entry(v[0], &m));
		k = snprintf(msg, (size_t)n, "%d", v[0]);
		for (int i = 0; i < 60 && k < n - 6; i++) k += snprintf(msg + k, (size_t)(n - k), " %04x", i < 26 ? m.pg0[i] : i < 52 ? m.pg1[i - 26] : m.pg2[i - 52]);
		return 0;
	}
	if (!strcmp(c, "commit") && argc == 2) {
		int cnt = n_staged;
		TRY(num(argv[1], PORTS, &v[0]));
		TRY(do_commit(v[0]));
		snprintf(msg, (size_t)n, "%d", cnt);
		return 0;
	}
	return fail("usage: tcam status|hold|release|begin|entry ...|commit ports|read index");
}
