/* 88E6193X MDIO table (asic_hw) and the channel entry xgsasic_cmd. Primitives match asic.c:
 * same SDK semaphores (/mvmdio-uio-vtu, /mvmdio-uio-atu), busy bits and port register
 * allowlist. Registers go through libsbsp xgs_mdio (smi.c). Runs in npucmdd: the worker thread
 * and the STP channel's cut; bounded waits only. */
typedef unsigned short u16;
typedef unsigned long size_t;
struct timespec { long tv_sec, tv_nsec; };
extern int snprintf(char *, size_t, const char *, ...);
extern void *sem_open(const char *, int, ...);
extern int sem_timedwait(void *, const struct timespec *);
extern int sem_post(void *);
extern int clock_gettime(int, struct timespec *), usleep(unsigned int);
int smi_open(char *why, int n), smi_read(int dev, int reg, u16 *v), smi_write(int dev, int reg, u16 v);
#include "asic_cmd.h"

static void *vtu_sem, *atu_sem;
static int sem_lock(void *sem) { struct timespec t; if (clock_gettime(0, &t)) return -1; t.tv_sec += 2; return sem_timedwait(sem, &t); }
#define FAIL(...) do { snprintf(err, 160, __VA_ARGS__); return -1; } while (0)

/* STP cuts preempt plan writes. A cut only clears port register 6/11 bits and flushes the
 * port's ATU entries, so of all plan operations only port register writes do not commute
 * with it: they alone run under io_busy, admitted and masked by the plan in that section.
 * Everything else keeps only its SDK semaphore. Lock order: io_busy before atu_sem (cut
 * flush) before the bus; nothing waits for io_busy or a cut while holding an SDK semaphore. */
static unsigned io_busy, cut_pending, cut_generation;
static unsigned map_cut_at[11][11], learn_cut_at[11];   /* generation of the last cut, under io_busy */
static int CUT;   /* CUT_HW.ud: the cut thread's own accesses never give way */
static int pending(void) { return __atomic_load_n(&cut_pending, __ATOMIC_ACQUIRE); }
/* The bus semaphore does not hand over to a waiter, so a worker issuing back-to-back accesses
 * kept the woken cut off the bus for 19 ms; worker accesses start only while no cut is pending. */
void asic_cut_yield(void) { while (pending()) usleep(100); }
static int rd(int dev, int reg, u16 *v) { asic_cut_yield(); return smi_read(dev, reg, v); }
static int wr(int dev, int reg, u16 v) { asic_cut_yield(); return smi_write(dev, reg, v); }

static int h_read(void *ud, int p, int r, int *v, char *err)
{
	u16 n;
	if (p < 0 || p > 31 || r < 0 || r > 31) FAIL("argument out of range");
	if (ud != &CUT) asic_cut_yield();
	if (smi_read(p, r, &n)) FAIL("MDIO read failed");
	*v = n; return 0;
}
/* Cut path and gated plan writes: priority already settled by io_enter. No read-back: the
 * allowlisted port registers are plain R/W and smi_write fails unless the switch command
 * completes. */
static int port_write(void *ud, int p, int r, int v, char *err)
{
	if (smi_write(p, r, (u16)v)) FAIL("MDIO write failed");
	return 0;
}
static int h_write(void *ud, int p, int r, int v, char *err)
{
	if (p < 0 || p > 10 || v < 0 || v > 65535) FAIL("argument out of range");
	if (r != 4 && r != 5 && r != 6 && r != 7 && r != 8 && r != 11 && r != 13) FAIL("register is outside the port configuration allowlist");
	return port_write(ud, p, r, v, err);
}

/* The first two re-polls do not sleep: a VTU operation usually ends within a few MDIO
 * accesses (UMSD polls without sleeping; Linux mv88e6xxx sleeps only after two retries). */
static int vtu_idle(void)
{
	for (int i = 0; i < 1000; i++) { u16 n; if (rd(27, 5, &n)) return -1; if (!(n & 0x8000)) return 0; if (i >= 2) usleep(1000); }
	return -2;
}
static int next(int stu, int key, asic_vtu *o, char *err)
{
	u16 vid = 0, fid = 0, sid = 0, d1 = 0, d2 = 0; int r;
	if (key < 0) key = stu ? 63 : 4095;   /* key -1 wraps to the start (never passed by the tools) */
	if (sem_lock(vtu_sem)) FAIL("VTU semaphore timeout");
	r = vtu_idle();
	if (!r) r = wr(27, stu ? 3 : 6, (u16)key);
	if (!r) r = wr(27, 5, stu ? 0xe000 : 0xc000);
	if (!r) r = vtu_idle();
	if (!r) r = rd(27, 6, &vid);
	if (!r) r = rd(27, 2, &fid);
	if (!r) r = rd(27, 3, &sid);
	if (!r) r = rd(27, 7, &d1);
	if (!r) r = rd(27, 8, &d2);
	sem_post(vtu_sem);
	if (r) FAIL("VTU read failed (%d)", r);
	o->vid = vid & 4095; o->valid = !!(vid & 4096); o->fid = fid & 4095; o->sid = sid & 63;
	o->data1 = d1; o->data2 = d2; o->vid_word = vid; o->fid_word = fid; o->sid_word = sid;
	return 0;
}
static int h_vnext(void *ud, int key, asic_vtu *o, char *err) { return next(0, key, o, err); }
static int h_snext(void *ud, int key, asic_vtu *o, char *err) { return next(1, key, o, err); }
static int load(int stu, int key, int valid, int d1, int d2, int fid, int sid, int fw, int sw, char *err)
{
	int r;
	if ((fw & 4095) != fid || (sw & 63) != sid) FAIL("raw VTU controls disagree with FID/SID");
	if (!stu && key == 0) FAIL("VID 0 is reserved");
	if (sem_lock(vtu_sem)) FAIL("VTU semaphore timeout");
	r = vtu_idle();
	if (!r) r = wr(27, 6, (u16)((stu ? 0 : key) | (valid ? 4096 : 0)));
	if (!r) r = wr(27, 7, (u16)d1);
	if (!r) r = wr(27, 8, (u16)d2);
	if (!r && !stu) r = wr(27, 2, (u16)fw);
	if (!r) r = wr(27, 3, (u16)(stu ? key : sw));
	if (!r) r = wr(27, 5, stu ? 0xd000 : 0xb000);
	if (!r) r = vtu_idle();
	sem_post(vtu_sem);
	if (r) FAIL("VTU write failed (%d)", r);
	return 0;
}
static int h_vload(void *ud, int k, int valid, int d1, int d2, int fid, int sid, int fw, int sw, char *err) { return load(0, k, valid, d1, d2, fid, sid, fw, sw, err); }
static int h_sload(void *ud, int k, int valid, int d1, int d2, char *err) { return load(1, k, valid, d1, d2, 0, k, 0, k, err); }

/* The cut (port flush) and the worker share the ATU. A worker sequence gives way to a pending
 * cut at any register boundary and starts over: every holder polls Busy before its own
 * command, so an abandoned command finishes on the chip first; each sequence is idempotent. */
#define YIELD -4
static int ard(void *ud, int reg, u16 *v) { if (ud != &CUT && pending()) return YIELD; return smi_read(27, reg, v); }
static int awr(void *ud, int reg, u16 v) { if (ud != &CUT && pending()) return YIELD; return smi_write(27, reg, v); }
static int atu_lock(void *ud) { if (ud != &CUT) asic_cut_yield(); return sem_lock(atu_sem); }
/* Polled every 100 us: Linux mv88e6xxx bounds an ATU operation at 16 x 1..2 ms; a flush of a
 * cut port commonly outlasts two polls and a GetNext outlasts one. */
static int atu_idle(void *ud)
{
	for (int i = 0; i < 1000; i++) { u16 n; int r = ard(ud, 11, &n); if (r) return r; if (!(n & 0x8000)) return 0; usleep(100); }
	return -2;
}
static int h_fd(void *ud, int fid, char *err)
{
	int r;
	if (fid < 1 || fid > 4094) FAIL("FID 0 is outside the managed VLAN range");
	do {
		if (atu_lock(ud)) FAIL("ATU semaphore timeout");
		r = atu_idle(ud);
		if (!r) r = awr(ud, 1, (u16)fid);
		if (!r) r = awr(ud, 12, 0);
		if (!r) r = awr(ud, 11, 0xe000);
		if (!r) r = atu_idle(ud);
		sem_post(atu_sem);
	} while (r == YIELD);
	if (r) FAIL("ATU scoped flush failed (%d)", r);
	return 0;
}
static int h_fp(void *ud, int port, int fid, char *err)
{
	int r;
	/* port 0 also holds the dynamic FDB pins of every VLAN: never flushed across all FIDs */
	if (port < 0 || port > 10 || (!port && !fid)) FAIL("port must be 1..10, or 0 with a FID");
	do {
		if (atu_lock(ud)) FAIL("ATU semaphore timeout");
		r = atu_idle(ud);
		if (!r) r = awr(ud, 1, (u16)fid);
		if (!r) r = awr(ud, 12, (u16)(0xf | ((port | (0x1f << 5)) << 4)));
		if (!r) r = awr(ud, 11, fid ? 0xe000 : 0xa000);
		if (!r) r = atu_idle(ud);
		sem_post(atu_sem);
	} while (r == YIELD);
	if (r) FAIL("ATU port flush failed (%d)", r);
	return 0;
}
static int h_atu_next(void *ud, int fid, const int key[3], int *state, int *ports, int *trunk, int mac[3], char *err)
{
	u16 m[3], data = 0; int r;
	do {
		m[0] = (u16)key[0]; m[1] = (u16)key[1]; m[2] = (u16)key[2];
		if (atu_lock(ud)) FAIL("ATU semaphore timeout");
		r = atu_idle(ud);
		if (!r) r = awr(ud, 1, (u16)fid);
		for (int i = 0; !r && i < 3; i++) r = awr(ud, 13 + i, m[i]);
		if (!r) r = awr(ud, 11, 0xc000);
		if (!r) r = atu_idle(ud);
		if (!r) r = ard(ud, 12, &data);
		for (int i = 0; !r && i < 3; i++) r = ard(ud, 13 + i, &m[i]);
		sem_post(atu_sem);
	} while (r == YIELD);
	if (r) FAIL("ATU read failed (%d)", r);
	*state = data & 15; *ports = (data >> 4) & 2047; *trunk = !!(data & 0x8000);
	mac[0] = m[0]; mac[1] = m[1]; mac[2] = m[2];
	return 0;
}
static int h_atu_load(void *ud, int fid, const int mac[3], int vec, int state, char *err)
{
	int r;
	if (fid < 1 || fid > 4094) FAIL("FID must be 1..4094");
	if (vec < 0 || vec > 2047) FAIL("argument 5 out of range");
	if (mac[0] & 0x0100) { if (state != 0 && state != 7) FAIL("multicast MAC: only purge (0) or MC_STATIC (7) is allowed"); }
	else if (state != 0 && state != 0xe && (state < 1 || state > 7)) FAIL("unicast MAC: only purge (0), dynamic (1..7) or static unicast (14) is allowed");
	do {
		if (atu_lock(ud)) FAIL("ATU semaphore timeout");
		r = atu_idle(ud);
		if (!r) r = awr(ud, 12, (u16)((vec << 4) | state));
		for (int i = 0; !r && i < 3; i++) r = awr(ud, 13 + i, (u16)mac[i]);
		if (!r) r = awr(ud, 1, (u16)fid);
		if (!r) r = awr(ud, 11, 0xb000);
		if (!r) r = atu_idle(ud);
		sem_post(atu_sem);
	} while (r == YIELD);
	if (r) FAIL("ATU load failed (%d)", r);
	return 0;
}
static int h_age(void *ud, int set, int units, int *out, char *err)
{
	u16 v = 0; int r;
	if (set && (units < 0 || units > 255)) FAIL("argument 1 out of range");
	do {
		if (atu_lock(ud)) FAIL("ATU semaphore timeout");
		r = ard(ud, 10, &v);
		if (!r && set) {
			r = awr(ud, 10, (u16)((v & ~0x0ff0) | (units << 4)));
			if (!r) r = ard(ud, 10, &v);
			if (!r && ((v >> 4) & 0xff) != units) r = -3;
		}
		sem_post(atu_sem);
	} while (r == YIELD);
	if (r) FAIL("ATU age access failed (%d)", r);
	*out = (v >> 4) & 0xff; return 0;
}

int h2_stats(void *, int, int, long long *, char *);
int h2_pirl_read(void *, int, int, int, int *, char *);
int h2_pirl_write(void *, int, int, int, int, char *);
int h2_pirl_init(void *, int, int, char *);
int h2_policy_read(void *, int, int, int *, char *);
int h2_policy_write(void *, int, int, int, char *);
int h2_egress_monitor(void *, int, int, int *, char *);
int h2_lag_read(void *, int, int, int *, char *);
int h2_lag_ctl1(void *, int, int, int, int, int *, char *);
int h2_lag_mask(void *, int, int, int, int, int *, char *);
int h2_lag_map(void *, int, int, int, int *, char *);
int h2_qos_field(void *, int, int, int, int, int, int *, char *);
int h2_qos_ieee(void *, int, int, int, int, int, int, int *, char *);
int h2_qos_qctrl(void *, int, int, int, int, int, int *, char *);
int h2_qos_ippmt(void *, int, int, int, int, int, int *, char *);
void asic_hw2_open(void);
static void io_enter(int priority)
{
	if (priority) __atomic_store_n(&cut_pending, 1, __ATOMIC_RELEASE);
	for (;;) {
		if (!priority) asic_cut_yield();
		if (!__atomic_exchange_n(&io_busy, 1, __ATOMIC_ACQUIRE)) return;
		usleep(100);
	}
}
static void io_leave(void) { __atomic_store_n(&io_busy, 0, __ATOMIC_RELEASE); }
static unsigned cut_epoch(void *ud) { return __atomic_load_n(&cut_generation, __ATOMIC_ACQUIRE); }
static int cut_mask(void *ud, unsigned since, int port, int reg)
{
	int m = 0;
	if (reg == 11) return (int)(learn_cut_at[port] - since) > 0 ? 0x7ff : 0;
	for (int b = 1; b <= 10; b++) if ((int)(map_cut_at[port][b] - since) > 0) m |= 1 << b;
	return m;
}
static int gated_h_write(void *u, int p, int r, int v, char *err)
{
	io_enter(0);
	int rc = asic_plan_admit(p, r, &v, err) ? -1 : h_write(u, p, r, v, err);
	io_leave();
	return rc;
}
static const asic_hw HW = { h_read, gated_h_write, h_vnext, h_snext, h_vload, h_sload, h_fd, h_fp, 0,
	h2_stats, h_atu_next, h_atu_load, h_age, h2_pirl_read, h2_pirl_write, h2_pirl_init, h2_policy_read, h2_policy_write, h2_egress_monitor,
	h2_lag_read, h2_lag_ctl1, h2_lag_mask, h2_lag_map, h2_qos_field, h2_qos_ieee, h2_qos_qctrl, h2_qos_ippmt, cut_epoch, cut_mask };

static const asic_hw CUT_HW = { .read = h_read, .write = port_write, .atu_flush_port = h_fp, .ud = &CUT };

static int ml2_initialized;
extern int asic_hw2_ready(void);
static int hw_open(char *why, int n)
{
	if (ml2_initialized) return 0; /* initialized before the worker is created */
	if (smi_open(why, n)) return -1;
	if (!vtu_sem) { vtu_sem = sem_open("/mvmdio-uio-vtu", 0); if (vtu_sem == (void *)-1) { vtu_sem = 0; snprintf(why, (size_t)n, "SDK VTU semaphore unavailable"); return -1; } }
	if (!atu_sem) { atu_sem = sem_open("/mvmdio-uio-atu", 0); if (atu_sem == (void *)-1) { atu_sem = 0; snprintf(why, (size_t)n, "SDK ATU semaphore unavailable"); return -1; } }
	asic_hw2_open();   /* missing stats/PIRL/table/LAG semaphores fail only the commands that need them */
	return 0;
}
/* Agent entry: one answer line in out, returns its length including '\n'. */
int xgsasic_cmd(int argc, char **argv, char *out, int n)
{
	char why[96];
	if (argc >= 1 && hw_open(why, sizeof why)) return snprintf(out, (size_t)n, "ERR -8 %s\n", why);
	return asic_cmd(&HW, argc, argv, out, n);
}
/* One STP_CUT/STP_BATCH: the whole batch holds priority, so no plan write lands between
 * its ports. changed[i] = registers withdrawn for pair i; stops at the first failure. */
int xgsasic_stp_cut_batch(unsigned n, const unsigned *port, const unsigned *peers, int *changed)
{
	char why[160];
	int rc;
	if (hw_open(why, sizeof why)) return -1;
	for (unsigned i = 0; i < n; i++) if (!asic_stp_cut_valid(port[i], peers[i])) return -1;
	io_enter(1);
	unsigned gen = __atomic_add_fetch(&cut_generation, 1, __ATOMIC_RELEASE);
	/* recorded before the writes: a restore must not reopen a partially cut port either */
	for (unsigned i = 0; i < n; i++) {
		learn_cut_at[port[i]] = gen;
		for (unsigned q = 1; q <= 10; q++) if (peers[i] & (1u << q)) map_cut_at[port[i]][q] = map_cut_at[q][port[i]] = gen;
	}
	rc = asic_stp_cut_batch(&CUT_HW, n, port, peers, changed, why);
	__atomic_store_n(&cut_pending, 0, __ATOMIC_RELEASE);
	io_leave();
	return rc;
}

/* Fixed read-only ML2 operations; arguments from Ethernet never become commands. */
int xgsasic_ml2_init(void) {
 char why[160];if(hw_open(why,sizeof why) || !asic_hw2_ready())return -1;
 ml2_initialized=1;return 0;
}
int xgsasic_ml2_info(unsigned kind, unsigned value, char *out, int n)
{
	char why[160], number[16]; char *args[2]; int argc=1;
	if (n<2 || hw_open(why,sizeof why)) return -1;
	if (kind==6) args[0]="ports";
	else if ((kind==7 && value>=1 && value<=10) || (kind==8 && value>=1 && value<=4094)) {
		args[0]=kind==7?"mib":"atu";snprintf(number,sizeof number,"%u",value);args[1]=number;argc=2;
	} else return -1;
	return asic_tool(&HW,"info",argc,args,0,out,n,why,sizeof why);
}
