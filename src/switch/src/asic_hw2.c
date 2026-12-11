/* MDIO primitives of the info/lag/qos tools, mirroring asic.c, lag.c and qos.c
 * (same SDK semaphores, busy waits, allowlists and read-back). Used by asic_hw.c, which owns
 * the ATU and the cut priority: none of these semaphores is taken by a cut, so every access
 * here simply waits out a pending cut. */
typedef unsigned short u16;
typedef unsigned long size_t;
struct timespec { long tv_sec, tv_nsec; };
extern int snprintf(char *, size_t, const char *, ...);
extern void *sem_open(const char *, int, ...);
extern int sem_timedwait(void *, const struct timespec *);
extern int sem_post(void *);
extern int clock_gettime(int, struct timespec *), usleep(unsigned int);
int smi_read(int dev, int reg, u16 *v), smi_write(int dev, int reg, u16 v);
void asic_cut_yield(void);

static void *stats_sem, *pirl_sem, *lag_sem, *tbl_sem;
static int rd(int dev, int reg, u16 *v) { asic_cut_yield(); return smi_read(dev, reg, v); }
static int wr(int dev, int reg, u16 v) { asic_cut_yield(); return smi_write(dev, reg, v); }
static int sem_lock(void *sem) { struct timespec t; if (clock_gettime(0, &t)) return -1; t.tv_sec += 2; return sem_timedwait(sem, &t); }
static int wait_g(int dev, int reg, unsigned us) { for (int i = 0; i < 1000; i++) { u16 n; if (rd(dev, reg, &n)) return -1; if (!(n & 0x8000)) return 0; usleep(us); } return -2; }
#define FAIL(...) do { snprintf(err, 160, __VA_ARGS__); return -1; } while (0)
#define O_CREAT 0100
void asic_hw2_open(void)
{
	if (!stats_sem) { stats_sem = sem_open("/mvmdio-uio-stats", 0); if (stats_sem == (void *)-1) stats_sem = 0; }
	if (!pirl_sem) { pirl_sem = sem_open("/mvmdio-uio-pirl", 0); if (pirl_sem == (void *)-1) pirl_sem = 0; }
	if (!lag_sem) { lag_sem = sem_open("/xgs-lag", O_CREAT, 0600, 1); if (lag_sem == (void *)-1) lag_sem = 0; }
	if (!tbl_sem) { tbl_sem = sem_open("/mvmdio-uio-tbl", 0); if (tbl_sem == (void *)-1) tbl_sem = 0; }
}
/* ML2 starts its threads only after all shared handles are immutable. */
int asic_hw2_ready(void) { return stats_sem && pirl_sem && lag_sem && tbl_sem; }

int h2_stats(void *ud, int port, int counter, long long *out, char *err)
{
	u16 hi = 0, lo = 0; int r;
	if (port < 1 || port > 10) FAIL("stats port must be 1..10");
	if (!stats_sem) FAIL("SDK stats semaphore unavailable");
	if (sem_lock(stats_sem)) FAIL("stats semaphore timeout");
	r = wait_g(27, 0x1d, 100);
	if (!r) r = wr(27, 0x1d, (u16)(0x8000 | (4 << 12) | ((port + 1) << 5) | (counter & 0x1f) | ((counter & 0x20) ? 0x400 : 0)));
	if (!r) r = wait_g(27, 0x1d, 100);
	if (!r) r = rd(27, 0x1e, &hi);
	if (!r) r = rd(27, 0x1f, &lo);
	sem_post(stats_sem);
	if (r) FAIL("stats read failed (%d)", r);
	*out = ((long long)hi << 16) | lo; return 0;
}
static int pirl_rd(int port, int res, int reg, u16 *v)
{
	int r = wait_g(28, 9, 100);
	if (!r) r = wr(28, 9, (u16)(0x8000 | (port << 8) | (res << 5) | reg));
	if (!r) r = wait_g(28, 9, 100);
	if (!r) r = rd(28, 10, v);
	return r;
}
#define PIRL_ARGS(need_reg) do { if (port < 1 || port > 10) FAIL("PIRL port must be 1..10"); if (res < 0 || res > 7 || (need_reg && (reg < 0 || reg > 8))) FAIL("argument out of range"); if (!pirl_sem) FAIL("SDK PIRL semaphore unavailable"); } while (0)
int h2_pirl_read(void *ud, int port, int res, int reg, int *v, char *err)
{
	PIRL_ARGS(1);
	u16 x = 0;
	if (sem_lock(pirl_sem)) FAIL("PIRL semaphore timeout");
	int r = pirl_rd(port, res, reg, &x);
	sem_post(pirl_sem);
	if (r) FAIL("PIRL read failed (%d)", r);
	*v = x; return 0;
}
int h2_pirl_write(void *ud, int port, int res, int reg, int value, char *err)
{
	PIRL_ARGS(1);
	u16 back = 0;
	if (sem_lock(pirl_sem)) FAIL("PIRL semaphore timeout");
	int r = wait_g(28, 9, 100);
	if (!r) r = wr(28, 10, (u16)value);
	if (!r) r = wr(28, 9, (u16)(0x8000 | (3 << 13) | (port << 8) | (res << 5) | reg));
	if (!r) r = wait_g(28, 9, 100);
	if (!r) r = pirl_rd(port, res, reg, &back);
	sem_post(pirl_sem);
	if (r) FAIL("PIRL write failed (%d)", r);
	if (back != value) FAIL("PIRL readback mismatch (%d != %d)", back, value);
	return 0;
}
int h2_pirl_init(void *ud, int port, int res, char *err)
{
	int reg = 0;
	PIRL_ARGS(0);
	(void)reg;
	if (sem_lock(pirl_sem)) FAIL("PIRL semaphore timeout");
	int r = wait_g(28, 9, 100);
	if (!r) r = wr(28, 9, (u16)(0x8000 | (2 << 13) | (port << 8) | (res << 5)));
	if (!r) r = wait_g(28, 9, 100);
	sem_post(pirl_sem);
	if (r) FAIL("PIRL init failed (%d)", r);
	return 0;
}
static int policy_ptr_ok(int ptr) { return ptr == 0x30 || ptr == 0x20 || ptr == 0x21 || ptr == 0x24 || ptr == 0x25; }
int h2_policy_read(void *ud, int port, int ptr, int *v, char *err)
{
	u16 x;
	if (port < 0 || port > 10) FAIL("argument 1 out of range");
	if (!policy_ptr_ok(ptr)) FAIL("policy pointer not allowed");
	if (wr(port, 0x0e, (u16)(ptr << 8)) || rd(port, 0x0e, &x)) FAIL("policy read failed");
	*v = x & 0xff; return 0;
}
int h2_policy_write(void *ud, int port, int ptr, int data, char *err)
{
	u16 x;
	if (port < 0 || port > 10 || data < 0 || data > 255) FAIL("argument out of range");
	if (!policy_ptr_ok(ptr)) FAIL("policy pointer not allowed");
	if (wr(port, 0x0e, (u16)(0x8000 | (ptr << 8) | data))) FAIL("policy write failed");
	if (wr(port, 0x0e, (u16)(ptr << 8)) || rd(port, 0x0e, &x)) FAIL("policy readback failed");
	if ((x & 0xff) != data) FAIL("policy readback mismatch");
	return 0;
}
int h2_egress_monitor(void *ud, int set, int port, int *out, char *err)
{
	u16 v;
	if (rd(28, 5, &v)) FAIL("egress monitor read failed");
	if (set) {
		if (port < 0 || port > 31) FAIL("argument 1 out of range");
		u16 n = (u16)((v & ~0x1f) | port);
		if (wr(28, 5, n) || rd(28, 5, &v) || v != n) FAIL("egress monitor readback mismatch");
	}
	*out = v & 0x1f; return 0;
}
int h2_lag_read(void *ud, int dev, int reg, int *v, char *err) { u16 n; if (dev < 0 || dev > 31 || reg < 0 || reg > 31) FAIL("argument out of range"); if (rd(dev, reg, &n)) FAIL("MDIO read failed"); *v = n; return 0; }
int h2_lag_ctl1(void *ud, int port, int set, int trunk, int id, int *raw, char *err)
{
	u16 v, back;
	if (port < 1 || port > 10) FAIL("trunk port must be 1..10");
	if (rd(port, 5, &v)) FAIL("port control 1 read failed");
	if (set) {
		u16 n = (u16)((v & ~0x4f00) | (trunk ? (0x4000 | (id << 8)) : 0));
		if (n != v) {
			if (wr(port, 5, n) || rd(port, 5, &back)) FAIL("port control 1 write failed");
			if (back != n) FAIL("port control 1 readback mismatch (%d != %d)", back, n);
			v = back;
		}
	}
	*raw = v; return 0;
}
static int table_rd(int reg, u16 ptr, u16 *v) { int r = wr(28, reg, ptr); if (!r) r = rd(28, reg, v); return r; }
int h2_lag_mask(void *ud, int n, int set, int hash, int m, int *raw, char *err)
{
	u16 v = 0; int r;
	if (n < 0 || n > 7) FAIL("argument 1 out of range");
	if (!lag_sem) FAIL("LAG semaphore unavailable");
	if (sem_lock(lag_sem)) FAIL("LAG semaphore timeout");
	if (set) {
		r = wr(28, 7, (u16)(0x8000 | (n << 12) | (hash ? 0x800 : 0) | m));
		if (!r) r = table_rd(7, (u16)(n << 12), &v);
		sem_post(lag_sem);
		if (r) FAIL("trunk mask write failed (%d)", r);
		if ((v & 0x7ff) != m) FAIL("trunk mask %d readback mismatch (%d != %d)", n, v & 0x7ff, m);
	} else { r = table_rd(7, (u16)(n << 12), &v); sem_post(lag_sem); if (r) FAIL("trunk mask read failed (%d)", r); }
	*raw = v & 0x0fff; return 0;
}
int h2_lag_map(void *ud, int id, int set, int m, int *raw, char *err)
{
	u16 v = 0; int r;
	if (id < 0 || id > 15) FAIL("argument 1 out of range");
	if (!lag_sem) FAIL("LAG semaphore unavailable");
	if (sem_lock(lag_sem)) FAIL("LAG semaphore timeout");
	if (set) {
		r = wr(28, 8, (u16)(0x8000 | (id << 11) | m));
		if (!r) r = table_rd(8, (u16)(id << 11), &v);
		sem_post(lag_sem);
		if (r) FAIL("trunk mapping write failed (%d)", r);
		if ((v & 0x7ff) != m) FAIL("trunk mapping %d readback mismatch (%d != %d)", id, v & 0x7ff, m);
	} else { r = table_rd(8, (u16)(id << 11), &v); sem_post(lag_sem); if (r) FAIL("trunk mapping read failed (%d)", r); }
	*raw = v & 0x7ff; return 0;
}
static int field_mask(int reg) { switch (reg) { case 4: return 0x70; case 7: return 0xe000; case 8: return 0x7; case 9: return 0x7f; case 10: return 0xffff; } return 0; }
int h2_qos_field(void *ud, int port, int reg, int mask, int set, int value, int *out, char *err)
{
	u16 v, back;
	int allow = field_mask(reg);
	if (port < 0 || port > 10) FAIL("argument 1 out of range");
	if (!allow || (mask & ~allow)) FAIL("register %d mask 0x%x outside the QoS allowlist", reg, mask);
	if (rd(port, reg, &v)) FAIL("MDIO read failed");
	if (set) {
		if (port < 1) FAIL("QoS writes are limited to ports 1..10");
		if (value & ~mask) FAIL("value outside mask");
		u16 n = (u16)((v & ~mask) | value);
		if (n != v) {
			if (wr(port, reg, n) || rd(port, reg, &back)) FAIL("MDIO write failed");
			if ((back & mask) != value) FAIL("port %d register %d readback mismatch (0x%x != 0x%x)", port, reg, back & mask, value);
			v = back;
		}
	}
	*out = v & mask; return 0;
}
static int wait_idle(int port, int reg) { for (int i = 0; i < 1000; i++) { u16 n; if (rd(port, reg, &n)) return -1; if (!(n & 0x8000)) return 0; usleep(10); } return -2; }
static int tbl_read(int port, int reg, u16 ptrword, u16 dm, u16 *v) { int r = wait_idle(port, reg); if (!r) r = wr(port, reg, ptrword); if (!r) r = rd(port, reg, v); if (!r) *v &= dm; return r; }
static int tbl_write(int port, int reg, u16 ptrword, u16 data) { int r = wait_idle(port, reg); if (!r) r = wr(port, reg, (u16)(0x8000 | ptrword | data)); if (!r) r = wait_idle(port, reg); return r; }
static int table_op(int port, int reg, u16 ptrword, u16 dm, int can_write, int set, int mask, int value, int *out, char *err)
{
	u16 v = 0; int r;
	if (port < 0 || port > 10) FAIL("argument 1 out of range");
	if (!tbl_sem) FAIL("SDK table semaphore unavailable");
	if (sem_lock(tbl_sem)) FAIL("table semaphore timeout");
	r = tbl_read(port, reg, ptrword, dm, &v);
	if (!r && set) {
		if (!can_write) { sem_post(tbl_sem); FAIL("table entry is read-only"); }
		if (port < 1) { sem_post(tbl_sem); FAIL("QoS writes are limited to ports 1..10"); }
		if (value & ~mask) { sem_post(tbl_sem); FAIL("value outside mask"); }
		u16 n = (u16)((v & ~mask) | value);
		if (n != v) {
			r = tbl_write(port, reg, ptrword, n);
			if (!r) r = tbl_read(port, reg, ptrword, dm, &v);
			if (!r && v != n) { sem_post(tbl_sem); FAIL("port %d table 0x%x entry 0x%x readback mismatch (0x%x != 0x%x)", port, reg, ptrword, v, n); }
		}
	}
	sem_post(tbl_sem);
	if (r) FAIL("table access failed (%d)", r);
	*out = v; return 0;
}
int h2_qos_ieee(void *ud, int port, int table, int ptr, int set, int mask, int value, int *out, char *err)
{ return table_op(port, 0x18, (u16)((table << 12) | (ptr << 9)), 0x1ff, table == 0 || table == 4, set, mask, value, out, err); }
int h2_qos_ippmt(void *ud, int port, int ptr, int set, int mask, int value, int *out, char *err)
{ return table_op(port, 0x17, (u16)(ptr << 9), 0x1ff, 1, set, mask, value, out, err); }
int h2_qos_qctrl(void *ud, int port, int ptr, int set, int mask, int value, int *out, char *err)
{
	if (set && (ptr != 0 || value > 7)) FAIL("only queue control pointer 0 (scheduling 0..7) is writable");
	return table_op(port, 0x1c, (u16)(ptr << 8), 0xff, ptr == 0, set, mask, value, out, err);
}
