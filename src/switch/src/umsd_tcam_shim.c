/* LD_PRELOAD for the vendor UMSD_NPU: lends the switch's ingress TCAM to npucmdd (asic_tcam.c).
 * UMSD's SMI commands on /dev/mvmdio-uio pass through; what it loads into TCAM device 0x1f is
 * recorded. While /tmp/umsd-tcam-hold exists UMSD's TCAM commands are answered from the record,
 * and afterwards the entries either side changed are replayed. The state changes only between UMSD
 * commands to other devices. UMSD holds the bus semaphore for one whole command and NetAgent breaks
 * that semaphore after 2 s, so the replay is spread over UMSD's later commands, STEP chip commands
 * each. /tmp/umsd-tcam-held exists while the TCAM is npucmdd's; /tmp/umsd-tcam-release carries the
 * index below which npucmdd wrote and stays until the replay ends. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define SW_ADDR 2                       /* the switch on its MDIO bus, multi-chip addressing */
#define TCAM 0x1f
#define SMI_BUSY 0x8000
#define SMI_C22 0x1000

typedef struct { int bus, phy, reg; unsigned short data; } mii;

static ssize_t (*real_read)(int, void *, size_t);
static ssize_t (*real_write)(int, const void *, size_t);
#define REAL_READ real_read
#define REAL_WRITE real_write
#define DIR "/tmp"
#define ENTRY(name) name
static int mdio_fd = -1, other_fd = -1;
static int is_mdio(int fd)
{
	char link[64], path[64];
	if (fd == mdio_fd) return 1;
	if (fd == other_fd) return 0;
	snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
	ssize_t k = readlink(link, path, sizeof path - 1);
	if (k > 0 && (path[k] = 0, !strcmp(path, "/dev/mvmdio-uio"))) { mdio_fd = fd; return 1; }
	other_fd = fd;
	return 0;
}

static char P_HOLD[80], P_HELD[80], P_REL[80];

typedef struct { unsigned short reg[3][27]; unsigned char loaded, valid; } entry;   /* per page: registers 1..0x1b at the load */
static entry table[256];
static unsigned short stage[32];        /* TCAM registers as UMSD last wrote or read them */
static int stage_known;
static unsigned char dirty[256];        /* the chip lacks the record's entry: UMSD's changes while held, npucmdd's writes */
static int held, fd_seen = -1;
static int giving;                      /* held and replaying: the chip's TCAM is this library's */
static int g_idx = -1, g_page, g_reg;   /* replay position: entry, page, next register */
static int g_stage;                     /* next staging register once no entry is owed */
#define STEP 8                          /* chip commands the replay adds to one UMSD command */
static int sw_bus = -1;                 /* learnt from UMSD's first TCAM command */
#define SW_BUS sw_bus
static unsigned short data1;            /* UMSD's SMI data register */
static int answered;                    /* the last command was answered here: 1 write, 2 read */
static unsigned short answer;

static unsigned io;                     /* commands the shim itself put on the bus */

static void chip_wait(void)
{
	mii m = { SW_BUS, SW_ADDR, 0, 0 };
	for (int i = 0; i < 1000; i++) if (REAL_READ(fd_seen, &m, sizeof m) < 0 || !(m.data & SMI_BUSY)) return;
}
static void chip_write(int dev, int reg, unsigned short v)
{
	mii m = { SW_BUS, SW_ADDR, 1, v };
	io++;
	REAL_WRITE(fd_seen, &m, sizeof m);
	m.reg = 0; m.data = (unsigned short)(SMI_BUSY | SMI_C22 | 1 << 10 | dev << 5 | reg);
	REAL_WRITE(fd_seen, &m, sizeof m);
	chip_wait();
}
static unsigned short chip_read(int dev, int reg)
{
	mii m = { SW_BUS, SW_ADDR, 0, (unsigned short)(SMI_BUSY | SMI_C22 | 2 << 10 | dev << 5 | reg) };
	io++;
	REAL_WRITE(fd_seen, &m, sizeof m);
	chip_wait();
	m.reg = 1; m.data = 0;
	REAL_READ(fd_seen, &m, sizeof m);
	return m.data;
}
static void tcam_idle(void) { for (int i = 0; i < 1000 && (chip_read(TCAM, 0) & 0x8000); i++) ; }
static void tcam_op(unsigned short v)
{
	tcam_idle();
	chip_write(TCAM, 0, v);
	tcam_idle();
}
static void learn_stage(void)
{
	if (stage_known) return;
	for (int r = 1; r <= 0x1b; r++) stage[r] = chip_read(TCAM, r);
	stage_known = 1;
}

/* UMSD's write to a TCAM register, applied to the record */
static void record(int reg, unsigned short v)
{
	g_stage = 1;
	if (reg != 0 || !(v & 0x8000)) { stage[reg] = v; return; }
	int op = v >> 12 & 7, page = v >> 10 & 3, idx = v & 0xff;
	stage[0] = v & 0x7fff;
	if (op == 1 || ((op == 2 || op == 3) && idx == g_idx)) g_idx = -1;
	if (op == 1) {
		for (int i = 0; i < 256; i++) table[i].valid = table[i].loaded = 0;
		if (held) memset(dirty, 1, sizeof dirty);
	} else if (op == 2) {
		table[idx].valid = table[idx].loaded = 0;
		if (held) dirty[idx] = 1;
	} else if (op == 3 && page < 3) {
		memcpy(table[idx].reg[page], stage + 1, sizeof table[idx].reg[page]);
		table[idx].loaded |= (unsigned char)(1 << page);
		table[idx].valid = 1;
		if (held) dirty[idx] = 1;
	} else if (op == 5 && page < 3 && held) {
		memset(stage + 2, 0, 26 * sizeof *stage);
		if (table[idx].loaded >> page & 1) memcpy(stage + 1, table[idx].reg[page], sizeof table[idx].reg[page]);
		else if (page == 0) stage[2] = 0x00ff;
	} else if (op == 4 && held) {
		int i = idx + 1;
		while (i < 256 && !table[i].valid) i++;
		memset(stage + 2, 0, 26 * sizeof *stage);
		if (i < 256 && (table[i].loaded & 1)) memcpy(stage + 1, table[i].reg[0], sizeof table[i].reg[0]);
		else { i = 0xff; stage[2] = 0x00ff; }
		stage[0] = (unsigned short)((v & 0x7f00) | i);
	} else if (!held)
		stage_known = 0;                 /* the chip overwrote the registers with an entry */
}

/* One chip command of the replay; 0 once the chip has the record's entries and staging registers. */
static int give_step(void)
{
	int i = 0;
	while (i < 256 && !dirty[i]) i++;
	if (i == 256) {
		if (g_stage > 0x1b) return 0;
		chip_write(TCAM, g_stage, stage[g_stage]);
		g_stage++;
		return 1;
	}
	const entry *e = &table[i];
	g_stage = 1;
	if (i != g_idx) {
		g_idx = i; g_reg = 1; g_page = 3;
		do g_page--; while (g_page >= 0 && !(e->loaded >> g_page & 1));
	}
	if (!e->valid) tcam_op((unsigned short)(0x8000 | 2 << 12 | i));
	else if (g_page >= 0) {
		if (g_reg <= 0x1b) {
			if (g_reg == 1) tcam_idle();
			chip_write(TCAM, g_reg, e->reg[g_page][g_reg - 1]);
			g_reg++;
			return 1;
		}
		tcam_op((unsigned short)(0x8000 | 3 << 12 | g_page << 10 | i));
		g_reg = 1;
		do g_page--; while (g_page >= 0 && !(e->loaded >> g_page & 1));
		if (g_page >= 0) return 1;
	}
	dirty[i] = 0;
	g_idx = -1;
	return 1;
}
static void give_start(void)
{
	char b[16] = ""; int below = 256;
	int fd = open(P_REL, O_RDONLY);
	if (fd >= 0) {
		ssize_t k = REAL_READ(fd, b, sizeof b - 1);
		close(fd);
		if (k > 0 && b[0] >= '0' && b[0] <= '9') {
			below = 0;
			for (int i = 0; i < k && b[i] >= '0' && b[i] <= '9' && below <= 256; i++) below = below * 10 + (b[i] - '0');
		}
		if (below > 256) below = 256;
	}
	for (int i = 0; i < below; i++) dirty[i] = 1;
	unlink(P_HELD);
	giving = 1; g_idx = -1; g_stage = 1;
}
/* between two UMSD commands to other devices */
static void turn(void)
{
	int want = !access(P_HOLD, F_OK);
	if (!held) {
		if (!want) return;
		learn_stage();
		int fd = open(P_HELD, O_WRONLY | O_CREAT, 0600);
		if (fd < 0) return;
		close(fd);
		held = 1;
	} else if (!giving) {
		if (!want) give_start();
	} else if (want) {
		/* the release file goes first: once the held file exists npucmdd may write the next one */
		unlink(P_REL);
		int fd = open(P_HELD, O_WRONLY | O_CREAT, 0600);
		if (fd < 0) return;
		close(fd);
		giving = 0; g_idx = -1;
	} else {
		for (unsigned start = io; io - start < STEP; ) {
			if (give_step()) continue;
			unlink(P_REL);
			held = giving = 0;
			break;
		}
	}
}

__attribute__((constructor)) static void shim_init(void)
{
	real_read = dlsym(RTLD_NEXT, "read");
	real_write = dlsym(RTLD_NEXT, "write");
	snprintf(P_HOLD, sizeof P_HOLD, "%s/umsd-tcam-hold", DIR);
	snprintf(P_HELD, sizeof P_HELD, "%s/umsd-tcam-held", DIR);
	snprintf(P_REL, sizeof P_REL, "%s/umsd-tcam-release", DIR);
	/* a hold taken from an earlier UMSD does not bind this one: it initialises the chip itself */
	unlink(P_HOLD); unlink(P_HELD); unlink(P_REL);
}

/* the shim's own commands used the SMI data register: put UMSD's value back */
static void put_data(int fd)
{
	mii d = { SW_BUS, SW_ADDR, 1, data1 };
	REAL_WRITE(fd, &d, sizeof d);
}

static int ours(int fd, const void *buf, size_t n)
{
	const mii *m = buf;
	if (n != sizeof(mii) || m->phy != SW_ADDR || (m->reg != 0 && m->reg != 1) || !is_mdio(fd)) return 0;
	if (sw_bus < 0 && m->reg == 0 && (m->data & (SMI_BUSY | SMI_C22)) == (SMI_BUSY | SMI_C22) && (m->data >> 5 & 31) == TCAM) sw_bus = m->bus;
	return sw_bus < 0 ? m->reg == 1 : m->bus == sw_bus;
}

ssize_t ENTRY(write)(int fd, const void *buf, size_t n)
{
	const mii *m = buf;
	if (!ours(fd, buf, n)) return REAL_WRITE(fd, buf, n);
	fd_seen = fd;
	if (m->reg == 1) { data1 = m->data; return REAL_WRITE(fd, buf, n); }
	if (sw_bus < 0) return REAL_WRITE(fd, buf, n);
	answered = 0;
	if (!(m->data & SMI_BUSY) || !(m->data & SMI_C22)) return REAL_WRITE(fd, buf, n);
	int dev = m->data >> 5 & 31, reg = m->data & 31, op = m->data >> 10 & 3;
	if (dev != TCAM) {
		unsigned before = io;
		turn();
		if (io != before) put_data(fd);
		return REAL_WRITE(fd, buf, n);
	}
	if (op == 1) {
		if (!stage_known && !held) { learn_stage(); put_data(fd); }
		record(reg, data1);
		if (!held) return REAL_WRITE(fd, buf, n);
		answered = 1;
		return (ssize_t)n;
	}
	if (op == 2 && held) {
		answered = 2;
		answer = stage[reg];
		return (ssize_t)n;
	}
	return REAL_WRITE(fd, buf, n);
}

ssize_t ENTRY(read)(int fd, void *buf, size_t n)
{
	mii *m = buf;
	if (!answered || !ours(fd, buf, n)) return REAL_READ(fd, buf, n);
	if (m->reg == 0) { m->data = 0; return (ssize_t)n; }
	if (answered == 2) { m->data = answer; return (ssize_t)n; }
	return REAL_READ(fd, buf, n);
}
