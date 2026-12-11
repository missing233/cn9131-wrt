/* PP2 parser (PRS) fix for USFP 2202: give the PPPoE IPv4 parser entry an L4 offset so RSS hashes
 * the inner 5-tuple. Only SRAM words are written; call under the PP2 gate. */
typedef unsigned int u32;
typedef unsigned long u64;
typedef unsigned char u8;
#define TCAM_IDX 0x1100
#define TCAM_DATA 0x1104
#define SRAM_IDX 0x1200
#define SRAM_DATA 0x1204
#define HIT_IDX 0x1240
#define HIT_CNT 0x1244
struct prs { u32 tcam[6], sram[4], hit; };

extern int open(const char *, int, ...), close(int), fsync(int);
extern int rename(const char *, const char *);
extern long write(int, const void *, u64);
extern int xgsrss_port(unsigned d, unsigned *inst, u64 *base);
extern u64 xgsrss_instance_base(unsigned inst);
static u32 rd(u64 b, u32 off) { return *(volatile u32 *)(b + off); }
static void wr(u64 b, u32 off, u32 v) { *(volatile u32 *)(b + off) = v; }
/* PP2 instance and cpu_slot base behind DPDK port d, as rss.c resolves them. */
static u64 resolve_base(unsigned d, unsigned *inst) { u64 b; return xgsrss_port(d, inst, &b) ? 0 : b; }
static int save(const char *path, const void *buf, u64 n) {
  int fd = open("/tmp/prs.tmp", 1 | 64 | 512, 0600);
  if (fd < 0) return -1;
  const u8 *p = buf; int rc = 0;
  while (n) { long w = write(fd, p, n); if (w <= 0) { rc = -1; break; } p += w; n -= (u64)w; }
  if (!rc && fsync(fd)) rc = -1;
  if (close(fd)) rc = -1;
  if (!rc && rename("/tmp/prs.tmp", path)) rc = -1;
  return rc;
}

static u64 base;
static struct prs table[256];

static void readone(int i, struct prs *e) {
  wr(base, TCAM_IDX, (u32)i);
  for (int k = 0; k < 6; k++) e->tcam[k] = rd(base, TCAM_DATA + 4 * k);
  wr(base, SRAM_IDX, (u32)i);
  for (int k = 0; k < 4; k++) e->sram[k] = rd(base, SRAM_DATA + 4 * k);
  wr(base, HIT_IDX, (u32)i);
  e->hit = rd(base, HIT_CNT);
}
/* Bind to the PP2 instance owning DPDK port d. Returns 0. */
int xgsprs_bind(unsigned d) { unsigned inst; base = resolve_base(d, &inst); return base ? 0 : -1; }
/* Dump all 256 entries (tcam[6], sram[4], hit) to path. */
int xgsprs_dump(const char *path) {
  if (!base) return -1;
  for (int i = 0; i < 256; i++) readone(i, &table[i]);
  return save(path, table, sizeof table);
}
/* Write SRAM of entry i only if it currently equals the expected words, then read back.
 * Returns 0 ok, -2 precondition mismatch (nothing written), -3 readback mismatch (old restored). */
int xgsprs_sram_cas(int i, u32 e0, u32 e1, u32 e2, u32 e3, u32 n0, u32 n1, u32 n2, u32 n3) {
  if (!base || i < 0 || i > 255) return -1;
  struct prs cur; readone(i, &cur);
  u32 exp[4] = {e0, e1, e2, e3}, nw[4] = {n0, n1, n2, n3};
  for (int k = 0; k < 4; k++) if (cur.sram[k] != exp[k]) return -2;
  wr(base, SRAM_IDX, (u32)i);
  for (int k = 0; k < 4; k++) wr(base, SRAM_DATA + 4 * k, nw[k]);
  readone(i, &cur);
  for (int k = 0; k < 4; k++) if (cur.sram[k] != nw[k]) {
    wr(base, SRAM_IDX, (u32)i);
    for (int j = 0; j < 4; j++) wr(base, SRAM_DATA + 4 * j, exp[j]);
    return -3;
  }
  return 0;
}
/* Hit counter of entry i (read-only). */
u32 xgsprs_hit(int i) { if (!base || i < 0 || i > 255) return 0xffffffffU; wr(base, HIT_IDX, (u32)i); return rd(base, HIT_CNT); }

/* Service API: mask selects DPDK ports; their PP2 instances get the PPPoE-IPv4 L4 fix. Only SRAM
 * word 2 of the matching entry changes. */
#define PPP_IP4_OLD 0x00240412U   /* UDF L3 +2, shift 18 */
#define PPP_IP4_NEW 0x00302c12U   /* UDF L4 +22, shift 18 (same as plain IPv4 IHL=5) */
static u64 ibase[2];
static int target[2] = {-1, -1};
static u32 saved[2][4];
static unsigned sel_inst, sel_mask;
static int armed2;
/* Locate LU=6 entry matching PPP protocol 0x0021 exactly (two enabled data bytes)
 * with next LU IP4 and the unpatched/patched word 2. */
static int find_ppp_ip4(u64 b, u32 want_w2) {
  u64 keep = base; base = b;
  int found = -1, n = 0;
  for (int i = 0; i < 256; i++) {
    struct prs e; readone(i, &e);
    if ((e.tcam[5] & 0xf) != 6 || (e.tcam[5] >> 31)) continue;
    if ((e.tcam[0] & 0xffff) != 0x2100 || (e.tcam[0] >> 16) != 0xffff) continue;
    if (e.tcam[1] >> 16) continue;            /* no third byte (e.g. 0x45) */
    if (((e.sram[3] >> 10) & 0xf) != 7 || e.sram[2] != want_w2) continue;
    if (found < 0) found = i;
    n++;
  }
  base = keep;
  return n == 1 ? found : (n ? -2 : -1);
}
int xgsprs_prepare(unsigned mask) {
  if (armed2) return -1;
  if (!mask || (mask & ~31U)) return -2;
  sel_inst = 0;
  for (unsigned d = 0; d < 5; d++) if (mask & (1U << d)) {
    unsigned inst; u64 b = resolve_base(d, &inst);
    if (!b) return -3;
    if ((sel_inst & (1U << inst)) && ibase[inst] != b) return -3;
    ibase[inst] = b; sel_inst |= 1U << inst;
  }
  for (unsigned k = 0; k < 2; k++) if (sel_inst & (1U << k)) {
    int i = find_ppp_ip4(ibase[k], PPP_IP4_OLD);
    if (i < 0) return -4 - k;
    target[k] = i;
    u64 keep = base; base = ibase[k]; struct prs e; readone(i, &e); base = keep;
    for (int w = 0; w < 4; w++) saved[k][w] = e.sram[w];
  }
  sel_mask = mask;
  return (int)sel_inst;
}
int xgsprs_apply(void) {
  if (armed2) return 0;
  if (!sel_inst) return -9;
  armed2 = 1;
  for (unsigned k = 0; k < 2; k++) if (sel_inst & (1U << k)) {
    base = ibase[k];
    int r = xgsprs_sram_cas(target[k], saved[k][0], saved[k][1], saved[k][2], saved[k][3],
                            saved[k][0], saved[k][1], PPP_IP4_NEW, saved[k][3]);
    if (r) return -10 - k;
  }
  return 0;
}
int xgsprs_restore(void) {
  int rc = 0;
  for (unsigned k = 0; k < 2; k++) if ((sel_inst & (1U << k)) && target[k] >= 0) {
    base = ibase[k];
    struct prs e; readone(target[k], &e);
    if (e.sram[2] == saved[k][2]) continue;
    if (xgsprs_sram_cas(target[k], saved[k][0], saved[k][1], PPP_IP4_NEW, saved[k][3],
                        saved[k][0], saved[k][1], saved[k][2], saved[k][3])) rc = -20;
  }
  if (!rc) { armed2 = 0; sel_inst = 0; sel_mask = 0; target[0] = target[1] = -1; }
  return rc;
}
/* Returns the applied mask when every selected instance carries the fix, else 0/-30. */
/* Software view for the control channel (no PP2 register access, so it may
 * run while USFP's own NMP command thread uses the indexed registers): the
 * mask this library applied and still owns, 0 when nothing is armed. */
int xgsprs_status_soft(void) { return armed2 ? (int)sel_mask : 0; }
int xgsprs_status(void) {
  if (!armed2) return 0;
  for (unsigned k = 0; k < 2; k++) if (sel_inst & (1U << k)) {
    base = ibase[k]; struct prs e; readone(target[k], &e);
    if (e.sram[2] != PPP_IP4_NEW) return -30;
  }
  return (int)sel_mask;
}

#ifdef XGS_U1_DIAGNOSTIC
/* Read TCAM/SRAM only; the changing hit counter is not configuration. */
int xgsprs_diag_word(unsigned address) {
 unsigned inst = address >> 13, index = (address >> 5) & 255, word = address & 31;
 if (inst > 1 || word >= 20) return -1;
 u64 b = xgsrss_instance_base(inst);
 if (!b) return -1;
 u64 keep = base; base = b;
 struct prs e; readone((int)index, &e); base = keep;
 u32 v = word < 12 ? e.tcam[word / 2] : e.sram[word / 2 - 6];
 return (int)((v >> (16 * (word & 1))) & 65535);
}
#endif
