/* PP2 C2 steering of IPsec tunnel traffic to a fixed RX queue on both PP2 instances, so one SA is
 * encrypted by one USFP worker and decrypted by the other. Each IPv4 flow chain gets a STEER_LU C2
 * lookup in front; all state is recognisable from the registers and adopted after a USFP restart.
 * Every entry taken was all zero and is given back all zero, on success and on every failure. */
typedef unsigned int u32;
typedef unsigned long u64;
typedef unsigned char u8;

#define FLOW_INDEX 0x1820
#define FLOW_TBL0 0x1824
#define FLOW_TBL1 0x1828
#define FLOW_TBL2 0x182c
#define LKP_INDEX 0x1814
#define LKP_TBL 0x1818
#define LKP_EN 0x02000000U
#define C2_IDX 0x1b00
#define C2_DATA0 0x1b10
#define C2_DATA4 0x1b20
#define C2_INV 0x1b24
#define C2_ACT_DATA 0x1b30
#define C2_HIT 0x1b50
#define C2_ACT 0x1b60
#define C2_ATTR0 0x1b64

#define STEER_LU 61U
#define NFLOW 10
#define MAX_CHAIN 20                  /* MUSDK reserves 20 entries per flow */
#define FLOW_TBL_SIZE 512
#define C2_SIZE 256
#define C2_RESERVED 3                 /* the kernel's per-port RSS entries 0..2 */
#define STEER_FLOW0 0x008000f2U       /* C2 engine, ports 0-3, port id from the packet */
#define STEER_FLOW1 (2U | (STEER_LU << 3))
#define STEER_FLOW2 0x450U            /* field 0 IP4SA (0x10), field 1 IP4DA (0x11) */
#define RULE_ACT 0x00180600U          /* QLOW update+lock, RSS_EN update+lock */
#define RULE_TCAM4 ((0x3fU << 16) | STEER_LU)
#define ENG_C2 1U
#define LKP_DEFAULT 3U
#define FLOW_LAST 1U
#define FLOW_ENGINE(w0) (((w0) >> 1) & 7)
#define FLOW_LKP(w1) (((w1) >> 3) & 0x3f)
/* The entry after LAST carries len << 16 | original pointer in word 2. Word 1 is a marker in
 * the lookup-type and priority fields only: the flow table stores 18 bits of word 1 and
 * 24 of words 0 and 2 (fields of mv_pp2x_hw_type.h); higher bits do not read back. */
#define TRAIL_MAGIC ((63U << 9) | (STEER_LU << 3))

static const u8 FLOWS[NFLOW] = { 8, 9, 10, 11, 16, 17, 18, 19, 24, 25 };
static const u32 HEAD[3] = { STEER_FLOW0, STEER_FLOW1, STEER_FLOW2 };

struct c2 { u32 tcam[5], act_data, act, attr[4]; int valid; };
struct rule { u32 addr; u8 kind, plen, q, seen; u8 idx[2]; };   /* kind 1 peer (SA), 2 selector (DA) */

extern u64 xgsrss_instance_base(unsigned inst);
static u64 instance_base(unsigned inst) { return xgsrss_instance_base(inst); }
static u32 rd(u64 b, u32 off) { return *(volatile u32 *)(b + off); }
static void wr(u64 b, u32 off, u32 v) { *(volatile u32 *)(b + off) = v; }
extern int open(const char *, int, ...), close(int), fsync(int);
extern int rename(const char *, const char *);
extern long write(int, const void *, u64);
static int save(const char *path, const void *buf, u64 n)
{
  int fd = open("/tmp/steer.tmp", 1 | 64 | 512, 0600);
  if (fd < 0) return -1;
  const u8 *p = buf; int rc = 0;
  while (n) { long w = write(fd, p, n); if (w <= 0) { rc = -1; break; } p += w; n -= (u64)w; }
  if (!rc && fsync(fd)) rc = -1;
  if (close(fd)) rc = -1;
  if (!rc && rename("/tmp/steer.tmp", path)) rc = -1;
  return rc;
}

static u64 ibase[2];
static struct { u32 at, orig; u32 len; } fl[2][NFLOW];   /* at = steering chain, 0 = original in place */
static struct rule rules[C2_SIZE];
static int nrules, begun;

static int resolve_all(void)
{
  ibase[0] = instance_base(0); ibase[1] = instance_base(1);
  return ibase[0] && ibase[1] ? 0 : -3;
}

static void flow_read(u64 b, u32 i, u32 d[3]) { wr(b, FLOW_INDEX, i); d[0] = rd(b, FLOW_TBL0); d[1] = rd(b, FLOW_TBL1); d[2] = rd(b, FLOW_TBL2); }
static void flow_write(u64 b, u32 i, const u32 d[3]) { wr(b, FLOW_INDEX, i); wr(b, FLOW_TBL0, d[0]); wr(b, FLOW_TBL1, d[1]); wr(b, FLOW_TBL2, d[2]); }
static u32 lkp_read(u64 b, u32 id) { wr(b, LKP_INDEX, id); return rd(b, LKP_TBL); }   /* way 0 */
static void lkp_write(u64 b, u32 id, u32 v) { wr(b, LKP_INDEX, id); wr(b, LKP_TBL, v); }
static int eq3(const u32 *a, const u32 *b) { return a[0] == b[0] && a[1] == b[1] && a[2] == b[2]; }

static u32 chain_len(u64 b, u32 q)
{
  for (u32 n = 1; n <= MAX_CHAIN && q + n <= FLOW_TBL_SIZE; n++) { u32 d[3]; flow_read(b, q + n - 1, d); if (d[0] & FLOW_LAST) return n; }
  return 0;
}
/* A chain that may be prepended to holds exactly one default C2 lookup (the queue lock the steering lookup pre-empts). */
static int orig_ok(u64 b, u32 q, u32 len)
{
  int c2 = 0;
  for (u32 k = 0; k < len; k++) { u32 d[3]; flow_read(b, q + k, d); c2 += FLOW_ENGINE(d[0]) == ENG_C2 && FLOW_LKP(d[1]) == LKP_DEFAULT; }
  return c2 == 1;
}
/* Ours at p: the steering head, a copy ending with LAST, the trailer naming the original;
 * strict also demands the copy still equals the original. */
static int chain_ours(u64 b, u32 p, u32 *orig, u32 *len, int strict)
{
  u32 d[3], o[3];
  if (p + 2 >= FLOW_TBL_SIZE) return 0;
  flow_read(b, p, d);
  if (!eq3(d, HEAD)) return 0;
  u32 n = chain_len(b, p + 1);
  if (!n || p + 1 + n >= FLOW_TBL_SIZE) return 0;
  flow_read(b, p + 1 + n, d);
  u32 q = d[2] & 0x1ff;
  if (d[0] || d[1] != TRAIL_MAGIC || (d[2] >> 16) != n || q + n > FLOW_TBL_SIZE || (q + n > p && q <= p + 1 + n)) return 0;
  if (strict) for (u32 k = 0; k < n; k++) { flow_read(b, p + 1 + k, d); flow_read(b, q + k, o); if (!eq3(d, o)) return 0; }
  *orig = q; *len = n;
  return 1;
}

/* Adopt chains already in place; with install, build chains for the flows still original. */
static int flows_attach(unsigned in, int install)
{
  u64 b = ibase[in];
  u32 need = 0;
  for (int k = 0; k < NFLOW; k++) {
    u32 v = lkp_read(b, FLOWS[k]), p = (v >> 16) & 0x1ff, q, n, d[3];
    if (v != ((p << 16) | LKP_EN)) return -4;
    fl[in][k].at = 0;
    if (chain_ours(b, p, &q, &n, install)) { fl[in][k].at = p; fl[in][k].orig = q; fl[in][k].len = n; continue; }
    flow_read(b, p, d);
    if (eq3(d, HEAD)) return -4;          /* a damaged steering chain: never build on top of it */
    n = chain_len(b, p);
    if (!n) return -4;
    if (install && !orig_ok(b, p, n)) return -5;
    fl[in][k].orig = p; fl[in][k].len = n;
    need += n + 2;
  }
  if (!need || !install) return 0;
  /* Highest all-zero run, away from the kernel's flows and any MUSDK allocation from below. */
  u32 run = 0, region = 0;
  for (int i = FLOW_TBL_SIZE - 1; i >= 0 && run < need; i--) {
    u32 d[3]; flow_read(b, (u32)i, d);
    run = d[0] | d[1] | d[2] ? 0 : run + 1;
    if (run == need) region = (u32)i;
  }
  if (run < need) return -6;
  const u32 zero[3] = { 0, 0, 0 };
  u32 next = region, at[NFLOW] = { 0 };
  for (int k = 0; k < NFLOW; k++) if (!fl[in][k].at) {
    u32 q = fl[in][k].orig, n = fl[in][k].len, d[3];
    at[k] = next;
    flow_write(b, next, HEAD);
    for (u32 j = 0; j < n; j++) { flow_read(b, q + j, d); flow_write(b, next + 1 + j, d); }
    u32 trail[3] = { 0, TRAIL_MAGIC, (n << 16) | q };
    flow_write(b, next + 1 + n, trail);
    next += n + 2;
  }
  for (int k = 0; k < NFLOW; k++) if (!fl[in][k].at) {
    u32 q, n;
    if (chain_ours(b, at[k], &q, &n, 1) && q == fl[in][k].orig && n == fl[in][k].len) continue;
    for (u32 i = region; i < region + need; i++) flow_write(b, i, zero);
    return -6;
  }
  for (int k = 0; k < NFLOW; k++) if (!fl[in][k].at) { lkp_write(b, FLOWS[k], (at[k] << 16) | LKP_EN); fl[in][k].at = at[k]; }
  return 0;
}

static void flows_detach(unsigned in)
{
  u64 b = ibase[in];
  const u32 zero[3] = { 0, 0, 0 };
  for (int k = 0; k < NFLOW; k++) if (fl[in][k].at) {
    lkp_write(b, FLOWS[k], (fl[in][k].orig << 16) | LKP_EN);
    for (u32 j = 0; j < fl[in][k].len + 2; j++) flow_write(b, fl[in][k].at + j, zero);
    fl[in][k].at = 0;
  }
}

static void c2_read(u64 b, u32 i, struct c2 *e)
{
  wr(b, C2_IDX, i);
  e->valid = !(rd(b, C2_INV) >> 31);
  for (u32 k = 0; k < 5; k++) e->tcam[k] = rd(b, C2_DATA0 + 4 * k);
  e->act_data = rd(b, C2_ACT_DATA); e->act = rd(b, C2_ACT);
  for (u32 k = 0; k < 4; k++) e->attr[k] = rd(b, C2_ATTR0 + 4 * k);
}
/* The TCAM words and the invalid bit are staged and reach the entry when TCAM word 4 is
 * written; writing the index loads the stage from the entry (mvpp2_cls_c2_write "Writing
 * TCAM_DATA4 flushes writes to TCAM_DATA0-4 and INV", MUSDK mv_pp2x_cls_c2_hw_inv). The
 * action words are written through. */
static void c2_tcam(u64 b, u32 i, const u32 *tcam, int valid)
{
  wr(b, C2_IDX, i);
  wr(b, C2_INV, valid ? 0 : 1U << 31);
  for (u32 k = 0; k < 4; k++) wr(b, C2_DATA0 + 4 * k, tcam[k]);
  wr(b, C2_DATA4, tcam[4]);
}
/* Key in with the entry invalid, then the action, then valid: never matched half written. */
static void c2_write(u64 b, u32 i, const struct c2 *e)
{
  c2_tcam(b, i, e->tcam, 0);
  wr(b, C2_ACT_DATA, e->act_data); wr(b, C2_ACT, e->act);
  for (u32 k = 0; k < 4; k++) wr(b, C2_ATTR0 + 4 * k, e->attr[k]);
  if (e->valid) c2_tcam(b, i, e->tcam, 1);
}
static const struct c2 C2_BLANK;
static void c2_clear(u64 b, u32 i) { c2_write(b, i, &C2_BLANK); }
static int c2_eq(const struct c2 *a, const struct c2 *b)
{
  if (a->valid != b->valid || a->act_data != b->act_data || a->act != b->act) return 0;
  for (int k = 0; k < 5; k++) if (a->tcam[k] != b->tcam[k]) return 0;
  for (int k = 0; k < 4; k++) if (a->attr[k] != b->attr[k]) return 0;
  return 1;
}
static int c2_steer(const struct c2 *e) { return (e->tcam[4] & 0x3f) == STEER_LU; }
/* HEK bytes sit in TCAM words 0-3, two per word, data low / enable high, the first HEK
 * field ending at byte 7 (MUSDK pp2_c2.c hek[BYTE7 - i], pp2_prs.h TCAM_DATA_BYTE): with
 * HEK {IP4SA, IP4DA} the DA is words 0-1 and the SA words 2-3, low address half first. */
static void hek_words(u32 *w, u32 addr, u32 mask)
{
  w[0] = (addr & 0xffff) | (mask << 16);
  w[1] = (addr >> 16) | (mask & 0xffff0000U);
}
static u32 plen_mask(u32 plen) { return plen ? 0xffffffffU << (32 - plen) : 0; }
static void rule_entry(const struct rule *r, struct c2 *e)
{
  for (int k = 0; k < 5; k++) e->tcam[k] = 0;
  hek_words(e->tcam + (r->kind == 1 ? 2 : 0), r->addr, plen_mask(r->plen));
  e->tcam[4] = RULE_TCAM4;
  e->act_data = 0; e->act = RULE_ACT;
  e->attr[0] = (u32)r->q << 21; e->attr[1] = e->attr[2] = e->attr[3] = 0;
  e->valid = 1;
}
/* Decode a valid STEER_LU entry; 0 when its content is not a rule this library writes. */
static int rule_from_entry(const struct c2 *e, struct rule *r)
{
  if (e->tcam[4] != RULE_TCAM4 || e->act != RULE_ACT || e->act_data || e->attr[1] || e->attr[2] || e->attr[3]) return 0;
  if (e->attr[0] & ~(1U << 21)) return 0;
  int sa = (e->tcam[2] | e->tcam[3]) >> 16 != 0, da = (e->tcam[0] | e->tcam[1]) >> 16 != 0;
  if (sa == da) return 0;
  const u32 *w = e->tcam + (sa ? 2 : 0);
  u32 mask = (w[1] & 0xffff0000U) | (w[0] >> 16);
  u32 plen = 0;
  while (plen < 32 && (mask & (0x80000000U >> plen))) plen++;
  if (mask != plen_mask(plen)) return 0;
  struct rule t = { .addr = ((w[1] << 16) | (w[0] & 0xffff)) & mask,
                    .kind = (u8)(sa ? 1 : 2), .plen = (u8)plen, .q = (u8)(e->attr[0] >> 21) };
  struct c2 back; rule_entry(&t, &back);
  if (!c2_eq(&back, e)) return 0;
  *r = t;
  return 1;
}
static int rule_find(u8 kind, u32 addr, u8 plen)
{
  for (int i = 0; i < nrules; i++) if (rules[i].kind == kind && rules[i].addr == addr && rules[i].plen == plen) return i;
  return -1;
}
static void rule_drop(int i)
{
  for (unsigned in = 0; in < 2; in++) c2_clear(ibase[in], rules[i].idx[in]);
  rules[i] = rules[--nrules];
}
/* Only an all-zero entry is taken: clearing it again restores it word for word. */
static int c2_free(u64 b)
{
  struct c2 e;
  for (int i = C2_SIZE - 1; i >= C2_RESERVED; i--) { c2_read(b, (u32)i, &e); if (c2_eq(&e, &C2_BLANK)) return i; }
  return -1;
}
static int rule_program(const struct rule *r, unsigned in, u32 idx)
{
  struct c2 e, back;
  rule_entry(r, &e);
  c2_write(ibase[in], idx, &e);
  c2_read(ibase[in], idx, &back);
  if (c2_eq(&e, &back)) return 0;
  c2_clear(ibase[in], idx);
  return -8;
}
static int rule_add(struct rule r)
{
  if (nrules >= C2_SIZE - C2_RESERVED) return -7;
  for (unsigned in = 0; in < 2; in++) {
    int idx = c2_free(ibase[in]);
    int rc = idx < 0 ? -7 : rule_program(&r, in, (u32)idx);
    if (rc) { if (in) c2_clear(ibase[0], r.idx[0]); return rc; }
    r.idx[in] = (u8)idx;
  }
  r.seen = 1;
  rules[nrules++] = r;
  return 0;
}

/* Rebuild the rule list from the registers: entries of STEER_LU present in both instances
 * with identical content stay; anything else of that type, valid or not, is cleared. */
static void rules_adopt(void)
{
  struct c2 e; struct rule r;
  nrules = 0;
  for (u32 i = C2_RESERVED; i < C2_SIZE; i++) {
    c2_read(ibase[0], i, &e);
    if (!c2_steer(&e)) continue;
    if (!e.valid || !rule_from_entry(&e, &r) || rule_find(r.kind, r.addr, r.plen) >= 0) { c2_clear(ibase[0], i); continue; }
    r.idx[0] = (u8)i; r.idx[1] = 0; r.seen = 0;
    rules[nrules++] = r;
  }
  for (u32 i = C2_RESERVED; i < C2_SIZE; i++) {
    c2_read(ibase[1], i, &e);
    if (!c2_steer(&e)) continue;
    int j = e.valid && rule_from_entry(&e, &r) ? rule_find(r.kind, r.addr, r.plen) : -1;
    if (j < 0 || rules[j].q != r.q || rules[j].idx[1]) { c2_clear(ibase[1], i); continue; }
    rules[j].idx[1] = (u8)i;
  }
  for (int j = 0; j < nrules;) {
    if (rules[j].idx[1]) { j++; continue; }
    c2_clear(ibase[0], rules[j].idx[0]);
    rules[j] = rules[--nrules];
  }
}

int xgssteer_begin(void)
{
  int rc = resolve_all();
  begun = 0;
  if (rc) return rc;
  for (unsigned in = 0; in < 2; in++) if ((rc = flows_attach(in, 1))) { if (in) flows_detach(0); return rc; }
  rules_adopt();
  begun = 1;
  return nrules;
}
static int rule_want(struct rule r)
{
  int i = rule_find(r.kind, r.addr, r.plen);
  if (i < 0) return rule_add(r);
  rules[i].seen = 1;
  if (rules[i].q == r.q) return 0;
  /* The queue changed (peer reassigned, selector moved to another peer): rewrite in place. */
  r.idx[0] = rules[i].idx[0]; r.idx[1] = rules[i].idx[1];
  for (unsigned in = 0; in < 2; in++) if (rule_program(&r, in, r.idx[in])) { rule_drop(i); return -8; }
  rules[i].q = r.q;
  return 0;
}
/* Inbound ESP of peer (host-order IPv4) to queue q. */
int xgssteer_peer(unsigned addr, unsigned q)
{
  if (!begun) return -1;
  if (q > 1) return -2;
  return rule_want((struct rule){ .addr = addr, .kind = 1, .plen = 32, .q = (u8)q });
}
/* Plaintext for the selector addr/plen to queue q. */
int xgssteer_sel(unsigned addr, unsigned plen, unsigned q)
{
  if (!begun) return -1;
  if (q > 1 || plen > 32) return -2;
  return rule_want((struct rule){ .addr = addr & plen_mask(plen), .kind = 2, .plen = (u8)plen, .q = (u8)q });
}
/* Remove the rules not named since begin; with none left, give the flows back. */
int xgssteer_commit(void)
{
  if (!begun) return -1;
  for (int i = 0; i < nrules;) { if (rules[i].seen) { rules[i].seen = 0; i++; } else rule_drop(i); }
  if (!nrules) for (unsigned in = 0; in < 2; in++) flows_detach(in);
  begun = 0;
  return nrules;
}
int xgssteer_restore(void)
{
  int rc = resolve_all();
  begun = 0; nrules = 0;
  if (rc) return rc;
  for (unsigned in = 0; in < 2; in++) {
    struct c2 e;
    for (u32 i = C2_RESERVED; i < C2_SIZE; i++) { c2_read(ibase[in], i, &e); if (c2_steer(&e)) c2_clear(ibase[in], i); }
    if (flows_attach(in, 0)) return -4;
    flows_detach(in);
  }
  return 0;
}
/* Read-only snapshot of both instances for offline analysis (steer-dump.py): the two
 * lookup-decode ways, the flow table and every C2 entry with its hit counter. Only the index
 * registers are written, as by every read above; the C2 hit counter is cleared by its own
 * register, not by reading. Returns the byte count written to DUMP_PATH. */
#define DUMP_MAGIC 0x31445358U   /* "XSD1" */
#define DUMP_PATH "/tmp/steer-dump.bin"
#define DUMP_LKP 128
#define DUMP_C2W 13
#define DUMP_WORDS (6 + 2 * (DUMP_LKP + FLOW_TBL_SIZE * 3 + C2_SIZE * DUMP_C2W))
int xgssteer_dump(void)
{
  static u32 d[DUMP_WORDS];
  int rc = resolve_all();
  if (rc) return rc;
  u32 *w = d;
  *w++ = DUMP_MAGIC; *w++ = 2; *w++ = DUMP_LKP; *w++ = FLOW_TBL_SIZE; *w++ = C2_SIZE; *w++ = DUMP_C2W;
  for (unsigned in = 0; in < 2; in++) {
    u64 b = ibase[in];
    for (u32 i = 0; i < DUMP_LKP; i++) *w++ = lkp_read(b, i);   /* way = i >> 6 */
    for (u32 i = 0; i < FLOW_TBL_SIZE; i++) { flow_read(b, i, w); w += 3; }
    for (u32 i = 0; i < C2_SIZE; i++) {
      struct c2 e; c2_read(b, i, &e);
      *w++ = (u32)e.valid;
      for (int k = 0; k < 5; k++) *w++ = e.tcam[k];
      *w++ = e.act_data; *w++ = e.act;
      for (int k = 0; k < 4; k++) *w++ = e.attr[k];
      *w++ = rd(b, C2_HIT);
    }
  }
  return save(DUMP_PATH, d, sizeof d) ? -9 : (int)sizeof d;
}
/* Register check of every rule entry and flow pointer; returns the rule count. */
int xgssteer_status(void)
{
  if (!nrules && !fl[0][0].at) return 0;
  struct c2 e, want;
  for (int i = 0; i < nrules; i++) {
    rule_entry(&rules[i], &want);
    for (unsigned in = 0; in < 2; in++) { c2_read(ibase[in], rules[i].idx[in], &e); if (!c2_eq(&e, &want)) return -30; }
  }
  for (unsigned in = 0; in < 2; in++) for (int k = 0; k < NFLOW; k++)
    if (fl[in][k].at && lkp_read(ibase[in], FLOWS[k]) != ((fl[in][k].at << 16) | LKP_EN)) return -31;
  return nrules;
}
/* Rule i for the maintenance listing: out = {kind, addr, plen, queue, hits instance 0, hits instance 1}. */
int xgssteer_rule(unsigned i, unsigned out[6])
{
  if (i >= (unsigned)nrules) return -2;
  const struct rule *r = &rules[i];
  out[0] = r->kind; out[1] = r->addr; out[2] = r->plen; out[3] = r->q;
  for (unsigned in = 0; in < 2; in++) { wr(ibase[in], C2_IDX, r->idx[in]); out[4 + in] = rd(ibase[in], C2_HIT); }
  return 0;
}
