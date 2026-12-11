/* Runtime RX/TX callback adapter for the pinned USFP binary: IPv4 PPPoE and IPv4-in-IPv6 contexts,
 * many at once.
 * The context table is published RCU style (see table_commit for the aarch64 memory order); the
 * packet path takes no lock. A resident control thread (ctl.c) programs it over a unix socket. */
typedef unsigned char u8; typedef unsigned short u16;
typedef unsigned int u32; typedef unsigned long u64;
/* Fixed code addresses of the one USFP this agent is built for (USFP_BUILD 2202, the vendor usfp of NPU firmware
 * 22.0.2.546, with the agent_init.c code fixes written in); agent_init.c refuses any other firmware base. */
#define USFP_BUILD 2202
#define USFP_ADD_RX_CB 0x4da498UL
#define USFP_ADD_TX_CB 0x4da7b0UL
#define USFP_RM_RX_CB  0x4da958UL
#define USFP_RM_TX_CB  0x4daaa8UL
#define USFP_ETH_DEVICES 0x6a3080UL
#define USFP_ETH_DEV_STRIDE 0x40c0UL
extern void *memmove(void *, const void *, unsigned long);
extern int snprintf(char *, unsigned long, const char *, ...);
extern int open(const char *, int, ...);
extern long read(int, void *, unsigned long);
extern long write(int, const void *, unsigned long);
extern int close(int);
extern int usleep(unsigned int);
#include "npu_abi.h"
struct mbuf {
 void *buf_addr; u64 iova; u16 data_off,refcnt,nb_segs,port;
 u64 ol_flags; u32 packet_type,pkt_len; u16 data_len,vlan_tci;
 u64 hash; u16 vlan_outer,buf_len; u64 timestamp;
};
/* Use byte offsets below: hash at 44 is intentionally not represented with
 * native-alignment u64 above. Only fields through data_len are accessed. */
struct qstat { u64 packets,ip,ppp,other,bad,converted,skipped,rejected; u8 mbuf[128],frame[128]; };
/* One WAN context = one netifd interface whose traffic the NPU carries. tag is the MAC the x86
 * neighbour and USFP next hop use: locally administered, one per context, never the peer MAC. A frame
 * toward it belongs to the context whatever its addresses (routed fixed-IP blocks and unNATed
 * networks cross a WAN as the kernel would send them). */
#define NCTX 64
#define NPORT 8
#define NQ 16
struct ctx {
 /* kind: 1 PPPoE, 2 IPv4 in IPv6, 3 plain (a routed neighbour behind a re-tagged leg: no header of its
  * own, the tag stands for the neighbour's MAC in the form). vlan: link-layer code (w_ok); pp: pport
  * tag of the leg's host frames, -1 none (restore()) */
 int valid,kind,port,dsa,vlan,pp; u16 sid;
 u64 peer,local,tag; u8 l6[16],p6[16];
 /* PPPoE only: fam bit0 IPv4 (PPP 0x0021), bit1 IPv6 (PPP 0x0057). IPv6 has no
  * NAT, so any address may cross the session; ownership is the session itself on
  * receive and the context's own tag (never the peer MAC) on transmit. */
 int fam;
};
/* Per-context counters live outside the published table (the table is copied on every change).
 * Data-plane increments are plain stores: approximate when two queues of one port hit one context. */
struct ctr { u64 rx,tx,rej,host; };
struct ctr xgsproto_ctr[NCTX];
/* The published table. tables[] is a small pool: one current, one being
 * staged by the writer, the rest retired and waiting for readers to leave. */
#include "pppoe_pt.h"
#include "t4_pt.h"
#include "br_relay.h"
#include "hostq.h"
/* retag: bit p set when port p has a context whose wire differs from the USFP form (recount) */
/* em: inbound SA lookup port per USFP interface id (src/usfp-patches/esp_key.S), 0 = the port itself,
 * else 1 + the port the SAs of its group are installed on; emx: exact (port, VID) entries in slot form
 * (EMX_VALID | lookup << 19 | port << 12 | VID), sorted, nemx of them */
#define EM_N 128
#define EM_SLOTS 64
#define EMX_VALID 0x80000000u
#define EMX_LIF 0x7ffffu
/* tags: the distinct tags of the valid contexts (recount) */
struct table { struct ctx ctx[NCTX]; struct ptcfg pt; struct t4cfg t4; struct rlcfg rl; struct hlcfg hl; u8 em[EM_N]; u32 emx[EM_SLOTS]; int nemx; int nvalid; u32 retag; u64 gen; u64 tags[NCTX]; int ntags; };
#define NTAB 4
enum { TAB_FREE=0, TAB_CURRENT=1, TAB_STAGE=2, TAB_RETIRED=3 };
static struct table tables[NTAB];
static int tab_state[NTAB]={TAB_CURRENT,0,0,0};
static struct table *cur_table=&tables[0];
/* Reader slots: one per callback instance (direction, port, queue). DPDK polls
 * one queue from one lcore, so each slot has a single writer. Odd seq = inside
 * a burst that may hold a table pointer. Own cache line per slot. */
#define NDIR 3
#define NSLOT (NDIR*NPORT*NQ)
struct rslot { u64 seq; u64 pad[7]; } __attribute__((aligned(64)));
static struct rslot rslot[NSLOT];
static u64 tab_snap[NTAB][NSLOT];   /* reader seq at retirement when it was odd, else 0 */
static int slot_of(int dir,int port,int q){return (dir*NPORT+(port&(NPORT-1)))*NQ+q;}
/* Host (giu-0) frames: 64-byte GIU metadata, byte 1 = source line port. */
u64 xgsproto_host_src[8][3]; /* [line port][0 bare IPv4 tag->local, 1 other IPv4, 2 non-IPv4] */
struct qstat xgsproto_stats[3][16];
void *rx_handles[NPORT][16], *tx_handles[NPORT][16], *host_handles[16];
int attach_rx[NPORT],attach_tx[NPORT];
int host_port=-1, host_nq;
static volatile int recap_on;
static void putmac(u8 *p,u64 v){for(int i=5;i>=0;i--){p[i]=(u8)v;v>>=8;}}
static int hexval(char c){return c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:c>='A'&&c<='F'?c-'A'+10:-1;}
static int hex16(u8 *p,const char *s){for(int i=0;i<16;i++){int a=hexval(s[2*i]),b=hexval(s[2*i+1]);if(a<0||b<0)return -1;p[i]=(a<<4)|b;}return 0;}
static int eq16(const u8 *a,const u8 *b){for(int i=0;i<16;i++)if(a[i]!=b[i])return 0;return 1;}
static u64 getmac(const u8 *p) {u64 v=0;for(int i=0;i<6;i++)v=(v<<8)|p[i];return v;}
static u16 get16(const u8 *p) {return (u16)(p[0]<<8|p[1]);}
static void put16(u8 *p,u16 v) {p[0]=(u8)(v>>8);p[1]=(u8)v;}
static u32 get32(const u8 *p) {return (u32)p[0]<<24|(u32)p[1]<<16|(u32)p[2]<<8|p[3];}
static u32 sum16(u32 sum,const u8 *p,unsigned int n) {while(n>1){sum+=get16(p);p+=2;n-=2;}if(n)sum+=(u32)*p<<8;return sum;}
static u16 finish(u32 x) {while(x>>16)x=(x&65535)+(x>>16);return (u16)~x;}
static u32 ptype(const u8 *ip) {return 0x11|(ip[9]==6?0x100:ip[9]==17?0x200:ip[9]==1?0x500:0);}
static void bzero_(void *p,unsigned long n){u8 *b=p;while(n--)*b++=0;}
static int memeq(const void *a,const void *b,unsigned long n){const u8 *x=a,*y=b;while(n--)if(*x++!=*y++)return 0;return 1;}
/* Link-layer code of a context or direct-forwarding endpoint: bits 0-11 outer VID (0 untagged), bit 12
 * outer TPID 0x88a8, bits 13-24 inner VID, bit 25 inner TPID 0x88a8; a plain 802.1Q VID is its own code.
 * USFP (next hop, ingress LIF) knows one 802.1Q tag: for any code it sees the outer VID as 802.1Q (on
 * port 0 a tagged DSA tag), the "form"; contexts convert form <-> wire. On port 0 an 802.1Q outer tag is
 * the DSA tag, an 802.1ad one rides in the payload of an untagged DSA frame (as the switch passes it).
 * A port with 802.1Q disabled (bridge without filtering) also passes an 802.1Q tag in the payload of an
 * untagged DSA frame; the host gets the same bytes either way, so both parse to the same code. */
#define W_OAD (1<<12)
#define W_IAD (1<<25)
static int w_vid(int c){return c&4095;}
static int w_in(int c){return (c>>13)&4095;}
static int w_ok(int c){return c>=0 && c<(1<<26) && w_vid(c)<=4094 && w_in(c)<=4094 && (!(c&W_OAD) || w_vid(c)) && (!w_in(c) || w_vid(c)) && (!(c&W_IAD) || w_in(c));}
static int is_tpid(u16 t){return t==0x8100 || t==0x88a8;}
/* Header bytes after the source MAC on the wire (DSA tag included on port 0). */
static int w_len(int port,int c){return (port==0 || w_vid(c)?4:0)+(port==0 && (c&W_OAD)?4:0)+(w_in(c)?4:0);}
/* Header after the source MAC of frame p: its length, code, DSA port (port 0) and outer PCP; -1 when it
 * is not of DSA mode (0xc0 FORWARD, 0x40 FROM_CPU) from switch device 0, or carries VLAN metadata. */
static int w_parse(int port,const struct mbuf *m,const u8 *p,int mode,int *dsa,int *code,int *pri){
 int h=0,c=0;
 *pri=0;
 if(port==0) {
  if(m->data_len<18 || (p[12]&0xc0)!=mode || (p[12]&0x1f))return -1;
  *dsa=p[13]>>3;*pri=p[14]>>5;h=4;
  if(p[12]&0x20)c=get16(p+14)&4095;
  else if(m->data_len>=22 && is_tpid(get16(p+16)) && (get16(p+18)&4095)){c=(get16(p+16)==0x88a8?W_OAD:0)|(get16(p+18)&4095);*pri=p[18]>>5;h=8;}
 } else {
  /* hardware VLAN insertion/stripping is not handled: left alone */
  if(m->ol_flags&((1UL<<6)|(1UL<<57)))return -1;
  *dsa=-1;
  if(m->data_len>=18 && is_tpid(get16(p+12))){c=(get16(p+12)==0x88a8?W_OAD:0)|(get16(p+14)&4095);*pri=p[14]>>5;h=4;}
 }
 if(w_vid(c) && m->data_len>=12+h+6 && is_tpid(get16(p+12+h)) && (get16(p+14+h)&4095)){c|=(get16(p+12+h)==0x88a8?W_IAD:0)|(get16(p+14+h)&4095)<<13;h+=4;}
 *code=c;return h;
}
/* Writes the w_len(port,c) header bytes after the source MAC at p+12. Port 0: DSA mode bits and byte 1
 * (target or source port) as given. */
static void w_put(u8 *p,int port,int c,int pri,u8 mode,u8 b1){
 int o=12,t=w_vid(c) && !(c&W_OAD);
 if(port==0) {
  p[12]=(u8)(mode|(t?0x20:0));p[13]=b1;p[14]=(u8)(pri<<5|(t?w_vid(c)>>8:0));p[15]=(u8)(t?w_vid(c):0);o=16;
  if(c&W_OAD){put16(p+o,0x88a8);put16(p+o+2,(u16)(pri<<13|w_vid(c)));o+=4;}
 } else if(w_vid(c)){put16(p+o,c&W_OAD?0x88a8:0x8100);put16(p+o+2,(u16)(pri<<13|w_vid(c)));o+=4;}
 if(w_in(c)){put16(p+o,c&W_IAD?0x88a8:0x8100);put16(p+o+2,(u16)(pri<<13|w_in(c)));}
}

/* ---------------- table publication (RCU style) ---------------- */
/* Reader side, once per burst with packets:
 *   enter: seq = odd (relaxed store); dmb ish; t = ldar cur_table
 *   leave: stlr seq = even
 * Writer side (table_commit):
 *   stlr cur_table = new; dmb ish; for each slot: s = ldar seq
 * Store-fence-load on both sides: either the writer sees an odd seq and waits for the burst to
 * end, or the reader sees the new pointer and never touches the old table. */
static inline const struct table *reader_enter(struct rslot *r){
 __atomic_store_n(&r->seq,r->seq+1,__ATOMIC_RELAXED);
 __atomic_thread_fence(__ATOMIC_SEQ_CST);
 return __atomic_load_n(&cur_table,__ATOMIC_ACQUIRE);
}
static inline void reader_leave(struct rslot *r){__atomic_store_n(&r->seq,r->seq+1,__ATOMIC_RELEASE);}
/* Writer lock: an atomic flag so API callers and the control thread never stage at the same time.
 * Bounded wait, then -7 (busy). */
static int writer_lock_flag;
static int txn_open;             /* begin()...commit(): several ops, one publication */
static struct table *stage;      /* the table being prepared */
static u64 table_gen;            /* bumped per staging: readers can detect a reused table */
static int wlock(void){for(int i=0;i<2000;i++){if(!__atomic_exchange_n(&writer_lock_flag,1,__ATOMIC_ACQUIRE))return 0;usleep(500);}return -7;}
static void wunlock(void){__atomic_store_n(&writer_lock_flag,0,__ATOMIC_RELEASE);}
/* A retired table is reusable once every reader that was mid-burst at its
 * retirement has moved on (seq changed). */
static int table_quiet(int i){for(int s=0;s<NSLOT;s++)if(tab_snap[i][s] && __atomic_load_n(&rslot[s].seq,__ATOMIC_ACQUIRE)==tab_snap[i][s])return 0;return 1;}
static struct table *table_stage(void){
 if(stage)return stage;
 for(int i=0;i<NTAB;i++){
  if(tab_state[i]==TAB_RETIRED && table_quiet(i))tab_state[i]=TAB_FREE;
  if(tab_state[i]==TAB_FREE){stage=&tables[i];tab_state[i]=TAB_STAGE;*stage=*cur_table;stage->gen=++table_gen;return stage;}
 }
 return 0;   /* pool exhausted: readers still inside old tables (-6) */
}
static void recount(struct table *t){
 int n=0;t->retag=0;t->ntags=0;
 for(int k=0;k<NCTX;k++)if(t->ctx[k].valid){
  int i=0;n++;if(t->ctx[k].vlan>4095)t->retag|=1u<<t->ctx[k].port;
  while(i<t->ntags && t->tags[i]!=t->ctx[k].tag)i++;
  if(i==t->ntags)t->tags[t->ntags++]=t->ctx[k].tag;}
 t->nvalid=n;}
static void rl_regen(struct table *nw,const struct table *old);   /* br_relay.c */
/* The map USFP reads (esp_key.S MAP: past the end of its .bss): byte per port (bit 7: the port has exact
 * entries), slots in use, slots. Every store is atomic and an entry that stays keeps its slot, so a lookup
 * during the update sees each entry old or new, never missing. */
struct em_map { u8 port[EM_N]; u32 n; u32 slot[EM_SLOTS]; };
#define USFP_ESP_MAP ((struct em_map *)0x724900UL)
static void em_store(u32 *at,u32 v){if(*at!=v)__atomic_store_n(at,v,__ATOMIC_RELAXED);}
static void em_publish(const struct table *t){
 struct em_map *m=USFP_ESP_MAP;
 u8 keep[EM_SLOTS]={0},has[EM_N]={0};
 u32 n=m->n;
 int miss[EM_SLOTS],nmiss=0;
 /* kept entries in place (a new lookup port is one store), then new ones into free or stale slots */
 for(int k=0;k<t->nemx;k++){
  u32 e=t->emx[k];int i=0;
  has[(e>>12)&(EM_N-1)]=1;
  while(i<(int)n && !((m->slot[i]&EMX_VALID) && (m->slot[i]&EMX_LIF)==(e&EMX_LIF)))i++;
  if(i<(int)n){keep[i]=1;em_store(&m->slot[i],e);}else miss[nmiss++]=k;
 }
 for(int k=0,i=0;k<nmiss;k++){
  while(keep[i])i++;
  keep[i]=1;em_store(&m->slot[i],t->emx[miss[k]]);
  if((u32)i>=n){n=(u32)i+1;__atomic_store_n(&m->n,n,__ATOMIC_RELEASE);}
 }
 for(int i=0;i<EM_N;i++){u8 v=(u8)(t->em[i]|(has[i]?0x80:0));if(m->port[i]!=v)__atomic_store_n(&m->port[i],v,__ATOMIC_RELAXED);}
 for(u32 i=0;i<n;i++)if(!keep[i])em_store(&m->slot[i],0);
 while(n && !keep[n-1])n--;
 if(m->n!=n)__atomic_store_n(&m->n,n,__ATOMIC_RELEASE);
}
static int table_commit(void){
 struct table *old=cur_table,*nw=stage;
 if(!nw)return 0;
 recount(nw);rl_regen(nw,old);
 if(memeq(nw->ctx,old->ctx,sizeof(nw->ctx)) && memeq(&nw->pt,&old->pt,sizeof(nw->pt)) && memeq(&nw->t4,&old->t4,sizeof(nw->t4)) && memeq(&nw->rl,&old->rl,sizeof(nw->rl)) && memeq(&nw->hl,&old->hl,sizeof(nw->hl)) && memeq(nw->em,old->em,EM_N) && nw->nemx==old->nemx && memeq(nw->emx,old->emx,sizeof(nw->emx))){tab_state[nw-tables]=TAB_FREE;stage=0;return 0;}   /* idempotent: nothing changed */
 tab_state[nw-tables]=TAB_CURRENT;
 em_publish(nw);
 __atomic_store_n(&cur_table,nw,__ATOMIC_RELEASE);
 __atomic_thread_fence(__ATOMIC_SEQ_CST);
 int oi=old-tables,pending=0;
 for(int s=0;s<NSLOT;s++){u64 q=__atomic_load_n(&rslot[s].seq,__ATOMIC_ACQUIRE);tab_snap[oi][s]=(q&1)?q:0;if(q&1)pending=1;}
 tab_state[oi]=TAB_RETIRED;stage=0;
 /* Grace period: a burst lasts microseconds; wait a little so the table is
  * usually free again at once, otherwise it is reclaimed lazily by table_stage. */
 for(int i=0;pending && i<40;i++){if(table_quiet(oi)){pending=0;break;}usleep(500);}
 if(!pending)tab_state[oi]=TAB_FREE;
 return 0;
}
static void table_abort(void){if(stage){tab_state[stage-tables]=TAB_FREE;stage=0;}}
static int ports_sync(void);
/* One configuration step: lock, stage, op, publish (unless inside begin/commit). */
#define STEP(expr) do{int r_=wlock();if(r_)return r_;struct table *t=table_stage();if(!t){wunlock();return -6;}r_=(expr);int p_=r_>=0 && !txn_open;if(r_<0 && !txn_open)table_abort();else if(p_)table_commit();wunlock();if(p_){int s_=ports_sync();if(s_<0)r_=s_;}return r_;}while(0)
int xgsproto_begin(void){int r=wlock();if(r)return r;if(!txn_open){if(!table_stage()){wunlock();return -6;}txn_open=1;}wunlock();return 0;}
int xgsproto_commit(void){int r=wlock();if(r)return r;txn_open=0;table_commit();wunlock();return ports_sync();}
int xgsproto_abort(void){int r=wlock();if(r)return r;txn_open=0;table_abort();wunlock();return 0;}

static int same_l2(const struct ctx *a,const struct ctx *b){return a->port==b->port && a->dsa==b->dsa && a->vlan==b->vlan;}
/* Link-local and multicast destinations are never forwarded: the kernel keeps them. */
static int fwd6(const u8 *dst){return dst[0]!=0xff && !(dst[0]==0xfe && (dst[1]&0xc0)==0x80);}
static int has4(const struct ctx *c){return c->kind!=1 || (c->fam&1);}
/* -2: same session/tunnel already owned by another context; -3: ambiguous egress (same port, tag
 * and form). Bond members share one tag on different ports. */
static int conflict(const struct table *t,int k,const struct ctx *n) {
 for(int i=0;i<NCTX;i++) {
  const struct ctx *c=&t->ctx[i];
  if(i==k || !c->valid)continue;
  if(c->port!=n->port)continue;
  if(c->kind==n->kind && same_l2(c,n)) {
   if(n->kind==1 && c->sid==n->sid && c->peer==n->peer)return -2;
   if(n->kind==2 && eq16(c->l6,n->l6) && eq16(c->p6,n->p6))return -2;
   if(n->kind==3 && c->peer==n->peer && c->local==n->local)return -2;
  }
  /* egress is told apart by what USFP sends: the outer VID (the form) */
  if(c->tag==n->tag && c->dsa==n->dsa && w_vid(c->vlan)==w_vid(n->vlan))return -3;
 }
 return 0;
}
static int publish(struct table *t,int k,struct ctx *n) {
 int r=conflict(t,k,n);if(r)return r;
 n->valid=1;
 if(t->ctx[k].valid)n->pp=t->ctx[k].pp;   /* set by ctx-host, which follows in the same transaction */
 if(memeq(&t->ctx[k],n,sizeof(*n)))return 0;   /* same context again: idempotent */
 t->ctx[k]=*n;bzero_(&xgsproto_ctr[k],sizeof(xgsproto_ctr[k]));return 0;
}
static int common(struct ctx *n,int k,int port,int dsa,int vlan,u64 peer,u64 local,u64 tag) {
 if(k<0 || k>=NCTX || port<0 || port>=NPORT || !w_ok(vlan))return -1;
 if(!peer || peer>>48 || local>>48 || !tag || tag>>48 || tag==peer)return -1;
 if(port==0 && (dsa<0 || dsa>31))return -1;
 /* a re-tagged leg's first frames reach the host in the form, which its bridge does not deliver:
  * restore() (htx, attach-host) must be in place first */
 if(vlan>4095 && host_port<0)return -9;
 bzero_(n,sizeof(*n));
 n->port=port;n->dsa=port==0?dsa:-1;n->vlan=vlan;n->pp=-1;
 n->peer=peer;n->local=local;n->tag=tag;return 0;
}
static int op_ppp(struct table *t,int k,int port,int dsa,int vlan,int sid,u64 peer,u64 local,u64 tag,int fam){
 struct ctx n;
 if(sid<1 || sid>65535)return -1;
 int r=common(&n,k,port,dsa,vlan,peer,local,tag);if(r)return r;
 n.kind=1;n.fam=fam;n.sid=(u16)sid;return publish(t,k,&n);
}
int xgsproto_ctx_ppp(int k,int port,int dsa,int vlan,int sid,u64 peer,u64 local,u64 tag) {
 STEP(op_ppp(t,k,port,dsa,vlan,sid,peer,local,tag,1));
}
/* IPv6-only PPPoE session (Japanese style second pppd). */
int xgsproto_ctx_ppp6(int k,int port,int dsa,int vlan,int sid,u64 peer,u64 local,u64 tag) {
 STEP(op_ppp(t,k,port,dsa,vlan,sid,peer,local,tag,2));
}
/* Enable/disable families on an existing PPPoE context (dual stack: 3). */
static int op_fam(struct table *t,int k,int fam){
 if(k<0 || k>=NCTX || fam<1 || fam>3)return -1;
 struct ctx *c=&t->ctx[k],n;
 if(!c->valid || c->kind!=1)return -1;
 n=*c;n.fam=fam;
 int r=conflict(t,k,&n);
 if(!r)*c=n;
 return r;
}
int xgsproto_ctx_fam(int k,int fam) { STEP(op_fam(t,k,fam)); }
/* The pport tag (pport_do_receive) of the frames the leg of re-tagged context k sends to the host. */
static int op_host(struct table *t,int k,int pp){
 if(k<0 || k>=NCTX || pp<0 || pp>65535 || !t->ctx[k].valid || t->ctx[k].vlan<4096)return -1;
 t->ctx[k].pp=pp;return 0;
}
int xgsproto_ctx_host(int k,int pp) { STEP(op_host(t,k,pp)); }
static int op_ipip6(struct table *t,int k,int port,int dsa,int vlan,const char *lh,const char *rh,u64 peer,u64 local,u64 tag){
 struct ctx n;
 int r=common(&n,k,port,dsa,vlan,peer,local,tag);if(r)return r;
 if(!local)return -1;
 if(hex16(n.l6,lh)||hex16(n.p6,rh))return -1;
 n.kind=2;return publish(t,k,&n);
}
int xgsproto_ctx_ipip6(int k,int port,int dsa,int vlan,const char *lh,const char *rh,u64 peer,u64 local,u64 tag) {
 STEP(op_ipip6(t,k,port,dsa,vlan,lh,rh,peer,local,tag));
}
static int op_plain(struct table *t,int k,int port,int dsa,int vlan,u64 peer,u64 local,u64 tag){
 struct ctx n;
 int r=common(&n,k,port,dsa,vlan,peer,local,tag);if(r)return r;
 if(!local || vlan<4096)return -1;
 n.kind=3;return publish(t,k,&n);
}
int xgsproto_ctx_plain(int k,int port,int dsa,int vlan,u64 peer,u64 local,u64 tag) {
 STEP(op_plain(t,k,port,dsa,vlan,peer,local,tag));
}
static int op_del(struct table *t,int k){if(k<0 || k>=NCTX)return -1;bzero_(&t->ctx[k],sizeof(t->ctx[k]));return 0;}
int xgsproto_ctx_del(int k) { STEP(op_del(t,k)); }
static int op_disable(struct table *t){for(int k=0;k<NCTX;k++)bzero_(&t->ctx[k],sizeof(t->ctx[k]));return 0;}
/* Inbound SAs of a bond or bridge: its ports look SAs up on the port they are installed on. Lookup ports
 * are below 127 (byte = 1 + port, bit 7 taken). */
static int op_em_set(struct table *t,int port,int canon){if(port<0 || port>=EM_N || canon<0 || canon>=EM_N-1 || port==canon)return -1;t->em[port]=(u8)(canon+1);return 0;}
/* exact (port, VID) entry; lookup may be the port itself (its byte maps the other VIDs elsewhere) */
static int op_em_vid(struct table *t,int port,int vid,int lookup){
 if(port<0 || port>=EM_N || vid<1 || vid>4095 || lookup<0 || lookup>=EM_N-1)return -1;
 u32 e=EMX_VALID|(u32)lookup<<19|(u32)port<<12|(u32)vid;int k=0;
 while(k<t->nemx && (t->emx[k]&EMX_LIF)<(e&EMX_LIF))k++;
 if(k<t->nemx && (t->emx[k]&EMX_LIF)==(e&EMX_LIF)){t->emx[k]=e;return 0;}
 if(t->nemx==EM_SLOTS)return -1;
 for(int i=t->nemx;i>k;i--)t->emx[i]=t->emx[i-1];
 t->emx[k]=e;t->nemx++;return 0;
}
static int op_em_reset(struct table *t){bzero_(t->em,EM_N);bzero_(t->emx,sizeof(t->emx));t->nemx=0;return 0;}
int xgsproto_em_reset(void){STEP(op_em_reset(t));}
int xgsproto_em_set(int port,int canon){STEP(op_em_set(t,port,canon));}
int xgsproto_em_vid(int port,int vid,int lookup){STEP(op_em_vid(t,port,vid,lookup));}
/* "OK em=<port>:<lookup>,...<port>.<vid>:<lookup>,..." (port order, then exact entries in (port, VID)
 * order), from what USFP reads */
int xgsproto_em_status(char *o,int n){
 const struct em_map *m=USFP_ESP_MAP;
 u32 e[EM_SLOTS];int ne=0;
 int at=snprintf(o,(unsigned long)n,"OK em=");
 for(int i=0;i<EM_N;i++){u8 v=__atomic_load_n(&m->port[i],__ATOMIC_RELAXED)&0x7f;if(v)at+=snprintf(o+at,(unsigned long)(at<n?n-at:0),"%d:%d,",i,v-1);}
 u32 used=__atomic_load_n(&m->n,__ATOMIC_ACQUIRE);
 for(u32 i=0;i<used;i++){
  u32 v=__atomic_load_n(&m->slot[i],__ATOMIC_RELAXED);int k=ne++;
  if(!(v&EMX_VALID)){ne--;continue;}
  while(k && (e[k-1]&EMX_LIF)>(v&EMX_LIF)){e[k]=e[k-1];k--;}
  e[k]=v;
 }
 for(int k=0;k<ne;k++)at+=snprintf(o+at,(unsigned long)(at<n?n-at:0),"%u.%u:%u,",(e[k]>>12)&0x7f,e[k]&0xfff,(e[k]>>19)&0x7f);
 at+=snprintf(o+at,(unsigned long)(at<n?n-at:0),"\n");
 return at<n?at:n-1;
}
#include "direct.c"
#include "pppoe_pt.c"
#include "t4_pt.c"
#include "br_relay.c"
/* Direct-forwarding rule kinds, in order: a frame goes to the first that claims it. A new kind adds
 * its configuration to struct table, its classifier to direct_one and its ports to direct_port_used. */
static int direct_on(const struct table *t){return t->pt.on || t->t4.on || t->rl.on;}
static int direct_one(const struct table *t,int port,int q,struct mbuf *m,struct dxout *o,u64 now){
 return (t->pt.on && pt_one(&t->pt,port,q,m,o,now)) || (t->t4.on && t4_one(&t->t4,port,q,m,o,now)) || (t->rl.on && rl_one(&t->rl,port,q,m,o,now));
}
static int direct_port_used(const struct table *t,int port){return pt_port_used(t,port) || t4_port_used(t,port) || rl_port_used(t,port);}
/* Control thread, once a second: learned tables age; a kind that is off forgets all. */
static u64 direct_tick_last;
void xgsproto_direct_tick(void){
 u64 now=dx_now();if(now==direct_tick_last)return;direct_tick_last=now;
 const struct table *tb=__atomic_load_n(&cur_table,__ATOMIC_ACQUIRE);
 pt_tick(now,!tb->pt.on);t4_tick(now,!tb->t4.on);rl_tick(now,&tb->rl);
}
int xgsproto_disable(void) { STEP(op_disable(t)); }

/* ---------------- packet path ---------------- */
/* Link-layer prefix of a frame USFP sends for context c (its form): -1 not a context frame. On port 0 the DSA tag
 * replaces the 802.1Q header; all PCP/DEI bits are kept. */
static int extra(const struct ctx *c,int port,struct mbuf *m,const u8 *p) {
 int v=w_vid(c->vlan);
 if(port!=0) {
  /* Hardware VLAN insertion/stripping is not handled: packets left unchanged. */
  if(m->ol_flags&((1UL<<6)|(1UL<<57)))return -1;
  if(!v)return 0;
  if(m->data_len<18 || get16(p+12)!=0x8100 || (get16(p+14)&4095)!=v)return -1;
  return 4;
 }
 if(m->data_len<18 || (p[12]&0xc0)!=0x40 || (p[12]&0x1f)!=0 || (p[13]>>3)!=c->dsa)return -1;
 if(v) {if(!(p[12]&0x20) || (get16(p+14)&4095)!=v)return -1;}
 else if(p[12]&0x20)return -1;
 return 4;
}
/* Received frame at buf+data_off with wire header t of context c, already decapsulated: rewrite the
 * header to the form (one 802.1Q tag, tagged DSA on port 0, outer PCP/DEI kept) when it is not in it
 * (re-tagged context, or an 802.1Q tag in the payload of an untagged DSA frame). Returns the form
 * header length. */
static int to_form(const struct ctx *c,int port,struct mbuf *m,int t){
 if(c->vlan<4096 && t==w_len(port,c->vlan))return t;
 u8 *q=(u8*)m->buf_addr+m->data_off;int d=t-4;
 u16 tci=port==0 && !(q[12]&0x20) ? get16(q+18) : get16(q+14);
 if(port==0)q[12]|=0x20;else put16(q+12,0x8100);
 put16(q+14,tci);
 memmove(q+d,q,16);
 m->data_off+=d;m->data_len-=d;m->pkt_len-=d;
 return 4;
}
/* Frame n built in the form of re-tagged context c (header t): rewrite it to the wire (headroom
 * checked by the caller). Returns the wire header length. */
static int to_wire(const struct ctx *c,int port,struct mbuf *m,u8 *n,int t){
 if(c->vlan<4096)return t;
 int h=w_len(port,c->vlan),d=h-t,pri=n[14]>>5;u8 b1=n[13];
 memmove(n-d,n,12);n-=d;
 w_put(n,port,c->vlan,pri,0x40,b1);
 m->data_off-=d;m->data_len+=d;m->pkt_len+=d;
 return h;
}
static int port_match(const struct ctx *c,int port){return c->valid && c->port==port;}
/* 0: not this context; 1: handled (converted or owned but skipped). */
static u32 ptype6(u8 nh) {return 0x41|(nh==6?0x100:nh==17?0x200:nh==58?0x500:0);}
/* PPPoE session carrying IPv6 (PPP 0x0057) -> bare IPv6 Ethernet. */
static int decap6(const struct ctx *c,struct ctr *cc,int port,struct qstat *s,struct mbuf *m,u8 *p,int t) {
 int l2=14+t;u8 *ip=p+l2+8;
 if(m->data_len<l2+8+40){s->skipped++;return 1;}
 u16 pay=get16(ip+4),plen=get16(p+l2+4);
 if((ip[0]>>4)!=6 || plen!=pay+42 || l2+8+40+pay>m->data_len || !fwd6(ip+24)){s->skipped++;return 1;}
 memmove(p+8,p,12+t);put16(p+8+12+t,0x86dd);
 if(c->tag!=c->peer)putmac(p+8+6,c->tag);
 m->data_off+=8;m->data_len-=8;m->pkt_len-=8;
 l2=14+to_form(c,port,m,t);
 m->packet_type=ptype6(ip[6]);m->ol_flags&=0x6000000000000000UL;
 if(c->vlan && port!=0) {
  m->packet_type=(m->packet_type&~15U)|6U;
  m->vlan_tci=get16((u8*)m->buf_addr+m->data_off+14);
  m->ol_flags|=1UL;
 }
 *(u64*)((u8*)m+88)=l2|((u64)40<<7);s->converted++;cc->rx++;return 1;
}
/* Plain context: a routed IPv4/IPv6 frame from the neighbour to this router goes to USFP in the form
 * with the tag as its source. Link-local and multicast IPv6 stay as they are. */
static int plain_rx(const struct ctx *c,struct ctr *cc,int port,struct qstat *s,struct mbuf *m,u8 *p,int t) {
 int l2=14+t;u8 *ip=p+l2;u16 et=get16(p+12+t);u32 pt;unsigned l3;
 if(getmac(p+6)!=c->peer || getmac(p)!=c->local)return 0;
 if(et==0x0800) {
  if(m->data_len<l2+20 || (ip[0]>>4)!=4 || (ip[0]&15)<5)return 0;
  pt=ptype(ip);l3=(ip[0]&15)*4;
 } else if(et==0x86dd) {
  if(m->data_len<l2+40 || (ip[0]>>4)!=6 || !fwd6(ip+24))return 0;
  pt=ptype6(ip[6]);l3=40;
 } else return 0;
 putmac(p+6,c->tag);
 l2=14+to_form(c,port,m,t);
 m->packet_type=pt;m->ol_flags&=0x6000000000000000UL;
 if(port!=0) {
  m->packet_type=(m->packet_type&~15U)|6U;
  m->vlan_tci=get16((u8*)m->buf_addr+m->data_off+14);
  m->ol_flags|=1UL;
 }
 *(u64*)((u8*)m+88)=l2|((u64)l3<<7);s->converted++;cc->rx++;return 1;
}
/* p: a frame whose wire header (t bytes after the source MAC) is that of context c. */
static int decap_one(const struct ctx *c,struct ctr *cc,int port,struct qstat *s,struct mbuf *m,u8 *p,int t) {
 int l2=14+t, strip=c->kind==1?8:40;
 if(m->data_len<l2+strip+20 || getmac(p+6)!=c->peer || getmac(p)!=c->local)return 0;
 u8 *ip=p+l2+strip;u16 ilen=get16(ip+2);
 if(c->kind==1) {
  if(get16(p+12+t)!=0x8864 || p[l2]!=0x11 || p[l2+1]!=0 || get16(p+l2+2)!=c->sid)return 0;
  u16 proto=get16(p+l2+6);
  if(proto==0x57 && (c->fam&2))return decap6(c,cc,port,s,m,p,t);
  if(proto!=0x21 || !(c->fam&1))return 0;
  u16 plen=get16(p+l2+4);if(plen<22 || plen!=ilen+2){s->skipped++;return 1;}
 } else {
  u8 *v6=p+l2;
  if(get16(p+12+t)!=0x86dd || v6[0]>>4!=6 || v6[6]!=4 || !eq16(v6+8,c->p6) || !eq16(v6+24,c->l6))return 0;
  if(get16(v6+4)!=ilen){s->skipped++;return 1;}
 }
 if((ip[0]>>4)!=4 || (ip[0]&15)<5 || (ip[0]&15)*4>ilen || l2+strip+ilen>m->data_len){s->skipped++;return 1;}
 if(c->kind==2) {
  unsigned outer=(p[l2+1]>>4)&3,inner=ip[1]&3,ecn=inner;
  /* RFC 6040. Let the kernel process the invalid CE/Not-ECT case. */
  if(outer==3 && inner==0){s->skipped++;return 1;}
  if(inner && outer==3)ecn=3;
  else if(inner==2 && outer==1)ecn=1;
  if(ecn!=inner){ip[1]=(ip[1]&0xfc)|ecn;put16(ip+10,0);put16(ip+10,finish(sum16(0,ip,(ip[0]&15)*4)));}
 }
 memmove(p+strip,p,12+t);put16(p+strip+12+t,0x0800);
 if(c->tag!=c->peer)putmac(p+strip+6,c->tag);
 m->data_off+=strip;m->data_len-=strip;m->pkt_len-=strip;
 l2=14+to_form(c,port,m,t);
 m->packet_type=ptype(ip);m->ol_flags&=0x6000000000000000UL;
 if(c->vlan && port!=0) {
  m->packet_type=(m->packet_type&~15U)|6U; /* RTE_PTYPE_L2_ETHER_VLAN */
  m->vlan_tci=get16((u8*)m->buf_addr+m->data_off+14);
  m->ol_flags|=1UL; /* PKT_RX_VLAN, header retained (not VLAN_STRIPPED). */
 }
 *(u64*)((u8*)m+88)=l2|((u64)((ip[0]&15)*4)<<7);s->converted++;cc->rx++;return 1;
}
u64 xgsproto_forged;
/* 1: drop. A context's tag is this router's own MAC, set as the source by decap_one only, so a frame
 * from the wire carrying it, on any attached port and in any form, is forged. Checked before any rule. */
static int forged(const struct table *tb,const struct mbuf *m){
 if(!tb->ntags || m->data_len<12)return 0;
 u64 sa=getmac((const u8*)m->buf_addr+m->data_off+6);
 for(int i=0;i<tb->ntags;i++)if(tb->tags[i]==sa){xgsproto_forged++;return 1;}
 return 0;
}
static void decap(const struct table *tb,int port,struct qstat *s,struct mbuf *m) {
 if(!tb->nvalid || m->nb_segs!=1 || m->data_len<34)return;
 u8 *p=(u8*)m->buf_addr+m->data_off;int dsa,code,pri,t=w_parse(port,m,p,0xc0,&dsa,&code,&pri);
 if(t<0)return;
 int plain=0;
 for(int k=0;k<NCTX;k++){const struct ctx *c=&tb->ctx[k];
  if(!port_match(c,port) || (!port && c->dsa!=dsa) || c->vlan!=code)continue;
  if(c->kind==3){plain=1;continue;}
  if(decap_one(c,&xgsproto_ctr[k],port,s,m,p,t))return;}
 /* a session or tunnel of the same neighbour comes first: its frames are IP too */
 if(plain)for(int k=0;k<NCTX;k++){const struct ctx *c=&tb->ctx[k];
  if(port_match(c,port) && c->kind==3 && (port || c->dsa==dsa) && c->vlan==code && plain_rx(c,&xgsproto_ctr[k],port,s,m,p,t))return;}
}
/* Match one context's egress scope. Metadata-based VLAN insertion is recognizable
 * here even though extra() cannot transform it; such a packet must never leave
 * the NIC as unencapsulated IPv4. 0 unrelated, 1 owned IPv4, 3 owned IPv6, 2 owned
 * but of a family the context does not carry. */
static int tx_scope(const struct ctx *c,int port,struct mbuf *m,const u8 *p) {
 int t=0;
 if(m->data_len<34)return 0;
 int v=w_vid(c->vlan);
 if(port==0) {
  if(m->data_len<38 || (p[12]&0xc0)!=0x40 || (p[12]&31) || (p[13]>>3)!=c->dsa)return 0;
  if(v) {if(!(p[12]&0x20) || (get16(p+14)&4095)!=v)return 0;}
  else if(p[12]&0x20)return 0;
  t=4;
 } else if(get16(p+12)==0x8100) {
  if(m->data_len<38 || !v || (get16(p+14)&4095)!=v)return 0;
  t=4;
 } else if(m->ol_flags&(1UL<<57)) {
  if((m->vlan_tci&4095)!=v)return 0;
 } else if(v)return 0;
 if(getmac(p)!=c->tag)return 0;
 u16 et=get16(p+12+t);
 /* Toward a context's tag every IPv4/IPv6 frame is owned, whatever its addresses: a family
  * the context does not carry is rejected, never sent unencapsulated. */
 if(et==0x0800)return has4(c)?1:2;
 if(et==0x86dd)return (c->kind==3 || (c->kind==1 && (c->fam&2))) && m->data_len>=14+t+40 ? 3:2;
 return 0;
}
/* Bare IPv6 toward a dual-stack/IPv6 PPPoE context -> PPP 0x0057; toward a plain context it stays bare. */
static int encap6(const struct ctx *c,struct ctr *cc,int port,struct qstat *s,struct mbuf *m,u8 *p) {
 if(m->nb_segs!=1 || m->refcnt!=1){cc->rej++;return -1;}
 int t=extra(c,port,m,p);if(t<0 || m->data_len<14+t+40){cc->rej++;return -1;}
 int l2=14+t,add=c->kind==1?8:0,grow=c->vlan>4095?w_len(port,c->vlan)-t:0;u8 *ip=p+l2;u16 pay=get16(ip+4);unsigned ilen=40u+pay;u8 nh=ip[6];
 if((ip[0]>>4)!=6 || m->data_off<add+grow || ilen>1500u-add || l2+ilen>m->data_len){s->skipped++;cc->rej++;return -1;}
 if(nh==6 || nh==17) {
  u8 *l4=ip+40;unsigned ln=pay;
  if((nh==6 && (ln<20 || (l4[12]>>4)<5 || (unsigned)(l4[12]>>4)*4>ln)) ||
     (nh==17 && (ln<8 || get16(l4+4)!=ln))) {s->skipped++;cc->rej++;return -1;}
  /* The kernel/NPU may have left a partial (offload) checksum; ol_flags are
   * cleared below, so write the complete RFC 8200 pseudo-header checksum. */
  unsigned off=nh==6?16:6;put16(l4+off,0);
  u32 sum=sum16(0,ip+8,32)+(ln>>16)+(ln&65535)+nh;
  u16 cs=finish(sum16(sum,l4,ln));if(nh==17 && cs==0)cs=65535;put16(l4+off,cs);
 }
 memmove(p-add,p,12+t);u8 *n=p-add;putmac(n,c->peer);putmac(n+6,c->local);
 if(add){put16(n+12+t,0x8864);n[l2]=0x11;n[l2+1]=0;put16(n+l2+2,c->sid);put16(n+l2+4,(u16)(ilen+2));put16(n+l2+6,0x57);}
 m->data_off-=add;m->data_len+=add;m->pkt_len+=add;m->packet_type=0;
 l2=14+to_wire(c,port,m,n,t);
 m->ol_flags&=0x6000000000000000UL;*(u64*)((u8*)m+88)=(l2+add)|((u64)40<<7);s->converted++;cc->tx++;return 1;
}
/* Outer hop limit: 64 unless the worker handed one over for this flow in ol_flags
 * (usfp-patches/ttl_set.S): bit 39 set, bit 38 = the inner TTL, else bits 30-37. */
#define OUTER_HL_FLAG (1UL<<39)
#define OUTER_HL_INNER (1UL<<38)
static u8 outer_hl(const struct mbuf *m,const u8 *ip){
 if(!(m->ol_flags&OUTER_HL_FLAG))return 64;
 return (m->ol_flags&OUTER_HL_INNER)?ip[8]:(u8)(m->ol_flags>>30);
}
/* -1: reject this owned raw IPv4 packet; 0: unrelated; 1: encapsulated.
 * The caller retains ownership of rejected mbufs and frees the unsent tail. */
static int encap(const struct table *tb,int port,struct qstat *s,struct mbuf *m) {
 if(!tb->nvalid || !m || !m->buf_addr || m->data_len<34)return 0;
 u8 *p=(u8*)m->buf_addr+m->data_off;
 const struct ctx *c=0;struct ctr *cc=0,*seen=0;int v6=0;
 for(int k=0;k<NCTX;k++){const struct ctx *x=&tb->ctx[k];if(!port_match(x,port))continue;
  int sc=tx_scope(x,port,m,p);if(sc==1 || sc==3){c=x;cc=&xgsproto_ctr[k];v6=sc==3;break;}if(sc==2 && !seen)seen=&xgsproto_ctr[k];}
 if(!c){if(seen){s->skipped++;seen->rej++;return -1;}return 0;}
 if(v6)return encap6(c,cc,port,s,m,p);
 if(m->nb_segs!=1 || m->refcnt!=1){cc->rej++;return -1;}
 int t=extra(c,port,m,p);if(t<0 || m->data_len<34+t){cc->rej++;return -1;}
 int l2=14+t,add=c->kind==1?8:c->kind==2?40:0,grow=c->vlan>4095?w_len(port,c->vlan)-t:0;u8 *ip=p+l2;unsigned ihl=(ip[0]&15)*4;u16 ilen=get16(ip+2);
 if((ip[0]>>4)!=4 || m->data_off<add+grow || ilen>1500-add || ihl<20 || ilen<ihl || l2+ilen>m->data_len){s->skipped++;cc->rej++;return -1;}
 if((get16(ip+6)&0x3fff)==0 && (ip[9]==6||ip[9]==17)) {
  unsigned ln=ilen-ihl;u8 *l4=ip+ihl;
  if((ip[9]==6 && (ln<20 || (l4[12]>>4)<5 || (unsigned)(l4[12]>>4)*4>ln)) ||
     (ip[9]==17 && (ln<8 || get16(l4+4)!=ln))) {s->skipped++;cc->rej++;return -1;}
 }
 put16(ip+10,0);put16(ip+10,finish(sum16(0,ip,ihl)));
 /* UDP checksum 0 = none (RFC 768; the kernel's ESP-in-UDP, RFC 3948): keep it,
  * the full-payload recomputation is a quarter of the per-packet budget. */
 if((get16(ip+6)&0x3fff)==0 && (ip[9]==6 || (ip[9]==17 && get16(ip+ihl+6)!=0))) {
  unsigned ln=ilen-ihl;u8 *l4=ip+ihl;unsigned off=ip[9]==6?16:6;
  put16(l4+off,0);u32 sum=sum16(0,ip+12,8)+ip[9]+ln;
  u16 cs=finish(sum16(sum,l4,ln));if(ip[9]==17 && cs==0)cs=65535;put16(l4+off,cs);
 }
 memmove(p-add,p,12+t);u8 *n=p-add;putmac(n,c->peer);putmac(n+6,c->local);
 if(c->kind==1) {
  put16(n+12+t,0x8864);n[l2]=0x11;n[l2+1]=0;put16(n+l2+2,c->sid);put16(n+l2+4,ilen+2);put16(n+l2+6,0x21);
 } else if(c->kind==2) {
  put16(n+12+t,0x86dd);u8 *v6=n+l2;for(int i=0;i<40;i++)v6[i]=0;
  v6[0]=0x60|(ip[1]>>4);v6[1]=(ip[1]&15)<<4;put16(v6+4,ilen);v6[6]=4;v6[7]=outer_hl(m,ip);
  for(int i=0;i<16;i++){v6[8+i]=c->l6[i];v6[24+i]=c->p6[i];}
 }
 m->data_off-=add;m->data_len+=add;m->pkt_len+=add;m->packet_type=0;
 l2=14+to_wire(c,port,m,n,t);
 m->ol_flags&=0x6000000000000000UL;*(u64*)((u8*)m+88)=(l2+add)|((u64)ihl<<7);s->converted++;cc->tx++;return 1;
}
static void observe(int port,struct qstat *s, struct mbuf *m) {
 s->packets++;
 if (!m || !m->buf_addr || m->data_off>8192 || m->data_len<14 || m->data_len>9500 || m->pkt_len>65536) {s->bad++;return;}
 u8 *p=(u8*)m->buf_addr+m->data_off;
 int t=port==0?4:0;
 if(!t && m->data_len>=18 && get16(p+12)==0x8100)t=4;
 if(m->data_len<14+t)return;
 u16 et=get16(p+12+t);
 if(et==0x0800)s->ip++;else if(et==0x8864)s->ppp++;else s->other++;
 if(s->packets<=3 || (et==0x8864 && s->ppp<=3)) {
  for(int i=0;i<128;i++)s->mbuf[i]=((u8*)m)[i];
  for(int i=0;i<128 && i<m->data_len;i++)s->frame[i]=p[i];
 }
}
/* Statistics are per queue only: several ports' callbacks may share a queue index. */
static u16 rx(u16 port,u16 q,struct mbuf **pkts,u16 n,u16 max,void *arg) {
 (void)max;(void)arg;
 if(q>=NQ || !n)return n;
 struct rslot *r=&rslot[slot_of(0,port,q)];
 const struct table *tb=reader_enter(r);
 struct qstat *s=&xgsproto_stats[0][q];
 u16 k=0;
 if(!direct_on(tb)) {
  for(u16 i=0;i<n;i++){struct mbuf *m=pkts[i];observe(port,s,m);if(forged(tb,m))dx_free(&m,1);else{decap(tb,port,s,m);pkts[k++]=m;}}
  reader_leave(r);
  return k;
 }
 struct dxout o;u64 now=dx_now();
 for(int p=0;p<NPORT;p++)o.n[p]=0;
 o.nd=0;
 for(u16 i=0;i<n;i++){struct mbuf *m=pkts[i];observe(port,s,m);
  if(forged(tb,m)){dx_drop(&o,m);continue;}
  if(direct_one(tb,port,q,m,&o,now))continue;
  decap(tb,port,s,m);
  pkts[k++]=m;}
 for(int p=0;p<NPORT;p++)dx_flush(p,q,&o);
 if(o.nd)dx_free(o.drop,o.nd);
 reader_leave(r);
 return k;
}
/* DSCP -> DSA PRI on the ASIC uplink (USFP tags FROM_CPU frames with PRI 0). Table bytes are
 * single-byte stores; the enable flag is set with release order after the table. */
static u8 dscp_pri[64];
static int dscp_pri_on;
u64 xgsproto_qos_marked;
static void qos_mark(struct mbuf *m) {
 if(!m || !m->buf_addr || m->data_len<16+2+20)return;
 u8 *p=(u8*)m->buf_addr+m->data_off;
 if((p[12]&0xc0)!=0x40)return;          /* FROM_CPU tags only */
 int o=16;u16 et=get16(p+o);
 /* 802.1ad and inner tags of a re-tagged leg (w_put) */
 while(o<24 && is_tpid(et)){o+=4;et=get16(p+o);}
 if(m->data_len<o+2+20)return;
 if(et==0x8864) {
  if(m->data_len<o+10+20)return;
  u16 pp=get16(p+o+8);o+=8;et=pp==0x21?0x0800:pp==0x57?0x86dd:0;
 }
 int d;
 if(et==0x0800){if((p[o+2]>>4)!=4)return;d=p[o+3]>>2;}
 else if(et==0x86dd){if((p[o+2]>>4)!=6)return;d=((p[o+2]&0x0f)<<2)|(p[o+3]>>6);}
 else return;
 u8 pri=dscp_pri[d];
 if(pri>7)return;
 p[14]=(u8)((p[14]&0x1f)|(pri<<5));xgsproto_qos_marked++;
}
/* hex: 128 hex digits (64 entries, "ff" = keep) or "off". 0 ok, -1 bad. */
int xgsproto_dscp_pri(const char *hex) {
 if(hex[0]=='o'&&hex[1]=='f'&&hex[2]=='f'&&!hex[3]){__atomic_store_n(&dscp_pri_on,0,__ATOMIC_RELEASE);return 0;}
 u8 t[64];
 for(int i=0;i<64;i++){int a=hexval(hex[2*i]),b=hexval(hex[2*i+1]);if(a<0||b<0)return -1;t[i]=(u8)(a<<4|b);if(t[i]>7&&t[i]!=0xff)return -1;}
 if(hex[128])return -1;
 for(int i=0;i<64;i++)__atomic_store_n(&dscp_pri[i],t[i],__ATOMIC_RELAXED);
 __atomic_store_n(&dscp_pri_on,1,__ATOMIC_RELEASE);
 return 0;
}
int xgsproto_dscp_pri_state(char *o,int n) {
 int at=snprintf(o,(unsigned long)n,"%d ",__atomic_load_n(&dscp_pri_on,__ATOMIC_ACQUIRE));
 for(int i=0;i<64 && at+3<n;i++)at+=snprintf(o+at,(unsigned long)(n-at),"%02x",dscp_pri[i]);
 return at;
}
/* PP2 port TX token bucket on an NPU line port (DPDK 1..4). USFP does not touch the line ports' TX
 * scheduler after start-up, and MUSDK keeps the values in the port struct across an MTU change.
 * cir kbit/s (>= 100), cbs kB (>= 64). */
struct pp2_rl { int en; u32 cbs,cir; };
#define USFP_PP2_SET_PORT_RATE 0x487160UL
#define PP2_PORT_RL_OFF 0x6cccUL
/* rte_eth_devices[port].data->dev_private (mrvl_priv) +8 = ppio; ppio = {u32 pp2_id,
 * u32 port_id, struct pp2_port *port}. Sanity-checked. */
static u64 pp2_ppio_of(int port){
 u64 data=*(u64 *)(USFP_ETH_DEVICES+(u64)port*USFP_ETH_DEV_STRIDE+0x18);
 if(!data)return 0;
 u64 priv=*(u64 *)(data+0x60);if(!priv)return 0;
 u64 ppio=*(u64 *)(priv+8);if(!ppio)return 0;
 if(*(u32 *)ppio>1 || *(u32 *)(ppio+4)>3)return 0;
 return ppio;
}
static u8 *pp2_port_of(int port){u64 ppio=pp2_ppio_of(port);return ppio?(u8 *)*(u64 *)(ppio+8):0;}
static int pp2_call(int port,struct pp2_rl *rl){
 u64 ppio=pp2_ppio_of(port);if(!ppio)return -9;
 return ((int(*)(u64,struct pp2_rl *))USFP_PP2_SET_PORT_RATE)(ppio,rl);
}
/* Serialised by the control thread (single command at a time). */
int xgsproto_pp2_rate(int port,u32 cir,u32 cbs) {
 if(port<1 || port>4)return -1;              /* DPDK 0 is USFP's own (softnic) shaper */
 if(cir && (cir<100 || cir>10000000 || cbs<64 || cbs>65536))return -1;
 u8 *pp=pp2_port_of(port);if(!pp)return -9;
 struct pp2_rl cur=*(struct pp2_rl *)(pp+PP2_PORT_RL_OFF);
 struct pp2_rl rl={cir?1:0,cir?cbs:0,cir};
 if(cur.en==rl.en && (!rl.en || (cur.cbs==rl.cbs && cur.cir==rl.cir)))return 0;   /* idempotent */
 if(!rl.en){rl.cbs=cur.cbs;rl.cir=cur.cir;}  /* disable keeps the old numbers, like MUSDK */
 int r=pp2_call(port,&rl);if(r)return r;
 struct pp2_rl got=*(struct pp2_rl *)(pp+PP2_PORT_RL_OFF);
 return got.en==rl.en && (!rl.en || (got.cir==rl.cir && got.cbs==rl.cbs)) ? 1 : -8;
}
int xgsproto_pp2_rate_get(int port,char *o,int n) {
 if(port<1 || port>4)return -1;
 u8 *pp=pp2_port_of(port);if(!pp)return -9;
 struct pp2_rl cur=*(struct pp2_rl *)(pp+PP2_PORT_RL_OFF);
 return snprintf(o,(unsigned long)n,"OK enable=%d cir=%u cbs=%u\n",cur.en?1:0,cur.cir,cur.cbs);
}
static u16 tx(u16 port,u16 q,struct mbuf **pkts,u16 n,void *arg) {
 (void)arg;
 if(q>=NQ || !n)return n;
 struct rslot *r=&rslot[slot_of(1,port,q)];
 const struct table *tb=reader_enter(r);
 struct qstat *s=&xgsproto_stats[1][q];u16 out=n,i=0;
 int on=port==0 && __atomic_load_n(&dscp_pri_on,__ATOMIC_ACQUIRE);
 while(i<out) {
  struct mbuf *m=pkts[i];observe(port,s,m);
  if(encap(tb,port,s,m)<0) {
   memmove(pkts+i,pkts+i+1,(unsigned long)(out-i-1)*sizeof(*pkts));
   pkts[--out]=m;s->rejected++;
  } else {if(port==0 && on)qos_mark(m);i++;}
 }
 reader_leave(r);
 /* Verified USFP tx-buffer callers free [sent, original_n). Do not free
  * here: retaining every pointer in that tail prevents double-free/leaks. */
 return out;
}
/* Slow path back to x86: restore the PPPoE (or IPv4-in-IPv6) header on frames rx() decapsulated, so
 * the kernel receives them on the device that owns the connection. Returns 0 unrelated, 1 restored,
 * -1 owned but unchanged. */
static int recap_one(const struct ctx *c,struct ctr *cc,struct qstat *s,struct mbuf *m,u8 *p) {
 int t=0;
 /* ASIC (DSA) WAN: host frame format not yet verified; re-tagged legs: restore() puts back the wire */
 if(c->port==0 || c->vlan>4095)return 0;
 if(get16(p+12)==0x8100) {if(!c->vlan || m->data_len<38 || (get16(p+14)&4095)!=c->vlan)return 0;t=4;}
 else if(c->vlan) {
  /* VLAN carried as metadata only: not verified on the GIU path. */
  if((m->ol_flags&1UL) && (m->vlan_tci&4095)==c->vlan && getmac(p+6)==c->tag && getmac(p)==c->local){s->skipped++;return -1;}
  return 0;
 }
 if(getmac(p+6)!=c->tag || getmac(p)!=c->local)return 0;
 if(get16(p+12+t)==0x86dd && c->kind==1 && (c->fam&2)) {
  u8 *ip6=p+14+t;
  if(m->data_len<14+t+40 || (ip6[0]>>4)!=6)return 0;
  unsigned ilen6=40u+get16(ip6+4);
  if(m->data_off<8 || 14+t+ilen6>m->data_len){s->skipped++;return -1;}
  memmove(p-8,p,12+t);u8 *n=p-8;u8 *h=n+14+t;putmac(n+6,c->peer);
  put16(n+12+t,0x8864);h[0]=0x11;h[1]=0;put16(h+2,c->sid);put16(h+4,(u16)(ilen6+2));put16(h+6,0x57);
  m->data_off-=8;m->data_len+=8;m->pkt_len+=8;
  m->packet_type=0;m->ol_flags&=0x6000000000000000UL;s->converted++;cc->host++;return 1;
 }
 if(get16(p+12+t)!=0x0800 || !has4(c))return 0;
 u8 *ip=p+14+t;u16 ilen=get16(ip+2);
 if((ip[0]>>4)!=4)return 0;
 int add=c->kind==1?8:40;
 if(m->data_off<add || 14+t+ilen>m->data_len || ilen<20){s->skipped++;return -1;}
 memmove(p-add,p,12+t);u8 *n=p-add;u8 *h=n+14+t;putmac(n+6,c->peer);
 if(c->kind==1) {
  put16(n+12+t,0x8864);h[0]=0x11;h[1]=0;put16(h+2,c->sid);put16(h+4,ilen+2);put16(h+6,0x21);
 } else {
  put16(n+12+t,0x86dd);for(int i=0;i<40;i++)h[i]=0;
  h[0]=0x60|(ip[1]>>4);h[1]=(ip[1]&15)<<4;put16(h+4,ilen);h[6]=4;h[7]=64;
  for(int i=0;i<16;i++){h[8+i]=c->p6[i];h[24+i]=c->l6[i];}
 }
 m->data_off-=add;m->data_len+=add;m->pkt_len+=add;
 m->packet_type=0;m->ol_flags&=0x6000000000000000UL;s->converted++;cc->host++;return 1;
}
static int recap(const struct table *tb,struct qstat *s,struct mbuf *m) {
 if(!tb->nvalid || !m || !m->buf_addr || m->nb_segs!=1 || m->data_len<34)return 0;
 u8 *p=(u8*)m->buf_addr+m->data_off;
 for(int k=0;k<NCTX;k++){const struct ctx *c=&tb->ctx[k];if(!c->valid)continue;int r=recap_one(c,&xgsproto_ctr[k],s,m,p);if(r)return r;}
 return 0;
}
static int is_owned_bare(const struct table *tb,const u8 *e) {
 u64 src=getmac(e+6),dst=getmac(e);
 for(int k=0;k<NCTX;k++){const struct ctx *c=&tb->ctx[k];if(c->valid && c->tag==src && c->local==dst)return 1;}
 return 0;
}
/* Host frame: pport tag (2 bytes, the source port), usfp_kn_md (64), Ethernet (pport_do_receive). */
#define HOST_ETH 66
u64 xgsproto_restored,xgsproto_unrestored;
/* A frame rx() decapsulated for a re-tagged context, sent to the host by USFP in the form: put the
 * wire tags back (and, for a plain context, the neighbour's MAC as source). The form's tag is in the
 * header or in the mbuf VLAN fields. 0 unrelated, 1 restored, -1 context frame, not restorable (no tag of
 * the form, no headroom): dropped. */
static int restore(const struct table *tb,struct mbuf *m) {
 if(!tb->retag || !m || !m->buf_addr || m->nb_segs!=1 || m->data_len<HOST_ETH+14)return 0;
 u8 *p=(u8*)m->buf_addr+m->data_off,*e=p+HOST_ETH;
 for(int k=0;k<NCTX;k++){const struct ctx *c=&tb->ctx[k];
  if(!c->valid || c->vlan<4096 || c->pp!=get16(p) || getmac(e+6)!=c->tag || getmac(e)!=c->local)continue;
  int hdr=m->data_len>=HOST_ETH+18 && get16(e+12)==0x8100 && (get16(e+14)&4095)==w_vid(c->vlan);
  int meta=!hdr && (m->ol_flags&((1UL<<57)|1UL)) && (m->vlan_tci&4095)==w_vid(c->vlan);
  int d=(w_in(c->vlan)?4:0)+(meta?4:0);
  if((!hdr && !meta) || m->data_off<d){xgsproto_unrestored++;return -1;}
  u16 tci=hdr?get16(e+14):m->vlan_tci;
  memmove(p-d,p,HOST_ETH+12);e-=d;
  put16(e+12,c->vlan&W_OAD?0x88a8:0x8100);put16(e+14,tci);
  if(w_in(c->vlan)){put16(e+16,c->vlan&W_IAD?0x88a8:0x8100);put16(e+18,(u16)((tci&0xe000)|w_in(c->vlan)));}
  m->data_off-=d;m->data_len+=d;m->pkt_len+=d;
  if(meta)m->ol_flags&=~((1UL<<57)|1UL);
  if(c->kind==3)putmac(e+6,c->peer);
  xgsproto_restored++;return 1;
 }
 return 0;
}
static u16 htx(u16 port,u16 q,struct mbuf **pkts,u16 n,void *arg) {
 (void)port;(void)arg;
 if(q>=NQ || !n)return n;
 struct rslot *r=&rslot[slot_of(2,0,q)];
 const struct table *tb=reader_enter(r);
 struct qstat *s=&xgsproto_stats[2][q];u16 out=n,i=0;
 while(i<out){
  struct mbuf *m=pkts[i];observe(-1,s,m);
  /* the caller frees the tail [returned, n), as for tx() */
  if(restore(tb,m)<0){memmove(pkts+i,pkts+i+1,(unsigned long)(out-i-1)*sizeof(*pkts));pkts[--out]=m;s->rejected++;continue;}
  if(m && m->buf_addr && m->data_len>=HOST_ETH+38){
   u8 *p=(u8*)m->buf_addr+m->data_off,*e=p+HOST_ETH;int sp=p[1]&7,t=is_tpid(get16(e+12))?4:0;
   if(t && is_tpid(get16(e+16)))t=8;
   if(get16(e+12+t)==0x0800)xgsproto_host_src[sp][is_owned_bare(tb,e)?0:1]++;
   else xgsproto_host_src[sp][2]++;
  }
  /* Periodic sample of the bulk host traffic (observe() keeps only the first frames). */
  if(m && m->buf_addr && (s->packets&0xffff)==0x100){u8 *p=(u8*)m->buf_addr+m->data_off;
   for(int k=0;k<128;k++)s->mbuf[k]=((u8*)m)[k];for(int k=0;k<128 && k<m->data_len;k++)s->frame[k]=p[k];}
  if(recap_on)recap(tb,s,m);
  i++;
 }
 reader_leave(r);
 return out;
}

typedef void *(*add_fn)(u16,u16,void*,void*);
typedef int(*del_fn)(u16,u16,void*);
#include "aqm.c"
int xgsproto_recap(int on) {recap_on=on?1:0;return recap_on;}
/* Queues of a port: rte_eth_devices[port].data nb_rx_queues (+0x50) and nb_tx_queues (+0x52), 0 while
 * USFP has not configured it. */
static u64 port_data(int port){return *(u64 *)(USFP_ETH_DEVICES+(u64)port*USFP_ETH_DEV_STRIDE+0x18);}
static int port_nrx(int port){u64 data=port_data(port);return data?*(u16 *)(data+0x50):0;}
static int port_ntx(int port){u64 data=port_data(port);return data?*(u16 *)(data+0x52):0;}
#include "hostq.c"
/* Host port (giu-0): every TX queue USFP may send the slow path on, up to NQ. Returns the number of
 * queues with the callback, -9 while the port has none. */
int xgsproto_attach_host(int port) {
 if(host_port==port)return host_nq;
 if(host_port>=0 || port<0 || port>=32)return -1;
 int nq=port_ntx(port);if(nq<1)return -9;if(nq>NQ)nq=NQ;
 add_fn at=(add_fn)USFP_ADD_TX_CB;int ok=0;host_port=port;host_nq=nq;
 for(int q=0;q<nq;q++){host_handles[q]=at(port,q,(void*)htx,0);if(host_handles[q])ok++;}
 return ok;
}
/* Line port: RX and TX callbacks on every queue the port has; a port is covered whole or not at all.
 * nq: the most queues the caller accepts (at most NQ). Returns the callbacks registered; -8 when USFP
 * refused one (the others are removed again), -9 while the port has no queues. */
static void detach_port(int port);
static int attach_port(int port,int nq) {
 if(attach_rx[port])return attach_rx[port]+attach_tx[port];
 int nr=port_nrx(port),nt=port_ntx(port);
 if(nr<1 || nt<1)return -9;
 if(nr>nq || nt>nq)return -1;
 add_fn ar=(add_fn)USFP_ADD_RX_CB,at=(add_fn)USFP_ADD_TX_CB;
 int ok=0;attach_rx[port]=nr;attach_tx[port]=nt;
 for(int q=0;q<nr;q++){rx_handles[port][q]=ar(port,q,(void*)rx,0);if(rx_handles[port][q])ok++;}
 for(int q=0;q<nt;q++){tx_handles[port][q]=at(port,q,(void*)tx,0);if(tx_handles[port][q])ok++;}
 if(ok==nr+nt)return ok;
 detach_port(port);
 return -8;
}
/* A line port keeps its callbacks while attach holds it (accel contexts, bond members, QoS marking on
 * the uplink; released by detach-port or detach) or a direct rule of the published table uses it. */
static u8 attach_held[NPORT];
int xgsproto_attach(int port,int nq) {
 if(port<0 || port>=NPORT || nq<1 || nq>NQ)return -1;
 int r=attach_port(port,nq);
 if(r>0)attach_held[port]=1;
 return r;
}
/* After each publication, outside the writer lock. Returns the first attach error of a direct port. */
static int ports_sync(void) {
 const struct table *tb=__atomic_load_n(&cur_table,__ATOMIC_ACQUIRE);int err=0;
 for(int p=0;p<NPORT;p++) {
  int used=direct_port_used(tb,p);
  if(used && !attach_rx[p]){int r=attach_port(p,NQ);if(r<0 && !err)err=r;}
  else if(!used && !attach_held[p] && attach_rx[p])detach_port(p);
 }
 return err;
}
static int op_drop_port(struct table *t,int port){for(int k=0;k<NCTX;k++)if(t->ctx[k].port==port)bzero_(&t->ctx[k],sizeof(t->ctx[k]));return 0;}
/* Contexts of the port are withdrawn (published) before the callbacks go. */
static void detach_port(int port) {
 del_fn dr=(del_fn)USFP_RM_RX_CB,dt=(del_fn)USFP_RM_TX_CB;
 for(int q=0;q<attach_rx[port];q++){if(rx_handles[port][q])dr(port,q,rx_handles[port][q]);rx_handles[port][q]=0;}
 for(int q=0;q<attach_tx[port];q++){if(tx_handles[port][q])dt(port,q,tx_handles[port][q]);tx_handles[port][q]=0;}
 attach_rx[port]=attach_tx[port]=0;
}
int xgsproto_detach_port(int port) {
 if(port<0 || port>=NPORT)return -1;
 int r=wlock();if(r)return r;
 struct table *t=table_stage();if(!t){wunlock();return -6;}
 attach_held[port]=0;op_drop_port(t,port);int p=!txn_open;if(p)table_commit();
 wunlock();
 if(p)ports_sync();
 return 0;
}
/* Withdraws the offload contexts; passthrough is a separate function and keeps its table and the
 * callbacks of its ports. */
int xgsproto_detach(void) {
 recap_on=0;
 int r=xgsproto_disable();if(r)return r;
 if(host_port>=0){del_fn dt=(del_fn)USFP_RM_TX_CB;for(int q=0;q<host_nq;q++){if(host_handles[q])dt(host_port,q,host_handles[q]);host_handles[q]=0;}host_port=-1;}
 bzero_(attach_held,sizeof attach_held);ports_sync();
 return 0;
}
#ifndef ADAPTER_NO_CTL
static void mac_dump(int fd);
#endif
static int dump_to(int fd) {
 char line[512];int len;const struct table *tb=__atomic_load_n(&cur_table,__ATOMIC_ACQUIRE);
 len=snprintf(line,sizeof(line),"contexts=%d host_port=%d recap=%d attached=",tb->nvalid,host_port,recap_on);write(fd,line,len);
 for(int p=0;p<NPORT;p++)if(attach_rx[p]){len=snprintf(line,sizeof(line),"%d:%d.%d ",p,attach_rx[p],attach_tx[p]);write(fd,line,len);}
 write(fd,"\n",1);
 for(int k=0;k<NCTX;k++){const struct ctx *c=&tb->ctx[k];const struct ctr *cc=&xgsproto_ctr[k];if(!c->valid)continue;
  len=snprintf(line,sizeof(line),"CTX %d kind=%d fam=%d port=%d dsa=%d vlan=%d sid=%u peer=%012lx local=%012lx tag=%012lx rx=%lu tx=%lu rej=%lu host=%lu pp=%d\n",
   k,c->kind,c->fam,c->port,c->dsa,c->vlan,c->sid,c->peer,c->local,c->tag,cc->rx,cc->tx,cc->rej,cc->host,c->pp);write(fd,line,len);}
 len=snprintf(line,sizeof(line),"RETAG ports=%x forged=%lu restored=%lu unrestored=%lu\n",tb->retag,xgsproto_forged,xgsproto_restored,xgsproto_unrestored);write(fd,line,len);
 for(int d=0;d<3;d++)for(int q=0;q<16;q++) {
  struct qstat *s=&xgsproto_stats[d][q];if(!s->packets)continue;
  len=snprintf(line,sizeof(line),"%s q%d packets=%lu ipv4=%lu ppp=%lu other=%lu bad=%lu converted=%lu skipped=%lu rejected=%lu\n",d==2?"HOST":d?"TX":"RX",q,s->packets,s->ip,s->ppp,s->other,s->bad,s->converted,s->skipped,s->rejected);write(fd,line,len);
  for(int k=0;k<2;k++){u8 *p=k?s->frame:s->mbuf;int at=0;for(int i=0;i<128;i++)at+=snprintf(line+at,sizeof(line)-at,"%02x",p[i]);line[at++]='\n';write(fd,line,at);}
 }
 for(int k=0;k<8;k++){len=snprintf(line,sizeof(line),"HOSTSRC port=%d bare_peer_ipv4=%lu other_ipv4=%lu non_ipv4=%lu\n",k,xgsproto_host_src[k][0],xgsproto_host_src[k][1],xgsproto_host_src[k][2]);write(fd,line,len);}
 aq_dump(fd);
 hq_dump(fd);
#ifndef ADAPTER_NO_CTL
 mac_dump(fd);
#endif
 return 0;
}
int xgsproto_dump(void) {
 int fd=npu_open("/tmp/proto-dump.txt",NPU_O_WRONLY|NPU_O_CREAT|NPU_O_TRUNC|NPU_O_NOFOLLOW|NPU_O_CLOEXEC,0600);if(fd<0)return -1;
 dump_to(fd);close(fd);return 0;
}

#ifndef ADAPTER_NO_CTL
#include "ctl.c"
#include "macmode.c"
#include "agent_init.c"
#endif
