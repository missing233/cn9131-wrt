/* Egress queue management of the line ports (DPDK 1..4, PP2): per (TX queue, lcore) a self-tuned PMD
 * byte budget (as BQL) and flow queues with CoDel (as fq_codel), served from the RX poll of the same
 * lcore. Everything of an instance is touched by its own lcore only. */
#define AQ_PORT0 1
#define AQ_NPORT 4
#define AQ_NQ 4
#define AQ_NL 4                 /* lcores 0..3: the NPU has four cores */
#define AQ_SLOTS 1024           /* frames one instance may hold */
#define AQ_FLOWS 256
#define AQ_NONE 0xffff
#define AQ_BURST 32
#define AQ_QUANTUM 1514
#define AQ_LIMIT_MIN 3028       /* two full frames; grows on demand */
#define AQ_LIMIT_MAX (1u<<20)
#define AQ_RING 2048            /* >= the PMD shadow queue */
#define AQ_PMD_US 500           /* time of line rate the PMD may hold */
/* mrvl_txq (DPDK 19.11 mrvl_ethdev.c): queue_id +8, port_id +0xc, shadow_txqs[lcore] +0x18, 0xc010 each;
 * shadow: size +8, num_to_release +0xa (done by the hardware, not yet returned to the pool). */
#define MRVL_TXQ_QID 0x8
#define MRVL_TXQ_PORT 0xc
#define MRVL_SQ0 0x18
#define MRVL_SQ_STRIDE 0xc010
/* rte_eth_dev (DPDK 19.11): tx_pkt_burst +8, data +0x18, dev_ops +0x28; eth_dev_ops: dev_start is the second entry.
 * rte_eth_dev_start() is the only caller of dev_ops->dev_start, and mrvl_dev_start writes the PMD burst back. */
#define ETH_DEV_OPS 0x28
#define OPS_DEV_START 1
#define MRVL_OPS_SIZE 0x2f0
typedef u16 (*aq_burst_fn)(void *,struct mbuf **,u16);
typedef int (*aq_start_fn)(void *);

struct aq_slot { struct mbuf *m; u64 ts; u16 next,len; u8 port,pad[3]; };
struct aq_flow { u16 head,tail,next; u8 list,dropping; int deficit; u32 backlog,count,lastcount; u64 first_above,drop_next; };
struct aq_stat { u64 queued,bypass,sent,drop_codel,drop_full,drop_pmd,starved,max_backlog,marked; };
/* Flow queues with CoDel over a pool of frame slots. Times are in the unit of the owner's clock. */
struct fq {
 struct aq_slot *slot; u16 *free_head; u32 *nfree;
 struct aq_flow *flow; u32 nflow,limit;
 u16 new_head,new_tail,old_head,old_tail;
 u32 backlog,backlog_bytes,listed;
 u64 target,interval,drop_bytes; int quantum;
 u8 fifo,ecn,tport,thin;          /* one queue with tail drop; mark CE instead of dropping; port of the frame last taken; see aq_overlimit */
 struct aq_stat st;
};
struct aq {
 void *txq; u8 *sq; int port,q,lc;
 /* frames the PMD holds: lengths in send order, oldest at ring[rhead] */
 u16 ring[AQ_RING]; u32 rhead,rn,inflight,limit;
 u64 win_end; u32 win_min; int win_starved;
 /* drain rate: bytes and time of the intervals in which the PMD queue never ran dry */
 u32 cap,gen; u64 t_obs,rwin_end,rbytes,rticks; int rstarved;
 struct aq_slot slot[AQ_SLOTS]; u16 free_head; u32 nfree;
 struct aq_flow flow[AQ_FLOWS];
 struct fq fq;
};
static struct aq aq_inst[AQ_NPORT][AQ_NQ][AQ_NL];
static aq_burst_fn aq_pmd;
static u32 aq_ports;            /* installed, bit per DPDK port */
static u32 aq_active[AQ_NL];    /* instances with a backlog, bit per port*AQ_NQ+q */
static u8 aq_seen[AQ_NL];       /* lcores that poll a line port, and so serve their backlog */
static u64 aq_target,aq_interval,aq_window,aq_pmd_time,aq_rwin;
static u32 aq_gen[AQ_NPORT];    /* bumped by each port start; instances reset on their own lcore */
static u32 aq_seed;
static u64 aq_ops[MRVL_OPS_SIZE/8];   /* mrvl_ops with dev_start wrapped */
static u64 aq_starts;
u64 xgsproto_aqm_rx_cb_failed;

#define USFP_MRVL_TX_BURST 0x511308UL
#define USFP_LCORE_TPOFF 0x10   /* per_lcore__lcore_id: TLS offset 0, aarch64 TCB 16 */
#define AQ_MRVL_TX_BURST ((aq_burst_fn)USFP_MRVL_TX_BURST)
#define USFP_MRVL_OPS 0x57c658UL        /* mrvl_ops, .rodata */
#define USFP_MRVL_DEV_START 0x50e658UL
#define AQ_MRVL_OPS ((u64 *)USFP_MRVL_OPS)
#define AQ_MRVL_DEV_START USFP_MRVL_DEV_START
static u64 aq_now(void){u64 c;__asm__ volatile("mrs %0, cntvct_el0":"=r"(c));return c;}
static u64 aq_hz(void){u64 f;__asm__ volatile("mrs %0, cntfrq_el0":"=r"(f));return f;}
static int aq_lcore(void){u64 tp;__asm__("mrs %0, tpidr_el0":"=r"(tp));return (int)*(u32 *)(tp+USFP_LCORE_TPOFF);}
static void aq_free(struct mbuf **m,unsigned n){if(n)dx_free(m,n);}
static u8 *aq_dev(int p){return (u8 *)(USFP_ETH_DEVICES+(u64)p*USFP_ETH_DEV_STRIDE);}
static void *aq_add_rx(int p,int q,void *fn){return ((add_fn)USFP_ADD_RX_CB)((u16)p,(u16)q,fn,0);}

/* Flow of a frame: 5-tuple of IPv4/IPv6 under VLAN tags and PPPoE, the inner IPv4 of 4in6, the SPI of ESP;
 * the MAC pair and type otherwise. */
static u32 aq_mix(u32 h,u32 v){h^=v;h*=0x9e3779b1u;return h^(h>>15);}
static u32 aq_hash(const struct mbuf *m,int o){
 const u8 *p=(const u8 *)m->buf_addr+m->data_off;int n=m->data_len;u32 h=aq_seed;
 if(n<o+2)return h;
 u16 et=get16(p+o);
 while((et==0x8100 || et==0x88a8) && o+6<=n){o+=4;et=get16(p+o);}
 o+=2;
 if(et==0x8864 && o+8<=n){u16 pp=get16(p+o+6);o+=8;et=pp==0x21?0x0800:pp==0x57?0x86dd:0;}
 int l4=-1,pr=0;
 if(et==0x86dd && o+40<=n){
  for(int i=8;i<40;i+=4)h=aq_mix(h,get32(p+o+i));
  pr=p[o+6];o+=40;
  if(pr==4 && o+20<=n)et=0x0800;else l4=o;
 }
 if(et==0x0800 && o+20<=n){
  int ihl=(p[o]&15)*4;pr=p[o+9];
  h=aq_mix(aq_mix(h,get32(p+o+12)),get32(p+o+16));
  l4=(get16(p+o+6)&0x3fff) || ihl<20 ? -1 : o+ihl;
 } else if(l4<0)return aq_mix(aq_mix(aq_mix(h,get32(p)),get32(p+6)),et);
 h=aq_mix(h,(u32)pr);
 if(l4>=0 && l4+4<=n && (pr==6 || pr==17 || pr==50))h=aq_mix(h,get32(p+l4));
 return h;
}

/* IP header under the tags and PPPoE, the inner IPv4 of 4in6: its offset and version, 0 when there is none.
 * o: offset of the first type field (12; 16 behind a DSA tag). */
static int fq_l3(const u8 *p,int n,int o,int *ver){
 if(n<o+2)return 0;
 u16 et=get16(p+o);
 while((et==0x8100 || et==0x88a8) && o+6<=n){o+=4;et=get16(p+o);}
 o+=2;
 if(et==0x8864 && o+8<=n){u16 pp=get16(p+o+6);o+=8;et=pp==0x21?0x0800:pp==0x57?0x86dd:0;}
 if(et==0x86dd && o+40<=n){if(p[o+6]!=4 || o+60>n){*ver=6;return o;}o+=40;et=0x0800;}
 if(et==0x0800 && o+20<=n){*ver=4;return o;}
 return 0;
}
static void fq_tos(u8 *ip,u8 tos){
 u32 c=(u32)(u16)~get16(ip+10)+(u16)~get16(ip)+(u32)(ip[0]<<8|tos);
 ip[1]=tos;put16(ip+10,finish(c));
}
/* CE on an ECN-capable frame: 1 marked (or already), 0 not ECT. */
static int fq_ce(struct mbuf *m,int port){
 u8 *p=(u8 *)m->buf_addr+m->data_off;int ver=0,o=fq_l3(p,m->data_len,port?12:16,&ver);
 if(!o)return 0;
 if(ver==4){if(!(p[o+1]&3))return 0;if((p[o+1]&3)!=3)fq_tos(p+o,p[o+1]|3);return 1;}
 if(!(p[o+1]&0x30))return 0;
 p[o+1]|=0x30;return 1;
}
static void fq_wash(struct mbuf *m,int port){
 u8 *p=(u8 *)m->buf_addr+m->data_off;int ver=0,o=fq_l3(p,m->data_len,port?12:16,&ver);
 if(!o)return;
 if(ver==4){if(p[o+1]&0xfc)fq_tos(p+o,p[o+1]&3);}
 else{p[o]&=0xf0;p[o+1]&=0x3f;}
}
static void fq_init(struct fq *q,struct aq_slot *slot,u16 *free_head,u32 *nfree,struct aq_flow *flow,u32 nflow,u32 limit){
 bzero_(q,sizeof(*q));
 q->slot=slot;q->free_head=free_head;q->nfree=nfree;q->flow=flow;q->nflow=nflow;q->limit=limit;q->quantum=AQ_QUANTUM;
 q->new_head=q->new_tail=q->old_head=q->old_tail=AQ_NONE;
 for(u32 i=0;i<nflow;i++){bzero_(&flow[i],sizeof(flow[i]));flow[i].head=flow[i].tail=flow[i].next=AQ_NONE;}
}
static void aq_push(struct fq *a,u16 *h,u16 *t,u16 f){a->flow[f].next=AQ_NONE;if(*t==AQ_NONE)*h=f;else a->flow[*t].next=f;*t=f;}
static void aq_pop(struct fq *a,u16 *h,u16 *t){u16 f=*h;*h=a->flow[f].next;if(*h==AQ_NONE)*t=AQ_NONE;a->flow[f].next=AQ_NONE;}
static struct mbuf *aq_take(struct fq *a,struct aq_flow *f,u64 *ts,u32 *len){
 u16 s=f->head;if(s==AQ_NONE)return 0;
 struct aq_slot *e=&a->slot[s];f->head=e->next;if(f->head==AQ_NONE)f->tail=AQ_NONE;
 f->backlog-=e->len;a->backlog--;a->backlog_bytes-=e->len;*ts=e->ts;*len=e->len;a->tport=e->port;
 e->next=*a->free_head;*a->free_head=s;(*a->nfree)++;return e->m;
}
/* Over the frame limit: drop from the head of the fattest flow, up to half of its bytes (fq_codel_drop).
 * When that frees fewer than four frames no flow stands out (a flood over many flows): the next AQ_THIN
 * frames over the limit are dropped as they arrive, so the scan of all flows is not paid per frame. */
#define AQ_THIN 63
static void aq_overlimit(struct fq *a,struct mbuf **drop,int *nd){
 if(a->thin){a->thin--;return;}
 u32 mx=0;int fi=0,n0=*nd;
 for(u32 i=0;i<a->nflow;i++)if(a->flow[i].backlog>mx){mx=a->flow[i].backlog;fi=(int)i;}
 struct aq_flow *f=&a->flow[fi];u32 done=0,len;u64 ts;
 while(f->head!=AQ_NONE && *nd<AQ_BURST && (!done || done<mx/2)){drop[(*nd)++]=aq_take(a,f,&ts,&len);done+=len;a->drop_bytes+=len;a->st.drop_full++;}
 if(*nd-n0<4)a->thin=AQ_THIN;
}
/* *nd < AQ_BURST on entry; the caller flushes drop[] when it is full. o: offset of the frame's first type field. */
static void aq_enqueue(struct fq *a,struct mbuf *m,u64 now,struct mbuf **drop,int *nd,int port){
 u32 len=m->pkt_len>65535?65535:m->pkt_len;
 int full=!*a->nfree || a->backlog>=a->limit;
 if(full && !a->fifo){aq_free(drop,(unsigned)*nd);*nd=0;aq_overlimit(a,drop,nd);full=!*a->nfree || a->backlog>=a->limit;}
 if(full){drop[(*nd)++]=m;a->drop_bytes+=len;a->st.drop_full++;return;}
 u16 fi=a->fifo?0:(u16)(aq_hash(m,port?12:16)%a->nflow),s=*a->free_head;struct aq_flow *f=&a->flow[fi];struct aq_slot *e=&a->slot[s];
 *a->free_head=e->next;(*a->nfree)--;
 e->m=m;e->ts=now;e->len=(u16)len;e->next=AQ_NONE;e->port=(u8)port;
 if(f->tail==AQ_NONE)f->head=s;else a->slot[f->tail].next=s;
 f->tail=s;f->backlog+=len;a->backlog++;a->backlog_bytes+=len;a->st.queued++;
 if(a->backlog>a->st.max_backlog)a->st.max_backlog=a->backlog;
 if(!f->list){f->list=1;a->listed++;f->deficit=a->quantum;aq_push(a,&a->new_head,&a->new_tail,fi);}
}
/* CoDel (RFC 8289) per flow; the drop schedule is interval/sqrt(count). */
static u64 aq_isqrt(u64 v){u64 r=0,b=1UL<<62;while(b>v)b>>=2;while(b){if(v>=r+b){v-=r+b;r=(r>>1)+b;}else r>>=1;b>>=2;}return r;}
static u64 aq_law(const struct fq *a,u64 t,u32 count){return t+a->interval*65536/aq_isqrt((u64)(count?count:1)<<32);}
static int aq_should_drop(struct fq *a,struct aq_flow *f,u64 ts,u64 now){
 if(now-ts<a->target || a->backlog_bytes<=AQ_QUANTUM){f->first_above=0;return 0;}
 if(!f->first_above){f->first_above=now+a->interval;return 0;}
 return now>=f->first_above;
}
static struct mbuf *aq_codel(struct fq *a,struct aq_flow *f,u64 now,struct mbuf **drop,int *nd,u32 *len){
 u64 ts;struct mbuf *m=aq_take(a,f,&ts,len);
 if(!m){f->dropping=0;return 0;}
 if(a->fifo)return m;
 int d=aq_should_drop(a,f,ts,now);
 if(f->dropping){
  if(!d)f->dropping=0;
  else while(f->dropping && now>=f->drop_next && *nd<AQ_BURST){
   f->count++;
   if(a->ecn && fq_ce(m,a->tport)){a->st.marked++;f->drop_next=aq_law(a,f->drop_next,f->count);break;}
   drop[(*nd)++]=m;a->drop_bytes+=*len;a->st.drop_codel++;
   m=aq_take(a,f,&ts,len);
   if(!m){f->dropping=0;return 0;}
   if(!aq_should_drop(a,f,ts,now))f->dropping=0;else f->drop_next=aq_law(a,f->drop_next,f->count);
  }
 } else if(d && *nd<AQ_BURST){
  if(a->ecn && fq_ce(m,a->tport))a->st.marked++;
  else{
   drop[(*nd)++]=m;a->drop_bytes+=*len;a->st.drop_codel++;
   m=aq_take(a,f,&ts,len);
   if(m)aq_should_drop(a,f,ts,now);
  }
  f->dropping=1;
  u32 delta=f->count-f->lastcount;
  f->count=delta>1 && now-f->drop_next<16*a->interval ? delta : 1;
  f->lastcount=f->count;f->drop_next=aq_law(a,now,f->count);
  if(!m)return 0;
 }
 return m;
}
/* DRR over the flows, new flows first; the frame's length is returned in *len. */
static struct mbuf *aq_dequeue(struct fq *a,u64 now,struct mbuf **drop,int *nd,u32 *len){
 for(;;){
  int fresh=a->new_head!=AQ_NONE;u16 fi=fresh?a->new_head:a->old_head;
  if(fi==AQ_NONE)return 0;
  struct aq_flow *f=&a->flow[fi];
  if(f->deficit<=0){
   f->deficit+=a->quantum;
   if(fresh)aq_pop(a,&a->new_head,&a->new_tail);else aq_pop(a,&a->old_head,&a->old_tail);
   aq_push(a,&a->old_head,&a->old_tail,fi);continue;
  }
  struct mbuf *m=aq_codel(a,f,now,drop,nd,len);
  if(!m){
   if(fresh){aq_pop(a,&a->new_head,&a->new_tail);if(a->old_head!=AQ_NONE){aq_push(a,&a->old_head,&a->old_tail,fi);continue;}}
   else aq_pop(a,&a->old_head,&a->old_tail);
   f->list=0;a->listed--;if(*nd==AQ_BURST)return 0;continue;
  }
  f->deficit-=(int)*len;return m;
 }
}

static void aq_reset_budget(struct aq *a,u64 now){
 a->limit=AQ_LIMIT_MIN;a->win_end=now+aq_window;a->win_min=~0u;a->win_starved=0;
 a->cap=0;a->rbytes=a->rticks=0;a->rstarved=0;a->rwin_end=now+aq_rwin;
}
/* Cap of the PMD budget: AQ_PMD_US at the drain rate, measured per window. A window without busy time
 * in which the queue ran dry under the cap doubles it (the line got faster, or the loop is slow). */
static void aq_rate(struct aq *a,u64 now){
 u32 g=__atomic_load_n(&aq_gen[a->port-AQ_PORT0],__ATOMIC_RELAXED);
 if(a->gen!=g){a->gen=g;aq_reset_budget(a,now);}   /* a port start may change the line rate */
 if(now<a->rwin_end)return;
 if(a->rticks>=aq_rwin/4){u64 c=a->rbytes*aq_pmd_time/a->rticks;a->cap=c<AQ_LIMIT_MIN?AQ_LIMIT_MIN:c>AQ_LIMIT_MAX?AQ_LIMIT_MAX:(u32)c;}
 else if(a->rstarved){a->cap=a->cap>AQ_LIMIT_MAX/2?AQ_LIMIT_MAX:a->cap*2;}
 a->rbytes=a->rticks=0;a->rstarved=0;a->rwin_end=now+aq_rwin;
}
static u32 aq_budget(const struct aq *a){return a->cap && a->cap<a->limit?a->cap:a->limit;}
/* One PMD call: the PMD reaps the hardware's completions, then queues m[0..n); it then holds shadow
 * size - num_to_release frames. Frames enter only here, so old frames still held mean the queue was busy
 * since the previous call, and what left meanwhile is what the line took. A pause-paced port (PHY rate
 * adaptation) drains in MAC-speed bursts; summed over such intervals they average out to the line rate. */
static u16 aq_xmit(struct aq *a,struct mbuf **m,u16 n,u64 now){
 u32 was=a->rn,done=0;
 u16 s=aq_pmd(a->txq,m,n);
 for(u16 i=0;i<s && a->rn<AQ_RING;i++){u32 l=m[i]->pkt_len>65535?65535:m[i]->pkt_len;a->ring[(a->rhead+a->rn)%AQ_RING]=(u16)l;a->rn++;a->inflight+=l;}
 u16 size=*(volatile u16 *)(a->sq+8),rel=*(volatile u16 *)(a->sq+0xa);
 u32 held=size>rel?(u32)(size-rel):0;
 while(a->rn>held){done+=a->ring[a->rhead];a->inflight-=a->ring[a->rhead];a->rhead=(a->rhead+1)%AQ_RING;a->rn--;}
 if(was && a->rn>s){a->rbytes+=done;a->rticks+=now-a->t_obs;}
 a->t_obs=now;
 return s;
}
/* Budget of the PMD queue (dynamic queue limits): +50% when the queue ran dry while frames waited here,
 * -half of the smallest margin seen over a window without that. */
static void aq_tune(struct aq *a,u64 now,int sent_before){
 if(!a->rn && sent_before){
  a->fq.st.starved++;a->win_starved=1;if(a->cap && a->cap<=a->limit)a->rstarved=1;a->limit+=a->limit/2;if(a->limit>AQ_LIMIT_MAX)a->limit=AQ_LIMIT_MAX;
 } else if(a->inflight<a->win_min)a->win_min=a->inflight;
 if(now>=a->win_end){
  if(!a->win_starved && a->win_min!=~0u){a->limit-=a->win_min/2;if(a->limit<AQ_LIMIT_MIN)a->limit=AQ_LIMIT_MIN;}
  a->win_end=now+aq_window;a->win_min=~0u;a->win_starved=0;
 }
}
static void aq_serve(struct aq *a,u64 now){
 struct mbuf *out[AQ_BURST],*drop[AQ_BURST];int nd=0;
 if(a->rn)aq_xmit(a,out,0,now);   /* collects the hardware's completions */
 aq_rate(a,now);
 aq_tune(a,now,a->fq.st.sent+a->fq.st.bypass!=0);
 u32 lim=aq_budget(a);
 while(a->fq.backlog && a->inflight<lim){
  u16 k=0;u32 bytes=a->inflight,len;struct mbuf *m;
  while(k<AQ_BURST && bytes<lim && nd<AQ_BURST && (m=aq_dequeue(&a->fq,now,drop,&nd,&len))){out[k++]=m;bytes+=len;}
  if(nd==AQ_BURST){aq_free(drop,AQ_BURST);nd=0;}
  if(!k)continue;
  u16 s=aq_xmit(a,out,k,now);
  a->fq.st.sent+=s;
  if(s<k){aq_free(out+s,k-s);a->fq.st.drop_pmd+=k-s;break;}
 }
 aq_free(drop,(unsigned)nd);
 u32 bit=1u<<((a->port-AQ_PORT0)*AQ_NQ+a->q);
 if(a->fq.backlog)aq_active[a->lc]|=bit;else aq_active[a->lc]&=~bit;
}
static struct aq *aq_of(void *txq){
 int lc=aq_lcore();
 if(lc<0 || lc>=AQ_NL || !aq_seen[lc])return 0;
 int p=*(int *)((u8 *)txq+MRVL_TXQ_PORT)-AQ_PORT0,q=*(int *)((u8 *)txq+MRVL_TXQ_QID);
 if(p<0 || p>=AQ_NPORT || q<0 || q>=AQ_NQ)return 0;
 struct aq *a=&aq_inst[p][q][lc];
 return a->txq==txq?a:0;
}
/* Line AQM of a burst. Returns n: every frame is sent, queued or freed here, except on the
 * pass-through paths, which keep the PMD's contract (the caller frees [returned, n)). */
static u16 aq_line(void *txq,struct mbuf **pkts,u16 n){
 struct aq *a=n?aq_of(txq):0;
 if(!a)return aq_pmd(txq,pkts,n);
 u16 all=n;
 u64 now=aq_now();
 aq_rate(a,now);
 u32 lim=aq_budget(a);
 if(!a->fq.backlog && a->inflight<lim){
  u16 k=0;u32 bytes=a->inflight;
  while(k<n && bytes<lim){bytes+=pkts[k]->pkt_len;k++;}
  u16 s=aq_xmit(a,pkts,k,now);
  a->fq.st.bypass+=s;
  if(k==n)return s;
  if(s<k){aq_free(pkts+s,k-s);a->fq.st.drop_pmd+=k-s;}
  pkts+=k;n-=k;
 }
 struct mbuf *drop[AQ_BURST];int nd=0;
 for(u16 i=0;i<n;i++){aq_enqueue(&a->fq,pkts[i],now,drop,&nd,a->port);if(nd==AQ_BURST){aq_free(drop,AQ_BURST);nd=0;}}
 aq_free(drop,(unsigned)nd);
 aq_serve(a,now);
 return all;
}
#include "shape.c"
/* PMD burst of an installed line port: the shapers of the port first, the line AQM behind them. */
static u16 aq_burst(void *txq,struct mbuf **pkts,u16 n){
 int port=*(int *)((u8 *)txq+MRVL_TXQ_PORT);
 if(!n || !(__atomic_load_n(&sh_txmask,__ATOMIC_RELAXED)>>port&1))return aq_line(txq,pkts,n);
 u16 k=sh_egress(port,txq,pkts,n);
 if(k==SH_NOHIT)return aq_line(txq,pkts,n);
 u16 s=k?aq_line(txq,pkts,k):0;
 if(s<k){aq_free(pkts+s,k-s);sh_drop_pmd+=k-s;}
 return n;
}
/* dev_start of the installed ports: every port start (USFP restarts a port on a link speed change) leaves
 * aq_burst in place before rte_eth_dev_start returns. The scatter-gather burst, if the PMD picks it, stays. */
static int aq_dev_start(void *dev){
 int r=((aq_start_fn)AQ_MRVL_DEV_START)(dev);
 aq_burst_fn *slot=(aq_burst_fn *)((u8 *)dev+8);
 if(!r && *slot==AQ_MRVL_TX_BURST){
  if((u8 *)dev!=aq_dev(0)){__atomic_store_n(slot,aq_burst,__ATOMIC_RELEASE);aq_starts++;}
  else if(sh_wrapped0)__atomic_store_n(slot,sh_burst0,__ATOMIC_RELEASE);
 }
 if(!r)for(int p=AQ_PORT0;p<AQ_PORT0+AQ_NPORT;p++)if(aq_dev(p)==(u8 *)dev)__atomic_fetch_add(&aq_gen[p-AQ_PORT0],1,__ATOMIC_RELAXED);
 return r;
}
/* RX callback on every line port queue: the poll of each worker serves that worker's backlog. */
static u16 aq_rx_tick(u16 port,u16 q,struct mbuf **pkts,u16 n,u16 max,void *arg){
 (void)q;(void)arg;
 int lc=aq_lcore();
 if(lc<0 || lc>=AQ_NL)return n;
 if(!aq_seen[lc])__atomic_store_n(&aq_seen[lc],1,__ATOMIC_RELAXED);
 if(__atomic_load_n(&sh_on,__ATOMIC_RELAXED))n=sh_tick(port,lc,pkts,n,max);
 u32 m=aq_active[lc];
 if(m){u64 now=aq_now();while(m){int b=__builtin_ctz(m);m&=m-1;aq_serve(&aq_inst[b/AQ_NQ][b%AQ_NQ][lc],now);}}
 return n;
}
/* Wraps the PMD burst and dev_start of port p once USFP has set its queues up. 0 installed (or already),
 * -9 not ready, -4 the burst is not the mrvl PMD's (taken by someone else), -5 queue layout unexpected,
 * -6 dev_ops are not mrvl_ops with mrvl_dev_start. */
static int aq_install(int p){
 if(aq_ports&(1u<<p))return 0;
 u8 *dev=aq_dev(p);u64 data=*(u64 *)(dev+0x18);
 if(!data)return -9;
 aq_burst_fn *slot=(aq_burst_fn *)(dev+8);
 if(*slot!=AQ_MRVL_TX_BURST)return -4;
 u64 **ops=(u64 **)(dev+ETH_DEV_OPS);
 if(*ops!=aq_ops && (*ops!=AQ_MRVL_OPS || AQ_MRVL_OPS[OPS_DEV_START]!=AQ_MRVL_DEV_START))return -6;
 int nrx=*(u16 *)(data+0x50),ntx=*(u16 *)(data+0x52);void **txq=*(void ***)(data+0x48);
 if(nrx<1 || ntx<1 || !txq)return -9;
 if(ntx>AQ_NQ || nrx>AQ_NQ)return -5;
 for(int q=0;q<ntx;q++){
  if(!txq[q])return -9;
  if(*(int *)((u8 *)txq[q]+MRVL_TXQ_QID)!=q || *(int *)((u8 *)txq[q]+MRVL_TXQ_PORT)!=p)return -5;
 }
 if(!aq_target){u64 hz=aq_hz();aq_target=hz/200;aq_interval=hz/10;aq_window=hz;aq_pmd_time=hz/1000000*AQ_PMD_US;aq_rwin=hz/100;aq_seed=(u32)aq_now()|1;}
 aq_pmd=AQ_MRVL_TX_BURST;
 for(int q=0;q<ntx;q++)for(int lc=0;lc<AQ_NL;lc++){
  struct aq *a=&aq_inst[p-AQ_PORT0][q][lc];bzero_(a,sizeof(*a));
  a->sq=(u8 *)txq[q]+MRVL_SQ0+(u64)lc*MRVL_SQ_STRIDE;a->port=p;a->q=q;a->lc=lc;
  a->gen=aq_gen[p-AQ_PORT0];aq_reset_budget(a,aq_now());
  for(int i=0;i<AQ_SLOTS;i++)a->slot[i].next=(u16)(i+1<AQ_SLOTS?i+1:AQ_NONE);
  a->nfree=AQ_SLOTS;
  fq_init(&a->fq,a->slot,&a->free_head,&a->nfree,a->flow,AQ_FLOWS,AQ_SLOTS);
  a->fq.target=aq_target;a->fq.interval=aq_interval;
  __atomic_store_n(&a->txq,txq[q],__ATOMIC_RELEASE);   /* aq_of() matches only a finished instance */
 }
 for(int q=0;q<nrx;q++)if(!aq_add_rx(p,q,(void *)aq_rx_tick))xgsproto_aqm_rx_cb_failed++;
 if(!aq_ops[OPS_DEV_START]){for(int i=0;i<MRVL_OPS_SIZE/8;i++)aq_ops[i]=AQ_MRVL_OPS[i];aq_ops[OPS_DEV_START]=(u64)aq_dev_start;}
 __atomic_store_n(ops,aq_ops,__ATOMIC_RELEASE);   /* before the burst: a start from now on puts it back */
 __atomic_store_n(slot,aq_burst,__ATOMIC_RELEASE);
 aq_ports|=1u<<p;
 return 0;
}
/* Control thread, every loop: installs each line port when it is ready. */
void xgsproto_aqm_start(void){
 sh_house();
 if(aq_ports==((1u<<AQ_NPORT)-1)<<AQ_PORT0)return;
 for(int p=AQ_PORT0;p<AQ_PORT0+AQ_NPORT;p++)aq_install(p);
}
static void aq_dump(int fd){
 u32 hooked=0;for(int p=AQ_PORT0;p<AQ_PORT0+AQ_NPORT;p++)if(*(aq_burst_fn *)(aq_dev(p)+8)==aq_burst)hooked|=1u<<p;
 char line[400];int len=snprintf(line,sizeof(line),"AQM ports=%x hooked=%x starts=%lu rx_cb_failed=%lu\n",aq_ports,hooked,aq_starts,xgsproto_aqm_rx_cb_failed);write(fd,line,len);
 for(int p=0;p<AQ_NPORT;p++)for(int q=0;q<AQ_NQ;q++)for(int lc=0;lc<AQ_NL;lc++){
  struct aq *a=&aq_inst[p][q][lc];struct aq_stat *s=&a->fq.st;
  if(!a->txq || !(s->bypass|s->queued))continue;
  len=snprintf(line,sizeof(line),"AQM port=%d q=%d lcore=%d limit=%u cap=%u inflight=%u backlog=%u bypass=%lu queued=%lu sent=%lu drop_codel=%lu drop_full=%lu drop_pmd=%lu starved=%lu max_backlog=%lu\n",
   a->port,a->q,lc,a->limit,a->cap,a->inflight,a->fq.backlog,s->bypass,s->queued,s->sent,s->drop_codel,s->drop_full,s->drop_pmd,s->starved,s->max_backlog);
  write(fd,line,len);
 }
 sh_dump(fd);
}
