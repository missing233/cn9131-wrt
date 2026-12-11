/* Shapers of the sqm npu.qos script (included by aqm.c). A shaper is one interface and direction: flow
 * queues with CoDel per lcore behind a rate all lcores share. Egress frames are taken in the PMD burst,
 * ingress frames in the RX callback; both are released from the RX poll of the lcore that queued them.
 * Queues and slots belong to one lcore; the control thread writes the parameters word by word and
 * publishes the key table. cake diffserv3/diffserv4: one tin per class, picked as sch_cake does. */
#define SH_N 16
#define SH_KEYS 4
#define SH_PK 8                 /* keys of one port and direction */
#define SH_NPORT 5
#define SH_FLOWS 1024
#define SH_TINS 4               /* 0 best effort; diffserv: 1 bulk, 2 video, 3 voice */
#define SH_TFLOWS 256           /* flow queues of tins 1..3 */
#define SH_SLOTS 1365           /* frames one lcore may hold over all shapers: 3 lcores within the 4096 added to the WIRE pool */
#define SH_LIMIT 1024           /* of one shaper on one lcore */
#define SH_NOHIT 0xffff
#define SH_BURST_NS 1000000UL   /* credit an idle shaper keeps */
#define SH_ALIVE_NS 1000000L
#define SH_DROP_AHEAD_NS 16000000UL   /* dropped frames are charged (SH_F_INGRESS) while the rate is booked less than this ahead */
#define SH_F_ECN 1
#define SH_F_WASH 2
#define SH_F_INGRESS 4          /* dropped frames are charged too (cake "ingress") */
#define SH_F_DS 0x30            /* bits 4-5: 1 diffserv3, 2 diffserv4 */
#define SH_F_KNOWN 0x37
#define SH_K_PLAIN 1
#define SH_K_SID 2
#define SH_K_TUN 3

struct sh_cfg { u32 on,gen; u8 dir,group,mode,cell,flags,ds,tins; int adj; u32 mpu,quantum; u64 npb,target,interval,bps; };   /* npb: ns per byte << 16 */
struct sh_key { u8 id,kind,anycode,used,port; u16 sid; u32 dmask; int code; u8 tun[16]; };   /* dmask: DSA ports (bit per port), 0 any */
struct sh_tab { u8 n[2][SH_NPORT]; struct sh_key k[2][SH_NPORT][SH_PK]; };
struct shq { struct fq fq; u32 gen; u8 rxport,tin; u64 v,frac,bytes; };
struct sh_q0 { struct shq h; struct aq_flow flow[SH_FLOWS]; };
struct sh_qt { struct shq h; struct aq_flow flow[SH_TFLOWS]; };
struct sh_lc { u64 seq; u32 act,nheld; u16 free_head; u32 nfree; void *txq[SH_NPORT];
 /* received frames that gave their place in a full burst to released ones: first in the next burst of the port */
 u8 nh[SH_NPORT]; struct mbuf *hold[SH_NPORT][AQ_BURST];
 struct aq_slot slot[SH_SLOTS]; } __attribute__((aligned(64)));
struct sh_pub { u64 v; u32 n; };

static struct sh_cfg sh_c[SH_N];
static struct sh_q0 sh_q[SH_N][AQ_NL];             /* tin 0 */
static struct sh_qt sh_t[SH_N][AQ_NL][SH_TINS-1];   /* tins 1..3 */
static struct shq *sh_qp(int s,int lc,int t){return t?&sh_t[s][lc][t-1].h:&sh_q[s][lc].h;}
static struct sh_lc sh_l[AQ_NL];
static struct sh_pub sh_pub[SH_N*SH_TINS][AQ_NL];   /* per tin (shaper*SH_TINS+tin) and lcore: fair-share clock and listed flows while it has a backlog */
static u64 sh_tc[SH_N][SH_TINS];            /* per group and tin: its schedule (sch_cake time_next_packet of the tin) */
static u64 sh_seen[AQ_NL];                  /* last poll */
static u64 sh_tn[SH_N];                     /* per group: when the next frame may leave */
static u64 sh_tf[SH_N];                     /* SH_F_INGRESS: the same, counting sent frames only and at 2/3 of the rate */
static struct sh_tab sh_tabs[2];
static const struct sh_tab *sh_cur=&sh_tabs[0];
static u64 sh_snap[AQ_NL];
static struct sh_key sh_stage[SH_N][SH_KEYS],sh_live[SH_N][SH_KEYS];   /* staged; as of the last commit that passed */
static u8 sh_off[SH_N];
static u32 sh_txmask,sh_rxmask,sh_on;
static int sh_wrapped0,sh_rx0_n,sh_rx0_want,sh_ready;
static void *sh_rx0_h[AQ_NQ];
static u64 sh_lc0,sh_drop_pmd;
static u16 sh_burst0(void *txq,struct mbuf **pkts,u16 n);
static int aq_dev_start(void *dev);
static u16 sh_rx0(u16 port,u16 q,struct mbuf **pkts,u16 n,u16 max,void *arg);

#define USFP_ADD_FIRST_RX_CB 0x4da640UL
static u64 sh_mult;             /* ns per tick << 32 */
static u64 sh_now(void){return (u64)(((__uint128_t)aq_now()*sh_mult)>>32);}
static void *sh_add_first_rx(int q,void *fn){return ((add_fn)USFP_ADD_FIRST_RX_CB)(0,(u16)q,fn,0);}
static void sh_rm_rx(int q,void *h){((del_fn)USFP_RM_RX_CB)(0,(u16)q,h);}
static void sh_pause(void){usleep(100);}

/* Reader side of the key table, as the context table of adapter.c: odd while inside. */
static const struct sh_tab *sh_enter(struct sh_lc *L){
 __atomic_store_n(&L->seq,L->seq+1,__ATOMIC_RELAXED);
 __atomic_thread_fence(__ATOMIC_SEQ_CST);
 return __atomic_load_n(&sh_cur,__ATOMIC_ACQUIRE);
}
static void sh_leave(struct sh_lc *L){__atomic_store_n(&L->seq,L->seq+1,__ATOMIC_RELEASE);}

/* Shaper of a frame on the wire of port, -1 none. The most specific key is first in the table. On DPDK 0
 * only FROM_CPU and FORWARD frames are looked at. */
static int sh_match(const struct sh_tab *t,int dir,int port,const struct mbuf *m){
 int nk=t->n[dir][port];
 if(!nk)return -1;
 const u8 *p=(const u8 *)m->buf_addr+m->data_off;int n=m->data_len,dsa=-1,code=0,pri,h;
 if(n<18)return -1;
 /* never held or dropped: 802.1D/802.1AB link-local groups (STP, LACP, LLDP), ARP, slow protocols, EAPOL,
  * PPPoE discovery, PPP control protocols, IPv6 neighbour discovery */
 if(p[0]==0x01 && p[1]==0x80 && p[2]==0xc2 && !(p[3]|p[4]) && p[5]<0x30)return -1;
 if(port==0){int mode=p[12]&0xc0;if(mode!=0x40 && mode!=0xc0)return -1;h=w_parse(0,m,p,mode,&dsa,&code,&pri);}
 else h=w_parse(port,m,p,0,&dsa,&code,&pri);
 if(h<0)return -1;
 int o=12+h;u16 et=n>=o+2?get16(p+o):0,sid=0;const u8 *tun=0;
 o+=2;
 if(et==0x0806 || et==0x8809 || et==0x88cc || et==0x888e || et==0x8863)return -1;
 if(et==0x8864 && n>=o+8){
  u16 pp=get16(p+o+6);
  if(pp!=0x21 && pp!=0x57)return -1;
  sid=get16(p+o+2);et=pp==0x57?0x86dd:0;o+=8;
 }
 if(et==0x86dd && n>=o+40){
  if(p[o+6]==4)tun=p+o+(dir?8:24);
  else if(p[o+6]==58 && n>o+40 && (u8)(p[o+40]-133)<5)return -1;
 }
 for(int i=0;i<nk;i++){
  const struct sh_key *k=&t->k[dir][port][i];
  if(k->dmask && (dsa<0 || !(k->dmask>>dsa&1)))continue;
  if(!k->anycode && k->code!=code)continue;
  if(k->kind==SH_K_TUN){if(!tun || !eq16(tun,k->tun))continue;}
  else if(k->kind==SH_K_SID && sid!=k->sid)continue;
  return k->id;
 }
 return -1;
}

/* Bytes the line carries for a frame of len (cake: overhead, mpu, then cell framing). */
static u32 sh_wire(const struct sh_cfg *c,u32 len){
 int l=(int)len+c->adj;
 if(l<(int)c->mpu)l=(int)c->mpu;
 if(l<1)l=1;
 if(c->cell==1)l=(l+47)/48*53;
 else if(c->cell==2)l+=(l+63)/64;
 return (u32)l;
}
static int sh_is_on(const struct sh_cfg *c){return (int)__atomic_load_n(&c->on,__ATOMIC_RELAXED);}
static int sh_open(const struct sh_cfg *c,u64 now){
 return !sh_is_on(c) || __atomic_load_n(&sh_tn[c->group],__ATOMIC_RELAXED)<=now ||
        ((c->flags&SH_F_INGRESS) && __atomic_load_n(&sh_tf[c->group],__ATOMIC_RELAXED)<=now);
}
/* drop: wire bytes of frames dropped on a shaper with SH_F_INGRESS (cake "ingress": they did cross the
 * bottleneck). They book the rate only so far ahead, and sh_tf keeps 2/3 of the rate for what is sent: a flood
 * the drops do not slow down cannot close the shaper. */
static const u8 sh_share[SH_TINS]={0,4,1,2};   /* share of the rate as a shift: best effort all of it, bulk 1/16, video 1/2, voice 1/4 */
static void sh_charge(const struct sh_cfg *c,struct shq *q,u32 wire,u64 now,int drop){
 if(!sh_is_on(c))return;
 u64 x=(u64)wire*c->npb+q->frac,cost=x>>16,floor=now>SH_BURST_NS?now-SH_BURST_NS:0,t=__atomic_load_n(&sh_tn[c->group],__ATOMIC_RELAXED),nt;
 if(drop && t>now+SH_DROP_AHEAD_NS)return;
 q->frac=x&0xffff;q->bytes+=wire;
 do nt=(t<floor?floor:t)+cost;while(!__atomic_compare_exchange_n(&sh_tn[c->group],&t,nt,1,__ATOMIC_RELAXED,__ATOMIC_RELAXED));
 if(c->tins){
  /* the tin's schedule, as cake_advance_shaper moves it: behind now it advances by the frame at the tin's rate,
   * else it is at least that far ahead of now */
  u64 *tc=&sh_tc[c->group][q->tin],cc=cost<<sh_share[q->tin];
  t=__atomic_load_n(tc,__ATOMIC_RELAXED);
  do nt=t<now?t+cc:t<now+cc?now+cc:t;while(!__atomic_compare_exchange_n(tc,&t,nt,1,__ATOMIC_RELAXED,__ATOMIC_RELAXED));
 }
 if(drop || !(c->flags&SH_F_INGRESS))return;
 cost+=cost>>1;t=__atomic_load_n(&sh_tf[c->group],__ATOMIC_RELAXED);
 do nt=(t<floor?floor:t)+cost;while(!__atomic_compare_exchange_n(&sh_tf[c->group],&t,nt,1,__ATOMIC_RELAXED,__ATOMIC_RELAXED));
}
static void sh_refresh(struct shq *q,const struct sh_cfg *c){
 q->gen=c->gen;q->fq.target=c->target;q->fq.interval=c->interval;q->fq.quantum=(int)c->quantum;
 q->fq.fifo=c->mode==1;q->fq.ecn=c->flags&SH_F_ECN;
 if(q->tin){
  /* sch_cake cake_set_rate at the rate of the tin: the target no shorter than 1.5 times a 1514-byte frame takes,
   * the interval follows it, the flow quantum is the byte rate >> 12 */
  u64 r=c->bps>>sh_share[q->tin],t=1514*8000000000UL/r*3/2,qn=r/8>>12;
  if(t>c->target){q->fq.target=t;q->fq.interval=c->interval+t-c->target;}
  if(q->fq.interval<2*q->fq.target)q->fq.interval=2*q->fq.target;
  q->fq.quantum=qn<300?300:qn>1514?1514:(int)qn;
 }
}
/* Fair-share clock of the other lcores with a backlog on tin u that poll: 0 when there is none, else
 * *d = the smallest of theirs minus the local value and *nt = their listed flows. An lcore that has not polled for
 * SH_ALIVE_NS is left out: the last worker also runs the host path and can be held there for seconds. */
static int sh_others(const struct shq *q,int u,int lc,u64 now,long *d,u32 *nt){
 int any=0;
 for(int j=0;j<AQ_NL;j++){
  if(j==lc)continue;
  u32 n=__atomic_load_n(&sh_pub[u][j].n,__ATOMIC_RELAXED);
  if(!n || (long)(now-__atomic_load_n(&sh_seen[j],__ATOMIC_RELAXED))>SH_ALIVE_NS)continue;
  long x=(long)(__atomic_load_n(&sh_pub[u][j].v,__ATOMIC_RELAXED)-q->v);
  if(!any || x<*d)*d=x;
  any=1;*nt+=n;
 }
 return any;
}
/* Whether this lcore may send now: not while it is more than Q ahead of the lcore that got least per flow.
 * Q is 500 us of a flow's share, at least a quantum. An lcore further behind than the others can get ahead
 * (Q and one batch) was not polling: it restarts at that distance instead of holding the others for its lag.
 * *shared: other lcores wait too, so what is sent now counts on the clock. */
static int sh_turn(const struct sh_cfg *c,struct shq *q,int u,int lc,u64 now,int *shared){
 long d=0;u32 nt=q->fq.listed?q->fq.listed:1;
 *shared=sh_others(q,u,lc,now,&d,&nt);
 if(!*shared)return 1;
 u64 qb=c->bps/16000/nt;
 if(qb<c->quantum)qb=c->quantum;
 long qv=(long)(qb<<8);
 long lag=2*qv+((long)AQ_BURST*AQ_QUANTUM<<8);
 if(d>lag)q->v+=(u64)(d-lag);
 return d>=-qv;
}
static void sh_publish(struct shq *q,int u,int lc){
 __atomic_store_n(&sh_pub[u][lc].v,q->v,__ATOMIC_RELAXED);
 __atomic_store_n(&sh_pub[u][lc].n,q->fq.backlog?(q->fq.listed?q->fq.listed:1):0,__ATOMIC_RELAXED);
}
/* diffserv (after the tables and thresholds of sch_cake): tin of a frame by the DSCP of its IP header. */
static const u8 sh_dscp[2][64]={
 {0,1,0,0,3,0,0,0, 1,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,3,0,3,0, 3,0,0,0,0,0,0,0, 3,0,0,0,0,0,0,0},
 {0,1,0,0,2,0,0,0, 1,0,0,0,0,0,0,0, 2,0,2,0,2,0,2,0, 2,0,2,0,2,0,2,0, 3,0,2,0,2,0,2,0, 3,0,0,0,3,0,3,0, 3,0,0,0,0,0,0,0, 3,0,0,0,0,0,0,0}};
static int sh_tin(const struct sh_cfg *c,const struct mbuf *m,int port){
 const u8 *p=(const u8 *)m->buf_addr+m->data_off;int ver=0,o=fq_l3(p,m->data_len,port?12:16,&ver);
 if(!o)return 0;
 return sh_dscp[c->ds-1][ver==4?p[o+1]>>2:((p[o]&15)<<2|p[o+1]>>6)];
}
/* Tins of shaper s other lcores that poll hold frames of, a bit per tin. */
static u32 sh_busy(int s,int lc,u64 now){
 u32 m=0;
 for(int j=0;j<AQ_NL;j++){
  if(j==lc || (long)(now-__atomic_load_n(&sh_seen[j],__ATOMIC_RELAXED))>SH_ALIVE_NS)continue;
  for(int t=0;t<SH_TINS;t++)if(__atomic_load_n(&sh_pub[s*SH_TINS+t][j].n,__ATOMIC_RELAXED))m|=1u<<t;
 }
 return m;
}
/* sch_cake cake_dequeue in shaped mode, over the tins in mask: the highest one on its schedule, else the one
 * whose schedule comes first. */
static int sh_pick(int g,u32 mask,u64 now){
 long best=0x7fffffffffffffffL;int bt=0;
 for(int t=0;t<SH_TINS;t++){
  if(!(mask>>t&1))continue;
  long d=(long)(__atomic_load_n(&sh_tc[g][t],__ATOMIC_RELAXED)-now);
  if(d<=0 || d<=best){best=d;bt=t;}
 }
 return bt;
}
static u32 sh_mine(int s,int lc){u32 m=0;for(int t=0;t<SH_TINS;t++)if(sh_qp(s,lc,t)->fq.backlog)m|=1u<<t;return m;}
/* A frame of shaper s on this lcore: 1 it goes now, 0 it was queued or dropped. */
static int sh_pass(int s,int lc,struct mbuf *m,int port,u64 now,struct mbuf **drop,int *nd){
 const struct sh_cfg *c=&sh_c[s];struct shq *q=&sh_q[s][lc].h;int u=s*SH_TINS;const int tins=c->tins;
 if(tins && c->ds){int t=sh_tin(c,m,port);q=sh_qp(s,lc,t);u+=t;}
 if(q->gen!=c->gen)sh_refresh(q,c);
 if(c->flags&SH_F_WASH)fq_wash(m,port);
 if(!q->fq.backlog){
  long d=0;u32 nt=0;
  int waiting=sh_others(q,u,lc,now,&d,&nt);
  /* a tin that held no frame anywhere starts its schedule now (sch_cake cake_enqueue) */
  if(tins && !waiting){u64 *tc=&sh_tc[c->group][q->tin],t=__atomic_load_n(tc,__ATOMIC_RELAXED);while(t<now && !__atomic_compare_exchange_n(tc,&t,now,1,__ATOMIC_RELAXED,__ATOMIC_RELAXED));}
  /* with tins a frame goes straight through only while no tin holds frames anywhere */
  if(!waiting && sh_open(c,now) && !(tins && ((sh_l[lc].act>>s&1) || sh_busy(s,lc,now)))){sh_charge(c,q,sh_wire(c,m->pkt_len),now,0);q->fq.st.bypass++;return 1;}
  /* joining the lcores with a backlog: no credit from the time it had none */
  if(waiting && d>0)q->v+=(u64)d;
 }
 if(tins){
  /* the frame limit is the shaper's, over its tins: the fullest one gives way */
  struct shq *fat=q;u32 tot=0;
  for(int t=0;t<SH_TINS;t++){struct shq *b=sh_qp(s,lc,t);tot+=b->fq.backlog;if(b->fq.backlog>fat->fq.backlog)fat=b;}
  if(fat!=q && (tot>=SH_LIMIT || !*q->fq.nfree)){
   u64 fb=fat->fq.drop_bytes;
   aq_free(drop,(unsigned)*nd);*nd=0;
   aq_overlimit(&fat->fq,drop,nd);
   if(*nd==AQ_BURST){aq_free(drop,AQ_BURST);*nd=0;}
   if((c->flags&SH_F_INGRESS) && fat->fq.drop_bytes!=fb)sh_charge(c,fat,sh_wire(c,(u32)(fat->fq.drop_bytes-fb)),now,1);
  }
 }
 u64 db=q->fq.drop_bytes;
 aq_enqueue(&q->fq,m,now,drop,nd,port);
 if(*nd==AQ_BURST){aq_free(drop,AQ_BURST);*nd=0;}
 if((c->flags&SH_F_INGRESS) && q->fq.drop_bytes!=db)sh_charge(c,q,sh_wire(c,(u32)(q->fq.drop_bytes-db)),now,1);
 sh_l[lc].act|=1u<<s;
 __atomic_store_n(&sh_pub[u][lc].n,q->fq.listed?q->fq.listed:1,__ATOMIC_RELAXED);
 return 0;
}
/* Frames of shaper s this lcore may release now, at most cap (<= AQ_BURST); po[] their ports. */
static u16 sh_pull(int s,int lc,u64 now,struct mbuf **out,u8 *po,u16 cap){
 const struct sh_cfg *c=&sh_c[s];struct shq *q=&sh_q[s][lc].h;int u=s*SH_TINS,tin=0;const int tins=c->tins;
 u32 mine=0,all=0;
 if(tins){
  /* the pick over the tins of all lcores; this lcore sends when it holds frames of it */
  mine=sh_mine(s,lc);
  if(!mine){sh_l[lc].act&=~(1u<<s);return 0;}
  all=sh_is_on(c)?mine|sh_busy(s,lc,now):mine;
  tin=sh_pick(c->group,all,now);
  if(!(mine>>tin&1))return 0;
  q=sh_qp(s,lc,tin);u+=tin;
 }
 struct fq *f=&q->fq;
 struct mbuf *drop[AQ_BURST];int nd=0,shared=0;u16 k=0;u32 len,n0=f->listed?f->listed:1;u64 bytes=0;
 if(q->gen!=c->gen)sh_refresh(q,c);
 if(f->backlog && (!sh_is_on(c) || sh_turn(c,q,u,lc,now,&shared)))while(k<cap && nd<AQ_BURST && sh_open(c,now)){
  u64 db=f->drop_bytes;
  struct mbuf *m=aq_dequeue(f,now,drop,&nd,&len);
  if((c->flags&SH_F_INGRESS) && f->drop_bytes!=db)sh_charge(c,q,sh_wire(c,(u32)(f->drop_bytes-db)),now,1);
  if(!m)break;
  sh_charge(c,q,sh_wire(c,len),now,0);bytes+=len;
  if(po)po[k]=f->tport;
  out[k++]=m;
  if(tins && sh_pick(c->group,all,now)!=tin)break;   /* the pick is made per frame */
 }
 aq_free(drop,(unsigned)nd);
 if(shared)q->v+=(bytes<<8)/n0;
 f->st.sent+=k;
 sh_publish(q,u,lc);
 if(!tins){if(!f->backlog)sh_l[lc].act&=~(1u<<s);}
 else if(!sh_mine(s,lc))sh_l[lc].act&=~(1u<<s);
 return k;
}
static void sh_serve(int s,int lc,u64 now){
 struct mbuf *out[AQ_BURST];u8 po[AQ_BURST];struct shq *q=&sh_q[s][lc].h;
 u16 k=sh_pull(s,lc,now,out,po,AQ_BURST);
 for(u16 i=0,j;i<k;i=j){
  for(j=i+1;j<k && po[j]==po[i];j++);
  void *txq=sh_l[lc].txq[po[i]];
  u16 sent=po[i]>=AQ_PORT0?aq_line(txq,out+i,(u16)(j-i)):aq_pmd(txq,out+i,(u16)(j-i));
  if(sent<j-i){aq_free(out+i+sent,(unsigned)(j-i-sent));q->fq.st.drop_pmd+=(u64)(j-i-sent);}
 }
}
/* Egress frames of a shaped port. SH_NOHIT: no frame of the burst belongs to a shaper, pkts[] untouched.
 * Else the frames to send now are pkts[0..returned), in order; the others were queued or freed. Frames the
 * service function sends under lcore 0 are counted and left alone. */
static u16 sh_egress(int port,void *txq,struct mbuf **pkts,u16 n){
 int lc=aq_lcore();
 if(lc<0 || lc>=AQ_NL)return SH_NOHIT;
 struct sh_lc *L=&sh_l[lc];
 const struct sh_tab *t=sh_enter(L);
 struct mbuf *drop[AQ_BURST];int nd=0,hit=0;u16 w=0;u64 now=0;
 if(!aq_seen[lc]){if(!lc)for(u16 i=0;i<n;i++)if(sh_match(t,0,port,pkts[i])>=0)sh_lc0++;sh_leave(L);return SH_NOHIT;}
 for(u16 i=0;i<n;i++){
  struct mbuf *m=pkts[i];int s=sh_match(t,0,port,m);
  if(s<0){pkts[w++]=m;continue;}
  if(!hit){hit=1;now=sh_now();L->txq[port]=txq;}
  if(sh_pass(s,lc,m,port,now,drop,&nd))pkts[w++]=m;
 }
 sh_leave(L);
 aq_free(drop,(unsigned)nd);
 return hit?w:SH_NOHIT;
}
/* RX poll of port on this lcore: holds the ingress frames of the port's shapers, then releases what the
 * rates allow: ingress frames of this port into pkts[] (at most max), egress frames to their ports. */
/* The frames held back from the last burst of port go first; what does not fit behind them is held in turn. */
static u16 sh_unhold(struct sh_lc *L,int port,struct mbuf **pkts,u16 n,u16 max){
 struct mbuf *old[AQ_BURST],**h=L->hold[port];
 int nh=L->nh[port],keep=nh+n>max?max:nh+n,hu=nh<keep?nh:keep,pu=keep-hu,k=0;
 for(int i=0;i<nh;i++)old[i]=h[i];
 for(int i=hu;i<nh;i++)h[k++]=old[i];
 for(int i=pu;i<n;i++)h[k++]=pkts[i];
 for(int i=pu;i-->0;)pkts[hu+i]=pkts[i];
 for(int i=0;i<hu;i++)pkts[i]=old[i];
 __atomic_store_n(&L->nheld,L->nheld-(u32)nh+(u32)k,__ATOMIC_RELAXED);
 L->nh[port]=(u8)k;
 return (u16)keep;
}
static u16 sh_tick(int port,int lc,struct mbuf **pkts,u16 n,u16 max){
 struct sh_lc *L=&sh_l[lc];int rx=n && (__atomic_load_n(&sh_rxmask,__ATOMIC_RELAXED)>>port&1);
 if(!rx && !L->act && !L->nh[port])return n;
 u64 now=sh_now();
 __atomic_store_n(&sh_seen[lc],now,__ATOMIC_RELAXED);
 if(rx){
  const struct sh_tab *t=sh_enter(L);
  struct mbuf *drop[AQ_BURST];int nd=0;u16 w=0;
  for(u16 i=0;i<n;i++){
   struct mbuf *m=pkts[i];int s=sh_match(t,1,port,m);
   if(s>=0)sh_q[s][lc].h.rxport=(u8)port;
   if(s<0 || sh_pass(s,lc,m,port,now,drop,&nd))pkts[w++]=m;
  }
  sh_leave(L);
  aq_free(drop,(unsigned)nd);
  n=w;
 }
 if(L->nh[port])n=sh_unhold(L,port,pkts,n,max);
 for(u32 act=L->act;act;act&=act-1){
  int s=__builtin_ctz(act);
  if(!sh_c[s].dir){sh_serve(s,lc,now);continue;}
  if(sh_q[s][lc].h.rxport!=port)continue;
  /* a burst full of other frames does not keep the held ones in: the newest arrivals wait one poll instead */
  int room=max-n,cap=room+AQ_BURST-L->nh[port];
  if(cap>AQ_BURST)cap=AQ_BURST;
  if(cap>max)cap=max;
  if(cap<1)continue;
  struct mbuf *out[AQ_BURST];
  int k=sh_pull(s,lc,now,out,0,(u16)cap),d=k-room;
  if(d>0){
   /* they arrived before what the port already holds back */
   struct mbuf **h=L->hold[port];
   for(int i=L->nh[port];i-->0;)h[i+d]=h[i];
   for(int i=0;i<d;i++)h[i]=pkts[n-d+i];
   L->nh[port]=(u8)(L->nh[port]+d);n=(u16)(n-d);
   __atomic_store_n(&L->nheld,L->nheld+(u32)d,__ATOMIC_RELAXED);
  }
  for(int i=0;i<k;i++)pkts[n++]=out[i];
 }
 return n;
}
/* PMD burst of DPDK 0 while an egress shaper is keyed to it. */
static u16 sh_burst0(void *txq,struct mbuf **pkts,u16 n){
 if(!n)return aq_pmd(txq,pkts,n);
 u16 k=sh_egress(0,txq,pkts,n);
 if(k==SH_NOHIT)return aq_pmd(txq,pkts,n);
 u16 s=k?aq_pmd(txq,pkts,k):0;
 if(s<k){aq_free(pkts+s,(unsigned)(k-s));sh_drop_pmd+=(u64)(k-s);}
 return n;
}
static u16 sh_rx0(u16 port,u16 q,struct mbuf **pkts,u16 n,u16 max,void *arg){
 (void)port;(void)q;(void)arg;
 int lc=aq_lcore();
 if(lc<0 || lc>=AQ_NL || !__atomic_load_n(&sh_on,__ATOMIC_RELAXED))return n;
 return sh_tick(0,lc,pkts,n,max);
}

/* ---- control thread ---- */
static void sh_init(void){
 if(sh_ready)return;
 sh_mult=(1000000000UL<<32)/aq_hz();
 if(!aq_seed)aq_seed=(u32)aq_now()|1;
 aq_pmd=AQ_MRVL_TX_BURST;
 for(int lc=0;lc<AQ_NL;lc++){
  struct sh_lc *L=&sh_l[lc];
  for(int i=0;i<SH_SLOTS;i++)L->slot[i].next=(u16)(i+1<SH_SLOTS?i+1:AQ_NONE);
  L->free_head=0;L->nfree=SH_SLOTS;L->act=0;L->nheld=0;for(int p=0;p<SH_NPORT;p++)L->nh[p]=0;
  for(int s=0;s<SH_N;s++)for(int t=0;t<SH_TINS;t++){
   struct shq *q=sh_qp(s,lc,t);
   fq_init(&q->fq,L->slot,&L->free_head,&L->nfree,t?sh_t[s][lc][t-1].flow:sh_q[s][lc].flow,t?SH_TFLOWS:SH_FLOWS,SH_LIMIT);
   q->gen=0;q->v=q->frac=q->bytes=0;q->rxport=0;q->tin=(u8)t;
  }
 }
 sh_ready=1;
}
static int sh_backlog(int s){for(int u=s*SH_TINS;u<(s+1)*SH_TINS;u++)for(int lc=0;lc<AQ_NL;lc++)if(__atomic_load_n(&sh_pub[u][lc].n,__ATOMIC_RELAXED))return 1;return 0;}
/* v: id dir group kbps mode quantum adj mpu cell target_us interval_us flags. 0 set; -1 invalid, -10 a flag or
 * diffserv mode this build does not have, -8 the id still holds frames of the other direction. */
int xgsproto_shape(const long *v){
 if(v[0]<0 || v[0]>=SH_N || v[1]<0 || v[1]>1 || v[2]<0 || v[2]>=SH_N || v[3]<1 || v[3]>40000000 || v[4]<0 || v[4]>1 ||
    v[5]<300 || v[5]>1514 || v[6]<-128 || v[6]>256 || v[7]<0 || v[7]>256 || v[8]<0 || v[8]>2 ||
    v[9]<1 || v[9]>10000000 || v[10]<1 || v[10]>10000000 || v[11]<0)return -1;
 if((v[11]&~(long)SH_F_KNOWN) || (v[11]&SH_F_DS)==SH_F_DS)return -10;
 sh_init();
 int s=(int)v[0];struct sh_cfg *c=&sh_c[s];
 if(c->dir!=(u8)v[1] && sh_backlog(s))return -8;
 c->dir=(u8)v[1];c->group=(u8)v[2];c->mode=(u8)v[4];c->quantum=(u32)v[5];c->adj=(int)v[6];c->mpu=(u32)v[7];c->cell=(u8)v[8];
 c->bps=(u64)v[3]*1000;c->npb=(8000000000UL<<16)/c->bps;
 c->target=(u64)v[9]*1000;c->interval=(u64)v[10]*1000;c->flags=(u8)v[11];
 /* frames a class tin still holds are served after diffserv is taken off */
 c->tins=(u8)((v[11]&SH_F_DS) || (c->tins && sh_backlog(s)));c->ds=(u8)((v[11]&SH_F_DS)>>4);
 __atomic_store_n(&c->gen,c->gen+1,__ATOMIC_RELEASE);
 __atomic_store_n(&c->on,1,__ATOMIC_RELEASE);
 sh_off[s]=0;
 return 0;
}
/* Staged until the commit. dsa: on DPDK 0 the DSA ports of the key, a bit per port; -1 any, and on the other
 * ports. tun: 16 bytes, all zero for none. */
int xgsproto_shape_key(int s,int slot,int port,int dsa,int code,int sid,const u8 *tun){
 if(s<0 || s>=SH_N || slot<0 || slot>=SH_KEYS || port<0 || port>=SH_NPORT || dsa<-1 || !dsa || (port && dsa>0) ||
    (code!=-1 && !w_ok(code)) || sid<0 || sid>65535)return -1;
 struct sh_key *k=&sh_stage[s][slot];int t=0;
 for(int i=0;i<16;i++)t|=tun[i];
 bzero_(k,sizeof(*k));
 k->used=1;k->id=(u8)s;k->port=(u8)port;k->dmask=dsa<0?0:(u32)dsa;k->anycode=code==-1;k->code=code==-1?0:code;k->sid=(u16)sid;
 k->kind=t?SH_K_TUN:sid?SH_K_SID:SH_K_PLAIN;
 for(int i=0;i<16;i++)k->tun[i]=tun[i];
 return 0;
}
int xgsproto_shape_del(int s){
 if(s<0 || s>=SH_N)return -1;
 bzero_(sh_stage[s],sizeof(sh_stage[s]));sh_off[s]=1;
 return 0;
}
static int sh_rank(const struct sh_key *k){return k->kind*4+!k->anycode*2+!!k->dmask;}
/* DPDK 0: the burst wrapper and dev_ops with the dev_start wrapper while want, the vendor's otherwise. */
static int sh_wrap0(int want){
 u8 *dev=aq_dev(0);aq_burst_fn *slot=(aq_burst_fn *)(dev+8);u64 **ops=(u64 **)(dev+ETH_DEV_OPS);
 if(!want){
  if(!sh_wrapped0)return 0;
  sh_wrapped0=0;
  aq_burst_fn mine=sh_burst0;
  __atomic_compare_exchange_n(slot,&mine,AQ_MRVL_TX_BURST,0,__ATOMIC_RELEASE,__ATOMIC_RELAXED);
  __atomic_store_n(ops,AQ_MRVL_OPS,__ATOMIC_RELEASE);
  return 0;
 }
 if(sh_wrapped0)return 0;
 u64 data=*(u64 *)(dev+0x18);
 aq_burst_fn cur=__atomic_load_n(slot,__ATOMIC_ACQUIRE);
 if(!data || !*(void ***)(data+0x48) || *(u16 *)(data+0x52)<1)return -9;
 /* sh_burst0: a port start that ran across the last unwrap put it back */
 if(cur!=AQ_MRVL_TX_BURST && cur!=sh_burst0)return -4;
 if(*ops!=AQ_MRVL_OPS || AQ_MRVL_OPS[OPS_DEV_START]!=AQ_MRVL_DEV_START)return -6;
 if(!aq_ops[OPS_DEV_START]){for(int i=0;i<MRVL_OPS_SIZE/8;i++)aq_ops[i]=AQ_MRVL_OPS[i];aq_ops[OPS_DEV_START]=(u64)aq_dev_start;}
 sh_wrapped0=1;
 __atomic_store_n(ops,aq_ops,__ATOMIC_RELEASE);   /* before the burst: a start from now on puts it back */
 __atomic_store_n(slot,sh_burst0,__ATOMIC_RELEASE);
 return 0;
}
static int sh_hook_rx0(void){
 if(sh_rx0_n)return 0;
 u64 data=*(u64 *)(aq_dev(0)+0x18);
 int nrx=data?*(u16 *)(data+0x50):0;
 if(nrx<1)return -9;
 if(nrx>AQ_NQ)return -5;
 for(int q=0;q<nrx;q++){
  sh_rx0_h[q]=sh_add_first_rx(q,(void *)sh_rx0);
  if(!sh_rx0_h[q]){while(q--)sh_rm_rx(q,sh_rx0_h[q]);return -8;}
 }
 sh_rx0_n=nrx;
 return 0;
}
/* Publishes the staged keys. Returns the shapers in use; -9 port not ready, -4 the burst of DPDK 0 is not the
 * mrvl PMD's, -6 its dev_ops are not mrvl_ops, -5 queue layout or too many keys on a port, -8 USFP refused a
 * callback, -2 an ingress shaper keyed to two ports, -11 a worker is still inside the retired table. */
static int sh_commit(void);
/* A commit that fails leaves the NPU as it was: what was staged since the last one that passed is undone. */
int xgsproto_shape_commit(void){
 sh_init();
 int r=sh_commit();
 if(r>=0){for(int s=0;s<SH_N;s++)for(int i=0;i<SH_KEYS;i++)sh_live[s][i]=sh_stage[s][i];return r;}
 for(int s=0;s<SH_N;s++){
  int any=0;
  for(int i=0;i<SH_KEYS;i++){sh_stage[s][i]=sh_live[s][i];any|=sh_live[s][i].used;}
  sh_off[s]=0;
  if(!any)__atomic_store_n(&sh_c[s].on,0,__ATOMIC_RELEASE);
 }
 return r;
}
static int sh_commit(void){
 for(int lc=0;lc<AQ_NL;lc++)if(sh_snap[lc]&1)for(int i=0;__atomic_load_n(&sh_l[lc].seq,__ATOMIC_ACQUIRE)==sh_snap[lc];i++){
  if(i==10000)return -11;
  sh_pause();
 }
 struct sh_tab *t=&sh_tabs[sh_cur==&sh_tabs[0]];
 bzero_(t,sizeof(*t));
 u32 tx=0,rx=0;int used=0;
 for(int s=0;s<SH_N;s++){
  if(!sh_c[s].on || sh_off[s])continue;
  int dir=sh_c[s].dir,first=-1,any=0;
  for(int i=0;i<SH_KEYS;i++){
   const struct sh_key *k=&sh_stage[s][i];
   if(!k->used)continue;
   if(dir && first>=0 && first!=k->port)return -2;
   first=k->port;any=1;
   u8 *n=&t->n[dir][k->port];struct sh_key *row=t->k[dir][k->port];
   if(*n==SH_PK)return -5;
   int at=*n;
   while(at>0 && sh_rank(&row[at-1])<sh_rank(k)){row[at]=row[at-1];at--;}
   row[at]=*k;(*n)++;
   if(dir)rx|=1u<<k->port;else tx|=1u<<k->port;
  }
  used+=any;
 }
 for(int p=AQ_PORT0;p<SH_NPORT;p++)if(((tx|rx)>>p&1) && !(aq_ports>>p&1))return -9;
 int r=sh_wrap0(tx&1 || sh_wrapped0);
 if(!r && (rx&1))r=sh_hook_rx0();
 if(r){sh_wrap0((int)(sh_txmask&1));return r;}
 __atomic_store_n(&sh_on,1,__ATOMIC_RELEASE);
 __atomic_store_n(&sh_cur,t,__ATOMIC_RELEASE);
 __atomic_thread_fence(__ATOMIC_SEQ_CST);
 for(int lc=0;lc<AQ_NL;lc++)sh_snap[lc]=__atomic_load_n(&sh_l[lc].seq,__ATOMIC_ACQUIRE);
 __atomic_store_n(&sh_txmask,tx,__ATOMIC_RELEASE);
 __atomic_store_n(&sh_rxmask,rx,__ATOMIC_RELEASE);
 for(int s=0;s<SH_N;s++)if(sh_off[s] && sh_c[s].on){__atomic_store_n(&sh_c[s].on,0,__ATOMIC_RELEASE);sh_off[s]=0;}
 sh_wrap0((int)(tx&1));
 sh_rx0_want=(int)(rx&1);
 return used;
}
/* Control thread, every loop: once the last shaper is off and the frames it held have left, the polls stop
 * looking; the RX callback of DPDK 0 goes when no ingress shaper is keyed to the port and none holds frames. */
static void sh_house(void){
 if(!sh_on)return;
 /* a port start that ran across the unwrap left the wrapper on DPDK 0 */
 if(!sh_wrapped0){aq_burst_fn mine=sh_burst0;__atomic_compare_exchange_n((aq_burst_fn *)(aq_dev(0)+8),&mine,AQ_MRVL_TX_BURST,0,__ATOMIC_RELEASE,__ATOMIC_RELAXED);}
 int on=0,held=0,held_rx=0;
 for(int s=0;s<SH_N;s++)on|=(int)sh_c[s].on;
 /* a worker still inside the table the last commit retired may queue a frame after the look below */
 if(!on)for(int lc=0;lc<AQ_NL;lc++)if((sh_snap[lc]&1) && __atomic_load_n(&sh_l[lc].seq,__ATOMIC_ACQUIRE)==sh_snap[lc])return;
 for(int s=0;s<SH_N;s++)if(sh_backlog(s)){held=1;held_rx|=sh_c[s].dir;}
 for(int lc=0;lc<AQ_NL;lc++)if(__atomic_load_n(&sh_l[lc].nheld,__ATOMIC_RELAXED))held=held_rx=1;
 if(sh_rx0_n && !sh_rx0_want && !held_rx){for(int q=0;q<sh_rx0_n;q++)sh_rm_rx(q,sh_rx0_h[q]);sh_rx0_n=0;}
 if(!on && !held && !sh_rx0_n)__atomic_store_n(&sh_on,0,__ATOMIC_RELEASE);
}
int xgsproto_shape_get(int s,char *o,int n){
 if(s<0 || s>=SH_N)return -1;
 const struct sh_cfg *c=&sh_c[s];struct aq_stat a;u64 bytes=0,tin[SH_TINS]={0};u32 backlog=0,flows=0;
 bzero_(&a,sizeof(a));
 for(int lc=0;lc<AQ_NL;lc++)for(int t=0;t<SH_TINS;t++){
  const struct shq *q=sh_qp(s,lc,t);const struct aq_stat *x=&q->fq.st;
  tin[t]+=x->sent+x->bypass;
  a.sent+=x->sent;a.bypass+=x->bypass;a.queued+=x->queued;a.drop_codel+=x->drop_codel;a.drop_full+=x->drop_full;a.drop_pmd+=x->drop_pmd;a.marked+=x->marked;
  bytes+=q->bytes;backlog+=q->fq.backlog;flows+=q->fq.listed;
 }
 return snprintf(o,(unsigned long)n,"OK on=%u dir=%u group=%u kbps=%lu backlog=%u flows=%u sent=%lu bypass=%lu queued=%lu drop_codel=%lu drop_full=%lu drop_pmd=%lu marked=%lu bytes=%lu lc0=%lu ds=%u bulk=%lu video=%lu voice=%lu\n",
  c->on,c->dir,c->group,c->bps/1000,backlog,flows,a.sent,a.bypass,a.queued,a.drop_codel,a.drop_full,a.drop_pmd+sh_drop_pmd,a.marked,bytes,sh_lc0,c->ds,tin[1],tin[2],tin[3]);
}
static void sh_dump(int fd){
 char line[400];
 int len=snprintf(line,sizeof(line),"SHAPE on=%u tx=%x rx=%x wrap0=%d rx0=%d lc0=%lu drop_pmd=%lu\n",sh_on,sh_txmask,sh_rxmask,sh_wrapped0,sh_rx0_n,sh_lc0,sh_drop_pmd);write(fd,line,len);
 if(!sh_ready)return;
 for(int s=0;s<SH_N;s++)for(int lc=0;lc<AQ_NL;lc++)for(int t=0;t<SH_TINS;t++){
  const struct shq *q=sh_qp(s,lc,t);const struct aq_stat *x=&q->fq.st;
  if(!(x->bypass|x->queued))continue;
  len=snprintf(line,sizeof(line),"SHAPE id=%d lcore=%d tin=%d on=%u dir=%u kbps=%lu backlog=%u flows=%u bypass=%lu queued=%lu sent=%lu drop_codel=%lu drop_full=%lu drop_pmd=%lu marked=%lu max_backlog=%lu bytes=%lu\n",
   s,lc,t,sh_c[s].on,sh_c[s].dir,sh_c[s].bps/1000,q->fq.backlog,q->fq.listed,x->bypass,x->queued,x->sent,x->drop_codel,x->drop_full,x->drop_pmd,x->marked,x->max_backlog,q->bytes);
  write(fd,line,len);
 }
}
