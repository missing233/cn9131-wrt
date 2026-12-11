/* IPv4 passthrough: stateless forwarding of a handed-over fixed-IP IPIP6 block, DS-Lite B4 address
 * (192.0.0.2) or PPPoE session address between the tunnel or session and the downstream port, in the
 * RX callback. No conntrack, no reassembly, TTL decremented as a router does. TTL 1, too big for the
 * underlay, outer CE on Not-ECT, unknown block addresses, the router's own addresses, multicast and
 * TCP SYN (the kernel clamps its MSS) are left to the kernel. */
#define T4_NNB 512
#define T4_AGE 300
/* key: PT_LIVE | instance << 32 | IPv4; PT_TOMB marks an aged slot inside a probe chain. leg: downstream
 * leg index + 1 the address was seen on, 0 with a single downstream port. */
struct t4nb { u64 key,seen,mac; u32 gen,leg; } __attribute__((aligned(32)));
static struct t4nb t4_nb[T4_NNB];
struct t4ctr { u64 up,upb,dn,dnb; };
struct t4ctr xgsproto_t4_ctr[T4_N];
static u32 t4_gen_seq;
/* A bridge underlay: the leg the BR/AFTR was last seen on, index + 1 (0 = not yet); written by the data plane. */
static u8 t4_wl[T4_N];
/* The downstream legs of the instance before its last t4-set: a leg that changes place renews gen. */
static int t4_ondl[T4_N];
static struct ptm t4_odl[T4_N][PT_NM];
/* in is a frame of one of the n legs l: its index + 1, else 0 */
static int t4_leg(const struct ptm *l,int n,const struct dxl2 *in){
 for(int k=0;k<n;k++)if(l[k].port==in->port && (in->port || l[k].dsa==in->dsa) && l[k].vlan==in->vlan)return k+1;
 return 0;
}

static unsigned t4_hash(u64 k){k^=k>>29;k*=0xbf58476d1ce4e5b9UL;return (unsigned)(k>>55)&(T4_NNB-1);}
static int t4_fresh(const struct t4nb *e,u64 now){return now-__atomic_load_n(&e->seen,__ATOMIC_RELAXED)<=T4_AGE;}
static struct t4nb *t4_lookup(u64 key){
 for(unsigned i=0,h=t4_hash(key);i<T4_NNB;i++){
  struct t4nb *e=&t4_nb[(h+i)&(T4_NNB-1)];u64 k=__atomic_load_n(&e->key,__ATOMIC_ACQUIRE);
  if(!k)return 0;
  if(k==(PT_LIVE|key))return e;
 }
 return 0;
}
/* The block is at most a few hundred addresses: a full table only stops learning (frames go to the kernel). */
static void t4_learn(int ti,u32 a,u64 mac,u32 gen,u32 leg,u64 now){
 u64 key=(u64)ti<<32|a;
 struct t4nb *e=t4_lookup(key);
 if(e){
  if(e->mac!=mac || e->gen!=gen || e->leg!=leg)e->mac=mac,e->gen=gen,e->leg=leg;
  __atomic_store_n(&e->seen,now,__ATOMIC_RELAXED);return;
 }
 for(unsigned i=0,h=t4_hash(key);i<T4_NNB;i++){
  e=&t4_nb[(h+i)&(T4_NNB-1)];u64 k=__atomic_load_n(&e->key,__ATOMIC_ACQUIRE);
  if(k && !(k&PT_TOMB) && t4_fresh(e,now))continue;
  e->mac=mac;e->gen=gen;e->leg=leg;__atomic_store_n(&e->seen,now,__ATOMIC_RELAXED);
  if(__atomic_compare_exchange_n(&e->key,&k,PT_LIVE|key,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return;
 }
}
static int t4_local(const struct t4cfg *c,u32 a){
 if(a>=0xe0000000U)return 1;            /* multicast, broadcast */
 int lo=0,hi=c->nlocal;
 while(lo<hi){int mid=(lo+hi)/2;if(c->local[mid]==a)return 1;if(c->local[mid]<a)lo=mid+1;else hi=mid;}
 return 0;
}
static void t4_ttl(u8 *ip){ip[8]--;put16(ip+10,0);put16(ip+10,finish(sum16(0,ip,(ip[0]&15)*4)));}
static int t4_syn(const u8 *ip,unsigned tot){unsigned ihl=(ip[0]&15)*4u;return ip[9]==6 && !(get16(ip+6)&0x1fff) && tot>=ihl+14 && (ip[ihl+13]&2);}
static int t4_ipv4(const u8 *ip,unsigned room){
 unsigned ihl=(ip[0]&15)*4u,tot=get16(ip+2);
 return (ip[0]>>4)==4 && ihl>=20 && tot>=ihl && tot<=room;
}
static int t4_up(const struct t4cfg *c,const struct t4 *t,int ti,u32 leg,int q,struct mbuf *m,u8 *p,int h,int pri,struct dxout *o,u64 now){
 if(get16(p+12+h)!=0x0800 || getmac(p)!=t->dmac)return 0;
 struct dxl2 w=t->w;
 if(t->nl){   /* the leg of the BR/AFTR; before it was seen (or legs changed under a reader) the kernel sends */
  int k=__atomic_load_n(&t4_wl[ti],__ATOMIC_RELAXED);
  if(k<1 || k>t->nl)return 0;
  w=(struct dxl2){t->wl[k-1].port,t->wl[k-1].dsa,t->wl[k-1].vlan,0};
 }
 u8 *ip=p+14+h;
 if(!t4_ipv4(ip,m->data_len-14-h))return 0;
 u32 src=get32(ip+12),dst=get32(ip+16);unsigned tot=get16(ip+2);
 int oh=t->ppp?8:40;
 if((src&t->mask)!=t->net || (dst&t->mask)==t->net || t4_local(c,dst) || ip[8]<=1 || (int)tot+oh>t->mtu || t4_syn(ip,tot))return 0;
 t4_learn(ti,src,getmac(p+6),t->gen,leg,now);
 int nh=dx_hlen(&w);u8 *n=ip-oh-2-nh-12;
 if(n<(u8 *)m->buf_addr)return 0;
 t4_ttl(ip);
 u8 *hd=ip-oh;
 if(t->ppp){hd[0]=0x11;hd[1]=0;put16(hd+2,t->sid);put16(hd+4,(u16)(tot+2));put16(hd+6,0x0021);}
 else{
  hd[0]=(u8)(0x60|ip[1]>>4);hd[1]=(u8)((ip[1]&15)<<4);hd[2]=hd[3]=0;put16(hd+4,(u16)tot);hd[6]=4;hd[7]=64;
  for(int i=0;i<16;i++){hd[8+i]=t->l6[i];hd[24+i]=t->p6[i];}
 }
 putmac(n,t->peer);putmac(n+6,t->wmac);dx_tag(n,&w,pri);put16(n+12+nh,t->ppp?0x8864:0x86dd);
 m->data_off=(u16)(n-(u8 *)m->buf_addr);m->data_len=m->pkt_len=(u16)(12+nh+2+oh+tot);
 m->ol_flags&=0x6000000000000000UL;m->packet_type=0;
 xgsproto_t4_ctr[ti].up++;xgsproto_t4_ctr[ti].upb+=tot;
 dx_queue(w.port,q,o,m);return 1;
}
static int t4_down(const struct t4cfg *c,const struct t4 *t,int ti,int q,struct mbuf *m,u8 *p,int h,int pri,struct dxout *o,u64 now){
 int oh=t->ppp?8:40;
 if(get16(p+12+h)!=(t->ppp?0x8864:0x86dd) || getmac(p)!=t->wmac || m->data_len<14+h+oh+20)return 0;
 u8 *hd=p+14+h,*ip=hd+oh;
 unsigned pay,outer=0,inner=ip[1]&3;
 if(t->ppp){   /* the session is the BRAS MAC and the session ID; only IPv4 (PPP 0x0021) */
  if(getmac(p+6)!=t->peer || hd[0]!=0x11 || hd[1] || get16(hd+2)!=t->sid || get16(hd+6)!=0x0021)return 0;
  pay=get16(hd+4)-2u;
 }else{
  if((hd[0]>>4)!=6 || hd[6]!=4 || !eq16(hd+8,t->p6) || !eq16(hd+24,t->l6))return 0;
  pay=get16(hd+4);outer=(hd[1]>>4)&3;
 }
 if(!t4_ipv4(ip,m->data_len-14-h-oh) || get16(ip+2)!=pay)return 0;
 u32 dst=get32(ip+16);
 if((dst&t->mask)!=t->net || t4_local(c,dst) || ip[8]<=1 || t4_syn(ip,pay))return 0;
 if(outer==3 && !inner)return 0;          /* RFC 6040: the kernel drops or logs it */
 struct t4nb *e=t4_lookup((u64)ti<<32|dst);
 if(!e || e->gen!=t->gen || !t4_fresh(e,now))return 0;
 struct dxl2 d=t->d;u32 leg=e->leg;
 if(t->ndl){   /* the leg the address was last seen on; one learned before the legs were known is not used */
  if(leg<1 || leg>(u32)t->ndl)return 0;
  d=(struct dxl2){t->dl[leg-1].port,t->dl[leg-1].dsa,t->dl[leg-1].vlan,0};
 }else if(leg)return 0;
 if(outer==3)ip[1]|=3;
 t4_ttl(ip);
 int nh=dx_hlen(&d);u8 *n=ip-2-nh-12;
 putmac(n,e->mac);putmac(n+6,t->dmac);dx_tag(n,&d,pri);put16(n+12+nh,0x0800);
 m->data_off=(u16)(n-(u8 *)m->buf_addr);m->data_len=m->pkt_len=(u16)(12+nh+2+pay);
 m->ol_flags&=0x6000000000000000UL;m->packet_type=0;
 xgsproto_t4_ctr[ti].dn++;xgsproto_t4_ctr[ti].dnb+=pay;
 dx_queue(d.port,q,o,m);return 1;
}
/* 1: consumed, 0: not this kind. */
static int t4_one(const struct t4cfg *c,int port,int q,struct mbuf *m,struct dxout *o,u64 now){
 if(m->nb_segs!=1 || m->data_len<14+20)return 0;
 u8 *p=(u8 *)m->buf_addr+m->data_off;int dsa,vid,pri,h=dx_l2(port,m,p,&dsa,&vid,&pri);
 if(h<0)return 0;
 struct dxl2 in={port,dsa,vid,0};
 for(int i=0;i<T4_N;i++){const struct t4 *t=&c->t[i];if(!t->on)continue;
  int dk=t->ndl?t4_leg(t->dl,t->ndl,&in):dx_same(&t->d,&in)?-1:0;
  if(dk && t4_up(c,t,i,dk>0?(u32)dk:0,q,m,p,h,pri,o,now))return 1;
  int k=t->nl?t4_leg(t->wl,t->nl,&in):0;
  if(k && getmac(p+6)==t->peer)__atomic_store_n(&t4_wl[i],(u8)k,__ATOMIC_RELAXED);
  if((t->nl?k:dx_same(&t->w,&in)) && t4_down(c,t,i,q,m,p,h,pri,o,now))return 1;
 }
 return 0;
}

/* ---- control (writer lock held, staged table) ---- */
static void t4_recount(struct t4cfg *c){c->on=0;for(int i=0;i<T4_N;i++)if(c->t[i].on)c->on=1;}
static int op_t4_reset(struct table *t){for(int i=0;i<T4_N;i++)t->t4.t[i].on=0;t->t4.on=0;t->t4.nlocal=0;return 0;}
static int op_t4_set(struct table *t,int ti,int wp,int wd,int wv,int dp,int dd,int dv,u64 wmac,u64 peer,u64 dmac,const char *l6,const char *p6,u32 net,u32 mask,int mtu){
 if(ti<0 || ti>=T4_N || !dx_l2ok(wp,wd,wv,0) || !dx_l2ok(dp,dd,dv,0) || mtu<1280 || mtu>9000)return -1;
 if(!wmac || !peer || !dmac || (wmac|peer|dmac)>>48 || (net&~mask) || (mask && (~mask&(~mask+1))))return -1;
 struct t4 n;bzero_(&n,sizeof n);
 n.w=(struct dxl2){wp,wp?-1:wd,wv,0};n.d=(struct dxl2){dp,dp?-1:dd,dv,0};
 if(dx_same(&n.w,&n.d) || hex16(n.l6,l6) || hex16(n.p6,p6))return -1;
 n.wmac=wmac;n.peer=peer;n.dmac=dmac;n.net=net;n.mask=mask;n.mtu=mtu;n.on=1;
 struct t4 *o=&t->t4.t[ti];
 t4_ondl[ti]=o->ndl;for(int k=0;k<PT_NM;k++)t4_odl[ti][k]=o->dl[k];
 n.gen=o->gen;
 if(!o->gen || !memeq(&o->w,&n.w,sizeof n.w) || !memeq(&o->d,&n.d,sizeof n.d) || o->dmac!=n.dmac || o->net!=n.net || o->mask!=n.mask)n.gen=++t4_gen_seq;
 if(!memeq(&o->w,&n.w,sizeof n.w))t4_wl[ti]=0;   /* another underlay: where the BR/AFTR is is not known */
 *o=n;t4_recount(&t->t4);return 0;
}
/* Makes instance ti a PPPoE session (after t4-set, which clears it); local6/peer6 are unused then. */
static int op_t4_ppp(struct table *t,int ti,int sid){
 if(ti<0 || ti>=T4_N || !t->t4.t[ti].on || sid<1 || sid>0xfffe)return -1;
 t->t4.t[ti].ppp=1;t->t4.t[ti].sid=(u16)sid;return 0;
}
/* Adds a leg of a bridge or bond underlay; the first is w itself. */
static int op_t4_leg(struct table *t,int ti,int port,int dsa,int vlan){
 if(ti<0 || ti>=T4_N || !t->t4.t[ti].on || t->t4.t[ti].nl==PT_NM || !dx_l2ok(port,dsa,vlan,0))return -1;
 struct t4 *x=&t->t4.t[ti];struct dxl2 l={port,port?-1:dsa,vlan,0};
 if(dx_same(&l,&x->d))return -1;
 for(int k=0;k<x->nl;k++)if(x->wl[k].port==port && (port || x->wl[k].dsa==dsa) && x->wl[k].vlan==vlan)return -1;
 x->wl[x->nl++]=(struct ptm){port,port?-1:dsa,vlan};return 0;
}
/* Adds a leg of a bridge or bond downstream; the first is d itself. Never a leg of the underlay. */
static int op_t4_dleg(struct table *t,int ti,int port,int dsa,int vlan){
 if(ti<0 || ti>=T4_N || !t->t4.t[ti].on || t->t4.t[ti].ndl==PT_NM || !dx_l2ok(port,dsa,vlan,0))return -1;
 struct t4 *x=&t->t4.t[ti];struct dxl2 l={port,port?-1:dsa,vlan,0};struct ptm m={port,port?-1:dsa,vlan};
 if(dx_same(&l,&x->w) || t4_leg(x->wl,x->nl,&l) || t4_leg(x->dl,x->ndl,&l))return -1;
 if(x->ndl>=t4_ondl[ti] || !memeq(&t4_odl[ti][x->ndl],&m,sizeof m))x->gen=++t4_gen_seq;
 x->dl[x->ndl++]=m;return 0;
}
/* One of this router's addresses, in ascending order (t4_local searches the set). */
static int op_t4_local(struct table *t,u32 a){
 struct t4cfg *c=&t->t4;
 if(c->nlocal==T4_NLOCAL || (c->nlocal && a<=c->local[c->nlocal-1]))return -1;
 c->local[c->nlocal++]=a;return 0;
}
int xgsproto_t4_reset(void){STEP(op_t4_reset(t));}
int xgsproto_t4_set(int ti,int wp,int wd,int wv,int dp,int dd,int dv,u64 wmac,u64 peer,u64 dmac,const char *l6,const char *p6,u32 net,u32 mask,int mtu){
 STEP(op_t4_set(t,ti,wp,wd,wv,dp,dd,dv,wmac,peer,dmac,l6,p6,net,mask,mtu));
}
int xgsproto_t4_local(u32 a){STEP(op_t4_local(t,a));}
int xgsproto_t4_ppp(int ti,int sid){STEP(op_t4_ppp(t,ti,sid));}
int xgsproto_t4_leg(int ti,int port,int dsa,int vlan){STEP(op_t4_leg(t,ti,port,dsa,vlan));}
int xgsproto_t4_dleg(int ti,int port,int dsa,int vlan){STEP(op_t4_dleg(t,ti,port,dsa,vlan));}
static int t4_port_used(const struct table *t,int port){
 for(int i=0;i<T4_N;i++)if(t->t4.t[i].on){
  const struct t4 *x=&t->t4.t[i];
  if(x->w.port==port || x->d.port==port)return 1;
  for(int k=0;k<x->nl;k++)if(x->wl[k].port==port)return 1;
  for(int k=0;k<x->ndl;k++)if(x->dl[k].port==port)return 1;
 }
 return 0;
}
/* Canonical text of an instance: npud prints the same from its plan and compares digests; the digest
 * goes on over " %08x" of each local address. */
int xgsproto_t4_text(const struct t4 *x,int i,char *o,int n){
 int at=snprintf(o,(unsigned long)n,"%d %d %d %d %d %d %d %012lx %012lx %012lx ",i,x->w.port,x->w.dsa,x->w.vlan,x->d.port,x->d.dsa,x->d.vlan,x->wmac,x->peer,x->dmac);
 for(int k=0;k<16;k++)at+=snprintf(o+at,(unsigned long)(n-at),"%02x",x->l6[k]);
 at+=snprintf(o+at,(unsigned long)(n-at)," ");
 for(int k=0;k<16;k++)at+=snprintf(o+at,(unsigned long)(n-at),"%02x",x->p6[k]);
 at+=snprintf(o+at,(unsigned long)(n-at)," %08x %08x %d",x->net,x->mask,x->mtu);
 if(x->ppp)at+=snprintf(o+at,(unsigned long)(n-at)," P%u",x->sid);
 for(int k=0;k<x->nl;k++)at+=snprintf(o+at,(unsigned long)(n-at)," L%x.%d",x->wl[k].port?x->wl[k].port:4+x->wl[k].dsa,x->wl[k].vlan);
 for(int k=0;k<x->ndl;k++)at+=snprintf(o+at,(unsigned long)(n-at)," D%x.%d",x->dl[k].port?x->dl[k].port:4+x->dl[k].dsa,x->dl[k].vlan);
 return at+snprintf(o+at,(unsigned long)(n-at),";");
}
static u64 fnv64(u64 h,const char *s,int n){for(int i=0;i<n;i++){h^=(u8)s[i];h*=0x100000001b3UL;}return h;}
/* Control thread, once a second with the PPPoE clients: aged neighbours become tombstones. */
static void t4_tick(u64 now,int off){
 for(int i=0;i<T4_NNB;i++){struct t4nb *e=&t4_nb[i];u64 k=__atomic_load_n(&e->key,__ATOMIC_ACQUIRE);
  if((k&PT_LIVE) && (off || !t4_fresh(e,now)))__atomic_compare_exchange_n(&e->key,&k,PT_TOMB,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);}
}
int xgsproto_t4_status(char *o,int n){
 const struct table *tb=__atomic_load_n(&cur_table,__ATOMIC_ACQUIRE);
 u64 h=0xcbf29ce484222325UL;char line[512];int cnt=0;
 for(int i=0;i<T4_N;i++)if(tb->t4.t[i].on){int l=xgsproto_t4_text(&tb->t4.t[i],i,line,sizeof line);h=fnv64(h,line,l);cnt++;}
 for(int k=0;k<tb->t4.nlocal;k++){int l=snprintf(line,sizeof line," %08x",tb->t4.local[k]);h=fnv64(h,line,l);}
 /* v=2: the agent takes t4-ppp and t4-dleg (npud plans neither for an agent without it) */
 int at=snprintf(o,(unsigned long)n,"OK on=%d n=%d sig=%016lx v=2 txdrop=%lu ctr=",tb->t4.on,cnt,cnt?h:0UL,xgsproto_dx_txdrop);
 for(int i=0;i<T4_N;i++)if(tb->t4.t[i].on){const struct t4ctr *c=&xgsproto_t4_ctr[i];
  at+=snprintf(o+at,(unsigned long)(n-at),"%d:%lu:%lu:%lu:%lu,",i,c->up,c->upb,c->dn,c->dnb);}
 return at+snprintf(o+at,(unsigned long)(n-at),"\n");
}
