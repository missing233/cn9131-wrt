/* PPPoE relay inside a Linux bridge: unicast PPPoE frames (0x8863/0x8864) to a MAC learned from a
 * PPPoE source on another leg of the same bridge VLAN go straight out of that leg from the RX callback.
 * Broadcast, multicast, unknown destinations, the same leg, blocked pairs and the bridge's own
 * addresses are left to the kernel's bridge. Learned MACs age as the bridge's FDB does. */
#define RL_NMAC 512
/* key: PT_LIVE | domain << 48 | MAC; PT_TOMB marks an aged slot inside a probe chain */
struct rlmac { u64 key,seen; u32 gen; u8 leg,pad[3]; } __attribute__((aligned(32)));
static struct rlmac rl_mac[RL_NMAC];
struct rlstat { u64 fwd,learn,full; };
struct rlstat xgsproto_rl_stat;

static unsigned rl_hash(u64 k){k^=k>>31;k*=0x94d049bb133111ebUL;return (unsigned)(k>>55)&(RL_NMAC-1);}
static int rl_fresh(const struct rlmac *e,u64 now,int age){return now-__atomic_load_n(&e->seen,__ATOMIC_RELAXED)<=(u64)age;}
static struct rlmac *rl_lookup(u64 key){
 for(unsigned i=0,h=rl_hash(key);i<RL_NMAC;i++){
  struct rlmac *e=&rl_mac[(h+i)&(RL_NMAC-1)];u64 k=__atomic_load_n(&e->key,__ATOMIC_ACQUIRE);
  if(!k)return 0;
  if(k==(PT_LIVE|key))return e;
 }
 return 0;
}
/* A full table only stops learning: frames to unlearned MACs stay with the bridge. */
static void rl_learn(int di,const struct rld *d,u64 mac,int leg,u64 now){
 u64 key=(u64)di<<48|mac;
 struct rlmac *e=rl_lookup(key);
 if(e){
  if(e->leg!=leg || e->gen!=d->gen){e->leg=(u8)leg;e->gen=d->gen;}
  __atomic_store_n(&e->seen,now,__ATOMIC_RELAXED);return;
 }
 for(unsigned i=0,h=rl_hash(key);i<RL_NMAC;i++){
  e=&rl_mac[(h+i)&(RL_NMAC-1)];u64 k=__atomic_load_n(&e->key,__ATOMIC_ACQUIRE);
  if(k && !(k&PT_TOMB) && rl_fresh(e,now,d->age))continue;
  e->leg=(u8)leg;e->gen=d->gen;__atomic_store_n(&e->seen,now,__ATOMIC_RELAXED);
  if(__atomic_compare_exchange_n(&e->key,&k,PT_LIVE|key,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)){xgsproto_rl_stat.learn++;return;}
 }
 xgsproto_rl_stat.full++;
}
static int rl_excl(const struct rld *d,u64 mac){for(int i=0;i<d->nx;i++)if(d->x[i]==mac)return 1;return 0;}
static int rl_leg(const struct rld *d,const struct dxl2 *in){
 for(int k=0;k<d->nl;k++)if(d->l[k].port==in->port && (in->port || d->l[k].dsa==in->dsa) && d->l[k].vlan==in->vlan)return k+1;
 return 0;
}
/* 1: consumed, 0: left to the bridge. */
static int rl_one(const struct rlcfg *c,int port,int q,struct mbuf *m,struct dxout *o,u64 now){
 if(m->nb_segs!=1 || m->data_len<14+6)return 0;
 u8 *p=(u8 *)m->buf_addr+m->data_off;int dsa,vid,pri,h=dx_l2(port,m,p,&dsa,&vid,&pri);
 if(h<0)return 0;
 u16 et=get16(p+12+h);
 if(et!=0x8863 && et!=0x8864)return 0;
 struct dxl2 in={port,dsa,vid,0};
 for(int di=0;di<RL_ND;di++){const struct rld *d=&c->d[di];int k;
  if(!d->on || !(k=rl_leg(d,&in)))continue;
  u64 sa=getmac(p+6),da=getmac(p);
  if(!(p[6]&1) && sa && !rl_excl(d,sa))rl_learn(di,d,sa,k-1,now);
  if((p[0]&1) || rl_excl(d,da))return 0;
  const struct rlmac *e=rl_lookup((u64)di<<48|da);
  if(!e || e->gen!=d->gen || !rl_fresh(e,now,d->age) || e->leg==k-1 || e->leg>=d->nl || (d->block[k-1]>>e->leg&1))return 0;
  const struct ptm *l=&d->l[e->leg];
  struct dxl2 to={l->port,l->dsa,l->vlan,0};
  if(dx_retag(m,p,h,&to,pri)){dx_drop(o,m);return 1;}
  xgsproto_rl_stat.fwd++;
  dx_queue(to.port,q,o,m);return 1;
 }
 return 0;
}

/* ---- control (writer lock held, staged table) ---- */
static u32 rl_gen_seq;
static void rl_recount(struct rlcfg *c){c->on=0;for(int i=0;i<RL_ND;i++)if(c->d[i].on)c->on=1;}
static int op_rl_reset(struct table *t){for(int i=0;i<RL_ND;i++)t->rl.d[i].on=0;t->rl.on=0;return 0;}
/* A bridge VLAN with no legs yet; the following rl-leg and rl-block of the transaction fill it. */
static int op_rl_dom(struct table *t,int di,int age){
 if(di<0 || di>=RL_ND || age<1 || age>1000000)return -1;
 struct rld *d=&t->rl.d[di];
 d->on=1;d->nl=0;d->nx=0;d->age=age;bzero_(d->block,sizeof d->block);bzero_(d->l,sizeof d->l);bzero_(d->x,sizeof d->x);
 rl_recount(&t->rl);return 0;
}
static int op_rl_leg(struct table *t,int di,int port,int dsa,int vlan){
 if(di<0 || di>=RL_ND || !t->rl.d[di].on || t->rl.d[di].nl==PT_NM || !dx_l2ok(port,dsa,vlan,0))return -1;
 struct rld *d=&t->rl.d[di];struct dxl2 in={port,port?-1:dsa,vlan,0};
 if(rl_leg(d,&in))return -1;
 for(int i=0;i<RL_ND;i++)if(i!=di && t->rl.d[i].on && rl_leg(&t->rl.d[i],&in))return -2;   /* a wire VLAN is in one bridge */
 d->l[d->nl++]=(struct ptm){port,port?-1:dsa,vlan};return 0;
}
static int op_rl_block(struct table *t,int di,int a,int b){
 if(di<0 || di>=RL_ND || !t->rl.d[di].on || a<0 || b<0 || a>=t->rl.d[di].nl || b>=t->rl.d[di].nl)return -1;
 t->rl.d[di].block[a]|=1u<<b;t->rl.d[di].block[b]|=1u<<a;return 0;
}
static int op_rl_excl(struct table *t,int di,u64 mac){
 if(di<0 || di>=RL_ND || !t->rl.d[di].on || t->rl.d[di].nx==RL_NX || !mac || mac>>48)return -1;
 t->rl.d[di].x[t->rl.d[di].nx++]=mac;return 0;
}
int xgsproto_rl_reset(void){STEP(op_rl_reset(t));}
int xgsproto_rl_dom(int di,int age){STEP(op_rl_dom(t,di,age));}
int xgsproto_rl_leg(int di,int port,int dsa,int vlan){STEP(op_rl_leg(t,di,port,dsa,vlan));}
int xgsproto_rl_block(int di,int a,int b){STEP(op_rl_block(t,di,a,b));}
int xgsproto_rl_excl(int di,u64 mac){STEP(op_rl_excl(t,di,mac));}
/* Before publishing: a domain whose legs or blocks changed gets a new gen (its learned MACs are void). */
static void rl_regen(struct table *nw,const struct table *old){
 for(int i=0;i<RL_ND;i++){struct rld *n=&nw->rl.d[i];const struct rld *o=&old->rl.d[i];
  if(!n->on)continue;
  n->gen=o->gen;
  if(!o->on || !o->gen || n->nl!=o->nl || !memeq(n->l,o->l,sizeof n->l) || !memeq(n->block,o->block,sizeof n->block))n->gen=++rl_gen_seq;
 }
}
static int rl_port_used(const struct table *t,int port){
 for(int i=0;i<RL_ND;i++)if(t->rl.d[i].on)for(int k=0;k<t->rl.d[i].nl;k++)if(t->rl.d[i].l[k].port==port)return 1;
 return 0;
}
static void rl_tick(u64 now,const struct rlcfg *c){
 for(int i=0;i<RL_NMAC;i++){struct rlmac *e=&rl_mac[i];u64 k=__atomic_load_n(&e->key,__ATOMIC_ACQUIRE);
  if(!(k&PT_LIVE))continue;
  int di=(int)((k>>48)&255);
  if(!c->on || di>=RL_ND || !c->d[di].on || !rl_fresh(e,now,c->d[di].age))
   __atomic_compare_exchange_n(&e->key,&k,PT_TOMB,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
 }
}
/* FNV-1a over the excluded MACs in programming order: the status line has no room for the list. */
static u32 rl_xsum(const struct rld *d){
 u32 h=2166136261u;
 for(int k=0;k<d->nx;k++)for(int b=40;b>=0;b-=8){h^=(u32)(d->x[k]>>b&255);h*=16777619u;}
 return h;
}
/* on, counters, and per domain d:age:<hex port>.<VID>,... /<blocked pairs a-b>, /<excluded count>.<sum>; npud
 * compares from "dom=". Eight full domains exceed the 1008-byte reply: the line is cut, never overrun. */
#define RL_ROOM (unsigned long)(at<n?n-at:0)
int xgsproto_rl_status(char *o,int n){
 const struct table *tb=__atomic_load_n(&cur_table,__ATOMIC_ACQUIRE);const struct rlstat *s=&xgsproto_rl_stat;
 int at=snprintf(o,(unsigned long)n,"OK on=%d fwd=%lu learn=%lu full=%lu dom=",tb->rl.on,s->fwd,s->learn,s->full);
 for(int i=0;i<RL_ND;i++){const struct rld *d=&tb->rl.d[i];if(!d->on)continue;
  at+=snprintf(o+at,RL_ROOM,"%d:%d:",i,d->age);
  for(int k=0;k<d->nl;k++)at+=snprintf(o+at,RL_ROOM,"%x.%d,",d->l[k].port?d->l[k].port:4+d->l[k].dsa,d->l[k].vlan);
  at+=snprintf(o+at,RL_ROOM,"/");
  for(int a=0;a<d->nl;a++)for(int b=a+1;b<d->nl;b++)if(d->block[a]>>b&1)at+=snprintf(o+at,RL_ROOM,"%d-%d,",a,b);
  at+=snprintf(o+at,RL_ROOM,"/%d.%08x;",d->nx,rl_xsum(d));
 }
 at+=snprintf(o+at,RL_ROOM,"\n");
 return at<n?at:n-1;
}
