/* PPPoE passthrough. Discovery and session frames (0x8863/0x8864) from a downstream port go straight
 * out of their WAN port from the RX callback; WAN frames to a learned client go back to it. The
 * router's own PPPoE (to the WAN MAC) is left alone. Clients are learned from downstream source MACs,
 * at most max per port, aged PT_AGE seconds after their last upstream frame or ended by a PADT. */
#define PT_NCLI 256
#define PT_AGE 300
/* A live session answers the BRAS's LCP echo requests (commonly every 10-60 s), so its client
 * is never silent this long. */
#define PT_IDLE 120
#define PT_LIVE (1UL<<63)
#define PT_TOMB (1UL<<62)
#define PT_MAC 0xffffffffffffUL
/* key: PT_LIVE | downstream index << 48 | MAC; PT_TOMB marks an aged slot inside a probe chain.
 * sid: the session of the client's last session frame or PADS, sid2: the one before it (a client may run two).
 * peer: the BRAS MAC last seen sending to the client; dsa: the switch port the client was last seen on
 * when its downstream endpoint is a switching domain; wl: where on the WAN that BRAS was seen (as pt_wdsa). */
struct ptcli { u64 key,seen,up,upb,dn,dnb,peer; u32 gen; u16 sid,sid2; u8 dsa,wl; } __attribute__((aligned(64)));
static struct ptcli pt_cli[PT_NCLI];
struct ptstat { u64 up,dn,spoof,limit; };
struct ptstat xgsproto_pt_stat;
static u32 pt_gen_seq;
/* A WAN that is a switching domain: the member a BRAS was last seen on (0 = none yet); a WAN of bridge legs:
 * that leg's index + 1. Only unicast PPPoE to the router or to a live client of the WAN moves it, so a frame
 * from elsewhere on the WAN cannot redirect the clients. Upstream frames go out there unless addressed to their
 * client's BRAS, whose own location (ptcli.wl) is used, as the bridge FDB would. Written by the data plane. */
static u8 pt_wdsa[PT_NW];

static unsigned pt_hash(u64 mac){mac^=mac>>23;mac*=0x9e3779b97f4a7c15UL;return (unsigned)(mac>>56)&(PT_NCLI-1);}
static struct ptcli *pt_lookup(u64 mac){
 for(unsigned i=0,h=pt_hash(mac);i<PT_NCLI;i++){
  struct ptcli *e=&pt_cli[(h+i)&(PT_NCLI-1)];u64 k=__atomic_load_n(&e->key,__ATOMIC_ACQUIRE);
  if(!k)return 0;
  if((k&PT_LIVE) && (k&PT_MAC)==mac)return e;
 }
 return 0;
}
static int pt_fresh(const struct ptcli *e,u64 now){return now-__atomic_load_n(&e->seen,__ATOMIC_RELAXED)<=PT_AGE;}
/* Live clients of downstream slot di under its current gen. */
static int pt_count(int di,u32 gen,u64 now){
 int n=0;
 for(int i=0;i<PT_NCLI;i++){const struct ptcli *e=&pt_cli[i];u64 k=__atomic_load_n(&e->key,__ATOMIC_ACQUIRE);
  if((k&PT_LIVE) && (int)((k>>48)&255)==di && e->gen==gen && pt_fresh(e,now))n++;}
 return n;
}
/* Frees the place of the longest-silent client of slot di silent over PT_IDLE; 0 when there is none. */
static int pt_reclaim(int di,u32 gen,u64 now){
 struct ptcli *old=0;u64 ok=0,idle=PT_IDLE;
 for(int i=0;i<PT_NCLI;i++){struct ptcli *e=&pt_cli[i];u64 k=__atomic_load_n(&e->key,__ATOMIC_ACQUIRE),t=now-__atomic_load_n(&e->seen,__ATOMIC_RELAXED);
  if((k&PT_LIVE) && (int)((k>>48)&255)==di && e->gen==gen && t<=PT_AGE && t>idle){old=e;ok=k;idle=t;}}
 return old && __atomic_compare_exchange_n(&old->key,&ok,PT_TOMB,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
}
static void pt_sid(struct ptcli *e,u16 sid){if(sid!=e->sid){e->sid2=e->sid;e->sid=sid;}}
/* A PADT for session sid of client e, still keyed k: the client ends with its last session. */
static void pt_end(struct ptcli *e,u64 k,u16 sid){
 if(sid==e->sid){e->sid=e->sid2;e->sid2=0;}else if(sid==e->sid2)e->sid2=0;
 if(!e->sid)__atomic_compare_exchange_n(&e->key,&k,PT_TOMB,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
}
static void pt_claim(struct ptcli *e,u64 now,u32 gen){e->up=e->upb=e->dn=e->dnb=e->peer=0;e->sid=e->sid2=0;e->wl=0;e->gen=gen;__atomic_store_n(&e->seen,now,__ATOMIC_RELAXED);}
/* The client entry for mac on downstream slot di, learned now if new; 0 when the slot is full. */
static struct ptcli *pt_learn(const struct ptcfg *c,u64 mac,int di,u64 now){
 const struct ptd *d=&c->d[di];int max=c->w[d->w].max;
 u64 want=PT_LIVE|(u64)di<<48|mac;
 struct ptcli *e=pt_lookup(mac);
 if(e){
  u64 k=__atomic_load_n(&e->key,__ATOMIC_ACQUIRE);
  if(k!=want || e->gen!=d->gen || !pt_fresh(e,now)) {   /* moved, re-pointed or aged: counts as new */
   if(pt_count(di,d->gen,now)>=max && !pt_reclaim(di,d->gen,now))return 0;
   if(!__atomic_compare_exchange_n(&e->key,&k,want,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return 0;
   pt_claim(e,now,d->gen);
  } else __atomic_store_n(&e->seen,now,__ATOMIC_RELAXED);
  return e;
 }
 if(pt_count(di,d->gen,now)>=max && !pt_reclaim(di,d->gen,now))return 0;
 for(unsigned i=0,h=pt_hash(mac);i<PT_NCLI;i++){
  e=&pt_cli[(h+i)&(PT_NCLI-1)];u64 k=__atomic_load_n(&e->key,__ATOMIC_ACQUIRE);
  if(k && !(k&PT_TOMB) && pt_fresh(e,now))continue;
  if(__atomic_compare_exchange_n(&e->key,&k,want,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)){pt_claim(e,now,d->gen);return e;}
 }
 return 0;
}
/* Linux bond transmit hash (bond_main.c __bond_xmit_hash with flow_dissector.c, 6.6) of a PPPoE frame as
 * the bond would send it: p its MACs, q its ethertype and payload (n bytes), tci the bond's 802.1Q tag.
 * bond_flow_ip takes no PPPoE, so layer2, layer2+3 and layer3+4 hash the Ethernet header; the encap
 * policies hash the session's IPv4/IPv6 packet (tunnels other than IP-in-IP are not followed). */
static u32 le32(const u8 *p){return (u32)p[0]|(u32)p[1]<<8|(u32)p[2]<<16|(u32)p[3]<<24;}
static u32 pt_bond_hash(int policy,const u8 *p,const u8 *q,int n,u16 tci){
 u32 eth=(u32)(p[5]^p[11])^get16(q);
 if(policy==5)return tci^((u32)p[6]<<16|(u32)p[7]<<8|p[8])^((u32)p[9]<<16|(u32)p[10]<<8|p[11]);
 if(policy!=3 && policy!=4)return eth;
 if(get16(q)!=0x8864 || n<10 || q[2]!=0x11 || q[3])return eth;   /* discovery or no valid session header: no flow */
 u16 pp=get16(q+8);int off=10;
 if(pp&0x0100){pp>>=8;off=9;}   /* compressed protocol field */
 int net=pp==0x21?4:pp==0x57?6:0;
 if(!net && (pp&0x0101)!=1)return eth;
 u32 sa=0,da=0,ports=0,icmp=0;
 for(int hdrs=0;net && hdrs<15;hdrs++){
  const u8 *ip=q+off;int ipp;
  if(net==4){
   if(n-off<20 || (ip[0]&15)<5)return eth;
   sa=le32(ip+12);da=le32(ip+16);off+=(ip[0]&15)*4;ipp=ip[9];
   if(get16(ip+6)&0x3fff){ports=0;break;}   /* a fragment: addresses only */
  } else {
   if(n-off<40)return eth;
   sa=le32(ip+8)^le32(ip+12)^le32(ip+16)^le32(ip+20);da=le32(ip+24)^le32(ip+28)^le32(ip+32)^le32(ip+36);off+=40;ipp=ip[6];
   while(ipp==0 || ipp==43 || ipp==60){if(n-off<2)return eth;ipp=q[off];off+=(q[off+1]+1)*8;}
   if(ipp==44){if(n-off<8)return eth;ports=0;break;}
  }
  ports=0;
  if(ipp==4 || ipp==41){net=ipp==4?4:6;continue;}
  if((ipp==1 || ipp==58) && n-off>=8){u8 t=q[off];u16 id=t==0 || t==8 || t==13 || t==14 || t==128 || t==129?(get16(q+off+4)?get16(q+off+4):1):0;icmp=t|(u32)q[off+1]<<8|(u32)id<<16;}
  int po=ipp==6 || ipp==17 || ipp==33 || ipp==50 || ipp==132 || ipp==136?0:ipp==51?4:-1;
  if(po>=0 && n-off-po>=4)ports=le32(q+off+po);
  break;
 }
 u32 h=policy==3?eth:icmp>>16?icmp:ports;
 h^=da^sa;h^=h>>16;h^=h>>8;
 return policy==4?h>>1:h;
}
/* in (port, switch port, VID on the wire) is a frame of endpoint e: 0 no, else the member index + 1 */
static int pt_at(const struct ptep *e,const struct dxl2 *in){
 if(e->nm){
  for(int k=0;k<e->nm;k++)if(e->m[k].port==in->port && (in->port || e->m[k].dsa==in->dsa) && e->m[k].vlan==in->vlan)return k+1;
  return 0;
 }
 if(e->untag && !in->port && (e->untag>>in->dsa&1))return !in->vlan;
 return dx_same(&e->l2,in);
}
/* Egress for endpoint e: at is where the peer was last seen (the domain member's switch port, or a bridge
 * leg's index + 1); a bond member is picked by the hash. The frame is the one to be sent, its header after
 * the source MAC h bytes long. */
static struct dxl2 pt_to(const struct ptep *e,int at,const u8 *p,int h,int len,int pri){
 struct dxl2 r=e->l2;
 if(e->nm){
  int k=e->follow?at-1:e->nm>1?(int)(pt_bond_hash(e->policy,p,p+12+h,len-12-h,(u16)(r.vlan?pri<<13|r.vlan:0))%(u32)e->nm):0;
  r.port=e->m[k].port;r.dsa=e->m[k].dsa;r.vlan=e->m[k].vlan;
 } else if(r.mask){r.dsa=at;if(e->untag>>at&1)r.vlan=0;}
 return r;
}
/* Where a frame of e arrived, as pt_to takes it: the switch port in a domain, the leg in a bridge. */
static int pt_seen(const struct ptep *e,int at,int dsa){return e->follow?at:dsa;}
/* pt_to has an egress for at: legs are re-programmed under readers that still hold an older leg number */
static int pt_known(const struct ptep *e,int at){return e->follow?at>=1 && at<=e->nm:!e->l2.mask || at;}
/* 1: consumed (queued for another port or dropped), 0: not passthrough. */
static int pt_one(const struct ptcfg *c,int port,int q,struct mbuf *m,struct dxout *o,u64 now){
 if(m->nb_segs!=1 || m->data_len<14+4+6)return 0;
 u8 *p=(u8 *)m->buf_addr+m->data_off;int dsa,vid,pri,h=dx_l2(port,m,p,&dsa,&vid,&pri);
 if(h<0)return 0;
 u16 et=get16(p+12+h);
 if(et!=0x8863 && et!=0x8864)return 0;
 struct dxl2 in={port,dsa,vid,0};u8 code=p[15+h];u16 sid=get16(p+16+h);int at;
 for(int di=0;di<PT_ND;di++){const struct ptd *d=&c->d[di];if(!d->on || !(at=pt_at(&d->e,&in)))continue;
  const struct ptw *w=&c->w[d->w];u64 sa=getmac(p+6);
  if((p[6]&1) || !sa || sa==w->mac){xgsproto_pt_stat.spoof++;dx_drop(o,m);return 1;}
  struct ptcli *e=pt_learn(c,sa,di,now);
  if(!e){xgsproto_pt_stat.limit++;dx_drop(o,m);return 1;}
  if(et==0x8864)pt_sid(e,sid);
  e->dsa=(u8)pt_seen(&d->e,at,dsa);
  int wat=e->wl && !(p[0]&1) && getmac(p)==e->peer?e->wl:pt_wdsa[d->w];
  if(!pt_known(&w->e,wat)){xgsproto_pt_stat.limit++;dx_drop(o,m);return 1;}   /* no BRAS seen on the WAN yet */
  struct dxl2 to=pt_to(&w->e,wat,p,h,m->data_len,pri);
  e->up++;e->upb+=m->pkt_len;xgsproto_pt_stat.up++;
  if(dx_retag(m,p,h,&to,pri)){dx_drop(o,m);return 1;}
  dx_queue(to.port,q,o,m);
  if(et==0x8863 && code==0xa7)pt_end(e,PT_LIVE|(u64)di<<48|sa,sid);
  return 1;
 }
 for(int wi=0;wi<PT_NW;wi++){const struct ptw *w=&c->w[wi];if(!w->on || !(at=pt_at(&w->e,&in)))continue;
  u64 da=getmac(p);u8 seen=(u8)pt_seen(&w->e,at,dsa);int track=w->e.l2.mask || w->e.follow;
  if(p[0]&1)return 0;
  if(da==w->mac){if(track)pt_wdsa[wi]=seen;return 0;}
  struct ptcli *e=pt_lookup(da);if(!e || !pt_fresh(e,now))return 0;
  u64 k=__atomic_load_n(&e->key,__ATOMIC_ACQUIRE);int di=(int)((k>>48)&255);
  const struct ptd *d=di<PT_ND?&c->d[di]:0;
  if(!d || !d->on || d->w!=wi || d->gen!=e->gen || !pt_known(&d->e,e->dsa))return 0;
  if(et==0x8863 && code==0x65)pt_sid(e,sid);   /* PADS */
  e->peer=getmac(p+6);
  if(track){e->wl=seen;pt_wdsa[wi]=seen;}
  e->dn++;e->dnb+=m->pkt_len;xgsproto_pt_stat.dn++;
  struct dxl2 to=pt_to(&d->e,e->dsa,p,h,m->data_len,pri);
  if(dx_retag(m,p,h,&to,pri)){dx_drop(o,m);return 1;}
  dx_queue(to.port,q,o,m);
  if(et==0x8863 && code==0xa7)pt_end(e,k,sid);
  return 1;
 }
 return 0;
}

/* ---- control (writer lock held, staged table) ---- */
/* The wire identities of e (port, switch port, VID on the wire); returns their number. */
static int pt_ids(const struct ptep *e,struct dxl2 *o){
 int n=0;
 if(e->l2.mask){for(int b=1;b<=10;b++)if(e->l2.mask>>b&1)o[n++]=(struct dxl2){0,b,e->untag>>b&1?0:e->l2.vlan,0};return n;}
 o[n++]=e->l2;
 for(int k=0;k<e->nm;k++)o[n++]=(struct dxl2){e->m[k].port,e->m[k].dsa,e->m[k].vlan,0};
 return n;
}
static int pt_overlap(const struct ptep *a,const struct ptep *b){
 struct dxl2 id[PT_NM+10];
 for(int i=0,n=pt_ids(a,id);i<n;i++)if(pt_at(b,&id[i]))return 1;
 for(int i=0,n=pt_ids(b,id);i<n;i++)if(pt_at(a,&id[i]))return 1;
 return 0;
}
static int pt_used(const struct ptcfg *c,const struct ptep *e,int skipw,int skipd){
 for(int i=0;i<PT_NW;i++)if(i!=skipw && c->w[i].on && pt_overlap(&c->w[i].e,e))return 1;
 for(int i=0;i<PT_ND;i++)if(i!=skipd && c->d[i].on && pt_overlap(&c->d[i].e,e))return 1;
 return 0;
}
static int pt_ep(struct ptep *e,int port,int dsa,int vlan,u32 mask,u32 untag){
 if(!dx_l2ok(port,dsa,vlan,mask) || (untag&~mask) || (untag && !vlan))return -1;
 bzero_(e,sizeof *e);e->l2=(struct dxl2){port,port || mask?-1:dsa,vlan,mask};e->untag=untag;
 return 0;
}
static void pt_recount(struct ptcfg *c){c->on=0;for(int i=0;i<PT_ND;i++)if(c->d[i].on && c->w[c->d[i].w].on)c->on=1;}
/* Every slot off; the following pt-wan/pt-down of the same transaction turn back on what stays. */
static int op_pt_reset(struct table *t){struct ptcfg *c=&t->pt;for(int i=0;i<PT_NW;i++)c->w[i].on=0;for(int i=0;i<PT_ND;i++)c->d[i].on=0;c->on=0;return 0;}
static int op_pt_wan(struct table *t,int wi,int port,int dsa,int vlan,u64 mac,int max,u32 mask,u32 untag){
 struct ptcfg *c=&t->pt;struct ptep e;
 if(wi<0 || wi>=PT_NW || pt_ep(&e,port,dsa,vlan,mask,untag) || !mac || mac>>48 || (mac>>40&1) || max<1 || max>PT_NCLI)return -1;
 if(pt_used(c,&e,wi,-1))return -2;
 struct ptw *w=&c->w[wi];
 if(!memeq(&w->e.l2,&e.l2,sizeof e.l2) || w->e.untag!=untag || w->mac!=mac)
  for(int i=0;i<PT_ND;i++)if(c->d[i].w==wi)c->d[i].gen=++pt_gen_seq;
 if(!memeq(&w->e.l2,&e.l2,sizeof e.l2))pt_wdsa[wi]=0;   /* a new WAN: where its peer was seen is not known */
 w->on=1;w->e=e;w->mac=mac;w->max=max;pt_recount(c);return 0;
}
static int op_pt_down(struct table *t,int di,int port,int dsa,int vlan,int wi,u32 mask,u32 untag){
 struct ptcfg *c=&t->pt;struct ptep e;
 if(di<0 || di>=PT_ND || pt_ep(&e,port,dsa,vlan,mask,untag) || wi<0 || wi>=PT_NW || !c->w[wi].on)return -1;
 if(pt_used(c,&e,-1,di))return -2;
 struct ptd *d=&c->d[di];
 if(!d->gen || !memeq(&d->e.l2,&e.l2,sizeof e.l2) || d->e.untag!=untag || d->w!=wi)d->gen=++pt_gen_seq;
 d->on=1;d->e=e;d->w=wi;pt_recount(c);return 0;
}
/* Adds a bond member to WAN (side 0) or downstream (side 1) slot i, programmed in the same transaction;
 * members do not change gen, so a bond failover keeps the clients. */
static struct ptep *pt_slot(struct ptcfg *c,int side,int i){
 return !side && i>=0 && i<PT_NW && c->w[i].on?&c->w[i].e:side==1 && i>=0 && i<PT_ND && c->d[i].on?&c->d[i].e:0;
}
/* Adds member (port, dsa, vlan) to endpoint e: a bond member (follow 0) or a bridge leg (follow 1). */
static int pt_add(struct ptcfg *c,int side,int i,struct ptep *e,int port,int dsa,int vlan,int follow,int policy){
 if(!e || e->l2.mask || e->nm==PT_NM || (e->nm && e->follow!=follow) || !dx_l2ok(port,dsa,vlan,0))return -1;
 struct ptep n=*e;n.m[n.nm++]=(struct ptm){port,port?-1:dsa,vlan};n.policy=policy;n.follow=follow;
 for(int k=0;k<e->nm;k++)if(e->m[k].port==port && (port || e->m[k].dsa==dsa) && e->m[k].vlan==vlan)return -1;
 if(pt_used(c,&n,side?-1:i,side?i:-1))return -2;
 *e=n;return 0;
}
static int op_pt_member(struct table *t,int side,int i,int port,int dsa,int policy){
 struct ptep *e=pt_slot(&t->pt,side,i);
 if(!e || policy<0 || policy>5)return -1;
 return pt_add(&t->pt,side,i,e,port,dsa,e->l2.vlan,0,policy);
}
/* Adds a bridge leg: frames to the endpoint leave on the leg its peer was last seen on. */
static int op_pt_leg(struct table *t,int side,int i,int port,int dsa,int vlan){
 return pt_add(&t->pt,side,i,pt_slot(&t->pt,side,i),port,dsa,vlan,1,0);
}
int xgsproto_pt_reset(void){STEP(op_pt_reset(t));}
int xgsproto_pt_wan(int wi,int port,int dsa,int vlan,u64 mac,int max,u32 mask,u32 untag){STEP(op_pt_wan(t,wi,port,dsa,vlan,mac,max,mask,untag));}
int xgsproto_pt_down(int di,int port,int dsa,int vlan,int wi,u32 mask,u32 untag){STEP(op_pt_down(t,di,port,dsa,vlan,wi,mask,untag));}
int xgsproto_pt_member(int side,int i,int port,int dsa,int policy){STEP(op_pt_member(t,side,i,port,dsa,policy));}
int xgsproto_pt_leg(int side,int i,int port,int dsa,int vlan){STEP(op_pt_leg(t,side,i,port,dsa,vlan));}
static int pt_ep_port(const struct ptep *e,int port){
 if(e->l2.port==port)return 1;
 for(int k=0;k<e->nm;k++)if(e->m[k].port==port)return 1;
 return 0;
}
/* A port carrying passthrough keeps its callbacks when its last WAN context goes. */
static int pt_port_used(const struct table *t,int port){
 const struct ptcfg *c=&t->pt;
 for(int i=0;i<PT_NW;i++)if(c->w[i].on && pt_ep_port(&c->w[i].e,port))return 1;
 for(int i=0;i<PT_ND;i++)if(c->d[i].on && pt_ep_port(&c->d[i].e,port))return 1;
 return 0;
}
/* Control thread, once a second: aged clients become tombstones; all go when passthrough is off. */
static void pt_tick(u64 now,int off){
 for(int i=0;i<PT_NCLI;i++){struct ptcli *e=&pt_cli[i];u64 k=__atomic_load_n(&e->key,__ATOMIC_ACQUIRE);
  if((k&PT_LIVE) && (off || !pt_fresh(e,now)))__atomic_compare_exchange_n(&e->key,&k,PT_TOMB,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);}
}
/* One reply line: clients from slot index start; next=-1 when the table is done. */
int xgsproto_pt_clients(int start,char *o,int n){
 if(start<0 || start>=PT_NCLI)return -1;
 const struct table *tb=__atomic_load_n(&cur_table,__ATOMIC_ACQUIRE);u64 now=dx_now();
 int at=snprintf(o,(unsigned long)n,"OK"),i=start;
 for(;i<PT_NCLI;i++){const struct ptcli *e=&pt_cli[i];u64 k=__atomic_load_n(&e->key,__ATOMIC_ACQUIRE);int di=(int)((k>>48)&255);
  if(!(k&PT_LIVE) || di>=PT_ND || !tb->pt.d[di].on || tb->pt.d[di].gen!=e->gen || !pt_fresh(e,now))continue;
  if(at+120>n-24)break;
  at+=snprintf(o+at,(unsigned long)(n-at)," %012lx,%d,%u,%lu,%lu,%lu,%lu,%lu,%012lx,%u",k&PT_MAC,di,e->sid,e->up,e->upb,e->dn,e->dnb,now-e->seen,e->peer,e->dsa);}
 return at+snprintf(o+at,(unsigned long)(n-at)," next=%d\n",i<PT_NCLI?i:-1);
}
/* port:dsa:vlan:mask:untag; a bond adds :policy/ and one hex digit per member (DPDK port, or 4 + switch
 * port), bridge legs :L/ and <hex digit>.<VID>, per leg */
static int pt_ep_text(char *o,int n,const struct ptep *e){
 int at=snprintf(o,(unsigned long)n,"%d:%d:%d:%x:%x",e->l2.port,e->l2.dsa,e->l2.vlan,e->l2.mask,e->untag);
 if(e->nm && e->follow)at+=snprintf(o+at,(unsigned long)(n-at),":L/");
 else if(e->nm)at+=snprintf(o+at,(unsigned long)(n-at),":%d/",e->policy);
 for(int k=0;k<e->nm;k++){
  at+=snprintf(o+at,(unsigned long)(n-at),"%x",e->m[k].port?e->m[k].port:4+e->m[k].dsa);
  if(e->follow)at+=snprintf(o+at,(unsigned long)(n-at),".%d,",e->m[k].vlan);
 }
 return at;
}
int xgsproto_pt_status(char *o,int n){
 const struct table *tb=__atomic_load_n(&cur_table,__ATOMIC_ACQUIRE);const struct ptstat *s=&xgsproto_pt_stat;
 int at=snprintf(o,(unsigned long)n,"OK on=%d frames_up=%lu frames_down=%lu spoof=%lu limit=%lu txdrop=%lu wan=",tb->pt.on,s->up,s->dn,s->spoof,s->limit,xgsproto_dx_txdrop);
 for(int i=0;i<PT_NW;i++)if(tb->pt.w[i].on){at+=snprintf(o+at,(unsigned long)(n-at),"%d:",i);at+=pt_ep_text(o+at,n-at,&tb->pt.w[i].e);at+=snprintf(o+at,(unsigned long)(n-at),",");}
 at+=snprintf(o+at,(unsigned long)(n-at)," downstream=");
 for(int i=0;i<PT_ND;i++)if(tb->pt.d[i].on){at+=snprintf(o+at,(unsigned long)(n-at),"%d:%d:",i,tb->pt.d[i].w);at+=pt_ep_text(o+at,n-at,&tb->pt.d[i].e);at+=snprintf(o+at,(unsigned long)(n-at),",");}
 return at+snprintf(o+at,(unsigned long)(n-at),"\n");
}
