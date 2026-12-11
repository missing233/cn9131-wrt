/* Included by adapter.c after aqm.c. Host port (giu-0) transmit: hq_tx replaces the PMD burst in dev+8
 * and keeps the last slots of each queue for the box's own traffic: transit stops at HQ_RSV_LOCAL +
 * HQ_RSV_CTL free slots, frames for the box at HQ_RSV_CTL, a cmsg may use them all.
 * Runs inside the vendor's per-port ticket lock when the queue has more than one sending lcore. */
#define HQ_NQ 8
#define HQ_RSV_CTL 64
#define HQ_RSV_LOCAL 256
#define HQ_TXQ_INFLIGHT 0x24    /* mvgiu txq shadow queue: frames sent and not yet released (u16) */
#define HQ_TXQ_SIZE 0x28        /* its size (u16); the PMD takes size - 1 - inflight */
enum { HQ_TRANSIT=0, HQ_LOCAL=1, HQ_CTL=2 };
/* Counters are per queue: written under the same serialisation as the PMD's txq. */
struct hq { void *txq; u64 squeezed,local,local_drop,ctl_full,transit_drop; } __attribute__((aligned(64)));
static struct hq hq[HQ_NQ];
static int hq_nq,hq_port=-1;
static aq_burst_fn hq_pmd;

#define USFP_GIU_TX_BURST    0x525b78UL   /* mvgiu_tx_pkt_burst; mvgiu_dev_configure stores it at dev+8 */
#define USFP_GIU_TX_BURST_SG 0x5265d0UL   /* its scatter-gather burst, stored instead with MULTI_SEGS */
#define HQ_GIU_TX_BURST ((aq_burst_fn)USFP_GIU_TX_BURST)
#define HQ_GIU_TX_BURST_SG ((aq_burst_fn)USFP_GIU_TX_BURST_SG)

static int hl_has4(const struct hlcfg *c,u32 a){
 int lo=0,hi=c->n4;
 while(lo<hi){int mid=(lo+hi)/2;if(c->a4[mid]==a)return 1;if(c->a4[mid]<a)lo=mid+1;else hi=mid;}
 return 0;
}
static int cmp16(const u8 *a,const u8 *b){for(int i=0;i<16;i++)if(a[i]!=b[i])return a[i]<b[i]?-1:1;return 0;}
static int hl_has6(const struct hlcfg *c,const u8 *a){
 int lo=0,hi=c->n6;
 while(lo<hi){int mid=(lo+hi)/2,r=cmp16(c->a6[mid],a);if(!r)return 1;if(r<0)lo=mid+1;else hi=mid;}
 return 0;
}
/* A unicast IP frame to one of the box's addresses is the box's own only when it cannot be the reply
 * of a masqueraded connection or a tunnel's payload: both carry that address too, and the conntrack
 * entry that tells them apart is on the x86. Control protocols (ICMP, IGMP, ICMPv6, OSPF, PIM, VRRP)
 * and TCP/UDP to a port below 1024 qualify; NAT keeps unprivileged source ports at 1024 and above. */
static int hq_l4_local(u8 proto,const u8 *l4,unsigned room){
 if(proto==1 || proto==2 || proto==58 || proto==89 || proto==103 || proto==112)return 1;
 if(proto!=6 && proto!=17)return 0;
 return room>=4 && get16(l4+2)<1024;
}
/* HQ_CTL: cmsg (pport tag 254). HQ_LOCAL: what the x86 consumes itself
 * whatever its NAT state: non-IP (ARP, PPPoE discovery and link control, LLDP), link-scope multicast and
 * broadcast (ND/RA, DHCP, routing hellos), IPv6 link-local, and hq_l4_local frames to the box's addresses.
 * Also inside VLAN tags and a PPPoE session. A frame too short to parse counts as the box's. */
static int hq_class(const struct hlcfg *c,const struct mbuf *m){
 if(!m->buf_addr || m->data_len<HOST_ETH+14)return HQ_LOCAL;
 const u8 *p=(const u8 *)m->buf_addr+m->data_off,*e=p+HOST_ETH;unsigned room=m->data_len-HOST_ETH,o=12;
 if(p[0]==0 && p[1]==254)return HQ_CTL;
 u16 t=get16(e+o);
 while(is_tpid(t) && o+6<=room){o+=4;t=get16(e+o);}
 o+=2;
 if(t==0x8864){
  if(o+8>room)return HQ_LOCAL;
  u16 ppp=get16(e+o+6);o+=8;
  t=ppp==0x0021?0x0800:ppp==0x0057?0x86dd:0;
 }
 if(t==0x0800){
  if(o+20>room)return HQ_LOCAL;
  const u8 *ip=e+o;u32 d=get32(ip+16);unsigned ihl=(ip[0]&15u)*4;
  if(d>=0xe0000000U)return d>>8==0xe00000U || d==0xffffffffU;
  if(e[0]&1)return HQ_LOCAL;
  if(!hl_has4(c,d) || (get16(ip+6)&0x1fff) || ihl<20 || o+ihl>room)return HQ_TRANSIT;
  return hq_l4_local(ip[9],ip+ihl,room-o-ihl);
 }
 if(t==0x86dd){
  if(o+40>room)return HQ_LOCAL;
  const u8 *ip=e+o,*d=ip+24;
  if(d[0]==0xff)return (d[1]&15)<=2;
  if((d[0]==0xfe && (d[1]&0xc0)==0x80) || (e[0]&1))return HQ_LOCAL;
  if(!hl_has6(c,d))return HQ_TRANSIT;
  return hq_l4_local(ip[6],ip+40,room-o-40);
 }
 return HQ_LOCAL;
}
static struct hq *hq_of(void *txq){for(int i=0;i<hq_nq;i++)if(hq[i].txq==txq)return &hq[i];return 0;}
static int hq_clamp(int v,int hi){return v<0?0:v>hi?hi:v;}
/* The caller frees [returned, n), as with the PMD. With room to spare the burst goes to the PMD as it is.
 * Otherwise it is reordered [cmsg][box][transit] with the frames over their class's limit at the end, and
 * the PMD gets the admitted part: also when that is empty, since the PMD releases completed sends (and so
 * frees room) only when called. */
static u16 hq_tx(void *txq,struct mbuf **p,u16 n){
 int room=*(u16 *)((u8 *)txq+HQ_TXQ_SIZE)-1-*(u16 *)((u8 *)txq+HQ_TXQ_INFLIGHT);
 struct hq *h;
 if(!n || room>=n+HQ_RSV_CTL+HQ_RSV_LOCAL || !(h=hq_of(txq)))return hq_pmd(txq,p,n);
 u8 cls[n];struct mbuf *out[n];
 int cnt[3]={0,0,0};
 struct rslot *r=&rslot[slot_of(2,0,(int)(h-hq))];
 const struct table *tb=reader_enter(r);
 for(u16 i=0;i<n;i++){cls[i]=(u8)hq_class(&tb->hl,p[i]);cnt[cls[i]]++;}
 reader_leave(r);
 int nc=cnt[HQ_CTL],nl=cnt[HQ_LOCAL],nt=cnt[HQ_TRANSIT];
 int al=hq_clamp(room-nc-HQ_RSV_CTL,nl),at=hq_clamp(room-nc-al-HQ_RSV_CTL-HQ_RSV_LOCAL,nt);
 /* next slot per class: admitted cmsg, box, transit, then refused box, transit */
 int at_c=0,at_l=nc,at_t=nc+al,rj_l=nc+al+at,rj_t=rj_l+nl-al,seen_l=0,seen_t=0;
 for(u16 i=0;i<n;i++){
  if(cls[i]==HQ_CTL)out[at_c++]=p[i];
  else if(cls[i]==HQ_LOCAL)out[seen_l++<al?at_l++:rj_l++]=p[i];
  else out[seen_t++<at?at_t++:rj_t++]=p[i];
 }
 for(u16 i=0;i<n;i++)p[i]=out[i];
 int s=hq_pmd(txq,p,(u16)(nc+al+at));
 int sl=hq_clamp(s-nc,al);
 h->squeezed++;
 h->local+=(u64)sl;h->local_drop+=(u64)(nl-sl);
 h->ctl_full+=(u64)(nc-hq_clamp(s,nc));
 h->transit_drop+=(u64)(nt-hq_clamp(s-nc-al,at));
 return (u16)s;
}
/* giu-0 is the first DPDK port whose burst is mvgiu's (plain or scatter-gather, as mvgiu_dev_configure picked):
 * USFP creates it after the PP2 ports and configures it before its workers run. */
static int hq_is_giu(aq_burst_fn f){return f==HQ_GIU_TX_BURST || f==HQ_GIU_TX_BURST_SG;}
static int hq_find(void){
 for(int p=0;p<NPORT;p++){u8 *dev=aq_dev(p);if(*(u64 *)(dev+0x18) && hq_is_giu(*(aq_burst_fn *)(dev+8)))return p;}
 return -1;
}
/* 0 installed, -9 not ready (no giu port yet, or its queues not set up), -5 more queues than HQ_NQ. */
static int hq_install(int port){
 u8 *dev=aq_dev(port);u64 data=*(u64 *)(dev+0x18);
 aq_burst_fn *slot=(aq_burst_fn *)(dev+8),pmd=*slot;
 int ntx=*(u16 *)(data+0x52);void **txq=*(void ***)(data+0x48);
 if(ntx<1 || !txq)return -9;
 if(ntx>HQ_NQ)return -5;
 for(int q=0;q<ntx;q++)if(!txq[q])return -9;
 for(int q=0;q<ntx;q++)hq[q].txq=txq[q];
 hq_nq=ntx;hq_pmd=pmd;
 __atomic_store_n(slot,hq_tx,__ATOMIC_RELEASE);
 hq_port=port;
 return 0;
}
/* Control thread, every loop until done: wraps the giu-0 burst once USFP has configured the port.
 * hq_state: 0 installed, else the last reason. */
static int hq_state=-9;
void xgsproto_hostq_start(void){
 if(hq_port>=0)return;
 int p=hq_find();
 if(p>=0)hq_state=hq_install(p);
}

/* Address set, in a transaction: host-reset, then host-local4/host-local6 in ascending order. */
static int op_hl_reset(struct table *t){t->hl.n4=0;t->hl.n6=0;return 0;}
static int op_hl4(struct table *t,u32 a){
 struct hlcfg *c=&t->hl;
 if(c->n4==HL_N4 || (c->n4 && a<=c->a4[c->n4-1]))return -1;
 c->a4[c->n4++]=a;return 0;
}
static int op_hl6(struct table *t,const u8 *a){
 struct hlcfg *c=&t->hl;
 if(c->n6==HL_N6 || (c->n6 && cmp16(a,c->a6[c->n6-1])<=0))return -1;
 for(int i=0;i<16;i++)c->a6[c->n6][i]=a[i];
 c->n6++;return 0;
}
int xgsproto_host_reset(void){STEP(op_hl_reset(t));}
int xgsproto_host_local4(u32 a){STEP(op_hl4(t,a));}
int xgsproto_host_local6(const char *hex){u8 a[16];if(hex16(a,hex))return -4;STEP(op_hl6(t,a));}
/* "OK host n4=<n> n6=<n> sig=<fnv-1a 32 of the IPv4 addresses big-endian, then the IPv6 ones>": npud
 * compares it with the set it wants and writes the set again when they differ (a new USFP starts empty). */
int xgsproto_host_status(char *o,int n){
 const struct table *t=cur_table;u32 h=0x811c9dc5U;
 for(int i=0;i<t->hl.n4;i++)for(int b=24;b>=0;b-=8){h^=(t->hl.a4[i]>>b)&0xff;h*=0x01000193U;}
 for(int i=0;i<t->hl.n6;i++)for(int b=0;b<16;b++){h^=t->hl.a6[i][b];h*=0x01000193U;}
 return snprintf(o,(unsigned long)n,"OK host n4=%d n6=%d sig=%08x\n",t->hl.n4,t->hl.n6,h);
}
static void hq_dump(int fd){
 char line[300];struct hq s={0};
 for(int q=0;q<hq_nq;q++){s.squeezed+=hq[q].squeezed;s.local+=hq[q].local;s.local_drop+=hq[q].local_drop;s.ctl_full+=hq[q].ctl_full;s.transit_drop+=hq[q].transit_drop;}
 int len=snprintf(line,sizeof line,"HOSTQ port=%d state=%d queues=%d squeezed=%lu local=%lu local_drop=%lu cmsg_full=%lu transit_drop=%lu addr4=%d addr6=%d\n",
  hq_port,hq_state,hq_nq,s.squeezed,s.local,s.local_drop,s.ctl_full,s.transit_drop,cur_table->hl.n4,cur_table->hl.n6);
 write(fd,line,len);
}
