/* Direct forwarding from the RX callback: frames a rule claims are rewritten for their egress port
 * and sent with the PMD burst of that port, never reaching USFP's forwarding or x86. A rule kind is
 * one *_one() classifier (pppoe_pt.c) called from direct_one(); it returns 1 for a consumed frame
 * (queued with dx_queue or dropped with dx_drop) and 0 to leave the frame to USFP. */
#define DX_BURST 32
u64 xgsproto_dx_txdrop;
static u64 dx_now(void){u64 c,f;__asm__ volatile("mrs %0, cntvct_el0":"=r"(c));__asm__ volatile("mrs %0, cntfrq_el0":"=r"(f));return c/f;}
/* rte_eth_tx_burst without the TX callbacks: the frame is already final. The mrvl PMD keeps a
 * shadow queue and HIF per lcore, so a worker may send on any queue of any port. */
static u16 dx_send(int port,int q,struct mbuf **m,u16 n){
 u64 dev=USFP_ETH_DEVICES+(u64)port*USFP_ETH_DEV_STRIDE;
 u16 (*burst)(void *,struct mbuf **,u16)=*(u16 (**)(void *,struct mbuf **,u16))(dev+8);
 u64 data=*(u64 *)(dev+0x18);
 u16 ntx=*(u16 *)(data+0x52);void **txq=*(void ***)(data+0x48);
 return burst(txq[q%ntx],m,n);
}
#define USFP_PKTMBUF_FREE_BULK 0x5440a0UL
static void dx_free(struct mbuf **m,unsigned n){((void (*)(struct mbuf **,unsigned))USFP_PKTMBUF_FREE_BULK)(m,n);}

static int dx_same(const struct dxl2 *a,const struct dxl2 *b){
 if(a->port!=b->port || a->vlan!=b->vlan)return 0;
 if(a->port)return 1;
 u32 ma=a->mask?a->mask:1u<<a->dsa,mb=b->mask?b->mask:1u<<b->dsa;
 return (ma&mb)!=0;
}
/* Link layer of a frame: header length after the source MAC (DSA tag and VLAN tags), link-layer code
 * (w_parse; "vid" of endpoints is that code) and PCP; -1 when the frame is not for direct forwarding
 * (no FORWARD tag, hardware VLAN metadata). */
static int dx_l2(int port,const struct mbuf *m,const u8 *p,int *dsa,int *vid,int *pri){return w_parse(port,m,p,0xc0,dsa,vid,pri);}
/* Length and bytes of the header after the source MAC for egress on to: FROM_CPU tag as USFP builds
 * it (prep_mbuf_for_port_soc_switch_dsa) and the tags of its code. */
static int dx_hlen(const struct dxl2 *to){return w_len(to->port,to->vlan);}
static void dx_tag(u8 *p,const struct dxl2 *to,int pri){w_put(p,to->port,to->vlan,pri,0x40,(u8)(to->dsa<<3));}
static int dx_retag(struct mbuf *m,u8 *p,int h,const struct dxl2 *to,int pri){
 int d=dx_hlen(to)-h;
 if(d>0 && m->data_off<d)return -1;
 if(d){memmove(p-d,p,12);p-=d;m->data_off-=d;m->data_len+=d;m->pkt_len+=d;}
 dx_tag(p,to,pri);
 m->ol_flags&=0x6000000000000000UL;m->packet_type=0;
 return 0;
}
struct dxout { struct mbuf *m[NPORT][DX_BURST]; u16 n[NPORT]; struct mbuf *drop[DX_BURST]; u16 nd; };
static void dx_flush(int port,int q,struct dxout *o){
 u16 n=o->n[port];if(!n)return;
 u16 sent=dx_send(port,q,o->m[port],n);
 if(sent<n){dx_free(o->m[port]+sent,n-sent);xgsproto_dx_txdrop+=n-sent;}
 o->n[port]=0;
}
static void dx_queue(int port,int q,struct dxout *o,struct mbuf *m){if(o->n[port]==DX_BURST)dx_flush(port,q,o);o->m[port][o->n[port]++]=m;}
static void dx_drop(struct dxout *o,struct mbuf *m){if(o->nd==DX_BURST){dx_free(o->drop,o->nd);o->nd=0;}o->drop[o->nd++]=m;}
static int dx_l2ok(int port,int dsa,int vlan,u32 mask){
 return port>=0 && port<NPORT && w_ok(vlan) && (port ? !mask : mask ? !(mask&~0x7feU) : dsa>=1 && dsa<=10);
}
