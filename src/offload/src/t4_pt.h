/* IPv4 passthrough configuration (t4_pt.c), published with the context table. */
#define T4_N 8
/* This router's own IPv4 addresses, one sorted set for all instances (3.5 WANs per port on 14 front ports
 * stay well below it); npud refuses t4 when there are more. */
#define T4_NLOCAL 256
/* One handed-over block behind a fixed-IP IPIP6 or DS-Lite tunnel or a PPPoE session (ppp): w is the
 * underlay toward the BR/AFTR or BRAS, d the downstream port. nl > 0: the underlay is a bridge or bond and
 * wl[] its legs (w the first); the BR/AFTR is reached on the leg it was last seen on. ndl > 0: the same
 * for the downstream side, dl[] (d the first); each address is sent to on the leg it was last seen on.
 * gen changes whenever the instance is pointed somewhere else, so neighbours learned before are not used. */
struct t4 {
 int on; struct dxl2 w,d; int nl; struct ptm wl[PT_NM]; int ndl; struct ptm dl[PT_NM];
 u64 wmac,peer,dmac;              /* router MAC on w, BR/AFTR next-hop or BRAS MAC, router MAC on d */
 u8 l6[16],p6[16];                /* tunnel local and remote IPv6 */
 int ppp; u16 sid;                /* PPPoE session instead of the IPv6 header */
 u32 net,mask;                    /* block (host order) */
 int mtu; u32 gen;                /* underlay MTU: larger inner packets go to the kernel */
};
/* local: frames to these addresses are left to the kernel, which delivers them here */
struct t4cfg { int on; struct t4 t[T4_N]; int nlocal; u32 local[T4_NLOCAL]; };
