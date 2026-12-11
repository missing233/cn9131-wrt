/* PPPoE passthrough configuration, published with the context table (see pppoe_pt.c). */
#define PT_NW 2
#define PT_ND 16
#define PT_NM 16
/* A direct-forwarding endpoint (direct.c): DPDK line port; dsa: switch port when port is 0; vlan: 0
 * untagged. mask: a switching domain of the chip (bit n = switch port n) taken as one endpoint; its
 * frames come from any member, and what goes to it is sent to the member the peer was seen on. */
struct dxl2 { int port,dsa,vlan; u32 mask; };
/* A passthrough endpoint. untag: domain members carrying l2.vlan untagged (a VLAN of a filtering bridge).
 * nm > 0: members m[], each with the VID on its own wire, l2 the first (identity). follow 0: a Linux bond,
 * its usable members in slave order; frames to it leave on the member its transmit hash policy picks.
 * follow 1: the legs of a Linux bridge VLAN; frames to it leave on the leg the peer was last seen on. */
struct ptm { int port,dsa,vlan; };
struct ptep { struct dxl2 l2; u32 untag; int nm,policy,follow; struct ptm m[PT_NM]; };
/* gen changes whenever a downstream slot is pointed somewhere else: clients learned under an
 * older gen are not forwarded to it. */
struct ptw { int on; struct ptep e; u64 mac; int max; };
struct ptd { int on; struct ptep e; int w; u32 gen; };
struct ptcfg { int on; struct ptw w[PT_NW]; struct ptd d[PT_ND]; };
