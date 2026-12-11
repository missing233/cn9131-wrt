/* PPPoE relay inside a Linux bridge (br_relay.c), published with the context table. */
#define RL_ND 8
#define RL_NX 32
/* One bridge VLAN: its legs (struct ptm, VID on each leg's wire). block[i] bit j: leg i does not send to
 * leg j (protected ports). age: the bridge's FDB ageing in seconds. gen changes with the legs, so MACs
 * learned before are not used. x[]: MACs the bridge itself places (its own addresses, user FDB entries),
 * never learned and never relayed to. */
struct rld { int on,nl,age,nx; u32 gen; struct ptm l[PT_NM]; u32 block[PT_NM]; u64 x[RL_NX]; };
struct rlcfg { int on; struct rld d[RL_ND]; };
