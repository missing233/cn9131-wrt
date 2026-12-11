/* SPDX-License-Identifier: GPL-2.0 */
/* ESP offload for SAs on a bound l3dev, stacked like bonding: the SA stays on the l3dev, the
 * underlay carries it as xso.real_dev, and the steer hook hands the frame to the underlay with
 * the binding's tag MAC. Also used for SAs on a bond, its 802.1Q device, a bridge or its VLAN
 * device, and a macvlan: an SA sits on the port (or bond slave) its frames leave on. Inbound SAs
 * of a bond or bridge sit on one lookup port for life (l3_bond_key, espmap). */
#include <linux/if_ether.h>
#include <linux/inetdevice.h>
#include <linux/spinlock.h>
#include <linux/percpu.h>
#include <linux/workqueue.h>
#include <net/ipv6_stubs.h>
#include <net/xfrm.h>
#include <net/netfilter/nf_conntrack_l4proto.h>
#include <net/netfilter/nf_conntrack_timeout.h>
#include "natleak.h"
#include "espmap.h"

/* A kernel without 0003 has neither symbol: no l3dev gets HW_ESP, IPsec stays in software. */
#pragma weak xfrm_steer_hook_register
#pragma weak xfrm_steer_hook_unregister
/* A kernel whose steer sends a bond's frame on with the link header it has (0003); without it the
 * frame would get a second one, so bonds keep bonding's table. */
#pragma weak xfrm_steer_linked

static bool l3_steer_on;
static unsigned long st_esp_soft, st_esp_moves, st_esp_bond, st_esp_bridge, st_esp_macvlan;
module_param_named(stat_esp_soft, st_esp_soft, ulong, 0444);
module_param_named(stat_esp_bond, st_esp_bond, ulong, 0444);	/* HW-branch frames of SAs on a bond or its VLAN device itself */
module_param_named(stat_esp_bridge, st_esp_bridge, ulong, 0444);	/* HW-branch frames of SAs on a bridge or its VLAN device */
module_param_named(stat_esp_macvlan, st_esp_macvlan, ulong, 0444);	/* HW-branch frames of SAs on a macvlan over a port */
module_param_named(stat_esp_moves, st_esp_moves, ulong, 0444);
static unsigned long st_esp_unmapped;
module_param_named(stat_esp_unmapped, st_esp_unmapped, ulong, 0444);	/* SAs l3_flow_tick took off the NPU */

/* SAs this table carries: xso.real_dev holds no reference, so the entries are
 * torn down synchronously when the l3dev or its underlay unregisters. */
struct l3_sa {
	struct list_head list;
	struct xfrm_state *x;
	u32 gen;		/* binding the underlay installation belongs to (l3dev_ctx.gen) */
	bool flipped;		/* inbound: the NPU dropped it from its table (l3dev_xfrm_remote_advance); installed again */
	bool grouped;		/* inbound on a bond or bridge of NPU ports: placed by the espmap confirmation */
	bool again;		/* flipped outside a group and installed once more: the next flip leaves it on the host */
	int bond;		/* ifindex of the bond, or for inbound the bridge, it was placed for (l3_bond_key) */
	/* outbound ESP-in-UDP (l3_flow_tracked), l3_flow_tick: */
	struct nf_conn *ct;	/* conntrack entry of the encapsulation flow, held while it maps the SA's port */
	u64 packets;		/* x->curlft.packets when ct was last refreshed */
	bool unmapped;		/* that mapping went: off the NPU until an entry maps the SA's port again */
};
static LIST_HEAD(l3_sas);
static DEFINE_SPINLOCK(l3_sas_lock);

static u8 l3_fam(u16 family)
{
	return family == AF_INET6 ? L3_FAM_V6 : L3_FAM_V4;
}

/* The SA's UDP port on this side: strongSwan's port_nat_t. */
static u16 l3_esp_local_port(const struct xfrm_state *x)
{
	return ntohs(x->xso.dir == XFRM_DEV_OFFLOAD_IN ? x->encap->encap_dport : x->encap->encap_sport);
}

/* MAP-E (binding with a port set): the BR forwards only the CE's port-set ports, so
 * an SA is offloaded only when it is UDP-encapsulated with the local port in the set.
 * Anything else stays a software SA, where the map interface's SNAT rewrites the
 * port into the set; offloaded it would leave as ciphertext the BR drops. */
static const char *l3_esp_reason(const struct l3dev_ctx *c, const struct xfrm_state *x)
{
	bool in = x->xso.dir == XFRM_DEV_OFFLOAD_IN;

	if (!c->psid.len)
		return NULL;
	if (!x->encap)
		return in ? "inbound:esp-without-udp-encap" : "outbound:esp-without-udp-encap";
	if (xgs_psid_port_ok(&c->psid, l3_esp_local_port(x)))
		return NULL;
	return in ? "inbound:nat-t-port-outside-port-set" : "outbound:nat-t-port-outside-port-set";
}

/* The conntrack entry of an outbound SA's ESP-in-UDP flow, with a reference. IKE runs on the same
 * socket, so the flow has one; the other direction's destination is the source port the software
 * path gives the encapsulation on the wire (*port). NULL: no entry (no NAT, or none yet: a new one
 * keeps a free port). */
static struct nf_conn *l3_esp_flow(const struct xfrm_state *x, u16 *port)
{
	struct nf_conntrack_tuple_hash *h;
	struct nf_conntrack_tuple t = {};
	struct nf_conn *ct;

	*port = 0;
	if (x->xso.dir != XFRM_DEV_OFFLOAD_OUT || !x->encap || x->props.family != AF_INET)
		return NULL;
	t.src.l3num = AF_INET;
	t.src.u3.ip = x->props.saddr.a4;
	t.src.u.udp.port = x->encap->encap_sport;
	t.dst.u3.ip = x->id.daddr.a4;
	t.dst.u.udp.port = x->encap->encap_dport;
	t.dst.protonum = IPPROTO_UDP;
	h = nf_conntrack_find_get(read_pnet(&x->xs_net), &nf_ct_zone_dflt, &t);
	if (!h)
		return NULL;
	ct = nf_ct_tuplehash_to_ctrack(h);
	*port = ntohs(ct->tuplehash[!NF_CT_DIRECTION(h)].tuple.dst.u.udp.port);
	return ct;
}

/* the encapsulation's source port on the wire; 0 without an entry */
static u16 l3_esp_wire_port(const struct xfrm_state *x)
{
	struct nf_conn *ct;
	u16 port;

	ct = l3_esp_flow(x, &port);
	if (ct)
		nf_ct_put(ct);
	return port;
}

/* Installing an SA: also when source NAT gave the encapsulation another port than the SA's (that
 * one was taken). The NPU sends from the SA's port, which is another flow's there. */
static const char *l3_esp_refused(const struct l3dev_ctx *c, const struct xfrm_state *x, u16 wire)
{
	const char *reason = l3_esp_reason(c, x);

	if (!reason && x->xso.dir == XFRM_DEV_OFFLOAD_OUT && x->encap && wire && wire != l3_esp_local_port(x))
		reason = "outbound:nat-t-port-remapped";
	return reason;
}

/* The NPU sends an outbound ESP-in-UDP SA from x->encap's port without a conntrack lookup, so the
 * encapsulation flow's entry is neither refreshed nor followed. l3_flow_tick refreshes it while the
 * NPU counts packets, and takes the SA off the NPU when the entry dies or maps another port. */
#define L3_FLOW_TICK	HZ	/* well below any UDP conntrack timeout */

static bool l3_flow_tracked(const struct xfrm_state *x)
{
	return x->xso.dir == XFRM_DEV_OFFLOAD_OUT && x->encap && x->props.family == AF_INET;
}

enum { L3_FLOW_KEEP, L3_FLOW_HOLD, L3_FLOW_LEAVE, L3_FLOW_BACK };

/* What an SA without a live held entry does, from the entry its flow has now (wire: the port that
 * entry gives it, 0 without one). An SA that never had an entry (untracked flow) stays on the NPU. */
static int l3_flow_next(bool on_npu, bool unmapped, bool held, u16 wire, u16 port)
{
	if (unmapped)
		return on_npu ? L3_FLOW_LEAVE : wire == port ? L3_FLOW_BACK : L3_FLOW_KEEP;
	if (!on_npu)
		return L3_FLOW_KEEP;
	if (wire == port)
		return L3_FLOW_HOLD;
	return wire || held ? L3_FLOW_LEAVE : L3_FLOW_KEEP;
}

static bool l3_flow_alive(const struct nf_conn *ct)
{
	return !nf_ct_is_dying(ct) && !nf_ct_is_expired(ct);
}

/* the timeout udp_packet gives the entry for a packet of the flow */
static void l3_flow_refresh(struct nf_conn *ct)
{
	const unsigned int *t = nf_ct_timeout_lookup(ct) ?: nf_udp_pernet(nf_ct_net(ct))->timeouts;

	nf_ct_refresh(ct, NULL, t[test_bit(IPS_SEEN_REPLY_BIT, &ct->status) ? UDP_CT_REPLIED : UDP_CT_UNREPLIED]);
}

/* (l3_sas_lock) One tick for a tracked SA; true: l3_refresh has to move it (off or back on the NPU) */
static bool l3_flow_step(struct l3_sa *s)
{
	struct xfrm_state *x = s->x;
	bool on = READ_ONCE(x->xso.real_dev), held = false;
	u64 packets = READ_ONCE(x->curlft.packets);
	struct nf_conn *ct;
	u16 wire;
	int next;

	/* off the NPU for another reason: the software path keeps the entry */
	if (READ_ONCE(x->km.state) != XFRM_STATE_VALID || (!on && !s->unmapped))
		return false;
	if (on && !s->unmapped && s->ct && l3_flow_alive(s->ct)) {
		if (packets != s->packets)
			l3_flow_refresh(s->ct);
		s->packets = packets;
		return false;
	}
	if (s->ct) {
		nf_ct_put(s->ct);
		s->ct = NULL;
		held = true;
	}
	ct = l3_esp_flow(x, &wire);
	next = l3_flow_next(on, s->unmapped, held, wire, l3_esp_local_port(x));
	if (next == L3_FLOW_HOLD) {
		s->ct = ct;
		s->packets = packets;
		return false;
	}
	if (ct)
		nf_ct_put(ct);
	if (next == L3_FLOW_LEAVE && !s->unmapped) {
		s->unmapped = true;
		st_esp_unmapped++;
		npu_vinfo("l3dev: sa spi 0x%08x leaves the npu: nat-t flow entry %s (local udp port %u, wire %u)\n",
			  ntohl(x->id.spi), wire ? "remapped" : "gone", l3_esp_local_port(x), wire);
	}
	return next == L3_FLOW_LEAVE || next == L3_FLOW_BACK;
}

/* an entry maps the SA's port: it may go back on the NPU */
static bool l3_flow_mapped(const struct xfrm_state *x)
{
	return l3_esp_wire_port(x) == l3_esp_local_port(x);
}

static void l3_sa_free(struct l3_sa *s)
{
	if (s->ct)
		nf_ct_put(s->ct);
	kfree(s);
}

/* The bond of a binding on a bond underlay, or of a bridge leg that is a bond: its SAs sit on
 * the slaves bondnh picks per SA. NULL otherwise. */
static struct net_device *l3_bond(const struct l3dev_ctx *c)
{
	if (c->bond)
		return c->real;
	return READ_ONCE(c->leg_bond) ? READ_ONCE(c->legdev) : NULL;
}

static const struct xfrmdev_ops l3dev_xfrm_ops;

/* The 802.1Q device whose tag the frames of dev, a device that carries SAs without a binding, leave
 * with: dev itself, or the one under the macvlan dev. NULL without a tag. */
static struct net_device *l3_direct_vlan(const struct net_device *dev)
{
	dev = xgs_macvlan_lower(dev) ?: dev;
	return is_vlan_dev(dev) && vlan_dev_vlan_proto(dev) == htons(ETH_P_8021Q) ? (struct net_device *)dev : NULL;
}

/* The bond under a device that can carry SAs without a binding: the bond itself, the bond its
 * single 802.1Q tag sits on, or the one under a macvlan on either. NULL for any other device. */
static struct net_device *l3_direct_bond(const struct net_device *dev)
{
	dev = xgs_macvlan_lower(dev) ?: dev;
	if (is_vlan_dev(dev) && vlan_dev_vlan_proto(dev) == htons(ETH_P_8021Q))
		dev = vlan_dev_real_dev(dev);
	return netif_is_bond_master(dev) ? (struct net_device *)dev : NULL;
}

/* The bond whose slaves carry the SAs of dev: of its binding, or the one it is or sits on (c NULL) */
static struct net_device *l3_carrier_bond(struct net_device *dev, const struct l3dev_ctx *c)
{
	return c ? l3_bond(c) : l3_direct_bond(dev);
}

/* The bridge under a device that can carry SAs without a binding: the bridge itself, or the bridge
 * its VLAN tag sits on. NULL for any other device. */
static struct net_device *l3_direct_bridge(const struct net_device *dev)
{
	if (is_vlan_dev(dev))
		dev = vlan_dev_priv(dev)->real_dev;
	return netif_is_bridge_master(dev) ? (struct net_device *)dev : NULL;
}

/* The device under a macvlan on a front port or on the port's 802.1Q device: it has the port's SA
 * table, and the macvlan's SAs sit there. NULL for any other device. */
static struct net_device *l3_direct_port(const struct net_device *dev)
{
	struct net_device *low = xgs_macvlan_lower(dev), *port = low ? xgs_member_lower(low) : NULL;

	return port && xgs_lif_port(port) ? low : NULL;
}

/* A bond, a bridge, a VLAN device of one, or a macvlan, that carries SAs itself (l3_direct_attach) */
static bool l3_direct(const struct net_device *dev)
{
	return dev->xfrmdev_ops == &l3dev_xfrm_ops &&
	       (l3_direct_bond(dev) || l3_direct_bridge(dev) || l3_direct_port(dev));
}

/* npud: no bridge firewall stands between the host and the bridge ports (bridge_esp_store). Off, a
 * bridge carries no SA: a steered frame would pass by the rules its bridge applies to it. */
static bool l3_bridge_on;

/* (rcu, process context) The device the SA x of a bridge, or of its VLAN device, belongs on: the port
 * the bridge sends its peer's frames on. *bond: that member is a bond, whose slave bondnh picks.
 * NULL: no member the NPU can send on, or the FDB does not have the peer. */
static struct net_device *l3_bridge_leg(struct net_device *dev, const struct xfrm_state *x, bool *bond)
{
	struct npu_br_leg leg;
	u8 mac[ETH_ALEN];
	int err;

	*bond = false;
	if (!READ_ONCE(l3_bridge_on) || !npu_bondnh_esp_peer(dev, x, mac))
		return NULL;
	local_bh_disable();
	err = npu_brnh_port(dev, mac, &leg);
	local_bh_enable();
	*bond = err == -EXDEV;
	return !err || *bond ? leg.dev : NULL;
}

/* The device the SAs of a binding without a bond are installed on: its underlay, the device under
 * a macvlan underlay, for a bridge underlay the port of the current leg (NULL without one), for a
 * re-tagged underlay its port (the NPU adapter writes the wire's tags after the encryption). */
static struct net_device *l3_sa_dev(const struct l3dev_ctx *c)
{
	if (c->bridge)
		return READ_ONCE(c->legdev);
	return c->wire > 4095 ? c->real : c->lower;
}

/* A bond of NPU ports: its inbound SAs are looked up through espmap (rcu held) */
static bool l3_bond_grouped(struct net_device *bond)
{
	struct npu_esp_group g;

	return !npu_bondnh_esp_group(bond, &g);
}

/* the port an installed inbound SA of bond on list sits on */
static struct net_device *l3_installed_on(const struct list_head *list, const struct net_device *bond)
{
	struct l3_sa *s;

	list_for_each_entry(s, list, list)
		if (s->x->xso.dir == XFRM_DEV_OFFLOAD_IN && s->bond == bond->ifindex && READ_ONCE(s->x->xso.real_dev))
			return READ_ONCE(s->x->xso.real_dev);
	return NULL;
}

/* (rtnl) The port the inbound SAs of bond are looked up on: the one an installed inbound SA sits
 * on, else the first slave. Fixed for life: a new NPU SA starts with an empty replay bitmap. */
static struct net_device *l3_bond_key(struct net_device *bond, struct net_device *first,
				      const struct list_head *todo)
{
	struct net_device *key;

	spin_lock_bh(&l3_sas_lock);
	key = l3_installed_on(&l3_sas, bond);
	spin_unlock_bh(&l3_sas_lock);
	if (!key && todo)
		key = l3_installed_on(todo, bond);
	return key ?: first;
}

/* (rtnl) npu_bondnh_esp_group with the bond's lookup port (l3_bond_key) as canon */
static int l3_esp_group(struct net_device *bond, struct npu_esp_group *g, const struct list_head *todo)
{
	int err;

	rcu_read_lock();
	err = npu_bondnh_esp_group(bond, g);
	rcu_read_unlock();
	if (!err) {
		g->canon = l3_bond_key(bond, g->canon, todo);
		g->canon_lif = *(int *)((char *)g->canon + XGS_NDEV_OFF_FP_LIFINDEX);
	}
	return err;
}

static int l3_group_add(struct npu_esp_group *g, struct net_device *dev, int lif, u16 vid)
{
	int i;

	for (i = 0; i < g->n; i++)
		if (g->lif[i] == lif && g->vid[i] == vid)
			return 0;
	if (g->n == NPU_ESP_SLAVES)
		return -EXDEV;
	if (!g->canon) {
		g->canon = dev;
		g->canon_lif = lif;
	}
	g->vid[g->n] = vid;
	g->lif[g->n++] = lif;
	return 0;
}

/* (rtnl) The group of a bridge's inbound SAs: every port under its members (bond members as
 * npu_bondnh_esp_group has them), looked up on one port. -EXDEV: a member the NPU does not
 * receive for; the inbound SAs stay on the host. */
static int l3_bridge_group(struct net_device *br, struct npu_esp_group *g, const struct list_head *todo)
{
	struct npu_esp_group bg;
	struct net_device *m, *low;
	struct list_head *iter;
	int i, err = 0;

	g->canon = NULL;
	g->n = 0;
	rcu_read_lock();
	netdev_for_each_lower_dev(br, m, iter) {
		u16 vid = is_vlan_dev(m) ? vlan_dev_vlan_id(m) : 0;

		low = xgs_member_lower(m);
		if (low && netif_is_bond_master(low)) {
			err = npu_bondnh_esp_group(low, &bg);
			/* the frames of bond.V reach the slaves with V on the wire; one tag at most */
			for (i = 0; !err && i < bg.n; i++)
				err = vid && bg.vid[i] ? -EXDEV : l3_group_add(g, i ? NULL : bg.canon, bg.lif[i], vid ?: bg.vid[i]);
		} else {
			err = low && xgs_lif_port(low) ? l3_group_add(g, low, xgs_fp_lifindex(low), vid) : -EXDEV;
		}
		if (err)
			break;
	}
	rcu_read_unlock();
	if (err)
		return err;
	if (!g->canon)
		return -ENODEV;
	g->canon = l3_bond_key(br, g->canon, todo);
	g->canon_lif = xgs_fp_lifindex(g->canon);
	return 0;
}

/* Only usfp_firewall implements the SFOS remote callbacks. Without it the pport's own table
 * accepts an SA with no NPU SA behind it and offload_ok keeps it in software for life;
 * refused here, a rekey can offload it. */
static const struct xfrmdev_ops *l3_usfp_ops(const struct net_device *dev)
{
	const struct xfrmdev_ops *o = dev ? dev->xfrmdev_ops : NULL;

	return o && o->xdo_dev_state_remote_advance ? o : NULL;
}

/* xfrmdev_ops of a bound l3dev: bonding's model, forwarded to the underlay */

static const struct xfrmdev_ops *l3_real_ops(const struct xfrm_state *x)
{
	struct net_device *u = READ_ONCE(x->xso.real_dev);

	return u && u != x->xso.dev ? u->xfrmdev_ops : NULL;
}

static void l3_bond_follow(struct work_struct *w);
static DECLARE_DELAYED_WORK(l3_bond_work, l3_bond_follow);
static void l3_flip_again(struct work_struct *w);
static DECLARE_DELAYED_WORK(l3_flip_work, l3_flip_again);
static void l3_flow_tick(struct work_struct *w);
static DECLARE_DELAYED_WORK(l3_flow_work, l3_flow_tick);

static int l3dev_xfrm_add(struct xfrm_state *x, struct netlink_ext_ack *extack)
{
	struct net_device *l3 = x->xso.dev, *under = NULL, *sd;
	struct npu_esp_slaves es = { .n = 0 };
	struct net_device *db = l3_direct_bond(l3), *br = db ? NULL : l3_direct_bridge(l3), *bd = NULL;
	struct net_device *mp = db || br ? NULL : l3_direct_port(l3);
	struct l3dev_ctx *c;
	const char *reason = NULL;
	struct xgs_psid ps = {};
	struct l3_sa *s = NULL;
	bool grouped = false;
	u32 gen = 0;
	int bond, err;

	/* The NPU does crypto offload only. Refused here, before any path that accepts an SA without
	 * usfp (a grouped bond's inbound): -EINVAL as usfp returns, so the IKE daemon falls back to crypto. */
	if (x->xso.type == XFRM_DEV_OFFLOAD_PACKET)
		return -EINVAL;

	rcu_read_lock();
	c = ctx_lookup(l3->ifindex);
	if (br && x->xso.dir == XFRM_DEV_OFFLOAD_IN) {
		grouped = true;	/* on the bridge's lookup port (l3_bridge_group) */
	} else if (br) {
		bool on_bond;

		sd = l3_bridge_leg(l3, x, &on_bond);
		if (on_bond) {
			bd = sd;
		} else if (l3_usfp_ops(sd)) {
			under = sd;
			dev_hold(under);
		}
	} else if (db) {
		bd = db;
	} else if (mp) {
		if (l3_usfp_ops(mp)) {
			under = mp;
			dev_hold(under);
		}
	} else if (c && (c->fam & l3_fam(x->props.family))) {
		reason = l3_esp_refused(c, x, l3_esp_wire_port(x));
		gen = c->gen;
		if (reason) {
			c->esp_refused++;
			c->esp_reason = reason;
			ps = c->psid;
		} else if (l3_bond(c)) {
			bd = l3_bond(c);
		} else {
			sd = l3_sa_dev(c);
			if (l3_usfp_ops(sd)) {
				under = sd;
				dev_hold(under);
			}
		}
	}
	grouped |= bd && x->xso.dir == XFRM_DEV_OFFLOAD_IN && l3_bond_grouped(bd);
	bond = grouped && br ? br->ifindex : bd ? bd->ifindex : 0;
	rcu_read_unlock();
	if (reason) {
		npu_vinfo("l3dev: %s: sa spi 0x%08x not offloaded: %s (local udp port %u, port set %u/%u/%u): software path\n",
			l3->name, ntohl(x->id.spi), reason, x->encap ? l3_esp_local_port(x) : 0, ps.off, ps.len, ps.psid);
		return -EOPNOTSUPP;
	}
	if (grouped) {
		/* installed by l3_bond_follow once npud has the agent map every slave, or every port of the
		 * bridge, to the lookup port */
		s = kzalloc(sizeof(*s), GFP_KERNEL);
		if (!s)
			return -ENOMEM;
		x->xso.real_dev = NULL;
		goto listed;
	}
	if (bond) {
		/* the slave the bond sends this SA's frames on (the steer keeps them there); on an
		 * active-backup bond the active slave */
		err = npu_bondnh_esp_slaves(l3, x, &es);
		if (err && !br) {
			npu_vinfo("l3dev: %s: sa spi 0x%08x not offloaded: no bond slave for it (%d): software path\n",
				  l3->name, ntohl(x->id.spi), err);
			return -EOPNOTSUPP;
		}
		if (!err && l3_usfp_ops(es.tx))
			under = es.tx;
	}
	if (br && !under) {
		/* the peer's member is not known yet: l3_bond_follow installs the SA once the FDB has it */
		if (bond)
			npu_bondnh_esp_put(&es);
		s = kzalloc(sizeof(*s), GFP_KERNEL);
		if (!s)
			return -ENOMEM;
		x->xso.real_dev = NULL;
		goto listed;
	}
	err = -EOPNOTSUPP;	/* software SA; the kernel drops xso.dev */
	if (under) {
		s = kzalloc(sizeof(*s), GFP_KERNEL);
		err = -ENOMEM;
	}
	if (s) {
		/* usfp finds the pport here; the state is not in the SAD yet, no frame meets the steer */
		x->xso.real_dev = under;	/* the kernel resets it to NULL when add fails */
		err = under->xfrmdev_ops->xdo_dev_state_add(x, extack);
	}
	if (bond)
		npu_bondnh_esp_put(&es);
	else if (under)
		dev_put(under);
	if (err) {
		kfree(s);
		return err;
	}
listed:
	s->x = x;
	s->gen = gen;
	s->bond = bond;
	spin_lock_bh(&l3_sas_lock);
	list_add_tail(&s->list, &l3_sas);
	spin_unlock_bh(&l3_sas_lock);
	if (bond || br)
		schedule_delayed_work(&l3_bond_work, HZ);
	if (l3_flow_tracked(x))
		schedule_delayed_work(&l3_flow_work, L3_FLOW_TICK);
	return 0;
}

static void l3dev_xfrm_del(struct xfrm_state *x)
{
	const struct xfrmdev_ops *o = l3_real_ops(x);

	if (o && o->xdo_dev_state_delete)
		o->xdo_dev_state_delete(x);
}

static void l3dev_xfrm_free(struct xfrm_state *x)
{
	const struct xfrmdev_ops *o = l3_real_ops(x);
	struct l3_sa *s;

	if (o && o->xdo_dev_state_free)
		o->xdo_dev_state_free(x);
	spin_lock_bh(&l3_sas_lock);
	list_for_each_entry(s, &l3_sas, list)
		if (s->x == x) {
			list_del(&s->list);
			l3_sa_free(s);
			break;
		}
	spin_unlock_bh(&l3_sas_lock);
}

static bool l3dev_xfrm_offload_ok(struct sk_buff *skb, struct xfrm_state *x)
{
	const struct xfrmdev_ops *o = l3_real_ops(x);

	return o && o->xdo_dev_offload_ok ? o->xdo_dev_offload_ok(skb, x) : false;
}

/* sfos_xfrm.h takes these from xso.dev's table; 1 = kernel-local sequence numbers,
 * what bonding yields when no pport slave carries the SA. */
static struct xfrm_state *l3_moving;	/* the SA l3_move is taking off or putting on the NPU (rtnl writes) */
static bool l3_espmap_held;	/* npud's confirmation of the map stands (espmap_store; a flip withdraws it) */

static int l3dev_xfrm_remote_advance(struct xfrm_state *x, struct sk_buff *skb, __be32 net_seq)
{
	const struct xfrmdev_ops *o = l3_real_ops(x);
	bool again = false;
	struct l3_sa *s;
	int ret;

	/* l3_move between reading the head it hands the NPU and the NPU SA: the host takes nothing more
	 * (refused like a replay; real_dev may carry a handle with no NPU SA behind it) */
	if (x == READ_ONCE(l3_moving))
		return -EAGAIN;
	if (!o || !o->xdo_dev_state_remote_advance)
		return 1;
	ret = o->xdo_dev_state_remote_advance(x, skb, net_seq);
	/* usfp 1 (seq_check_flipped): the NPU saw none of this inbound SA's packets but the host did,
	 * and the NPU dropped the SA. Grouped bond: the agent lost the map, the
	 * SAs go back to the host until npud restores it. Otherwise the SA is installed once more
	 * (espmap_again). */
	if (ret == 1) {
		spin_lock_bh(&l3_sas_lock);
		list_for_each_entry(s, &l3_sas, list)
			if (s->x == x) {
				again = !s->flipped && !s->grouped && !s->again;
				s->flipped = true;
				if (s->grouped)
					WRITE_ONCE(l3_espmap_held, false);
				break;
			}
		spin_unlock_bh(&l3_sas_lock);
		if (again)
			schedule_delayed_work(&l3_flip_work, HZ);
	}
	return ret;
}

static int l3dev_xfrm_remote_check(struct xfrm_state *x, struct sk_buff *skb, __be32 net_seq)
{
	const struct xfrmdev_ops *o = l3_real_ops(x);

	return o && o->xdo_dev_state_remote_check ? o->xdo_dev_state_remote_check(x, skb, net_seq) : 1;
}

/* A packet the NPU decrypted passed the NPU's window. The host's head starts one NPU window past
 * the peer (espmap_head): a replay_window below ESPMAP_IWIN would refuse every new number. */
static int l3dev_xfrm_remote_recheck(struct xfrm_state *x, struct sk_buff *skb, __be32 net_seq)
{
	const struct xfrmdev_ops *o = l3_real_ops(x);
	struct xfrm_offload *xo = xfrm_offload(skb);

	if (xo && (xo->flags & CRYPTO_DONE))
		return 0;
	return o && o->xdo_dev_state_remote_recheck ? o->xdo_dev_state_remote_recheck(x, skb, net_seq) : 1;
}

static int l3dev_xfrm_remote_overflow(struct xfrm_state *x, struct sk_buff *skb)
{
	const struct xfrmdev_ops *o = l3_real_ops(x);

	return o && o->xdo_dev_state_remote_overflow ? o->xdo_dev_state_remote_overflow(x, skb) : 1;
}

/* xfrm_dev_state_add refuses an ESN SA on a device whose table lacks this hook (usfp 0104) */
static void l3dev_xfrm_advance_esn(struct xfrm_state *x)
{
	const struct xfrmdev_ops *o = l3_real_ops(x);

	if (o && o->xdo_dev_state_advance_esn)
		o->xdo_dev_state_advance_esn(x);
}

static const struct xfrmdev_ops l3dev_xfrm_ops = {
	.xdo_dev_state_add = l3dev_xfrm_add,
	.xdo_dev_state_delete = l3dev_xfrm_del,
	.xdo_dev_state_free = l3dev_xfrm_free,
	.xdo_dev_offload_ok = l3dev_xfrm_offload_ok,
	.xdo_dev_state_remote_advance = l3dev_xfrm_remote_advance,
	.xdo_dev_state_remote_check = l3dev_xfrm_remote_check,
	.xdo_dev_state_remote_recheck = l3dev_xfrm_remote_recheck,
	.xdo_dev_state_remote_overflow = l3dev_xfrm_remote_overflow,
	.xdo_dev_state_advance_esn = l3dev_xfrm_advance_esn,
};

/* steer: where the HW-branch frame of an SA on l3dev skb->dev leaves (rcu) */

static struct net_device *l3_steer(struct xfrm_state *x, struct sk_buff *skb, u8 *dst_mac)
{
	struct net_device *dev = skb->dev, *bond = l3_direct_bond(dev), *sd = NULL;
	struct net_device *br = bond ? NULL : l3_direct_bridge(dev);
	struct net_device *mp = bond || br ? NULL : l3_direct_port(dev), *vl;
	struct l3dev_ctx *c = bond || br || mp ? NULL : ctx_lookup(dev->ifindex);
	u16 vlan;

	if (br) {
		struct npu_br_leg leg;
		int err;

		/* where the bridge sends this frame: the SA's port, or its slave of that bond member. A
		 * frame to any other member, or one the bridge floods, is not sent from here. */
		sd = READ_ONCE(x->xso.real_dev);
		err = sd ? npu_brnh_port(dev, eth_hdr(skb)->h_dest, &leg) : -ENOENT;
		if (READ_ONCE(x->km.state) != XFRM_STATE_VALID || x == READ_ONCE(l3_moving) || !READ_ONCE(l3_bridge_on) ||
		    (err == -EXDEV ? !npu_bondnh_tx_slave(leg.dev, sd) : err || leg.dev != sd)) {
			st_esp_soft++;
			return NULL;
		}
		if (leg.vlan)
			__vlan_hwaccel_put_tag(skb, htons(ETH_P_8021Q), leg.vlan);
		st_esp_bridge++;
		return sd;
	}
	if (c || bond || mp)
		sd = READ_ONCE(x->xso.real_dev);
	if (sd) {
		if (c)
			bond = l3_bond(c);
		/* Only with a live NPU SA behind real_dev: a dead state keeps real_dev and the deleted
		 * handle, and l3_move points real_dev at the new slave before the add.
		 * On a bond only while that slave still sends for the bond; l3_bond_follow moves the SA. */
		if (READ_ONCE(x->km.state) != XFRM_STATE_VALID || x == READ_ONCE(l3_moving) || (c && l3_esp_reason(c, x)) ||
		    (bond ? !npu_bondnh_tx_slave(bond, sd) : sd != (c ? l3_sa_dev(c) : mp)))
			sd = NULL;
	}
	if (!sd) {
		st_esp_soft++;
		return NULL;
	}
	if (mp) {
		/* the frame carries the macvlan's link header: the device under it sends it as macvlan would */
		st_esp_macvlan++;
		return sd;
	}
	if (!c) {
		/* the frame carries the bond's link header: the kernel sends it on the slave as it is,
		 * with the tag the VLAN device would have put on it (vlan_dev_hard_start_xmit) */
		vl = l3_direct_vlan(dev);
		if (vl)
			__vlan_hwaccel_put_tag(skb, htons(ETH_P_8021Q), vlan_dev_vlan_id(vl) |
					       vlan_dev_get_egress_qos_mask(vl, skb->priority));
		st_esp_bond++;
		return sd;
	}
	ether_addr_copy(dst_mac, c->tag);
	/* a tag from the bridge, from a VLAN device on the bond, or the outer VID of a re-tagged
	 * underlay, has no VLAN device on sd: validate_xmit_vlan inserts it */
	vlan = c->bridge || c->bond || c->wire > 4095 ? READ_ONCE(c->vlan) : 0;
	if (vlan)
		__vlan_hwaccel_put_tag(skb, htons(ETH_P_8021Q), vlan);
	c->esp_steered++;
	return sd;
}

static const struct xfrm_steer_hook l3_steer_hook = { .steer = l3_steer };

/* lifecycle (rtnl) */

/* macvlan_fix_features keeps macvlan's own feature set at every recomputation: HW_ESP goes back on a
 * macvlan that carries SAs (NETDEV_FEAT_CHANGE follows each one that took it off) */
static void l3_macvlan_esp(struct net_device *dev)
{
	if (netif_is_macvlan(dev) && dev->xfrmdev_ops == &l3dev_xfrm_ops && (dev->wanted_features & NETIF_F_HW_ESP))
		dev->features |= NETIF_F_HW_ESP;
}

static void l3dev_xfrm_attach(struct net_device *dev)
{
	if (!l3_steer_on)
		return;
	dev->xfrmdev_ops = &l3dev_xfrm_ops;	/* before the feature bit: xfrm_api_check on FEAT_CHANGE */
	dev->priv_flags |= IFF_XFRM_STEER;	/* before HW_ESP: every HW-branch frame meets the steer decision */
	dev->hw_features |= NETIF_F_HW_ESP;
	dev->wanted_features |= NETIF_F_HW_ESP;
	/* xfrm_output marks the frame as encapsulated: netif_skb_features takes HW_ESP from here, and
	 * without it esp_xmit encrypts in software (CRYPTO_FALLBACK) what the steer then hands on */
	dev->hw_enc_features |= NETIF_F_HW_ESP;
	netdev_update_features(dev);
	l3_macvlan_esp(dev);
}

/* bonding's ESP features (BOND_XFRM_FEATURES): bonding wants them on active-backup only, though every
 * bond has them in hw_features */
#define L3_BOND_ESP	(NETIF_F_HW_ESP | NETIF_F_HW_ESP_TX_CSUM | NETIF_F_GSO_ESP)

static const struct xfrmdev_ops *l3_bond_ops_orig;	/* bonding's table; it moves only with no bond left */

/* (rtnl) A feature change of the bond: bond_compute_features and vlan_transfer_features drop
 * HW_ESP. Put it back on the bond, a bridge and the VLAN devices that carry SAs. */
static void l3_bond_vlan_esp(struct net_device *bond)
{
	struct net_device *up;
	struct list_head *iter;

	if (netif_is_bridge_master(bond) && !l3_bridge_on)
		return;
	bond->vlan_features |= NETIF_F_HW_ESP;
	netdev_for_each_upper_dev_rcu(bond, up, iter)
		if (up->xfrmdev_ops == &l3dev_xfrm_ops) {
			up->hw_enc_features |= NETIF_F_HW_ESP;
			netdev_update_features(up);
		}
}

static void l3dev_xfrm_detach(struct net_device *dev);

/* (rtnl) The features of a device that carries SAs itself changed */
static void l3_direct_features(struct net_device *dev)
{
	if (netif_is_macvlan(dev))
		l3_macvlan_esp(dev);
	else if (!is_vlan_dev(dev))
		l3_bond_vlan_esp(dev);
}

/* (rtnl) A bond or its 802.1Q device registers or comes up: the l3dev table and the steer replace
 * bonding's table, with the ESP features in every mode. The VLAN device takes HW_ESP from the bond. */
static void l3_direct_attach(struct net_device *dev)
{
	struct net_device *bond = l3_direct_bond(dev), *br = bond ? NULL : l3_direct_bridge(dev);
	bool native;

	if (!l3_steer_on || !&xfrm_steer_linked)
		return;
	/* a bridge and its VLAN devices, while npud holds the bridges open: the VLAN device takes HW_ESP
	 * from the bridge's vlan_features */
	if (br && l3_bridge_on && (dev == br || br->xfrmdev_ops == &l3dev_xfrm_ops)) {
		br->vlan_features |= NETIF_F_HW_ESP;
		l3dev_xfrm_attach(dev);
	}
	if (l3_direct_port(dev) && dev->xfrmdev_ops != &l3dev_xfrm_ops)
		l3dev_xfrm_attach(dev);
	if (!bond)
		return;
	if (dev != bond) {
		if (l3_direct(bond) && dev->xfrmdev_ops != &l3dev_xfrm_ops)
			l3dev_xfrm_attach(dev);
		return;
	}
	if (bond->xfrmdev_ops != &l3dev_xfrm_ops) {
		l3_bond_ops_orig = bond->xfrmdev_ops;
		bond->xfrmdev_ops = &l3dev_xfrm_ops;
		bond->priv_flags |= IFF_XFRM_STEER;
	}
	l3_bond_vlan_esp(bond);
	if (npu_bondnh_esp_mode(bond, &native) && (bond->wanted_features & L3_BOND_ESP) != L3_BOND_ESP) {
		bond->wanted_features |= L3_BOND_ESP;
		netdev_update_features(bond);
	}
}

/* (rtnl) Module exit: the SAs are flushed, bonding's table and feature rule come back. usfp refuses
 * an SA that reaches it through a table without the remote callbacks. */
static void l3_direct_detach(struct net_device *dev)
{
	bool native;

	dev->priv_flags &= ~IFF_XFRM_STEER;
	if (is_vlan_dev(dev) || netif_is_bridge_master(dev) || netif_is_macvlan(dev)) {
		dev->vlan_features &= ~NETIF_F_HW_ESP;
		l3dev_xfrm_detach(dev);
		dev->xfrmdev_ops = NULL;
		return;
	}
	dev->xfrmdev_ops = l3_bond_ops_orig;
	dev->vlan_features &= ~NETIF_F_HW_ESP;
	if (npu_bondnh_esp_mode(dev, &native) && !native) {
		dev->wanted_features &= ~L3_BOND_ESP;
		netdev_update_features(dev);
	}
}

/* Numbers the old NPU SA can still hand out after the one fetched for a move: HW frames already
 * past the steer (queue and ring of the slave), and bundle flows it encrypts until the delete
 * reaches it, at most one RPC timeout (15 ms) at line rate. */
#define L3_OSEQ_MARGIN	(1ULL << 18)

/* (x->lock) The NPU numbers the outbound packets of an offloaded SA and the state's counter lags:
 * continue past the NPU's next number plus the margin. false: no number, or a 32-bit wrap. */
static bool l3_oseq_past_npu(struct xfrm_state *x, const struct xfrmdev_ops *o, struct sk_buff *skb)
{
	u64 seq;

	if (!o->xdo_dev_state_remote_overflow || o->xdo_dev_state_remote_overflow(x, skb))
		return false;
	seq = XFRM_SKB_CB(skb)->seq.output.low + ((u64)XFRM_SKB_CB(skb)->seq.output.hi << 32) + L3_OSEQ_MARGIN;
	if (!(x->props.flags & XFRM_STATE_ESN) && seq > U32_MAX)
		return false;
	if (x->replay_esn) {
		x->replay_esn->oseq = lower_32_bits(seq);
		x->replay_esn->oseq_hi = upper_32_bits(seq);
	} else {
		x->replay.oseq = seq;
	}
	return true;
}

/* usfp_firewall refuses every new SA while the acceleration switch holds its gate closed */
static bool l3_gate_open(void)
{
	bool (*open)(void) = (bool (*)(void))__symbol_get("usfp_ipsec_offload_gate_open");
	bool ret;

	if (!open)
		return false;
	ret = open();
	__symbol_put("usfp_ipsec_offload_gate_open");
	return ret;
}

static u64 l3_iseq(const struct xfrm_state *x)
{
	return x->replay_esn ? x->replay_esn->seq | (u64)x->replay_esn->seq_hi << 32 : x->replay.seq;
}

static void l3_iseq_set(struct xfrm_state *x, u64 seq)
{
	if (x->replay_esn) {
		x->replay_esn->seq = lower_32_bits(seq);
		x->replay_esn->seq_hi = upper_32_bits(seq);
	} else {
		x->replay.seq = seq;
	}
}

/* (rtnl) Install x anew on to; to NULL: take it off the NPU, the host continues with the state's
 * window. Outbound: the next number is taken and the old NPU SA deleted under x->lock. Inbound: the
 * NPU window starts one window past the state's head (espmap_head).
 * 0: moved; -EAGAIN: left where it is; else x stays in software. */
static int l3_move(struct net_device *dev, struct l3dev_ctx *c, struct l3_sa *s, struct net_device *to)
{
	struct xfrm_state *x = s->x;
	const struct xfrmdev_ops *o = l3_real_ops(x), *uo = to ? l3_usfp_ops(to) : NULL;
	bool out = x->xso.dir == XFRM_DEV_OFFLOAD_OUT && o, in = x->xso.dir == XFRM_DEV_OFFLOAD_IN;
	struct sk_buff *skb = NULL;
	u64 head = 0, was = 0;
	int err = -EAGAIN;

	if (out) {
		skb = alloc_skb(0, GFP_KERNEL);
		if (!skb)
			return -EAGAIN;
		npu_bondnh_invalidate();
	}
	WRITE_ONCE(l3_moving, x);
	spin_lock_bh(&x->lock);
	/* a dead state was deleted on the underlay by l3dev_xfrm_del; its free cleans up */
	if (x->km.state == XFRM_STATE_VALID && (!out || l3_oseq_past_npu(x, o, skb))) {
		if (o && o->xdo_dev_state_delete)
			o->xdo_dev_state_delete(x);
		err = 0;
		was = l3_iseq(x);
		if (in && to && espmap_head(was, x->props.flags & XFRM_STATE_ESN, &head))
			l3_iseq_set(x, head);
		else
			head = 0;
	}
	spin_unlock_bh(&x->lock);
	kfree_skb(skb);
	if (err)
		goto out;
	if (o && o->xdo_dev_state_free)
		o->xdo_dev_state_free(x);
	WRITE_ONCE(x->xso.real_dev, NULL);
	if (!to)
		goto out;	/* the host's window from here, at the head usfp last pushed */
	/* usfp reads the pport from real_dev; the steer leaves x alone until l3_moving clears */
	WRITE_ONCE(x->xso.real_dev, to);
	err = -ENOENT;
	if (x->km.state == XFRM_STATE_VALID && uo && !(c && l3_esp_refused(c, x, l3_esp_wire_port(x))) && (!in || head))
		err = uo->xdo_dev_state_add(x, NULL);
	if (!err) {
		s->gen = c ? c->gen : 0;
		s->flipped = false;
		/* outside a group the state keeps the host's head until the NPU has decrypted a packet
		 * (usfp takes the NPU's head only then): a packet that still reaches the host is checked
		 * against the host's window, and a flip goes on from it */
		if (head && !s->grouped) {
			spin_lock_bh(&x->lock);
			l3_iseq_set(x, was);
			spin_unlock_bh(&x->lock);
		}
	} else {
		WRITE_ONCE(x->xso.real_dev, NULL);
		/* the host goes on from its own head (nothing advanced it: l3_moving) */
		if (head) {
			spin_lock_bh(&x->lock);
			l3_iseq_set(x, was);
			spin_unlock_bh(&x->lock);
		}
		npu_vinfo("l3dev: %s: sa spi 0x%08x not offloaded again (%d): software path\n",
			  dev->name, ntohl(x->id.spi), err);
	}
out:
	WRITE_ONCE(l3_moving, NULL);
	return err;
}

static u32 l3_espmap_acked;	/* hash of the map npud last confirmed the agent holds (espmap_store) */

/* (rtnl) The inbound SA lookup map the agent has to hold: bond slaves to their lookup port
 * (l3_bond_key), bridge member ports to the bridge's (l3_bridge_group), 802.1Q devices on a mapped
 * port to that port. Returns the hash npud writes back once the agent holds it. */
static u32 l3_espmap(struct espmap *m)
{
	struct npu_esp_group g;
	struct net_device *b;
	struct l3dev_ctx *c;

	memset(m, 0, sizeof(*m));
	list_for_each_entry(c, &ctx_list, list) {
		b = l3_bond(c);
		if (b && !l3_esp_group(b, &g, NULL))
			espmap_add(m, g.canon_lif, g.lif, g.vid, g.n);
	}
	for_each_netdev(&init_net, b)
		if (netif_is_bond_master(b) && l3_direct(b) && !l3_esp_group(b, &g, NULL))
			espmap_add(m, g.canon_lif, g.lif, g.vid, g.n);
	for_each_netdev(&init_net, b)
		if (netif_is_bridge_master(b) && READ_ONCE(l3_bridge_on) && l3_direct(b) && !l3_bridge_group(b, &g, NULL))
			espmap_add(m, g.canon_lif, g.lif, g.vid, g.n);
	for_each_netdev(&init_net, b) {
		struct net_device *low = is_vlan_dev(b) ? xgs_member_lower(b) : NULL;

		if (low && xgs_lif_port(low))
			espmap_vlan(m, xgs_fp_lifindex(low), vlan_dev_vlan_id(b));
	}
	return espmap_finish(m);
}

/* a group l3_espmap could not map (espmap_covers): its inbound SAs stay on the host */
static int l3_group_mapped(const struct espmap *m, const struct npu_esp_group *g)
{
	return espmap_covers(m, g->canon_lif, g->lif, g->vid, g->n) ? 0 : -ENOSPC;
}

/* (rtnl) The slave a bond SA belongs on, NULL to leave it; *host: take it off the NPU.
 * Outbound: the slave the bond sends it on. Inbound: the lookup port while npud's confirmation
 * names the current map, else the host. Without the map the NPU drops an SA whose packets arrive
 * on another slave for 2 s. */
static struct net_device *l3_group_in(const struct npu_esp_group *g, struct l3_sa *s, bool same, bool *host)
{
	struct xfrm_state *x = s->x;

	switch (espmap_inbound(READ_ONCE(l3_espmap_held), same, !!x->xso.real_dev)) {
	case ESPMAP_INSTALL:
		return x->xso.real_dev && !s->flipped ? NULL : g->canon;
	case ESPMAP_HOST:
		*host = true;
		return NULL;
	default:
		return NULL;
	}
}

static struct net_device *l3_bond_target(struct net_device *l3, const struct npu_esp_group *g, int gerr,
					 struct l3_sa *s, bool same, bool *host)
{
	struct npu_esp_slaves es = { .n = 0 };
	struct xfrm_state *x = s->x;
	struct net_device *to = NULL;

	*host = false;
	if (x->xso.dir == XFRM_DEV_OFFLOAD_IN) {
		s->grouped = !gerr;
		if (!gerr)
			return l3_group_in(g, s, same, host);
		if (gerr == -ENOSPC) {
			*host = !!x->xso.real_dev;
			return NULL;
		}
		if (x->xso.real_dev && !espmap_again(s->flipped, false, s->again))
			return NULL;
	}
	if (!npu_bondnh_esp_slaves(l3, x, &es))
		to = es.tx;
	npu_bondnh_esp_put(&es);
	return to;
}

/* (rtnl) An unbind rebuilds the NPU adapter contexts: install SAs of an earlier binding again on
 * the current underlay. Runs at bind, when the gate opens and from l3_bond_follow; a failed add
 * leaves the SA in software. */
static void l3_refresh(struct net_device *dev, struct l3dev_ctx *c)
{
	struct net_device *br = c ? NULL : l3_direct_bridge(dev);
	struct net_device *bond = br ? NULL : l3_carrier_bond(dev, c);
	/* a macvlan's SAs sit on the device under it; only a flipped one is installed again here */
	struct net_device *under = bond || br ? NULL : c ? l3_sa_dev(c) : l3_direct_port(dev);
	u32 gen = c ? c->gen : 0;
	struct npu_esp_group g;
	struct l3_sa *s, *tmp;
	LIST_HEAD(todo);
	bool more = false, moved = false, same = false;
	struct espmap m;
	int gerr = 0;

	if ((!bond && !under && !br) || !l3_gate_open())
		return;
	if (bond || br)
		same = l3_espmap(&m) == READ_ONCE(l3_espmap_acked);
	/* A state whose last reference is gone stays listed until the xfrm gc frees it through
	 * l3dev_xfrm_free (after an RCU grace period); l3_sas_lock keeps it from being freed here. */
	spin_lock_bh(&l3_sas_lock);
	list_for_each_entry_safe(s, tmp, &l3_sas, list)
		if (s->x->xso.dev == dev &&
		    (bond || br || s->gen != gen || espmap_again(s->flipped, s->grouped, s->again) || s->unmapped) &&
		    refcount_inc_not_zero(&s->x->refcnt))
			list_move_tail(&s->list, &todo);
	spin_unlock_bh(&l3_sas_lock);
	list_for_each_entry_safe(s, tmp, &todo, list) {
		struct xfrm_state *x = s->x;
		struct net_device *to = under, *sb = bond;
		bool host = false, on_bond = false;
		int err = -EAGAIN;

		/* a bridge: the member the FDB has the SA's peer behind now (rtnl keeps the device). None:
		 * the SA stays where it is, an aged entry is not a move; off the NPU once the bridges close. */
		if (br && x->xso.dir == XFRM_DEV_OFFLOAD_IN) {
			/* inbound: on the bridge's lookup port while the agent holds the map (the peer may
			 * be behind any member); the host's while the bridges are closed or without a group,
			 * never both */
			to = NULL;
			gerr = READ_ONCE(l3_bridge_on) ? l3_bridge_group(br, &g, &todo) ?: l3_group_mapped(&m, &g) : -ENODEV;
			s->grouped = !gerr;
			if (!gerr)
				to = l3_group_in(&g, s, same, &host);
			else
				host = !!x->xso.real_dev;
		} else if (br) {
			rcu_read_lock();
			to = l3_bridge_leg(dev, x, &on_bond);
			rcu_read_unlock();
			sb = on_bond ? to : NULL;
			host = !READ_ONCE(l3_bridge_on) && x->xso.real_dev;
		}
		/* no slave yet (none usable, or the map not confirmed): the SA stays as it is, outbound
		 * frames in software through the steer, inbound packets decrypted by the host */
		if (sb) {
			gerr = l3_esp_group(sb, &g, &todo) ?: l3_group_mapped(&m, &g);
			to = l3_bond_target(dev, &g, gerr, s, same, &host);
		}
		/* l3_flow_tick: its port mapping went (off the NPU), or an entry maps the port again */
		if (s->unmapped) {
			host = !!x->xso.real_dev;
			if (host || !l3_flow_mapped(x))
				to = NULL;
			else
				s->unmapped = false;
		}
		if (host || (to && (s->gen != gen || to != x->xso.real_dev || s->flipped))) {
			if (to && s->flipped && !s->grouped)
				s->again = true;
			err = l3_move(dev, c, s, to);
		}
		if (!err && to && sb)
			s->bond = sb->ifindex;
		if ((bond || br) && err != -EAGAIN) {
			st_esp_moves++;
			moved |= x->xso.dir == XFRM_DEV_OFFLOAD_OUT;
		}
		/* back on the list before the reference goes: the last put frees x through l3dev_xfrm_free */
		if (err && err != -EAGAIN) {
			list_del(&s->list);
			l3_sa_free(s);
		} else {
			spin_lock_bh(&l3_sas_lock);
			list_move_tail(&s->list, &l3_sas);
			spin_unlock_bh(&l3_sas_lock);
			more |= bond || br;
		}
		xfrm_state_put(x);
	}
	if (moved)
		npu_bondnh_invalidate();	/* flows offloaded while it moved carry the old SA */
	if (more)
		schedule_delayed_work(&l3_bond_work, HZ);
}

static void l3dev_xfrm_refresh(struct l3dev_ctx *c)
{
	l3_refresh(c->dev, c);
}

/* (rtnl) every bond with SAs on its slaves: under a binding, or carrying them itself or on its VLAN
 * devices; and every bridge that carries SAs on its ports */
static void l3_refresh_bonds(void)
{
	struct net_device *dev;
	struct l3dev_ctx *c;

	list_for_each_entry(c, &ctx_list, list)
		if (l3_bond(c))
			l3dev_xfrm_refresh(c);
	for_each_netdev(&init_net, dev)
		if (l3_direct(dev))
			l3_refresh(dev, NULL);
}

/* Slave, active slave and aggregator changes mostly come without a notification: poll while bond SAs exist. */
static void l3_bond_follow(struct work_struct *w)
{
	rtnl_lock();
	l3_refresh_bonds();
	rtnl_unlock();
}

static void l3_refresh_all(struct work_struct *w)
{
	struct l3dev_ctx *c;

	rtnl_lock();
	list_for_each_entry(c, &ctx_list, list)
		if (!l3_bond(c))
			l3dev_xfrm_refresh(c);
	l3_refresh_bonds();
	rtnl_unlock();
}

static DECLARE_WORK(l3_refresh_work, l3_refresh_all);

static void l3_flip_again(struct work_struct *w)
{
	l3_refresh_all(w);
}
static DEFINE_SPINLOCK(l3_refresh_lock);
static bool l3_refresh_on;

static void l3_flow_tick(struct work_struct *w)
{
	bool more = false, move = false;
	struct l3_sa *s;

	spin_lock_bh(&l3_sas_lock);
	list_for_each_entry(s, &l3_sas, list)
		if (l3_flow_tracked(s->x)) {
			more = true;
			move |= l3_flow_step(s);
		}
	spin_unlock_bh(&l3_sas_lock);
	spin_lock_bh(&l3_refresh_lock);
	if (l3_refresh_on && move)
		queue_work(system_wq, &l3_refresh_work);
	spin_unlock_bh(&l3_refresh_lock);
	if (more)
		schedule_delayed_work(&l3_flow_work, L3_FLOW_TICK);
}

/* /sys/kernel/npu/l3dev/espmap: read: "hash=<hex>", "acked=<hex>|-", then "<port> <lookup port>"
 * and "<port>.<vid> <lookup port>" lines. Write: the hash once the agent holds the map, "-" when
 * the agent lost it (the inbound SAs are on the host when the write returns). */
static ssize_t espmap_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	struct espmap m;
	int len, i;
	u32 h;

	rtnl_lock();
	h = l3_espmap(&m);
	len = sysfs_emit(buf, "hash=%08x\n", h);
	if (READ_ONCE(l3_espmap_held))
		len += sysfs_emit_at(buf, len, "acked=%08x\n", l3_espmap_acked);
	else
		len += sysfs_emit_at(buf, len, "acked=-\n");
	rtnl_unlock();
	for (i = 0; i < ESPMAP_N; i++)
		if (m.map[i])
			len += sysfs_emit_at(buf, len, "%d %d\n", i, m.map[i] - 1);
	for (i = 0; i < m.n; i++)
		len += sysfs_emit_at(buf, len, "%u.%u %u\n", m.ex[i] >> 12 & 0x7f, m.ex[i] & 0xfff, m.ex[i] >> 19 & 0x7f);
	return len;
}

static ssize_t espmap_store(struct kobject *kobj, struct kobj_attribute *attr, const char *buf, size_t count)
{
	bool withdraw = sysfs_streq(buf, "-");
	u32 h = 0;

	if (!withdraw && kstrtou32(buf, 16, &h))
		return -EINVAL;
	if (!rtnl_trylock())
		return restart_syscall();
	WRITE_ONCE(l3_espmap_acked, h);
	WRITE_ONCE(l3_espmap_held, !withdraw);
	/* npud programs the agent after this returns: none of the bond's inbound SAs is left on the NPU */
	if (withdraw)
		l3_refresh_bonds();
	rtnl_unlock();
	/* waiting inbound SAs go to the NPU now; not once module exit has begun (l3_xfrm_exit) */
	spin_lock_bh(&l3_refresh_lock);
	if (l3_refresh_on && !withdraw)
		mod_delayed_work(system_wq, &l3_bond_work, 0);
	spin_unlock_bh(&l3_refresh_lock);
	return count;
}

static struct kobj_attribute espmap_attr = __ATTR_RW(espmap);

/* /sys/kernel/npu/l3dev/bridge_esp: npud writes 1 while switchd reports no bridge firewall, 0 otherwise.
 * 1: bridges and their VLAN devices carry SAs. 0: their SAs are back on the host when the write returns. */
static ssize_t bridge_esp_show(struct kobject *kobj, struct kobj_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%d\n", READ_ONCE(l3_bridge_on));
}

static ssize_t bridge_esp_store(struct kobject *kobj, struct kobj_attribute *attr, const char *buf, size_t count)
{
	struct net_device *dev;
	bool on;
	int pass;

	if (kstrtobool(buf, &on))
		return -EINVAL;
	if (!rtnl_trylock())
		return restart_syscall();
	if (on != l3_bridge_on) {
		WRITE_ONCE(l3_bridge_on, on);
		/* bridges first: a VLAN device takes the table only on a bridge that has it */
		for (pass = 0; pass < 2; pass++)
			for_each_netdev(&init_net, dev) {
				if (!l3_direct_bridge(dev) || is_vlan_dev(dev) != pass)
					continue;
				if (on)
					l3_direct_attach(dev);
				else if (dev->xfrmdev_ops == &l3dev_xfrm_ops) {
					dev->vlan_features &= ~NETIF_F_HW_ESP;
					l3dev_xfrm_detach(dev);
				}
			}
		l3_refresh_bonds();
	}
	rtnl_unlock();
	return count;
}

static struct kobj_attribute bridge_esp_attr = __ATTR_RW(bridge_esp);

/* npu_sfos: the acceleration switch opened the usfp gate (under sfos_lock, so no rtnl here) */
void npu_l3dev_ipsec_gate_opened(void)
{
	spin_lock_bh(&l3_refresh_lock);
	if (l3_refresh_on)
		queue_work(system_wq, &l3_refresh_work);
	spin_unlock_bh(&l3_refresh_lock);
}

/* Unbind: the feature goes, table and flag stay (xfrm_dev_state_add tests and calls the
 * table without a lock; the flag keeps a frame already on the HW branch at the steer
 * decision). SAs keep xso.dev and fall back to software until l3dev_xfrm_refresh. */
static void l3dev_xfrm_detach(struct net_device *dev)
{
	dev->features &= ~NETIF_F_HW_ESP;	/* __netdev_update_features keeps a bit that left hw_features as fixed */
	dev->hw_features &= ~NETIF_F_HW_ESP;
	dev->wanted_features &= ~NETIF_F_HW_ESP;
	dev->hw_enc_features &= ~NETIF_F_HW_ESP;
	netdev_update_features(dev);
}

/* The SAs of an unregistering l3dev stay in the SAD as software SAs (a flush would not tell the
 * IKE daemon). l3_release_work drops the device part outside rtnl: it needs xfrm_cfg_mutex. */
struct l3_gone {
	struct list_head list;
	struct net_device *dev;
	struct list_head sas;	/* each holds a reference to its state */
};
static LIST_HEAD(l3_gone_list);	/* l3_sas_lock */

static void l3_unhook(struct l3_gone *g)
{
	struct net *net = dev_net(g->dev);
	struct l3_sa *s, *tmp;

	list_for_each_entry_safe(s, tmp, &g->sas, list) {
		struct xfrm_state *x = s->x;
		bool live;

		mutex_lock(&net->xfrm.xfrm_cfg_mutex);
		/* x->lock orders this against __xfrm_state_delete: a dead state's device is the gc's */
		spin_lock_bh(&x->lock);
		spin_lock(&net->xfrm.xfrm_state_lock);
		live = x->km.state == XFRM_STATE_VALID;
		if (live) {
			WRITE_ONCE(x->xso.dev, NULL);
			x->xso.type = XFRM_DEV_OFFLOAD_UNSPECIFIED;
		}
		spin_unlock(&net->xfrm.xfrm_state_lock);
		spin_unlock_bh(&x->lock);
		mutex_unlock(&net->xfrm.xfrm_cfg_mutex);
		if (live) {
			netdev_put(g->dev, &x->xso.dev_tracker);
			npu_vinfo("l3dev: %s: unregister: sa spi 0x%08x kept in software\n", g->dev->name, ntohl(x->id.spi));
		}
		list_del(&s->list);
		l3_sa_free(s);
		xfrm_state_put(x);
	}
	/* deleted SAs still referenced (a bundle, a secpath) hold the device too, and an outbound SA
	 * whose number could not be taken back from the NPU can only be deleted */
	xfrm_dev_state_flush(net, g->dev, true);
	dev_put(g->dev);
	kfree(g);
}

static void l3_release_fn(struct work_struct *w)
{
	struct l3_gone *g;

	spin_lock_bh(&l3_sas_lock);
	while ((g = list_first_entry_or_null(&l3_gone_list, struct l3_gone, list))) {
		list_del(&g->list);
		spin_unlock_bh(&l3_sas_lock);
		l3_unhook(g);
		spin_lock_bh(&l3_sas_lock);
	}
	spin_unlock_bh(&l3_sas_lock);
}
static DECLARE_WORK(l3_release_work, l3_release_fn);

/* (rtnl) dev, an l3dev, unregisters */
static void l3_release(struct net_device *dev)
{
	struct l3_gone *g = kzalloc(sizeof(*g), GFP_KERNEL);
	struct l3_sa *s, *tmp;
	LIST_HEAD(todo);

	if (!g) {
		xfrm_dev_state_flush(dev_net(dev), dev, true);
		return;
	}
	INIT_LIST_HEAD(&g->sas);
	g->dev = dev;
	dev_hold(dev);
	spin_lock_bh(&l3_sas_lock);
	list_for_each_entry_safe(s, tmp, &l3_sas, list)
		if (s->x->xso.dev == dev && refcount_inc_not_zero(&s->x->refcnt))
			list_move_tail(&s->list, &todo);
	spin_unlock_bh(&l3_sas_lock);
	list_for_each_entry_safe(s, tmp, &todo, list) {
		if (!l3_move(dev, NULL, s, NULL)) {
			list_move_tail(&s->list, &g->sas);
			continue;
		}
		spin_lock_bh(&l3_sas_lock);
		list_move_tail(&s->list, &l3_sas);
		spin_unlock_bh(&l3_sas_lock);
		xfrm_state_put(s->x);
	}
	spin_lock_bh(&l3_sas_lock);
	list_add_tail(&g->list, &l3_gone_list);
	spin_unlock_bh(&l3_sas_lock);
	schedule_work(&l3_release_work);
}

/* The l3dev or its underlay unregisters.
 * l3dev: live SAs stay in software (l3_release); l3_unhook runs the xfrm_dev_state_flush that
 * CONFIG_SFOS_XFRM_OFFLOAD drops, so deleted but referenced SAs release the device.
 * Underlay: its NPU SAs go now; the SA continues in software and is placed again by
 * l3_bond_follow or the next binding. An SA that cannot leave the NPU is deleted. */
static void l3dev_xfrm_teardown(struct net_device *dev)
{
	struct l3_sa *s, *tmp;
	bool dying = false;
	LIST_HEAD(gone);

	if (dev->xfrmdev_ops == &l3dev_xfrm_ops) {
		l3_release(dev);
		return;
	}
	/* a state without references is the gc's: it frees it on dev through l3dev_xfrm_free */
	spin_lock_bh(&l3_sas_lock);
	list_for_each_entry_safe(s, tmp, &l3_sas, list)
		if (s->x->xso.real_dev == dev) {
			if (refcount_inc_not_zero(&s->x->refcnt))
				list_move_tail(&s->list, &gone);
			else
				dying = true;
		}
	spin_unlock_bh(&l3_sas_lock);
	list_for_each_entry_safe(s, tmp, &gone, list) {
		struct xfrm_state *x = s->x;
		const struct xfrmdev_ops *o = l3_real_ops(x);

		if (!l3_move(dev, NULL, s, NULL)) {
			if (s->bond)
				schedule_delayed_work(&l3_bond_work, HZ);
			spin_lock_bh(&l3_sas_lock);
			list_move_tail(&s->list, &l3_sas);
			spin_unlock_bh(&l3_sas_lock);
			xfrm_state_put(x);
			continue;
		}
		xfrm_state_delete(x);
		if (o && o->xdo_dev_state_free)
			o->xdo_dev_state_free(x);
		WRITE_ONCE(x->xso.real_dev, NULL);
		list_del(&s->list);
		l3_sa_free(s);
		xfrm_state_put(x);
	}
	if (dying)
		xfrm_flush_gc();	/* while dev is still there */
}

/* the software-SA hint (km) */

/* A software SA on a bound l3dev is offloaded only after a rekey (hotplug 95-ipsec-l3dev). */
static void l3_note_software(struct xfrm_state *x)
{
	struct net_device *l3;
	struct l3dev_ctx *c;

	rcu_read_lock();
	if (x->props.family == AF_INET)
		l3 = __ip_dev_find(&init_net, x->props.saddr.a4, false) ?: __ip_dev_find(&init_net, x->id.daddr.a4, false);
	else
		l3 = ipv6_stub->ipv6_dev_find(&init_net, &x->props.saddr.in6, NULL);	/* ERR_PTR while ipv6 is not loaded */
	c = IS_ERR_OR_NULL(l3) ? NULL : ctx_lookup(l3->ifindex);
	if (c)
		npu_vinfo("l3dev: %s: sa spi 0x%08x not offloaded\n", c->dev->name, ntohl(x->id.spi));
	rcu_read_unlock();
}

static int l3_km_notify(struct xfrm_state *x, const struct km_event *c)
{
	if (c->event == XFRM_MSG_NEWSA && !x->xso.dev && x->id.proto == IPPROTO_ESP)
		l3_note_software(x);
	return 0;
}

static int l3_km_acquire(struct xfrm_state *x, struct xfrm_tmpl *t, struct xfrm_policy *xp)
{
	return -EINVAL;	/* km_query calls every manager's acquire unguarded */
}

static struct xfrm_policy *l3_km_compile_policy(struct sock *sk, int opt, u8 *data, int len, int *dir)
{
	*dir = -EINVAL;	/* xfrm_user_policy calls every manager's compile_policy unguarded */
	return NULL;
}

/* ---- IPsec policy matched before source NAT ----
 * nf_xfrm_me_harder after POST_ROUTING SNAT may replace the bundle by the plain route, so the
 * packet leaves in clear (standard Linux behaviour). Detected on the first packet of a connection
 * and reported only. */
#define NATLEAK_PERIOD	(600 * HZ)
#define NATLEAK_SWEEP	(60 * HZ)

struct natleak_cpu {
	struct natleak_carry c;
	struct xfrm_selector sel;
};
static DEFINE_PER_CPU(struct natleak_cpu, natleak_cpu);
static struct natleak_tab natleak;
static DEFINE_SPINLOCK(natleak_lock);

static void natleak_emit(const struct natleak_ent *e, unsigned long n, void *ctx)
{
	if (e == &natleak.other)
		pr_warn("l3dev: other IPsec policies: %lu more connections left unencrypted by source NAT\n", n);
	else
		pr_warn("l3dev: IPsec policy %s (index %u): %lu more connections left unencrypted by source NAT\n",
			e->desc, e->index, n);
}

static void natleak_sweep_work(struct work_struct *w);
static DECLARE_DELAYED_WORK(natleak_work, natleak_sweep_work);

static void natleak_sweep_work(struct work_struct *w)
{
	int waiting;

	spin_lock_bh(&natleak_lock);
	waiting = natleak_sweep(&natleak, jiffies, NATLEAK_PERIOD, natleak_emit, NULL);
	spin_unlock_bh(&natleak_lock);
	if (waiting)
		schedule_delayed_work(&natleak_work, NATLEAK_SWEEP);
}

static void natleak_report(const struct nf_conn *ct, unsigned int index, const struct xfrm_selector *sel, u8 pf)
{
	const struct nf_conntrack_tuple *o = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	const union nf_inet_addr *nat = &ct->tuplehash[IP_CT_DIR_REPLY].tuple.dst.u3;
	char desc[NATLEAK_DESC];
	struct natleak_ent *e;
	int r;

	if (pf == NFPROTO_IPV4)
		snprintf(desc, sizeof(desc), "%pI4/%u -> %pI4/%u", &sel->saddr.a4, sel->prefixlen_s,
			 &sel->daddr.a4, sel->prefixlen_d);
	else
		snprintf(desc, sizeof(desc), "%pI6c/%u -> %pI6c/%u", &sel->saddr.a6, sel->prefixlen_s,
			 &sel->daddr.a6, sel->prefixlen_d);
	spin_lock_bh(&natleak_lock);
	r = natleak_note(&natleak, index, jiffies, NATLEAK_PERIOD, &e);
	if (r == NATLEAK_REPORT)
		memcpy(e->desc, desc, sizeof(desc));
	spin_unlock_bh(&natleak_lock);
	if (r != NATLEAK_REPORT) {
		schedule_delayed_work(&natleak_work, NATLEAK_SWEEP);
		return;
	}
	if (pf == NFPROTO_IPV4)
		pr_warn("l3dev: IPsec policy %s (index %u) matched %pI4 -> %pI4 before source NAT to %pI4; "
			"packet left unencrypted. " NATLEAK_HINT "\n",
			desc, index, &o->src.u3.ip, &o->dst.u3.ip, &nat->ip);
	else
		pr_warn("l3dev: IPsec policy %s (index %u) matched %pI6c -> %pI6c before source NAT to %pI6c; "
			"packet left unencrypted. " NATLEAK_HINT "\n",
			desc, index, &o->src.u3.in6, &o->dst.u3.in6, &nat->in6);
}

/* NF_IP_PRI_FIRST: before every NAT chain, whatever priority the user gave it */
static unsigned int natleak_pre_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct = nf_ct_get(skb, &ctinfo);
	struct dst_entry *dst = skb_dst(skb);
	struct xfrm_policy *pol = NULL;
	struct natleak_cpu *c;

	if (!ct || nf_ct_is_confirmed(ct))
		return NF_ACCEPT;
	if (dst && dst->xfrm)
		pol = ((struct xfrm_dst *)dst)->pols[0];
	/* a softirq on this CPU between the two hooks must not mix its packet into this carry */
	local_bh_disable();
	c = this_cpu_ptr(&natleak_cpu);
	natleak_pre(&c->c, skb, pol ? pol->index : 0);
	if (pol)
		c->sel = pol->selector;
	local_bh_enable();
	return NF_ACCEPT;
}

/* Just before conntrack confirm: after all NAT, and the connection is still unconfirmed
 * on its first packet (l3dev_post_hook at NF_IP_PRI_LAST runs after confirm). */
static unsigned int natleak_post_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct xfrm_selector sel;
	struct dst_entry *dst;
	struct natleak_cpu *c;
	struct nf_conn *ct;
	unsigned int index;

	if (likely(raw_cpu_read(natleak_cpu.c.skb) != skb))
		return NF_ACCEPT;
	ct = nf_ct_get(skb, &ctinfo);
	dst = skb_dst(skb);
	local_bh_disable();
	c = this_cpu_ptr(&natleak_cpu);
	index = natleak_post(&c->c, skb, ct && !nf_ct_is_confirmed(ct),
			     ct && test_bit(IPS_SRC_NAT_BIT, &ct->status), dst && dst->xfrm);
	if (index)
		sel = c->sel;
	local_bh_enable();
	if (index)
		natleak_report(ct, index, &sel, state->pf);
	return NF_ACCEPT;
}

/* After the hooks are gone: no report or schedule can follow. */
static void natleak_exit(void)
{
	cancel_delayed_work_sync(&natleak_work);
	memset(&natleak, 0, sizeof(natleak));
}

/* /proc/npu/status, l3dev line */
static int l3dev_npu_status(char *buf, size_t len)
{
	return scnprintf(buf, len, "ipsec_nat_leaks=%lu", READ_ONCE(natleak.total));
}

static int l3_km_notify_policy(struct xfrm_policy *xp, int dir, const struct km_event *c)
{
	if (c->net != &init_net || (c->event != XFRM_MSG_DELPOLICY && c->event != XFRM_MSG_FLUSHPOLICY))
		return 0;
	spin_lock_bh(&natleak_lock);
	natleak_forget(&natleak, c->event == XFRM_MSG_DELPOLICY ? xp->index : 0, jiffies, natleak_emit, NULL);
	spin_unlock_bh(&natleak_lock);
	return 0;
}

/* The other xfrm_mgr callbacks are NULL-checked by the kernel. */
static struct xfrm_mgr l3_km = {
	.notify = l3_km_notify,
	.acquire = l3_km_acquire,
	.compile_policy = l3_km_compile_policy,
	.notify_policy = l3_km_notify_policy,
};

static void l3_xfrm_init(void)
{
	if (xfrm_steer_hook_register && !xfrm_steer_hook_register(&l3_steer_hook))
		l3_steer_on = true;
	else
		npu_vinfo("l3dev: kernel without xfrm steer hook: IPsec on l3devs stays in software\n");
	xfrm_register_km(&l3_km);
	spin_lock_bh(&l3_refresh_lock);
	l3_refresh_on = true;
	spin_unlock_bh(&l3_refresh_lock);
}

/* After unbind_all: SAs still reach the table through xso.dev, devices bound at some
 * point still point at it (bindings are init_net only). */
static void l3_xfrm_exit(void)
{
	struct net_device *dev;

	xfrm_unregister_km(&l3_km);
	flush_work(&l3_release_work);
	rtnl_lock();
	for_each_netdev(&init_net, dev)
		if (dev->xfrmdev_ops == &l3dev_xfrm_ops) {
			xfrm_dev_state_flush(dev_net(dev), dev, true);	/* the table goes: its SAs with it */
			if (l3_direct(dev)) {
				l3_direct_detach(dev);
				continue;
			}
			dev->priv_flags &= ~IFF_XFRM_STEER;
			dev->xfrmdev_ops = NULL;
		}
	rtnl_unlock();
	if (l3_steer_on)
		xfrm_steer_hook_unregister(&l3_steer_hook);
	cancel_delayed_work_sync(&l3_bond_work);	/* bindings are gone: it cannot queue itself again */
	cancel_delayed_work_sync(&l3_flip_work);
	cancel_delayed_work_sync(&l3_flow_work);
}
