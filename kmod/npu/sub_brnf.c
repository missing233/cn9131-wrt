// SPDX-License-Identifier: GPL-2.0
/* brnf: bridge netfilter verdicts. With bridge-nf-call-* on, bridged frames pass the IP hooks.
 * For every bridge and family, proves from the nf_tables rule set and the IP hook lists whether
 * the base chains let every bridged frame through untouched (brnf_verdict.h), and whether a host
 * bridge firewall exists. Result in /proc/npu/brnf (read by switchd) and npu_brnf_track() (l2fwd).
 * Rebuilt from ruleev's coalesced work and published as one snapshot. */
#define NPU_SUB brnf
#include "npu_sub.h"
#include <linux/fs.h>
#include <linux/if_vlan.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/xt_CT.h>
#include <linux/netfilter/xt_addrtype.h>
#include <linux/netfilter/xt_bpf.h>
#include <linux/netfilter/xt_mark.h>
#include <linux/netfilter/xt_physdev.h>
#include <linux/netfilter/xt_policy.h>
#include <linux/netfilter/xt_recent.h>
#include <linux/netfilter/xt_set.h>
#include <linux/netfilter/xt_socket.h>
#include <linux/netfilter/xt_statistic.h>
#include <linux/netfilter_arp.h>
#include <linux/netfilter_bridge.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/rtnetlink.h>
#include <linux/seq_file.h>
#include <net/net_namespace.h>
#include <net/sfos/fastpath/sp2fp_neigh.h>	/* br_private.h */
#include "brnf_verdict.h"

enum { BR_IPV4, BR_IPV6, BR_ARP, BR_N };
static const char *const br_fam[BR_N] = { "ipv4", "ipv6", "arp" };
static const char *const br_ctl[BR_N] = { "iptables", "ip6tables", "arptables" };
static const int br_opt[BR_N] = { BROPT_NF_CALL_IPTABLES, BROPT_NF_CALL_IP6TABLES, BROPT_NF_CALL_ARPTABLES };
static const u8 br_nn[BR_N] = { NN_IPV4, NN_IPV6, NN_ARP };

enum { BR_OFF, BR_PASS, BR_FILTER, BR_UNKNOWN };

struct br_fam {
	u8 state;
	bool raw_ct, guarded;
	char why[BV_WHY];
	struct bv_guard guard;
};

struct br_port {
	char name[IFNAMSIZ];
	char why[2][BV_WHY];	/* per IP family, "" = as the bridge */
};

struct br_bridge {
	int ifindex;
	char name[IFNAMSIZ];
	struct br_fam fam[BR_N];
	unsigned int port, nport;	/* in the snapshot's port array */
};

enum { BF_CLEAR, BF_RULES, BF_UNKNOWN };

/* everything from global on is compared to tell whether a snapshot is news */
struct br_snap {
	struct rcu_head rcu;
	size_t size;
	unsigned int gen;
	u8 global[BR_N];
	u8 bridgefw;
	char bridgefw_why[BV_WHY];
	char perpkt[BV_WHY];	/* a bridge, netdev or ingress chain rule that needs every frame, "" none: l2fwd tracks nothing */
	unsigned int nbr, nport;
	struct br_bridge br[];
};

static struct br_port *br_ports(struct br_snap *s)
{
	return (struct br_port *)&s->br[s->nbr];
}

static struct br_snap __rcu *br_snap;
static DEFINE_MUTEX(br_lock);		/* br_running, publishing, the sysctl probe */
static bool br_running;
static unsigned int gen;
module_param(gen, uint, 0444);
MODULE_PARM_DESC(gen, "advances when /proc/npu/brnf has new content (sysfs_notify)");

/* ---- hooks ---- */

/* the IP hook functions of one hook point: "" when the rule set covers each, else
 * "hook:<symbol>" of the first it does not */
static void br_hooks(char *why, struct nf_hook_entries __rcu *const *hp, bool bridge)
{
	const struct nf_hook_entries *e;
	char sym[KSYM_SYMBOL_LEN], *sp;
	unsigned int i;

	rcu_read_lock();
	e = rcu_dereference(*hp);
	for (i = 0; e && i < e->num_hook_entries && !why[0]; i++) {
		snprintf(sym, sizeof(sym), "%ps", e->hooks[i].hook);
		if ((bridge ? bv_bridge_hook_kind(sym) : bv_hook_kind(sym)) != BV_H_UNKNOWN)
			continue;
		sp = strchr(sym, ' ');
		if (sp)
			*sp = 0;
		snprintf(why, BV_WHY, "hook:%s", sym);
	}
	rcu_read_unlock();
}

/* why a family cannot be judged, "" = it can. ARP: nf_tables has no arp FORWARD chain, so
 * bridged ARP is judged by its hooks alone: none, or only ones that pass. */
static void br_family_hooks(char *why, int fam)
{
	const struct netns_nf *nf = &init_net.nf;
	int st;

	why[0] = 0;
	if (fam == BR_ARP) {
		br_hooks(why, &nf->hooks_arp[NF_ARP_FORWARD], false);
		return;
	}
	for (st = 0; st < BV_STAGES; st++)
		br_hooks(why, fam == BR_IPV4 ? &nf->hooks_ipv4[bv_hooknum[st]] : &nf->hooks_ipv6[bv_hooknum[st]],
			 false);
}

/* The host bridge firewall: a rule in a bridge, netdev or inet ingress chain, or a bridge hook
 * the rule set does not cover (ebtables-legacy). */
static u8 br_firewall(const struct nn_ruleset *rs, bool followed, char *why)
{
	static const int at[] = { NF_BR_PRE_ROUTING, NF_BR_FORWARD, NF_BR_POST_ROUTING };
	unsigned int k;

	why[0] = 0;
	if (!followed || !rs) {
		strscpy(why, !followed ? "ruleev" : "walk", BV_WHY);
		return BF_UNKNOWN;
	}
	for (k = 0; k < ARRAY_SIZE(at) && !why[0]; k++)
		br_hooks(why, &init_net.nf.hooks_bridge[at[k]], true);
	if (why[0])
		return BF_UNKNOWN;
	return bv_bridge_firewall(rs, why, BV_WHY) ? BF_RULES : BF_CLEAR;
}

/* tc filters and actions, tc BPF programs and netdev hooks run on what the device receives */
static int br_dev_ingress(struct net_device *dev, struct netdev_nested_priv *priv)
{
	return rcu_access_pointer(dev->tcx_ingress) || rcu_access_pointer(dev->nf_hooks_ingress);
}

/* ---- snapshot ---- */

/* a br_netfilter switch as its sysctl file shows it; 0 when br_netfilter is not loaded */
static u8 br_global(const char *name)
{
	char path[64], v = '0';
	struct file *file;
	loff_t pos = 0;

	snprintf(path, sizeof(path), "/proc/sys/net/bridge/bridge-nf-%s", name);
	file = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(file))
		return 0;
	kernel_read(file, &v, 1, &pos);
	filp_close(file, NULL);
	return v != '0';
}

static bool br_loaded(void)
{
	struct file *file = filp_open("/proc/sys/net/bridge/bridge-nf-call-iptables", O_RDONLY, 0);

	if (IS_ERR(file))
		return false;
	filp_close(file, NULL);
	return true;
}

/* what an input device can be on one bridge: itself, and the VLAN devices on it when
 * br_netfilter may pass one; and the mark bits its frames may carry */
struct br_names {
	unsigned int nin, mark;
	char (*in)[IFNAMSIZ];
};

static unsigned int br_count_vlans(struct net_device *br)
{
	struct net_device *up;
	struct list_head *iter;
	unsigned int n = 0;

	netdev_for_each_upper_dev_rcu(br, up, iter)
		n += is_vlan_dev(up);
	return n;
}

/* rtnl held: the bridges of the initial namespace with their ports and switches */
static struct br_snap *br_collect(const u8 *global, bool loaded, bool vlan_in, bool mark_any,
				  struct br_names **namesp)
{
	struct net_device *dev, *low, *up;
	struct list_head *iter;
	unsigned int nbr = 0, nport = 0, b = 0, p = 0, i;
	struct br_names *names;
	struct br_snap *s;
	size_t size;

	for_each_netdev(&init_net, dev) {
		if (!netif_is_bridge_master(dev))
			continue;
		nbr++;
		netdev_for_each_lower_dev(dev, low, iter)
			nport++;
	}
	size = struct_size(s, br, nbr) + nport * sizeof(struct br_port);
	s = kvzalloc(size, GFP_KERNEL);
	names = kvcalloc(nbr + 1, sizeof(*names), GFP_KERNEL);
	if (!s || !names)
		goto nomem;
	s->size = size;
	s->nbr = nbr;
	s->nport = nport;
	for_each_netdev(&init_net, dev) {
		struct br_bridge *bb = &s->br[b];
		bool ingress = false;

		if (!netif_is_bridge_master(dev))
			continue;
		bb->ifindex = dev->ifindex;
		strscpy(bb->name, dev->name, sizeof(bb->name));
		for (i = 0; i < BR_N; i++)
			bb->fam[i].state = loaded && (global[i] || br_opt_get(netdev_priv(dev), br_opt[i])) ?
					   BR_UNKNOWN : BR_OFF;
		bb->port = p;
		netdev_for_each_lower_dev(dev, low, iter) {
			strscpy(br_ports(s)[p++].name, low->name, IFNAMSIZ);
			/* a frame passes the devices under its port first */
			ingress |= br_dev_ingress(low, NULL) || netdev_walk_all_lower_dev(low, br_dev_ingress, NULL);
		}
		bb->nport = p - bb->port;
		names[b].mark = bv_mark_bits(mark_any || ingress);
		names[b].in = kvcalloc(1 + br_count_vlans(dev), IFNAMSIZ, GFP_KERNEL);
		if (!names[b].in)
			goto nomem;
		strscpy(names[b].in[names[b].nin++], dev->name, IFNAMSIZ);
		netdev_for_each_upper_dev_rcu(dev, up, iter)
			if (vlan_in && is_vlan_dev(up))
				strscpy(names[b].in[names[b].nin++], up->name, IFNAMSIZ);
		b++;
	}
	*namesp = names;
	return s;
nomem:
	for (i = 0; names && i < nbr; i++)
		kvfree(names[i].in);
	kvfree(names);
	kvfree(s);
	return NULL;
}

/* the chains of one IP family as brnf_verdict.h walks them */
struct br_tables {
	struct bv_table t;
	struct bv_hook h[64];
	unsigned int nh;
};

static void br_tables_free(struct br_tables *bt)
{
	if (!bt)
		return;
	kvfree(bt->t.chain);
	kvfree(bt->t.rule);
	kvfree(bt->t.match);
	kvfree(bt->t.physdev);
	kvfree(bt->t.stack);
	kvfree(bt->t.memo);
	kvfree(bt);
}

/* NULL with why set when the family cannot be judged */
static struct br_tables *br_tables(const struct nn_ruleset *rs, int fam, char *why)
{
	unsigned int nr, nm, np, n = rs->nchain + 1;
	struct br_tables *bt = kvzalloc(sizeof(*bt), GFP_KERNEL);

	if (!bt)
		goto nomem;
	bv_size(rs, br_nn[fam], &nr, &nm, &np);
	bt->t.chain = kvcalloc(n, sizeof(*bt->t.chain), GFP_KERNEL);
	bt->t.rule = kvcalloc(nr + 1, sizeof(*bt->t.rule), GFP_KERNEL);
	bt->t.match = kvcalloc(nm + 1, sizeof(*bt->t.match), GFP_KERNEL);
	bt->t.physdev = kvcalloc(np + 1, sizeof(*bt->t.physdev), GFP_KERNEL);
	bt->t.stack = kvcalloc(n, sizeof(*bt->t.stack), GFP_KERNEL);
	bt->t.memo = kvzalloc(n, GFP_KERNEL);
	if (!bt->t.chain || !bt->t.rule || !bt->t.match || !bt->t.physdev || !bt->t.stack || !bt->t.memo)
		goto nomem;
	bv_build(&bt->t, rs, br_nn[fam]);
	bt->nh = bv_hooks(&bt->t, bt->h, ARRAY_SIZE(bt->h));
	if (bt->nh == NN_NONE) {
		strscpy(why, "chains:many", BV_WHY);
		br_tables_free(bt);
		return NULL;
	}
	return bt;
nomem:
	br_tables_free(bt);
	strscpy(why, "nomem", BV_WHY);
	return NULL;
}

static void br_judge(struct br_snap *s, const struct br_names *names, const struct nn_ruleset *rs, int fam,
		     bool followed)
{
	struct br_tables *bt = NULL;
	struct bv_verdict *v = NULL;
	char (*why)[BV_WHY] = NULL, unknown[BV_WHY];
	unsigned int b, i, need = 0;

	for (b = 0; b < s->nbr; b++)
		need += s->br[b].fam[fam].state != BR_OFF;
	if (!need)
		return;
	unknown[0] = 0;
	if (!followed || !rs)
		strscpy(unknown, !followed ? "ruleev" : "walk", sizeof(unknown));
	else if (rs->legacy & nn_fams(br_nn[fam]))
		strscpy(unknown, "legacy", sizeof(unknown));
	else
		br_family_hooks(unknown, fam);
	if (!unknown[0] && fam != BR_ARP) {
		if (rs->blind) {
			strscpy(unknown, "blind", sizeof(unknown));
		} else {
			v = kzalloc(sizeof(*v), GFP_KERNEL);
			why = kvcalloc(s->nport + 1, sizeof(*why), GFP_KERNEL);
			if (!v || !why)
				strscpy(unknown, "nomem", sizeof(unknown));
			else
				bt = br_tables(rs, fam, unknown);
		}
	}
	for (b = 0; b < s->nbr; b++) {
		struct br_bridge *bb = &s->br[b];
		struct br_fam *bf = &bb->fam[fam];
		struct bv_class c = {
			.in = (void *)names[b].in, .nin = names[b].nin, .nport = bb->nport,
			.pin = -1, .pout = -1, .mark = names[b].mark,
		};
		char (*pn)[IFNAMSIZ];
		u8 *pair;

		if (bf->state == BR_OFF)
			continue;
		if (unknown[0]) {
			strscpy(bf->why, unknown, sizeof(bf->why));
			continue;
		}
		if (fam == BR_ARP) {
			bf->state = BR_PASS;
			continue;
		}
		/* the port names are spaced by the port record, the verdict wants them packed */
		pn = kvcalloc(bb->nport + 1, IFNAMSIZ, GFP_KERNEL);
		pair = kvmalloc_array(bb->nport + 1, bb->nport + 1, GFP_KERNEL);
		if (!pn || !pair) {
			kvfree(pn);
			kvfree(pair);
			strscpy(bf->why, "nomem", sizeof(bf->why));
			continue;
		}
		for (i = 0; i < bb->nport; i++)
			memcpy(pn[i], br_ports(s)[bb->port + i].name, IFNAMSIZ);
		c.port = (void *)pn;
		bv_bridge(bt->h, bt->nh, &c, v, why, pair);
		kvfree(pn);
		kvfree(pair);
		bf->state = v->unknown ? BR_UNKNOWN : v->filter ? BR_FILTER : BR_PASS;
		bf->raw_ct = v->raw_ct;
		strscpy(bf->why, v->why, sizeof(bf->why));
		bf->guarded = v->guarded;
		if (v->guarded)
			bf->guard = v->guard;
		for (i = 0; i < bb->nport; i++)
			strscpy(br_ports(s)[bb->port + i].why[fam], why[i], BV_WHY);
	}
	br_tables_free(bt);
	kfree(v);
	kvfree(why);
}

static bool br_trackable(const struct br_fam *f)
{
	return f->state == BR_OFF || (f->state != BR_UNKNOWN && !f->raw_ct);
}

/* what l2fwd may track differs between the two snapshots */
static bool br_track_changed(const struct br_snap *a, const struct br_snap *b)
{
	unsigned int i, j, fam;

	if (!a || !a->perpkt[0] != !b->perpkt[0])
		return true;
	for (i = 0; i < b->nbr; i++) {
		for (j = 0; j < a->nbr && a->br[j].ifindex != b->br[i].ifindex; j++)
			;
		for (fam = 0; fam < BR_ARP; fam++)
			if (j == a->nbr ? !br_trackable(&b->br[i].fam[fam]) :
			    br_trackable(&a->br[j].fam[fam]) != br_trackable(&b->br[i].fam[fam]))
				return true;
	}
	return false;
}

bool npu_brnf_recompute(const struct nn_ruleset *rs, bool followed)
{
	struct br_names *names = NULL;
	struct br_snap *s, *old;
	bool loaded, vlan_in, changed = false;
	u8 global[BR_N], bridgefw;
	char ctl[32], bridgefw_why[BV_WHY];
	unsigned int i;

	mutex_lock(&br_lock);
	if (!br_running)
		goto out;
	loaded = br_loaded();
	for (i = 0; i < BR_N; i++) {
		snprintf(ctl, sizeof(ctl), "call-%s", br_ctl[i]);
		global[i] = loaded && br_global(ctl);
	}
	vlan_in = bv_vlan_in(br_global("pass-vlan-input-dev"), br_global("filter-vlan-tagged"),
			     br_global("filter-pppoe-tagged"));
	/* what bridge chains and other bridge hooks do to a frame is not followed: any mark bit */
	bridgefw = br_firewall(rs, followed, bridgefw_why);
	rtnl_lock();
	s = br_collect(global, loaded, vlan_in, bridgefw != BF_CLEAR, &names);
	rtnl_unlock();
	if (!s) {
		/* readers keep an older snapshot; its member lists no longer match what they see */
		pr_err("brnf: no memory for a snapshot\n");
		goto out;
	}
	memcpy(s->global, global, sizeof(global));
	s->bridgefw = bridgefw;
	memcpy(s->bridgefw_why, bridgefw_why, sizeof(bridgefw_why));
	if (rs && followed)
		bv_bridge_perpkt(rs, s->perpkt, sizeof(s->perpkt));
	for (i = 0; i < BR_N; i++)
		br_judge(s, names, rs, i, followed);
	for (i = 0; i < s->nbr; i++)
		kvfree(names[i].in);
	kvfree(names);
	old = rcu_dereference_protected(br_snap, lockdep_is_held(&br_lock));
	if (old && old->size == s->size &&
	    !memcmp(old->global, s->global, s->size - offsetof(struct br_snap, global))) {
		kvfree(s);
		goto out;
	}
	changed = br_track_changed(old, s);
	s->gen = gen + 1;
	rcu_assign_pointer(br_snap, s);
	WRITE_ONCE(gen, s->gen);
	if (old)
		kvfree_rcu(old, rcu);
	sysfs_notify(&THIS_MODULE->mkobj.kobj, "parameters", MODULE_PARAM_PREFIX "gen");
out:
	mutex_unlock(&br_lock);
	return changed;
}

/* A bridge the snapshot does not know yet, or no snapshot, is not tracked: nothing is known
 * about its rules. Nor is any bridge while a rule outside the IP hooks needs every frame: those
 * chains are not walked per bridge. */
bool npu_brnf_track(const struct net_device *br, u8 pf)
{
	const struct br_snap *s = rcu_dereference(br_snap);
	unsigned int i;

	for (i = 0; s && !s->perpkt[0] && i < s->nbr; i++)
		if (s->br[i].ifindex == br->ifindex)
			return br_trackable(&s->br[i].fam[pf == NFPROTO_IPV6 ? BR_IPV6 : BR_IPV4]);
	return false;
}

/* ---- events ---- */

/* __nf_register_net_hook() or __nf_unregister_net_hook() changed a hook list,
 * net_inc_ingress_queue() or net_dec_ingress_queue() saw a tc ingress qdisc or program come or
 * go, or brnf_sysctl_call_tables() wrote a switch */
static int br_event_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	npu_ruleev_kick();
	return 0;
}

/* brnf_sysctl_call_tables(ctl, write, ...): reads are not events, br_global() is one itself */
static int br_sysctl_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	return !regs->si;
}

static const char *const br_event_syms[] = {
	"__nf_register_net_hook", "__nf_unregister_net_hook", "net_inc_ingress_queue", "net_dec_ingress_queue",
};
static struct kretprobe br_event_rp[ARRAY_SIZE(br_event_syms)], br_sysctl_rp;
static bool br_sysctl_hooked;		/* under br_lock */

static void br_sysctl_hook(bool quiet)
{
	int err;

	if (br_sysctl_hooked)
		return;
	br_sysctl_rp = (struct kretprobe){ .kp.symbol_name = "br_netfilter:brnf_sysctl_call_tables",
		.entry_handler = br_sysctl_entry, .handler = br_event_ret, .maxactive = 4 };
	err = register_kretprobe(&br_sysctl_rp);
	if (err) {
		if (!quiet || err != -ENOENT)	/* -ENOENT: br_netfilter not loaded */
			pr_warn("brnf: hook br_netfilter failed: %d\n", err);
		return;
	}
	br_sysctl_hooked = true;
}

static void br_sysctl_unhook(void)
{
	if (br_sysctl_hooked)
		unregister_kretprobe(&br_sysctl_rp);
	br_sysctl_hooked = false;
}

static int br_mod_notify(struct notifier_block *nb, unsigned long action, void *data)
{
	struct module *mod = data;

	if (strcmp(mod->name, "br_netfilter"))
		return NOTIFY_DONE;
	mutex_lock(&br_lock);
	if (action == MODULE_STATE_LIVE)
		br_sysctl_hook(false);
	else if (action == MODULE_STATE_GOING)
		br_sysctl_unhook();
	mutex_unlock(&br_lock);
	npu_ruleev_kick();
	return NOTIFY_DONE;
}
static struct notifier_block br_mod_nb = { .notifier_call = br_mod_notify };

/* membership, the devices under a port, names, VLAN devices on a bridge, and a bridge's own
 * nf_call_* (netlink and sysfs both end in NETDEV_CHANGE) */
static int br_netdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	bool hit;

	if (dev_net(dev) != &init_net)
		return NOTIFY_DONE;
	switch (event) {
	case NETDEV_REGISTER:
	case NETDEV_UNREGISTER:
		hit = netif_is_bridge_master(dev) || is_vlan_dev(dev);
		break;
	case NETDEV_CHANGEUPPER:	/* a port, or a device that comes to sit under one */
		hit = true;
		break;
	case NETDEV_CHANGE:
		hit = netif_is_bridge_master(dev);
		break;
	case NETDEV_CHANGENAME:
		hit = true;
		break;
	default:
		hit = false;
	}
	if (hit)
		npu_ruleev_kick();
	return NOTIFY_DONE;
}
static struct notifier_block br_netdev_nb = { .notifier_call = br_netdev_event };

/* ---- /proc/npu/brnf ---- */

static void br_show_guard(struct seq_file *m, const struct br_bridge *bb, int fam)
{
	const struct bv_guard *g = &bb->fam[fam].guard;
	unsigned int i;

	if (!bb->fam[fam].guarded)
		return;
	for (i = 0; i < g->nsrc + g->ndst; i++) {
		const struct bv_prefix *p = i < g->nsrc ? &g->src[i] : &g->dst[i - g->nsrc];

		seq_printf(m, "bridge %s %s guard %s ", bb->name, br_fam[fam], i < g->nsrc ? "src" : "dst");
		if (fam == BR_IPV4)
			seq_printf(m, "%pI4/%u\n", p->a, p->len);
		else
			seq_printf(m, "%pI6c/%u\n", p->a, p->len);
	}
	if (g->local)
		seq_printf(m, "bridge %s %s guard dst-local\n", bb->name, br_fam[fam]);
}

static int br_proc_show(struct seq_file *m, void *v)
{
	static const char *const state[] = { "off", "pass", "filter", "unknown" };
	static const char *const bridgefw[] = { "clear", "rules", "unknown" };
	struct br_snap *s;
	unsigned int b, i, fam;

	rcu_read_lock();
	s = rcu_dereference(br_snap);
	if (!s)
		goto out;
	seq_printf(m, "gen %u\nglobal iptables %u ip6tables %u arptables %u\n", s->gen,
		   s->global[BR_IPV4], s->global[BR_IPV6], s->global[BR_ARP]);
	seq_printf(m, "bridgefw %s%s%s\n", bridgefw[s->bridgefw], s->bridgefw == BF_CLEAR ? "" : " ",
		   s->bridgefw_why);
	if (s->perpkt[0])
		seq_printf(m, "l2fwd host-bridge-firewall-per-packet:%s\n", s->perpkt);
	for (b = 0; b < s->nbr; b++) {
		const struct br_bridge *bb = &s->br[b];
		const struct br_port *port = &br_ports(s)[bb->port];

		seq_printf(m, "bridge %s members ", bb->name);
		for (i = 0; i < bb->nport; i++)
			seq_printf(m, "%s%s", i ? "," : "", port[i].name);
		seq_puts(m, bb->nport ? "\n" : "-\n");
		for (fam = 0; fam < BR_N; fam++) {
			const struct br_fam *bf = &bb->fam[fam];

			seq_printf(m, "bridge %s %s %s", bb->name, br_fam[fam], state[bf->state]);
			if (bf->why[0])
				seq_printf(m, " %s", bf->why);
			seq_puts(m, bf->raw_ct ? " raw_ct\n" : "\n");
			if (fam != BR_ARP)
				br_show_guard(m, bb, fam);
		}
		for (i = 0; i < bb->nport; i++)
			for (fam = 0; fam < BR_ARP; fam++)
				if (port[i].why[fam][0])
					seq_printf(m, "port %s %s filter %s\n", port[i].name, br_fam[fam],
						   port[i].why[fam]);
	}
out:
	rcu_read_unlock();
	return 0;
}

/* brnf_verdict.h reads nft_compat data and nf_tables values by their uapi layout */
static void br_layout(void)
{
	BUILD_BUG_ON(offsetof(struct xt_policy_info, flags) != BV_POLICY_FLAGS);
	BUILD_BUG_ON(XT_POLICY_MATCH_NONE != BV_POLICY_MATCH_NONE);
	BUILD_BUG_ON(XT_ADDRTYPE_LOCAL != BV_ADDRTYPE_LOCAL || XT_ADDRTYPE_INVERT_DEST != BV_ADDRTYPE_INVERT_DEST);
	BUILD_BUG_ON(offsetof(struct xt_addrtype_info_v1, dest) != 2 || offsetof(struct xt_addrtype_info_v1, flags) != 4);
	BUILD_BUG_ON(offsetof(struct xt_addrtype_info, dest) != 2 || offsetof(struct xt_addrtype_info, invert_dest) != 8);
	BUILD_BUG_ON(offsetof(struct xt_recent_mtinfo, check_set) != BV_RECENT_CHECK_SET);
	BUILD_BUG_ON((XT_RECENT_SET | XT_RECENT_UPDATE | XT_RECENT_REMOVE | XT_RECENT_REAP) != BV_RECENT_WRITES);
	BUILD_BUG_ON(offsetof(struct xt_statistic_info, mode) != 0 || XT_STATISTIC_MODE_NTH != BV_STATISTIC_NTH);
	BUILD_BUG_ON(offsetof(struct xt_set_info_match_v3, packets.op) != BV_SET3_PACKETS_OP ||
		     offsetof(struct xt_set_info_match_v3, bytes.op) != BV_SET3_BYTES_OP);
	BUILD_BUG_ON(offsetof(struct xt_set_info_match_v4, packets.op) != BV_SET4_PACKETS_OP ||
		     offsetof(struct xt_set_info_match_v4, bytes.op) != BV_SET4_BYTES_OP);
	BUILD_BUG_ON(offsetof(struct xt_bpf_info_v1, mode) != 0 || XT_BPF_MODE_BYTECODE != BV_BPF_BYTECODE);
	BUILD_BUG_ON(offsetof(struct xt_socket_mtinfo1, flags) != 0 || XT_SOCKET_RESTORESKMARK != BV_SOCKET_RESTORESKMARK);
	BUILD_BUG_ON(offsetof(struct xt_physdev_info, physindev) != 0 || offsetof(struct xt_physdev_info, in_mask) != 16 ||
		     offsetof(struct xt_physdev_info, physoutdev) != 32 || offsetof(struct xt_physdev_info, out_mask) != 48 ||
		     offsetof(struct xt_physdev_info, invert) != 64 || offsetof(struct xt_physdev_info, bitmask) != 65);
	BUILD_BUG_ON(XT_PHYSDEV_OP_IN != BV_PHYSDEV_IN || XT_PHYSDEV_OP_OUT != BV_PHYSDEV_OUT ||
		     XT_PHYSDEV_OP_BRIDGED != BV_PHYSDEV_BRIDGED || XT_PHYSDEV_OP_ISIN != BV_PHYSDEV_ISIN ||
		     XT_PHYSDEV_OP_ISOUT != BV_PHYSDEV_ISOUT);
	BUILD_BUG_ON(offsetof(struct xt_mark_mtinfo1, mask) != 4 || offsetof(struct xt_mark_mtinfo1, invert) != 8);
	BUILD_BUG_ON(offsetof(struct xt_ct_target_info, flags) != 0 || XT_CT_NOTRACK != BV_CT_NOTRACK);
	BUILD_BUG_ON((int)NF_INET_PRE_ROUTING != NN_PRE_ROUTING || (int)NF_INET_FORWARD != NN_FORWARD ||
		     (int)NF_INET_POST_ROUTING != NN_POST_ROUTING);
}

static int brnf_init(void)
{
	struct kretprobe *rps[ARRAY_SIZE(br_event_rp)];
	int err, i;

	br_layout();

	if (!proc_create_single("brnf", 0444, npu_proc_dir, br_proc_show))
		return -ENOMEM;
	/* an unregistered kretprobe cannot be registered again as it is */
	for (i = 0; i < ARRAY_SIZE(br_event_rp); i++) {
		br_event_rp[i] = (struct kretprobe){ .kp.symbol_name = br_event_syms[i], .handler = br_event_ret };
		rps[i] = &br_event_rp[i];
	}
	err = register_kretprobes(rps, ARRAY_SIZE(rps));
	if (err)
		goto out_proc;
	err = register_module_notifier(&br_mod_nb);
	if (err)
		goto out_hooks;
	mutex_lock(&br_lock);
	br_sysctl_hook(true);
	br_running = true;
	mutex_unlock(&br_lock);
	err = register_netdevice_notifier(&br_netdev_nb);	/* replays REGISTER: the first run is queued */
	if (err)
		goto out_mod;
	/* without ruleev no rule change is seen: every judged family reads unknown */
	if (!npu_ruleev_kick())
		npu_brnf_recompute(NULL, false);
	return 0;
out_mod:
	unregister_module_notifier(&br_mod_nb);
	mutex_lock(&br_lock);
	br_sysctl_unhook();
	br_running = false;
	mutex_unlock(&br_lock);
out_hooks:
	unregister_kretprobes(rps, ARRAY_SIZE(rps));
out_proc:
	remove_proc_entry("brnf", npu_proc_dir);
	return err;
}

static void brnf_exit(void)
{
	struct kretprobe *rps[ARRAY_SIZE(br_event_rp)];
	struct br_snap *s;
	int i;

	for (i = 0; i < ARRAY_SIZE(br_event_rp); i++)
		rps[i] = &br_event_rp[i];
	unregister_netdevice_notifier(&br_netdev_nb);
	unregister_module_notifier(&br_mod_nb);
	unregister_kretprobes(rps, ARRAY_SIZE(rps));
	mutex_lock(&br_lock);
	br_sysctl_unhook();
	br_running = false;
	s = rcu_replace_pointer(br_snap, NULL, lockdep_is_held(&br_lock));
	mutex_unlock(&br_lock);
	remove_proc_entry("brnf", npu_proc_dir);
	synchronize_rcu();
	kvfree(s);
}

static int brnf_status(char *buf, size_t len)
{
	const struct br_snap *s;
	int n;

	rcu_read_lock();
	s = rcu_dereference(br_snap);
	n = scnprintf(buf, len, "gen=%u bridges=%u sysctl_hooked=%d", s ? s->gen : 0, s ? s->nbr : 0,
		      READ_ONCE(br_sysctl_hooked));
	rcu_read_unlock();
	return n;
}

module_init(brnf_init);
module_exit(brnf_exit);
MODULE_DESCRIPTION("Whether bridge netfilter leaves the bridged frames of each bridge untouched");
NPU_SUBSYS_DEFINE(.status = brnf_status);
