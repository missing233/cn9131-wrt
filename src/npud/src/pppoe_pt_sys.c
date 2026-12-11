/* sysfs facts of pppoe_pt.c */
#include "passthrough.h"
#include "nl.h"
#include <dirent.h>
#include <errno.h>
#include <net/if.h>
#include <sys/socket.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/if_bridge.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static lt *master(void *ud, const char *dev)
{
	char p[PATH_MAX], t[PATH_MAX];
	snprintf(p, sizeof p, "/sys/class/net/%s/master", dev);
	ssize_t n = readlink(p, t, sizeof t - 1);
	if (n <= 0) return NULL;
	t[n] = 0;
	const char *b = strrchr(t, '/');
	return lt_str(b ? b + 1 : t);
}
static lt *members(void *ud, const char *br)
{
	char p[PATH_MAX];
	snprintf(p, sizeof p, "/sys/class/net/%s/brif", br);
	lt *l = lt_tab();
	DIR *d = opendir(p);
	if (!d) return l;
	struct dirent *e;
	while ((e = readdir(d))) if (e->d_name[0] != '.') lt_pushs(l, e->d_name);
	closedir(d);
	return l;
}
static lt *mac(void *ud, const char *dev)
{
	char p[PATH_MAX], b[32] = "";
	snprintf(p, sizeof p, "/sys/class/net/%s/address", dev);
	FILE *f = fopen(p, "r");
	if (!f) return NULL;
	int ok = fgets(b, sizeof b, f) != NULL;
	fclose(f);
	b[strcspn(b, "\n")] = 0;
	return ok ? lt_str(b) : NULL;
}
/* first line of /sys/class/net/<dev>/<attr>, "" when unreadable (carrier of a device that is down) */
static void sysline(const char *dev, const char *attr, char *b, size_t n)
{
	char p[PATH_MAX];
	snprintf(p, sizeof p, "/sys/class/net/%s/%s", dev, attr);
	FILE *f = fopen(p, "r");
	b[0] = 0;
	if (f && !fgets(b, (int)n, f)) b[0] = 0;
	if (f) fclose(f);
	b[strcspn(b, "\n")] = 0;
}
/* The slaves a bond transmits on, as bond_update_slave_arr builds its usable array: up, link up, not a
 * backup, and in 802.3ad in the active aggregator; active-backup sends on its active slave alone. */
static lt *bond(void *ud, const char *dev)
{
	char b[512], v[64], agg[16];
	sysline(dev, "bonding/mode", v, sizeof v);
	if (!*v) return NULL;
	lt *r = lt_tab(), *sl = lt_tab(), *us = lt_tab();
	const char *sp = strchr(v, ' ');
	int mode = sp ? atoi(sp + 1) : -1;
	lt_setn(r, "mode", mode);
	sysline(dev, "bonding/xmit_hash_policy", v, sizeof v);
	sp = strchr(v, ' ');
	lt_setn(r, "policy", sp ? atoi(sp + 1) : 0);
	sysline(dev, "bonding/ad_aggregator", agg, sizeof agg);
	sysline(dev, "bonding/active_slave", v, sizeof v);
	if (mode == 1 && *v) lt_pushs(us, v);
	sysline(dev, "bonding/slaves", b, sizeof b);
	char *save = NULL;
	for (char *t = strtok_r(b, " ", &save); t; t = strtok_r(NULL, " ", &save)) {
		lt_pushs(sl, t);
		if (mode == 1) continue;
		char st[16], mii[16], car[8], id[16];
		sysline(t, "bonding_slave/state", st, sizeof st); sysline(t, "bonding_slave/mii_status", mii, sizeof mii);
		sysline(t, "carrier", car, sizeof car); sysline(t, "bonding_slave/ad_aggregator_id", id, sizeof id);
		if (!strcmp(st, "active") && !strcmp(mii, "up") && !strcmp(car, "1") && (mode != 4 || (*agg && !strcmp(id, agg)))) lt_pushs(us, t);
	}
	lt_set(r, "slaves", sl); lt_set(r, "usable", us);
	return r;
}
static lt *sysnum(const char *dev, const char *attr)
{
	char p[PATH_MAX], b[32] = "";
	snprintf(p, sizeof p, "/sys/class/net/%s/%s", dev, attr);
	FILE *f = fopen(p, "r");
	if (!f) return NULL;
	int ok = fgets(b, sizeof b, f) != NULL;
	fclose(f);
	return ok ? lt_num(atof(b)) : NULL;
}
/* A bridge port's IFLA_BRPORT_LOCKED: the kernel has no brport/locked sysfs file, only the netlink
 * attribute (RTM_GETLINK, AF_BRIDGE, inside IFLA_PROTINFO). A port without the attribute is not locked;
 * NULL when the dump fails. */
static lt *brport_locked(const char *dev)
{
	struct { struct nlmsghdr n; struct ifinfomsg i; } q;
	int idx = (int)if_nametoindex(dev);
	if (!idx) return NULL;
	memset(&q, 0, sizeof q);
	q.n.nlmsg_len = sizeof q; q.n.nlmsg_type = RTM_GETLINK; q.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	q.i.ifi_family = AF_BRIDGE;
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (fd < 0) return NULL;
	struct sockaddr_nl k = { .nl_family = AF_NETLINK };
	static char buf[32768];
	int done = sendto(fd, &q, sizeof q, 0, (struct sockaddr *)&k, sizeof k) < 0 ? -1 : 0, locked = -1;
	while (!done) {
		ssize_t n = recv(fd, buf, sizeof buf, 0);
		if (n <= 0) { done = -1; break; }
		for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (size_t)n); h = NLMSG_NEXT(h, n)) {
			if (h->nlmsg_type == NLMSG_DONE) { done = 1; break; }
			if (h->nlmsg_type == NLMSG_ERROR) { done = -1; break; }
			struct ifinfomsg *ifi = NLMSG_DATA(h);
			if (h->nlmsg_type != RTM_NEWLINK || ifi->ifi_index != idx) continue;
			locked = 0;
			int len = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof *ifi));
			for (struct rtattr *r = IFLA_RTA(ifi); RTA_OK(r, len); r = RTA_NEXT(r, len)) {
				if ((r->rta_type & NLA_TYPE_MASK) != IFLA_PROTINFO) continue;
				int pl = (int)RTA_PAYLOAD(r);
				for (struct rtattr *a = RTA_DATA(r); RTA_OK(a, pl); a = RTA_NEXT(a, pl))
					if ((a->rta_type & NLA_TYPE_MASK) == IFLA_BRPORT_LOCKED && RTA_PAYLOAD(a) >= 1)
						locked = *(unsigned char *)RTA_DATA(a) != 0;
			}
		}
	}
	close(fd);
	return done < 0 || locked < 0 ? NULL : lt_num(locked);
}
struct rdx { lfn f; npud_ctx *x; };
static lt *rdx_call(lfn *self, lt **a, int n) { npud_ctx *x = ((struct rdx *)self)->x; return n && lt_isstr(a[0]) ? x->io->read(x->io, lt_s(a[0])) : NULL; }
/* A PPPoE session as the native acceleration identifies it (ppp_observe): the underlay, the BRAS and the
 * session ID; mtu is what the session takes on the underlay (PPP MTU + 8). */
static void session(npud_ctx *x, const char *iface, lt *r)
{
	struct rdx rd = { { rdx_call, NULL }, x };
	lt *dump = x->io->ubus(x->io, "network.interface", "dump"), *tab = x->io->read(x->io, "/proc/net/pppoe"), *k = lt_str(iface);
	lt *o = ppp_observe(k, dump, tab, &rd.f, NULL);
	if (lt_get(o, "ready") != LT_TRUE) lt_set(r, "reason", lt_copy(lt_get(o, "reason")));
	else {
		lt_set(r, "device", lt_copy(lt_get(o, "device")));
		lt_set(r, "local_mac", lt_copy(lt_get(o, "local_mac"))); lt_set(r, "peer_mac", lt_copy(lt_get(o, "peer_mac")));
		lt_set(r, "sid", lt_copy(lt_get(o, "sid"))); lt_setn(r, "mtu", lt_getn(o, "mtu", 0) + 8);
	}
	lt_unref(o); lt_unref(k); lt_unref(tab); lt_unref(dump);
}
/* The tunnel or PPPoE session as the kernel has it (the same reads as the accel snapshot); its IPv4 may
 * already be handed over, so it is not required. */
static lt *tunnel(void *ud, const char *iface)
{
	npud_ctx *x = ud;
	char obj[128]; snprintf(obj, sizeof obj, "network.interface.%s", iface);
	lt *s = x->io->ubus(x->io, obj, "status"), *r = lt_tab();
	lt_set(r, "proto", lt_copy(lt_get(s, "proto")));
	if (!strcmp(lt_gets(s, "proto") ? lt_gets(s, "proto") : "", "pppoe")) { session(x, iface, r); lt_unref(s); return r; }
	lt *net = conf_sections(x->cf, "network", "interface");
	for (size_t i = 1; i <= lt_len(net); i++)
		if (!strcmp(lt_gets(lt_geti(net, (double)i), ".name"), iface)) lt_set(r, "ipaddr", lt_copy(lt_get(lt_geti(net, (double)i), "ipaddr")));
	lt_unref(net);
	const char *l3 = lt_gets(s, "l3_device");
	int ok;
	lt *link = l3 && valid_ifname(l3) ? tun_parse_link(io_q1(x->io, "ip-link", l3, &ok)) : NULL;
	lt *peer = lt_get(link, "peer6"), *l6 = lt_get(link, "local6"), *dev = NULL, *src = NULL, *nh = NULL;
	if (!lt_truthy(lt_get(s, "up")) || !lt_isstr(peer)) { lt_sets(r, "reason", "tunnel-not-ready"); goto out; }
	const char *from = lt_isstr(l6) && strcmp(lt_s(l6), "any") ? lt_s(l6) : "";
	lt *route = io_q2(x->io, "ip-route6", lt_s(peer), from, &ok);
	nh = tun_parse_route6(route, peer, &dev, &src);
	lt_unref(route);
	if (!lt_isstr(dev) || !lt_isstr(nh) || !valid_ifname(lt_s(dev))) { lt_sets(r, "reason", "no-ipv6-route-to-peer"); goto out; }
	lt_set(r, "local6", lt_copy(*from ? l6 : src)); lt_set(r, "peer6", lt_copy(peer)); lt_set(r, "device", lt_copy(dev));
	lt *state = NULL, *neigh = io_q2(x->io, "ip-neigh", lt_s(nh), lt_s(dev), &ok), *pm = tun_parse_neigh(neigh, &state);
	lt_unref(neigh); lt_unref(state);
	if (pm) lt_set(r, "peer_mac", pm);
	else {
		/* the accel round probes an unresolved next hop the same way */
		lt *a = lt_tab(), *err = NULL; lt_push(a, lt_copy(dev)); lt_push(a, lt_copy(nh));
		x->io->act(x->io, "probe6", a, &err);
		lt_unref(a); lt_unref(err);
	}
	lt_set(r, "local_mac", mac(NULL, lt_s(dev)));
	lt *mtu = sysnum(lt_s(dev), "mtu");
	if (mtu) lt_set(r, "mtu", mtu);
out:
	lt_unref(s); lt_unref(link); lt_unref(dev); lt_unref(src); lt_unref(nh);
	return r;
}
/* Per-VLAN STP states of a filtering bridge's ports (RTM_GETVLAN; MST writes them per MSTI, br_allowed_ingress
 * drops frames of a VLAN not forwarding): r[port].blocked[vid] for every VLAN that is not forwarding. */
static void vlan_states(int bi, lt *r)
{
	struct { struct nlmsghdr n; struct br_vlan_msg m; } q;
	memset(&q, 0, sizeof q);
	q.n.nlmsg_len = sizeof q; q.n.nlmsg_type = RTM_GETVLAN; q.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	q.m.family = AF_BRIDGE;
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (fd < 0) return;
	struct sockaddr_nl k = { .nl_family = AF_NETLINK };
	static char buf[32768];
	int done = sendto(fd, &q, sizeof q, 0, (struct sockaddr *)&k, sizeof k) < 0;
	while (!done) {
		ssize_t n = recv(fd, buf, sizeof buf, 0);
		if (n <= 0) break;
		for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (size_t)n); h = NLMSG_NEXT(h, n)) {
			if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) { done = 1; break; }
			if (h->nlmsg_type != RTM_NEWVLAN) continue;
			struct br_vlan_msg *bm = NLMSG_DATA(h);
			char name[IF_NAMESIZE];
			if ((int)bm->ifindex == bi || !if_indextoname(bm->ifindex, name)) continue;
			lt *p = lt_gett(r, name);
			if (!p) continue;   /* not a port of this bridge */
			int len = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof *bm));
			for (struct rtattr *a = (struct rtattr *)((char *)bm + NLMSG_ALIGN(sizeof *bm)); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
				if ((a->rta_type & NLA_TYPE_MASK) != BRIDGE_VLANDB_ENTRY) continue;
				struct bridge_vlan_info *vi = NULL;
				int end = 0, state = BR_STATE_FORWARDING, el = (int)RTA_PAYLOAD(a);
				for (struct rtattr *e = RTA_DATA(a); RTA_OK(e, el); e = RTA_NEXT(e, el)) {
					int t = e->rta_type & NLA_TYPE_MASK;
					if (t == BRIDGE_VLANDB_ENTRY_INFO) vi = RTA_DATA(e);
					else if (t == BRIDGE_VLANDB_ENTRY_RANGE) end = *(__u16 *)RTA_DATA(e);
					else if (t == BRIDGE_VLANDB_ENTRY_STATE) state = *(__u8 *)RTA_DATA(e);
				}
				if (!vi || state == BR_STATE_FORWARDING) continue;
				lt *b = lt_gett(p, "blocked");
				if (!b) { b = lt_tab(); lt_set(p, "blocked", b); }
				for (int v = vi->vid; v <= (end > vi->vid ? end : vi->vid); v++) { char vs[12]; snprintf(vs, sizeof vs, "%d", v); lt_set(b, vs, LT_TRUE); }
			}
		}
	}
	close(fd);
}
/* VLANs of the ports of a filtering bridge: RTM_GETLINK dump of AF_BRIDGE with RTEXT_FILTER_BRVLAN. */
static lt *brvlans(void *ud, const char *br)
{
	char on[8];
	sysline(br, "bridge/vlan_filtering", on, sizeof on);
	int bi = (int)if_nametoindex(br);
	if (strcmp(on, "1") || !bi) return NULL;
	struct { struct nlmsghdr n; struct ifinfomsg i; struct rtattr a; __u32 mask; } q;
	memset(&q, 0, sizeof q);
	q.n.nlmsg_len = sizeof q; q.n.nlmsg_type = RTM_GETLINK; q.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	q.i.ifi_family = AF_BRIDGE;
	q.a.rta_type = IFLA_EXT_MASK; q.a.rta_len = RTA_LENGTH(sizeof q.mask); q.mask = RTEXT_FILTER_BRVLAN;
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (fd < 0) return NULL;
	struct sockaddr_nl k = { .nl_family = AF_NETLINK };
	lt *r = lt_tab();
	static char buf[32768];
	int done = sendto(fd, &q, sizeof q, 0, (struct sockaddr *)&k, sizeof k) < 0;
	while (!done) {
		ssize_t n = recv(fd, buf, sizeof buf, 0);
		if (n <= 0) { lt_unref(r); r = NULL; break; }
		for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (size_t)n); h = NLMSG_NEXT(h, n)) {
			if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) { done = 1; break; }
			if (h->nlmsg_type != RTM_NEWLINK) continue;
			struct ifinfomsg *ifi = NLMSG_DATA(h);
			int len = (int)IFLA_PAYLOAD(h), master = 0;
			const char *name = NULL;
			struct rtattr *spec = NULL;
			for (struct rtattr *a = IFLA_RTA(ifi); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
				if (a->rta_type == IFLA_IFNAME) name = RTA_DATA(a);
				else if (a->rta_type == IFLA_MASTER) master = *(int *)RTA_DATA(a);
				else if (a->rta_type == IFLA_AF_SPEC) spec = a;
			}
			if (master != bi || !name || !spec) continue;
			lt *p = lt_tab(), *vids = lt_tab();
			int sl = (int)RTA_PAYLOAD(spec);
			for (struct rtattr *a = RTA_DATA(spec); RTA_OK(a, sl); a = RTA_NEXT(a, sl)) {
				if (a->rta_type != IFLA_BRIDGE_VLAN_INFO) continue;
				struct bridge_vlan_info *vi = RTA_DATA(a);
				char vs[8]; snprintf(vs, sizeof vs, "%u", vi->vid);
				lt_sets(vids, vs, vi->flags & BRIDGE_VLAN_INFO_UNTAGGED ? "u" : "t");
				if (vi->flags & BRIDGE_VLAN_INFO_PVID) lt_setn(p, "pvid", vi->vid);
			}
			lt_set(p, "vids", vids);
			lt_set(r, name, p);
		}
	}
	close(fd);
	if (r) vlan_states(bi, r);
	/* the bridge's own entry carries the protocol, also when the bridge itself has no VLAN */
	char pr[16];
	sysline(br, "bridge/vlan_protocol", pr, sizeof pr);
	if (r && strstr(pr, "88a8")) {
		if (!lt_gett(r, br)) { lt *p = lt_tab(); lt_set(p, "vids", lt_tab()); lt_set(r, br, p); }
		lt_sets(lt_get(r, br), "proto", "88a8");
	}
	return r;
}
/* A local entry on the bridge, held by its first member port: `bridge fdb add <mac> dev <port> master
 * local`. switchd reads the bridge's FDB through brforward, which lists only entries on a port, and pins
 * a local one to the CPU port in the chip. */
static int fdb(void *ud, const char *bridge, const char *mac, int add)
{
	unsigned b[6];
	lt *mem = members(ud, bridge);
	const char *first = NULL;
	for (size_t i = 1; i <= lt_len(mem); i++) if (!first || strcmp(lt_s(lt_geti(mem, (double)i)), first) < 0) first = lt_s(lt_geti(mem, (double)i));
	int idx = first ? (int)if_nametoindex(first) : 0;
	lt_unref(mem);
	if (!idx || sscanf(mac, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) return -1;
	struct { struct nlmsghdr n; struct ndmsg d; struct rtattr a; unsigned char mac[8]; } r;
	memset(&r, 0, sizeof r);
	r.n.nlmsg_len = NLMSG_LENGTH(sizeof r.d) + RTA_LENGTH(6);
	r.n.nlmsg_type = add ? RTM_NEWNEIGH : RTM_DELNEIGH;
	r.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (add ? NLM_F_CREATE | NLM_F_REPLACE : 0);
	r.d.ndm_family = AF_BRIDGE; r.d.ndm_ifindex = idx; r.d.ndm_flags = NTF_MASTER; r.d.ndm_state = NUD_PERMANENT;
	r.a.rta_type = NDA_LLADDR; r.a.rta_len = RTA_LENGTH(6);
	for (int i = 0; i < 6; i++) r.mac[i] = (unsigned char)b[i];
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (fd < 0) return -1;
	struct sockaddr_nl k = { .nl_family = AF_NETLINK };
	char ack[512];
	int rc = sendto(fd, &r, r.n.nlmsg_len, 0, (struct sockaddr *)&k, sizeof k) < 0 ? -1 : 0;
	ssize_t n = rc ? -1 : recv(fd, ack, sizeof ack, 0);
	close(fd);
	if (n < (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr))) return -1;
	struct nlmsghdr *h = (struct nlmsghdr *)ack;
	int e = h->nlmsg_type == NLMSG_ERROR ? ((struct nlmsgerr *)NLMSG_DATA(h))->error : -1;
	return e == 0 || (!add && e == -ENOENT) ? 0 : -1;   /* an entry already gone is not an error */
}
static int ifindex(void *ud, const char *dev) { return (int)if_nametoindex(dev); }
/* A promiscuity reference is a membership of a packet socket bound to no protocol (it receives nothing): the
 * kernel counts it with the bridge's and a capture's, and releases it with the device or with npud. */
static int promisc(void *ud, int idx, int on)
{
	static int fd = -1;
	if (fd < 0) fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
	struct packet_mreq mr = { .mr_ifindex = idx, .mr_type = PACKET_MR_PROMISC };
	return fd >= 0 && !setsockopt(fd, SOL_PACKET, on ? PACKET_ADD_MEMBERSHIP : PACKET_DROP_MEMBERSHIP, &mr, sizeof mr) ? 0 : -1;
}
/* switchd's verdict on the host bridge firewall (ebtables), the one hwdom is built on */
static const char *bridge_fw(void *ud)
{
	npud_ctx *x = ud;
	lt *sw = x->io->ubus(x->io, "switchd", "facts");
	const char *r = accel_bridge_fw(sw);
	lt_unref(sw);
	return r;
}
/* The MACs a bridge places itself: its local entries (own and port addresses) and the user's static ones,
 * from an AF_BRIDGE neighbour dump (brforward omits the bridge's own address and the static flag). Entries
 * of the ports' own address lists (NTF_SELF) are not the bridge's. 0 ok. */
static int fdb_fixed(int bi, lt *out)
{
	struct { struct nlmsghdr n; struct ndmsg d; } q;
	memset(&q, 0, sizeof q);
	q.n.nlmsg_len = sizeof q; q.n.nlmsg_type = RTM_GETNEIGH; q.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	q.d.ndm_family = AF_BRIDGE;
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (fd < 0) return -1;
	struct sockaddr_nl k = { .nl_family = AF_NETLINK };
	static char buf[32768];
	int done = sendto(fd, &q, sizeof q, 0, (struct sockaddr *)&k, sizeof k) < 0 ? -1 : 0;
	while (!done) {
		ssize_t n = recv(fd, buf, sizeof buf, 0);
		if (n <= 0) { done = -1; break; }
		for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (size_t)n); h = NLMSG_NEXT(h, n)) {
			if (h->nlmsg_type == NLMSG_DONE) { done = 1; break; }
			if (h->nlmsg_type == NLMSG_ERROR) { done = -1; break; }
			if (h->nlmsg_type != RTM_NEWNEIGH) continue;
			struct ndmsg *nd = NLMSG_DATA(h);
			if ((nd->ndm_flags & NTF_SELF) || !(nd->ndm_state & (NUD_PERMANENT | NUD_NOARP))) continue;
			int len = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof *nd)), master = 0;
			const unsigned char *a = NULL;
			for (struct rtattr *r = (struct rtattr *)((char *)nd + NLMSG_ALIGN(sizeof *nd)); RTA_OK(r, len); r = RTA_NEXT(r, len)) {
				if (r->rta_type == NDA_MASTER) master = *(int *)RTA_DATA(r);
				else if (r->rta_type == NDA_LLADDR && RTA_PAYLOAD(r) == 6) a = RTA_DATA(r);
			}
			if (master == bi && a) lt_push(out, lt_strf("%02x:%02x:%02x:%02x:%02x:%02x", a[0], a[1], a[2], a[3], a[4], a[5]));
		}
	}
	close(fd);
	return done < 0 ? -1 : 0;
}
/* Relay gates: switchd's ebtables verdict, br_netfilter passing PPPoE to iptables, l2port's boot isolation,
 * a bridge that never learns (ageing 0); per member its STP state, isolation, locking and learning; l2port
 * roles; the MACs the bridge places itself (its FDB local and static entries, its VLAN devices' addresses). */
static lt *relay(void *ud, const char *br)
{
	char b[64];
	lt *r = lt_tab(), *ports = lt_tab(), *excl = lt_tab();
	lt_set(r, "ports", ports); lt_set(r, "excl", excl);
	FILE *fp = fopen("/proc/sys/net/bridge/bridge-nf-filter-pppoe-tagged", "r");
	int pppoe_nf = fp && fgets(b, sizeof b, fp) && b[0] == '1';
	if (fp) fclose(fp);
	fp = fopen("/sys/module/npu/parameters/l2port_boot", "r");
	int boot = fp && fgets(b, sizeof b, fp) && b[0] == 'Y';
	if (fp) fclose(fp);
	lt *age = sysnum(br, "bridge/ageing_time");
	const char *fw = bridge_fw(ud);
	if (fw) lt_sets(r, "why", fw);
	else if (pppoe_nf) lt_sets(r, "why", "pppoe-to-iptables");
	else if (boot) lt_sets(r, "why", "boot-isolation");
	else if (!age || lt_n(age) < 100) lt_sets(r, "why", "no-learning");   /* hold_time 0: the bridge floods everything */
	else if (fdb_fixed((int)if_nametoindex(br), excl)) lt_sets(r, "why", "fdb-unreadable");
	lt_setn(r, "age", age ? lt_n(age) / 100 : 0);
	lt_unref(age);
	char p[PATH_MAX];
	snprintf(p, sizeof p, "/sys/class/net/%s", br);
	DIR *d = opendir(p);
	for (struct dirent *e; d && (e = readdir(d));) {
		if (strncmp(e->d_name, "upper_", 6)) continue;
		lt *m = mac(ud, e->d_name + 6);
		if (m) lt_push(excl, m);
	}
	if (d) closedir(d);
	lt *mem = members(ud, br);
	for (size_t i = 1; i <= lt_len(mem); i++) {
		const char *m = lt_s(lt_geti(mem, (double)i));
		lt *pt = lt_tab();
		static const char *const at[] = { "state", "isolated", "locked", "learning" };
		static const int def[] = { -1, 1, 1, 0 };   /* unreadable: no relay on the port */
		for (int k = 0; k < 4; k++) {
			char a[32]; snprintf(a, sizeof a, "brport/%s", at[k]);
			lt *v = k == 2 ? brport_locked(m) : sysnum(m, a);
			lt_setn(pt, at[k], v ? lt_n(v) : def[k]);
			lt_unref(v);
		}
		lt_set(ports, m, pt);
	}
	lt_unref(mem);
	const char *pars[] = { "protected", "hwonly" };
	for (int k = 0; k < 2; k++) {
		char v[4096] = "";
		snprintf(p, sizeof p, "/sys/module/npu/parameters/l2port_%s", pars[k]);
		fp = fopen(p, "r");
		if (fp) { if (!fgets(v, sizeof v, fp)) v[0] = 0; fclose(fp); }
		v[strcspn(v, "\n")] = 0;
		lt_sets(r, pars[k], v);
	}
	return r;
}
static lt *vproto(void *ud, const char *dev) { (void)ud; return nl_vlan_proto(dev); }
const ppt_facts ppt_sysfs = { NULL, master, bond, members, brvlans, mac, tunnel, fdb, ifindex, promisc, relay, bridge_fw, vproto, 0 };
