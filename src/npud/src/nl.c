#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nl.h"
#include "npuns.h"
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <linux/if_link.h>
#include <linux/if_tunnel.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/pkt_cls.h>
#include <linux/pkt_sched.h>
#include <linux/tc_act/tc_mirred.h>
#include <linux/neighbour.h>
#include <netinet/in.h>

#define XGS_IFLA_OFFLOAD_DISABLE 68   /* SFOS 22 kernel extension */

static int nl_sock(void)
{
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (fd < 0) return -1;
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
	struct timeval tv = { .tv_sec = 5 };
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) { close(fd); return -1; }
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	int big = 1 << 20;
	setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big, sizeof(big));
	return fd;
}

typedef int (*nl_cb)(struct nlmsghdr *h, void *ud);

/* send one request; call cb for every reply message until DONE/ACK. 0 ok, -errno */
static int nl_talk(void *req, size_t len, nl_cb cb, void *ud)
{
	int fd = nl_sock();
	if (fd < 0) return -errno;
	struct nlmsghdr *rq = req;
	static unsigned seq = 1000;
	rq->nlmsg_seq = ++seq;
	if (send(fd, req, len, 0) < 0) { int e = -errno; close(fd); return e; }
	char *buf = malloc(65536);
	int ret = 0, done = 0;
	while (!done) {
		ssize_t n = recv(fd, buf, 65536, 0);
		if (n < 0) { if (errno == EINTR) continue; ret = -errno; break; }
		if (n == 0) break;
		for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned)n); h = NLMSG_NEXT(h, n)) {
			if (h->nlmsg_seq != rq->nlmsg_seq) continue;
			if (h->nlmsg_type == NLMSG_DONE) { done = 1; break; }
			if (h->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *e = NLMSG_DATA(h);
				ret = e->error; done = 1; break;
			}
			if (cb && cb(h, ud)) { done = 1; break; }
			if (!(h->nlmsg_flags & NLM_F_MULTI)) { done = 1; break; }
		}
	}
	free(buf);
	close(fd);
	return ret;
}

static struct rtattr *attr_find(struct rtattr *a, int len, int type)
{
	for (; RTA_OK(a, len); a = RTA_NEXT(a, len)) if ((a->rta_type & ~NLA_F_NESTED) == type) return a;
	return NULL;
}
static void add_attr(struct nlmsghdr *n, size_t max, int type, const void *data, size_t dlen)
{
	struct rtattr *a = (struct rtattr *)((char *)n + NLMSG_ALIGN(n->nlmsg_len));
	if (NLMSG_ALIGN(n->nlmsg_len) + RTA_SPACE(dlen) > max) return;
	a->rta_type = (unsigned short)type;
	a->rta_len = (unsigned short)RTA_LENGTH(dlen);
	if (dlen) memcpy(RTA_DATA(a), data, dlen);
	n->nlmsg_len = NLMSG_ALIGN(n->nlmsg_len) + RTA_ALIGN(a->rta_len);
}
static const char *ifname(int idx, char *b) { if (!if_indextoname((unsigned)idx, b)) snprintf(b, IF_NAMESIZE, "if%d", idx); return b; }

static int qd_cb(struct nlmsghdr *h, void *ud)
{
	if (h->nlmsg_type != RTM_NEWQDISC) return 0;
	struct tcmsg *t = NLMSG_DATA(h);
	int len = (int)h->nlmsg_len - NLMSG_LENGTH(sizeof(*t));
	struct rtattr *k = attr_find((struct rtattr *)((char *)t + NLMSG_ALIGN(sizeof(*t))), len, TCA_KIND);
	if (!k) return 0;
	char dev[IF_NAMESIZE];
	lt *q = lt_tab();
	lt_sets(q, "kind", RTA_DATA(k));
	lt_sets(q, "dev", ifname(t->tcm_ifindex, dev));
	lt_set(q, "handle", lt_strf("%x:", t->tcm_handle >> 16));
	if (t->tcm_parent == TC_H_ROOT) lt_set(q, "root", LT_TRUE);
	lt_push(ud, q);
	return 0;
}
lt *nl_tc_qdiscs(void)
{
	struct { struct nlmsghdr n; struct tcmsg t; } r = { 0 };
	r.n.nlmsg_len = NLMSG_LENGTH(sizeof(r.t));
	r.n.nlmsg_type = RTM_GETQDISC;
	r.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	r.t.tcm_family = AF_UNSPEC;
	lt *l = lt_tab();
	if (nl_talk(&r, r.n.nlmsg_len, qd_cb, l) < 0) { lt_unref(l); return NULL; }
	return l;
}

/* actions list (nested, one nest per action, index = order) → mirred targets */
static void walk_actions(struct rtattr *acts, lt *out)
{
	int len = (int)RTA_PAYLOAD(acts);
	for (struct rtattr *a = RTA_DATA(acts); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		int al = (int)RTA_PAYLOAD(a);
		struct rtattr *kind = attr_find(RTA_DATA(a), al, TCA_ACT_KIND);
		struct rtattr *opt = attr_find(RTA_DATA(a), al, TCA_ACT_OPTIONS);
		if (!kind || !opt || strcmp(RTA_DATA(kind), "mirred")) continue;
		struct rtattr *p = attr_find(RTA_DATA(opt), (int)RTA_PAYLOAD(opt), TCA_MIRRED_PARMS);
		if (!p || RTA_PAYLOAD(p) < sizeof(struct tc_mirred)) continue;
		struct tc_mirred *m = RTA_DATA(p);
		char dev[IF_NAMESIZE];
		lt *e = lt_tab();
		lt_sets(e, "kind", "mirred");
		lt_sets(e, "to_dev", ifname((int)m->ifindex, dev));
		lt_push(out, e);
	}
}
static int fl_cb(struct nlmsghdr *h, void *ud)
{
	if (h->nlmsg_type != RTM_NEWTFILTER) return 0;
	struct tcmsg *t = NLMSG_DATA(h);
	int len = (int)h->nlmsg_len - NLMSG_LENGTH(sizeof(*t));
	struct rtattr *base = (struct rtattr *)((char *)t + NLMSG_ALIGN(sizeof(*t)));
	struct rtattr *k = attr_find(base, len, TCA_KIND), *o = attr_find(base, len, TCA_OPTIONS);
	if (!k || !o) return 0;
	const char *kind = RTA_DATA(k);
	int act = !strcmp(kind, "u32") ? TCA_U32_ACT : !strcmp(kind, "matchall") ? TCA_MATCHALL_ACT :
		!strcmp(kind, "flower") ? TCA_FLOWER_ACT : !strcmp(kind, "basic") ? TCA_BASIC_ACT : -1;
	if (act < 0) return 0;
	struct rtattr *a = attr_find(RTA_DATA(o), (int)RTA_PAYLOAD(o), act);
	if (a) walk_actions(a, ud);
	return 0;
}
lt *nl_tc_mirred(const char *dev)
{
	struct { struct nlmsghdr n; struct tcmsg t; } r = { 0 };
	r.n.nlmsg_len = NLMSG_LENGTH(sizeof(r.t));
	r.n.nlmsg_type = RTM_GETTFILTER;
	r.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	r.t.tcm_family = AF_UNSPEC;
	r.t.tcm_ifindex = (int)if_nametoindex(dev);
	r.t.tcm_parent = TC_H_MAKE(TC_H_INGRESS, 0);
	if (!r.t.tcm_ifindex) return lt_tab();
	lt *l = lt_tab();
	if (nl_talk(&r, r.n.nlmsg_len, fl_cb, l) < 0) { lt_unref(l); return NULL; }
	return l;
}

struct linkq { int idx; lt *text; int flag; };
static int link_cb(struct nlmsghdr *h, void *ud)
{
	struct linkq *q = ud;
	if (h->nlmsg_type != RTM_NEWLINK) return 0;
	struct ifinfomsg *ifi = NLMSG_DATA(h);
	if (ifi->ifi_index != q->idx) return 0;
	int len = IFLA_PAYLOAD(h);
	struct rtattr *a = IFLA_RTA(ifi);
	struct rtattr *off = attr_find(a, len, XGS_IFLA_OFFLOAD_DISABLE);
	if (off && RTA_PAYLOAD(off) >= 1) q->flag = *(unsigned char *)RTA_DATA(off) ? 1 : 0;
	struct rtattr *li = attr_find(a, len, IFLA_LINKINFO);
	if (!li) return 1;
	struct rtattr *kind = attr_find(RTA_DATA(li), (int)RTA_PAYLOAD(li), IFLA_INFO_KIND);
	struct rtattr *data = attr_find(RTA_DATA(li), (int)RTA_PAYLOAD(li), IFLA_INFO_DATA);
	if (!kind || strcmp(RTA_DATA(kind), "ip6tnl") || !data) return 1;
	int dl = (int)RTA_PAYLOAD(data);
	struct rtattr *proto = attr_find(RTA_DATA(data), dl, IFLA_IPTUN_PROTO);
	struct rtattr *rem = attr_find(RTA_DATA(data), dl, IFLA_IPTUN_REMOTE);
	struct rtattr *loc = attr_find(RTA_DATA(data), dl, IFLA_IPTUN_LOCAL);
	struct rtattr *lnk = attr_find(RTA_DATA(data), dl, IFLA_IPTUN_LINK);
	int p = proto ? *(unsigned char *)RTA_DATA(proto) : 0;
	const char *pn = p == IPPROTO_IPIP ? "ipip6" : p == IPPROTO_IPV6 ? "ip6ip6" : "any";
	char r6[INET6_ADDRSTRLEN] = "::", l6[INET6_ADDRSTRLEN] = "::", dev[IF_NAMESIZE];
	if (rem && RTA_PAYLOAD(rem) >= 16) inet_ntop(AF_INET6, RTA_DATA(rem), r6, sizeof(r6));
	if (loc && RTA_PAYLOAD(loc) >= 16) inet_ntop(AF_INET6, RTA_DATA(loc), l6, sizeof(l6));
	int li_idx = lnk ? *(int *)RTA_DATA(lnk) : 0;
	q->text = li_idx > 0 ? lt_strf("    ip6tnl %s remote %s local %s dev %s\n", pn, r6, !strcmp(l6, "::") ? "any" : l6, ifname(li_idx, dev))
		: lt_strf("    ip6tnl %s remote %s local %s\n", pn, r6, !strcmp(l6, "::") ? "any" : l6);
	return 1;
}
static int link_query(const char *dev, struct linkq *q)
{
	struct { struct nlmsghdr n; struct ifinfomsg i; char buf[64]; } r = { 0 };
	q->idx = (int)if_nametoindex(dev); q->text = NULL; q->flag = -3;
	if (!q->idx) return -ENODEV;
	r.n.nlmsg_len = NLMSG_LENGTH(sizeof(r.i));
	r.n.nlmsg_type = RTM_GETLINK;
	r.n.nlmsg_flags = NLM_F_REQUEST;
	r.i.ifi_family = AF_UNSPEC;
	r.i.ifi_index = q->idx;
	return nl_talk(&r, r.n.nlmsg_len, link_cb, q);
}
lt *nl_link_text(const char *dev) { struct linkq q; if (link_query(dev, &q) < 0) return NULL; return q.text; }
struct vprotoq { int idx; int proto; };
static int vproto_cb(struct nlmsghdr *h, void *ud)
{
	struct vprotoq *q = ud;
	if (h->nlmsg_type != RTM_NEWLINK) return 0;
	struct ifinfomsg *ifi = NLMSG_DATA(h);
	if (ifi->ifi_index != q->idx) return 0;
	struct rtattr *li = attr_find(IFLA_RTA(ifi), IFLA_PAYLOAD(h), IFLA_LINKINFO);
	struct rtattr *kind = li ? attr_find(RTA_DATA(li), (int)RTA_PAYLOAD(li), IFLA_INFO_KIND) : NULL;
	struct rtattr *data = li ? attr_find(RTA_DATA(li), (int)RTA_PAYLOAD(li), IFLA_INFO_DATA) : NULL;
	if (!kind || strcmp(RTA_DATA(kind), "vlan") || !data) return 1;
	struct rtattr *p = attr_find(RTA_DATA(data), (int)RTA_PAYLOAD(data), IFLA_VLAN_PROTOCOL);
	q->proto = p && RTA_PAYLOAD(p) >= 2 ? ntohs(*(unsigned short *)RTA_DATA(p)) : 0x8100;
	return 1;
}
lt *nl_vlan_proto(const char *dev)
{
	struct { struct nlmsghdr n; struct ifinfomsg i; char buf[64]; } r = { 0 };
	struct vprotoq q = { (int)if_nametoindex(dev), 0 };
	if (!q.idx) return NULL;
	r.n.nlmsg_len = NLMSG_LENGTH(sizeof(r.i));
	r.n.nlmsg_type = RTM_GETLINK;
	r.n.nlmsg_flags = NLM_F_REQUEST;
	r.i.ifi_family = AF_UNSPEC;
	r.i.ifi_index = q.idx;
	if (nl_talk(&r, r.n.nlmsg_len, vproto_cb, &q) < 0 || !q.proto) return NULL;
	return lt_strf("%04x", (unsigned)q.proto);
}
int nl_link_kind_parse(struct nlmsghdr *h, int idx, char kind[32], int *link)
{
	if (h->nlmsg_type != RTM_NEWLINK) return 0;
	struct ifinfomsg *ifi = NLMSG_DATA(h);
	if (ifi->ifi_index != idx) return 0;
	struct rtattr *li = attr_find(IFLA_RTA(ifi), IFLA_PAYLOAD(h), IFLA_LINKINFO);
	struct rtattr *k = li ? attr_find(RTA_DATA(li), (int)RTA_PAYLOAD(li), IFLA_INFO_KIND) : NULL;
	struct rtattr *l = attr_find(IFLA_RTA(ifi), IFLA_PAYLOAD(h), IFLA_LINK);
	kind[0] = 0;
	if (k) snprintf(kind, 32, "%.*s", (int)RTA_PAYLOAD(k), (const char *)RTA_DATA(k));
	*link = l && RTA_PAYLOAD(l) >= 4 ? *(int *)RTA_DATA(l) : 0;
	return 1;
}
struct kindq { int idx, seen, link; char kind[32]; };
static int kind_cb(struct nlmsghdr *h, void *ud)
{
	struct kindq *q = ud;
	q->seen = nl_link_kind_parse(h, q->idx, q->kind, &q->link);
	return q->seen;
}
lt *nl_link_kind(const char *dev)
{
	struct { struct nlmsghdr n; struct ifinfomsg i; char buf[64]; } r = { 0 };
	struct kindq q = { (int)if_nametoindex(dev), 0, 0, "" };
	if (!q.idx) return NULL;
	r.n.nlmsg_len = NLMSG_LENGTH(sizeof(r.i));
	r.n.nlmsg_type = RTM_GETLINK;
	r.n.nlmsg_flags = NLM_F_REQUEST;
	r.i.ifi_family = AF_UNSPEC;
	r.i.ifi_index = q.idx;
	if (nl_talk(&r, r.n.nlmsg_len, kind_cb, &q) < 0 || !q.seen) return NULL;
	lt *t = lt_tab();
	char lower[IF_NAMESIZE];
	if (q.kind[0]) lt_sets(t, "kind", q.kind);
	if (q.link && q.link != q.idx && if_indextoname((unsigned)q.link, lower)) lt_sets(t, "link", lower);
	return t;
}
int nl_offload_flag_get(const char *dev) { struct linkq q; if (link_query(dev, &q) < 0) return -1; lt_unref(q.text); return q.flag; }
int nl_offload_flag_set(const char *dev, int v)
{
	struct { struct nlmsghdr n; struct ifinfomsg i; char buf[64]; } r = { 0 };
	int idx = (int)if_nametoindex(dev);
	if (!idx) return -1;
	r.n.nlmsg_len = NLMSG_LENGTH(sizeof(r.i));
	r.n.nlmsg_type = RTM_SETLINK;
	r.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	r.i.ifi_family = AF_UNSPEC;
	r.i.ifi_index = idx;
	unsigned char b = (unsigned char)(v ? 1 : 0);
	add_attr(&r.n, sizeof(r), XGS_IFLA_OFFLOAD_DISABLE, &b, 1);
	if (nl_talk(&r, r.n.nlmsg_len, NULL, NULL) < 0) return -1;
	return nl_offload_flag_get(dev) == (v ? 1 : 0) ? 0 : -4;
}

struct addrq { int idx; lbuf b; };
static int addr_cb(struct nlmsghdr *h, void *ud)
{
	struct addrq *q = ud;
	if (h->nlmsg_type != RTM_NEWADDR) return 0;
	struct ifaddrmsg *ifa = NLMSG_DATA(h);
	if ((int)ifa->ifa_index != q->idx || ifa->ifa_family != AF_INET) return 0;
	int len = IFA_PAYLOAD(h);
	struct rtattr *a = attr_find(IFA_RTA(ifa), len, IFA_LOCAL);
	if (!a) a = attr_find(IFA_RTA(ifa), len, IFA_ADDRESS);
	if (!a) return 0;
	char s[INET_ADDRSTRLEN];
	inet_ntop(AF_INET, RTA_DATA(a), s, sizeof(s));
	lb_addf(&q->b, "    inet %s/%u scope global\n", s, ifa->ifa_prefixlen);
	return 0;
}
lt *nl_addr4_text(const char *dev)
{
	struct { struct nlmsghdr n; struct ifaddrmsg a; } r = { 0 };
	struct addrq q; q.idx = (int)if_nametoindex(dev); lb_init(&q.b);
	if (!q.idx) return NULL;
	r.n.nlmsg_len = NLMSG_LENGTH(sizeof(r.a));
	r.n.nlmsg_type = RTM_GETADDR;
	r.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	r.a.ifa_family = AF_INET;
	if (nl_talk(&r, r.n.nlmsg_len, addr_cb, &q) < 0) { lb_free(&q.b); return NULL; }
	return lb_lt(&q.b);
}

static int addrs_cb(struct nlmsghdr *h, void *ud)
{
	if (h->nlmsg_type != RTM_NEWADDR) return 0;
	struct ifaddrmsg *ifa = NLMSG_DATA(h);
	if (ifa->ifa_family != AF_INET && ifa->ifa_family != AF_INET6) return 0;
	int len = IFA_PAYLOAD(h);
	/* IFA_LOCAL is this end of a point-to-point link (IFA_ADDRESS is then the peer) */
	struct rtattr *a = attr_find(IFA_RTA(ifa), len, IFA_LOCAL);
	if (!a) a = attr_find(IFA_RTA(ifa), len, IFA_ADDRESS);
	if (!a) return 0;
	char s[INET6_ADDRSTRLEN];
	inet_ntop(ifa->ifa_family, RTA_DATA(a), s, sizeof(s));
	lt_push(ud, lt_str(s));
	return 0;
}
lt *nl_addrs(void)
{
	struct { struct nlmsghdr n; struct ifaddrmsg a; } r = { 0 };
	r.n.nlmsg_len = NLMSG_LENGTH(sizeof(r.a));
	r.n.nlmsg_type = RTM_GETADDR;
	r.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	r.a.ifa_family = AF_UNSPEC;
	lt *v = lt_tab();
	if (nl_talk(&r, r.n.nlmsg_len, addrs_cb, v) < 0) { lt_unref(v); return NULL; }
	return v;
}

struct routeq { const char *peer; lt *text; };
static int route_cb(struct nlmsghdr *h, void *ud)
{
	struct routeq *q = ud;
	if (h->nlmsg_type != RTM_NEWROUTE) return 0;
	struct rtmsg *rt = NLMSG_DATA(h);
	int len = RTM_PAYLOAD(h);
	struct rtattr *gw = attr_find(RTM_RTA(rt), len, RTA_GATEWAY), *oif = attr_find(RTM_RTA(rt), len, RTA_OIF);
	struct rtattr *src = attr_find(RTM_RTA(rt), len, RTA_PREFSRC);
	if (!oif) return 1;
	char g[INET6_ADDRSTRLEN] = "", s[INET6_ADDRSTRLEN] = "", dev[IF_NAMESIZE];
	if (gw) inet_ntop(AF_INET6, RTA_DATA(gw), g, sizeof(g));
	if (src) inet_ntop(AF_INET6, RTA_DATA(src), s, sizeof(s));
	lbuf b; lb_init(&b);
	lb_adds(&b, q->peer);
	if (gw) lb_addf(&b, " via %s", g);
	lb_addf(&b, " dev %s", ifname(*(int *)RTA_DATA(oif), dev));
	if (src) lb_addf(&b, " src %s", s);
	lb_adds(&b, " metric 1024\n");
	q->text = lb_lt(&b);
	return 1;
}
lt *nl_route6_text(const char *peer, const char *from)
{
	struct { struct nlmsghdr n; struct rtmsg r; char buf[128]; } r = { 0 };
	struct in6_addr dst, src;
	if (inet_pton(AF_INET6, peer, &dst) != 1) return NULL;
	r.n.nlmsg_len = NLMSG_LENGTH(sizeof(r.r));
	r.n.nlmsg_type = RTM_GETROUTE;
	r.n.nlmsg_flags = NLM_F_REQUEST;
	r.r.rtm_family = AF_INET6;
	r.r.rtm_dst_len = 128;
	add_attr(&r.n, sizeof(r), RTA_DST, &dst, 16);
	if (from && *from && inet_pton(AF_INET6, from, &src) == 1) { r.r.rtm_src_len = 128; add_attr(&r.n, sizeof(r), RTA_SRC, &src, 16); }
	struct routeq q = { peer, NULL };
	if (nl_talk(&r, r.n.nlmsg_len, route_cb, &q) < 0) { lt_unref(q.text); return NULL; }
	return q.text;
}

struct neighq { struct in6_addr a; int idx; const char *addr, *dev; lt *text; };
static const char *nstate(unsigned s)
{
	if (s & NUD_PERMANENT) return "PERMANENT";
	if (s & NUD_NOARP) return "NOARP";
	if (s & NUD_REACHABLE) return "REACHABLE";
	if (s & NUD_STALE) return "STALE";
	if (s & NUD_DELAY) return "DELAY";
	if (s & NUD_PROBE) return "PROBE";
	if (s & NUD_FAILED) return "FAILED";
	if (s & NUD_INCOMPLETE) return "INCOMPLETE";
	return "NONE";
}
static int neigh_cb(struct nlmsghdr *h, void *ud)
{
	struct neighq *q = ud;
	if (h->nlmsg_type != RTM_NEWNEIGH) return 0;
	struct ndmsg *nd = NLMSG_DATA(h);
	if (nd->ndm_ifindex != q->idx || nd->ndm_family != AF_INET6) return 0;
	int len = (int)h->nlmsg_len - NLMSG_LENGTH(sizeof(*nd));
	struct rtattr *base = (struct rtattr *)((char *)nd + NLMSG_ALIGN(sizeof(*nd)));
	struct rtattr *dst = attr_find(base, len, NDA_DST), *ll = attr_find(base, len, NDA_LLADDR);
	if (!dst || RTA_PAYLOAD(dst) < 16 || memcmp(RTA_DATA(dst), &q->a, 16)) return 0;
	lbuf b; lb_init(&b);
	lb_addf(&b, "%s dev %s", q->addr, q->dev);
	if (ll && RTA_PAYLOAD(ll) == 6) { unsigned char *m = RTA_DATA(ll); lb_addf(&b, " lladdr %02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]); }
	if (nd->ndm_flags & NTF_ROUTER) lb_adds(&b, " router");
	lb_addf(&b, " %s\n", nstate(nd->ndm_state));
	lt_unref(q->text);
	q->text = lb_lt(&b);
	return 0;
}
lt *nl_neigh6_text(const char *addr, const char *dev)
{
	struct { struct nlmsghdr n; struct ndmsg nd; } r = { 0 };
	struct neighq q = { .addr = addr, .dev = dev };
	if (inet_pton(AF_INET6, addr, &q.a) != 1 || !(q.idx = (int)if_nametoindex(dev))) return NULL;
	r.n.nlmsg_len = NLMSG_LENGTH(sizeof(r.nd));
	r.n.nlmsg_type = RTM_GETNEIGH;
	r.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	r.nd.ndm_family = AF_INET6;
	if (nl_talk(&r, r.n.nlmsg_len, neigh_cb, &q) < 0) { lt_unref(q.text); return NULL; }
	return q.text ? q.text : lt_str("");
}

/* Link events of the private NPU namespace (mvmgmt0); -1 with ENOENT when there is no such
 * namespace. */
int nl_events_open_ns(void)
{
	int saved, fd;
	if (npuns_enter(&saved)) return -1;
	fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
	if (fd >= 0) {
		struct sockaddr_nl sa = { .nl_family = AF_NETLINK, .nl_groups = RTMGRP_LINK };
		if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) { close(fd); fd = -1; }
	}
	int e = errno;
	npuns_leave(saved);
	errno = e;
	return fd;
}

int nl_events_open(void)
{
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
	if (fd < 0) return -1;
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK,
		.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE | RTMGRP_NEIGH | RTMGRP_TC };
	int big = 1 << 21;
	setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big, sizeof(big));
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) { close(fd); return -1; }
	/* bridge VLAN entries set through RTM_NEWVLAN are announced there only (the legs of a bridge underlay) */
	int g = RTNLGRP_BRVLAN;
	setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &g, sizeof(g));
	return fd;
}

int nl_events_read(int fd, const char *dev, int *running)
{
	char buf[16384];
	int mask = 0;
	for (;;) {
		ssize_t len = recv(fd, buf, sizeof(buf), 0);
		/* On overrun a RUNNING rise of the device may be lost; recovery then waits for the
		 * session backoff or the next link message. */
		if (len < 0) { if (errno == ENOBUFS) mask |= NLE_LINK | NLE_ADDR | NLE_ROUTE | NLE_NEIGH | NLE_TC; break; }
		if (len == 0) break;
		for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned)len); h = NLMSG_NEXT(h, len)) {
			switch (h->nlmsg_type) {
			case RTM_NEWLINK: case RTM_DELLINK: {
				mask |= NLE_LINK;
				struct ifinfomsg *ifi = NLMSG_DATA(h);
				struct rtattr *a = attr_find(IFLA_RTA(ifi), (int)IFLA_PAYLOAD(h), IFLA_IFNAME);
				if (a && *dev && RTA_PAYLOAD(a) == strlen(dev) + 1 && !strcmp(RTA_DATA(a), dev))
					*running = h->nlmsg_type == RTM_NEWLINK && (ifi->ifi_flags & IFF_RUNNING);
				struct rtattr *ev = attr_find(IFLA_RTA(ifi), (int)IFLA_PAYLOAD(h), IFLA_EVENT);
				if (ev && RTA_PAYLOAD(ev) >= sizeof(uint32_t) && *(uint32_t *)RTA_DATA(ev) == IFLA_EVENT_BONDING_FAILOVER)
					mask |= NLE_FAILOVER;
				break;
			}
			case RTM_NEWVLAN: case RTM_DELVLAN: mask |= NLE_LINK; break;
			case RTM_NEWADDR: case RTM_DELADDR: mask |= NLE_ADDR; break;
			case RTM_NEWROUTE: case RTM_DELROUTE: mask |= NLE_ROUTE; break;
			case RTM_NEWNEIGH: case RTM_DELNEIGH: mask |= NLE_NEIGH; break;
			case RTM_NEWQDISC: case RTM_DELQDISC: case RTM_NEWTFILTER: case RTM_DELTFILTER: mask |= NLE_TC; break;
			}
		}
	}
	return mask;
}
