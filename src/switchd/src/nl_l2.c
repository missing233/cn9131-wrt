/* In-process replacements for the ip/bridge commands l2-control issues through the "sh" seam: the
 * simple ones run over rtnetlink/ioctl; the rest run as subprocesses. */
#include "nl_l2.h"
#include "brvlan.h"
#include "common.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <syslog.h>
#include <fcntl.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/neighbour.h>
#include <linux/if_addr.h>

#define MAXTOK 12
static int split(const char *cmd, char **t)
{
	int n = 0;
	const char *p = cmd;
	while (*p) {
		while (*p == ' ') p++;
		if (!*p) break;
		const char *e = p;
		while (*e && *e != ' ') e++;
		if (n == MAXTOK) return MAXTOK + 1;
		t[n++] = ar_strndup(p, (size_t)(e - p));
		p = e;
	}
	return n;
}
static int is_tool(const char *t, const char *name)
{
	const char *b = strrchr(t, '/');
	return !strcmp(b ? b + 1 : t, name);
}
static int devname_ok(const char *s)
{
	size_t n = strlen(s);
	if (!n || n >= IF_NAMESIZE) return 0;
	for (size_t i = 0; i < n; i++) {
		char c = s[i];
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '@')) return 0;
	}
	return 1;
}

static int set_flags(const char *dev, unsigned on, unsigned off, char **out)
{
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0) { *out = ar_printf("socket: %s", strerror(errno)); return 1; }
	struct ifreq r;
	memset(&r, 0, sizeof r);
	snprintf(r.ifr_name, sizeof r.ifr_name, "%s", dev);
	int rc = ioctl(fd, SIOCGIFFLAGS, &r);
	if (rc == 0) { r.ifr_flags = (short)((r.ifr_flags | on) & ~off); rc = ioctl(fd, SIOCSIFFLAGS, &r); }
	int e = errno;
	close(fd);
	if (rc) { *out = e == ENODEV ? ar_printf("Cannot find device \"%s\"", dev) : ar_printf("%s: %s", dev, strerror(e)); return 1; }
	*out = ar_strdup("");
	return 0;
}

/* one request; dump replies go to cb. 0 = ok, else -errno */
typedef void (*nl_cb)(struct nlmsghdr *h, void *ud);
static int nl_talk(struct nlmsghdr *req, nl_cb cb, void *ud)
{
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (fd < 0) return -errno;
	struct timeval tv = { .tv_sec = 5 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	req->nlmsg_seq = 1;
	if (send(fd, req, req->nlmsg_len, 0) < 0) { int e = errno; close(fd); return -e; }
	char buf[32768];
	int err = 0, done = 0;
	while (!done) {
		ssize_t n = recv(fd, buf, sizeof buf, 0);
		if (n < 0) { if (errno == EINTR) continue; err = -errno; break; }
		if (n == 0) break;
		for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned)n); h = NLMSG_NEXT(h, n)) {
			if (h->nlmsg_type == NLMSG_DONE) { done = 1; break; }
			if (h->nlmsg_type == NLMSG_ERROR) { err = ((struct nlmsgerr *)NLMSG_DATA(h))->error; done = 1; break; }
			if (cb) cb(h, ud);
		}
	}
	close(fd);
	return err;
}

struct addrs { int ifindex; const char *dev; sbuf text; int count; struct nlmsghdr *del[64]; int ndel; };
static void addr_cb(struct nlmsghdr *h, void *ud)
{
	struct addrs *a = ud;
	if (h->nlmsg_type != RTM_NEWADDR) return;
	struct ifaddrmsg *ifa = NLMSG_DATA(h);
	if (ifa->ifa_family != AF_INET || (int)ifa->ifa_index != a->ifindex) return;
	int len = (int)h->nlmsg_len - NLMSG_LENGTH(sizeof *ifa);
	char ip[INET_ADDRSTRLEN] = "?";
	for (struct rtattr *r = IFA_RTA(ifa); RTA_OK(r, len); r = RTA_NEXT(r, len))
		if (r->rta_type == IFA_LOCAL || (r->rta_type == IFA_ADDRESS && !strcmp(ip, "?"))) inet_ntop(AF_INET, RTA_DATA(r), ip, sizeof ip);
	a->count++;
	/* same shape as ip -o: the caller counts "inet " */
	sb_puts(&a->text, ar_printf("%d: %s    inet %s/%u\n", a->ifindex, a->dev, ip, ifa->ifa_prefixlen));
	if (a->ndel < 64) {
		struct nlmsghdr *c = ar_alloc(h->nlmsg_len);
		memcpy(c, h, h->nlmsg_len);
		a->del[a->ndel++] = c;
	}
}
static int addr4(const char *dev, int flush, char **out)
{
	struct addrs a = { .ifindex = (int)if_nametoindex(dev), .dev = dev };
	if (!a.ifindex) { *out = ar_printf("Device \"%s\" does not exist.", dev); return 1; }
	struct { struct nlmsghdr h; struct ifaddrmsg m; } req = { { NLMSG_LENGTH(sizeof(struct ifaddrmsg)), RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, 0, 0 }, { .ifa_family = AF_INET } };
	int e = nl_talk(&req.h, addr_cb, &a);
	if (e) { *out = ar_printf("addr dump: %s", strerror(-e)); return 1; }
	if (!flush) { *out = a.text.p ? a.text.p : ar_strdup(""); return 0; }
	for (int i = 0; i < a.ndel; i++) {
		struct nlmsghdr *h = a.del[i];
		h->nlmsg_type = RTM_DELADDR;
		h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
		e = nl_talk(h, NULL, NULL);
		if (e && e != -EADDRNOTAVAIL) { *out = ar_printf("addr del: %s", strerror(-e)); return 1; }
	}
	*out = ar_strdup("");
	return 0;
}

static int fdb_del(const char *mac, const char *dev)
{
	unsigned char ll[6];
	if (sscanf(mac, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx", &ll[0], &ll[1], &ll[2], &ll[3], &ll[4], &ll[5]) != 6) return 1;
	int idx = (int)if_nametoindex(dev);
	if (!idx) return 1;
	struct { struct nlmsghdr h; struct ndmsg n; char attr[32]; } req;
	memset(&req, 0, sizeof req);
	req.h.nlmsg_type = RTM_DELNEIGH;
	req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	req.n.ndm_family = AF_BRIDGE;
	req.n.ndm_ifindex = idx;
	req.n.ndm_flags = NTF_MASTER;
	struct rtattr *r = (struct rtattr *)req.attr;
	r->rta_type = NDA_LLADDR;
	r->rta_len = RTA_LENGTH(6);
	memcpy(RTA_DATA(r), ll, 6);
	req.h.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg)) + RTA_ALIGN(r->rta_len);
	return nl_talk(&req.h, NULL, NULL) ? 1 : 0;
}

/* the kernel bridge VLAN table, as iproute2 "bridge vlan show" reads it */
static void keep_msg(struct nlmsghdr *h, void *ud) { sb_add(ud, (const char *)h, NLMSG_ALIGN(h->nlmsg_len)); }
sv *l2nl_brvlans(void)
{
	struct { struct nlmsghdr h; struct ifinfomsg m; struct rtattr a; uint32_t mask; } req;
	memset(&req, 0, sizeof req);
	req.h.nlmsg_len = sizeof req;
	req.h.nlmsg_type = RTM_GETLINK;
	req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	req.m.ifi_family = AF_BRIDGE;
	req.a.rta_type = IFLA_EXT_MASK;
	req.a.rta_len = RTA_LENGTH(sizeof req.mask);
	req.mask = RTEXT_FILTER_BRVLAN_COMPRESSED;
	sbuf b = { 0 };
	int e = nl_talk(&req.h, keep_msg, &b);
	if (e) { syslog(LOG_WARNING, "bridge VLAN dump: %s", strerror(-e)); return NULL; }
	const char *err;
	sv *t = brvlan_parse((const unsigned char *)b.p, b.n, &err);
	if (!t) syslog(LOG_WARNING, "bridge VLAN dump: %s", err);
	return t;
}

static void local4_cb(struct nlmsghdr *h, void *ud)
{
	if (h->nlmsg_type != RTM_NEWROUTE) return;
	struct rtmsg *rt = NLMSG_DATA(h);
	if (rt->rtm_family != AF_INET || rt->rtm_type != RTN_LOCAL) return;
	int len = (int)h->nlmsg_len - NLMSG_LENGTH(sizeof *rt);
	char ip[INET_ADDRSTRLEN] = "0.0.0.0";
	for (struct rtattr *r = RTM_RTA(rt); RTA_OK(r, len); r = RTA_NEXT(r, len))
		if (r->rta_type == RTA_DST) inet_ntop(AF_INET, RTA_DATA(r), ip, sizeof ip);
	sv_set(ud, ar_printf("%s/%u", ip, rt->rtm_dst_len), sv_bool(1));
}
sv *l2nl_local4(void)
{
	struct { struct nlmsghdr h; struct rtmsg m; } req;
	memset(&req, 0, sizeof req);
	req.h.nlmsg_len = sizeof req;
	req.h.nlmsg_type = RTM_GETROUTE;
	req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	req.m.rtm_family = AF_INET;
	sv *set = sv_obj(), *out = sv_arr();
	int e = nl_talk(&req.h, local4_cb, set);
	if (e) { syslog(LOG_WARNING, "local route dump: %s", strerror(-e)); return NULL; }
	int n; const char **k = sv_sorted_keys(set, &n);
	for (int i = 0; i < n; i++) sv_push(out, sv_str(k[i]));
	return out;
}

static int write_proc(const char *path, const char *v, char **out)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0) { *out = ar_printf("%s: %s", path, strerror(errno)); return 1; }
	char *line = ar_printf("%s\n", v);
	ssize_t w = write(fd, line, strlen(line));
	int e = errno;
	close(fd);
	if (w != (ssize_t)strlen(line)) { *out = ar_printf("%s: %s", path, strerror(e)); return 1; }
	*out = ar_strdup("");
	return 0;
}

int l2nl_exec(const char *cmd, char **out)
{
	char *t[MAXTOK];
	int n = split(cmd, t);
	if (n < 2 || n > MAXTOK) return -2;
	/* echo N > /proc/sys/net/ipv6/conf/<dev>/disable_ipv6 */
	if (n == 4 && !strcmp(t[0], "echo") && (!strcmp(t[1], "0") || !strcmp(t[1], "1")) && !strcmp(t[2], ">")) {
		static const char *P = "/proc/sys/net/ipv6/conf/", *S = "/disable_ipv6";
		size_t lp = strlen(P), ls = strlen(S), l = strlen(t[3]);
		if (l <= lp + ls || strncmp(t[3], P, lp) || strcmp(t[3] + l - ls, S)) return -2;
		if (!devname_ok(ar_strndup(t[3] + lp, l - lp - ls))) return -2;
		return write_proc(t[3], t[1], out);
	}
	if (is_tool(t[0], "ip")) {
		if (n == 5 && !strcmp(t[1], "link") && !strcmp(t[2], "set") && devname_ok(t[3])) {
			if (!strcmp(t[4], "up")) return set_flags(t[3], IFF_UP, 0, out);
			if (!strcmp(t[4], "down")) return set_flags(t[3], 0, IFF_UP, out);
		}
		if (n == 6 && !strcmp(t[1], "link") && !strcmp(t[2], "set") && devname_ok(t[3]) && !strcmp(t[4], "arp")) {
			if (!strcmp(t[5], "on")) return set_flags(t[3], 0, IFF_NOARP, out);
			if (!strcmp(t[5], "off")) return set_flags(t[3], IFF_NOARP, 0, out);
		}
		if (n == 6 && !strcmp(t[1], "-4") && !strcmp(t[2], "addr") && !strcmp(t[3], "flush") && !strcmp(t[4], "dev") && devname_ok(t[5]))
			return addr4(t[5], 1, out);
		if (n == 7 && !strcmp(t[1], "-4") && !strcmp(t[2], "-o") && !strcmp(t[3], "addr") && !strcmp(t[4], "show") && !strcmp(t[5], "dev") && devname_ok(t[6]))
			return addr4(t[6], 0, out);
		return -2;
	}
	/* bridge fdb del <mac> dev <dev> master 2>/dev/null || true */
	if (is_tool(t[0], "bridge") && n == 10 && !strcmp(t[1], "fdb") && !strcmp(t[2], "del") && !strcmp(t[4], "dev") && devname_ok(t[5]) &&
	    !strcmp(t[6], "master") && !strcmp(t[7], "2>/dev/null") && !strcmp(t[8], "||") && !strcmp(t[9], "true")) {
		fdb_del(t[3], t[5]);
		*out = ar_strdup("");
		return 0;
	}
	return -2;
}
