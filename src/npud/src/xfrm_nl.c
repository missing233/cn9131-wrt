/* NETLINK_XFRM: policy change events, the policy dump steer.c plans from, and a soft expire for SAs
 * on the NPU when the acceleration switch closes. */
#include "daemon.h"
#include "nl.h"
#include "xfrm_abi.h"
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

int xfrm_events_open(void)
{
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_XFRM);
	if (fd < 0) return -1;
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK, .nl_groups = 1u << (XFRMNLGRP_POLICY - 1) };
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) { close(fd); return -1; }
	return fd;
}

int xfrm_events_read(int fd)
{
	char buf[16384];
	int seen = 0;
	for (;;) {
		ssize_t len = recv(fd, buf, sizeof(buf), 0);
		/* An overrun may hide a policy change; the dump that follows sees the whole table anyway. */
		if (len < 0) { if (errno == ENOBUFS) seen = 1; break; }
		if (len == 0) break;
		for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned)len); h = NLMSG_NEXT(h, len))
			switch (h->nlmsg_type) {
			case XFRM_MSG_NEWPOLICY: case XFRM_MSG_DELPOLICY: case XFRM_MSG_UPDPOLICY: case XFRM_MSG_POLEXPIRE: case XFRM_MSG_FLUSHPOLICY:
				seen = 1;
			}
	}
	return seen;
}

lt *xfrm_policy_dump(void)
{
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_XFRM);
	if (fd < 0) return NULL;
	struct { struct nlmsghdr h; } req = { { .nlmsg_len = NLMSG_LENGTH(0), .nlmsg_type = XFRM_MSG_GETPOLICY, .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = 1 } };
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
	struct timeval tv = { .tv_sec = 2 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	if (sendto(fd, &req, req.h.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) { close(fd); return NULL; }
	lt *out = lt_tab();
	char buf[65536];
	int done = 0, ok = 1;
	while (!done) {
		ssize_t len = recv(fd, buf, sizeof(buf), 0);
		if (len <= 0) { ok = 0; break; }
		for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned)len); h = NLMSG_NEXT(h, len)) {
			if (h->nlmsg_type == NLMSG_DONE) { done = 1; break; }
			if (h->nlmsg_type == NLMSG_ERROR) { ok = 0; done = 1; break; }
			xfrm_parse_policies(h, h->nlmsg_len, out);
		}
	}
	close(fd);
	if (!ok) { lt_unref(out); return NULL; }
	return out;
}

/* Soft expire (XFRM_MSG_EXPIRE, hard=0) for every state with XFRMA_OFFLOAD_DEV. The kernel only
 * notifies; charon rekeys the CHILD_SA instead of tearing it down (a deleted SA is never
 * re-established). Returns the number acknowledged, -1 when the dump failed. */
int xfrm_expire_offloaded(void)
{
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_XFRM);
	if (fd < 0) return -1;
	struct { struct nlmsghdr h; } req = { { .nlmsg_len = NLMSG_LENGTH(0), .nlmsg_type = XFRM_MSG_GETSA, .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = 2 } };
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
	struct timeval tv = { .tv_sec = 2 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	if (sendto(fd, &req, req.h.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) { close(fd); return -1; }
	/* collect first: the expires are sent after the dump */
	static struct xfrm_usersa_info infos[256];
	int n = 0, done = 0, ok = 1;
	static char buf[65536];
	while (!done) {
		ssize_t len = recv(fd, buf, sizeof(buf), 0);
		if (len <= 0) { ok = 0; break; }
		for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned)len); h = NLMSG_NEXT(h, len)) {
			if (h->nlmsg_type == NLMSG_DONE) { done = 1; break; }
			if (h->nlmsg_type == NLMSG_ERROR) { ok = 0; done = 1; break; }
			if (h->nlmsg_type != XFRM_MSG_NEWSA) continue;
			struct xfrm_usersa_info *si = NLMSG_DATA(h);
			int alen = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof(*si)));
			int offloaded = 0;
			for (struct rtattr *a = (struct rtattr *)((char *)si + NLMSG_ALIGN(sizeof(*si))); RTA_OK(a, alen); a = RTA_NEXT(a, alen))
				if (a->rta_type == XFRMA_OFFLOAD_DEV) offloaded = 1;
			if (offloaded && n < (int)(sizeof(infos) / sizeof(infos[0]))) infos[n++] = *si;
		}
	}
	int expired = 0;
	for (int i = 0; ok && i < n; i++) {
		struct { struct nlmsghdr h; struct xfrm_user_expire ue; } ex;
		memset(&ex, 0, sizeof(ex));
		ex.h.nlmsg_len = NLMSG_LENGTH(sizeof(struct xfrm_user_expire));
		ex.h.nlmsg_type = XFRM_MSG_EXPIRE;
		ex.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
		ex.h.nlmsg_seq = 3 + i;
		ex.ue.state = infos[i];
		ex.ue.hard = 0;
		if (sendto(fd, &ex, ex.h.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) continue;
		ssize_t len = recv(fd, buf, sizeof(buf), 0);
		if (len >= (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
			struct nlmsghdr *h = (struct nlmsghdr *)buf;
			if (h->nlmsg_type == NLMSG_ERROR && ((struct nlmsgerr *)NLMSG_DATA(h))->error == 0) expired++;
		}
	}
	close(fd);
	return ok ? expired : -1;
}
