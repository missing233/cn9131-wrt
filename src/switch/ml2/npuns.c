#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "npuns.h"
#include "npu_netns.h"
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <string.h>
#include <unistd.h>
#if defined(__linux__) && !defined(ML2_IO_TEST)
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

int npuns_fd(void) {
    int ctl = open(NPU_NETNS_PATH, O_RDONLY | O_CLOEXEC);
    if (ctl < 0)
        return -1;
    int fd = ioctl(ctl, NPU_NETNS_GET);
    int e = errno;
    close(ctl);
    if (fd < 0) {
        errno = e;
        return -1;
    }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
}
int npuns_enter(int *saved) {
    int fd = npuns_fd();
    if (fd < 0)
        return -1;
    *saved = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
    if (*saved < 0 || setns(fd, CLONE_NEWNET)) {
        int e = errno;
        if (*saved >= 0)
            close(*saved);
        close(fd);
        errno = e;
        return -1;
    }
    close(fd);
    return 0;
}
void npuns_leave(int saved) {
    if (saved < 0)
        return;
    setns(saved, CLONE_NEWNET);
    close(saved);
}
int npuns_init(void) {
    if (unshare(CLONE_NEWNET))
        return -1;
    int fd = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    int ctl = open(NPU_NETNS_PATH, O_RDONLY | O_CLOEXEC);
    if (ctl < 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    int rc = ioctl(ctl, NPU_NETNS_SET, fd);
    int e = errno;
    close(ctl);
    close(fd);
    errno = e;
    return rc < 0 ? -1 : 0;
}
/* RTM_SETLINK with IFLA_NET_NS_FD: the device keeps its name; ifindex is kept when free there */
int npuns_move(const char *ifname) {
    unsigned idx = if_nametoindex(ifname);
    if (!idx)
        return -1;
    int ns = npuns_fd();
    if (ns < 0)
        return -1;
    int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (s < 0) {
        int e = errno;
        close(ns);
        errno = e;
        return -1;
    }
    struct {
        struct nlmsghdr h;
        struct ifinfomsg i;
        struct rtattr a;
        int fd;
    } req;
    memset(&req, 0, sizeof req);
    req.h.nlmsg_len = sizeof req;
    req.h.nlmsg_type = RTM_SETLINK;
    req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.h.nlmsg_seq = 1;
    req.i.ifi_family = AF_UNSPEC;
    req.i.ifi_index = (int)idx;
    req.a.rta_type = IFLA_NET_NS_FD;
    req.a.rta_len = RTA_LENGTH(sizeof(int));
    req.fd = ns;
    int rc = -1;
    if (send(s, &req, sizeof req, 0) == (ssize_t)sizeof req) {
        char buf[4096];
        ssize_t n = recv(s, buf, sizeof buf, 0);
        if (n >= (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
            struct nlmsghdr *h = (struct nlmsghdr *)buf;
            if (h->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *e = NLMSG_DATA(h);
                if (e->error == 0)
                    rc = 0;
                else
                    errno = -e->error;
            }
        }
    }
    int e = errno;
    close(s);
    close(ns);
    errno = e;
    return rc;
}
#else
int npuns_fd(void) { errno = ENOENT; return -1; }
int npuns_enter(int *saved) { (void)saved; errno = ENOENT; return -1; }
void npuns_leave(int saved) { (void)saved; }
int npuns_init(void) { errno = ENOSYS; return -1; }
int npuns_move(const char *ifname) { (void)ifname; errno = ENOSYS; return -1; }
#endif
