#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ml2io.h"
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <linux/if_packet.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

long long ml2_millis(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}
int ml2_mac(const char *s, uint8_t m[6]) {
    if (strlen(s) != 17)
        return -1;
    for (int i = 0; i < 6; i++) {
        unsigned v = 0;
        for (int j = 0; j < 2; j++) {
            char c = s[i * 3 + j];
            int h = c >= '0' && c <= '9'   ? c - '0'
                    : c >= 'a' && c <= 'f' ? c - 'a' + 10
                    : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                           : -1;
            if (h < 0)
                return -1;
            v = v * 16 + (unsigned)h;
        }
        if (i < 5 && s[i * 3 + 2] != ':')
            return -1;
        m[i] = (uint8_t)v;
    }
    return (m[0] & 1) || !memcmp(m, "\0\0\0\0\0\0", 6) ? -1 : 0;
}
static int private_file(int fd) {
    struct stat s;
    return fstat(fd, &s) || !S_ISREG(s.st_mode) || s.st_uid != geteuid() || (s.st_mode & 077) ? -1
                                                                                              : 0;
}
int ml2_key_read(const char *path, ml2_keys *k) {
    uint8_t b[37];
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    int good = !private_file(fd) && read(fd, b, sizeof b) == 36 && ml2_get32(b);
    close(fd);
    if (good)
        ml2_derive(k, ml2_get32(b), b + 4);
    ml2_wipe(b, sizeof b);
    return good ? 0 : -1;
}
int ml2_state_open(const char *path) {
    int fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    if (private_file(fd) || flock(fd, LOCK_EX | LOCK_NB)) {
        close(fd);
        return -1;
    }
    return fd;
}
/* Only provisioning creates replay records: npucmd bootstrap on x86, the agent on the NPU.
 * A missing, empty, torn or foreign record disables the channel; restarting the counter
 * would reuse sequence numbers the peer has already consumed. */
int ml2_state_read(int fd, uint32_t session, uint64_t *seq) {
    uint8_t b[49], h[32];
    if (pread(fd, b, sizeof b, 0) != 48 || ml2_get32(b) != session || memcmp(b + 4, "M2SQ", 4))
        return -1;
    ml2_sha256(b, 16, h);
    if (!ml2_ct_equal(h, b + 16, 32))
        return -1;
    *seq = ml2_get64(b + 8);
    return 0;
}
void ml2_state_encode(uint8_t b[48], uint32_t session, uint64_t seq) {
    ml2_put32(b, session);
    memcpy(b + 4, "M2SQ", 4);
    ml2_put64(b + 8, seq);
    ml2_sha256(b, 16, b + 16);
}
int ml2_state_write(int fd, uint32_t session, uint64_t seq) {
    uint8_t b[48];
    ml2_state_encode(b, session, seq);
    return pwrite(fd, b, sizeof b, 0) == sizeof b && !fsync(fd) ? 0 : -1;
}
/* Clients rewrite the record in place while they hold it exclusively, which lasts until
 * their first send; the shared lock keeps this reader off a half-written record. */
int ml2_state_valid(const char *path, uint32_t session) {
    uint64_t seq;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return 0;
    int ok = !private_file(fd) && !flock(fd, LOCK_SH) && !ml2_state_read(fd, session, &seq);
    close(fd);
    return ok;
}
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include "npuns.h"
/* RTM_GETLINK by index: 1 when the device has a master (bridge/bond), 0 when not, -1 on error.
 * sysfs is not used: after setns the mount still shows the namespace it was mounted in. */
static int link_has_master(int ifindex) {
    int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (s < 0)
        return -1;
    struct {
        struct nlmsghdr h;
        struct ifinfomsg i;
    } req = { { .nlmsg_len = sizeof req, .nlmsg_type = RTM_GETLINK, .nlmsg_flags = NLM_F_REQUEST, .nlmsg_seq = 1 },
              { .ifi_family = AF_UNSPEC, .ifi_index = ifindex } };
    int rc = -1;
    if (send(s, &req, sizeof req, 0) == (ssize_t)sizeof req) {
        static char buf[1 << 16];
        ssize_t n = recv(s, buf, sizeof buf, 0);
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; n > 0 && NLMSG_OK(h, (unsigned)n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type != RTM_NEWLINK)
                break;
            struct ifinfomsg *ifi = NLMSG_DATA(h);
            int len = (int)IFLA_PAYLOAD(h);
            rc = 0;
            for (struct rtattr *a = IFLA_RTA(ifi); RTA_OK(a, len); a = RTA_NEXT(a, len))
                if (a->rta_type == IFLA_MASTER)
                    rc = 1;
            break;
        }
    }
    int e = errno;
    close(s);
    errno = e;
    return rc;
}
/* The management interface lives in the private NPU namespace once sysinit has moved it
 * (npu.ko /proc/npu/netns); the socket is created there and stays bound to it. Without that
 * namespace (older image, rescue mode) the device is looked up in the current namespace. */
int ml2_open(ml2_link *l, const char *name, const uint8_t peer[6]) {
    struct ifreq req = {0};
    struct sockaddr_ll addr = {0};
    int saved = -1, entered, fd = -1, e;
    memset(l, 0, sizeof *l);
    l->fd = -1;
    /* Never accept a data-plane interface, including a similarly named alias. */
    if (strcmp(name, "mvmgmt0") && strcmp(name, "mv_pcinet_trgt")) {
        errno = EPERM;
        return -1;
    }
    entered = npuns_enter(&saved) == 0;
    if (!entered && errno != ENOENT)
        return -1;
    fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ML2_ETHERTYPE));
    if (fd < 0)
        goto fail;
    strncpy(req.ifr_name, name, sizeof req.ifr_name - 1);
    if (ioctl(fd, SIOCGIFINDEX, &req))
        goto fail;
    l->ifindex = req.ifr_ifindex;
    switch (link_has_master(l->ifindex)) {
    case 1: errno = EBUSY; goto fail;
    case 0: break;
    default: goto fail;
    }
    if (ioctl(fd, SIOCGIFHWADDR, &req))
        goto fail;
    memcpy(l->local, req.ifr_hwaddr.sa_data, 6);
    memcpy(l->peer, peer, 6);
    addr.sll_family = AF_PACKET;
    addr.sll_protocol = htons(ML2_ETHERTYPE);
    addr.sll_ifindex = l->ifindex;
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr))
        goto fail;
    if (entered)
        npuns_leave(saved);
    l->fd = fd;
    return 0;
fail:
    e = errno;
    if (fd >= 0)
        close(fd);
    if (entered)
        npuns_leave(saved);
    errno = e;
    return -1;
}
/* hardware address of the management interface, read inside its namespace */
int ml2_local_mac(const char *name, uint8_t mac[6]) {
    struct ifreq req = {0};
    int saved = -1, entered, fd, e, rc = -1;
    entered = npuns_enter(&saved) == 0;
    if (!entered && errno != ENOENT)
        return -1;
    fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd >= 0) {
        strncpy(req.ifr_name, name, sizeof req.ifr_name - 1);
        if (!ioctl(fd, SIOCGIFHWADDR, &req)) {
            memcpy(mac, req.ifr_hwaddr.sa_data, 6);
            rc = 0;
        }
        e = errno;
        close(fd);
        errno = e;
    }
    e = errno;
    if (entered)
        npuns_leave(saved);
    errno = e;
    return rc;
}
int ml2_send(ml2_link *l, const uint8_t b[ML2_SIZE]) {
    uint8_t frame[14 + ML2_SIZE];
    struct sockaddr_ll a = {0};
    memcpy(frame, l->peer, 6);
    memcpy(frame + 6, l->local, 6);
    ml2_put16(frame + 12, ML2_ETHERTYPE);
    memcpy(frame + 14, b, ML2_SIZE);
    a.sll_family = AF_PACKET;
    a.sll_ifindex = l->ifindex;
    a.sll_halen = 6;
    memcpy(a.sll_addr, l->peer, 6);
    return sendto(l->fd, frame, sizeof frame, MSG_NOSIGNAL, (struct sockaddr *)&a, sizeof a) ==
                   sizeof frame
               ? 0
               : -1;
}
int ml2_receive(ml2_link *l, uint8_t b[ML2_SIZE], int timeout) {
    long long deadline = ml2_millis() + timeout;
    for (;;) {
        int left = (int)(deadline - ml2_millis());
        if (left < 0)
            return -ETIMEDOUT;
        struct pollfd p = {l->fd, POLLIN, 0};
        int r = poll(&p, 1, left);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return r ? -errno : -ETIMEDOUT;
        uint8_t frame[14 + ML2_SIZE + 1];
        struct sockaddr_ll a;
        socklen_t len = sizeof a;
        ssize_t n = recvfrom(l->fd, frame, sizeof frame, MSG_DONTWAIT, (struct sockaddr *)&a, &len);
        if (n != 14 + ML2_SIZE || a.sll_ifindex != l->ifindex || a.sll_pkttype == PACKET_OUTGOING ||
            memcmp(frame, l->local, 6) || memcmp(frame + 6, l->peer, 6) ||
            ml2_get16(frame + 12) != ML2_ETHERTYPE)
            continue;
        memcpy(b, frame + 14, ML2_SIZE);
        return 0;
    }
}
/* A bound AF_PACKET socket keeps ENETDOWN from the last NETDEV_DOWN until one send or
 * receive consumes it, so after mvmgmt0 flaps the first send fails although the link is
 * up again. Same frame, same seq: the peer answers a repeat from its reply cache. */
static int send_frame(ml2_link *l, const uint8_t b[ML2_SIZE]) {
    int r = ml2_send(l, b);
    if (r && errno == ENETDOWN)
        r = ml2_send(l, b);
    return r ? -errno : 0;
}
int ml2_call(ml2_link *l, const ml2_keys *k, int state, ml2_msg *req, ml2_msg *rsp, int timeout) {
    uint64_t seq;
    uint8_t out[ML2_SIZE], in[ML2_SIZE];
    if (timeout < 1 || timeout > 2000 || ml2_state_read(state, k->session, &seq) ||
        seq == UINT64_MAX)
        return -EINVAL;
    req->seq = seq + 1;
    req->session = k->session;
    req->type = ML2_REQ;
    req->status = 0;
    int r = ml2_validate(req);
    if (r)
        return r;
    if (ml2_state_write(state, k->session, req->seq))
        return -EIO;
    ml2_encode(out, req, k);
    long long end = ml2_millis() + timeout;
    r = send_frame(l, out);
    /* Only allocation and the first send need ordering across clients. */
    flock(state, LOCK_UN);
    if (r)
        return r;
    for (;;) {
        long long retry = ml2_millis() + 30;
        if (retry > end) retry = end;
        /* Other clients' replies must not trigger immediate retransmissions. */
        while (ml2_millis() < retry) {
            r = ml2_receive(l, in, (int)(retry - ml2_millis()));
            if (r) break;
            if (!ml2_decode(rsp, in, sizeof in, k, ML2_RSP) && rsp->seq == req->seq &&
                rsp->op == req->op)
                return rsp->status;
        }
        if (ml2_millis() >= end)
            return -ETIMEDOUT;
        if ((r = send_frame(l, out)))
            return r;
    }
}
