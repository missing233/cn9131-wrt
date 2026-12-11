#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "agent.h"
#include "ml2io.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
static int io(int fd, void *buf, size_t n, int writing, long long end) {
    size_t off = 0;
    while (off < n) {
        int left = (int)(end - ml2_millis());
        if (left <= 0)
            return -ETIMEDOUT;
        struct pollfd p = {fd, writing ? POLLOUT : POLLIN, 0};
        int r = poll(&p, 1, left);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return r ? -errno : -ETIMEDOUT;
        ssize_t k = writing ? send(fd, (char *)buf + off, n - off, MSG_NOSIGNAL)
                            : recv(fd, (char *)buf + off, n - off, 0);
        if (k < 0 && (errno == EINTR || errno == EAGAIN))
            continue;
        if (k <= 0)
            return k ? -errno : -ECONNRESET;
        off += (size_t)k;
    }
    return 0;
}
int ml2_agent_call(void *ud, const uint8_t args[ML2_ARGS], char *out, size_t n) {
    const char *path = ud ? ud : "/tmp/npu-ctl.sock";
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    if (strlen(path) >= sizeof a.sun_path)
        return -EINVAL;
    memcpy(a.sun_path, path, strlen(path) + 1);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -errno;
#ifdef SO_NOSIGPIPE
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
    /* The socket is local and root-owned; a Unix connect cannot wait on hardware. */
    int rc = 0;
    long long end = ml2_millis() + 20000;
    if (fcntl(fd, F_SETFL, O_NONBLOCK)) {
        rc = -errno;
        goto done;
    }
    if (connect(fd, (struct sockaddr *)&a, sizeof a)) {
        if (errno != EINPROGRESS) {
            rc = -errno;
            goto done;
        }
        struct pollfd p = {fd, POLLOUT, 0};
        int r = poll(&p, 1, 20000), e = 0;
        socklen_t en = sizeof e;
        if (r <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &en) || e) {
            rc = r == 0 ? -ETIMEDOUT : e ? -e : -errno;
            goto done;
        }
    }
#ifdef __linux__
    struct ucred cred;
    socklen_t cn = sizeof cred;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cn) || cred.uid != 0) {
        rc = -EACCES;
        goto done;
    }
#endif
    uint8_t request[4 + ML2_ARGS], header[8];
    memcpy(request, "XGT3", 4);
    memcpy(request + 4, args, ML2_ARGS);
    if ((rc = io(fd, request, sizeof request, 1, end)) ||
        (rc = io(fd, header, sizeof header, 0, end)))
        goto done;
    size_t size = ml2_get32(header + 4);
    if (memcmp(header, "XGT3", 4) || !size || size >= n || size >= 1024) {
        rc = -EPROTO;
        goto done;
    }
    if (!(rc = io(fd, out, size, 0, end))) {
        out[size] = 0;
        if (out[size - 1] != '\n' || (strncmp(out, "OK ", 3) && strncmp(out, "ERR ", 4)))
            rc = -EPROTO;
    }
done:
    close(fd);
    return rc;
}
