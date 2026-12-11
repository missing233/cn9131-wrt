#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "agent.h"
#include "hardware.h"
#include "jobs.h"
#include "ml2io.h"
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stopping;
static void stop(int sig) {
    (void)sig;
    stopping = 1;
}
typedef struct daemon_state daemon_state;
typedef struct {
    int state;
    ml2_server server;
    daemon_state *daemon;
} channel;
struct daemon_state {
    channel normal, stp;
    ml2_jobs jobs;
    ml2_hardware hardware;
    int (*cut)(unsigned, const unsigned *, const unsigned *, int *);
};
static int persist(void *ud, uint64_t seq) {
    channel *c = ud;
    return ml2_state_write(c->state, c->server.keys.session, seq);
}
static int restore_state(channel *c, const char *path) {
    c->state = ml2_state_open(path);
    if (c->state < 0) return -1;
    if (ml2_state_read(c->state, c->server.keys.session, &c->server.hi)) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}
/* The agent query is read-only and bounded; a slow agent must not hold up STP. */
static int agent_ready(void) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    uint8_t b[24] = {'X', 'G', 'A', '2', 0, 16};
    strcpy(a.sun_path, "/tmp/npu-ctl.sock");
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -errno;
    if (connect(fd, (struct sockaddr *)&a, sizeof a)) {
        close(fd);
        return -EAGAIN;
    }
    int r = -ETIMEDOUT;
    long long end = ml2_millis() + 5;
    for (int writing = 1; writing >= 0; writing--) {
        size_t at = 0;
        while (at < sizeof b) {
            int left = (int)(end - ml2_millis());
            if (left <= 0)
                goto ready_done;
            struct pollfd p = {fd, writing ? POLLOUT : POLLIN, 0};
            int k = poll(&p, 1, left);
            if (k < 0 && errno == EINTR)
                continue;
            if (k <= 0)
                goto ready_done;
            ssize_t got = writing ? send(fd, b + at, sizeof b - at, MSG_NOSIGNAL)
                                  : recv(fd, b + at, sizeof b - at, MSG_DONTWAIT);
            if (got < 0 && (errno == EINTR || errno == EAGAIN))
                continue;
            if (got <= 0) {
                r = -EIO;
                goto ready_done;
            }
            at += (size_t)got;
        }
    }
    if (!memcmp(b, "XGA2", 4) && ml2_get16(b + 4) == 16)
        r = (int32_t)ml2_get32(b + 8);
    else
        r = -EPROTO;
ready_done:
    close(fd);
    return r;
}
static int dispatch(void *ud, const ml2_msg *req, ml2_msg *rsp) {
    channel *c = ud;
    daemon_state *d = c->daemon;
    if (c == &d->stp && req->op != ML2_HELLO && req->op != ML2_STP_CUT && req->op != ML2_STP_BATCH)
        return -EOPNOTSUPP;
    switch (req->op) {
    case ML2_TYPED:
    case ML2_TYPED_MULTI:
    case ML2_WORK:
    case ML2_RESULT:
    case ML2_RELEASE:
        return ml2_jobs_request(&d->jobs, req, rsp);
    case ML2_HELLO:
        ml2_put32(rsp->args, ML2_VERSION);
        ml2_put32(rsp->args + 4, (1u << ML2_STP_CUT) | (1u << ML2_AGENT_READY) | 1u);
        return 0;
    case ML2_AGENT_READY: {
        int r = agent_ready();
        if (r < 0)
            return r;
        ml2_put32(rsp->args, (uint32_t)r);
        return 0;
    }
    case ML2_STP_BATCH:
    case ML2_STP_CUT: {
        if (!d->cut)
            return -ENODEV;
        /* libsbsp owns non-robust shared MDIO semaphores. Delay TERM/INT until
         * the library releases them; never implement a watchdog using SIGKILL. */
        sigset_t set, old;
        sigfillset(&set);
        sigprocmask(SIG_BLOCK, &set, &old);
        unsigned count = req->op == ML2_STP_BATCH ? ml2_get16(req->args) : 1, port[10], peers[10];
        int changed[10], r = 0;
        for (unsigned i = 0; i < count; i++) {
            const uint8_t *a = req->args + (req->op == ML2_STP_BATCH ? 2 + 4 * i : 0);
            port[i] = ml2_get16(a);
            peers[i] = ml2_get16(a + 2);
        }
        if (d->cut(count, port, peers, changed) < 0)
            r = -1;
        else
            for (unsigned i = 0; i < count; i++) {
                if (req->op == ML2_STP_BATCH)
                    ml2_put32(rsp->args + 4 * i, (uint32_t)changed[i]);
                r += changed[i];
            }
        sigprocmask(SIG_SETMASK, &old, 0);
        if (r < 0)
            return -EIO;
        if (req->op == ML2_STP_CUT)
            ml2_put32(rsp->args, (uint32_t)r);
        return 0;
    }
    default:
        return -EOPNOTSUPP;
    }
}
int main(int argc, char **argv) {
    static daemon_state d;
    ml2_link link;
    uint8_t peer[6], in[ML2_SIZE], out[ML2_SIZE];
    if (argc != 5 || ml2_mac(argv[1], peer)) {
        fprintf(stderr, "usage: npucmdd PEER-MAC KEYFILE SEQFILE ASIC-LIBRARY\n");
        return 2;
    }
    d.normal.daemon = d.stp.daemon = &d;
    char stp_state[512];
    if (snprintf(stp_state, sizeof stp_state, "%s.stp", argv[3]) >= (int)sizeof stp_state ||
        ml2_key_read(argv[2], &d.normal.server.keys)) {
        fprintf(stderr, "npucmdd: credentials/state path invalid\n");
        return 1;
    }
    ml2_stp_keys(&d.stp.server.keys, &d.normal.server.keys);
    if (restore_state(&d.normal, argv[3]) || restore_state(&d.stp, stp_state)) {
        perror("npucmdd state");
        return 1;
    }
    /* Library path is a local startup setting, never a wire parameter. agent.so has no DT_NEEDED
     * (it is also preloaded into USFP): its weak vendor entries bind to these global libraries,
     * and libsbsp uses librt/libgpiod symbols without declaring them. */
    void *lib = dlopen("librt.so.1", RTLD_NOW | RTLD_GLOBAL) && dlopen("libgpiod.so.2", RTLD_NOW | RTLD_GLOBAL) &&
                        dlopen("libsbsp.so.1", RTLD_NOW | RTLD_GLOBAL)
                    ? dlopen(argv[4], RTLD_NOW | RTLD_LOCAL)
                    : NULL;
    if (lib)
        d.cut = (int (*)(unsigned, const unsigned *, const unsigned *, int *))dlsym(lib, "xgsasic_stp_cut_batch");
    if (!d.cut) {
        fprintf(stderr, "npucmdd: typed ASIC entry unavailable\n");
        return 1;
    }
    int (*init)(void) = (int (*)(void))dlsym(lib, "xgsasic_ml2_init");
    if (!init || init()) {
        fprintf(stderr, "npucmdd: ASIC initialization failed\n");
        return 1;
    }
    (void)ml2_hardware_open(&d.hardware, lib);
    const char *version = dlsym(lib, "xgsproto_version");
    if (!version) {
        fprintf(stderr, "npucmdd: agent version unavailable\n");
        return 1;
    }
    char boot[64];
    FILE *bf = fopen("/proc/sys/kernel/random/boot_id", "r");
    if (!bf || !fgets(boot, sizeof boot, bf)) {
        if (bf)
            fclose(bf);
        return 1;
    }
    fclose(bf);
    boot[strcspn(boot, "\r\n")] = 0;
    struct timespec started;
    clock_gettime(CLOCK_MONOTONIC, &started);
    snprintf(d.hardware.identity, sizeof d.hardware.identity,
             "OK proto=1 lib=%s pid=%d start=%llu boot=%s build=2202", version,
             getpid(),
             (unsigned long long)started.tv_sec * 1000000000 + (unsigned long long)started.tv_nsec,
             boot);
    d.hardware.agent = ml2_agent_call;
    if (ml2_jobs_init(&d.jobs, ml2_hardware_run, &d.hardware))
        return 1;
    if (ml2_open(&link, "mvmgmt0", peer)) {
        perror("npucmdd interface");
        return 1;
    }
    signal(SIGTERM, stop);
    signal(SIGINT, stop);
    long long key_check = 0;
    while (!stopping) {
        if (ml2_millis() >= key_check) {
            ml2_keys current;
            int changed = ml2_key_read(argv[2], &current) ||
                          !ml2_ct_equal(&current, &d.normal.server.keys, sizeof current);
            ml2_wipe(&current, sizeof current);
            if (changed) { fprintf(stderr, "npucmdd: session changed, draining worker\n"); break; }
            key_check = ml2_millis() + 1000;
        }
        if (ml2_receive(&link, in, 100))
            continue;
        uint32_t session = ml2_get32(in + 8);
        channel *c = session == d.normal.server.keys.session ? &d.normal :
                     session == d.stp.server.keys.session ? &d.stp : NULL;
        if (c && ml2_process(&c->server, in, sizeof in, out, persist, dispatch, c) >= 0)
            ml2_send(&link, out);
    }
    ml2_jobs_stop(&d.jobs);
    close(link.fd);
    close(d.normal.state);
    close(d.stp.state);
    ml2_wipe(&d.normal.server, sizeof d.normal.server);
    ml2_wipe(&d.stp.server, sizeof d.stp.server);
    dlclose(lib);
    return 0;
}
