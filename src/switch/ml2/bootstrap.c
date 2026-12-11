/* Fixed AGNIC provisioning, used at boot and after loss of the NPU session. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ml2io.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
static int exchange(const char *request, char *reply, size_t n) {
    int fd = open("/proc/npu/ctl", O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return -1;
    size_t len = strlen(request);
    int rc = -1;
    if (write(fd, request, len) == (ssize_t)len) {
        ssize_t k = read(fd, reply, n - 1);
        if (k > 0) {
            reply[k] = 0;
            rc = 0;
        }
    }
    close(fd);
    return rc;
}
static int record(const char *path, const void *data, size_t n) {
    uint8_t old[64];
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd >= 0) {
        ssize_t got = read(fd, old, sizeof old);
        close(fd);
        int same = got == (ssize_t)n && ml2_ct_equal(old, data, n);
        ml2_wipe(old, sizeof old);
        if (same) return 0;
    }
    char tmp[256];
    snprintf(tmp, sizeof tmp, "%s.new", path);
    /* A leftover .new symlink would otherwise fail every later write. */
    unlink(tmp);
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    int rc = write(fd, data, n) == (ssize_t)n && !fsync(fd) ? 0 : -1;
    close(fd);
    if (!rc) rc = rename(tmp, path);
    if (rc) unlink(tmp);
    return rc;
}
/* x86 replay records of one session in both domains, at the clients' default prefix. */
static void seq_paths(const ml2_keys *k, char normal[64], char stp[64], uint32_t *stp_session) {
    ml2_keys s;
    ml2_stp_keys(&s, k);
    *stp_session = s.session;
    ml2_wipe(&s, sizeof s);
    snprintf(normal, 64, "/var/run/npucmd-seq.%08x", k->session);
    snprintf(stp, 64, "/var/run/npucmd-seq.stp.%08x", *stp_session);
}
static int seq_held(const ml2_keys *k) {
    char normal[64], stp[64];
    uint32_t s;
    seq_paths(k, normal, stp, &s);
    return ml2_state_valid(normal, k->session) && ml2_state_valid(stp, s);
}
static int seq_init(const ml2_keys *k) {
    char normal[64], stp[64];
    uint8_t a[48], b[48];
    uint32_t s;
    seq_paths(k, normal, stp, &s);
    ml2_state_encode(a, k->session, 0);
    ml2_state_encode(b, s, 0);
    return record(normal, a, sizeof a) || record(stp, b, sizeof b) ? -1 : 0;
}
static void seq_remove(const ml2_keys *k) {
    char normal[64], stp[64];
    uint32_t s;
    seq_paths(k, normal, stp, &s);
    unlink(normal);
    unlink(stp);
}
int ml2_bootstrap(void) {
    int lock = open("/var/lock/npuctl.lock", O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (lock < 0) return -errno;
    if (flock(lock, LOCK_EX | LOCK_NB)) { close(lock); return -EBUSY; }
    uint8_t raw[36] = {0}, mac[6];
    ml2_keys old = {0}, now = {0};
    int rc = -EIO;
    char local[32], reply[256] = {0}, request[64];
    if (ml2_local_mac("mvmgmt0", mac)) goto done;
    snprintf(local, sizeof local, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    snprintf(request, sizeof request, "ml2-peer %s\n", local);
    if (exchange(request, reply, sizeof reply) || strncmp(reply, "OK ", 3)) goto done;
    reply[strcspn(reply, "\r\n")] = 0;
    if (ml2_mac(reply + 3, mac) || record("/var/run/npucmd-peer", reply + 3, 17)) goto done;
    /* The NPU keeps its key only for a session whose replay records x86 still holds.
     * Records restarted at zero would sit below the NPU high water and be dropped. */
    uint32_t claim = 0;
    if (!ml2_key_read("/var/run/npucmd-key", &old) && seq_held(&old))
        claim = old.session;
    if (claim)
        snprintf(request, sizeof request, "ml2-key %08x\n", claim);
    else
        snprintf(request, sizeof request, "ml2-key\n");
    if (exchange(request, reply, sizeof reply) || strlen(reply) != 76 ||
        strncmp(reply, "OK ", 3) || reply[75] != '\n') goto done;
    for (unsigned i = 0; i < 36; i++) {
        unsigned v = 0;
        for (unsigned j = 0; j < 2; j++) {
            char c = reply[3 + 2 * i + j];
            int h = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
            if (h < 0) goto done;
            v = (v << 4) | (unsigned)h;
        }
        raw[i] = (uint8_t)v;
    }
    if (!ml2_get32(raw)) goto done;
    ml2_derive(&now, ml2_get32(raw), raw + 4);
    /* Any other session is new: the NPU has just written both of its records at zero. */
    int fresh = now.session != claim;
    if ((fresh && seq_init(&now)) || record("/var/run/npucmd-key", raw, sizeof raw)) {
        if (fresh) seq_remove(&now);
        goto done;
    }
    if (old.session && old.session != now.session) seq_remove(&old);
    rc = 0;
done:
    ml2_wipe(&old, sizeof old);
    ml2_wipe(&now, sizeof now);
    ml2_wipe(raw, sizeof raw);
    ml2_wipe(reply, sizeof reply);
    close(lock);
    return rc;
}
