/* The PPPoE session owned by one pppd, read from its AF_PPPOX socket (pidfd_getfd + getsockname). */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "nl.h"
#include <arpa/inet.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/if_pppox.h>

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif

lt *pppoe_sid_of(int pid)
{
	if (pid <= 1 || pid > 4194304) return NULL;
	int pidfd = (int)syscall(SYS_pidfd_open, (pid_t)pid, 0);
	if (pidfd < 0) return NULL;
	char path[64];
	snprintf(path, sizeof(path), "/proc/%d/fd", pid);
	DIR *d = opendir(path);
	if (!d) { close(pidfd); return NULL; }
	struct dirent *de;
	struct sockaddr_pppox best;
	int found = 0;
	while ((de = readdir(d)) != NULL) {
		char *end, fdpath[96], link[128];
		long tfd = strtol(de->d_name, &end, 10);
		if (*end || tfd < 0) continue;
		snprintf(fdpath, sizeof(fdpath), "/proc/%d/fd/%ld", pid, tfd);
		ssize_t n = readlink(fdpath, link, sizeof(link) - 1);
		if (n <= 0) continue;
		link[n] = 0;
		if (strncmp(link, "socket:[", 8)) continue;
		int fd = (int)syscall(SYS_pidfd_getfd, pidfd, (int)tfd, 0);
		if (fd < 0) continue;
		/* sockaddr_pppox is packed: go through a union instead of casting its address */
		union { struct sockaddr_pppox px; struct sockaddr sa; } u;
		socklen_t len = sizeof(u);
		memset(&u, 0, sizeof(u));
		if (getsockname(fd, &u.sa, &len) == 0 && u.px.sa_family == AF_PPPOX && u.px.sa_protocol == PX_PROTO_OE && u.px.sa_addr.pppoe.sid != 0) {
			best = u.px;
			found++;
		}
		close(fd);
	}
	closedir(d);
	close(pidfd);
	if (found != 1) return NULL;
	const unsigned char *m = (const unsigned char *)best.sa_addr.pppoe.remote;
	char dev[IFNAMSIZ + 1];
	memcpy(dev, best.sa_addr.pppoe.dev, IFNAMSIZ);
	dev[IFNAMSIZ] = 0;
	for (char *p = dev; *p; p++)
		if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '.' || *p == '_' || *p == '-')) return NULL;
	return lt_strf("%u %02x:%02x:%02x:%02x:%02x:%02x %s\n", ntohs(best.sa_addr.pppoe.sid), m[0], m[1], m[2], m[3], m[4], m[5], dev);
}
