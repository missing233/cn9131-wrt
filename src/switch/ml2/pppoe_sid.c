/* npucmd pppoe-sid <pppd-pid>: print "<sid> <peer-mac> <device>\n" for the PPPoE session one pppd
 * owns. pidfd_getfd(2) duplicates pppd's AF_PPPOX socket (Linux >= 5.6, root); getsockname() gives
 * struct sockaddr_pppox.
 * Returns 0 with one line when exactly one PPPoE socket is found, else 1 (2: bad pid) with no output. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
int ml2_pppoe_sid(const char *arg);
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <linux/if_pppox.h>

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif

int ml2_pppoe_sid(const char *arg)
{
	char path[64], link[128], *end;
	struct dirent *de;
	long pid;
	int pidfd, found = 0;
	DIR *d;
	struct sockaddr_pppox best;

	errno = 0;
	pid = strtol(arg, &end, 10);
	if (errno || *end || pid <= 1 || pid > 4194304)
		return 2;
	pidfd = (int)syscall(SYS_pidfd_open, (pid_t)pid, 0);
	if (pidfd < 0)
		return 1;
	snprintf(path, sizeof(path), "/proc/%ld/fd", pid);
	d = opendir(path);
	if (!d)
		return 1;
	while ((de = readdir(d)) != NULL) {
		struct sockaddr_storage ss;
		struct sockaddr_pppox sa;
		socklen_t len = sizeof(ss);
		char fdpath[96];
		ssize_t n;
		long tfd;
		int fd;

		tfd = strtol(de->d_name, &end, 10);
		if (*end || tfd < 0)
			continue;
		snprintf(fdpath, sizeof(fdpath), "/proc/%ld/fd/%ld", pid, tfd);
		n = readlink(fdpath, link, sizeof(link) - 1);
		if (n <= 0)
			continue;
		link[n] = 0;
		if (strncmp(link, "socket:[", 8))
			continue;
		fd = (int)syscall(SYS_pidfd_getfd, pidfd, (int)tfd, 0);
		if (fd < 0)
			continue;
		/* sockaddr_pppox is packed: read into aligned storage */
		memset(&ss, 0, sizeof(ss));
		if (getsockname(fd, (struct sockaddr *)&ss, &len) == 0) {
			memcpy(&sa, &ss, sizeof(sa));
			if (sa.sa_family == AF_PPPOX && sa.sa_protocol == PX_PROTO_OE && sa.sa_addr.pppoe.sid != 0) {
				best = sa;
				found++;
			}
		}
		close(fd);
	}
	closedir(d);
	close(pidfd);
	if (found != 1)
		return 1;
	{
		const unsigned char *m = (const unsigned char *)best.sa_addr.pppoe.remote;
		char dev[IFNAMSIZ + 1];

		memcpy(dev, best.sa_addr.pppoe.dev, IFNAMSIZ);
		dev[IFNAMSIZ] = 0;
		for (char *p = dev; *p; p++)
			if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') ||
			      *p == '.' || *p == '_' || *p == '-'))
				return 1;
		printf("%u %02x:%02x:%02x:%02x:%02x:%02x %s\n", ntohs(best.sa_addr.pppoe.sid),
		       m[0], m[1], m[2], m[3], m[4], m[5], dev);
	}
	return 0;
}
