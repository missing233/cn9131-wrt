/* Live fact sources: sysfs and procfs readers (whole files, directory lists). */
#include "l2.h"
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include "facts_live.h"

static const char *live_read(void *ud, const char *path)
{
	const char *root = ud;
	char *p = root && *root ? ar_printf("%s%s", root, path) : (char *)path;
	int fd = open(p, O_RDONLY | O_CLOEXEC);
	if (fd < 0) return NULL;
	/* whole file: /proc/npu/brnf is longer than one sysfs value; an empty file is a failed read */
	sbuf b = { 0 };
	char buf[4096];
	ssize_t n;
	while ((n = read(fd, buf, sizeof buf)) > 0) sb_add(&b, buf, (size_t)n);
	close(fd);
	if (n < 0 || !b.n) return NULL;
	return sb_done(&b);
}
static sv *live_list(void *ud, const char *path)
{
	const char *root = ud;
	char *p = root && *root ? ar_printf("%s%s", root, path) : (char *)path;
	DIR *d = opendir(p);
	if (!d) return NULL;
	sv *r = sv_arr();
	struct dirent *e;
	while ((e = readdir(d))) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
		sv_push(r, sv_str(e->d_name));
	}
	closedir(d);
	return r;
}
sysread facts_sysfs(const char *root)
{
	sysread s = { live_read, live_list, (void *)root };
	return s;
}

sv *facts_collect_live(sv *status, const char *sysroot, sv *(*vlans)(void))
{
	sysread s = facts_sysfs(sysroot);
	s.vlans = vlans;
	sv *facts = facts_collect(status, &s);
	lag_collect_bonds(&s, facts);
	return facts;
}
