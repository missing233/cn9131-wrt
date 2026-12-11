/* Device implementation of acio: files, rtnetlink, the NPU channel, UCI, in process. Worker thread
 * only, except the stateless read/access used by status. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "daemon.h"
#include "nl.h"
#include "io_sys.h"
#include "passthrough.h"
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

typedef struct sysio {
	acio io;
	npud_ctx *x;
	char action[16];
} sysio;

static atomic_ulong tc_events;
static atomic_int tc_monitor = 1;
static char tc_epoch[48];
void io_sys_tc_event(void) { atomic_fetch_add(&tc_events, 1); }
void io_sys_tc_monitor(int ok) { atomic_store(&tc_monitor, ok); }

static sysio *S(acio *io) { return (sysio *)io; }

/* name -> pport tag of every front port (/proc/net/pport/config "<name> | <hex id> | <parent>"): the
 * first two bytes of the frames USFP sends the host for that port (pport_do_receive). */
static lt *pport_ids(void)
{
	FILE *f = fopen("/proc/net/pport/config", "r");
	if (!f) return NULL;
	lt *t = lt_tab();
	char ln[256], nm[64];
	unsigned id;
	while (fgets(ln, sizeof ln, f))
		if (sscanf(ln, "%63s | %x |", nm, &id) == 2) lt_setn(t, nm, id);
	fclose(f);
	return t;
}

static lt *slurp(const char *path, size_t max)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) return NULL;
	lbuf b; lb_init(&b);
	char tmp[8192];
	for (;;) {
		ssize_t n = read(fd, tmp, sizeof(tmp));
		if (n < 0) { if (errno == EINTR) continue; break; }
		if (n == 0) break;
		lb_add(&b, tmp, (size_t)n);
		if (b.len > max) break;
	}
	close(fd);
	return lb_lt(&b);
}

static lt *s_read(acio *io, const char *path)
{
	sysio *s = S(io);
	/* tc monitor generation: kept in memory from the netlink TC events */
	char tg[300];
	snprintf(tg, sizeof(tg), "%s/tc.gen", s->x->ap.state);
	if (!strcmp(path, tg)) {
		if (!atomic_load(&tc_monitor)) return NULL;   /* like a missing tc.gen: the dump is kept until recover */
		return lt_strf("%s-%lu\n", tc_epoch, (unsigned long)atomic_load(&tc_events));
	}
	return slurp(path, 8u << 20);
}

static void mkdirs(const char *path)
{
	char b[512];
	snprintf(b, sizeof(b), "%s", path);
	for (char *p = b + 1; *p; p++) if (*p == '/') { *p = 0; mkdir(b, 0755); *p = '/'; }
}

static int s_write(acio *io, const char *path, const lt *data)
{
	int direct = !strncmp(path, "/proc/", 6) || !strncmp(path, "/sys/", 5);
	char tmp[600];
	if (!direct) { mkdirs(path); snprintf(tmp, sizeof(tmp), "%s.new", path); }
	int fd = open(direct ? path : tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0) return -1;
	ssize_t w = write(fd, lt_s(data) ? lt_s(data) : "", lt_slen(data));
	int ok = w == (ssize_t)lt_slen(data);
	if (close(fd) < 0) ok = 0;
	if (!direct && ok && rename(tmp, path) < 0) ok = 0;
	return ok ? 0 : -1;
}

static int s_remove(acio *io, const char *path) { return unlink(path); }
static int s_access(acio *io, const char *path) { return access(path, F_OK) == 0; }

static int s_kwrite(acio *io, const char *file, const char *line, lt **err)
{
	char p[300];
	snprintf(p, sizeof(p), "%s/%s", S(io)->x->ap.l3, file);
	int fd = open(p, O_WRONLY | O_CLOEXEC);
	if (fd < 0) { *err = lt_strf("%s: %s", p, strerror(errno)); return -1; }
	lbuf b; lb_init(&b); lb_adds(&b, line); lb_addc(&b, '\n');
	ssize_t w = write(fd, b.p, b.len);   /* the sysfs store's errno reaches us (EOPNOTSUPP, ENODEV, EBUSY…) */
	int e = errno;
	lb_free(&b);
	close(fd);
	if (w < 0) { *err = lt_str(strerror(e)); return -1; }
	*err = NULL;
	return 0;
}

static lt *s_ubus(acio *io, const char *obj, const char *method) { return npud_ubus_call(obj, method); }

static lt *s_opt(acio *io, const char *section, const char *option) { return lt_copy(conf_get(S(io)->x->cf, section, option)); }
/* packages owned by other services (sqm) change without a reload of npud: read them fresh */
static lt *s_sections(acio *io, const char *config, const char *type)
{
	if (strcmp(config, "npu") && strcmp(config, "switchd")) conf_forget(S(io)->x->cf, config);
	return conf_sections(S(io)->x->cf, config, type);
}
static int s_npu(acio *io, const char *mode, const char *batch, int timeout_ms, lt **out) { return npuchan_run(&S(io)->x->chan, mode, batch, out); }

static lt *arg(const lt *a, int i) { return lt_geti(a, i); }

static lt *s_q(acio *io, const char *op, const lt *a, int *ok)
{
	sysio *s = S(io);
	const char *a1 = lt_s(arg(a, 1)), *a2 = lt_s(arg(a, 2));
	lt *r = NULL;
	*ok = 1;
	if (!strcmp(op, "tc-qdiscs")) r = nl_tc_qdiscs();
	else if (!strcmp(op, "tc-mirred")) r = a1 ? nl_tc_mirred(a1) : NULL;
	else if (!strcmp(op, "rss-status")) {
		r = rss_status_text(s->x, a1 ? a1 : "rssctl", ok);
		if (!s->x->rss) s->x->rss = lt_tab();
		if (!lt_gett(s->x->rss, "status")) lt_set(s->x->rss, "status", lt_tab());
		lt_set(lt_get(s->x->rss, "status"), a1 ? a1 : "rssctl", lt_copy(r));
		*ok = 1;   /* any output is an answer, as with `status 2>&1 || true` */
		return r;
	} else if (!strcmp(op, "flag-get")) {
		int v = a1 ? nl_offload_flag_get(a1) : -1;
		if (v < 0) { *ok = 0; return NULL; }
		return lt_strf("%d\n", v);
	} else if (!strcmp(op, "pppoe-sid")) r = a1 ? pppoe_sid_of(atoi(a1)) : NULL;
	else if (!strcmp(op, "ip-link")) r = a1 ? nl_link_text(a1) : NULL;
	else if (!strcmp(op, "ip-addr4")) r = a1 ? nl_addr4_text(a1) : NULL;
	else if (!strcmp(op, "ip-route6")) r = a1 ? nl_route6_text(a1, a2) : NULL;
	else if (!strcmp(op, "ip-neigh")) r = (a1 && a2) ? nl_neigh6_text(a1, a2) : NULL;
	else if (!strcmp(op, "br-vlans")) r = a1 ? ppt_sysfs.brvlans(NULL, a1) : NULL;
	else if (!strcmp(op, "vlan-proto")) r = a1 ? nl_vlan_proto(a1) : NULL;
	else if (!strcmp(op, "link-kind")) r = a1 ? nl_link_kind(a1) : NULL;
	else if (!strcmp(op, "pport-ids")) r = pport_ids();
	else if (!strcmp(op, "dir")) {
		DIR *d = a1 ? opendir(a1) : NULL;
		if (!d) { *ok = 0; return NULL; }
		r = lt_tab();
		struct dirent *de;
		while ((de = readdir(d))) if (strcmp(de->d_name, ".") && strcmp(de->d_name, "..")) lt_pushs(r, de->d_name);
		closedir(d);
	}
	if (!r) *ok = 0;
	return r;
}

static int put(const char *path, const char *v, lt **err)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0) { if (err) *err = lt_strf("%s: %s", path, strerror(errno)); return -1; }
	size_t n = strlen(v);
	ssize_t w = write(fd, v, n);
	int e = errno;
	close(fd);
	if (w != (ssize_t)n) { if (err) *err = lt_strf("%s: %s", path, strerror(e)); return -1; }
	return 0;
}

static int s_act(acio *io, const char *op, const lt *a, lt **err)
{
	if (err) *err = NULL;
	const char *a1 = lt_s(arg(a, 1)), *a2 = lt_s(arg(a, 2));
	if (!strcmp(op, "mode") || !strcmp(op, "mode-resync")) {
		/* the offload gate and the policy revision are set inside npu.ko (ruleev parameters); the
		 * flow-revision barrier then checks that USFP took the new revision. mode-resync (after an
		 * NPU restart) also pushes the USFP config word again (ruleev_offload_resync). */
		const char *mode = strcmp(op, "mode") ? "/sys/module/npu/parameters/ruleev_offload_resync" : "/sys/module/npu/parameters/ruleev_offload";
		const char *ev = "/sys/module/npu/parameters/ruleev_revision";
		char v[8]; snprintf(v, sizeof(v), "%s\n", a1 ? a1 : "0");
		if (put(mode, v, err) || put("/sys/module/npu/parameters/ruleev_newevent", "1\n", err)) return -1;
		lt *e1 = slurp(ev, 64), *e2 = slurp("/sys/kernel/usfp_firewall/control/set_fw_state_rev", 64), *off = slurp("/sys/kernel/usfp_firewall/control/offload", 64);
		lt *t1 = e1 ? lp_match1(lt_s(e1), lt_slen(e1), "^%s*(.-)%s*$") : NULL, *t2 = e2 ? lp_match1(lt_s(e2), lt_slen(e2), "^%s*(.-)%s*$") : NULL;
		lt *t3 = off ? lp_match1(lt_s(off), lt_slen(off), "^%s*(.-)%s*$") : NULL;
		int ok = t1 && t2 && t3 && lt_eq(t1, t2) && !strcmp(lt_s(t3), a1 ? a1 : "0");
		if (!ok && err) *err = lt_strf("offload mode %s: revision %s/%s offload %s", a1 ? a1 : "?", lt_s(t1) ? lt_s(t1) : "-", lt_s(t2) ? lt_s(t2) : "-", lt_s(t3) ? lt_s(t3) : "-");
		lt_unref(e1); lt_unref(e2); lt_unref(off); lt_unref(t1); lt_unref(t2); lt_unref(t3);
		return ok ? 0 : -1;
	}
	if (!strcmp(op, "event")) return put("/sys/module/npu/parameters/ruleev_newevent", "1\n", err);
	if (!strcmp(op, "sysctl")) { char v[32]; snprintf(v, sizeof(v), "%s\n", a2 ? a2 : ""); return a1 ? put(a1, v, err) : -1; }
	if (!strcmp(op, "flag-set")) {
		int r = (a1 && a2) ? nl_offload_flag_set(a1, atoi(a2)) : -1;
		if (r && err) *err = lt_strf("offload flag %s=%s failed (%d)", a1 ? a1 : "?", a2 ? a2 : "?", r);
		return r ? -1 : 0;
	}
	if (!strcmp(op, "probe6")) {
		/* ask the kernel to resolve the outer next hop: one UDP datagram out of dev */
		int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (fd < 0) return 0;
		struct sockaddr_in6 sa = { .sin6_family = AF_INET6, .sin6_port = htons(9) };
		if (a2 && inet_pton(AF_INET6, a2, &sa.sin6_addr) == 1 && a1) {
			sa.sin6_scope_id = if_nametoindex(a1);
			setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, a1, (socklen_t)strlen(a1));
			sendto(fd, "", 0, MSG_DONTWAIT, (struct sockaddr *)&sa, sizeof(sa));
		}
		close(fd);
		return 0;
	}
	if (!strcmp(op, "sleep")) { usleep(200000); return 0; }
	if (err) *err = lt_strf("unknown action %s", op);
	return -1;
}

static double s_now(acio *io) { return (double)time(NULL); }
static void s_log(acio *io, const char *msg) { syslog(LOG_WARNING, "%s: %s", S(io)->action, msg); }

/* ETHTOOL_[GS]LINKSETTINGS with the kernel's mask size (the first GLINKSETTINGS reports it) */
struct lks { struct ethtool_link_settings r; __u32 masks[3 * 127]; };
static int lks_get(int fd, const char *dev, struct lks *k)
{
	struct ifreq ifr = { .ifr_data = (void *)k };
	snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", dev);
	memset(k, 0, sizeof *k);
	k->r.cmd = ETHTOOL_GLINKSETTINGS;
	if (ioctl(fd, SIOCETHTOOL, &ifr) || k->r.link_mode_masks_nwords >= 0) return -1;
	k->r.link_mode_masks_nwords = -k->r.link_mode_masks_nwords;
	return ioctl(fd, SIOCETHTOOL, &ifr) || k->r.link_mode_masks_nwords <= 0 ? -1 : 0;
}
static int sys_link_get(npud_ctx *x, const char *dev, spd_mode *m)
{
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	struct lks k;
	int rc = fd < 0 || lks_get(fd, dev, &k) || k.r.speed == (__u32)SPEED_UNKNOWN ? -1 : 0;
	if (!rc) { m->speed = (int)k.r.speed; m->an = k.r.autoneg == AUTONEG_ENABLE; }
	if (fd >= 0) close(fd);
	return rc;
}
/* empty advertising: mv_pport then sends the NPU only the speed/duplex/autoneg request */
static int sys_link_set(npud_ctx *x, const char *dev, spd_mode m)
{
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	struct lks k;
	int rc = fd < 0 || lks_get(fd, dev, &k) ? -1 : 0;
	if (!rc) {
		struct ifreq ifr = { .ifr_data = (void *)&k };
		snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", dev);
		memset(k.masks, 0, sizeof k.masks);
		k.r.cmd = ETHTOOL_SLINKSETTINGS;
		k.r.speed = (__u32)m.speed;
		k.r.duplex = DUPLEX_FULL;
		k.r.autoneg = m.an ? AUTONEG_ENABLE : AUTONEG_DISABLE;
		rc = ioctl(fd, SIOCETHTOOL, &ifr);
	}
	if (fd >= 0) close(fd);
	return rc;
}

acio *io_sys_new(npud_ctx *x)
{
	x->link_get = sys_link_get;
	x->link_set = sys_link_set;
	sysio *s = calloc(1, sizeof(*s));
	s->x = x;
	s->io = (acio){ .read = s_read, .write = s_write, .remove = s_remove, .access = s_access, .kwrite = s_kwrite, .ubus = s_ubus,
		.opt = s_opt, .sections = s_sections, .npu = s_npu, .q = s_q, .act = s_act, .now = s_now, .log = s_log };
	snprintf(s->action, sizeof(s->action), "tick");
	snprintf(tc_epoch, sizeof(tc_epoch), "%ld-%d", (long)time(NULL), (int)getpid());
	return &s->io;
}

void io_sys_set_action(acio *io, const char *action) { snprintf(S(io)->action, sizeof(S(io)->action), "%s", action); }
