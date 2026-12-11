/* switchd: event-driven switch daemon (rtnetlink, netifd ubus events, procd reload) with a
 * low-frequency drift check.
 * Usage: switchd [-s|-a] [-B boarddir] [-C confdir] [-d drift-seconds] */
#include "engine.h"
#include "ubus_sv.h"
#include "facts_live.h"
#include "io_l2.h"
#include "mcsnoop_io.h"
#include "lifmode.h"
#include "led_ctl.h"
#include "led.h"
#include "boot_led.h"
#include "nl_l2.h"
#include "brvlan.h"
#include "l2_sync.h"
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <getopt.h>
#include <signal.h>
#include <syslog.h>
#include <pthread.h>
#include <errno.h>
#include <net/if.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/if_link.h>
#include <linux/if_bridge.h>
#include <linux/neighbour.h>
#include <libubox/uloop.h>
#include <libubox/blobmsg_json.h>
#include <libubus.h>

#ifndef RTNLGRP_MDB
#define RTNLGRP_MDB 26
#endif
#ifndef RTM_NEWMDB
#define RTM_NEWMDB 84
#define RTM_DELMDB 85
#endif

static engine E;
static l2dev L2;                 /* active-mode device I/O (l2_control.c) */
static mcsd MC = { .txfd = -1 };  /* active-mode IGMP/MLD snooping daemon */
static ledctl LC;                /* active-mode front panel LEDs */
static bl_state BL;              /* boot status lamp state (boot_led.c) */
static int bl_ifaces;            /* C4: no autostart interface pending */
static struct ubus_context *ctx;
static struct blob_buf bb;
static int pending_full;
static char pending_reason[64];
static long fdb_dirty, mdb_dirty;
static int drift_s = 60;

#define LOG(prio, ...) syslog(prio, __VA_ARGS__)
static void kick_fdb(void);
static void kick_lif(void);
static void boot_plan(int rc);
static void boot_eval(void);

struct collect { sv *out; };
static void status_cb(struct ubus_request *req, int type, struct blob_attr *msg)
{
	struct collect *c = req->priv;
	c->out = blob_msg_sv(msg);
}
static sv *netifd_status(void)
{
	uint32_t id;
	struct collect c = { NULL };
	if (!ctx || ubus_lookup_id(ctx, "network.device", &id)) return NULL;
	blob_buf_init(&bb, 0);
	if (ubus_invoke(ctx, id, "status", bb.head, status_cb, &c, 5000)) return NULL;
	return c.out;
}

/* fdb-sync reconciling inline (STP port state or router topology changed): compile from the committed
 * configuration and live facts, the input l2-plan takes */
static char *plan_live(l2dev *d, char **err)
{
	(void)d;
	swd_try t;
	char *j = NULL;
	SWD_TRY(t) { sv *r = engine_plan(&E, netifd_status(), NULL); j = sv_json(r, 0); SWD_END(t); }
	else { SWD_END(t); *err = ar_strdup(t.msg); }
	return j;
}

static void led_reload(void);
/* Chip writes deferred because Linux STP moved a port meanwhile: expected during STP changes. The
 * first of a burst is logged as a notice, the count when the burst ends. */
static int stp_aborts;
static void stp_abort_note(int rc, const char *reason, const char *err)
{
	if (rc == -2 && strstr(err, L2_STP_ABORT)) {
		if (!stp_aborts++) LOG(LOG_NOTICE, "chip write deferred (%s): %s", reason, err);
		return;
	}
	if (stp_aborts > 1) LOG(LOG_NOTICE, "chip write deferred %d more times while Linux STP changed", stp_aborts - 1);
	stp_aborts = 0;
}
/* ownership conflicts: one log line when one appears or goes away ("\n"-framed set of the last lines) */
static char *conflicts_prev;
static void conflicts_note(sv *ownership)
{
	if (!sv_istable(ownership)) return;
	sv *l = auto_conflict_lines(ownership);
	sbuf b = { 0 };
	sb_puts(&b, "\n");
	for (int i = 0; i < sv_len(l); i++) sb_printf(&b, "%s\n", sv_s(sv_at(l, i)));
	const char *now = sb_done(&b), *prev = conflicts_prev ? conflicts_prev : "\n";
	for (int i = 0; i < sv_len(l); i++)
		if (!strstr(prev, ar_printf("\n%s\n", sv_s(sv_at(l, i))))) LOG(LOG_NOTICE, "ownership conflict: %s", sv_s(sv_at(l, i)));
	for (const char *p = prev + 1; *p;) {
		const char *e = strchr(p, '\n');
		char *line = ar_strndup(p, (size_t)(e - p));
		if (!strstr(now, ar_printf("\n%s\n", line))) LOG(LOG_NOTICE, "ownership conflict cleared: %s", line);
		p = e + 1;
	}
	free(conflicts_prev);
	conflicts_prev = strdup(now);
}
/* Active mode: until the NPU has answered once nothing is sent to it but the identity probe. A
 * reconcile before that does its kernel side (reconcile_cb); the first answer schedules npu-ready
 * (channel_step). */
static int chan_seen;
static void reconcile_cb(struct uloop_timeout *t)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	int full = pending_full;
	char reason[64];
	snprintf(reason, sizeof reason, "%s", pending_reason);
	sv *st = netifd_status();
	/* Before the first NPU answer only the kernel side runs (unassigned ports close); the chip side, and
	 * what was asked for meanwhile, wait for the reconcile that answer schedules. */
	E.chip_wait = !E.shadow && !chan_seen;
	if (E.chip_wait) {
		if (engine_reconcile(&E, st, full, reason) == -2) LOG(LOG_ERR, "unassigned ports not closed (%s): %s", reason, E.run_error);
		arena_use(old);
		arena_free(ar);
		return;
	}
	pending_full = 0;
	pending_reason[0] = 0;
	int rc = engine_reconcile(&E, st, full, reason);
	if (rc != -1 && E.result) conflicts_note(sv_get(E.result, "ownership"));
	if (!E.shadow) { boot_plan(rc); boot_eval(); }
	/* LED settings do not depend on the network plan */
	if (full && !E.shadow) led_reload();
	if (!E.shadow && E.l2) mcsd_check(&MC);
	stp_abort_note(rc, reason, E.run_error);
	if (rc == -1) LOG(LOG_WARNING, "plan not applied (%s): %s", reason, E.error ? E.error : "?");
	else if (rc == -2 && !strstr(E.run_error, L2_STP_ABORT)) LOG(LOG_ERR, "chip apply failed (%s): %s", reason, E.run_error);
	else if (E.shadow && E.lua_match == 0) LOG(LOG_NOTICE, "shadow: plan differs from l2-control (switchd %.12s, lua %.12s)", E.plan_sha, E.lua_sha);
	arena_use(old);
	arena_free(ar);
}
static struct uloop_timeout reconcile_t = { .cb = reconcile_cb };
static void schedule(const char *reason, int ms, int full)
{
	if (full) pending_full = 1;
	if (!pending_reason[0]) snprintf(pending_reason, sizeof pending_reason, "%s", reason);
	int64_t rem = uloop_timeout_remaining64(&reconcile_t);
	if (rem < 0 || rem > ms) uloop_timeout_set(&reconcile_t, ms);
}

/* Active mode: the l2-control reconcile is the drift check (NPU identity, chip snapshot, guards,
 * FDB read-back). */
/* npu.ko brnf verdict (brnf_gen, sysfs_notify): a new verdict recompiles in full. Edge triggered and
 * read back like the port lamp fd below; reopened at the drift tick after an npu.ko reload. */
#define BRNF_GEN "/sys/module/npu/parameters/brnf_gen"
static void brnf_gen_cb(struct uloop_fd *u, unsigned int ev);
static tguard TG;
static struct uloop_fd brnf_gen_fd = { .cb = brnf_gen_cb, .fd = -1 };
static int brnf_gen_read(void) { char b[32]; return brnf_gen_fd.fd >= 0 && pread(brnf_gen_fd.fd, b, sizeof b, 0) > 0; }
static void brnf_gen_cb(struct uloop_fd *u, unsigned int ev) { (void)u; (void)ev; if (brnf_gen_read()) schedule("brnf", 0, 1); }
static void brnf_gen_open(void)
{
	if (brnf_gen_fd.fd >= 0) {
		if (brnf_gen_read()) return;
		uloop_fd_delete(&brnf_gen_fd);
		close(brnf_gen_fd.fd);
		brnf_gen_fd.fd = -1;
	}
	int fd = open(BRNF_GEN, O_RDONLY | O_CLOEXEC);
	if (fd < 0) return;
	brnf_gen_fd.fd = fd;
	uloop_fd_add(&brnf_gen_fd, ULOOP_READ | ULOOP_EDGE_TRIGGER | ULOOP_ERROR_CB);
}
static void drift_cb(struct uloop_timeout *t)
{
	E.events[EV_DRIFT]++;
	brnf_gen_open();
	schedule(E.shadow ? "shadow-compare" : "periodic", 0, 0);
	uloop_timeout_set(t, drift_s * 1000);
}
static struct uloop_timeout drift_t = { .cb = drift_cb };

static struct uloop_fd nl_fd;
static int front_related(const char *name)
{
	if (!name || !BD || !BD->known) return 1;
	if (bd_front(BD, name) >= 0) return 1;
	if (bd_base(BD, name)) return 1;              /* PortN.vid etc. */
	if (!strncmp(name, "br-", 3) || !strncmp(name, "bond", 4) || !strncmp(name, "swvlan", 6)) return 1;
	return 0;
}
static struct rtattr *rta_find(struct rtattr *rta, int len, int type)
{
	for (; RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) if ((rta->rta_type & ~NLA_F_NESTED) == type) return rta;
	return NULL;
}
/* Each bridge port's VLAN table and eligibility attributes as last notified (brvlan.h): learning,
 * flood, isolation and the other brport flags change with no other event, while every STP
 * state change sends the same notification with them unchanged. */
static brport_seen BRP;
static int cut_pipe[2] = { -1, -1 };       /* cut thread → main loop (cut_note) */
static struct uloop_timeout led_link_t;
static void nl_link(struct nlmsghdr *h)
{
	struct ifinfomsg *ifi = NLMSG_DATA(h);
	int len = (int)h->nlmsg_len - NLMSG_LENGTH(sizeof *ifi);
	if (len < 0) return;
	struct rtattr *rta = IFLA_RTA(ifi);
	struct rtattr *nm = rta_find(rta, len, IFLA_IFNAME);
	const char *name = nm ? (const char *)RTA_DATA(nm) : NULL;
	if (ifi->ifi_family == AF_BRIDGE) {
		/* bridge port STP state: a change on a watched port recompiles at once; the chip follows Linux
		 * blocking/forwarding */
		struct rtattr *pi = rta_find(rta, len, IFLA_PROTINFO);
		struct rtattr *ma = rta_find(rta, len, IFLA_MASTER);
		char br[IF_NAMESIZE] = "";
		if (ma && RTA_PAYLOAD(ma) >= 4) if_indextoname(*(unsigned *)RTA_DATA(ma), br);
		if (pi && name) {
			struct rtattr *st = rta_find(RTA_DATA(pi), (int)RTA_PAYLOAD(pi), IFLA_BRPORT_STATE);
			if (st && RTA_PAYLOAD(st) >= 1) {
				E.events[EV_STP]++;
				if (engine_stp_event(&E, br, name, *(unsigned char *)RTA_DATA(st))) schedule("stp", 0, 0);
			}
		}
		if (brport_notify(&BRP, (const unsigned char *)h, h->nlmsg_len)) { E.events[EV_LINK]++; schedule("bridge-port", 300, 0); }
		kick_fdb();
		return;
	}
	if (!front_related(name)) return;
	if (LC.follow) uloop_timeout_set(&led_link_t, 300);   /* a speed lamp colour follows the link speed */
	E.events[EV_LINK]++;
	kick_fdb();
	if (name && bd_front(BD, name) >= 0) kick_lif();
	schedule("link", 300, 0);
}
static void fdb_sync_cb(struct uloop_timeout *t);
static struct uloop_timeout fdb_t = { .cb = fdb_sync_cb };
/* user-space STP (ustp/RSTP): topology changes do not reach sysfs; ustp flushes ports via
 * brport/flush, one RTM_DELNEIGH per learned entry. Record the port names (/var/run/l2ctl/fdbdel,
 * read and cleared by fdb_converge) for per-port fast ageing in the chip. permanent/static deletes
 * are skipped; the file stops at 64 KiB. */
static void fdbdel_note(const char *dev)
{
	static const char *P = "/var/run/l2ctl/fdbdel";
	struct stat st;
	if (stat(P, &st) == 0 && st.st_size >= 65536) return;
	FILE *f = fopen(P, "a");
	if (!f) return;
	fprintf(f, "%s\n", dev);
	fclose(f);
}
/* A learned entry on a watched bridge changed: the fdb-sync pass reads brforward again. */
static void fdb_update(struct nlmsghdr *h)
{
	struct ndmsg *nd = NLMSG_DATA(h);
	if (nd->ndm_family != AF_BRIDGE) return;
	int len = (int)h->nlmsg_len - NLMSG_LENGTH(sizeof *nd);
	if (len < 0) return;
	if (h->nlmsg_type == RTM_DELNEIGH && !E.shadow && !(nd->ndm_state & (NUD_PERMANENT | NUD_NOARP))) {
		char d0[IF_NAMESIZE] = "";
		if (if_indextoname((unsigned)nd->ndm_ifindex, d0)) fdbdel_note(d0);
	}
	struct rtattr *rta = (struct rtattr *)((char *)nd + NLMSG_ALIGN(sizeof *nd));
	struct rtattr *ma = rta_find(rta, len, NDA_MASTER), *ll = rta_find(rta, len, NDA_LLADDR);
	char br[IF_NAMESIZE] = "", dev[IF_NAMESIZE] = "";
	if (ma && RTA_PAYLOAD(ma) >= 4) if_indextoname(*(unsigned *)RTA_DATA(ma), br);
	if_indextoname((unsigned)nd->ndm_ifindex, dev);
	if (!br[0] || !dev[0] || !strcmp(br, dev) || !ll || RTA_PAYLOAD(ll) != 6) return;
	if (engine_watches_bridge(&E, br)) { fdb_dirty++; kick_fdb(); }
}
/* NPU channel state: the identity probe and the chip transfers of fdb-sync feed one watch, which logs
 * only a change; the probe re-arms at the watch's delay. */
static chip_watch chan_w;
static void ident_cb(struct uloop_timeout *t);
static struct uloop_timeout ident_t = { .cb = ident_cb };
static struct uloop_timeout led_boot_t;
static void channel_step(int rc, const char *before)
{
	int step = chip_watch_step(&chan_w, E.chip, before, rc);
	if (step > 0 && !chan_seen) { chan_seen = 1; E.chip_wait = 0; uloop_timeout_set(&led_boot_t, 0); }
	if (step < 0) LOG(LOG_WARNING, "npu channel unavailable rc=%d: %s", rc, E.chip->last_error);
	if (step > 0) {
		LOG(LOG_NOTICE, "npu channel ready: identity=%s", E.chip->identity);
		schedule("npu-ready", 0, 1);
	}
	if (step) uloop_timeout_set(&ident_t, chan_w.delay_ms);
}
/* active mode: fdb-sync (CPU-pinned FDB entries, fast ageing on link down, STP following, multicast
 * ATU reconcile) runs on FDB/link/STP/MDB events (50 ms debounce), with a 1 s fallback tick; the
 * LAG member tick runs with it. */
static void fdb_sync_cb(struct uloop_timeout *t)
{
	if (E.shadow) return;
	/* a down channel fails every chip read each second; the npu-ready full reconcile resyncs */
	if (!chan_w.down) {
		E.chip->xfer_rc = 0;
		if (L2.lag_text && l2dev_lag_tick(&L2)) LOG(LOG_WARNING, "lag tick failed: %s", E.chip->last_error);
		if (E.result) engine_l2_run(&E, "fdb-sync", NULL, NULL);
		if (E.chip->xfer_rc) channel_step(E.chip->xfer_rc, E.chip->identity);
	}
	mcsd_check(&MC);
}
static void kick_fdb(void) { if (!E.shadow) { int64_t r = uloop_timeout_remaining64(&fdb_t); if (r < 0 || r > 50) uloop_timeout_set(&fdb_t, 50); } }
static void tick_cb_body(struct uloop_timeout *t);
/* callbacks run without an arena of their own; everything they allocate is freed on return */
static void tick_cb(struct uloop_timeout *t)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	tick_cb_body(t);
	arena_use(old);
	arena_free(ar);
}
static void boot_ifaces(void);
static int boot_ifaces_due;
static void tick_cb_body(struct uloop_timeout *t)
{
	fdb_sync_cb(NULL);
	if(L2.cut)L2.cut->tick(L2.cut,!E.shadow);
	/* netifd dump only while it can still change the lamp (before ready, interfaces pending) */
	if (!E.shadow && !BL.reached && !bl_ifaces && ++boot_ifaces_due >= 5) { boot_ifaces_due = 0; boot_ifaces(); }
	if (!E.shadow) boot_eval();
	uloop_timeout_set(t, 1000);
}
static struct uloop_timeout tick_t = { .cb = tick_cb };
static void mc_changed(void *ud) { (void)ud; kick_fdb(); }

/* NPU LIF mode fallback (active mode) */
static lifm_key LK[BD_MAXP];
static char *rdall(const char *p, size_t max)
{
	FILE *f = fopen(p, "r");
	if (!f) return NULL;
	char *b = malloc(max + 1); size_t n = fread(b, 1, max, f); fclose(f); b[n] = 0;
	return b;
}
static int path_exists(const char *p) { return access(p, F_OK) == 0; }
static int set_up(const char *dev, int up)
{
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0) return -1;
	struct ifreq r; memset(&r, 0, sizeof r);
	snprintf(r.ifr_name, sizeof r.ifr_name, "%s", dev);
	int rc = ioctl(fd, SIOCGIFFLAGS, &r);
	if (rc == 0) { if (up) r.ifr_flags |= IFF_UP; else r.ifr_flags &= ~IFF_UP; rc = ioctl(fd, SIOCSIFFLAGS, &r); }
	close(fd);
	return rc;
}
static void lif_cb_body(struct uloop_timeout *t);
/* callbacks run without an arena of their own; everything they allocate is freed on return */
static void lif_cb(struct uloop_timeout *t)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	lif_cb_body(t);
	arena_use(old);
	arena_free(ar);
}
static void lif_cb_body(struct uloop_timeout *t)
{
	char *en = rdall("/sys/module/npu/parameters/lifmode_enable", 16);
	int module = path_exists("/sys/module/npu") && en && en[0] == 'Y';
	free(en);
	char *tab = module ? NULL : rdall("/sys/kernel/debug/usfp/table/lif", 1 << 20);
	lifm_entry ent[256];
	int ne = tab ? lifm_parse(tab, ent, 256) : 0;
	free(tab);
	char *up = ne ? rdall("/proc/uptime", 64) : NULL;
	double now = up ? atof(up) : 0;
	free(up);
	for (int i = 0; ne && i < BD->nports; i++) {
		const char *p = BD->ports[i].name;
		sv *lv = sv_get(BD->ports[i].raw, "lif");
		if (!sv_is(lv, SV_NUM)) continue;
		char path[128];
		snprintf(path, sizeof path, "/sys/class/net/%s", p);
		if (!path_exists(path)) continue;
		const char *want = "L3";
		snprintf(path, sizeof path, "/sys/class/net/%s/brport", p);
		if (path_exists(path)) want = "L2";
		else {
			char m[256] = ""; snprintf(path, sizeof path, "/sys/class/net/%s/master", p);
			ssize_t k = readlink(path, m, sizeof m - 1);
			if (k > 0) {
				m[k] = 0; const char *b = strrchr(m, '/'); b = b ? b + 1 : m;
				char q1[128], q2[128];
				snprintf(q1, sizeof q1, "/sys/class/net/%s/bonding", b); snprintf(q2, sizeof q2, "/sys/class/net/%s/brport", b);
				if (path_exists(q1) && path_exists(q2)) want = "L2";
			}
		}
		snprintf(path, sizeof path, "/sys/class/net/%s/flags", p);
		char *fl = rdall(path, 32);
		int admin = fl && (strtol(fl, NULL, 16) & 1);
		free(fl);
		char lg[256];
		int lif = (int)lv->u.n;
		if (lifm_decide(&LK[i], p, lif, want, lifm_have(ent, ne, lif), admin, now, LIFM_HOLD, LIFM_MAXTRY, lg, sizeof lg)) {
			syslog(LOG_WARNING, "lifmode: %s", lg);
			set_up(p, 0); sleep(1); set_up(p, 1);
		} else if (lg[0]) syslog(LOG_WARNING, "lifmode: %s", lg);
	}
	uloop_timeout_set(t, LIFM_INTERVAL * 1000);
}
static struct uloop_timeout lif_t = { .cb = lif_cb };
/* front port link event (joining/leaving a bridge changes master): check SETTLE s later */
static void kick_lif(void) { if (!E.shadow) { int64_t r = uloop_timeout_remaining64(&lif_t); if (r < 0 || r > LIFM_SETTLE * 1000) uloop_timeout_set(&lif_t, LIFM_SETTLE * 1000); } }
/* STP cut trigger: npu.ko l2port signals a port leaving forwarding from inside br_set_state, before
 * the console log and the RTM_NEWLINK notification. The file exists only while l2port runs; the
 * thread retries each second. */
#define STP_EVENTS "/proc/npu/l2port_stp"
/* cut thread → main loop: one byte when the l2port event file goes away or comes back */
static void cut_note(void) { char c = 1; if (write(cut_pipe[1], &c, 1) < 0) {} }
/* npu.ko status line "l2port running ..." */
static int l2port_running(void)
{
	char *s = rdall("/sys/module/npu/parameters/status", 4096);
	int on = s && (!strncmp(s, "l2port running", 14) || strstr(s, "\nl2port running"));
	free(s);
	return on;
}
static void *cut_thread(void *arg)
{
	(void)arg;
	int down = 0;
	for (;;) {
		int fd = open(STP_EVENTS, O_RDONLY | O_CLOEXEC);
		if (fd < 0) {
			/* l2port stopped or npu.ko missing: the reconcile reports l2port-unavailable. The entry goes
			 * before npu.ko marks l2port stopped, so the state is read a second later. */
			if (!down++) { LOG(LOG_DEBUG, "stpcut: %s: %s", STP_EVENTS, strerror(errno)); cut_note(); }
			else if (down == 2 && l2port_running())
				LOG(LOG_ERR, "stpcut: %s missing while l2port runs, STP blocks are not cut in the chip", STP_EVENTS);
			sleep(1);
			continue;
		}
		if (down) {
			LOG(LOG_NOTICE, "stpcut: %s available again", STP_EVENTS);
			cut_note();
		}
		down = 0;
		stpcut_serve(L2.cut, fd, "/var/run/l2ctl", "/sys", "/var/run/l2ctl/watch.log", &E.stp_cuts);
		close(fd);
	}
	return NULL;
}
/* l2port went away or came back: l2-control checks the subsystem state at once and closes or
 * reopens the guarded ports */
static void cut_note_cb(struct uloop_fd *u, unsigned int ev)
{
	char b[64];
	(void)ev;
	while (read(u->fd, b, sizeof b) > 0) {}
	schedule("stpcut", 0, 0);
}
static struct uloop_fd cut_fd = { .cb = cut_note_cb };
static void nl_neigh(struct nlmsghdr *h)
{
	struct ndmsg *nd = NLMSG_DATA(h);
	if (nd->ndm_family != AF_BRIDGE) return;
	E.events[EV_FDB]++;
	fdb_update(h);
}
static void nl_cb_body(struct uloop_fd *u, unsigned int ev);
/* callbacks run without an arena of their own; everything they allocate is freed on return */
static void nl_cb(struct uloop_fd *u, unsigned int ev)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	nl_cb_body(u, ev);
	arena_use(old);
	arena_free(ar);
}
static void nl_cb_body(struct uloop_fd *u, unsigned int ev)
{
	char buf[65536];
	for (;;) {
		ssize_t n = recv(u->fd, buf, sizeof buf, MSG_DONTWAIT);
		if (n < 0) {
			if (errno == EINTR) continue;
			if (errno == ENOBUFS) { E.events[EV_OVERRUN]++; schedule("netlink-overrun", 0, 1); continue; }
			break;
		}
		if (n == 0) break;
		for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned)n); h = NLMSG_NEXT(h, n)) {
			switch (h->nlmsg_type) {
			case RTM_NEWLINK: case RTM_DELLINK: nl_link(h); break;
			case RTM_NEWNEIGH: case RTM_DELNEIGH: nl_neigh(h); break;
			case RTM_NEWMDB: case RTM_DELMDB: E.events[EV_MDB]++; mdb_dirty++; kick_fdb(); break;
			case RTM_NEWADDR: case RTM_DELADDR: if (E.tguard && E.tguard->addr_watch) schedule("address", 200, 1); break;
			default: break;
			}
		}
	}
}
static int nl_open(void)
{
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
	if (fd < 0) return -1;
	int sz = 4 << 20;
	setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof sz);
	struct sockaddr_nl sa = { .nl_family = AF_NETLINK, .nl_groups = RTMGRP_LINK | RTMGRP_NEIGH | RTMGRP_IPV4_IFADDR };
	if (bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0) { close(fd); return -1; }
	int g = RTNLGRP_MDB;
	setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &g, sizeof g);
	nl_fd.fd = fd;
	nl_fd.cb = nl_cb;
	uloop_fd_add(&nl_fd, ULOOP_READ);
	return 0;
}

static double bl_start, chan_down_at;
static int bl_plan = BL_WAIT, bl_npud = BL_WAIT, bl_npud_wan, bl_pattern_at = -1, bl_fault_at = -1;
static char bl_npud_pending[256], bl_ifpending[256];
static int bl_write(const char *path, const char *text, void *ud) { (void)ud; FILE *f = fopen(path, "w"); if (!f) return 0; fputs(text, f); return fclose(f) == 0; }
static int fault_latched(void) { char *v = rdall("/sys/module/npu/parameters/leds_fault", 8); int on = v && (v[0] == 'Y' || v[0] == '1'); free(v); return on; }
/* C2: the chip plan is in place (or none is needed) once l2_control has cleared the l2port boot default */
static void boot_plan(int rc)
{
	/* the closed guarded ports (l2_control fail-closed) are a fault even after boot */
	if (rc && strstr(E.run_error, "l2port-unavailable")) { bl_plan = BL_DEVFAIL; return; }
	if (rc == -2 && strstr(E.run_error, L2_STP_ABORT)) return;   /* deferred, not failed: the next reconcile decides */
	if (rc) { bl_plan = BL_FAIL; return; }
	char *b = rdall("/sys/module/npu/parameters/l2port_boot", 8);
	bl_plan = b && b[0] == 'N' ? BL_OK : BL_WAIT;
	free(b);
}
/* C3: npud's boot summary ({ready, pending[]}; a ":failed" item is a failure, an ":wan" one a WAN wait, C4) */
/* npud's live offload gate and l2fwd state: a change of either redraws the port paths (l2fwd_map) */
static char npud_gate[4], npud_l2fwd[4];
static void npud_l2fwd_note(sv *b, const char *key, char *last)
{
	const char *v = sv_istable(b) ? sv_gets(b, key) : NULL;
	if (v && strcmp(v, last)) { snprintf(last, 4, "%s", v); schedule("npu-l2fwd", 0, 0); }
}
static int npud_chan_up;
static void boot_npud_set(sv *b)
{
	npud_l2fwd_note(b, "offload", npud_gate);
	npud_l2fwd_note(b, "l2fwd", npud_l2fwd);
	bl_npud_pending[0] = 0;
	npud_chan_up = 0;
	bl_npud_wan = 0;
	if (!sv_istable(b)) { bl_npud = BL_WAIT; return; }
	npud_chan_up = 1;
	if (sv_getb(b, "ready")) { bl_npud = BL_OK; return; }
	sv *p = sv_get(b, "pending");
	const char *items[16];
	int n = 0;
	for (int i = 0; i < sv_len(p) && n < 16; i++) {
		const char *x = sv_s(sv_at(p, i));
		if (!x) continue;
		if (!strncmp(x, "channel", 7)) npud_chan_up = 0;
		items[n++] = x;
		snprintf(bl_npud_pending + strlen(bl_npud_pending), sizeof bl_npud_pending - strlen(bl_npud_pending), "%s%s", bl_npud_pending[0] ? "," : "", x);
	}
	bl_npud = bl_npud_items(items, n, &bl_npud_wan);
}
static void boot_npud_query(void)
{
	uint32_t id;
	struct collect c = { NULL };
	if (!ctx || ubus_lookup_id(ctx, "npud", &id)) { boot_npud_set(NULL); return; }
	blob_buf_init(&bb, 0);
	if (ubus_invoke(ctx, id, "status", bb.head, status_cb, &c, 5000)) { boot_npud_set(NULL); return; }
	boot_npud_set(sv_get(c.out, "boot"));
}
static struct uloop_timeout ident_t;
/* npud reports its channel to the NPU up: the probe that starts the first run goes out now */
static void chan_probe_on_npud(void) { if (!E.shadow && !chan_seen && npud_chan_up) uloop_timeout_set(&ident_t, 0); }
static void ev_npud(struct ubus_context *c, struct ubus_event_handler *h, const char *type, struct blob_attr *msg)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	boot_npud_set(blob_msg_sv(msg));
	chan_probe_on_npud();
	boot_eval();
	arena_use(old); arena_free(ar);
}
static struct ubus_event_handler npud_ev = { .cb = ev_npud };
/* Front ports npud forwards for passthrough rules (in_use of each kind of ubus npud passthrough) are
 * allocated in the plan. Read at start and on the npud.passthrough event; JSON {port: kind} (malloc). */
static char *ppt_ports;
static sv *ppt_facts(void) { return ppt_ports ? sv_parse(ppt_ports, strlen(ppt_ports), NULL, 0) : sv_obj(); }
static void ppt_query(void)
{
	uint32_t id;
	struct collect c = { NULL };
	sv *ports = sv_obj();
	if (ctx && !ubus_lookup_id(ctx, "npud", &id)) {
		blob_buf_init(&bb, 0);
		if (!ubus_invoke(ctx, id, "passthrough", bb.head, status_cb, &c, 5000) && sv_istable(c.out)) {
			int n; const char **k = sv_sorted_keys(c.out, &n);
			for (int i = 0; i < n; i++) {
				sv *u = sv_get(sv_get(c.out, k[i]), "in_use");
				for (int j = 0; j < sv_len(u); j++) if (sv_s(sv_at(u, j)) && !sv_get(ports, sv_s(sv_at(u, j)))) sv_set(ports, sv_s(sv_at(u, j)), sv_str(k[i]));
			}
		}
	}
	char *js = sv_json(ports, 0);
	if (ppt_ports && !strcmp(ppt_ports, js)) return;
	free(ppt_ports);
	ppt_ports = strdup(js);
	LOG(LOG_NOTICE, "passthrough ports: %s", js);
	schedule("passthrough", 0, 0);
}
static void ev_ppt(struct ubus_context *c, struct ubus_event_handler *h, const char *type, struct blob_attr *msg)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	ppt_query();
	arena_use(old); arena_free(ar);
}
static struct ubus_event_handler ppt_ev = { .cb = ev_ppt };
/* What npud shapes on switch ports ([{port, dir, code, interface}], accel_status status.qos.sqm_ports and the
 * npud.sqm event, which npud also sends once when it starts): the plan leaves out the chip shaping of a
 * hardware wan_qos for that traffic. Until npud has answered, the sqm config stands in: only the directions an
 * enabled npu.qos queue is about to shape are held back (qos.c). JSON (malloc), NULL: not answered. */
static char *sqm_ports;
static sv *sqm_facts(void)
{
	sv *o = sv_obj();
	if (sqm_ports) {
		sv *l = sv_parse(sqm_ports, strlen(sqm_ports), NULL, 0);
		if (!sv_len(l)) return NULL;
		sv_set(o, "known", sv_bool(1)); sv_set(o, "entries", l);
		return o;
	}
	sv *w = NULL;
	int missing = 0;
	swd_try t;
	SWD_TRY(t) { sv *p = E.loader.load(&E.loader, "sqm", &missing); if (p) w = qos_npu_wanted(uci_sections(p, "sqm")); SWD_END(t); }
	else { SWD_END(t); }
	if (!sv_len(w)) return NULL;
	sv_set(o, "known", sv_bool(0)); sv_set(o, "wanted", w);
	return o;
}
static void sqm_set_ports(sv *l)
{
	sv *ports = sv_arr();
	for (int i = 0; i < sv_len(l); i++) {
		sv *e = sv_at(l, i);
		if (!sv_istable(e) || !sv_gets(e, "port") || !sv_gets(e, "dir")) continue;
		sv *x = sv_obj();
		sv_set(x, "port", sv_str(sv_gets(e, "port"))); sv_set(x, "dir", sv_str(sv_gets(e, "dir")));
		sv_set(x, "code", sv_num(sv_n(sv_get(e, "code"), -1)));
		if (sv_gets(e, "interface")) sv_set(x, "interface", sv_str(sv_gets(e, "interface")));
		sv_push(ports, x);
	}
	char *js = sv_json(ports, 0);
	if (sqm_ports && !strcmp(sqm_ports, js)) return;
	free(sqm_ports);
	sqm_ports = strdup(js);
	LOG(LOG_NOTICE, "npu shaping on switch ports: %s", js);
	schedule("npu-shaping", 0, 0);
}
static void sqm_query(void)
{
	uint32_t id;
	struct collect c = { NULL };
	if (!ctx || ubus_lookup_id(ctx, "npud", &id)) return;
	blob_buf_init(&bb, 0);
	if (!ubus_invoke(ctx, id, "accel_status", bb.head, status_cb, &c, 5000) && sv_istable(c.out))
		sqm_set_ports(sv_get(sv_get(sv_get(c.out, "status"), "qos"), "sqm_ports"));
}
static void ev_sqm(struct ubus_context *c, struct ubus_event_handler *h, const char *type, struct blob_attr *msg)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	sqm_set_ports(sv_get(blob_msg_sv(msg), "ports"));
	arena_use(old); arena_free(ar);
}
static struct ubus_event_handler sqm_ev = { .cb = ev_sqm };
/* C4: autostart interfaces still pending in netifd (a WAN that cannot connect only delays "ready" until the timeout) */
static void boot_ifaces(void)
{
	uint32_t id;
	struct collect c = { NULL };
	bl_ifpending[0] = 0;
	bl_ifaces = 0;
	if (!ctx || ubus_lookup_id(ctx, "network.interface", &id)) return;
	blob_buf_init(&bb, 0);
	if (ubus_invoke(ctx, id, "dump", bb.head, status_cb, &c, 5000) || !c.out) return;
	sv *l = sv_get(c.out, "interface");
	for (int i = 0; i < sv_len(l); i++) {
		sv *e = sv_at(l, i);
		const char *proto = sv_gets(e, "proto");
		if (!sv_getb(e, "autostart") || sv_getb(e, "up") || !sv_getb(e, "pending") || (proto && streq(proto, "none"))) continue;
		snprintf(bl_ifpending + strlen(bl_ifpending), sizeof bl_ifpending - strlen(bl_ifpending), "%s%s", bl_ifpending[0] ? "," : "", sv_gets(e, "interface") ? sv_gets(e, "interface") : "?");
	}
	bl_ifaces = bl_ifpending[0] == 0;
}
static const char *boot_reasons(const bl_signals *in)
{
	static char r[512];
	r[0] = 0;
	if (in->chan != BL_OK) snprintf(r + strlen(r), sizeof r - strlen(r), "%snpu-channel%s", r[0] ? ", " : "", in->chan == BL_FAIL ? "(down)" : "");
	if (in->plan != BL_OK) snprintf(r + strlen(r), sizeof r - strlen(r), "%schip-plan%s", r[0] ? ", " : "", in->plan == BL_FAIL ? "(error)" : "");
	if (in->npud != BL_OK) snprintf(r + strlen(r), sizeof r - strlen(r), "%snpud[%s]", r[0] ? ", " : "", bl_npud_pending);
	return r;
}
static void boot_eval(void)
{
	double now = now_mono();
	if (chan_w.down) { if (!chan_down_at) chan_down_at = now; } else chan_down_at = 0;
	bl_signals in = {
		.chan = chan_w.down ? (now - chan_down_at >= 10 ? BL_FAIL : BL_WAIT) : (E.chip->identity[0] ? BL_OK : BL_WAIT),
		.plan = bl_plan, .npud = bl_npud, .ifaces = bl_ifaces && !bl_npud_wan, .since = now - bl_start,
	};
	int was = BL.state, timed = BL.timed_out;
	if (bl_step(&BL, &in)) {
		if (BL.state == BLS_READY) LOG(LOG_NOTICE, "boot: ready after %.0f s%s%s%s%s", in.since, bl_ifaces ? "" : ", interfaces still pending: ", bl_ifaces ? "" : bl_ifpending,
			bl_npud_wan ? ", WANs not accelerated: " : "", bl_npud_wan ? bl_npud_pending : "");
		else if (BL.state == BLS_FAULT) LOG(LOG_ERR, "boot: %s: %s", BL.reached ? "fault" : in.since >= BL_TIMEOUT ? "not ready after 180 s" : "fault during boot", boot_reasons(&in));
		else LOG(LOG_NOTICE, "boot: booting again (%s)", boot_reasons(&in));
	} else if (!timed && BL.timed_out && BL.state == BLS_BOOTING) LOG(LOG_WARNING, "boot: still booting after 180 s: %s", boot_reasons(&in));
	(void)was;
	int fault = fault_latched(), pattern = bl_pattern(BL.state);
	sv *sl = BD ? BD->status_led : NULL;
	if (sl && sv_gets(sl, "green") && sv_gets(sl, "red") && (pattern != bl_pattern_at || fault != bl_fault_at)) {
		bl_apply(pattern, fault, LC.owner[0][0] ? NULL : sv_gets(sl, "green"), LC.owner[1][0] ? NULL : sv_gets(sl, "red"), bl_write, NULL);
		bl_pattern_at = pattern; bl_fault_at = fault;
	}
}
static sv *boot_status(void)
{
	static const char *N[] = { "booting", "ready", "fault" };
	sv *o = sv_obj();
	sv_set(o, "state", sv_str(N[BL.state])); sv_set(o, "since", sv_num(now_mono() - bl_start)); sv_set(o, "timed_out", sv_bool(BL.timed_out));
	sv_set(o, "channel", sv_num(chan_w.down ? -1 : E.chip->identity[0] ? 1 : 0)); sv_set(o, "plan", sv_num(bl_plan)); sv_set(o, "npud", sv_num(bl_npud));
	if (bl_npud_pending[0]) sv_set(o, "npud_pending", sv_str(bl_npud_pending));
	if (bl_ifpending[0]) sv_set(o, "interfaces_pending", sv_str(bl_ifpending));
	return o;
}

static int reply(struct ubus_context *c, struct ubus_request_data *req, sv *o)
{
	sv_blob_fill(&bb, o);
	return ubus_send_reply(c, req, bb.head);
}
#define METHOD(fn) static int fn(struct ubus_context *c, struct ubus_object *obj, struct ubus_request_data *req, const char *method, struct blob_attr *msg)
METHOD(m_status)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	sv *o = engine_status(&E);
	if (!E.shadow) sv_set(o, "boot", boot_status());
	int r = reply(c, req, o);
	arena_use(old); arena_free(ar);
	return r;
}
/* roles of a user-space STP bridge live in ustpd, not in the kernel */
static sv *ustp_status(void)
{
	uint32_t id;
	struct collect c = { NULL };
	if (!ctx || ubus_lookup_id(ctx, "ustp", &id)) return NULL;
	blob_buf_init(&bb, 0);
	if (ubus_invoke(ctx, id, "status", bb.head, status_cb, &c, 1000)) return NULL;
	return c.out;
}
METHOD(m_l2_status)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	sv *o = engine_l2_status(&E), *st = sv_get(o, "status"), *brs = sv_get(sv_get(st, "stp"), "bridges");
	for (int i = 0; !E.shadow && i < sv_nkeys(brs); i++)
		if (val_is(sv_get(sv_val(brs, i), "mode"), "user")) { stp_user_roles(st, ustp_status()); break; }
	int r = reply(c, req, o);
	arena_use(old); arena_free(ar);
	return r;
}
/* plan: dry-run compile, never applied. No arguments = the committed config on live facts.
 * {config={switchd=,network=}} replaces packages, {changes={switchd=,network=}} overlays them,
 * {facts=} replaces the live facts (what-if). Same output as l2-plan [--stdin]; errors as {error=}. */
METHOD(m_plan)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	sv *args = blob_msg_sv(msg);
	sv *o;
	swd_try t;
	SWD_TRY(t) { o = engine_plan(&E, sv_get(args, "facts") ? NULL : netifd_status(), args); SWD_END(t); }
	else { SWD_END(t); o = sv_obj(); sv_set(o, "error", sv_str(t.msg)); }
	int r = reply(c, req, o);
	arena_use(old); arena_free(ar);
	return r;
}
/* facts: the runtime facts plan compiles against (l2-plan --facts) */
METHOD(m_facts)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	sv *o = sv_obj();
	swd_try t;
	SWD_TRY(t) { sv_set(o, "facts", engine_facts(&E, netifd_status())); SWD_END(t); }
	else { SWD_END(t); sv_set(o, "error", sv_str(t.msg)); }
	int r = reply(c, req, o);
	arena_use(old); arena_free(ar);
	return r;
}
/* board: same as boardctl show */
METHOD(m_board)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	sv *o = sv_obj(), *ports = sv_arr();
	sv_set(o, "model", sv_str(BD->model)); sv_set(o, "known", sv_bool(BD->known));
	if (BD->reason) sv_set(o, "reason", sv_str(BD->reason));
	for (int i = 0; i < BD->nports; i++) sv_push(ports, sv_copy(BD->ports[i].raw));
	sv_set(o, "ports", ports);
	if (BD->raw) sv_set(o, "panel", sv_copy(sv_get(BD->raw, "panel")));
	sv_set(o, "rss_max_mask", sv_num(BD->rss_max_mask));
	int r = reply(c, req, o);
	arena_use(old); arena_free(ar);
	return r;
}
/* ports: the switchinfo ports fields */
METHOD(m_ports)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	sysread s = facts_sysfs(E.sysroot);
	sv *member = sv_obj();
	sv *vl = E.result ? sv_get(E.result, "vlans") : NULL;
	for (int i = 0; i < sv_len(vl); i++) {
		sv *v = sv_at(vl, i), *ms = sv_get(v, "members");
		for (int k = 0; k < sv_len(ms); k++) {
			sv *m = sv_at(ms, k), *e = sv_obj();
			sv_set(e, "vid", sv_copy(sv_get(v, "vid"))); sv_set(e, "tagged", sv_copy(sv_get(m, "tagged"))); sv_set(e, "path", sv_copy(sv_get(v, "path")));
			sv_push(sv_ensure_arr(member, sv_gets(m, "port")), e);
		}
	}
	sv *out = sv_arr();
	for (int i = 0; i < BD->nports; i++) {
		const char *n = BD->ports[i].name;
		const char *fl = s.read(s.ud, ar_printf("/sys/class/net/%s/flags", n));
		long flags = fl ? strtol(fl, NULL, 16) : -1;
		const char *car = s.read(s.ud, ar_printf("/sys/class/net/%s/carrier", n));
		const char *spd = s.read(s.ud, ar_printf("/sys/class/net/%s/speed", n));
		const char *dup = s.read(s.ud, ar_printf("/sys/class/net/%s/duplex", n));
		char master[256] = "";
		ssize_t ml = readlink(ar_printf("%s/sys/class/net/%s/master", E.sysroot ? E.sysroot : "", n), master, sizeof master - 1);
		if (ml > 0) master[ml] = 0; else master[0] = 0;
		const char *mb = strrchr(master, '/');
		sv *p = sv_obj();
		sv_set(p, "name", sv_str(n));
		sv_set(p, "kind", sv_str(BD->ports[i].kind == BD_ASIC ? "asic" : "npu"));
		sv_set(p, "admin_up", sv_bool(flags >= 0 && (flags & 1)));
		if (master[0]) sv_set(p, "bridge", sv_str(mb ? mb + 1 : master));
		sv_set(p, "asic_vlans", sv_get(member, n));
		sv_set(p, "link", sv_bool(car && car[0] == '1'));
		if (spd) sv_set(p, "speed", sv_num(atof(spd)));
		if (dup) { char d[16] = ""; sscanf(dup, "%15[a-z]", d); if (d[0]) sv_set(p, "duplex", sv_str(d)); }
		sv_set(p, "source", sv_str("kernel"));
		sv_push(out, p);
	}
	/* ubus replies must be tables: the ports array goes into a ports field */
	sv *o = sv_obj();
	sv_set(o, "ports", out);
	int r = reply(c, req, o);
	arena_use(old); arena_free(ar);
	return r;
}
/* front panel LEDs (ledctl --rpc JSON; active mode only) */
static sv *led_sections(void *ud)
{
	(void)ud;
	sv *r = NULL;
	swd_try t;
	SWD_TRY(t) { r = uci_sections(cfg_switchd(&E.loader, NULL), "config"); SWD_END(t); } else { SWD_END(t); r = sv_arr(); }
	return r;
}
static sv *led_err(const char *e) { sv *o = sv_obj(); sv_set(o, "ok", sv_bool(0)); sv_set(o, "error", sv_str(e)); return o; }
static sv *led_cfg(sv **err)
{
	if (E.shadow || !LC.chip) { *err = led_err("switchd LED control requires active mode and a chip channel"); return NULL; }
	const char *why;
	sv *c = ledctl_config(&LC, &why);
	if (!c) *err = led_err(ar_printf("config: %s", why));
	return c;
}
/* The system package's led sections: status lamp colours they drive are left to /etc/init.d/led (fault
 * latch and night stay above them in the kernel); port lamps none of them names go back to their
 * default request. 1 = the status lamp owners changed. */
static int led_owners(void)
{
	sv *sl = BD ? BD->status_led : NULL, *sys = NULL;
	int missing = 0;
	swd_try t;
	SWD_TRY(t) { sys = E.loader.load(&E.loader, "system", &missing); sys = sys ? uci_sections(sys, "system") : sv_arr(); SWD_END(t); }
	else { SWD_END(t); return 0; }
	ledctl_port_defaults(sys);
	if (!sl || !sv_gets(sl, "green") || !sv_gets(sl, "red")) return 0;
	return ledctl_owners(&LC, led_status_owners(sys, sv_gets(sl, "green"), sv_gets(sl, "red")));
}
static void led_owners_eval(void) { if (led_owners()) { bl_pattern_at = -1; boot_eval(); } }
static void led_reload(void)
{
	sv *err;
	sv *cfg = led_cfg(&err);
	sv *r = cfg ? ledctl_apply(&LC, cfg, 0, 0) : err;
	if (!sv_getb(r, "ok")) LOG(LOG_WARNING, "led: reload failed: %s", sv_gets(r, "error"));
	led_owners_eval();
}
/* Port lamp requests (npu.ko portleds gen, sysfs_notify): a sysfs attribute always polls readable,
 * so the fd is edge triggered and read back from 0 to rearm. Reopened at the minute tick after an
 * npu.ko reload. */
static int led_boot_done;
static void led_gen_cb(struct uloop_fd *u, unsigned int ev);
static struct uloop_fd led_gen_fd = { .cb = led_gen_cb, .fd = -1 };
static int led_gen_read(void) { char b[32]; return led_gen_fd.fd >= 0 && pread(led_gen_fd.fd, b, sizeof b, 0) > 0; }
static void led_gen_open(void)
{
	if (led_gen_fd.fd >= 0) {
		if (led_gen_read()) return;
		uloop_fd_delete(&led_gen_fd);
		close(led_gen_fd.fd);
		led_gen_fd.fd = -1;
	}
	int fd = open(LEDCTL_GEN, O_RDONLY | O_CLOEXEC);
	if (fd < 0) return;
	led_gen_fd.fd = fd;
	uloop_fd_add(&led_gen_fd, ULOOP_READ | ULOOP_EDGE_TRIGGER | ULOOP_ERROR_CB);
}
static void led_sync(void)
{
	if (!led_boot_done) return;
	arena *ar = arena_new(), *old = arena_use(ar);
	sv *err;
	sv *cfg = led_cfg(&err);
	if (cfg) ledctl_apply(&LC, cfg, 0, 0);
	arena_use(old); arena_free(ar);
}
static void led_gen_cb(struct uloop_fd *u, unsigned int ev) { (void)ev; if (led_gen_read()) led_sync(); }
static void led_link_cb(struct uloop_timeout *t) { (void)t; led_sync(); }
static struct uloop_timeout led_link_t = { .cb = led_link_cb };
static void led_identify_cb(struct uloop_timeout *t);
static struct uloop_timeout led_identify_t = { .cb = led_identify_cb };
static void led_identify_arm(void)
{
	long long next = ledctl_identify_next(&LC), now = (long long)(now_mono() * 1000);
	if (next) uloop_timeout_set(&led_identify_t, next > now ? (int)(next - now) : 0);
	else uloop_timeout_cancel(&led_identify_t);
}
static void led_identify_cb(struct uloop_timeout *t)
{
	(void)t;
	arena *ar = arena_new(), *old = arena_use(ar);
	sv *err;
	ledctl_identify_expire(&LC, led_cfg(&err), (long long)(now_mono() * 1000));
	arena_use(old); arena_free(ar);
	led_identify_arm();
}
static const char *arg_s(sv *a, const char *k) { return sv_gets(a, k); }
/* npud re-latches the lamp at start from unacknowledged watchdog records, so clearing the lamp is
 * npud's acknowledgement. 0 = npud took it; without npud switchd clears the latch itself. */
static int npud_ack(void)
{
	uint32_t id;
	if (!ctx || ubus_lookup_id(ctx, "npud", &id)) return -1;
	blob_buf_init(&bb, 0);
	if (!ubus_invoke(ctx, id, "usfp_ack", bb.head, NULL, NULL, 5000)) return 0;
	LOG(LOG_WARNING, "led: npud usfp_ack failed, the fault may be shown again after a reboot");
	return -1;
}
METHOD(m_led)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	sv *a = blob_msg_sv(msg), *err = NULL, *o;
	const char *act = arg_s(a, "action") ? arg_s(a, "action") : "status";
	sv *cfg = strcmp(act, "fault") ? led_cfg(&err) : sv_obj();
	if (!cfg) o = err;
	else if (!strcmp(act, "status")) o = ledctl_status(&LC, cfg);
	else if (!strcmp(act, "apply")) o = ledctl_apply(&LC, cfg, sv_truthy(sv_get(a, "force")), 0);
	else if (!strcmp(act, "check")) o = ledctl_check(&LC, cfg);
	else if (!strcmp(act, "identify")) { const char *w; sv *sec = sv_get(a, "seconds"); o = ledctl_identify(&LC, cfg, arg_s(a, "port"), sec ? sv_n(sec, -1) : LED_IDENTIFY_DEFAULT, &w); if (!o) o = led_err(w); else led_identify_arm(); }
	else if (!strcmp(act, "fault")) {
		const char *w;
		int on = sv_truthy(sv_get(a, "on"));
		if (!on && !npud_ack()) { o = sv_obj(); sv_set(o, "ok", sv_bool(1)); sv_set(o, "fault", sv_bool(0)); }
		else { o = ledctl_fault(on, &w); if (!o) o = led_err(w); }
	}
	else o = led_err("usage: action status|apply|check|identify|fault");
	int r = reply(c, req, o);
	arena_use(old); arena_free(ar);
	return r;
}
static void led_cb(struct uloop_timeout *t)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	sv *err;
	sv *cfg = led_cfg(&err);
	if (cfg && chan_seen) ledctl_minute(&LC, cfg);
	led_gen_open();
	led_owners_eval();
	arena_use(old); arena_free(ar);
	uloop_timeout_set(t, 60000);
}
static struct uloop_timeout led_t = { .cb = led_cb };
/* boot: status lamp parameters and the port lamps, sent only for a non-default request; retried
 * every 20 s, at most 15 times; port lamp changes are followed from then on */
static int led_boot_tries;
static void led_boot_cb(struct uloop_timeout *t)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	sv *err;
	sv *cfg = led_cfg(&err);
	int again = 0;
	if (!chan_seen) { arena_use(old); arena_free(ar); return; }
	if (cfg) { sv *r = ledctl_apply(&LC, cfg, 1, 1); again = !sv_getb(r, "ok") && ++led_boot_tries < 15; }
	led_boot_done = 1;
	arena_use(old); arena_free(ar);
	if (again) uloop_timeout_set(t, 20000);
}
static struct uloop_timeout led_boot_t = { .cb = led_boot_cb };
METHOD(m_reload)
{
	E.events[EV_CONFIG]++;
	schedule("reload", 0, 1);
	return 0;
}
static struct ubus_method methods[] = {
	UBUS_METHOD_NOARG("status", m_status),
	UBUS_METHOD_NOARG("l2_status", m_l2_status),
	{ .name = "plan", .handler = m_plan },
	UBUS_METHOD_NOARG("facts", m_facts),
	UBUS_METHOD_NOARG("board", m_board),
	UBUS_METHOD_NOARG("ports", m_ports),
	UBUS_METHOD_NOARG("reload", m_reload),
	{ .name = "led", .handler = m_led },
};
static struct ubus_object_type obj_type = UBUS_OBJECT_TYPE("switchd", methods);
static struct ubus_object obj = { .name = "switchd", .type = &obj_type, .methods = methods, .n_methods = ARRAY_SIZE(methods) };

static void ev_netifd(struct ubus_context *c, struct ubus_event_handler *h, const char *type, struct blob_attr *msg)
{
	E.events[EV_NETIFD]++;
	schedule(type, 200, 0);
}
static struct ubus_event_handler netifd_ev = { .cb = ev_netifd };

static void hup(struct uloop_signal *s) { E.events[EV_CONFIG]++; schedule("sighup", 0, 1); }
static struct uloop_signal hup_sig = { .cb = hup, .signo = SIGHUP };
/* stop (procd stop): mc-failsafe, since no snooper answers any more: trap bits and snooped groups
 * fall back to flooding; hardware domains stay, and with them their BPDU and control ATU entries */
static void term(struct uloop_signal *s)
{
	if (!E.shadow && E.l2) {
		mcsd_stop(&MC);
		if (engine_l2_run(&E, "mc-failsafe", NULL, NULL)) LOG(LOG_ERR, "multicast fail-safe on stop failed");
	}
	uloop_end();
}
static struct uloop_signal term_sig = { .cb = term, .signo = SIGTERM };
/* NPU identity (a USFP restart loses the chip state) and channel availability. The hello runs on the
 * main loop: up to one 90 ms ML2 budget when the NPU is silent, at most every 10 s once backed off. */
static void ident_cb(struct uloop_timeout *t)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	char before[256];
	snprintf(before, sizeof before, "%s", E.chip->identity);
	int rc = E.chip->hello(E.chip);
	channel_step(rc, before);
	arena_use(old);
	arena_free(ar);
	uloop_timeout_set(t, chan_w.delay_ms);
}

/* restart an init service through procd's rc object (rpcd), no shell */
static int rc_restart(const char *service)
{
	uint32_t id;
	if (!ctx || ubus_lookup_id(ctx, "rc", &id)) return -1;
	blob_buf_init(&bb, 0);
	blobmsg_add_string(&bb, "name", service);
	blobmsg_add_string(&bb, "action", "restart");
	return ubus_invoke(ctx, id, "init", bb.head, NULL, NULL, 10000);
}
static void ubus_up(void)
{
	ctx = ubus_connect(NULL);
	if (!ctx) { LOG(LOG_ERR, "ubus connect failed"); exit(1); }
	ubus_add_uloop(ctx);
	if (ubus_add_object(ctx, &obj)) LOG(LOG_ERR, "ubus add object switchd failed");
	ubus_register_event_handler(ctx, &netifd_ev, "network.*");
}

#include "fast_stp.h"
int main(int argc, char **argv)
{
	int opt, active = 0;
	const char *confdir = NULL, *sysinfo = NULL;
	openlog("switchd", LOG_PID, LOG_DAEMON);
	while ((opt = getopt(argc, argv, "saB:C:d:S:")) != -1) {
		switch (opt) {
		case 's': active = 0; break;
		case 'a': active = 1; break;
		case 'B': bd_set_dir(optarg); break;
		case 'C': confdir = optarg; break;
		case 'd': drift_s = atoi(optarg) > 5 ? atoi(optarg) : 60; break;
		case 'S': sysinfo = optarg; break;
		default: fprintf(stderr, "usage: switchd [-s|-a] [-B boards] [-C confdir] [-d seconds] [-S early|full]\n"); return 2;
		}
	}
	arena_use(arena_new());   /* startup allocations (channel probe); kept, never freed */
	if (sysinfo) {
		/* one shot, as boardctl sysinfo [early] */
		const char *a, *b;
		int rc = bd_sysinfo(!strcmp(sysinfo, "early"), &a, &b);
		if (rc) printf("sysinfo not written: %s\n", b); else printf("%s / %s\n", a, b);
		return rc ? 1 : 0;
	}
	engine_init(&E);
	E.brvlans = l2nl_brvlans;
	E.passthrough = ppt_facts;
	E.npu_shaped = sqm_facts;
	cfg_uci_loader(&E.loader, confdir);
	bd_active();
	if (!BD->known) {
		/* an unidentified board is a hardware fault: red lamp, the chip is never touched */
		char g[64], r[64];
		LOG(LOG_ERR, "board: identification failed (%s); switch chip not managed", BD->reason ? BD->reason : "unknown");
		if (bl_find_status("/sys/class/leds", g, r, sizeof g)) bl_apply(BLP_RED_BLINK, fault_latched(), g, r, bl_write, NULL);
	} else if (!BD->asic_driver) LOG(LOG_NOTICE, "board %s: %s; switch chip not managed (plans still compiled for status)", BD->model, BD->asic_reason ? BD->asic_reason : "no supported ASIC");
	chip *np = chip_ml2();
	if (!np) { LOG(LOG_ERR,"ML2 allocation failed"); return 1; }
	int capable = BD->known && BD->asic_driver;
	if (active && capable) {
		E.chip = np; E.shadow = 0;
		l2dev_init(&L2, np, NULL);
		L2.native = l2nl_exec;
		L2.logpath = "/var/run/l2ctl/watch.log";
		L2.plan_live = plan_live;
		/* Authenticated management-link transport; the existing cut thread owns delivery. */
		L2.cut = cut_xport_ml2();
		E.l2 = &L2;
		TG.chip = np; TG.local4 = l2nl_local4;
		E.tguard = &TG;
		LOG(LOG_NOTICE, "active mode: switchd owns the switch chip (l2-control replaced; state in /var/run/l2ctl)");
	}
	else {
		if (active) LOG(LOG_WARNING, "active mode unavailable: board has no supported ASIC");
		E.chip = chip_shadow();
		E.chip->hello(E.chip);
		E.chip->asic_cmd = capable && np->hello(np) == 0 && np->asic_cmd;
		E.shadow = 1;
	}
	uloop_init();
	/* the NPU may not be up yet: the tick connects it, status has stp_fast_ready */
	if (!E.shadow) fast_stp_start(&E);
	signal(SIGPIPE, SIG_IGN);
	uloop_signal_add(&hup_sig);
	uloop_signal_add(&term_sig);
	ubus_up();
	/* npud announces in_use changes; the current set is read once */
	ubus_register_event_handler(ctx, &ppt_ev, "npud.passthrough");
	ubus_register_event_handler(ctx, &sqm_ev, "npud.sqm");
	if (nl_open()) LOG(LOG_ERR, "netlink: %s", strerror(errno));
	schedule("start", 0, 1);
	brnf_gen_open();
	ppt_query();
	sqm_query();
	uloop_timeout_set(&drift_t, drift_s * 1000);
	if (!E.shadow) {
		chan_w.down = 1; chan_w.delay_ms = 500;   /* not heard yet: a failed probe is no outage, the next follows in 1 s */
		uloop_timeout_set(&tick_t, 1000); uloop_timeout_set(&ident_t, 0);
		MC.changed = mc_changed;
		uloop_timeout_set(&lif_t, LIFM_SETTLE * 1000);
		LC.chip = E.chip; LC.sections = led_sections;
		ledctl_cron_drop(rc_restart);
		/* status lamp: npud's readiness arrives as events, its current value is read once */
		bl_start = now_mono();
		ubus_register_event_handler(ctx, &npud_ev, "npud.boot");
		boot_npud_query();
		chan_probe_on_npud();
		boot_ifaces();
		led_owners();
		boot_eval();
		led_gen_open();
		uloop_timeout_set(&led_t, 60000);
		if (mcsd_start(&MC)) LOG(LOG_ERR, "mcsnoop: tx socket: %s", strerror(errno));
		pthread_t ct;
		if (L2.cut && !pipe(cut_pipe) && pthread_create(&ct, NULL, cut_thread, NULL) == 0) {
			for (int i = 0; i < 2; i++) { fcntl(cut_pipe[i], F_SETFD, FD_CLOEXEC); fcntl(cut_pipe[i], F_SETFL, O_NONBLOCK); }
			pthread_detach(ct);
			cut_fd.fd = cut_pipe[0];
			uloop_fd_add(&cut_fd, ULOOP_READ);
		} else LOG(LOG_ERR, "stpcut: no cut thread, STP blocking follows the reconcile only");
	}
	arena_use(NULL);          /* callbacks bring their own arenas; a stray allocation aborts */
	uloop_run();
	uloop_done();
	if (L2.cut) L2.cut->close(L2.cut);
	ubus_free(ctx);
	return 0;
}
