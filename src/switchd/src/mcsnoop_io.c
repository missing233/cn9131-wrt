/* IGMP/MLD snooping daemon (active mode). TX uses PACKET_QDISC_BYPASS so dev_direct_xmit skips the
 * l2port egress hook on hardware-only ports. */
#include "mcsnoop_io.h"
#include "board.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <syslog.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <net/ethernet.h>
#include <linux/filter.h>
#include <linux/if_packet.h>
#include <sys/socket.h>

#define CONF "/var/run/l2ctl/mcsnoop.conf"
#define STATEF "/var/run/l2ctl/mcsnoop.state"
#define SNAP 2048
#define RATE 200

static struct sock_filter code[] = {
	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x0800, 0, 3),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 23),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 2, 3, 4),
	BPF_STMT(BPF_RET | BPF_K, 0),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x86dd, 1, 0),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x8100, 0, 1),
	BPF_STMT(BPF_RET | BPF_K, SNAP),
	BPF_STMT(BPF_RET | BPF_K, 0),
};
static char *slurp(const char *p)
{
	FILE *f = fopen(p, "r");
	if (!f) return NULL;
	size_t cap = 4096, n = 0; char *b = malloc(cap);
	size_t k;
	while ((k = fread(b + n, 1, cap - n - 1, f)) > 0) { n += k; if (n + 1 >= cap) { cap *= 2; b = realloc(b, cap); } }
	fclose(f); b[n] = 0;
	return b;
}
static void wfile(const char *p, const char *s)
{
	char tmp[256]; snprintf(tmp, sizeof tmp, "%s.new", p);
	FILE *f = fopen(tmp, "w");
	if (!f) return;
	fputs(s, f);
	if (fclose(f) == 0) rename(tmp, p);
}
static void close_socks(mcsd *d)
{
	for (int i = 0; i < d->nrx; i++) { uloop_fd_delete(&d->rx[i].u); close(d->rx[i].u.fd); }
	d->nrx = 0;
}
static void stop(mcsd *d)
{
	close_socks(d);
	mcs_free(d->s); mcs_free(d->prev); d->s = d->prev = NULL;
	mcs_cfg_free(d->cfg); mcs_cfg_free(d->prev_cfg); d->cfg = d->prev_cfg = NULL;
	free(d->text); d->text = NULL;
	unlink(STATEF);
}
static void write_state(mcsd *d)
{
	if (!d->s) return;
	char *t = mcs_state_text(d->s, (double)time(NULL), (double)time(NULL), d->hash);
	wfile(STATEF, t);
	free(t);
	d->last_write = time(NULL);
	d->dirty = 0;
}
static int tx_allowed(const char *n) { return BD && bd_asic(BD, n) > 0; }
static void send_all(mcsd *d, mcs_txlist *tx)
{
	for (int i = 0; i < tx->n; i++) {
		if (!tx_allowed(tx->v[i].dev)) { syslog(LOG_WARNING, "mcsnoop: TX refused on %s: not an ASIC front port", tx->v[i].dev); continue; }
		unsigned idx = if_nametoindex(tx->v[i].dev);
		if (!idx) continue;
		struct sockaddr_ll a; memset(&a, 0, sizeof a);
		a.sll_family = AF_PACKET; a.sll_ifindex = (int)idx; a.sll_halen = 6; memcpy(a.sll_addr, tx->v[i].frame, 6);
		if (sendto(d->txfd, tx->v[i].frame, tx->v[i].len, 0, (struct sockaddr *)&a, sizeof a) < 0)
			syslog(LOG_WARNING, "mcsnoop: TX %s failed: %s", tx->v[i].dev, strerror(errno));
	}
	mcs_txlist_clear(tx);
}
static void rx_cb_body(struct uloop_fd *u, unsigned int ev);
static void rx_cb(struct uloop_fd *u, unsigned int ev)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	rx_cb_body(u, ev);
	arena_use(old);
	arena_free(ar);
}
static void rx_cb_body(struct uloop_fd *u, unsigned int ev)
{
	mcsd_rx *r = container_of(u, mcsd_rx, u);
	mcsd *d = r->d;
	for (int j = 0; j < 64; j++) {
		unsigned char buf[SNAP];
		char cbuf[CMSG_SPACE(sizeof(struct tpacket_auxdata))];
		struct iovec iov = { buf, sizeof buf };
		struct msghdr m; memset(&m, 0, sizeof m);
		m.msg_iov = &iov; m.msg_iovlen = 1; m.msg_control = cbuf; m.msg_controllen = sizeof cbuf;
		ssize_t n = recvmsg(u->fd, &m, MSG_DONTWAIT);
		if (n < 0) break;
		if (n < 14) continue;
		if (++r->count > RATE) { r->dropped++; continue; }
		int has = 0, tci = -1;
		for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
			if (c->cmsg_level == SOL_PACKET && c->cmsg_type == PACKET_AUXDATA) {
				struct tpacket_auxdata *x = (struct tpacket_auxdata *)CMSG_DATA(c);
				if (x->tp_status & TP_STATUS_VLAN_VALID) { tci = x->tp_vlan_tci; has = 1; }
			}
		if (!d->s) continue;
		mcs_txlist tx = { 0 };
		const char *kind;
		if (mcs_rx(d->s, r->dev, has, tci, buf, (size_t)n, (double)time(NULL), &tx, &kind)) d->dirty = 1;
		send_all(d, &tx);
		free(tx.v);
	}
	if (d->dirty) { write_state(d); if (d->changed) d->changed(d->ud); }
}
static int open_rx(const char *dev)
{
	unsigned idx = if_nametoindex(dev);
	if (!idx) return -1;
	int s = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ETH_P_ALL));
	if (s < 0) return -1;
	struct sockaddr_ll a; memset(&a, 0, sizeof a);
	a.sll_family = AF_PACKET; a.sll_protocol = htons(ETH_P_ALL); a.sll_ifindex = (int)idx;
	int one = 1;
	struct sock_fprog prog = { sizeof code / sizeof code[0], code };
	if (setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof prog) < 0 || setsockopt(s, SOL_PACKET, PACKET_AUXDATA, &one, sizeof one) < 0 ||
	    bind(s, (struct sockaddr *)&a, sizeof a) < 0) { close(s); return -1; }
#ifdef PACKET_IGNORE_OUTGOING
	setsockopt(s, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one, sizeof one);
#endif
	return s;
}
/* config check: on a change, new snooper (adopting the old state) and reopened RX sockets */
void mcsd_check(mcsd *d)
{
	char *text = slurp(CONF);
	if (text && d->text && !strcmp(text, d->text)) { free(text); return; }
	if (!text && !d->text) return;
	const char *why = NULL;
	mcs_cfg *cfg = text ? mcs_parse_config(text, &why) : NULL;
	if (text && !cfg) syslog(LOG_WARNING, "mcsnoop: configuration rejected: %s", why);
	if (!cfg || cfg->nvl == 0) { mcs_cfg_free(cfg); stop(d); free(text); return; }
	if (d->text) syslog(LOG_NOTICE, "mcsnoop: configuration changed");
	for (int i = 0; i < cfg->ndev; i++) if (!cfg->devs[i].has_mac) {
		char p[96]; snprintf(p, sizeof p, "/sys/class/net/%s/address", cfg->devs[i].dev);
		char *a = slurp(p);
		if (a && strlen(a) >= 17) { int ok = 1; unsigned v[6]; if (sscanf(a, "%2x:%2x:%2x:%2x:%2x:%2x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6) ok = 0; if (ok) { for (int k = 0; k < 6; k++) cfg->devs[i].mac[k] = (unsigned char)v[k]; cfg->devs[i].has_mac = 1; } }
		free(a);
	}
	mcs *s = mcs_new(cfg, 1024);
	if (d->s) { int n = mcs_adopt(s, d->s); if (n > 0) syslog(LOG_NOTICE, "mcsnoop: kept %d group(s) across the configuration change", n); }
	mcs_free(d->prev); mcs_cfg_free(d->prev_cfg);
	d->prev = NULL; d->prev_cfg = NULL;
	mcs_free(d->s); mcs_cfg_free(d->cfg);
	d->s = s; d->cfg = cfg;
	free(d->text); d->text = text;
	mcs_hash(text, d->hash);
	close_socks(d);
	const char *names[64];
	int n = mcs_listen_devs(cfg, names, 64);
	char list[512] = "";
	for (int i = 0; i < n && d->nrx < MCSD_MAXRX; i++) {
		int fd = open_rx(names[i]);
		if (fd < 0) { syslog(LOG_ERR, "mcsnoop: %s: %s", names[i], strerror(errno)); continue; }
		mcsd_rx *r = &d->rx[d->nrx++];
		memset(r, 0, sizeof *r);
		r->d = d; snprintf(r->dev, sizeof r->dev, "%s", names[i]);
		r->u.fd = fd; r->u.cb = rx_cb;
		uloop_fd_add(&r->u, ULOOP_READ);
		size_t l = strlen(list); snprintf(list + l, sizeof list - l, "%s%s", l ? " " : "", names[i]);
	}
	syslog(LOG_NOTICE, "mcsnoop: snooping VLAN(s) on %s", n ? list : "(no trapped ports)");
	d->dirty = 1;
	write_state(d);
}
static void tick_cb_body(struct uloop_timeout *t);
static void tick_cb(struct uloop_timeout *t)
{
	arena *ar = arena_new(), *old = arena_use(ar);
	tick_cb_body(t);
	arena_use(old);
	arena_free(ar);
}
static void tick_cb_body(struct uloop_timeout *t)
{
	mcsd *d = container_of(t, mcsd, tick);
	d->ticks++;
	for (int i = 0; i < d->nrx; i++) {
		if (d->rx[i].dropped) syslog(LOG_WARNING, "mcsnoop: %s: %u frames over the rate limit dropped", d->rx[i].dev, d->rx[i].dropped);
		d->rx[i].count = d->rx[i].dropped = 0;
	}
	if (d->s) {
		mcs_txlist tx = { 0 };
		if (mcs_tick(d->s, (double)time(NULL), &tx)) d->dirty = 1;
		send_all(d, &tx);
		free(tx.v);
		if (d->dirty || time(NULL) - d->last_write >= 5) { int ch = d->dirty; write_state(d); if (ch && d->changed) d->changed(d->ud); }
	}
	if (d->ticks % 2 == 0) mcsd_check(d);
	uloop_timeout_set(t, 1000);
}
int mcsd_start(mcsd *d)
{
	d->txfd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
	if (d->txfd < 0) return -1;
	int one = 1;
	if (setsockopt(d->txfd, SOL_PACKET, PACKET_QDISC_BYPASS, &one, sizeof one) < 0) { close(d->txfd); d->txfd = -1; return -1; }
	d->tick.cb = tick_cb;
	uloop_timeout_set(&d->tick, 1000);
	mcsd_check(d);
	return 0;
}
void mcsd_stop(mcsd *d) { uloop_timeout_cancel(&d->tick); stop(d); if (d->txfd >= 0) close(d->txfd); d->txfd = -1; }
