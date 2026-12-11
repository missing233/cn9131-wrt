/* The uloop thread collects events and answers ubus from snapshots the worker publishes; the worker
 * runs all control code serially, since an NPU channel transfer takes ~0.4 s. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "daemon.h"
#include "bootready.h"
#include "io_sys.h"
#include "nl.h"
#include "ml2io.h"
#include "npuns.h"
#include "passthrough.h"
#include "espmap.h"
#include "hostaddr.h"
#include "perpkt.h"
#include "sqm_npu.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <libubox/blobmsg_json.h>
#include <libubox/uloop.h>
#include <libubus.h>
#include <netdb.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/klog.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

enum { J_TICK = 1, J_RECOVER = 2, J_OFF = 4, J_RSS = 8, J_SFP_APPLY = 16, J_SFP_STATUS = 32, J_WATCH = 64, J_RELOAD = 128, J_ACK = 256, J_STOP = 512, J_LINK = 1024,
       J_STEER = 2048, J_STEER_HITS = 4096, J_SFP_SPEED = 8192, J_SQM = 16384 };

static npud_ctx X;
static struct ubus_context *ubus;
static pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static unsigned jobs;
static int pipefd[2];
static lt *pub_rss, *pub_sfp, *pub_usfp, *pub_chan, *pub_conf, *pub_steer, *pub_ppt, *pub_sqmsw;   /* published by the worker (copies, under mtx) */
static int worker_done;
static int pub_npu_missing;   /* X.npu_missing as of the last publish */
static int check_interval = 10, watch_interval = 15, rss_quiet_ms = 3000;
static double sfp_boot_until;
static int spd_wake_ms;   /* worker -> uloop: next NPU cage speed step (under mtx) */
static int rss_pending = 1, steer_pending = 1;
static char last_ident[96];

static void post(unsigned j) { pthread_mutex_lock(&mtx); jobs |= j; pthread_cond_signal(&cond); pthread_mutex_unlock(&mtx); }
static lt *pub_get(lt *const *p) { pthread_mutex_lock(&mtx); lt *v = lt_copy(*p); pthread_mutex_unlock(&mtx); return v; }

static double h_uptime(npud_ctx *x)
{
	lt *s = npud_read(x, "/proc/uptime");
	double u = 0;
	if (lt_isstr(s)) u = atof(lt_s(s));
	lt_unref(s);
	return u;
}
static lt *h_kmsg(npud_ctx *x)
{
	int n = klogctl(10, NULL, 0);
	if (n <= 0) return NULL;
	char *b = malloc((size_t)n + 1);
	int r = klogctl(3, b, n);
	if (r < 0) { free(b); return NULL; }
	b[r] = 0;
	lbuf o; lb_init(&o);
	for (char *line = strtok(b, "\n"); line; line = strtok(NULL, "\n")) {
		if (line[0] == '<') { char *e = strchr(line, '>'); if (e) line = e + 1; }
		lb_adds(&o, line); lb_addc(&o, '\n');
	}
	free(b);
	return lb_lt(&o);
}
static int h_npu_link(npud_ctx *x)
{
	const char *addr = conf_gets(x->cf, "watchdog", "npu_addr", NULL);
	if (!addr || !*addr) return strstr(x->chan.last_error, "No such file") == NULL;   /* device present: x86 side fine */
	char host[128], port[16] = "22";
	snprintf(host, sizeof(host), "%s", addr);
	char *c = strrchr(host, ':');
	if (c && !strchr(c + 1, ']') && strchr(host, '.') ) { *c = 0; snprintf(port, sizeof(port), "%s", c + 1); }
	struct addrinfo hints = { .ai_socktype = SOCK_STREAM }, *ai = NULL;
	if (getaddrinfo(host, port, &hints, &ai) || !ai) return 0;
	int fd = socket(ai->ai_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
	struct timeval tv = { .tv_sec = 2 };
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	int ok = fd >= 0 && connect(fd, ai->ai_addr, ai->ai_addrlen) == 0;
	if (fd >= 0) close(fd);
	freeaddrinfo(ai);
	return ok;
}
static void h_reboot(npud_ctx *x)
{
	sync();
	pid_t p = fork();
	if (p == 0) { execl("/sbin/reboot", "reboot", (char *)NULL); _exit(127); }
}
static void h_syslog(npud_ctx *x, int prio, const char *msg) { syslog(prio, "%s", msg); }
static lt *h_xfrm(npud_ctx *x) { return xfrm_policy_dump(); }

static void publish(void)
{
	lt *r = rss_status(&X), *s = X.sfp ? lt_copy(X.sfp) : NULL, *u = usfpd_status(&X), *c = npuchan_status(&X.chan), *cf = conf_describe(X.cf), *st = steer_status(&X);
	pthread_mutex_lock(&mtx);
	lt *o[6] = { pub_rss, pub_sfp, pub_usfp, pub_chan, pub_conf, pub_steer };
	pub_rss = r; pub_sfp = s; pub_usfp = u; pub_chan = c; pub_conf = cf; pub_steer = st;
	pub_npu_missing = X.npu_missing;
	pthread_mutex_unlock(&mtx);
	for (int i = 0; i < 6; i++) lt_unref(o[i]);
	char b = 'p';
	if (write(pipefd[1], &b, 1) < 0) {}
}

/* sqm_set / sqm_clear (npu.qos): the uloop thread queues them with the deferred request's slot; the
 * worker updates the request table, runs a tick and answers from its evaluation. */
#define SQM_DEFER 16
static struct ubus_request_data sqm_defer[SQM_DEFER];
static int sqm_busy[SQM_DEFER];   /* uloop thread */
static lt *sqm_ops, *sqm_done;    /* under mtx: [{slot, set, msg}], [{slot, reply}] */

/* Start-up: the requests npu.qos made before npud ran (sqm starts first) */
static void sqm_load(void)
{
	int ok;
	lt *names = io_q1(X.io, "dir", SQM_REQ_DIR, &ok), *secs = X.io->sections(X.io, "sqm", "queue");
	lt_sort_strings(names);
	for (size_t i = 1; i <= lt_len(names); i++) {
		const char *n = lt_s(lt_geti(names, (double)i));
		size_t l = strlen(n);
		if (l < 6 || strcmp(n + l - 5, ".json")) continue;
		char p[300], name[64]; snprintf(p, sizeof(p), "%s/%s", SQM_REQ_DIR, n); snprintf(name, sizeof(name), "%.*s", (int)(l - 5), n);
		lt *t = X.io->read(X.io, p), *req = lt_isstr(t) ? lt_json_parse(lt_s(t), lt_slen(t)) : NULL;
		sqm_req_boot(req, name, secs);
		lt_unref(t); lt_unref(req);
	}
	lt_unref(names); lt_unref(secs);
}
static lt *sqm_reply(int ok, lt *err_or_warnings)
{
	lt *t = lt_tab();
	lt_set(t, "ok", lt_bool(ok));
	lt_set(t, ok ? "warnings" : "error", err_or_warnings);
	return t;
}
static void sqm_finish(lt *done, const lt *op, lt *reply)
{
	lt *d = lt_tab();
	lt_set(d, "slot", lt_copy(lt_get(op, "slot"))); lt_set(d, "reply", reply);
	lt_push(done, d);
}
/* Takes the queued requests into the table; refusals of the translation are answered at once. */
static lt *sqm_intake(lt *done)
{
	pthread_mutex_lock(&mtx);
	lt *ops = sqm_ops; sqm_ops = NULL;
	pthread_mutex_unlock(&mtx);
	lt *secs = X.io->sections(X.io, "sqm", "queue"), *wait = lt_tab();
	for (size_t i = 1; i <= lt_len(ops); i++) {
		lt *op = lt_geti(ops, (double)i), *msg = lt_get(op, "msg"), *err = NULL;
		if (lt_truthy(lt_get(op, "set")) && sqm_req_set(msg, secs, &err)) { sqm_finish(done, op, sqm_reply(0, err)); continue; }
		if (!lt_truthy(lt_get(op, "set"))) sqm_req_clear(lt_gets(msg, "dev") ? lt_gets(msg, "dev") : "");
		lt_push(wait, lt_ref(op));
	}
	sqm_view_set(NULL);
	lt_unref(ops); lt_unref(secs);
	return wait;
}
/* After the tick: a request the evaluation did not make active is refused and dropped. */
static void sqm_answer(lt *wait, lt *done)
{
	for (size_t i = 1; i <= lt_len(wait); i++) {
		lt *op = lt_geti(wait, (double)i);
		const char *dev = lt_gets(lt_get(op, "msg"), "dev");
		if (!lt_truthy(lt_get(op, "set"))) { sqm_finish(done, op, sqm_reply(1, lt_tab())); continue; }
		lt *v = lt_get(sqm_view(), dev);
		if (v && !strcmp(lt_gets(v, "state"), "active")) { sqm_finish(done, op, sqm_reply(1, lt_copy(lt_get(v, "warnings")))); continue; }
		/* not there yet (session, tunnel, NPU channel): kept and applied when it is */
		if (v && !strcmp(lt_gets(v, "state"), "pending")) {
			lt *w = lt_copy(lt_get(v, "warnings"));
			if (!w) w = lt_tab();
			lt_push(w, lt_strf("pending: %s", lt_gets(v, "reason")));
			sqm_finish(done, op, sqm_reply(1, w));
			continue;
		}
		sqm_finish(done, op, sqm_reply(0, v ? lt_copy(lt_get(v, "reason")) : lt_str("npu shaping unavailable")));
		sqm_req_clear(dev);
	}
	lt *boot = sqm_req_boot_report();
	for (size_t i = 1; i <= lt_len(boot); i++) syslog(LOG_WARNING, "sqm: %s", lt_s(lt_geti(boot, (double)i)));
	lt_unref(boot);
	if (lt_len(done)) {
		pthread_mutex_lock(&mtx);
		if (!sqm_done) sqm_done = lt_tab();
		for (size_t i = 1; i <= lt_len(done); i++) lt_push(sqm_done, lt_ref(lt_geti(done, (double)i)));
		pthread_mutex_unlock(&mtx);
		char b = 'q';
		if (write(pipefd[1], &b, 1) < 0) {}
	}
}

/* Session rebuild after a channel loss starts at 2 s and doubles up to 60 s. An unanswered
 * AGNIC exchange holds the worker for the 20 s npuctl timeout, so the wait after an
 * attempt is also at least twice its duration: the worker stays free two thirds of an outage. */
/* written by the sysupgrade hook and the first-boot NPU check (flash-npu-22.sh), removed by npu-flash */
#define NPU_FLASH_FAILED "/etc/npu/npu-flash-failed"
#define RECOVER_FIRST_S 2
#define RECOVER_MAX_S 60
static double boot_next;
static int boot_gap = RECOVER_FIRST_S, boot_rc;
static int accel_waits;   /* accel failed on the channel (accel_run rc 2): recover once it is up */

static void session_reset(void) { boot_next = 0; boot_gap = RECOVER_FIRST_S; }

static void session_recover(void)
{
	if (X.chan.up) { session_reset(); boot_rc = 0; return; }
	if (!lt_truthy(lt_get(board_active(), "npu_present"))) return;
	double start = h_uptime(&X);
	if (start < boot_next) return;
	int rc = ml2_bootstrap();
	double end = h_uptime(&X), wait = boot_gap;
	if (wait < 2 * (end - start)) wait = 2 * (end - start);
	if (wait > RECOVER_MAX_S) wait = RECOVER_MAX_S;
	boot_next = end + wait;
	if (boot_gap < RECOVER_MAX_S) boot_gap *= 2;
	if (rc && rc != boot_rc) syslog(LOG_WARNING, "ml2: session recovery failed: %d", rc);
	else if (!rc && boot_rc) syslog(LOG_NOTICE, "ml2: session recovery succeeded");
	boot_rc = rc;
	/* A waiting accel run sends nothing, so the new session is probed here. */
	if (!rc) {
		lt *out = NULL;
		npuchan_run(&X.chan, "probe", NULL, &out);
		lt_unref(out);
		if (X.chan.up && accel_waits) post(J_RECOVER);
	}
}

static void identity_check(void)
{
	session_recover();
	char id[96] = "";
	if (X.chan.up) snprintf(id, sizeof(id), "%s:%s:%s", X.chan.boot, X.chan.pid, X.chan.start);
	if (id[0] && strcmp(id, last_ident)) {
		if (last_ident[0]) syslog(LOG_NOTICE, "USFP identity changed (%s -> %s): re-applying RSS, steering and SFP settings", last_ident, id);
		snprintf(last_ident, sizeof(last_ident), "%s", id);
		/* the firmware this NPU boot runs; a mismatch is reported, never flashed */
		if (npuchan_version(&X.chan)) syslog(LOG_WARNING, "NPU firmware version not readable over the NPU channel");
		else {
			/* the NPU booted the version a recorded flash failure was for (the flash did land) */
			if (npuchan_flash_void(&X.chan)) {
				if (unlink(NPU_FLASH_FAILED) && errno != ENOENT) syslog(LOG_ERR, "%s: remove failed: %s", NPU_FLASH_FAILED, strerror(errno));
				syslog(LOG_NOTICE, "NPU runs firmware %s: the failed flash record for it is void, removed", X.chan.running_version);
			}
			if (X.chan.expect_version[0] && strcmp(X.chan.running_version, X.chan.expect_version))
				syslog(LOG_ERR, "NPU runs firmware %s, this image carries %s: NPU fastpath not trusted; from the serial console: npu-flash, then reboot",
				       X.chan.running_version, X.chan.expect_version);
		}
		X.rss_reconcile = 1;
		X.steer_reconcile = 1;
		/* A new USFP process has a new hardware next-hop table and no project LIFs. */
		static const char *const resync[] = { "bondnh", "vlif" };
		for (size_t i = 0; i < sizeof resync / sizeof *resync; i++) {
			char path[80]; snprintf(path, sizeof path, "/sys/module/npu/parameters/%s_resync", resync[i]);
			FILE *reset = fopen(path, "w");
			if (reset) {
				int failed = fputs("1\n", reset) == EOF;
				if (fclose(reset)) failed = 1;
				if (failed) syslog(LOG_ERR, "%s: resync failed", resync[i]);
			} else if (errno != ENOENT) syslog(LOG_ERR, "%s: resync open failed: %s", resync[i], strerror(errno));
		}
		rss_pending = 1; steer_pending = 1;
		/* a new USFP brings the NPU ports up at their init speed */
		for (size_t i = 0; i < sizeof X.spd / sizeof *X.spd; i++) X.spd[i].applied.speed = 0;
		pthread_mutex_lock(&mtx); jobs |= J_SFP_APPLY | J_SFP_SPEED; pthread_mutex_unlock(&mtx);
		char b = 'r';   /* ask the uloop thread to schedule the RSS job after quiet links */
		if (write(pipefd[1], &b, 1) < 0) {}
	}
}

/* Master switch off: offloaded SAs get a soft expire so charon rekeys them in software (a deleted
 * SA is never re-established) and steering rules are withdrawn. On: nothing is torn down; the next
 * rekey goes back to hardware. */
static int master_last = -1;
static void accel_master_follow(void)
{
	int on = strcmp(conf_gets(X.cf, "accel", "offload", "1"), "0") != 0;
	if (on == master_last) return;
	int first = master_last < 0;
	master_last = on;
	if (on) {
		if (!first) syslog(LOG_NOTICE, "acceleration switch on: IPsec offload and steering resume with the next SA negotiation");
		steer_pending = 1;
		if (!first) post(J_STEER);   /* the steering plan is re-applied in the next round, not at the next policy event */
		return;
	}
	int expired = xfrm_expire_offloaded();
	if (steer_switch_off(&X)) syslog(LOG_ERR, "acceleration switch off: steer restore failed");
	if (expired < 0) syslog(LOG_ERR, "acceleration switch off: IPsec SA dump failed, offloaded SAs not expired");
	else syslog(LOG_NOTICE, "acceleration switch off: IPsec offload disabled, %d offloaded SA(s) soft-expired for rekey in software; connections with hw_offload=yes will not re-establish until the switch is on", expired);
}

/* Passthrough round (all rule kinds); the snapshot keeps what the page shows, not agent command text */
static void ppt_publish(void)
{
	ppt_facts f = ppt_sysfs; f.ud = &X;   /* tunnel() reads through the daemon I/O */
	lt *p = passthrough_step(&X, &f);
	size_t it = 0; lt *k, *v;
	while (lt_next(p, &it, &k, &v)) passthrough_strip(v);
	pthread_mutex_lock(&mtx);
	lt *o = pub_ppt; pub_ppt = p;
	pthread_mutex_unlock(&mtx);
	lt_unref(o);
}

static void *worker(void *arg)
{
	for (;;) {
		pthread_mutex_lock(&mtx);
		while (!jobs) pthread_cond_wait(&cond, &mtx);
		unsigned j = jobs; jobs = 0;
		pthread_mutex_unlock(&mtx);
		/* the RSS reconcile compares mode/mask/identity with the applied ones; reload rewrites nothing by itself */
		if (j & J_RELOAD) { conf_reload(X.cf); rss_pending = 1; steer_pending = 1; accel_gate_reapply(); }
		lt *sqm_done_now = lt_tab(), *sqm_wait = (j & J_SQM) ? sqm_intake(sqm_done_now) : NULL;
		if (sqm_wait) j |= J_TICK;
		int was_missing = X.npu_missing;
		if (!npumod_check(&X)) {
			/* nothing to withdraw or restore: every target of those writes is in npu.ko */
			sqm_answer(sqm_wait, sqm_done_now); lt_unref(sqm_wait); lt_unref(sqm_done_now);
			publish();
			if (j & J_STOP) { pthread_mutex_lock(&mtx); worker_done = 1; pthread_mutex_unlock(&mtx); char b = 's'; if (write(pipefd[1], &b, 1) < 0) {} return NULL; }
			continue;
		}
		if (was_missing) {
			j |= J_RECOVER | J_SFP_APPLY;
			rss_pending = 1; steer_pending = 1; X.rss_reconcile = 1; X.steer_reconcile = 1;
			char b = 'r';
			if (write(pipefd[1], &b, 1) < 0) {}
		}
		if (j & (J_OFF | J_STOP)) {
			io_sys_set_action(X.io, "off");
			if (accel_run(X.io, &X.ap, "off")) syslog(LOG_ERR, "withdraw on stop failed");
			if (rss_restore_all(&X)) syslog(LOG_ERR, "RSS restore on stop failed");
			if (steer_restore(&X)) syslog(LOG_ERR, "steer restore on stop failed");
			/* what the NPU still shapes after the withdraw: none unless it failed (npud.sqm on publish) */
			lt *ssw = lt_copy(sqm_view_switch());
			pthread_mutex_lock(&mtx);
			lt *o = pub_sqmsw; pub_sqmsw = ssw;
			pthread_mutex_unlock(&mtx);
			lt_unref(o);
			if (j & J_STOP) { sqm_answer(sqm_wait, sqm_done_now); lt_unref(sqm_wait); lt_unref(sqm_done_now); publish(); pthread_mutex_lock(&mtx); worker_done = 1; pthread_mutex_unlock(&mtx); char b = 's'; if (write(pipefd[1], &b, 1) < 0) {} return NULL; }
		} else if (j & (J_RECOVER | J_TICK | J_LINK)) {
			if (j & J_LINK) session_reset();
			/* A recover drops the backoff file: mvmgmt0 returning lifts only a channel gate
			 * (accel_waits), never the 2^n backoff of another failure. */
			int recover = (j & J_RECOVER) || (accel_waits && (X.chan.up || (j & J_LINK)));
			io_sys_set_action(X.io, recover ? "recover" : "tick");
			int rc = accel_run(X.io, &X.ap, recover ? "recover" : "tick");
			/* Switching off closes the usfp gate before the soft expire, or charon installs the rekeyed SA
			 * while the gate is still open. */
			accel_master_follow();
			accel_waits = rc == 2 || (accel_waits && !recover);
			identity_check();
			ppt_publish();
			lt *ssw = lt_copy(sqm_view_switch());
			pthread_mutex_lock(&mtx);
			lt *o = pub_sqmsw; pub_sqmsw = ssw;
			pthread_mutex_unlock(&mtx);
			lt_unref(o);
			/* after accel_run: the map follows the bindings it made */
			espmap_step(&X, ESPMAP_PATH);
			/* an address change kicks a tick (NLE_ADDR); a new USFP is caught by the status compare */
			lt *ha = nl_addrs();
			hostaddr_step(&X, ha);
			lt_unref(ha);
			lt *sw = X.io->ubus(X.io, "switchd", "facts");
			bridge_esp_step(BRIDGE_ESP_PATH, sw);
			lt_unref(sw);
		}
		if (j & J_WATCH) { int iv = usfpd_tick(&X); if (iv > 0) watch_interval = iv; identity_check(); }
		int rss_ran = 0;
		if (((j & J_RSS) && rss_pending) || ((j & (J_RSS | J_STEER)) && steer_pending)) {
			char id[96] = "";
			lt *out = NULL;
			if (npuchan_run(&X.chan, "probe", NULL, &out) == 0) snprintf(id, sizeof(id), "%s:%s:%s", X.chan.boot, X.chan.pid, X.chan.start);
			lt_unref(out);
			/* steering after RSS: both write C2 under the same transaction lock, RSS first restores the table */
			if (rss_pending && (j & J_RSS)) {
				rss_ran = 1;
				if (!rss_reconcile(&X, id[0] ? id : NULL)) rss_pending = 0;
				else { char b = 'r'; if (write(pipefd[1], &b, 1) < 0) {} }
			}
			if (steer_pending) {
				if (!steer_reconcile(&X, id[0] ? id : NULL)) steer_pending = 0;
				else { char b = 'r'; if (write(pipefd[1], &b, 1) < 0) {} }
			}
		}
		if (rss_ran) {
			int ok;
			lt *s1 = rss_status_text(&X, "rssctl", &ok), *s2 = rss_status_text(&X, "prsctl", &ok);
			if (!X.rss) X.rss = lt_tab();
			lt *st = lt_tab(); lt_set(st, "rssctl", s1); lt_set(st, "prsctl", s2);
			lt_set(X.rss, "status", st);
		}
		if (j & J_STEER_HITS) steer_hits(&X);
		if (j & (J_SFP_APPLY | J_SFP_STATUS)) { lt_unref(sfpd_status(&X, (j & J_SFP_APPLY) != 0)); }
		if (j & J_SFP_SPEED) {
			double w = sfpd_speed(&X);
			pthread_mutex_lock(&mtx); spd_wake_ms = w > 0 ? (int)(w * 1000) + 50 : 0; pthread_mutex_unlock(&mtx);
			char b = 'S';
			if (write(pipefd[1], &b, 1) < 0) {}
		}
		if (j & J_ACK) usfpd_ack(&X);
		sqm_answer(sqm_wait, sqm_done_now); lt_unref(sqm_wait); lt_unref(sqm_done_now);
		publish();
	}
}

static struct uloop_timeout t_debounce, t_check, t_watch, t_rss, t_sfp, t_steer, t_spd;
static void on_spd(struct uloop_timeout *t) { post(J_SFP_SPEED); }
/* a link event: the NPU cage speed step follows shortly (carrier, admin state) */
static void spd_soon(void) { int64_t r = uloop_timeout_remaining64(&t_spd); if (r < 0 || r > 200) uloop_timeout_set(&t_spd, 200); }
static void kick(void) { uloop_timeout_set(&t_debounce, 300); }
static void on_debounce(struct uloop_timeout *t) { post(J_TICK); }
static void on_check(struct uloop_timeout *t) { post(J_TICK); uloop_timeout_set(t, check_interval * 1000); }
static void on_watch(struct uloop_timeout *t) { post(J_WATCH); uloop_timeout_set(t, watch_interval * 1000); }
static void on_rss(struct uloop_timeout *t) { post(J_RSS); }
static void on_steer(struct uloop_timeout *t) { post(J_STEER); }
static void on_sfp(struct uloop_timeout *t)
{
	lt *s = pub_get(&pub_sfp);
	int ok = lt_truthy(lt_get(s, "ok"));
	lt_unref(s);
	if (!ok && time(NULL) < sfp_boot_until) { post(J_SFP_APPLY); uloop_timeout_set(t, 20000); return; }
	/* the agent re-reads module pages; this keeps the kernel EEPROM cache (ethtool -m) in step */
	post(J_SFP_STATUS); uloop_timeout_set(t, 5000);
}

static struct uloop_fd nlfd, nlnsfd, xfrmfd;
static int mgmt_running = -1;
/* xfrm policy changes come in bursts (strongSwan installs several per child SA): one plan per burst */
static void on_xfrm(struct uloop_fd *u, unsigned int ev)
{
	if (xfrm_events_read(u->fd)) { steer_pending = 1; uloop_timeout_set(&t_steer, 300); }
}
static void mgmt_state(int running)
{
	/* ML2 frames ride on mvmgmt0: retry the channel when it runs again, not at the next backoff step */
	if (running == 1 && mgmt_running != 1) post(J_LINK);
	mgmt_running = running;
}
static void on_netlink(struct uloop_fd *u, unsigned int ev)
{
	int running = mgmt_running;
	/* mvmgmt0 is followed here only while it is still in the default namespace (no private one) */
	int m = nl_events_read(u->fd, nlnsfd.fd >= 0 ? "" : "mvmgmt0", &running);
	if (m & NLE_TC) io_sys_tc_event();
	/* a bond failover moves traffic to the other slave now: plan without the burst delay */
	if (m & NLE_FAILOVER) { uloop_timeout_cancel(&t_debounce); post(J_TICK); }
	else if (m) kick();
	if (m & NLE_LINK) { uloop_timeout_set(&t_rss, rss_quiet_ms); spd_soon(); }   /* RSS hardware writes wait for quiet links */
	mgmt_state(running);
}
/* link events of the private NPU namespace: only mvmgmt0 matters there */
static void on_netlink_ns(struct uloop_fd *u, unsigned int ev)
{
	int running = mgmt_running;
	nl_events_read(u->fd, "mvmgmt0", &running);
	mgmt_state(running);
}

#define MAXDEF 16
static struct ubus_request_data defer[MAXDEF];
static int ndefer;

static void reply_lt(struct ubus_request_data *req, const lt *v)
{
	struct blob_buf b = { 0 };
	blob_buf_init(&b, 0);
	char *js = lt_json_str(v);
	if (js[0] == '{') blobmsg_add_json_from_string(&b, js);
	free(js);
	ubus_send_reply(ubus, req, b.head);
	blob_buf_free(&b);
}

static void reply_paths(struct ubus_request_data *req, const lt *v)
{
	/* OpenWrt ubus builds with a 1 MiB limit, not exported by its headers. */
	const size_t budget = 1048576 - 4096;
	struct blob_buf b = {0};
	blob_buf_init(&b, 0);
	size_t it = 0;
	lt *key, *value;
	while (lt_next(v, &it, &key, &value)) {
		struct blob_buf item = {0};
		blob_buf_init(&item, 0);
		lt *one = lt_tab();
		lt_setk(one, lt_copy(key), lt_copy(value));
		char *js = lt_json_str(one);
		blobmsg_add_json_from_string(&item, js);
		free(js); lt_unref(one);
		/* Reserve the ubus envelope and error records for all remaining collectors. */
		if (blob_pad_len(b.head) + blob_len(item.head) > budget) {
			void *table = blobmsg_open_table(&b, lt_s(key));
			blobmsg_add_string(&b, "error", "reply-budget-exceeded");
			blobmsg_add_u8(&b, "truncated", 1);
			blobmsg_close_table(&b, table);
		} else {
			struct blob_attr *attr;
			int rem;
			blob_for_each_attr(attr, item.head, rem) blobmsg_add_blob(&b, attr);
		}
		blob_buf_free(&item);
	}
	int rc = ubus_send_reply(ubus, req, b.head);
	if (rc) syslog(LOG_ERR, "ubus: paths reply failed: %s", ubus_strerror(rc));
	blob_buf_free(&b);
}
static void ubus_lost(struct ubus_context *c)
{
	(void)c;
	syslog(LOG_ERR, "ubus: connection lost, stopping daemon");
	uloop_end();
}

/* libubus builds every outgoing message in one process-wide blob_buf, so it is called from this
 * thread only: the worker hands its calls over and waits. */
struct ucall { const char *obj, *method; lt *out; int done; struct ubus_request req; };
static struct ucall *ucall_new, *ucall_run;   /* ucall_new under mtx */
static int ucall_closed;                      /* under mtx */
static pthread_cond_t ucond = PTHREAD_COND_INITIALIZER;
static struct uloop_timeout t_ucall;

lt *npud_ubus_call(const char *obj, const char *method)
{
	struct ucall c = { .obj = obj, .method = method };
	pthread_mutex_lock(&mtx);
	if (!ucall_closed) {
		ucall_new = &c;
		char b = 'u';
		if (write(pipefd[1], &b, 1) < 0) {}
		while (!c.done) pthread_cond_wait(&ucond, &mtx);
	}
	pthread_mutex_unlock(&mtx);
	return c.out;
}

static lt *blob2lt(struct blob_attr *a, int is_array);
static lt *battr(struct blob_attr *c)
{
	switch (blobmsg_type(c)) {
	case BLOBMSG_TYPE_TABLE: return blob2lt(c, 0);
	case BLOBMSG_TYPE_ARRAY: return blob2lt(c, 1);
	case BLOBMSG_TYPE_STRING: return lt_str(blobmsg_get_string(c));
	case BLOBMSG_TYPE_INT8: return lt_bool(blobmsg_get_u8(c));
	case BLOBMSG_TYPE_INT16: return lt_num((int16_t)blobmsg_get_u16(c));
	case BLOBMSG_TYPE_INT32: return lt_num((int32_t)blobmsg_get_u32(c));
	case BLOBMSG_TYPE_INT64: return lt_num((double)(int64_t)blobmsg_get_u64(c));
	case BLOBMSG_TYPE_DOUBLE: return lt_num(blobmsg_get_double(c));
	}
	return NULL;
}
static lt *blob2lt(struct blob_attr *a, int is_array)
{
	lt *t = lt_tab();
	struct blob_attr *c; size_t rem;
	double i = 1;
	blobmsg_for_each_attr(c, a, rem) {
		lt *v = battr(c);
		if (is_array) lt_seti(t, i++, v);
		else lt_set(t, blobmsg_name(c), v);
	}
	return t;
}

static void ucall_finish(struct ucall *c, int rc)
{
	if (c == ucall_run) { ucall_run = NULL; uloop_timeout_cancel(&t_ucall); }
	if (rc) { lt_unref(c->out); c->out = NULL; }
	pthread_mutex_lock(&mtx);
	c->done = 1;
	pthread_cond_signal(&ucond);
	pthread_mutex_unlock(&mtx);
}
static void ucall_data(struct ubus_request *req, int type, struct blob_attr *msg)
{
	struct ucall *c = container_of(req, struct ucall, req);
	if (!msg) return;
	lt *t = lt_tab();
	struct blob_attr *a; size_t rem = blob_len(msg);
	__blob_for_each_attr(a, blob_data(msg), rem) lt_set(t, blobmsg_name(a), battr(a));
	lt_unref(c->out);
	c->out = t;
}
static void ucall_complete(struct ubus_request *req, int rc) { ucall_finish(container_of(req, struct ucall, req), rc); }
static void ucall_timeout(struct uloop_timeout *t) { ubus_abort_request(ubus, &ucall_run->req); ucall_finish(ucall_run, UBUS_STATUS_TIMEOUT); }
static void ucall_start(void)
{
	pthread_mutex_lock(&mtx);
	struct ucall *c = ucall_new;
	ucall_new = NULL;
	pthread_mutex_unlock(&mtx);
	if (!c) return;
	uint32_t id;
	struct blob_buf b = { 0 };
	blob_buf_init(&b, 0);
	int rc = ubus_lookup_id(ubus, c->obj, &id);
	if (!rc) rc = ubus_invoke_async(ubus, id, c->method, b.head, &c->req);
	blob_buf_free(&b);
	if (rc) { ucall_finish(c, rc); return; }
	c->req.data_cb = ucall_data;
	c->req.complete_cb = ucall_complete;
	ubus_complete_request_async(ubus, &c->req);
	ucall_run = c;
	t_ucall.cb = ucall_timeout;
	uloop_timeout_set(&t_ucall, 30000);
}
/* after the last uloop_run: fail what is pending, refuse the rest */
static void ucall_close(void)
{
	pthread_mutex_lock(&mtx);
	ucall_closed = 1;
	struct ucall *c = ucall_new;
	ucall_new = NULL;
	pthread_mutex_unlock(&mtx);
	if (c) ucall_finish(c, UBUS_STATUS_CONNECTION_FAILED);
	if (ucall_run) { ubus_abort_request(ubus, &ucall_run->req); ucall_finish(ucall_run, UBUS_STATUS_CONNECTION_FAILED); }
}

static struct uloop_fd notify;
static void boot_publish(void);
static void ppt_announce(void);
static void sqm_announce(void);
static void on_notify(struct uloop_fd *u, unsigned int ev)
{
	char buf[64];
	int stop = 0;
	ssize_t n;
	int published = 0;
	while ((n = read(u->fd, buf, sizeof(buf))) > 0)
		for (ssize_t i = 0; i < n; i++) {
			if (buf[i] == 's') stop = 1;
			if (buf[i] == 'r') uloop_timeout_set(&t_rss, rss_quiet_ms);
			if (buf[i] == 'p') published = 1;
			if (buf[i] == 'u') ucall_start();
			if (buf[i] == 'q') {
				pthread_mutex_lock(&mtx); lt *d = sqm_done; sqm_done = NULL; pthread_mutex_unlock(&mtx);
				for (size_t k = 1; k <= lt_len(d); k++) {
					lt *e = lt_geti(d, (double)k);
					int slot = (int)lt_getn(e, "slot", 0);
					reply_lt(&sqm_defer[slot], lt_get(e, "reply"));
					ubus_complete_deferred_request(ubus, &sqm_defer[slot], 0);
					sqm_busy[slot] = 0;
				}
				lt_unref(d);
			}
			if (buf[i] == 'S') {
				pthread_mutex_lock(&mtx); int ms = spd_wake_ms; pthread_mutex_unlock(&mtx);
				int64_t r = uloop_timeout_remaining64(&t_spd);
				if (ms && (r < 0 || r > ms)) uloop_timeout_set(&t_spd, ms);
			}
		}
	if (published) { boot_publish(); ppt_announce(); sqm_announce(); }
	if (ndefer) {
		lt *s = pub_get(&pub_sfp);
		if (!s) { s = lt_tab(); lt_set(s, "ok", LT_FALSE); lt_sets(s, "error", "sfp status unavailable"); }
		for (int i = 0; i < ndefer; i++) { reply_lt(&defer[i], s); ubus_complete_deferred_request(ubus, &defer[i], 0); }
		ndefer = 0;
		lt_unref(s);
	}
	if (stop) uloop_end();
}

/* Accel status as the files show it, or the npu.ko fault.
 * The gate comes only from UCI accel.offload; a direct sysctl write is a run-time override, shown
 * but not fought. */
static void offload_gate_view(lt *as)
{
	lt *live = npud_read(&X, "/sys/module/npu/parameters/ruleev_offload");
	const char *cfg = conf_gets(X.cf, "accel", "offload", "1");
	const char *want = !strcmp(cfg, "0") ? "0" : "1";
	lt *l = live ? lp_match1(lt_s(live), lt_slen(live), "^(%d)") : NULL;
	/* into the status part (what `ubus call npud status` and the acceleration page read) */
	lt *st = lt_get(as, "status");
	if (!st) { st = lt_tab(); lt_set(as, "status", st); }
	lt_sets(st, "offload_config", want);
	if (l) lt_set(st, "offload_live", lt_copy(l));
	lt_set(st, "offload_override", lt_bool(l && strcmp(lt_s(l), want) != 0));
	lt_unref(live); lt_unref(l);
}
/* rules that keep connections on the host (npu.ko perpkt, perpkt.h) and the bridge netfilter verdicts as
 * npu.ko brnf prints them */
static void rules_view(lt *t)
{
	lt *rules = lt_tab(), *pp = npud_read(&X, "/proc/npu/perpkt");
	const char *s = lt_isstr(pp) ? lt_s(pp) : "";
	for (const char *l = s, *e; *l; l = *e ? e + 1 : e) {
		struct perpkt_line p;
		e = strchr(l, '\n');
		if (!e) e = l + strlen(l);
		if (!perpkt_parse(l, (size_t)(e - l), &p)) continue;
		lt *r = lt_tab();
		lt_sets(r, "family", p.family); lt_sets(r, "table", p.table); lt_sets(r, "chain", p.chain);
		lt_setn(r, "handle", (double)p.rule); lt_sets(r, "module", p.element); lt_setn(r, "connections", p.connections);
		lt_set(r, "reason", lt_strf("rule %s:%s/%s/%llu/%s needs per-packet processing", p.family, p.table, p.chain, p.rule, p.element));
		lt_push(rules, r);
	}
	lt_unref(pp);
	lt_set(t, "cpu_rules", rules);
	lt_set(t, "brnf", npud_read(&X, "/proc/npu/brnf"));
}
static lt *accel_view(void)
{
	lt *as = accel_status(X.io, &X.ap);
	if (!as) as = lt_tab();   /* no accel state yet: the gate view still applies */
	pthread_mutex_lock(&mtx); int missing = pub_npu_missing; pthread_mutex_unlock(&mtx);
	if (missing) lt_set(as, "status", npumod_accel_status());
	offload_gate_view(as);
	rules_view(as);
	return as;
}
/* boot readiness for the switchd status lamp: recomputed from every published snapshot,
 * sent as ubus event "npud.boot" when it changes (switchd subscribes instead of polling) */
static char *boot_last;
static lt *boot_summary(void)
{
	lt *ch = pub_get(&pub_chan), *r = pub_get(&pub_rss), *u = pub_get(&pub_usfp), *as = accel_view();
	lt *b = npud_boot_ready(board_active(), ch, r, as, u);
	lt_unref(ch); lt_unref(r); lt_unref(u); lt_unref(as);
	/* npu.ko l2fwd running and enabled (npu.l2fwd.enabled): switchd redraws its port paths when it changes */
	lt *run = npud_read(&X, "/sys/module/npu/parameters/l2fwd"), *en = npud_read(&X, "/sys/module/npu/parameters/l2fwd_enable");
	if (lt_isstr(run) && lt_isstr(en)) lt_sets(b, "l2fwd", lt_s(run)[0] == '1' && lt_s(en)[0] == 'Y' ? "1" : "0");
	lt_unref(run); lt_unref(en);
	return b;
}
static void boot_publish(void)
{
	lt *b = boot_summary();
	char *js = lt_json_str(b);
	if (!boot_last || strcmp(boot_last, js)) {
		struct blob_buf bb = { 0 };
		blob_buf_init(&bb, 0);
		blobmsg_add_json_from_string(&bb, js);
		int rc = ubus_send_event(ubus, "npud.boot", bb.head);
		if (rc) syslog(LOG_WARNING, "ubus: npud.boot event failed: %s", ubus_strerror(rc));
		else syslog(LOG_NOTICE, "boot: %s", js);
		blob_buf_free(&bb);
		free(boot_last); boot_last = js; js = NULL;
	}
	free(js);
	lt_unref(b);
}
/* switchd allocates the front ports passthrough forwards on: "npud.passthrough" {kind: in_use} when they change */
static char *ppt_last;
static void ppt_announce(void)
{
	lt *p = pub_get(&pub_ppt), *u = lt_tab();
	size_t it = 0; lt *k, *v;
	while (lt_next(p, &it, &k, &v)) lt_set(u, lt_s(k), lt_copy(lt_get(v, "in_use")));
	char *js = lt_json_str(u);
	lt_unref(p); lt_unref(u);
	if (ppt_last && !strcmp(ppt_last, js)) { free(js); return; }
	struct blob_buf bb = { 0 };
	blob_buf_init(&bb, 0);
	blobmsg_add_json_from_string(&bb, js);
	int rc = ubus_send_event(ubus, "npud.passthrough", bb.head);
	blob_buf_free(&bb);
	if (rc) { syslog(LOG_WARNING, "ubus: npud.passthrough event failed: %s", ubus_strerror(rc)); free(js); return; }
	free(ppt_last); ppt_last = js;
}
/* switchd leaves out the chip shaping of a wan_qos on the switch ports npu.qos shapes: "npud.sqm" {ports} when they change */
static char *sqm_last;
static void sqm_announce(void)
{
	lt *sw = pub_get(&pub_sqmsw), *m = lt_tab();
	lt_set(m, "ports", sw ? sw : lt_tab());
	char *js = lt_json_str(m);
	lt_unref(m);
	if (sqm_last && !strcmp(sqm_last, js)) { free(js); return; }
	struct blob_buf bb = { 0 };
	blob_buf_init(&bb, 0);
	blobmsg_add_json_from_string(&bb, js);
	int rc = ubus_send_event(ubus, "npud.sqm", bb.head);
	blob_buf_free(&bb);
	if (rc) { syslog(LOG_WARNING, "ubus: npud.sqm event failed: %s", ubus_strerror(rc)); free(js); return; }
	free(sqm_last); sqm_last = js;
}
static int m_status(struct ubus_context *c, struct ubus_object *o, struct ubus_request_data *req, const char *m, struct blob_attr *msg)
{
	lt *t = lt_tab();
	lt *BD = board_active();
	lt *b = lt_tab();
	lt_set(b, "model", lt_copy(lt_get(BD, "model"))); lt_set(b, "known", lt_copy(lt_get(BD, "known")));
	lt_set(b, "npu", lt_copy(lt_get(BD, "npu_present"))); lt_set(b, "reason", lt_copy(lt_get(BD, "reason")));
	lt_set(t, "board", b);
	lt_set(t, "channel", pub_get(&pub_chan));
	lt_set(t, "config", pub_get(&pub_conf));
	lt *as = accel_view();
	lt_set(t, "accel", lt_copy(lt_get(as, "status")));
	lt_set(t, "offload", lt_copy(lt_get(as, "offload")));
	lt_unref(as);
	lt_set(t, "rss", pub_get(&pub_rss));
	lt_set(t, "steer", pub_get(&pub_steer));
	lt_set(t, "usfp", pub_get(&pub_usfp));
	lt_set(t, "sfp", pub_get(&pub_sfp));
	lt_set(t, "boot", boot_summary());
	/* connections an IPsec policy matched before source NAT, sent unencrypted (npu.ko l3dev) */
	lt *ns = npud_read(&X, "/sys/module/npu/parameters/status");
	lt *lk = lt_isstr(ns) ? lp_match1(lt_s(ns), lt_slen(ns), "\nl3dev [^\n]* ipsec_nat_leaks=(%d+)") : NULL;
	if (lk) lt_set(t, "ipsec_nat_leaks", lt_num(atof(lt_s(lk))));
	lt_unref(ns); lt_unref(lk);
	reply_lt(req, t);
	lt_unref(t);
	return 0;
}
static int m_accel(struct ubus_context *c, struct ubus_object *o, struct ubus_request_data *req, const char *m, struct blob_attr *msg)
{ lt *t = accel_view(); reply_lt(req, t); lt_unref(t); return 0; }
static lt *wrapdata(lt *v) { lt *t = lt_tab(); if (v) lt_set(t, "data", v); else lt_sets(t, "error", "collector-failed"); return t; }
static int m_paths(struct ubus_context *c, struct ubus_object *o, struct ubus_request_data *req, const char *m, struct blob_attr *msg)
{
	lt *t = lt_tab();
	lt *acc = accel_status(X.io, &X.ap);
	if (acc) rules_view(acc);
	lt_set(t, "accel", wrapdata(acc));
	lt_set(t, "usfp", wrapdata(pub_get(&pub_usfp)));
	lt_set(t, "l3dev", wrapdata(npud_read(&X, "/proc/npu/l3dev/status")));
	lt_set(t, "devs", wrapdata(npud_read(&X, "/proc/npu/l3dev/devs")));
	lt_set(t, "brnh", wrapdata(npud_read(&X, "/sys/module/npu/parameters/brnh_enable")));
	lt_set(t, "bondnh", wrapdata(npud_read(&X, "/proc/npu/bondnh")));
	lt_set(t, "nhkeep", wrapdata(npud_read(&X, "/proc/npu/nhkeep")));
	lt_set(t, "lifmode", wrapdata(npud_read(&X, "/sys/module/npu/parameters/lifmode_state")));
	lt *r = pub_get(&pub_rss);
	lt_set(t, "rss_state", wrapdata(lt_copy(r)));
	const char *tools[2] = { "rssctl", "prsctl" }, *keys[2] = { "rss", "prs" };
	for (int i = 0; i < 2; i++) {
		lt *s = lt_get(lt_get(r, "status"), tools[i]);
		if (s) lt_set(t, keys[i], wrapdata(lt_copy(s)));
		else { lt *e = lt_tab(); lt_sets(e, "error", "not-queried"); lt_set(t, keys[i], e); }
	}
	lt_unref(r);
	reply_paths(req, t);
	lt_unref(t);
	return 0;
}
static int m_pub(struct ubus_request_data *req, lt *const *p) { lt *v = pub_get(p); if (!v) v = lt_tab(); reply_lt(req, v); lt_unref(v); return 0; }
static int m_rss(struct ubus_context *c, struct ubus_object *o, struct ubus_request_data *req, const char *m, struct blob_attr *msg) { return m_pub(req, &pub_rss); }
static int m_steer(struct ubus_context *c, struct ubus_object *o, struct ubus_request_data *req, const char *m, struct blob_attr *msg) { return m_pub(req, &pub_steer); }
static int m_usfp(struct ubus_context *c, struct ubus_object *o, struct ubus_request_data *req, const char *m, struct blob_attr *msg) { return m_pub(req, &pub_usfp); }
static int m_chan(struct ubus_context *c, struct ubus_object *o, struct ubus_request_data *req, const char *m, struct blob_attr *msg) { return m_pub(req, &pub_chan); }
static int m_ppt(struct ubus_context *c, struct ubus_object *o, struct ubus_request_data *req, const char *m, struct blob_attr *msg) { return m_pub(req, &pub_ppt); }

enum { SFP_FRESH, __SFP_MAX };
static const struct blobmsg_policy sfp_policy[] = { [SFP_FRESH] = { "fresh", BLOBMSG_TYPE_BOOL } };
static int m_sfp(struct ubus_context *c, struct ubus_object *o, struct ubus_request_data *req, const char *m, struct blob_attr *msg)
{
	struct blob_attr *tb[__SFP_MAX];
	blobmsg_parse(sfp_policy, __SFP_MAX, tb, blob_data(msg), blob_len(msg));
	int fresh = tb[SFP_FRESH] && blobmsg_get_bool(tb[SFP_FRESH]);
	lt *s = pub_get(&pub_sfp);
	double age = s ? (double)time(NULL) - lt_getn(s, "updated", 0) : 1e9;
	if (s && !fresh && age >= 0 && age < 5) { reply_lt(req, s); lt_unref(s); return 0; }
	lt_unref(s);
	if (ndefer >= MAXDEF) return UBUS_STATUS_UNKNOWN_ERROR;
	ubus_defer_request(c, req, &defer[ndefer++]);
	post(fresh ? J_SFP_APPLY : J_SFP_STATUS);
	return 0;
}
static int m_job(struct ubus_request_data *req, unsigned j) { post(j); lt *t = lt_tab(); lt_set(t, "ok", LT_TRUE); reply_lt(req, t); lt_unref(t); return 0; }
static int m_reload(struct ubus_context *c, struct ubus_object *o, struct ubus_request_data *req, const char *m, struct blob_attr *msg)
{ uloop_timeout_set(&t_rss, rss_quiet_ms); uloop_timeout_set(&t_sfp, 100); sfp_boot_until = time(NULL) + 60; return m_job(req, J_RELOAD | J_TICK | J_SFP_APPLY | J_SFP_SPEED); }
static int m_recover(struct ubus_context *c, struct ubus_object *o, struct ubus_request_data *req, const char *m, struct blob_attr *msg) { return m_job(req, J_RECOVER); }
static int m_tick(struct ubus_context *c, struct ubus_object *o, struct ubus_request_data *req, const char *m, struct blob_attr *msg) { return m_job(req, J_TICK); }
static int m_ack(struct ubus_context *c, struct ubus_object *o, struct ubus_request_data *req, const char *m, struct blob_attr *msg) { return m_job(req, J_ACK); }
/* reads the rule hit counters over the channel; the result appears in steer_status.hits */
static int m_steer_hits(struct ubus_context *c, struct ubus_object *o, struct ubus_request_data *req, const char *m, struct blob_attr *msg) { return m_job(req, J_STEER_HITS); }

static int sqm_queue(struct ubus_context *c, struct ubus_request_data *req, struct blob_attr *msg, int set)
{
	int slot = 0;
	while (slot < SQM_DEFER && sqm_busy[slot]) slot++;
	if (slot == SQM_DEFER) return UBUS_STATUS_UNKNOWN_ERROR;
	lt *m = lt_tab();
	struct blob_attr *a; size_t rem = blob_len(msg);
	__blob_for_each_attr(a, blob_data(msg), rem) lt_set(m, blobmsg_name(a), battr(a));
	lt *op = lt_tab();
	lt_setn(op, "slot", slot); lt_set(op, "set", lt_bool(set)); lt_set(op, "msg", m);
	sqm_busy[slot] = 1;
	ubus_defer_request(c, req, &sqm_defer[slot]);
	pthread_mutex_lock(&mtx);
	if (!sqm_ops) sqm_ops = lt_tab();
	lt_push(sqm_ops, op);
	pthread_mutex_unlock(&mtx);
	post(J_SQM);
	return 0;
}
/* npu.qos arguments (design 3.2); the handler takes the whole message */
static const struct blobmsg_policy sqm_set_policy[] = {
	{ "dev", BLOBMSG_TYPE_STRING }, { "up", BLOBMSG_TYPE_INT32 }, { "down", BLOBMSG_TYPE_INT32 }, { "qdisc", BLOBMSG_TYPE_STRING },
	{ "linklayer", BLOBMSG_TYPE_STRING }, { "overhead", BLOBMSG_TYPE_INT32 }, { "mpu", BLOBMSG_TYPE_INT32 }, { "eopts", BLOBMSG_TYPE_STRING },
	{ "iopts", BLOBMSG_TYPE_STRING }, { "etarget", BLOBMSG_TYPE_STRING }, { "itarget", BLOBMSG_TYPE_STRING }, { "eecn", BLOBMSG_TYPE_STRING },
	{ "iecn", BLOBMSG_TYPE_STRING }, { "zero_dscp", BLOBMSG_TYPE_INT32 }, { "elimit", BLOBMSG_TYPE_INT32 }, { "ilimit", BLOBMSG_TYPE_INT32 } };
static const struct blobmsg_policy sqm_clear_policy[] = { { "dev", BLOBMSG_TYPE_STRING } };
static int m_sqm_set(struct ubus_context *c, struct ubus_object *o, struct ubus_request_data *req, const char *m, struct blob_attr *msg) { return sqm_queue(c, req, msg, 1); }
static int m_sqm_clear(struct ubus_context *c, struct ubus_object *o, struct ubus_request_data *req, const char *m, struct blob_attr *msg) { return sqm_queue(c, req, msg, 0); }

static const struct ubus_method methods[] = {
	UBUS_METHOD_NOARG("status", m_status),
	UBUS_METHOD_NOARG("accel_status", m_accel),
	UBUS_METHOD_NOARG("paths", m_paths),
	UBUS_METHOD("sfp_status", m_sfp, sfp_policy),
	UBUS_METHOD_NOARG("usfp_status", m_usfp),
	UBUS_METHOD_NOARG("usfp_ack", m_ack),
	UBUS_METHOD_NOARG("rss_status", m_rss),
	UBUS_METHOD_NOARG("steer_status", m_steer),
	UBUS_METHOD_NOARG("steer_hits", m_steer_hits),
	UBUS_METHOD_NOARG("channel", m_chan),
	UBUS_METHOD_NOARG("passthrough", m_ppt),
	UBUS_METHOD_NOARG("reload", m_reload),
	UBUS_METHOD_NOARG("recover", m_recover),
	UBUS_METHOD_NOARG("tick", m_tick),
	UBUS_METHOD("sqm_set", m_sqm_set, sqm_set_policy),
	UBUS_METHOD("sqm_clear", m_sqm_clear, sqm_clear_policy),
};
static struct ubus_object_type obj_type = UBUS_OBJECT_TYPE("npud", methods);
static struct ubus_object obj = { .name = "npud", .type = &obj_type, .methods = methods, .n_methods = ARRAY_SIZE(methods) };

static struct ubus_event_handler ev_iface;
static void on_iface_event(struct ubus_context *c, struct ubus_event_handler *e, const char *type, struct blob_attr *msg) { kick(); }

/* SIGHUP (procd reload / policy-transaction “service signal”): re-read config, reconcile.
 * SIGTERM/SIGINT end uloop_run (uloop's own handlers); main then stops the worker. */
static struct uloop_signal sig_hup;
static void on_hup(struct uloop_signal *s) { uloop_timeout_set(&t_rss, rss_quiet_ms); post(J_RELOAD | J_TICK | J_SFP_SPEED); }

static lt *first_token(const char *path)
{
	lt *s = npud_read(&X, path);
	lt *m = lt_isstr(s) ? lp_match1(lt_s(s), lt_slen(s), "^%s*(%S+)") : NULL;
	lt_unref(s);
	return m;
}

static void usage(void)
{
	fprintf(stderr, "usage: npud [-b boards dir] [-s state dir] [-S early|full]\n"
		"       npud ns-init | ns-move <device> | ns-exec <command> [args...]\n");
	exit(2);
}

/* The private network namespace of the NPU side devices (npu.ko /proc/npu/netns). sysinit
 * creates it once (ns-init), moves mvmgmt0, mv-pcimux0 and pport_l254 into it (ns-move) and
 * runs the vendor tools that talk to the NPU over mvmgmt0 inside it (ns-exec). */
static int ns_command(int argc, char **argv)
{
	if (!strcmp(argv[1], "ns-init")) {
		if (argc != 2) usage();
		if (npuns_init()) { fprintf(stderr, "npud ns-init: %s\n", strerror(errno)); return 1; }
		return 0;
	}
	if (!strcmp(argv[1], "ns-move")) {
		if (argc != 3) usage();
		if (npuns_move(argv[2])) { fprintf(stderr, "npud ns-move %s: %s\n", argv[2], strerror(errno)); return 1; }
		return 0;
	}
	if (!strcmp(argv[1], "ns-exec")) {
		int saved;
		if (argc < 3) usage();
		if (npuns_enter(&saved)) { fprintf(stderr, "npud ns-exec: %s\n", strerror(errno)); return 1; }
		execvp(argv[2], argv + 2);
		fprintf(stderr, "npud ns-exec %s: %s\n", argv[2], strerror(errno));
		return 127;
	}
	return -1;
}

int main(int argc, char **argv)
{
	const char *boards = "/usr/share/npud/boards", *state = "/var/run/accel", *sysinfo = NULL;
	int o;
	if (argc >= 2 && !strncmp(argv[1], "ns-", 3)) { int rc = ns_command(argc, argv); if (rc >= 0) return rc; }
	while ((o = getopt(argc, argv, "b:s:S:h")) != -1) {
		switch (o) {
		case 'b': boards = optarg; break;
		case 's': state = optarg; break;
		case 'S': sysinfo = optarg; break;
		default: usage();
		}
	}
	openlog("npud", LOG_PID, LOG_DAEMON);
	signal(SIGPIPE, SIG_IGN);
	memset(&X, 0, sizeof(X));
	conf_backend cb = conf_uci_backend();
	X.cf = conf_new(&cb);
	accel_paths_default(&X.ap);
	X.ap.state = state;
	snprintf(X.state_dir, sizeof(X.state_dir), "%s", conf_gets(X.cf, "npud", "state", "/var/run/npud"));
	snprintf(X.usfp_log, sizeof(X.usfp_log), "%s", conf_gets(X.cf, "watchdog", "log", "/etc/npu/usfp-crash.log"));
	snprintf(X.usfp_run, sizeof(X.usfp_run), "/var/run/usfp-watch");
	snprintf(X.led_fault, sizeof(X.led_fault), "/sys/module/npu/parameters/leds_fault");
	snprintf(X.sfp_proc, sizeof(X.sfp_proc), "/proc/npu/sfp");
	X.io = io_sys_new(&X);
	X.uptime = h_uptime; X.kmsg = h_kmsg; X.npu_link = h_npu_link; X.reboot = h_reboot; X.syslog = h_syslog; X.xfrm_policies = h_xfrm;
	if (sysinfo) {
		lt *a, *b;
		int rc = board_sysinfo(boards, !strcmp(sysinfo, "early"), &a, &b);
		if (rc) printf("sysinfo not written: %s\n", lt_s(b)); else printf("%s / %s\n", lt_s(a), lt_s(b));
		lt_unref(a); lt_unref(b);
		return rc ? 1 : 0;
	}
	board_set(board_select(boards));
	if (lt_truthy(lt_get(board_active(), "known")))
		syslog(LOG_INFO, "board %s npu=%d", lt_gets(board_active(), "model"), lt_truthy(lt_get(board_active(), "npu_present")));
	else syslog(LOG_ERR, "board identification failed: %s", lt_gets(board_active(), "reason"));
	npuchan_init(&X.chan);
	if (npuchan_ml2(&X.chan)) { syslog(LOG_ERR,"ML2 allocation failed"); return 1; }
	lt *ver = first_token("/opt/sophos/npu-fw/version");
	if (ver) snprintf(X.chan.expect_version, sizeof(X.chan.expect_version), "%s", lt_s(ver));
	lt_unref(ver);
	/* an NPU flash failed: sysupgrade aborted or the first-boot flash of a disk install failed */
	lt *fs = npud_read(&X, NPU_FLASH_FAILED);
	if (lt_isstr(fs)) npuchan_flash_record(&X.chan, lt_s(fs), lt_slen(fs));
	if (X.chan.flash_state[0])
		syslog(LOG_ERR, "NPU firmware %s not flashed: %s; from the serial console: npu-flash", X.chan.expect_version, X.chan.flash_state);
	lt_unref(fs);
	check_interval = atoi(conf_gets(X.cf, "npud", "check_interval", "10"));
	if (check_interval < 2 || check_interval > 300) check_interval = 10;
	rss_quiet_ms = atoi(conf_gets(X.cf, "rss", "quiet_ms", "3000"));
	/* Bound the configured retry interval to avoid a busy failure loop. */
	if (rss_quiet_ms < 100 || rss_quiet_ms > 60000) rss_quiet_ms = 3000;
	X.rss_reconcile = 1;
	X.steer_reconcile = 1;

	if (pipe2(pipefd, O_CLOEXEC | O_NONBLOCK)) { syslog(LOG_ERR, "pipe: %s", strerror(errno)); return 1; }
	uloop_init();
	ubus = ubus_connect(NULL);
	if (!ubus) { syslog(LOG_ERR, "cannot connect to ubus"); return 1; }
	ubus->connection_lost = ubus_lost;
	ubus_add_uloop(ubus);
	if (ubus_add_object(ubus, &obj)) { syslog(LOG_ERR, "cannot register the npud ubus object"); return 1; }
	ev_iface.cb = on_iface_event;
	ubus_register_event_handler(ubus, &ev_iface, "network.interface");
	notify.fd = pipefd[0]; notify.cb = on_notify;
	uloop_fd_add(&notify, ULOOP_READ);
	nlfd.fd = nl_events_open();
	nlfd.cb = on_netlink;
	if (nlfd.fd >= 0) uloop_fd_add(&nlfd, ULOOP_READ);
	else { syslog(LOG_ERR, "rtnetlink events unavailable: %s", strerror(errno)); io_sys_tc_monitor(0); }
	nlnsfd.fd = nl_events_open_ns();
	nlnsfd.cb = on_netlink_ns;
	if (nlnsfd.fd >= 0) uloop_fd_add(&nlnsfd, ULOOP_READ);
	else if (errno != ENOENT) syslog(LOG_ERR, "NPU namespace link events unavailable: %s", strerror(errno));
	xfrmfd.fd = xfrm_events_open();
	xfrmfd.cb = on_xfrm;
	if (xfrmfd.fd >= 0) uloop_fd_add(&xfrmfd, ULOOP_READ);
	else syslog(LOG_ERR, "xfrm events unavailable: %s (steering follows policy changes only on reload)", strerror(errno));
	t_debounce.cb = on_debounce; t_check.cb = on_check; t_watch.cb = on_watch; t_rss.cb = on_rss; t_sfp.cb = on_sfp; t_steer.cb = on_steer; t_spd.cb = on_spd;
	sig_hup.signo = SIGHUP; sig_hup.cb = on_hup;
	uloop_signal_add(&sig_hup);

	pub_rss = rss_status(&X);
	pub_steer = steer_status(&X);
	sqm_load();
	pthread_t th;
	pthread_create(&th, NULL, worker, NULL);
	/* start: recover (forget backoff/refusals, re-read tc), watchdog, RSS after quiet links, SFP with boot retries */
	int npu = lt_truthy(lt_get(board_active(), "npu_present"));
	post(J_RECOVER);
	uloop_timeout_set(&t_check, check_interval * 1000);
	if (npu) {
		uloop_timeout_set(&t_watch, 2000);
		uloop_timeout_set(&t_rss, rss_quiet_ms);
		sfp_boot_until = time(NULL) + 300;
		uloop_timeout_set(&t_sfp, 1000);
		uloop_timeout_set(&t_spd, 2500);
	}
	uloop_run();
	/* SIGTERM: the worker withdraws (accel off, RSS restore) before exit; its ubus calls are
	 * still served until it reports the stop */
	post(J_STOP);
	uloop_run();
	ucall_close();
	pthread_join(th, NULL);
	ubus_free(ubus);
	uloop_done();
	return 0;
}
