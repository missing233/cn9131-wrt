/* Device implementation of l2io. Files and sysfs directly, status files
 * replaced atomically. x86 commands run in process (nl_l2.c) except "bridge -j -d mdb show" as a
 * fixed argv; there is no shell. The policy transaction lock is held by policy-transaction; NPU
 * tools go over the chip channel. */
#include "io_l2.h"
#include "swd_sha256.h"
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <signal.h>
#include <poll.h>
#include <syslog.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <stdint.h>

#define D(io) ((l2dev *)(io)->ud)
static const char *P(l2dev *d, const char *path) { return d->root && *d->root ? ar_printf("%s%s", d->root, path) : path; }

static char *rd(l2io *io, const char *path, size_t *len)
{
	l2dev *d = D(io);
	int fd = open(P(d, path), O_RDONLY | O_CLOEXEC);
	if (fd < 0) return NULL;
	sbuf b = { 0 };
	char tmp[8192];
	for (;;) {
		ssize_t r = read(fd, tmp, sizeof tmp);
		if (r < 0) { if (errno == EINTR) continue; break; }
		if (r == 0) break;
		sb_add(&b, tmp, (size_t)r);
		if (b.n > (1u << 20)) break;   /* read(1048577) */
	}
	close(fd);
	if (len) *len = b.n;
	return b.p ? b.p : ar_strdup("");
}
static void mkdirs(const char *path)
{
	char *p = ar_strdup(path);
	for (char *s = p + 1; *s; s++) if (*s == '/') { *s = 0; mkdir(p, 0755); *s = '/'; }
}
static void wr(l2io *io, const char *path, const char *data)
{
	l2dev *d = D(io);
	const char *real = P(d, path), *tmp = ar_printf("%s.new", real);
	mkdirs(real);
	FILE *f = fopen(tmp, "w");
	if (!f) swd_fail("%s.new: %s", path, strerror(errno));
	size_t n = strlen(data);
	if (fwrite(data, 1, n, f) != n || fclose(f)) swd_fail("%s.new: write failed", path);
	if (rename(tmp, real)) swd_fail("%s: %s", path, strerror(errno));
}
static void rmf(l2io *io, const char *path) { unlink(P(D(io), path)); }
static int rnm(l2io *io, const char *from, const char *to) { return rename(P(D(io), from), P(D(io), to)) == 0; }
static sv *lsdir(l2io *io, const char *path)
{
	DIR *dd = opendir(P(D(io), path));
	if (!dd) return NULL;
	sv *out = sv_arr();
	struct dirent *e;
	while ((e = readdir(dd))) if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) sv_push(out, sv_str(e->d_name));
	closedir(dd);
	return out;
}
static int acc(l2io *io, const char *path) { return access(P(D(io), path), F_OK) == 0; }

/* Run a fixed argv (no shell), collect stdout (up to 1 MB), kill it at the timeout.
 * Returns the exit code, -1 if it did not start or timed out. */
static int run_argv(char *const argv[], int timeout_ms, char **out)
{
	int po[2];
	if (pipe(po)) { *out = ar_strdup(strerror(errno)); return -1; }
	pid_t pid = fork();
	if (pid < 0) { close(po[0]); close(po[1]); *out = ar_strdup(strerror(errno)); return -1; }
	if (pid == 0) {
		dup2(po[1], 1);
		int n = open("/dev/null", O_RDONLY);
		if (n >= 0) dup2(n, 0);
		for (int fd = 3; fd < 256; fd++) close(fd);
		execv(argv[0], argv);
		_exit(127);
	}
	close(po[1]);
	sbuf b = { 0 };
	struct timeval t0; gettimeofday(&t0, NULL);
	int killed = 0;
	for (;;) {
		struct timeval t; gettimeofday(&t, NULL);
		long left = timeout_ms - ((t.tv_sec - t0.tv_sec) * 1000 + (t.tv_usec - t0.tv_usec) / 1000);
		if (left <= 0) { kill(pid, SIGKILL); killed = 1; break; }
		struct pollfd p = { po[0], POLLIN, 0 };
		int r = poll(&p, 1, (int)left);
		if (r < 0) { if (errno == EINTR) continue; break; }
		if (r == 0) continue;
		char tmp[8192];
		ssize_t k = read(po[0], tmp, sizeof tmp);
		if (k < 0) { if (errno == EINTR) continue; break; }
		if (k == 0) break;
		if (b.n < (1u << 20)) sb_add(&b, tmp, (size_t)k);
	}
	close(po[0]);
	int st = 0;
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR) ;
	*out = b.p ? b.p : ar_strdup("");
	if (killed) return -1;
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}
/* failure text: 'command failed: ' + first 160 bytes + '\n' + last 1200 bytes of output */
static char *cmd_fail(const char *s, const char *raw)
{
	size_t n = strlen(raw);
	return ar_printf("command failed: %.160s\n%s", s, n > 1200 ? raw + n - 1200 : raw);
}
#define MDB_SHOW "/usr/sbin/bridge -j -d mdb show"
static int shell(l2dev *d, const char *s, int timeout_ms, char **out)
{
	static char *const mdb_show[] = { "/usr/sbin/bridge", "-j", "-d", "mdb", "show", NULL };
	char *o;
	int rc;
	if (d->run) rc = d->run(d, s, timeout_ms, &o);
	else if (!strcmp(s, MDB_SHOW)) rc = run_argv(mdb_show, timeout_ms, &o);
	else { o = ar_strdup("not a supported command"); rc = -1; }
	if (rc != 0) { *out = cmd_fail(s, o); return 1; }
	*out = o;
	return 0;
}
/* the two ls queries read sysfs directly */
static int ls_query(l2dev *d, const char *s, char **out)
{
	if (!strcmp(s, "ls -d /sys/class/net/*/bridge 2>/dev/null | cut -d/ -f5 || true")) {
		sv *l = lsdir(&d->io, "/sys/class/net");
		sbuf b = { 0 }; sb_puts(&b, "");
		int n = sv_len(l);
		const char **k = ar_alloc(sizeof(char *) * (size_t)(n + 1));
		for (int i = 0; i < n; i++) k[i] = sv_s(sv_at(l, i));
		sort_strings(k, n);
		for (int i = 0; i < n; i++) if (access(P(d, ar_printf("/sys/class/net/%s/bridge", k[i])), F_OK) == 0) sb_printf(&b, "%s\n", k[i]);
		*out = sb_done(&b);
		return 1;
	}
	const char *pre = "ls /sys/class/net/", *suf = "/brif 2>/dev/null || true";
	size_t a = strlen(pre), c = strlen(suf), n = strlen(s);
	if (n > a + c && !strncmp(s, pre, a) && !strcmp(s + n - c, suf)) {
		const char *br = ar_strndup(s + a, n - a - c);
		if (strchr(br, '/') || strchr(br, ' ')) return 0;
		sv *l = lsdir(&d->io, ar_printf("/sys/class/net/%s/brif", br));
		int m = sv_len(l);
		const char **k = ar_alloc(sizeof(char *) * (size_t)(m + 1));
		for (int i = 0; i < m; i++) k[i] = sv_s(sv_at(l, i));
		sort_strings(k, m);
		sbuf b = { 0 }; sb_puts(&b, "");
		for (int i = 0; i < m; i++) sb_printf(&b, "%s\n", k[i]);
		*out = sb_done(&b);
		return 1;
	}
	return 0;
}

static int txn_begin(l2dev *d, char **err)
{
	if (d->txn_pid > 0) return 0;
	if (d->txn_hook) return d->txn_hook(d, 1, 0, err);
	int po[2], pi[2];
	if (pipe(po) || pipe(pi)) { *err = ar_printf("pipe: %s", strerror(errno)); return -1; }
	pid_t pid = fork();
	if (pid < 0) { *err = ar_printf("fork: %s", strerror(errno)); return -1; }
	if (pid == 0) {
		dup2(po[1], 1); dup2(pi[0], 0);
		for (int fd = 3; fd < 256; fd++) close(fd);
		execl(L2DEV_TXN, L2DEV_TXN, "/bin/sh", "-c", "echo XGS_TXN_LOCKED; read rc; exit $rc", (char *)NULL);
		_exit(127);
	}
	close(po[1]); close(pi[0]);
	/* the lock may be held by an fw3 commit (the script waits at most 90 s) */
	char buf[64]; size_t n = 0;
	struct timeval t0; gettimeofday(&t0, NULL);
	for (;;) {
		struct timeval t; gettimeofday(&t, NULL);
		long left = 150000 - ((t.tv_sec - t0.tv_sec) * 1000 + (t.tv_usec - t0.tv_usec) / 1000);
		struct pollfd p = { po[0], POLLIN, 0 };
		if (left <= 0 || poll(&p, 1, (int)left) <= 0) break;
		ssize_t k = read(po[0], buf + n, sizeof buf - 1 - n);
		if (k <= 0) break;
		n += (size_t)k; buf[n] = 0;
		if (strstr(buf, "XGS_TXN_LOCKED\n")) { d->txn_pid = pid; d->txn_in = pi[1]; d->txn_out = po[0]; return 0; }
	}
	close(pi[1]); close(po[0]);
	int st = 0; kill(pid, SIGKILL); waitpid(pid, &st, 0);
	*err = ar_printf("policy transaction did not start (status %d)", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
	return -1;
}
static int txn_end(l2dev *d, int rc)
{
	if (d->txn_hook) return d->txn_hook(d, 0, rc, NULL);
	if (d->txn_pid <= 0) return -1;
	char b[16]; snprintf(b, sizeof b, "%d\n", rc);
	ssize_t w = write(d->txn_in, b, strlen(b)); (void)w;
	close(d->txn_in);
	char tmp[256]; while (read(d->txn_out, tmp, sizeof tmp) > 0) ;
	close(d->txn_out);
	int st = 0;
	while (waitpid(d->txn_pid, &st, 0) < 0 && errno == EINTR) ;
	d->txn_pid = 0;
	return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}

static const char *staged_text(l2dev *d, const char *path)
{
	for (int i = 0; i < L2DEV_STAGED; i++) if (d->staged_path[i] && !strcmp(d->staged_path[i], path)) return d->staged_text[i];
	return NULL;
}
static const char *put(l2dev *d, const char *prefix, const char *text)
{
	char sha[65];
	sha256_hex(text, strlen(text), sha);
	char *path = ar_printf("/tmp/%s-%.16s.txt", prefix, sha);
	if (staged_text(d, path)) return path;
	int i = d->staged_next++ % L2DEV_STAGED;
	free(d->staged_path[i]); free(d->staged_text[i]);
	d->staged_path[i] = strdup(path); d->staged_text[i] = strdup(text);
	return path;
}
static int stage(l2dev *d, const char *text, char **err)
{
	char sha[65];
	sha256_hex(text, strlen(text), sha);
	if (chip_stage(d->chip, text, sha)) { *err = ar_strdup(d->chip->last_error); return -1; }
	return 0;
}
static char *joinl(sv *l) { sbuf b = { 0 }; sb_puts(&b, ""); for (int i = 0; i < sv_len(l); i++) sb_printf(&b, "%s\n", sv_s(sv_at(l, i))); return sb_done(&b); }
static int ntok(const char *s) { int n = 0; for (const char *p = s; *p;) { while (*p == ' ') p++; if (!*p) break; n++; while (*p && *p != ' ') p++; } return n; }
static int npu(l2dev *d, const char *tool, const char *args, char **out);
static int one_line(const char *cmd) { return !strncmp(cmd, "mac ", 4) || !strncmp(cmd, "flush ", 6); }
/* the agent splits on spaces, at most 16 words per line (ctl.c split): long info batches go as
 * single subcommands, long atu lists in FID groups; output is concatenated */
static int npu_split(l2dev *d, const char *args, char **out)
{
	sbuf b = { 0 }; sb_puts(&b, "");
	if (!strncmp(args, "batch ", 6)) {
		sv *parts = sv_arr();
		for (const char *p = args + 6;;) {
			const char *e = strstr(p, " / ");
			const char *part = e ? ar_strndup(p, (size_t)(e - p)) : p;
			if (*part) sv_push(parts, sv_str(part));
			if (!e) break;
			p = e + 3;
		}
		for (int i = 0, j; i < sv_len(parts); i = j) {
			j = i;
			while (j < sv_len(parts) && one_line(sv_s(sv_at(parts, j)))) j++;
			if (j == i) j = i + 1;
			char *o;
			if (j - i > 1) {
				/* a run of mac/flush answers one line each: send it in few transfers, every transfer costs ~0.5 s */
				sv *run = sv_arr();
				for (int k = i; k < j; k++) sv_push(run, sv_strf("info %s", sv_s(sv_at(parts, k))));
				sv *ans = chip_lines1(d->chip, run);
				if (!ans) { *out = cmd_fail(ar_printf("info %s", args), d->chip->last_error); return 1; }
				for (int k = 0; k < sv_len(ans); k++) sb_printf(&b, "%s\n", sv_s(sv_at(ans, k)));
			} else {
				if (npu(d, "info", sv_s(sv_at(parts, i)), &o)) { *out = o; return 1; }
				sb_puts(&b, o);
			}
		}
		sb_puts(&b, "BATCH ok\n");
		*out = sb_done(&b);
		return 0;
	}
	/* atu f1 f2 ...: 12 FIDs per group */
	sv *f = sv_arr();
	for (const char *p = args + 4; *p;) { while (*p == ' ') p++; if (!*p) break; const char *e = p; while (*e && *e != ' ') e++; sv_push(f, sv_strn(p, (size_t)(e - p))); p = e; }
	for (int i = 0; i < sv_len(f); i += 12) {
		sbuf c = { 0 }; sb_puts(&c, "atu");
		for (int k = i; k < i + 12 && k < sv_len(f); k++) sb_printf(&c, " %s", sv_s(sv_at(f, k)));
		char *o;
		if (npu(d, "info", sb_done(&c), &o)) { *out = o; return 1; }
		sb_puts(&b, o);
	}
	*out = sb_done(&b);
	return 0;
}
/* one NPU tool call: tool asic|info|lag|qos; subcommands with a path stage the text first */
static int npu(l2dev *d, const char *tool, const char *args, char **out)
{
	if (!strcmp(tool, "info") && ntok(args) + 2 > 16 && (!strncmp(args, "batch ", 6) || !strncmp(args, "atu ", 4))) return npu_split(d, args, out);
	const char *what = ar_printf("%s %s", tool, args);
	char *err = NULL;
	if (!strcmp(tool, "lag")) {
		if (!strcmp(args, "watch-stop")) { free(d->lag_path); free(d->lag_text); d->lag_path = d->lag_text = NULL; *out = ar_strdup("STOPPED\n"); return 0; }
		if (!strcmp(args, "watch-status")) { *out = d->lag_path ? ar_printf("WATCH 1 %s\n", d->lag_path) : ar_strdup("NONE\n"); return 0; }
		if (!strncmp(args, "watch-start ", 12)) {
			const char *t = staged_text(d, args + 12);
			if (!t) { *out = cmd_fail(what, "no such staged text"); return 1; }
			free(d->lag_path); free(d->lag_text);
			d->lag_path = strdup(args + 12); d->lag_text = strdup(t);
			*out = ar_strdup("STARTED 1\n");
			return 0;
		}
	}
	const char *sp = strchr(args, ' ');
	const char *sub = sp ? ar_strndup(args, (size_t)(sp - args)) : args;
	int needs = (!strcmp(tool, "lag") && (!strcmp(sub, "apply") || !strcmp(sub, "restore") || !strcmp(sub, "tick"))) || (!strcmp(tool, "qos") && !strcmp(sub, "apply"));
	const char *cmd = !strcmp(tool, "asic") ? args : what;
	if (needs) {
		const char *t = sp ? staged_text(d, sp + 1) : NULL;
		if (!t) { *out = cmd_fail(what, "no such staged text"); return 1; }
		if (stage(d, t, &err)) { *out = cmd_fail(what, err); return 1; }
		cmd = ar_printf("%s %s", tool, sub);
	}
	sv *l, *one = sv_arr();
	if (!strcmp(tool, "info") && one_line(args)) { sv_push(one, sv_str(cmd)); l = chip_lines1(d->chip, one); }   /* a 40 byte request instead of 860 */
	else l = chip_lines(d->chip, cmd);
	if (!l) { *out = cmd_fail(what, d->chip->last_error); return 1; }
	*out = joinl(l);
	return 0;
}
static int identity(l2dev *d, char **out)
{
	if (d->chip->hello(d->chip)) { *out = cmd_fail("npu identity", d->chip->last_error); return 1; }
	const char *id = d->chip->identity, *p = strstr(id, "pid="), *s = strstr(id, "start=");
	if (!p || !s) { *out = cmd_fail("npu identity", id); return 1; }
	*out = ar_printf("%ld:%ld", strtol(p + 4, NULL, 10), strtol(s + 6, NULL, 10));
	return 0;
}
static int restore_locked(l2dev *d, char **out)
{
	char *err = NULL;
	const char *base = rd(&d->io, "/etc/switchd/asic-baseline.txt", NULL);
	if (!base) { *out = cmd_fail("restore-locked", "no baseline"); return 1; }
	if (txn_begin(d, &err)) { *out = cmd_fail("restore-locked", err); return 1; }
	char a[256];
	int ok = chip_cmd(d->chip, "restore-begin", a, sizeof a) == 0;
	for (const char *p = base; ok && *p;) {
		const char *e = strchr(p, '\n'); size_t n = e ? (size_t)(e - p) : strlen(p);
		if (n) ok = chip_cmd(d->chip, ar_printf("restore-line %.*s", (int)n, p), a, sizeof a) == 0;
		p += n + (e ? 1 : 0);
	}
	if (ok) ok = chip_cmd(d->chip, "restore-apply", a, sizeof a) == 0;
	const char *cerr = ok ? NULL : ar_strdup(d->chip->last_error);
	int rc = txn_end(d, ok ? 0 : 1);
	if (!ok || rc) { *out = cmd_fail("restore-locked", cerr ? cerr : ar_printf("policy transaction status %d", rc)); return 1; }
	*out = ar_strdup("RESTORED\n");
	return 0;
}
/* armed apply: output is the accumulated APPLY_OUT text */
static void ab(l2dev *d, const char *s) { size_t a = d->armed ? strlen(d->armed) : 0, b = strlen(s); d->armed = realloc(d->armed, a + b + 1); memcpy(d->armed + a, s, b + 1); }
static int armed(l2dev *d, const char *path, int repair, char **out)
{
	free(d->armed); d->armed = NULL; ab(d, "");
	d->armed_rc = 0; d->armed_on = 0;
	char *err = NULL;
	const char *t = staged_text(d, path);
	if (!t) { ab(d, "no such staged plan\nTXN_EXIT 1\n"); *out = ar_strdup(d->armed); return 0; }
	if (txn_begin(d, &err)) { ab(d, ar_printf("%s\nTXN_EXIT 4\n", err)); *out = ar_strdup(d->armed); return 0; }
	char a[512];
	if (stage(d, t, &err) || chip_cmd(d->chip, repair ? "plan-arm repair" : "plan-arm", a, sizeof a)) {
		ab(d, ar_printf("%s\n", err ? err : d->chip->last_error));
		ab(d, ar_printf("TXN_EXIT %d\n", txn_end(d, 1)));
		*out = ar_strdup(d->armed);
		return 0;
	}
	const char *r = strstr(a, "READY ");
	ab(d, ar_printf("%s\n", r ? r : "READY full"));
	d->armed_on = 1;
	*out = ar_strdup(d->armed);
	return 0;
}
/* The transaction's status marks the policy as possibly partial (npud then stays on the software
 * path). A plan aborted before plan-go, or one the NPU restored after a failed write, leaves the
 * chip in its previous state (less any STP cuts), so those end the transaction with 0. */
static int armed_step(l2dev *d, const char *name, char **out)
{
	char a[512];
	if (!strcmp(name, "armed-go") && d->armed_on) {
		d->armed_on = 0;
		if (chip_cmd(d->chip, "plan-go", a, sizeof a)) {
			ab(d, ar_printf("%s\n", d->chip->last_error));
			d->armed_rc = !strstr(d->chip->last_error, "apply failed and restored");
		} else { const char *m = strstr(a, "MODE "); ab(d, ar_printf("%s\nAPPLIED\n", m ? m : "MODE full")); }
	} else if (!strcmp(name, "armed-abort")) {
		if (d->armed_on) { chip_cmd(d->chip, "plan-abort", a, sizeof a); d->armed_on = 0; }
		ab(d, "ABORTED\n");
	} else if (!strcmp(name, "armed-close")) {
		if (d->armed_on) { chip_cmd(d->chip, "plan-abort", a, sizeof a); d->armed_on = 0; }
		if (d->txn_pid > 0 || d->txn_hook) ab(d, ar_printf("TXN_EXIT %d\n", txn_end(d, d->armed_rc)));
	}
	*out = ar_strdup(d->armed ? d->armed : "");
	return 0;
}
int l2dev_lag_tick(l2dev *d)
{
	if (!d->lag_text) return 0;
	char *err = NULL;
	if (stage(d, d->lag_text, &err)) return -1;
	return chip_lines(d->chip, "lag tick") ? 0 : -1;
}

/* l2port parameters (hwonly | protected | bpdu_filter | boot). */
#define L2PORT_PARAM "/sys/module/npu/parameters/l2port_"
/* The parameters stay readable and writable while the subsystem is stopped or failed:
 * l2port is usable only while npu.ko reports it running ("<name> <state> <errno> <starts> <reason>"). */
#define NPU_STATUS "/sys/module/npu/parameters/status"
static const char *l2port_state(l2dev *d)
{
	char *s = read_file(P(d, NPU_STATUS), 4096, NULL);
	const char *l = s ? strstr(ar_printf("\n%s", s), "\nl2port ") : NULL;
	if (!l) return "missing";
	l += 8;
	return ar_strndup(l, strcspn(l, " \n"));
}
static int l2port_op(l2dev *d, const char *name, const char *param, const char *value, char **out)
{
	if (!param || (strcmp(param, "hwonly") && strcmp(param, "protected") && strcmp(param, "bpdu_filter") && strcmp(param, "boot"))) { *out = ar_printf("unknown l2port parameter %s", param ? param : "nil"); return 1; }
	if (!d->l2port_read) {
		const char *st = l2port_state(d);
		if (strcmp(st, "running")) { *out = ar_printf("l2port subsystem %s", st); return 1; }
	}
	if (!strcmp(name, "l2port-read")) {
		if (d->l2port_read) { const char *v = d->l2port_read(d, param); if (!v) return 1; *out = ar_strdup(v); return 0; }
		char *s = read_file(P(d, ar_printf(L2PORT_PARAM "%s", param)), 4096, NULL);
		if (!s) return 1;
		*out = s;
		return 0;
	}
	int locked = !strcmp(name, "l2port-write-locked");
	if (!locked && strcmp(name, "l2port-write")) { *out = ar_printf("unknown l2io op %s", name); return 1; }
	char *err = NULL;
	if (locked && txn_begin(d, &err)) { *out = err; return 1; }
	int rc = 0;
	if (d->l2port_write) { if (d->l2port_write(d, param, value ? value : "")) { *out = ar_printf("l2port rejected %s: Invalid argument", param); rc = 1; } }
	else {
		int fd = open(P(d, ar_printf(L2PORT_PARAM "%s", param)), O_WRONLY | O_CLOEXEC);
		if (fd < 0) { *out = ar_printf("l2port parameter %s not writable", param); rc = 1; }
		else {
			const char *t = ar_printf("%s\n", value ? value : "");
			ssize_t w = write(fd, t, strlen(t));
			int er = errno;
			if (close(fd) && w >= 0) { er = errno; w = -1; }
			if (w < 0 || (size_t)w != strlen(t)) { *out = ar_printf("l2port rejected %s: %s", param, strerror(er)); rc = 1; }
		}
	}
	if (locked) { int tx = txn_end(d, rc); if (!rc && tx) { *out = ar_printf("policy transaction failed (status %d)", tx); rc = 1; } }
	if (!rc) *out = ar_strdup("");
	return rc;
}
static int op(l2io *io, const char *name, sv *args, char **out)
{
	l2dev *d = D(io);
	const char *a0 = sv_s(sv_at(args, 0)), *a1 = sv_s(sv_at(args, 1));
	if (!strcmp(name, "plan")) {
		if (d->plan_err) { *out = ar_strdup(d->plan_err); return 1; }
		if (!d->plan_json && d->plan_live) {
			char *e = NULL, *j = d->plan_live(d, &e);
			if (!j) { *out = ar_printf("command failed: l2-plan\n%s", e ? e : "?"); return 1; }
			*out = j;
			return 0;
		}
		*out = ar_strdup(d->plan_json ? d->plan_json : "null");
		return 0;
	}
	if (!strcmp(name, "sh")) {
		if (ls_query(d, a0, out)) return 0;
		if (d->native && !d->run) {
			char *o = NULL;
			int rc = d->native(a0, &o);
			if (rc != -2) { if (rc) { *out = cmd_fail(a0, o ? o : ""); return 1; } *out = o ? o : ar_strdup(""); return 0; }
		}
		return shell(d, a0, 20000, out);
	}
	if (!strcmp(name, "sha")) { char h[65]; sha256_hex(a0, strlen(a0), h); *out = ar_printf("%s  -\n", h); return 0; }
	if (!strcmp(name, "identity")) return identity(d, out);
	if (!strcmp(name, "put")) { *out = ar_strdup(put(d, a0, a1)); return 0; }
	if (!strcmp(name, "npu")) return npu(d, a0, a1, out);
	if (!strcmp(name, "restore-locked")) return restore_locked(d, out);
	if (!strcmp(name, "armed")) return armed(d, a0, streq(a1, "repair"), out);
	if (!strncmp(name, "armed-", 6)) return armed_step(d, name, out);
	if (!strcmp(name, "members-read") && d->members_read) { const char *m = d->members_read(d); if (!m) return 1; *out = ar_strdup(m); return 0; }
	if (!strcmp(name, "members-write") && d->members_write) { if (d->members_write(d, a0 ? a0 : "")) { *out = ar_strdup("hwdom rejected members: Invalid argument"); return 1; } return 0; }
	if (!strcmp(name, "members-read")) {
		char *s = rd(io, "/sys/module/npu/parameters/hwdom_members", NULL);
		if (!s) return 1;
		*out = s;
		return 0;
	}
	if (!strcmp(name, "members-write")) {
		int fd = open(P(d, "/sys/module/npu/parameters/hwdom_members"), O_WRONLY | O_CLOEXEC);
		if (fd < 0) { *out = ar_strdup("hwdom members parameter not writable"); return 1; }
		const char *t = ar_printf("%s\n", a0 ? a0 : "");
		ssize_t w = write(fd, t, strlen(t));
		int er = errno;
		if (close(fd) && w >= 0) { er = errno; w = -1; }
		if (w < 0 || (size_t)w != strlen(t)) { *out = ar_printf("hwdom rejected members: %s", strerror(er)); return 1; }
		return 0;
	}
	if (!strncmp(name, "l2port-", 7)) return l2port_op(d, name, a0, a1, out);
	*out = ar_printf("unknown l2io op %s", name);
	return 1;
}
static double tm(l2io *io) { (void)io; return (double)time(NULL); }
static double clk(l2io *io) { (void)io; struct timeval t; gettimeofday(&t, NULL); return t.tv_sec + t.tv_usec / 1e6; }
static void slp(l2io *io, double s) { (void)io; struct timespec t = { (time_t)s, (long)((s - (time_t)s) * 1e9) }; nanosleep(&t, NULL); }
static void lg(l2io *io, const char *line)
{
	l2dev *d = D(io);
	if (!d->logf && d->logpath) d->logf = fopen(d->logpath, "a");
	FILE *f = d->logf ? d->logf : stderr;
	fprintf(f, "l2ctl: %s\n", line);
	fflush(f);
	if (d->logf && d->logpath && ftell(d->logf) >= 262144) {
		fclose(d->logf); d->logf = NULL;
		rename(d->logpath, ar_printf("%s.1", d->logpath));
	}
}
static void slg(l2io *io, const char *prio, const char *msg)
{
	l2dev *d = D(io);
	if (d->no_syslog) return;
	int p = !strcmp(prio, "err") ? LOG_ERR : !strcmp(prio, "warning") ? LOG_WARNING : LOG_INFO;
	openlog("l2ctl", 0, LOG_DAEMON);
	syslog(p, "%s", msg);
	closelog();
}
static void outw(l2io *io, const char *text)
{
	l2dev *d = D(io);
	free(d->last_out);
	d->last_out = strdup(text);
}
static int cutnames(l2io *io, const char **tool, const char **lib)
{
	l2dev *d = D(io);
	char t[128], l[128];
	if (!d->cut || !d->cut->names(d->cut, t, sizeof t, l, sizeof l)) return 0;
	*tool = ar_strdup(t); *lib = ar_strdup(l);
	return 1;
}
void l2dev_init(l2dev *d, chip *c, const char *root)
{
	memset(d, 0, sizeof *d);
	d->chip = c;
	d->root = root;
	l2io io = { d, rd, wr, rmf, lsdir, acc, op, tm, clk, slp, lg, slg, outw, rnm, cutnames };
	d->io = io;
}
