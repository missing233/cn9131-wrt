/* SPDX-License-Identifier: GPL-2.0-or-later
 * One-time repair of the empty TAPPRE hook alias in mangle or raw produced by this image's
 * five-hook libiptc. Requires the six-hook headers from the accompanying
 * iptables patch. Lab recovery utility, not a general firewall restore tool.
 * Default: inspect only. --repair requires an exclusive backup pathname.
 * Run through policy-transaction and stop concurrent firewall writers.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <net/if.h>
#ifdef REPAIR_IPV6
#include <linux/netfilter_ipv6/ip6_tables.h>
#define FAMILY AF_INET6
#define LEVEL IPPROTO_IPV6
#define INFO struct ip6t_getinfo
#define ENTRIES struct ip6t_get_entries
#define ENTRY struct ip6t_entry
#define REPLACE struct ip6t_replace
#define GET_INFO IP6T_SO_GET_INFO
#define GET_ENTRIES IP6T_SO_GET_ENTRIES
#define SET_REPLACE IP6T_SO_SET_REPLACE
#define TARGET ip6t_get_target
#else
#include <linux/netfilter_ipv4/ip_tables.h>
#define FAMILY AF_INET
#define LEVEL IPPROTO_IP
#define INFO struct ipt_getinfo
#define ENTRIES struct ipt_get_entries
#define ENTRY struct ipt_entry
#define REPLACE struct ipt_replace
#define GET_INFO IPT_SO_GET_INFO
#define GET_ENTRIES IPT_SO_GET_ENTRIES
#define SET_REPLACE IPT_SO_SET_REPLACE
#define TARGET ipt_get_target
#endif

static void fail(const char *s) { fprintf(stderr, "%s: %s\n", s, strerror(errno)); exit(1); }
static void require(int ok, const char *s) { if (!ok) { errno = EINVAL; fail(s); } }
static void write_all(int fd, const void *p, size_t n)
{
    const char *b = p;
    while (n) { ssize_t k = write(fd, b, n); if (k <= 0) fail("backup write"); b += k; n -= k; }
}

int main(int argc, char **argv)
{
    const char *table = "mangle";
    if (argc >= 3 && !strcmp(argv[1], "--table")) {
        table = argv[2]; argv += 2; argc -= 2;
    }
    require(!strcmp(table, "mangle") || !strcmp(table, "raw"), "only mangle/raw supported");
    int repair = argc == 3 && !strcmp(argv[1], "--repair");
    require(argc == 1 || repair, "usage: tappre-repair [--table mangle|raw] [--repair backup-file]");
    require(NF_INET_NUMHOOKS == 6, "six-hook ABI required");
    int lock = open("/var/run/xtables.lock", O_CREAT|O_RDWR, 0600);
    if (lock < 0 || flock(lock, LOCK_EX|LOCK_NB)) fail("xtables lock");
    int fd = socket(FAMILY, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) fail("socket");
    INFO info = {0}; strcpy(info.name, table);
    socklen_t len = sizeof(info);
    if (getsockopt(fd, LEVEL, GET_INFO, &info, &len)) fail("get info");
    require(len == sizeof(info) && info.size < 16*1024*1024, "table size/ABI");
    printf("family=%d size=%u entries=%u valid_hooks=%x\n", FAMILY, info.size, info.num_entries, info.valid_hooks);
    for (int i=0;i<6;i++) printf("hook[%d]=%u underflow[%d]=%u\n", i, info.hook_entry[i], i, info.underflow[i]);
    if (!repair) return 0;
    require((info.valid_hooks & 0x21) == 0x21, "both PREROUTING and TAPPRE required");
    require(info.hook_entry[5] == info.hook_entry[0] && info.underflow[5] == info.underflow[0]
         && info.hook_entry[0] == info.underflow[0], "only empty PREROUTING alias is repairable");
    len = sizeof(ENTRIES) + info.size;
    ENTRIES *old = calloc(1, len); require(old != NULL, "allocate entries");
    strcpy(old->name, table); old->size = info.size;
    if (getsockopt(fd, LEVEL, GET_ENTRIES, old, &len)) fail("get entries");
    require(len == sizeof(ENTRIES) + info.size, "entry length");
    char *blob = (char *)old->entrytable;
    unsigned off=0,last=0,count=0;
    while (off < info.size) {
        ENTRY *e=(ENTRY *)(blob+off);
        require(info.size-off >= sizeof(*e) && e->next_offset >= sizeof(*e)+sizeof(struct xt_entry_target)
             && e->next_offset <= info.size-off && e->target_offset >= sizeof(*e)
             && e->target_offset + sizeof(struct xt_entry_target) <= e->next_offset, "entry bounds");
        last=off; off+=e->next_offset; count++;
    }
    require(off == info.size && count == info.num_entries, "entry count");
    require(!strcmp(TARGET((ENTRY *)(blob+last))->u.user.name, "ERROR"), "terminal ERROR required");
    ENTRY *accept=(ENTRY *)(blob+info.hook_entry[0]);
    struct xt_standard_target *target=(struct xt_standard_target *)TARGET(accept);
    require(accept->target_offset == sizeof(ENTRY) && !target->target.u.user.name[0]
         && target->verdict == -NF_ACCEPT-1, "empty ACCEPT required");
    for (off=0;off<last;) {
        ENTRY *e=(ENTRY *)(blob+off); struct xt_standard_target *t=(void *)TARGET(e);
        require(t->target.u.user.name[0] || t->verdict < 0 || (unsigned)t->verdict < last, "jump to terminal unsupported");
        off+=e->next_offset;
    }
    for (int i=0;i<6;i++) if (info.valid_hooks & (1U<<i))
        require(info.hook_entry[i] < last && info.underflow[i] < last, "hook at terminal");
    int backup=open(argv[2], O_WRONLY|O_CREAT|O_EXCL, 0600);
    if (backup < 0) fail("create backup");
    write_all(backup, &info, sizeof(info)); write_all(backup, old, len);
    if (fsync(backup)) fail("backup fsync");
    close(backup);
    unsigned extra=accept->next_offset;
    REPLACE *repl=calloc(1, sizeof(*repl)+info.size+extra); require(repl != NULL, "allocate replacement");
    strcpy(repl->name, table); repl->valid_hooks=info.valid_hooks;
    repl->num_entries=info.num_entries+1; repl->size=info.size+extra;
    memcpy(repl->hook_entry, info.hook_entry, sizeof(info.hook_entry));
    memcpy(repl->underflow, info.underflow, sizeof(info.underflow));
    repl->hook_entry[5]=last; repl->underflow[5]=last;
    repl->num_counters=info.num_entries;
    repl->counters=calloc(info.num_entries, sizeof(struct xt_counters));
    require(repl->counters != NULL, "allocate counters");
    char *dst=(char *)repl->entries;
    memcpy(dst, blob, last); memcpy(dst+last, accept, extra);
    memset(&((ENTRY *)(dst+last))->counters, 0, sizeof(struct xt_counters));
    memcpy(dst+last+extra, blob+last, info.size-last);
    if (setsockopt(fd, LEVEL, SET_REPLACE, repl, sizeof(*repl)+repl->size)) fail("replace table");
    puts("TAPPRE now has a separate empty ACCEPT chain; use six-hook libiptc for all later writes.");
    return 0;
}
