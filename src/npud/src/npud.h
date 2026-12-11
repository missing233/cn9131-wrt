/* npud: x86 control daemon for the NPU (protocol acceleration, RSS/parser, NPU channel, USFP
 * watchdog, WAN QoS, SFP). */
#ifndef NPUD_H
#define NPUD_H
#include "lt.h"
#include "lpat.h"
#include <stdarg.h>

typedef struct lfn lfn;
struct lfn { lt *(*call)(lfn *self, lt **args, int n); void *ud; };
lt *lfn_call(lfn *f, int n, ...);        /* args borrowed, result new ref (single value) */

/* error raising: set, return NULL; callers propagate */
void lerr(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
const char *lerr_msg(void);
int lerr_pending(void);
void lerr_clear(void);

int valid_ifname(const char *s);                 /* accel.valid_name */
lt *lt_strs(const lt *v);

lt *board_empty(const char *model, const char *reason);
lt *board_range(const lt *names, const char *style, const char *prefix);
lt *board_derive(const lt *b);
lt *board_active(void);
void board_set(lt *D);
lt *board_load(const char *dir, const char *model);
lt *board_base(const char *dev, const char *suffix_pat);
typedef struct { const char *dmi, *dmi_raw, *platform, *cache, *sysinfo_dir; } board_paths;
extern board_paths BOARD_PATHS;
extern int board_no_npu;
#define BOARD_DMESG_CMD "dmesg | grep -m1 'Detected platform'"
lt *board_parse_smbios(const lt *blob);
lt *board_facts(lfn *readf, lfn *run);
lt *board_detect(const lt *facts, const lt *boards, lt **how);
lt *board_detect_live(const char *dir, int write_cache);
lt *board_select(const char *dir);
int board_sysinfo(const char *dir, int early, lt **a, lt **b);

lt *ip6_parse(const lt *s);
lt *ip6_format(const lt *g);
lt *ip6_mask(const lt *g, double len);
lt *ip6_hex(const lt *g);
lt *ip6_prefix(const lt *s);
int ip6_contains(const lt *p, const lt *q);
int ip6_overlap(const lt *p, const lt *q);
int ip6_special(const lt *p);
lt *ip6_compact(const lt *list);
lt *ip6_intersect(const lt *p, const lt *q);    /* borrowed p or q, or NULL */
lt *ip6_first_host(const lt *p);

#define ACCEL_SLOTS 63
lt *accel_underlay(const lt *dev, lt **why);
int accel_front_panel(const lt *dev);
lt *accel_select_ifaces(const lt *list, const lt *dump, lfn *isbond, int *autop);
lt *accel_bond_member(const lt *slave, const char *proto);
lt *accel_bond_underlay(const lt *dev, const lt *base, const lt *slaves, const lt *protos, lt **why);
/* link-layer code of a leg (the adapter's): bits 0-11 outer VID, 12 outer 802.1ad, 13-24 inner VID,
 * 25 inner 802.1ad; a plain 802.1Q VID is its own code */
#define ACCEL_W_OAD (1L << 12)
#define ACCEL_W_IAD (1L << 25)
int accel_wire_ok(double c);
lt *accel_vlan_underlay(const lt *dev, const lt *protos, const lt *pports, lt **why);
int accel_qinq(const lt *dev, const char *proto);
lt *accel_macvlan_underlay(const lt *dev, lt *lower, lt **why);
lt *accel_bridge_underlay(const lt *dev, const lt *base, const lt *members, const lt *vlans, const lt *protos,
			  const lt *pports, lt **why);
lt *accel_bridge_flatten(const lt *members, const lt *bonds, lt *vlans, lt *protos);
const char *accel_bridge_fw(const lt *switchd_facts);
lt *accel_vlan_parent(const lt *dev);
size_t accel_slots(const lt *c);
lt *accel_snapshot(lfn *call, lfn *read, lfn *run, lt *cache);
lt *accel_ppp_binding(const lt *snap, const lt *iface);
lt *accel_verify_ppp(const lt *snap, const lt *ifaces, lfn *call, lfn *read, lfn *run);
lt *accel_ctx_tag(double d, double k);
/* the line for npu.ko's tag set (sysfs l3dev/tags): every context's tag, with the front ports its
 * NPU contexts cover once programmed ("tag@port"); pending contexts and covered=0 give the tag alone */
lt *accel_tags_line(const lt *ctx, const lt *pending, int covered);
/* the queues the agent attaches on a line port: all it has, up to its NQ (src/offload adapter.c) */
#define ACCEL_ATTACH_MAXQ 16
lt *accel_fam_text(const lt *f);
lt *accel_bind_line(const lt *c, lt **why);
lt *accel_parse_status(const lt *text, int complete, int *cut);
int accel_bound(const lt *e, const lt *c, lt **why);
int accel_leg_vlif(const lt *e, char *key, size_t n);
const char *accel_ctx_path(const lt *e, const lt *c, const lt *vlif, lt **why);
lt *accel_plan(const lt *cur, const lt *want, const lt *kst);
lt *accel_npu_ops(const lt *dels, const lt *sets, const lt *ports, const lt *detach);
lt *accel_auto_proto(void);

lt *ppp_prepare(const lt *dump, const lt *pppoe);
lt *ppp_observe(const lt *iface, const lt *dump, const lt *pppoe, lfn *read, const lt *prepared);
lt *ppp_record(const lt *l3dev, lfn *read, lfn *run, lt *cache, const lt *generation, const lt *uptime);
lt *ppp_batch(const lt *dump, lfn *read, lfn *run, lt *cache, lt **index);
lt *ppp_stable(const lt *first, const lt *last);
lt *ppp_ipv6_info(const lt *dump, const lt *l3dev, lt **why);
lfn *ppp_memo_read(lfn *read);
void ppp_memo_free(lfn *f);

lt *tun_ip4(const lt *s);
lt *tun_hex6(const lt *s);
lt *tun_parse_link(const lt *text);
lt *tun_parse_addr4(const lt *text, lt **plen);
lt *tun_parse_route6(const lt *text, const lt *peer, lt **dev, lt **src);
lt *tun_parse_neigh(const lt *text, lt **state);
lt *tun_parse_fmr(const lt *text);
lt *tun_parse_psid(const lt *text);
lt *tun_hex32(double n);
lt *tun_observe(const lt *iface, const lt *s, const lt *k);
lt *tun_stable(const lt *first, const lt *last);

#define NPUCTL_PROTO 1
lt *npuctl_ops(const lt *dels, const lt *sets, const lt *ports, const lt *detach);
lt *npuctl_ctl_lines(const lt *ops, lt **expect);
int npuctl_ctl_ok(const lt *out, const lt *expect, lt **bad);
int npuctl_retryable(const lt *bad);
lt *npuctl_parse_header(const lt *out);
lt *npuctl_errors(void);

lt *wq_shapers(void);
lt *wq_parse_qdiscs(const lt *list);
lt *wq_parse_mirred(const lt *list);
lt *wq_shaped(const lt *by, const lt *mirred);
lt *wq_sqm_sections(const lt *sections);
lt *wq_reason(const lt *dev, const lt *sh, const lt *sqm);
lt *wq_context_hit(const lt *c, const lt *shaped, lfn *lower);
lt *wq_flag_targets(const lt *shaped, lfn *front, lfn *is_bridge, lfn *uppers, lt **warn);
lt *wq_flag_plan(const lt *want, const lt *owned, lfn *cur, lfn *ifindex, lt **clear, lt **forget);
int wq_cache_ok(const lt *cache, const lt *gen, lfn *ifindex);
lt *wq_npu_plan(const lt *want_pp2, const lt *dscp, const lt *have, int fresh, const lt *npu_ports, lt **expect, lt **nextj);

lt *nq_read(const lt *sections);
lt *nq_from_ubus(const lt *reply);
lt *nq_compile(const lt *q, const lt *caps);
lt *nq_caps(void);
double nq_pp2_cbs(double kbps);
lt *nq_step_down(const lt *kbps);
lt *nq_egress_words(const lt *kbps, lt **word_or_why);

lt *uw_defaults(void);
lt *uw_kmsg_patterns(void);
lt *uw_config(const lt *raw);
lt *uw_kmsg_hits(const lt *text);
lt *uw_parse_probe(const lt *text, int ok);
lt *uw_step(const lt *cfg, const lt *st, const lt *ob, lt **action, lt **info);
lt *uw_format_record(const lt *t);
lt *uw_parse_records(const lt *text);
lt *uw_reboot_epochs(const lt *records);
lt *uw_summary(const lt *records, double now, const lt *cfg);

lt *sfp_cages(const lt *board);
lt *sfp_port_config(const lt *section, lt **warn);
lt *sfp_batch(const lt *cages, const lt *configs);
lt *sfp_parse(const lt *line);
lt *sfp_dbm(const lt *raw);
lt *sfp_view(const lt *t, const lt *port);
lt *sfp_view_cage(const lt *t, const lt *port, int npu);
lt *sfp_collect(const lt *text, lt **err);
lt *sfp_hex_reply(const lt *line, lt **bytes);
lt *sfp_blob(int present, const lt *a0, const lt *a2);
#endif
