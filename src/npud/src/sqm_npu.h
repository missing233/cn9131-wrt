/* NPU shaping for sqm-scripts npu.qos: option translation, classification keys, the shaper
 * plan and the request table (worker thread only). Overview: docs/acceleration.md, "QoS and shaping". */
#ifndef NPUD_SQM_NPU_H
#define NPUD_SQM_NPU_H
#include "npud.h"

#define SQM_IFACES 8          /* 16 shapers in the agent: 8 interfaces x 2 directions */
#define SQM_KEYS 4            /* classification keys per shaper (shape.c SH_KEYS) */
#define SQM_PK 8              /* keys of one NPU port and direction over all shapers (shape.c SH_PK) */
#define SQM_NPORT 5           /* NPU ports (shape.c SH_NPORT) */
#define SQM_KBPS_MAX 40000000
#define SQM_LCORE_FRAMES 1024 /* frames one shaper holds per lcore (shape.c SH_LIMIT) */
#define SQM_REQ_DIR "/var/run/sqm-npu"   /* npu.qos: <IFACE>.json = its sqm_set request (read only here) */

enum { SQM_PLAIN, SQM_VLAN, SQM_PPPOE, SQM_PORT0, SQM_TUNNEL, SQM_BOND, SQM_DIFFSERV, SQM_NTIER };
/* A request needing a tier that is still false is refused (diffserv: degraded to besteffort). */
extern int sqm_tier[SQM_NTIER];
extern const char *const sqm_tier_name[SQM_NTIER];

/* sqm_set request -> {dev, warnings, up={..., ip}, down={...}} (ip: cake counts from the IP header) (a direction shaped at 0 kbit/s is
 * absent); sections: the sqm queue sections (use_mq). NULL and *err (stable text) when refused. */
lt *sqm_translate(const lt *req, const lt *sections, lt **err);
/* Device facts {kind=eth|ppp|tun, u=underlay, sid, tun, brif} -> {keys, tiers, extra, extra_ip}, or NULL and *why.
 * extra / extra_ip: bytes of a frame on the NPU port before what the qdisc counts from skb->len / the IP header. */
lt *sqm_keys(const lt *facts, lt **why);
/* The netifd interface (entry of the dump) that says what dev is: the one whose protocol made the session or
 * tunnel when an alias or a dynamic child on the same l3_device is listed too. NULL: none has it. */
const lt *sqm_pick_iface(const lt *ifs, const char *dev);
/* reqs: dev -> {e, slot, seq} or {err} (refused at start-up); keyres: dev -> sqm_keys result, or {why}
 * (with pending: not there yet, kept), or with refused = the reason the agent gave for it.
 * -> {devs = dev -> {state = active|refused|pending, reason, warnings, up, down, ids}, shapers = id -> {line, keys}, ports = [dpdk],
 *    switch_ports = [{port, dir = up|down, code (-1 any), interface}] of the port 0 keys: what the NPU shapes
 *    on a switch port, for switchd's wan_qos} */
lt *sqm_eval(const lt *reqs, const lt *keyres);
/* What the agent gets for dev in an evaluation (its shapers' lines and keys), NULL when not active */
lt *sqm_dev_sig(const lt *ev, const char *dev);
/* The request a refused batch is put on: of the active ones whose shapers the plan from have changes,
 * the one evaluated last (newest seq). NULL: the batch only removes shapers. */
const char *sqm_blame(const lt *ev, const lt *have);
/* Agent lines from the shapers in effect (have, NULL after a USFP restart) to want; *expect for
 * npuctl_ctl_ok. "" when nothing changes. */
lt *sqm_plan(const lt *want, const lt *have, lt **expect);
/* "OK on=1 dir=0 ..." of shape-get -> its counters under their names, NULL when not such a line */
lt *sqm_parse_get(const lt *line);
/* Stable reason for a reply to a sqm_plan batch that npuctl_ctl_ok refused (bad: its label=line). */
lt *sqm_reply_error(const lt *out, const lt *bad);

/* request table */
const lt *sqm_reqs(void);
int sqm_req_set(const lt *req, const lt *sections, lt **err);
int sqm_req_clear(const char *dev);   /* 1 when there was one */
/* A request npu.qos left in /var/run/sqm-npu (name: the file's IFACE) at npud start-up. One it refuses
 * stays in the table, refused, until sqm_clear. */
void sqm_req_boot(const lt *req, const char *name, const lt *sections);
/* "dev: reason" of the start-up requests the last evaluation refused; each is reported once (a pending
 * one when it is refused) */
lt *sqm_req_boot_report(void);
void sqm_req_reset(void);
/* per-device view of the last evaluation (sqm_eval devs), for the sqm_set answer */
const lt *sqm_view(void);
void sqm_view_set(lt *v);   /* takes v */
/* switch ports the NPU shapes as applied (sqm_eval switch_ports), NULL: none; worker thread */
const lt *sqm_view_switch(void);
void sqm_switch_set(lt *sw);   /* takes sw */
#endif
