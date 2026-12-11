/* Kernel bridge VLAN table parser and notification filter (see brvlan.h). */
#include "brvlan.h"
#include <string.h>

#define ALIGN4(n) (((n) + 3u) & ~3u)
#define NLHDR 16u
#define IFIHDR 16u
#define RTAHDR 4u

static unsigned u16(const unsigned char *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t u32(const unsigned char *p) { uint32_t v; memcpy(&v, p, 4); return v; }

static sv *range(unsigned lo, unsigned hi, unsigned flags)
{
	sv *r = sv_obj();
	sv_set(r, "lo", sv_num(lo)); sv_set(r, "hi", sv_num(hi));
	sv_set(r, "untagged", sv_bool((flags & BRVLAN_F_UNTAGGED) != 0)); sv_set(r, "pvid", sv_bool((flags & BRVLAN_F_PVID) != 0));
	return r;
}
/* IFLA_AF_SPEC payload → ranges; NULL on a malformed table */
static sv *vlan_list(const unsigned char *p, size_t len, const char **err)
{
	sv *out = sv_arr();
	int open = 0; unsigned begin = 0, bflags = 0;
	for (size_t off = 0; off + RTAHDR <= len;) {
		unsigned alen = u16(p + off), type = u16(p + off + 2) & 0x3fff;
		if (alen < RTAHDR || off + alen > len) { *err = "truncated bridge attribute"; return NULL; }
		if (type == BRVLAN_INFO) {
			if (alen < RTAHDR + 4) { *err = "short bridge_vlan_info"; return NULL; }
			unsigned flags = u16(p + off + RTAHDR), vid = u16(p + off + RTAHDR + 2);
			if (vid < 1 || vid > 4094) { *err = "VLAN id out of range"; return NULL; }
			if (flags & BRVLAN_F_RANGE_BEGIN) {
				if (open) { *err = "range begin inside a range"; return NULL; }
				open = 1; begin = vid; bflags = flags;
			} else if (flags & BRVLAN_F_RANGE_END) {
				if (!open || vid <= begin) { *err = "range end without its begin"; return NULL; }
				sv_push(out, range(begin, vid, bflags));
				open = 0;
			} else {
				if (open) { *err = "single VLAN inside a range"; return NULL; }
				sv_push(out, range(vid, vid, flags));
			}
		}
		off += ALIGN4(alen);
	}
	if (open) { *err = "range begin without its end"; return NULL; }
	return out;
}
sv *brvlan_parse(const unsigned char *buf, size_t len, const char **err)
{
	sv *out = sv_obj();
	*err = NULL;
	for (size_t off = 0; off + NLHDR <= len;) {
		uint32_t mlen = u32(buf + off);
		unsigned type = u16(buf + off + 4);
		if (mlen < NLHDR || off + mlen > len) { *err = "truncated netlink message"; return NULL; }
		if (type == BRVLAN_RTM_NEWLINK) {
			if (mlen < NLHDR + IFIHDR) { *err = "short ifinfomsg"; return NULL; }
			const unsigned char *a = buf + off + NLHDR + IFIHDR;
			size_t alen = mlen - NLHDR - IFIHDR;
			const char *name = NULL; sv *vl = sv_arr();
			for (size_t o = 0; o + RTAHDR <= alen;) {
				unsigned l = u16(a + o), t = u16(a + o + 2) & 0x3fff;
				if (l < RTAHDR || o + l > alen) { *err = "truncated link attribute"; return NULL; }
				if (t == BRVLAN_IFLA_IFNAME && l > RTAHDR) {
					const char *s = (const char *)a + o + RTAHDR;
					if (!memchr(s, 0, l - RTAHDR)) { *err = "unterminated ifname"; return NULL; }
					name = s;
				} else if (t == BRVLAN_IFLA_AF_SPEC) {
					vl = vlan_list(a + o + RTAHDR, l - RTAHDR, err);
					if (!vl) return NULL;
				}
				o += ALIGN4(l);
			}
			if (!name) { *err = "link message without a name"; return NULL; }
			if (sv_has(out, name)) { *err = "device listed twice"; return NULL; }
			sv_set(out, name, vl);
		}
		off += ALIGN4(mlen);
	}
	return out;
}

static uint32_t fnv(uint32_t h, const unsigned char *p, size_t n) { while (n--) { h ^= *p++; h *= 16777619u; } return h; }
/* The bridge port attributes the hardware eligibility of a port is judged on (l2_facts.c
 * facts_collect, brport_ok): state, hairpin, BPDU guard, root block, fast leave, learning,
 * unicast/multicast/broadcast flood, proxy ARP (and Wi-Fi), multicast to unicast, neighbour
 * suppression, isolated, locked. The STP timers and designated-bridge fields of the same
 * notification change on their own and are left out. */
static const unsigned char POLICY[] = { 1, 4, 5, 6, 7, 8, 9, 10, 12, 27, 28, 30, 32, 33, 39 };
static int policy_attr(unsigned t) { for (size_t i = 0; i < sizeof POLICY; i++) if (POLICY[i] == t) return 1; return 0; }
static void forget(brport_seen *t, int ifindex)
{
	for (int i = 0; i < t->n; i++) if (t->e[i].ifindex == ifindex) { t->e[i] = t->e[--t->n]; return; }
}
int brport_notify(brport_seen *t, const unsigned char *msg, size_t len)
{
	if (len < NLHDR + IFIHDR || u32(msg) > len || u32(msg) < NLHDR + IFIHDR || msg[NLHDR] != BRVLAN_AF_BRIDGE) return 0;
	unsigned type = u16(msg + 4);
	int ifindex; memcpy(&ifindex, msg + NLHDR + 4, 4);
	if (type == BRVLAN_RTM_DELLINK) { forget(t, ifindex); return 1; }
	if (type != BRVLAN_RTM_NEWLINK) return 0;
	const unsigned char *a = msg + NLHDR + IFIHDR;
	size_t alen = u32(msg) - NLHDR - IFIHDR;
	const unsigned char *af = NULL, *pi = NULL; size_t aflen = 0, pilen = 0;
	for (size_t o = 0; o + RTAHDR <= alen;) {
		unsigned l = u16(a + o), ty = u16(a + o + 2) & 0x3fff;
		if (l < RTAHDR || o + l > alen) return 1;   /* unreadable: let the reconcile read the facts */
		if (ty == BRVLAN_IFLA_AF_SPEC) { af = a + o + RTAHDR; aflen = l - RTAHDR; }
		else if (ty == BRVLAN_IFLA_PROTINFO) { pi = a + o + RTAHDR; pilen = l - RTAHDR; }
		o += ALIGN4(l);
	}
	if (!pi) return 1;   /* the bridge itself, or a port joining or leaving */
	uint32_t h = fnv(2166136261u, af, af ? aflen : 0);
	for (size_t o = 0; o + RTAHDR <= pilen;) {
		unsigned l = u16(pi + o), ty = u16(pi + o + 2) & 0x3fff;
		if (l < RTAHDR || o + l > pilen) return 1;
		if (policy_attr(ty)) h = fnv(h, pi + o, l);
		o += ALIGN4(l);
	}
	for (int i = 0; i < t->n; i++) if (t->e[i].ifindex == ifindex) {
		if (t->e[i].hash == h) return 0;
		t->e[i].hash = h;
		return 1;
	}
	if (t->n < BRPORT_SEEN) { t->e[t->n].ifindex = ifindex; t->e[t->n].hash = h; t->n++; }
	return 1;
}
