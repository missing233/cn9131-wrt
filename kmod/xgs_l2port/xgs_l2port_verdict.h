/* SPDX-License-Identifier: GPL-2.0 */
/*
 * l2port: decision and parsing functions.
 */
#ifndef XGS_L2PORT_VERDICT_H
#define XGS_L2PORT_VERDICT_H
#include <linux/string.h>
#include <linux/types.h>

#define L2PORT_NAMESZ 16		/* IFNAMSIZ */
#define L2PORT_VID_MAX 4094

enum l2port_mode {
	L2PORT_DROP = 1,		/* frames outside the allowed VIDs are dropped both ways */
	L2PORT_BPDU = 2,		/* same, but IEEE STP BPDUs pass both ways (control bridge) */
};

/* hwonly entry: the wire VIDs x86 may use on the port, 0 = untagged; an empty set is the whole port */
struct l2port_set {
	int mode;
	unsigned char vid[4096 / 8];
};

static inline bool l2port_vid_allowed(const struct l2port_set *s, unsigned int vid)
{
	return s->vid[vid >> 3] >> (vid & 7) & 1;
}

/* 01:80:C2:00:00:00: the only frame a bpdu-mode port exchanges with x86 outside its allowed VIDs */
static inline bool l2port_is_bpdu(const unsigned char *da)
{
	static const unsigned char stp[6] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x00 };

	return da && !memcmp(da, stp, 6);
}

/*
 * Wire VID as the chip classifies the frame: an 802.1Q tag, accelerated (accel_proto 0x8100) or
 * inline (eth_proto 0x8100, tci = the two bytes after the Ethernet header, NULL if unreadable);
 * anything else is untagged (0), including 802.1ad, which the chip does not parse.
 */
static inline unsigned int l2port_wire_vid(unsigned int accel_proto, unsigned int accel_tci,
					   unsigned int eth_proto, const unsigned char *tci)
{
	if (accel_proto)
		return accel_proto == 0x8100 ? accel_tci & 0xfff : 0;
	if (eth_proto == 0x8100 && tci)
		return (tci[0] << 8 | tci[1]) & 0xfff;
	return 0;
}

/* hwonly port, rx or tx: true = drop. A frame without a readable Ethernet header is dropped. */
static inline bool l2port_drop(const struct l2port_set *s, unsigned int vid, const unsigned char *da)
{
	return !da || (!l2port_vid_allowed(s, vid) && !(s->mode == L2PORT_BPDU && l2port_is_bpdu(da)));
}

/* bridge forwarding between two protected front ports: true = drop */
/* bpdu_filter port: x86 sends it nothing for the STP group address, every other frame passes */
static inline bool l2port_bpdu_tx_drop(const unsigned char *da)
{
	return da && l2port_is_bpdu(da);
}

static inline bool l2port_fwd_drop(bool in_protected, bool out_protected, bool same_front_port)
{
	return in_protected && out_protected && !same_front_port;
}

/* boot default: a tagged frame (VID != 0) entering a non-VLAN-filtering bridge from a raw front port: true = drop */
static inline bool l2port_boot_drop(bool boot, bool raw_front_port, bool vlan_tag, unsigned int vid, bool br_vlan_filtering)
{
	return boot && raw_front_port && vlan_tag && vid != 0 && !br_vlan_filtering;
}

/* switchdev attribute set from br_set_state: wake the cut thread when a port leaves forwarding (3) */
static inline bool l2port_stp_wake(bool stp_state_attr, unsigned int state)
{
	return stp_state_attr && state != 3;
}

/* l2port_stp file: something this open file has not read yet (a read returns a line, poll is readable) */
static inline bool l2port_stp_unread(long seq, long seen)
{
	return seq != seen;
}

/* raw front port: "PortN" / "PortF1", no VLAN sub-interface suffix */
static inline bool l2port_is_raw_front(const char *name)
{
	return name && !strncmp(name, "Port", 4) && name[4] && !strchr(name, '.');
}

static inline bool l2port_name_char(char c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
}

static inline int l2port_parse_vid(const char *s, size_t n, size_t *i, unsigned int *v)
{
	size_t start = *i;

	*v = 0;
	while (*i < n && s[*i] >= '0' && s[*i] <= '9') {
		*v = *v * 10 + (s[*i] - '0');
		if (*v > L2PORT_VID_MAX)
			return -1;
		(*i)++;
	}
	return *i == start ? -1 : 0;
}

/*
 * One list token. Plain list (set NULL): "<dev>". hwonly list: "<dev>[+<v>...][=bpdu]", <v> a VID
 * 0..4094 or a range a-b (a <= b), each VID at most once.
 * Returns 0 and fills name (and set), or -1 on a malformed token.
 */
static inline int l2port_parse_token(const char *tok, size_t n, char name[L2PORT_NAMESZ], struct l2port_set *set)
{
	size_t i, nl;

	for (nl = 0; nl < n && tok[nl] != '+' && tok[nl] != '='; nl++)
		if (!l2port_name_char(tok[nl]))
			return -1;
	if (!nl || nl >= L2PORT_NAMESZ)
		return -1;
	if (set) {
		memset(set, 0, sizeof(*set));
		set->mode = L2PORT_DROP;
	}
	for (i = nl; i < n && tok[i] == '+';) {
		unsigned int a, b;

		i++;
		if (!set || l2port_parse_vid(tok, n, &i, &a))
			return -1;
		b = a;
		if (i < n && tok[i] == '-') {
			i++;
			if (l2port_parse_vid(tok, n, &i, &b) || b < a)
				return -1;
		}
		for (; a <= b; a++) {
			if (l2port_vid_allowed(set, a))
				return -1;
			set->vid[a >> 3] |= 1 << (a & 7);
		}
	}
	if (i < n) {
		if (!set || n - i != 5 || memcmp(tok + i, "=bpdu", 5))
			return -1;
		set->mode = L2PORT_BPDU;
	}
	memcpy(name, tok, nl);
	name[nl] = 0;
	return 0;
}

static inline size_t l2port_put(char *buf, size_t sz, size_t len, const char *s, size_t n)
{
	while (n-- && len + 1 < sz)
		buf[len++] = *s++;
	buf[len] = 0;
	return len;
}

static inline size_t l2port_put_vid(char *buf, size_t sz, size_t len, unsigned int v)
{
	char d[4];
	size_t k = 0;

	do {
		d[sizeof(d) - ++k] = '0' + v % 10;
		v /= 10;
	} while (v);
	return l2port_put(buf, sz, len, d + sizeof(d) - k, k);
}

/*
 * Canonical hwonly token, read back verbatim by switchd: name, then the allowed VIDs ascending,
 * a run of two or more consecutive VIDs as +a-b, a single VID as +v, then =bpdu.
 * Writes at most sz - 1 characters plus a NUL (sz >= 1) and returns the length written.
 */
static inline size_t l2port_format(char *buf, size_t sz, const char *name, const struct l2port_set *s)
{
	size_t len = l2port_put(buf, sz, 0, name, strlen(name));
	unsigned int v, e;

	for (v = 0; v <= L2PORT_VID_MAX; v = e + 1) {
		e = v;
		if (!l2port_vid_allowed(s, v))
			continue;
		while (e < L2PORT_VID_MAX && l2port_vid_allowed(s, e + 1))
			e++;
		len = l2port_put(buf, sz, len, "+", 1);
		len = l2port_put_vid(buf, sz, len, v);
		if (e > v) {
			len = l2port_put(buf, sz, len, "-", 1);
			len = l2port_put_vid(buf, sz, len, e);
		}
	}
	if (s->mode == L2PORT_BPDU)
		len = l2port_put(buf, sz, len, "=bpdu", 5);
	return len;
}
#endif
