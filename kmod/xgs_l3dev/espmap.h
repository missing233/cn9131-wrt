/* SPDX-License-Identifier: GPL-2.0 */
/* Inbound SA lookup map of bond slaves and bridge ports: the agent's em table, read by USFP.
 * map[port] = 0: the port looks its own SAs up; else 1 + the port it looks them up on, for every VID without an
 * exact entry. ex[]: exact (port, VID) entries, ESPMAP_EX_* packed, sorted by (port, VID).
 * The includer provides u8, u16, u32, u64 and bool. */
#ifndef XGS_L3DEV_ESPMAP_H
#define XGS_L3DEV_ESPMAP_H

#define ESPMAP_N	128	/* interface ids are 7 bits (USFP struct usfp_lif_index) */
#define ESPMAP_SLOTS	64	/* exact entries the agent holds */
#define ESPMAP_EX_KEY	0x7ffffu	/* port << 12 | VID, the receiving LIF */
#define ESPMAP_EX_SELF	0x80000000u	/* a VLAN device's own port, any group's entry replaces it */

struct espmap {
	u8 map[ESPMAP_N];
	int n;
	u32 ex[ESPMAP_SLOTS];	/* key | lookup port << 19 | ESPMAP_EX_SELF */
};

static inline int espmap_find(const struct espmap *m, u32 key)
{
	int i;

	for (i = 0; i < m->n && (m->ex[i] & ESPMAP_EX_KEY) < key; i++)
		;
	return i;
}

static inline bool espmap_has(const struct espmap *m, u32 key)
{
	int i = espmap_find(m, key);

	return i < m->n && (m->ex[i] & ESPMAP_EX_KEY) == key;
}

/* (port, vid) -> lookup; the caller has checked the room */
static inline void espmap_put(struct espmap *m, int port, int vid, int lookup, u32 self)
{
	u32 key = (u32)port << 12 | (u32)vid, e = key | (u32)lookup << 19 | self;
	int i = espmap_find(m, key), k;

	if (i < m->n && (m->ex[i] & ESPMAP_EX_KEY) == key) {
		m->ex[i] = e;
		return;
	}
	for (k = m->n++; k > i; k--)
		m->ex[k] = m->ex[k - 1];
	m->ex[i] = e;
}

/* the port an ESP packet received on (port, vid) is looked up on; VID 0 has no exact entry */
static inline int espmap_lookup(const struct espmap *m, int port, int vid)
{
	u32 key = (u32)port << 12 | (u32)vid;
	int i = espmap_find(m, key);

	if (i < m->n && (m->ex[i] & ESPMAP_EX_KEY) == key)
		return (m->ex[i] >> 19) & 0x7f;
	return m->map[port] ? m->map[port] - 1 : port;
}

/* A group (a bond's slaves, a bridge's ports: interface ids lif[0..n), < 127, VID of the member, 0 untagged)
 * and the port its inbound SAs are installed on (canon, which may have left the group since): every member
 * looks up on canon, whatever its link state. An untagged member maps its port byte, a VLAN member only its
 * (port, VID). The map changes only with membership, not with link state, so one replay window covers the group.
 * A group whose exact entries do not fit is not mapped:
 * its members key themselves, and espmap_covers tells the caller to keep its inbound SAs on the host. */
static inline bool espmap_add(struct espmap *m, int canon, const int *lif, const u16 *vid, int n)
{
	int i, need = 0;

	for (i = 0; i < n; i++)
		need += vid[i] && !espmap_has(m, (u32)lif[i] << 12 | vid[i]);
	if (m->n + need > ESPMAP_SLOTS)
		return false;
	for (i = 0; i < n; i++) {
		if (vid[i])
			espmap_put(m, lif[i], vid[i], canon, 0);
		else
			m->map[lif[i]] = lif[i] == canon ? 0 : canon + 1;
	}
	return true;
}

/* An 802.1Q device directly on port takes its frames before the bond or bridge the port is in: unless a
 * group maps it, its ESP keys the port itself. Without room, the port's byte goes (its group is then not
 * covered and its SAs stay on the host) and with it the need for any self entry on the port. */
static inline void espmap_vlan(struct espmap *m, int port, int vid)
{
	int i, k;

	if (!m->map[port] || espmap_has(m, (u32)port << 12 | (u32)vid))
		return;
	if (m->n < ESPMAP_SLOTS) {
		espmap_put(m, port, vid, port, ESPMAP_EX_SELF);
		return;
	}
	m->map[port] = 0;
	for (i = k = 0; i < m->n; i++)
		if (!((m->ex[i] & ESPMAP_EX_SELF) && (m->ex[i] >> 12 & 0x7f) == (u32)port))
			m->ex[k++] = m->ex[i];
	m->n = k;
}

/* every member of the group looks up on canon */
static inline bool espmap_covers(const struct espmap *m, int canon, const int *lif, const u16 *vid, int n)
{
	int i;

	for (i = 0; i < n; i++)
		if (espmap_lookup(m, lif[i], vid[i]) != canon)
			return false;
	return true;
}

/* Drops exact entries that say what the port byte says; FNV-1a over the map and the exact entries (port,
 * VID, lookup): npud writes it back once the agent holds this map. */
static inline u32 espmap_finish(struct espmap *m)
{
	u32 h = 2166136261u, e;
	int i, k;

	for (i = k = 0; i < m->n; i++) {
		e = m->ex[i];
		if (espmap_lookup(m, e >> 12 & 0x7f, 0) != (int)(e >> 19 & 0x7f))
			m->ex[k++] = e & ~ESPMAP_EX_SELF;
	}
	m->n = k;
	for (i = 0; i < ESPMAP_N; i++) {
		h ^= m->map[i];
		h *= 16777619u;
	}
	for (i = 0; i < m->n; i++) {
		e = m->ex[i];
		h ^= e >> 12 & 0x7f;
		h *= 16777619u;
		h ^= e >> 8 & 0xf;
		h *= 16777619u;
		h ^= e & 0xff;
		h *= 16777619u;
		h ^= e >> 19 & 0x7f;
		h *= 16777619u;
	}
	return h;
}

/* What follow does with an inbound SA of a grouped bond. held: npud's last word stands (a confirmation,
 * no withdrawal, no flip since); same: it confirmed the map the bonds have now. Withdrawn: back to the
 * host. Confirmed but the map moved on (a slave joined, left, or changed state): stay put until npud has
 * the agent hold the new one. */
enum espmap_do { ESPMAP_LEAVE, ESPMAP_INSTALL, ESPMAP_HOST };

static inline enum espmap_do espmap_inbound(bool held, bool same, bool installed)
{
	if (!held)
		return installed ? ESPMAP_HOST : ESPMAP_LEAVE;
	return same ? ESPMAP_INSTALL : ESPMAP_LEAVE;
}

/* The window an inbound SA starts with on the NPU: head = the sequence number SA_ADD carries, nothing in
 * it marked as seen (no RPC carries a bitmap). Older numbers
 * inside the window would pass once more, so the head goes one window (usfp gives every inbound SA
 * USFP_SA_RWIN_MAX, 0100) past the highest number the host accepted: all of those fall below it and are
 * refused, new ones are each taken once. false: a 32-bit sequence space would wrap. */
#define ESPMAP_IWIN	4096

static inline bool espmap_head(u64 seq, bool esn, u64 *head)
{
	*head = seq + ESPMAP_IWIN;
	return esn || *head <= 0xffffffffULL;
}

/* A flipped inbound SA goes to the NPU again: in a group whenever the agent holds the map once more,
 * elsewhere a single time. A second flip there means the NPU still does not take its packets, and
 * the SA stays on the host. */
static inline bool espmap_again(bool flipped, bool grouped, bool again)
{
	return flipped && (grouped || !again);
}

#endif
