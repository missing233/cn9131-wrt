/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Port reservations. A chosen port is
 * claimed until its connection is confirmed, so other CPUs skip it. A slot is one
 * 64-bit word: tag << 32 | expiry (low 32 bits of jiffies); the tag holds port
 * and flow bits, so the same flow may retake its port. Expired words are free.
 */
#ifndef _PORTSET_RESV_H
#define _PORTSET_RESV_H

#define PORTSET_RESV_SLOTS	4096	/* power of two; bounds the table to 32 KiB */

static inline bool portset_resv_live(u64 v, u32 now)
{
	return v && (s32)(now - (u32)v) < 0;
}

/*
 * Claim slot @hash for @tag (nonzero) until now + ttl. Returns the word for
 * portset_resv_drop(), or 0 when another flow holds a live claim on the same
 * port. A live claim on another port in the slot is kept and this port is taken
 * unclaimed: skipping it would drop new connections while free ports remain
 * (a burst of new flows near a full set).
 */
static inline u64 portset_resv_claim(atomic64_t *tbl, u32 hash, u32 tag, u32 now, u32 ttl)
{
	atomic64_t *s = &tbl[hash & (PORTSET_RESV_SLOTS - 1)];
	u64 old = atomic64_read(s), v = (u64)tag << 32 | (u32)(now + ttl);

	if (portset_resv_live(old, now) && old >> 32 != tag)
		return old >> 48 == tag >> 16 ? 0 : v;
	return atomic64_cmpxchg(s, old, v) == old ? v : 0;
}

static inline void portset_resv_drop(atomic64_t *tbl, u32 hash, u64 v)
{
	atomic64_cmpxchg(&tbl[hash & (PORTSET_RESV_SLOTS - 1)], v, 0);
}

/*
 * Last port of a flow (internal address and port, protocol): a flow that opens
 * again within the hint's lifetime asks for the same port first. A slot is
 * flow tag (16 bits) << 48 | port << 32 | expiry.
 */
static inline int portset_hint_get(atomic64_t *tbl, u32 hash, u32 now)
{
	u64 v = atomic64_read(&tbl[hash & (PORTSET_RESV_SLOTS - 1)]);

	if (!portset_resv_live(v, now) || v >> 48 != ((hash >> 16) | 1))
		return -1;
	return (v >> 32) & 0xffff;
}

static inline void portset_hint_set(atomic64_t *tbl, u32 hash, unsigned int port, u32 now, u32 ttl)
{
	atomic64_set(&tbl[hash & (PORTSET_RESV_SLOTS - 1)],
		     (u64)((hash >> 16) | 1) << 48 | (u64)port << 32 | (u32)(now + ttl));
}

#endif
