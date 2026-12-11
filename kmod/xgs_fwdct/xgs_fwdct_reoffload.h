/* SPDX-License-Identifier: GPL-2.0 */
/* Re-offload decision: sp2fp never clears DONT_OFFLOAD after
 * retransmissions; clear it after `need` in-order segments, doubling `need` up to `max` so a lossy
 * connection cannot oscillate. */
#ifndef XGS_FWDCT_REOFFLOAD_H
#define XGS_FWDCT_REOFFLOAD_H

struct reoffload_state {
	unsigned int active;		/* the flag was seen set and is being counted down */
	unsigned int need;		/* in-order segments required before the next clear */
	unsigned int progress;		/* in-order segments seen since the flag was set / last retrans */
	unsigned int clears;		/* clears done on this connection */
};

/* one forwarded TCP segment of a connection: flag_set = DONT_OFFLOAD is set, retrans = conntrack's
 * current retransmission count. Returns 1 when the caller must clear the flag now. */
static inline int reoffload_step(struct reoffload_state *st, int flag_set, unsigned int retrans,
				 unsigned int need_default, unsigned int need_max)
{
	if (!flag_set) {
		st->active = 0;
		st->progress = 0;
		return 0;
	}
	if (!st->active) {
		st->active = 1;
		st->progress = 0;
		if (!st->need)
			st->need = need_default ? need_default : 1;
	}
	if (retrans) {
		st->progress = 0;	/* still retransmitting: start over */
		return 0;
	}
	if (++st->progress < st->need)
		return 0;
	st->active = 0;
	st->progress = 0;
	st->clears++;
	st->need = st->need >= need_max ? need_max : (st->need * 2 > need_max ? need_max : st->need * 2);
	return 1;
}

#endif
