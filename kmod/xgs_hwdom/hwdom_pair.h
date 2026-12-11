/* SPDX-License-Identifier: GPL-2.0 */
/* hwdom domain pairs: when the chip forwards between two bridge ports. */
#ifndef XGS_HWDOM_PAIR_H
#define XGS_HWDOM_PAIR_H

/* live hwdom numbers of two ports of one bridge (0 = none): the chip forwards between them */
static inline int hwd_same_domain(int a, int b)
{
	return a && a == b;
}

/* A port joined a domain that now has refs ports. With a second port the chip gains paths that the
 * NPU may have been forwarding (l2fwd connections from the CPU domain): they must be judged again. */
static inline int hwd_joined_pair(int refs)
{
	return refs > 1;
}
#endif
