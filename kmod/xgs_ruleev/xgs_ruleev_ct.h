/* SPDX-License-Identifier: GPL-2.0 */
/* Conntrack events that re-judge offloaded flows. */
#ifndef XGS_RULEEV_CT_H
#define XGS_RULEEV_CT_H

#define RULEEV_IPCT_MARK 7	/* IPCT_MARK */

/* A rewritten ct mark (conntrack -U, ctnetlink) on an offloaded flow: the NPU keeps the next hop
 * the old mark chose, while mwan3 and pbr route by the mark restored from the ct mark. */
static inline int ruleev_ct_rejudge(unsigned long events, int offloaded)
{
	return offloaded && (events >> RULEEV_IPCT_MARK & 1);
}

#endif
