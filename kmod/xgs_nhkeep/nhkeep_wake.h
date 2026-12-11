/* SPDX-License-Identifier: GPL-2.0 */
/* Wake decision for neighbours used by the NPU. */
#ifndef NHKEEP_WAKE_H
#define NHKEEP_WAKE_H

/* Probe a neighbour that just entered DELAY at once when it holds an NPU nhop or sits on a device
 * the vendor programs nhops for (allocated only in a CONNECTED state). */
static inline int nhkeep_wake_needed(unsigned int nud_state, unsigned int nhop_idx, int fp_capable,
				     int offload_disable)
{
	return nud_state == NUD_DELAY && (nhop_idx != NHOP_UNASSIGNED || (fp_capable && !offload_disable));
}

/* Neighbour state changes are not passed to the NPU while offload is disabled on the device:
 * re-announce the valid ones when it is enabled again. */
static inline int nhkeep_resync_needed(unsigned int nud_state, int fp_capable, int offload_disable)
{
	return (nud_state & (NUD_PERMANENT | NUD_NOARP | NUD_REACHABLE | NUD_PROBE | NUD_STALE | NUD_DELAY)) &&
	       fp_capable && !offload_disable;
}

#endif
