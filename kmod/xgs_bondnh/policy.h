/* SPDX-License-Identifier: GPL-2.0 */
#ifndef XGS_BOND_POLICY_H
#define XGS_BOND_POLICY_H
/* Per-packet balancing cannot be represented by a pinned NPU flow. */
static inline int bondnh_mode_supported(int mode)
{
	return mode == 1 || mode == 2 || mode == 4;
}
/* A member the NPU can send on: a front port with its own LIF (NPU port, or
 * switch-chip port behind the DSA uplink), not a VLAN, bond or bridge device. */
static inline int bondnh_member_supported(int lif, int capable, int ether, int layered)
{
	return ether && !layered && capable && lif >= 0 && lif < 127;
}
static inline int bondnh_port_supported(int lif, int capable, int disabled,
					int running, int carrier, int nested)
{
	return capable && !disabled && running && carrier && !nested && lif >= 0 && lif < 127;
}
/* The next hop of a routed packet whose path is resolved: -1 the ordinary one, 0 none (the host
 * sends the flow), 1 bondnh. sa: sent under an outbound SA the routed device carries, whose ESP frames
 * leave only on the SA's own port (l3dev steer); on_sa: the path ends on that port. A bond path is
 * resolved on the SA's slave already. */
static inline int bondnh_route_verdict(int bond, int macvlan, int sa, int on_sa)
{
	if (bond || macvlan)
		return 1;
	return sa ? !!on_sa : -1;
}
#endif
