/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _NFT_PORTSET_H
#define _NFT_PORTSET_H

/*
 * Keeps a rule notification within NLMSG_GOODSIZE (3776 bytes with 4 KiB pages):
 * the expression takes at most 32 + 36 * 32 = 1184 bytes.
 */
#define NFT_PORTSET_GROUPS_MAX	32

/**
 * enum nft_portset_attributes - nf_tables portset expression attributes
 *
 * @NFTA_PORTSET_ADDR: IPv4 address to map the source to (NLA_BE32)
 * @NFTA_PORTSET_PORTS: 1 to NFT_PORTSET_GROUPS_MAX groups (NLA_NESTED: NFTA_LIST_ELEM of nft_portset_group_attributes)
 */
enum nft_portset_attributes {
	NFTA_PORTSET_UNSPEC,
	NFTA_PORTSET_ADDR,
	NFTA_PORTSET_PORTS,
	__NFTA_PORTSET_MAX
};
#define NFTA_PORTSET_MAX	(__NFTA_PORTSET_MAX - 1)

/**
 * enum nft_portset_group_attributes - COUNT ranges [FIRST + i * STEP, LAST + i * STEP], i = 0 .. COUNT - 1
 *
 * @NFTA_PORTSET_GROUP_FIRST: first port of the first range (NLA_BE16); ICMP uses the echo id
 * @NFTA_PORTSET_GROUP_LAST: last port of the first range (NLA_BE16), not below FIRST
 * @NFTA_PORTSET_GROUP_STEP: distance between range starts (NLA_BE16), above LAST - FIRST unless COUNT is 1
 * @NFTA_PORTSET_GROUP_COUNT: number of ranges (NLA_BE16), at least 1; the last range ends at 65535 or below
 */
enum nft_portset_group_attributes {
	NFTA_PORTSET_GROUP_UNSPEC,
	NFTA_PORTSET_GROUP_FIRST,
	NFTA_PORTSET_GROUP_LAST,
	NFTA_PORTSET_GROUP_STEP,
	NFTA_PORTSET_GROUP_COUNT,
	__NFTA_PORTSET_GROUP_MAX
};
#define NFTA_PORTSET_GROUP_MAX	(__NFTA_PORTSET_GROUP_MAX - 1)

#endif
