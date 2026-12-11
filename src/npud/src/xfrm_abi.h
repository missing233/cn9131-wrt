/*
 * NETLINK_XFRM wire layout (Linux uapi/linux/xfrm.h, unchanged since 2.6), declared here so the
 * policy parser builds and is tested on the host as well as in the daemon.
 */
#ifndef NPUD_XFRM_ABI_H
#define NPUD_XFRM_ABI_H
#include <stdint.h>

#define XFRM_MSG_NEWSA 16
#define XFRM_MSG_DELSA 17
#define XFRM_MSG_GETSA 18
#define XFRM_MSG_NEWPOLICY 19
#define XFRM_MSG_DELPOLICY 20
#define XFRM_MSG_GETPOLICY 21
#define XFRM_MSG_EXPIRE 24
#define XFRM_MSG_UPDPOLICY 25
#define XFRM_MSG_POLEXPIRE 27
#define XFRM_MSG_FLUSHPOLICY 29
#define XFRMA_TMPL 5
#define XFRMA_OFFLOAD_DEV 28
#define XFRMNLGRP_POLICY 4
#define XFRM_POLICY_OUT 1
#define XFRM_POLICY_ALLOW 0
#define XFRM_MODE_TUNNEL 1

typedef union { uint32_t a4; uint32_t a6[4]; } xfrm_addr;

struct xfrm_sel {
	xfrm_addr daddr, saddr;
	uint16_t dport, dport_mask, sport, sport_mask, family;
	uint8_t prefixlen_d, prefixlen_s, proto;
	int32_t ifindex;
	uint32_t user;
};
struct xfrm_policy_info {
	struct xfrm_sel sel;
	uint64_t lft[8];       /* xfrm_lifetime_cfg */
	uint64_t curlft[4];    /* xfrm_lifetime_cur */
	uint32_t priority, index;
	uint8_t dir, action, flags, share;
};
struct xfrm_tmpl {
	xfrm_addr daddr;       /* xfrm_id */
	uint32_t spi;
	uint8_t proto, pad_[3];
	uint16_t family;
	xfrm_addr saddr;
	uint32_t reqid;
	uint8_t mode, share, optional;
	uint32_t aalgos, ealgos, calgos;
};
struct xfrm_id {
	xfrm_addr daddr;
	uint32_t spi;
	uint8_t proto;
};
struct xfrm_usersa_info {
	struct xfrm_sel sel;
	struct xfrm_id id;
	xfrm_addr saddr;
	uint64_t lft[8];       /* xfrm_lifetime_cfg */
	uint64_t curlft[4];    /* xfrm_lifetime_cur */
	uint32_t stats[3];     /* xfrm_stats */
	uint32_t seq, reqid;
	uint16_t family;
	uint8_t mode, replay_window, flags;
};
struct xfrm_usersa_id {
	xfrm_addr daddr;
	uint32_t spi;
	uint16_t family;
	uint8_t proto;
};
/* the kernel copies these whole: a layout slip here would misread every SA */
struct xfrm_user_expire {
	struct xfrm_usersa_info state;
	uint8_t hard;
};
_Static_assert(sizeof(struct xfrm_usersa_info) == 224, "xfrm_usersa_info layout");
_Static_assert(sizeof(struct xfrm_user_expire) == 232, "xfrm_user_expire layout");
_Static_assert(sizeof(struct xfrm_usersa_id) == 24, "xfrm_usersa_id layout");
/* struct nlmsghdr / struct rtattr */
struct xfrm_nlhdr { uint32_t len; uint16_t type, flags; uint32_t seq, pid; };
struct xfrm_attr { uint16_t len, type; };
#endif
