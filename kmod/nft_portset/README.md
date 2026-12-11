# nft_portset.ko (kmod-nft-portset)

nftables expression `portset`: SNAT to one IPv4 address with the source port chosen from a port
set. It implements the MAP-E port-set restriction (RFC 7597) in firewall4.

## Usage

firewall4 (`package/patched/firewall4/910-snat-portset.patch`) merges the per-port-set NAT
sections `map.sh` creates into one statement per protocol:

    meta nfproto ipv4 oifname "map-wan" meta l4proto tcp ... portset ip to 192.0.2.1 ports { 5472-5487, 9568-9583, ... }

Syntax, listing and JSON output come from `package/patched/nftables/010-*`; the netlink
expression from `package/patched/libnftnl/010-*`. The port list comes from `map.sh`/`mapcalc`.

## Files

| File | Content |
|---|---|
| `nft_portset.h` | uapi: `NFTA_PORTSET_ADDR` (be32), `NFTA_PORTSET_PORTS` (nested list of groups), `NFT_PORTSET_GROUPS_MAX`. The libnftnl and nftables patches carry identical copies. |
| `nft_portset.c` | The expression. |
| `portset_scan.h` | Groups, bitmap, ranges, range lookup and probe order. |
| `portset_resv.h` | Cross-CPU port reservation and port hint. |

## Netlink format

`PORTS` is a list of groups `{FIRST, LAST, STEP, COUNT}` (be16 each): COUNT equal ranges
`[FIRST + i*STEP, LAST + i*STEP]`. A group is valid when COUNT >= 1, FIRST <= LAST, STEP >
LAST - FIRST if COUNT > 1, and the last range ends at or below 65535. A MAP-E port set is exactly
one group (for example `{5472, 5487, 4096, 15}`). Groups are canonical: ranges sorted by first
port, a range joins the current group when it has the same length and the same spacing. The
kernel and nftables use the same grouping, so the rule dumps back as it was sent.

The limit of 32 groups keeps the whole rule notification inside `NLMSG_GOODSIZE` (3776 bytes on
x86): the expression is at most 32 + 36 x 32 = 1184 bytes, the rest of the message at most 828.
`init` rejects an invalid group, zero groups or more than 32 canonical groups with `-EINVAL`.

## Expression

- Any family; `init` accepts only ip and inet tables; `validate` allows nat chains at
  postrouting and input.
- `eval`: non-IPv4 or a protocol other than TCP, UDP or ICMP gives `NFT_BREAK` (no match). A port
  found: the verdict of `nf_nat_setup_info` with a single-port range. None found: `NF_DROP`.

## Port selection

Called for the first packet of each new connection. The tuple is the inverted reply tuple with
the source address replaced.

1. Keep the original source port if it is in the set and the tuple is free, as `nf_nat_core` does
   for range SNAT (for locally originated traffic this is tried first).
2. Try the port hint (below).
3. Probe: for connection number n, probe i looks at range (n+i) mod ranges, offset
   (hash(n, range) + i / ranges) mod range length. With equal ranges, ranges x length probes visit
   each port once. Each probe checks `nf_conntrack_tuple_taken()` and then reserves the port.
4. For a TCP SYN_SENT connection with no free port, a second pass evicts old entries in TIME_WAIT
   or later the way `nf_nat_used_tuple_harder` does (offloaded entries are not reused).

At most 256 probes per pass (`PORTSET_TRIES`): sets up to 256 ports are searched completely, so a
connection is dropped only when the set is full.

**Reservation.** A port chosen on one CPU enters the conntrack table only at confirm. A 4096-slot
table of 64-bit words (tag and expiry, updated with `cmpxchg`) holds the choice for 2 jiffies.
Slot and tag come from the translated reply tuple; the tag also identifies the flow. Same port,
other flow: skip. Other port in the slot: use the port without reserving it. No locks, no
allocation, nothing to free.

**Port hint.** A second 4096-slot table maps internal address:port, protocol and SNAT address to
the last port chosen, valid 1 s, so a connection reopened at once gets the same external port.

NAT is written into conntrack by `nf_nat_setup_info`; the NPU copies conntrack's NAT result, so
the expression does not affect offload decisions.

## Packaging

`kmod-nft-portset` in `scripts/build/pkg/kmods-extra.spec` (depends `kmod-nft-nat`, autoload so
firewall4's `nft -c` probe finds the expression); `MODULE_ALIAS nft-expr-portset`. Built by
`bash scripts/build/kbuild.sh portset` (also at the end of `build`), with the same checks as
`nft_fullcone`.

Licence: GPL-2.0-only.
