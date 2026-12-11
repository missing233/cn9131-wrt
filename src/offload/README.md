# offload

Source of `agent.so`, the library loaded on the NPU. It is `LD_PRELOAD`ed
into the vendor USFP fast-path process (DPDK on the CN9131 ARM cores) and `dlopen`ed by
`npucmdd` for the switch ASIC entries.

The vendor USFP has no native encapsulation verb for PPPoE or IPv4-in-IPv6. `agent.so`
supplies the encapsulation in software, in DPDK RX/TX callbacks inside USFP: no dedicated
hardware is involved, and USFP's own routing/NAT logic is reused for the inner IPv4.

## Data path

- **RX:** PMD receive -> RX callback matches a context and decapsulates -> USFP processes the
  inner IPv4 connection/NAT as usual.
- **TX:** USFP finishes routing/NAT -> TX callback encapsulates -> PMD transmit.
- A context is: DPDK port, switch DSA port or 802.1Q VID, peer/local MAC, and either a PPPoE
  session id or the IPv6 endpoints of an IPv4-in-IPv6 tunnel (IPIP6, DS-Lite, MAP-E). Many
  contexts are active at once.
- DSA tags and 802.1Q headers are handled separately; their layouts are not assumed equal.
- IP/TCP/UDP checksums and lengths are fixed up by the agent; IPv4 fragments keep their
  semantics; IPv4-in-IPv6 decapsulation merges ECN; the outer hop limit can be set from the
  TTL action the kernel offloaded.
- Unsupported outer formats are left to USFP's normal RX path.
- PPPoE discovery and LCP/IPCP stay with `pppd` on the x86; first packets and exceptions may
  still reach the x86. Connection, NAT and policy state stays with the vendor kernel/USFP
  interfaces; the x86 provides egress addresses, neighbours and routes so the inner flow
  table has a route context.

### TX encapsulation failure

On TX the frame is already a routed native IPv4 packet for a physical WAN, so passing it on
unencapsulated would leak bare IPv4. Frames that do not belong to a context (matched on
DSA port / VID and next-hop MAC) are left unchanged. Frames that belong to a context but
cannot be encapsulated (no headroom, segmented mbuf, hardware VLAN metadata, invalid length,
shared buffer, invalid TCP/UDP length) are moved to the tail of the burst and the callback
returns the sendable count; USFP's TX buffer error callback frees the tail. No frame is
partially modified, and every pointer appears exactly once. This is a drop, counted as
`rejected`, not a software fallback; npud withdraws the context if failures persist.

### Other features in the agent

| Source | Function |
|---|---|
| `src/adapter.c` | Context table, decap/encap, DSCP-to-priority map, PP2 rate, callback attach |
| `src/direct.c` | Direct forwarding from the RX callback for frames a rule claims |
| `src/pppoe_pt.c` | PPPoE passthrough between downstream ports and the WAN, with per-port client limits and ageing |
| `src/t4_pt.c` | Stateless IPv4 passthrough of a handed-over address block over IPIP6, DS-Lite or PPPoE |
| `src/br_relay.c` | PPPoE relay between legs of a Linux bridge, enabled only while Linux would forward the frames unchanged |
| `src/aqm.c` | Egress AQM on NPU wire ports: BQL-like PMD byte budget plus fq_codel-style flow queues |
| `src/shape.c` | Shapers for the sqm `npu.qos` script (rate, flow queues with CoDel, cake diffserv3/4 tins) |
| `src/hostq.c` | Host-queue reservation: transit punts cannot starve frames for the box and control messages |
| `src/macmode.c` | SGMII in-band at 1G / 2500base-x on NPU ports whose copper PHY changes rate |
| `src/mgmt_guard.c`, `src/pp2_guard.h` | Gate shared by every user of the PP2 indexed registers (vendor NMP and SOCA threads, RSS/PRS/steering) |
| `src/ctl.c` | Control thread (see below) |
| `src/agent_init.c` | Preload entry, version lock, in-memory USFP code fixes |

Linked in from other directories: `src/platform/src/{rss,prs,steer,tx_retry}.c` (RSS
workaround, PPPoE parser fix, IPsec queue steering, bounded TX retry) and the switch library
and SFP service from `src/switch/src`.

## Concurrency

The context table is published RCU style: the writer edits a private copy and switches the
pointer with a release store; the packet path reads the pointer once per non-empty burst and
takes no lock. Retired tables are reused only after every reader that was inside a burst has
left (a busy sequence plus `dmb ish` handshake). Empty bursts do not access the table.

## Control channel

`ctl.c` runs one thread inside USFP on the non-packet core. It never allocates, blocks all
signals and calls no `rte_*` function. It serves:

- the local socket `/tmp/npu-ctl.sock` with typed frames from `npucmdd` (see
  `src/switch/ml2/PROTOCOL.md`); this is the only runtime path, and
- the vendor AGNIC custom-message path (the NMP guest inside USFP, x86 side through
  `npu.ko`), used only for boot provisioning of the management link (`ml2-peer`, `ml2-key`).
  The guest handle appears after USFP's EAL/NMP init, so the thread registers the receiver
  once it exists.

Error codes: -1 invalid argument, -2/-3 context conflict, -4 protocol, -5 unknown command, -6
table pool busy, -7 writer lock busy, -9 port not ready, -10 not supported, -11 line too long.

## Loading and version lock

`agent.so` uses fixed addresses of one USFP build: the vendor `usfp` of NPU firmware
22.0.2.546. `agent_init.c` starts the agent only if all hold:

1. the process is `/opt/sophos/usfp/armada/usfp`;
2. the object was loaded from `<dir>/agent.so` (`/opt/sophos/agent` by default);
3. `/etc/sfversion` starts with that firmware base.

It then writes the code fixes of `src/usfp-patches` into the process image before USFP's
`main` runs and reads them back. Any failure leaves the agent inert (no thread, no hooks;
state in `xgsproto_init_state`: 1 other path, 2 other firmware, 5 start failed, 6 code fix
failed, 10 started). Children inherit `LD_PRELOAD` and stay inert.

The NPU firmware version (`target/overlay/opt/sophos/npu-fw/version`) is compiled in. `hello`
reports it and npud compares it with the x86 copy of the same file; components compare
version strings only. NPU firmware is flashed only by sysupgrade (and once on the first boot of a fresh
installation), never at a normal boot, so at runtime exactly
one USFP build exists and the agent carries no compatibility branches.

## Build

```sh
sh build.sh          # -> build/agent.so
```

Cross-compiles with clang for `aarch64-linux-gnu`, `-ffreestanding -Werror`, and links with
`ld.lld -shared -Bsymbolic -z lazy`. Constraints checked by the script:

- no `DT_NEEDED`: USFP does not load `libsbsp`, `libgpiod` or `librt`; the SFP service opens
  them on first use;
- exports limited to `src/agent.map`: a preloaded library's globals shadow USFP's own lookups;
- no compiler runtime helpers: `npucmdd` loads the file `RTLD_NOW` without `libgcc_s`;
- no undefined `hw_*` entries.

The image build installs the result as `/opt/sophos/agent/agent.so` in the NPU root and adds
`LD_PRELOAD` to the USFP start line.

Licence: MIT.
