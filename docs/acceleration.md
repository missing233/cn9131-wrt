# Acceleration

This document describes hardware offload by the NPU. Linux on the x86 forms the
slow path and controls routing, connection tracking, firewall4/nftables, PPPoE and
tunnel devices. After Linux has accepted a connection, the vendor offload modules
program a microflow on the NPU, and the remaining packets of the connection are
forwarded by the USFP program without reaching the x86.

Offload is enabled by default and requires no configuration. Traffic not supported
by the fast path is forwarded by the x86, and the reason is reported.

## Supported traffic

- IPv4 and IPv6 routing, IPv4 NAT (masquerade, SNAT/DNAT, port forwards),
  FullCone NAT for IPv4 UDP (nftables `fullcone` expression,
  `kmod/nft_fullcone`).
- PPPoE WAN: IPv4, IPv6 inside the same session, and separate IPv6-only
  sessions.
- IPv4-in-IPv6 WAN: IPIP6, DS-Lite, MAP-E (including MAP-E port-set SNAT,
  `kmod/nft_portset`).
- Any of the above on a physical port, a single 802.1Q VLAN subinterface, a
  bond (active-backup, balance-xor, 802.3ad) or a VLAN on a bond, a bridge or a
  VLAN device on a bridge; members can be NPU ports, ASIC ports (through the
  uplink) or both.
- Routing between bridges (LAN bridges with NPU and ASIC members).
- Same-bridge unicast IPv4/IPv6 TCP/UDP between NPU ports, and between NPU
  ports and ASIC ports, including VLAN-filtering bridges (tag added or removed
  per port and VID) and tags passed through by non-filtering bridges.
- IPsec ESP crypto (tunnel mode) for AES-GCM-128/256 and AES-CBC with
  SHA2-256/384/512, IPv4 outer, IPv4 NAT-T, ESN.
- TTL / hop-limit rewrite rules and, when enabled, DSCP rewrite rules, applied
  per packet by the NPU.
- Shaping: WAN QoS hardware mode and the `npu.qos` SQM script (see below).
- PPPoE passthrough: downstream devices dialling their own sessions.

Between ASIC ports the ASIC switches in hardware; that traffic does not touch
the NPU fast path at all (see [port-model.md](port-model.md)).

## Components

```
 x86 kernel                                                     NPU
 ---------------------------------------------------------      ------------------------------------
 Linux: routing, conntrack, nftables, ppp, ip6tnl, xfrm          USFP (vendor): microflows, NAT,
 vendor: ust (per-connection state), sp2fp (offload API),           routing, ESP crypto workers
         sfos_hooks (policy revision), prophandler,              agent.so (preloaded into USFP):
         usfp_firewall (LIFs, next hops, SAs, x86 side of USFP)     PPPoE / IPv4-in-IPv6 contexts,
 npu.ko: fwdct ruleev perpkt brnf dscpkeep ttlkeep                  RSS/parser fixes, IPsec steering,
         l3dev bondnh brnh nhkeep l2fwd vlif lifmode hwdom          shapers and port AQM, host queue
         devstats l2port npuctl sfpm leds portleds                  reservation, SFP, code fixes
 npud (user space): contexts, bindings, RSS, steering,          usfp_fix.ko: fix in usfp_rh.ko
         shapers, watchdog                                       npucmdd: management link server
```

Vendor modules (`ust`, `sp2fp`, `sfos_hooks`, `prophandler`) are vendor
binaries; `usfp_firewall`, `mv_pport`, `mv_giu_drv`, `mv_nwa_host` and
`mv_pcinet_drv` are rebuilt from the vendor GPL source with the patches in
`kmod/<module>/`. `npu.ko` (`kmod/npu`) is one module whose subsystems are
started individually by sysinit and controlled through
`/sys/module/npu/parameters/<subsystem>`; `/proc/npu/status` shows each one
as `running`, `off` or `failed` with a reason. A subsystem that fails its
start or ABI self-check is disabled alone; the rest keeps running.

## Offload process

1. The first packets of a connection go through Linux normally (routing,
   conntrack, nftables, NAT).
2. `npu.ko fwdct` marks forwarded connections as offload candidates (on the
   vendor OS a user-space component did this).
3. The vendor chain (`sp2fp`, `ust`, `usfp_firewall`) programs the connection
   and its next hops into the NPU. Next hops exist only for neighbours on
   devices the NPU can reach; `npu.ko` provides them where the vendor code
   cannot: `l3dev` for PPPoE and tunnel devices, `brnh` for hosts behind
   bridges, `bondnh` for bonds and bridges with bond members, `nhkeep` keeps
   those neighbours confirmed while traffic bypasses Linux.
4. USFP forwards the remaining packets. Counters of bridges, PPP and tunnel
   devices include the offloaded traffic (`devstats`).

### PPPoE and IPv4-in-IPv6 WANs (`l3dev`)

The NPU only knows physical ports and single VLAN subinterfaces, while netifd
puts the WAN on a `pppoe-*` or `ip6tnl` device. For every such WAN npud
creates a protocol context and binds the netifd device itself:

```
 RX: wire -> agent.so RX callback: match context, strip PPPoE/IPv6 outer header,
            source MAC := context tag -> USFP (inner IPv4/IPv6) -> fast path or host
            host path: npu.ko l3dev rx_handler moves the frame to the netifd device
 TX: USFP routes the inner packet to the NPU next hop of the l3dev (destination MAC = tag)
     -> agent.so TX callback: add PPPoE/IPv6 outer header, checksums -> wire
```

- Identity: npud follows netifd interfaces (`npu.accel.interface 'auto'` by
  default); the PPPoE session ID comes from the pppd socket, tunnel endpoints,
  neighbour MAC and MAP-E rules from netifd and the kernel. Address families:
  tunnels IPv4; PPPoE IPv4 and/or IPv6 depending on what the session carries.
- Each context gets a locally administered MAC as its tag; up to 63 contexts
  per NPU port. Several WANs on one port (PPPoE and IPoE, two PPPoE sessions,
  MAP-E and PPPoE) are separate contexts.
- Binding is one line written to `/sys/kernel/npu/l3dev/bind`; the device is
  marked fast-path capable and gets one NPU next hop per address family.
  Routing, conntrack, firewall `iifname`/`oifname` matches, masquerade and the
  MAP-E port-set SNAT all operate on the native device; nothing is mirrored or
  duplicated.
- When netifd takes the device down (redial, tunnel rebuild) the kernel unbinds
  it automatically; npud rebinds with the new identity. Between unbind and
  rebind the WAN runs in software.
- On a bond or bridge, a context is created per member port that can send the
  frame; egress follows Linux's member choice or the bridge FDB.

### Policy changes

Offloaded packets do not pass nftables. Connections are returned to Linux when
a relevant setting changes:

- `ruleev` advances the vendor policy revision after an nftables commit that
  touches rules in scope (rules of container bridges, veth, local chains and
  NAT chains are out of scope), after set/ipset element changes (including
  dnsmasq nftset/ipset fills) and after route changes covering offloaded
  prefixes. Each offloaded connection is re-evaluated by Linux on its next
  packet. `policy-transaction` serialises policy commits behind the same
  barrier.
- `perpkt` pins connections that hit per-packet matches (length, limit,
  statistic, quota, string, ...) to the x86 for their lifetime, and lists them
  in `/proc/npu/perpkt`.
- `brnf` decides, per bridge and family, whether bridge netfilter rules pass
  bridged frames unchanged; a per-packet rule in a bridge, netdev or
  ingress/egress chain stops bridged offload and is named in `/proc/npu/brnf`.
- NFQUEUE (IPS engines): connections that reach a queue stay on the x86 until
  their packets stop reaching it.
- `dscpkeep` (`npu.dscpkeep.enabled`) records the DSCP a connection's slow-path
  packets leave with after mangle rules and has the NPU apply it; without it,
  connections hit by DSCP/TOS rewrites stay on the x86. `ttlkeep` does the same
  for TTL and hop-limit rewrites (on by default). Both fall back to the x86 for
  rule sets whose result can change per packet.
- TCP connections the vendor fast path hands back after too many
  retransmissions are offloaded again once in-order transmission resumes.

### Bridged traffic

- `l2fwd`: same-bridge unicast IP flows between NPU ports, and between NPU
  ports and ASIC ports, are forwarded by the NPU; such flows appear in conntrack
  (zone = bridge and VID). Other bridged frames are not tracked.
- `vlif`: NPU logical interfaces for every (port, VID) a bridged frame can
  arrive on: from the kernel VLAN table for filtering bridges, on demand for
  tags passed through by non-filtering bridges (at most 256 VIDs, idle entries
  removed after 300 s).
- `lifmode`: switches the NPU LIF forwarding mode when a port joins or leaves
  a bridge.
- `hwdom`: marks frames the ASIC already forwarded in hardware
  (`offload_fwd_mark`) so Linux does not forward them again in
  `asic-hardware+cpu` bridges.
- `l2port`: x86-side port roles (hardware-only guard, protected ports, BPDU
  filter, boot default); bridged offload honours them.

## IPsec

strongSwan (or any xfrm user) installs SAs with `hw_offload`; `usfp_firewall`
(patched) accepts states on `PortN`, VLAN subinterfaces, active-backup bonds and
`l3dev`-bound PPPoE/tunnel devices, binding the SA to the underlying port. The
NPU's crypto workers encrypt and decrypt; the x86 only sees IKE.

- npud steers each tunnel's inbound ESP and outbound clear traffic to fixed,
  different NPU RX queues (PP2 C2 entries, `rss.steer`, default on), so one SA's
  encryption and decryption run on different cores. Steering only affects queue
  choice; on any failure the traffic falls back to normal RSS.
- Decrypted frames are keyed by their SA in the microflow table, so clear-text
  packets of the same 5-tuple cannot match a tunnel's flows.
- Not offloaded (handled by the x86, tunnel works): other algorithms (e.g.
  ChaCha20-Poly1305), IPv6 NAT-T, QinQ WANs, bonds other than active-backup,
  MAP-E SAs whose NAT-T port is outside the port set. `hw_offload=packet` is
  rejected.
- No NAT exemption is added automatically; protected traffic that is
  source-NATed first leaves in clear text, as on stock OpenWrt. `npud status`
  counts such connections (`ipsec_nat_leaks`).

## NPU-side mechanisms (`agent.so`)

`agent.so` is loaded with `LD_PRELOAD` into the vendor `usfp` and only starts
on the exact vendor build it was made for (whole-file hash). Before `main` it
writes a fixed table of code fixes into `usfp`'s memory and reads them back;
if that fails it does not start and USFP runs unmodified. The
fixes change behaviour where the vendor fast path differed from Linux or lost
packets: IPv6 DSCP byte order, TCP retransmission accounting and window checks
(Linux `tcp_in_window` semantics), TTL/hop-limit actions, the inbound SA lookup
key for bonds and VLANs, MAC filter replay after speed changes, three
forwarding workers, SA-keyed microflows, buffer pool sizing for host queues,
NAT-T on ports other than 4500, handing a TCP connection back on its final
ACK. The assembly sources and emulator-based tests are in `src/usfp-patches`.

Run-time functions, all invoked through typed management-link operations:

- protocol contexts (PPPoE, IPv4-in-IPv6) with RX/TX callbacks;
- RSS and parser fixes on the PP2 classifier, so that VLAN, PPPoE and tunnel
  traffic is spread over the workers by its inner 5-tuple (`npu.rss`);
- IPsec steering;
- bounded retry of short TX bursts;
- line-port AQM (flow queues with CoDel in front of the 2.5G/10G PMD queues)
  and the `npu.qos` shapers;
- host queue reservation: under a flood towards the x86, transit frames are
  dropped before frames for the device itself and control messages;
- SFP module service (EEPROM, DDM, settings) and the ASIC entry points used by
  `npucmdd`.

## QoS and shaping

- **WAN QoS, hardware mode** (`wan_qos` in `/etc/config/switchd`): upload is
  the WAN port's egress shaper (ASIC port: chip egress rate; NPU port: PP2
  port TX token bucket, set by npud); download is the ASIC WAN port's ingress
  policer, or, for NPU WAN ports, the egress shaper of `download_port`.
  Acceleration is kept. NPU ports have no ingress policer.
- **SQM with `npu.qos`** (`sqm-scripts-npu`): the queue settings go to npud
  over ubus and no qdisc is put on the Linux device. The NPU runs one shaper per
  interface and direction: flow queues with CoDel per core behind a shared
  rate; cake `diffserv3`/`diffserv4` get per-class tins. Works on NPU and ASIC
  ports and on tunnel WANs; traffic stays offloaded. While npud is stopped the
  NPU shapers and port limits are removed and re-applied when it starts.
- **Any other qdisc shaper** (cake, htb, hfsc, tbf, ...) on a device, directly
  or through an ifb redirect: offload for that device is switched off and its
  contexts are refused, so the Linux shaper sees all traffic. It is restored
  when the shaper is removed.

## Unsupported traffic

The following traffic is forwarded by the x86. The reason is shown in the status.

- per-packet rules as described above; NFQUEUE; iptables-legacy rules (not in
  the image; if installed, all connections stay on the x86);
- IPv6 NAT66 (refused per connection by the vendor fast path) and NPTv6;
- QinQ / 802.1ad WANs, tagged members of 802.1ad filtering bridges, WANs on
  MST bridges, PPPoE on macvlan;
- frames stacked with two tags, bond members passing tags, bond modes 0/3/5/6
  for bridged forwarding;
- ARP, ND, ICMP, broadcast, multicast and non-IP frames;
- MAP-E traffic between CEs within the FMR range;
- IPv4 passthrough when the device holds more than 256 local IPv4 addresses;
- other mangle rewrites (MSS clamping, MARK) do not apply to offloaded
  connections, as with OpenWrt's hardware flow offload. nftables flowtables
  are not supported (`flow_offloading` options are ignored with a warning);
  a software flowtable would take packets before the NPU path.

## Limitations

- PPP redial or tunnel rebuild: software forwarding until rebound; masquerade
  drops existing connections on address change (stock Linux behaviour).
- Up to 63 protocol contexts per NPU port.
- Rule-set changes re-evaluate offloaded connections on their next packet;
  set elements that expire by timeout do not trigger re-evaluation.
- Small-packet rate is bounded by the NPU workers; heavy small-packet load
  competes with bulk TCP in the same direction.
- All ASIC ports reach the NPU through the single ASIC-NPU uplink; routed
  traffic of ASIC ports shares it (measured at 1G line rate per port).

## Status and debugging

- `ubus call npud status`, `accel_status`, `rss_status`, `steer_status`;
- `/proc/npu/status`, `/proc/npu/l3dev/status`, `/proc/npu/brnf`,
  `/proc/npu/perpkt`;
- `pathstatus` (per-port and per-interface processing path);
- LuCI *Network -> Turbo ACC*: switches, per-interface acceleration state,
  rules that keep connections on the CPU, QoS state.
