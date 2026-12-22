# Port model

Each front port is represented by a Linux network device named `PortN` and can be
used as LAN or WAN interface, bridge member, VLAN parent or bond member. The
forwarding path (switch ASIC, NPU or x86) is selected automatically depending on
the configuration and does not restrict it.

## Front ports per model

| | XGS136 | XGS138 |
|---|---|---|
| Switch ASIC ports (88E6193X) | Port1-8 (RJ45 1G, chip p1-p8), PortF1 (p9), PortF2 (p10) (SFP cages, SERDES 1000BASE-X / SGMII / 2500BASE-X) | Port1-4 (RJ45 1G, chip p1-p4); p5-p10 not brought out |
| NPU ports (CN9131) | Port9, Port10 (RJ45 100M/1G), Port11, Port12 (RJ45 2.5G, PoE) | Port5, Port6 (RJ45 2.5G, PoE), PortF1, PortF2 (SFP+ 10G/2.5G/1G) |
| Factory LAN port | Port9 | Port5 |

The interface names come from the vendor port mapping script, which names
ports `Port<panel label>` on every model.

## Internal links

```
  ASIC ports                    88E6193X                    CN9131 NPU                     x86
 Port1 ..... --- p1..p10 --[ VTU / port maps ]-- p0 ==DSA==> DPDK 0 \
                                                                     >--[ USFP ]== PCIe ==> PortN netdevs
 NPU ports  ------------------------------------------------> DPDK 1..4 /           (GIU)    (mv_pport)
                                                                                   mvmgmt0 ==> management
```

- **ASIC <-> NPU.** The ASIC's CPU port p0 is the NPU's DPDK port 0, with a
  DSA tag that carries the source or destination chip port. One uplink serves
  all ASIC ports; their combined traffic to the router is bounded by it.
- **NPU <-> x86.** PCIe. Frames the NPU does not forward on its own are
  delivered over the GIU host queues and appear on the `PortN` netdev of the
  front port they arrived on (VLAN tags preserved). Frames sent by Linux on
  `PortN` go back through the NPU (and for ASIC ports through the uplink with a
  DSA tag) to the wire.
- **Management.** `mvmgmt0` and the GIU mux live in a private network
  namespace; they are not ports.

## Processing paths

For each VLAN or bridge domain switchd reports one of:

| Path | Meaning |
|---|---|
| `asic-hardware-only` | switch VLAN without the CPU: frames stay in the ASIC; the x86 is not a member and is guarded off these ports |
| `asic-hardware+cpu` | router bridge or switch VLAN with the CPU as a member: the ASIC forwards between its own member ports in hardware, the router sees the domain through the uplink |
| `cpu` | the ASIC sends every frame to the CPU; forwarding is decided by Linux and, where possible, offloaded to the NPU (see [acceleration.md](acceleration.md)) |

NPU ports are never in the ASIC; between NPU ports (and between NPU ports and
ASIC ports) bridged unicast IP and routed traffic is offloaded to the NPU.
`pathstatus` and the LuCI switch page show the path of every port and
interface, with reasons when a faster path is not used.

## Router and switch configuration

The ASIC is configured from two sources:

- **Router (netifd, `/etc/config/network`).** Any port or VLAN subinterface
  netifd uses as a bridge member, an interface device or a bond member. The
  ASIC configuration is derived automatically (`l2.mode auto`, the default),
  much like DSA/switchdev.
- **Switch (`/etc/config/switchd`, section `asic_vlan`).** VLANs that exist
  only in the ASIC (`cpu '0'`: hardware switching without router access) or that are handed to the router
  (`cpu '1'` with `device '<bridge>'`).

Port properties (enable, description, isolation, storm control, BPDU filter,
PoE, mirroring, LAG, QoS, IGMP/MLD snooping, SFP settings) are `port`
sections in `/etc/config/switchd`, independent of ownership.

### Derivation (router side)

From the netifd configuration and the kernel's actual bridge membership
(`src/switchd/src/l2_auto.c`):

| Router use | ASIC domain |
|---|---|
| untagged ports of a non-filtering bridge | one domain per bridge, internal VID |
| filtering bridge (`bridge-vlan`) | one domain per VLAN (VID visible on the wire) |
| `PortN.VID` in a bridge or as an interface device | VID |
| `PortN` used directly as an interface device | one domain for the port, internal VID |
| bond members | one domain per bond, CPU path |
| 802.1ad (QinQ) subinterface | forced to the CPU path |

Internal VIDs come from 3000-4093, chosen by a stable hash of the domain key so
that adding or removing other bridges does not renumber existing ones. They
never appear on the wire. Bridge members that the kernel does not hold yet
(configured but not applied) stay with the router and are kept out of the chip
until they are.

A router domain with at least two ASIC members becomes `asic-hardware+cpu`
when every safety condition holds (no bridge netfilter that needs to see the
frames, no per-packet bridge firewall, STP state, snooping and filtering
rules); otherwise it stays `cpu` and the reason is reported.

### Switch VLANs

- `cpu '0'` (hardware only): at least two member ports; the x86 cannot send or
  receive on these ports in that VLAN. This guard is the `l2port_hwonly`
  parameter of `npu.ko` (netdev ingress/egress hooks), written by switchd per
  port as the set of wire VIDs the router still owns there.
- `cpu '1'` with `device`: the LuCI switch page creates or updates the bridge
  (default name `swvlan<VID>`) holding the VLAN's ports; the user attaches an
  interface to it on the normal interfaces page.
- `locked '1'` (only with `cpu '0'`): the switch configuration takes precedence for that VLAN.

### Conflicts

One VID has one ASIC VLAN; the untagged slot of a port belongs to one side. A
port may be shared: untagged for the router and tagged in a switch trunk
(owner `mixed`). If both configurations use the same resource, netifd takes precedence (unless the
switch VLAN is locked). The conflicting switch item is not applied, the remaining
plan is applied, and the conflict is reported with a reason code in the ownership report,
in syslog (once per change) and on the LuCI network pages. Reason codes
include `router-owns-port`, `router-owns-vid`, `router-slot-locked`,
`router-vid-locked`, `switch-vlan-degraded`, `switch-vlan-too-few-members`,
`router-shared-peer`.

## Switch VLAN as WAN interface

A switch VLAN can be used as WAN interface, for example to connect an additional
device to the upstream network without a separate switch:

```
  Port1 (upstream) --+
                     +--[ switch VLAN ]--- bridge swvlan<VID> --- interface wan --- router --- LAN
  Port2 (device) ----+
```

Assign the VLAN to the router with `cpu '1'` and `device 'swvlan<VID>'`, and
create the WAN interface on the bridge. Traffic between Port1 and Port2 is
switched in hardware. Traffic of the router uses the uplink between the ASIC and
the NPU. DHCP, RA and broadcast traffic of the LAN is not forwarded to the VLAN.

## Unassigned ports and the factory default

A front port is *unassigned* when no netifd device and no effective switch
VLAN uses it. With `l2.close_unassigned '1'` (default) switchd sets unassigned
ports down (the vendor driver then disables the chip port or PHY; SFP cages get
TX_DISABLE) and brings them up again once assigned. Ports disabled by the user
are not changed.

Factory state (first boot, `firstboot`, LuCI reset):

- `br-lan` holds only the board's `defaults.lan` port (XGS136 Port9, XGS138
  Port5), with the OpenWrt default LAN address, DHCP and RA on `lan`.
- No `wan`/`wan6`; firewall and DHCP use the packages' stock defaults.
- Every other front port is unassigned and closed. There is no dedicated
  management port.
- With no ASIC port in use the ASIC stays in the vendor baseline (switchd
  phase `idle`); the first assigned ASIC port triggers the first plan.

The configuration is generated by the standard OpenWrt mechanisms:
`target/overlay/etc/board.d/02_network` asks `boardctl defaults` for the
detected board's roles and calls `ucidef_set_interface_lan`;
`config_generate` writes `network`; `target/overlay/etc/uci-defaults/99-factory-lan`
makes sure `lan` is the `br-lan` bridge and turns off packet steering. An
unknown board gets no LAN port and is reachable on the serial console only.

Boot window: before netifd runs, sysinit starts `l2port` (keeps tagged frames
of hardware-only VLANs out of Linux bridges until the first plan) and runs
`portclose boot` (closes every port no configuration mentions). netifd raises
the ports it uses; switchd's first reconciliation converges exactly. Ports
that belong only to a switch VLAN come up after the chip plan is applied.

## Link aggregation

- **Linux bond** (netifd `bonding` device): members can be any front ports,
  NPU and ASIC mixed; modes active-backup, balance-xor and 802.3ad are
  offloaded by the NPU per member (see acceleration.md). In the ASIC the
  members form one CPU-path domain.
- **ASIC trunk** (`lag` section in `switchd`): static hash trunk of ASIC ports
  (up to 8, trunk IDs 0-15) for hardware-only VLANs. Members must have
  identical VLAN membership. A member set cannot carry hardware-only and CPU
  VLANs at the same time. Member failover is driven by link events through
  switchd.

## Spanning tree

The protocol runs in Linux: netifd `option stp '1'` on a bridge (kernel
802.1D, or RSTP through the patched `ustp` in `package/patched/ustp`). switchd
mirrors each bridge port's Linux state into the chip:

- forwarding: the port has hardware peers in the domain and learns;
- any other state: the port is CPU-only in the chip (no hardware peers, no
  learning), so BPDUs still reach Linux and data frames are dropped by Linux.

The chip port itself stays in Forwarding; writing Blocking into the 88E6193X
would also stop BPDU reception and reopen the loop. When a port leaves
forwarding, `npu.ko` reports the event and switchd cuts the port's hardware
forwarding with one `STP_BATCH` message; topology changes flush learned
addresses.

Hardware-only VLANs do not run STP. BPDUs are forwarded transparently by
default; `bpdu_filter '1'` on a port traps them (and `npu.ko` drops BPDUs the
x86 would send out of that port).

## Other port services (switchd)

Port enable/disable, protected ports (isolation between protected ports, in
the chip for ASIC ports and in `npu.ko` for the CPU path), storm control
(ASIC ports, broadcast / unknown multicast / unknown unicast, kbit/s),
port mirroring (ASIC ports), static MAC entries, aging time, IGMP/MLD
snooping, QoS (port priority, DSCP trust, egress shaping and ingress
policing on ASIC ports), port LEDs and the status LED.

## Board tables

`src/platform/files/usr/share/platform/boards/<model>.lua` is the only source
of port and hardware mapping; npud and switchd load JSON copies generated from
it (`src/switchd/tools/board2json.lua`). Relevant fields:

| Field | Meaning |
|---|---|
| `match.partno` / `match.dmi` | identification: NPU assembly part number first, DMI only when it is unreadable |
| `ports[]` | front ports in display order: `name`, `kind` (`asic`/`npu`), `asic` (chip port), `dpdk` (NPU port index), `lif`, `media`, `max_mbps`, `sfp`, `poe`, `led`, `panel` |
| `asic` | chip (`88E6193X`), MDIO address, `cpu_port`, highest port number, `uplink_dpdk` |
| `rss.default_mask` | DPDK ports covered by the RSS/parser fixes |
| `defaults` | factory roles: `lan`, optional `wan` |
| `status_led`, `sensors` | LED names, temperature and fan channels |

Chip ports not listed by a board are not brought out: they stay disabled and
out of every VLAN. A board whose ASIC is not an 88E6193X with CPU port 0 runs
without hardware L2; its NPU ports are still accelerated. An unrecognised
board runs as plain software OpenWrt.

`boardctl` (`src/platform/files/usr/sbin/boardctl`) prints the detected board
(`show`), shell variables (`env`), factory roles (`defaults`), runs the
detection (`detect`) and validates a table (`validate <file>`). Adding a model means writing a table from measured data;
nothing in the daemons is keyed on a model name.
