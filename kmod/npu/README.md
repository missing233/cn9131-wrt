# npu.ko

Kernel module for the NPU and switch integration. Each function is implemented as a
subsystem which is started and stopped independently. Loading `npu.ko` itself only fails when
`/proc/npu` cannot be created.

## Subsystems

Start order (`npu_order[]` in `npu_core.c`); stop and unload run in reverse.

| Subsystem | Source | Function |
|---|---|---|
| leds | `../xgs_leds/` | Front status lamp (SMBus MCU) as LED class devices; boot blink, fault and night policy. |
| portleds | `../xgs_portleds/` | Front port lamps as LED class devices with netdev trigger offload; switchd writes the hardware. |
| l2port | `../xgs_l2port/` | x86-side port roles: hardware-only ports and VIDs, protected ports, BPDU filter, safe boot default; STP leave-forwarding events (`/proc/npu/l2port_stp`). |
| fwdct | `../xgs_fwdct/` | Sets the vendor FORWARD_CT flag in the FORWARD hook (the offload requires it); copies the NPU microflow id of a TCP packet that passed the policy check; re-offload after retransmissions. |
| ruleev | `../xgs_ruleev/` | Advances the vendor policy revision when an in-scope nf_tables rule, an iptables-legacy table, a route with offloaded connections, or an ipset changes. Owns the rule-set walk the next four use. |
| perpkt | `sub_perpkt.c` | Pins a connection to the host once a packet reaches a rule element the NPU cannot repeat per packet (`/proc/npu/perpkt`). |
| dscpkeep | `sub_dscpkeep.c` | Carries the DSCP written by firewall rules into the NPU microflow. Off by default; IPv4 only. |
| ttlkeep | `sub_ttlkeep.c` | Carries TTL/Hop Limit rewrites into the NPU microflow (needs the NPU agent patch `src/usfp-patches/ttl_set.S`). |
| brnf | `sub_brnf.c` | With bridge-nf-call on, proves per bridge and family whether the rule set passes bridged frames untouched, and whether a host bridge firewall exists (`/proc/npu/brnf`, read by switchd). Read-only towards sysctls. |
| brnh | `../xgs_brnh/` | Offload of connections routed through a bridge: NPU next hops for bridge neighbours via the FDB. |
| l3dev | `../xgs_l3dev/` | Binds netifd's PPPoE and IPv6-tunnel WAN devices to an NPU underlay (front port, VLAN, bond, macvlan or bridge); ESP offload on those devices. |
| lifmode | `../xgs_lifmode/` | Keeps each front-port LIF in L2 or L3 mode according to bridge membership. |
| hwdom | `../xgs_hwdom/` | switchdev hardware domains for bridges so chip-forwarded frames are not forwarded again by Linux; guards for prefixes switchd traps to the CPU. |
| npuctl | `../xgs_npuctl/` | x86 end of the NPU control channel over AGNIC custom messages (`/proc/npu/ctl`). |
| sfpm | `../xgs_sfpm/` | `ethtool -m` for the NPU SFP cages from a cache npud fills (`/proc/npu/sfp/`). |
| bondnh | `../xgs_bondnh/` | Per-member NPU next hops for routed bonds (NPU and switch-chip members may be mixed). |
| nhkeep | `../xgs_nhkeep/` | Keeps neighbours behind active offloaded flows confirmed instead of STALE. |
| l2fwd | `../xgs_l2fwd/` | NPU forwarding of unicast IPv4/IPv6 TCP/UDP flows bridged between two NPU-covered members. |
| vlif | `../vlif/` | NPU LIFs for the (port, VID) pairs bridged frames arrive on. |
| devstats | `../xgs_devstats/` | Adds NPU-forwarded traffic to bridge, VLAN, PPP and tunnel counters. |

Core files that are not subsystems: `npu_core.c` (module init/exit, subsystem table, switches,
status), `npu_netns.c` (private network namespace for the NPU-side devices, `/proc/npu/netns`),
`npu_sfos.c` (calls into the vendor sp2fp/sfos_hooks policy controls), `npu_prophandler.c`
(load-time fix: the vendor prophandler matches devices by pointer instead of name),
`npu_nft.c` (nf_tables rule-set walk, read only through each expression's dump), `npu_swdev.c`
(software-only device test), `npu_brmst.c` (per-VLAN STP state of filtering bridges for lookups
outside RTNL).

## Source layout

`sub_<name>.c` defines `NPU_SUB <name>`, includes `npu_sub.h` and then the subsystem source
(`../xgs_<name>/xgs_<name>.c`), and registers it with `NPU_SUBSYS_DEFINE`. `npu_sub.h` rewrites
the standalone-module boilerplate:

- `module_param(P)` becomes `<name>_P` (`/sys/module/npu/parameters/<name>_P`); permissions are kept.
- `module_init`/`module_exit` become the subsystem start/stop callbacks.
- `__init`/`__exit` and their data variants are empty: a subsystem may be started again after a stop.
- `MODULE_DESCRIPTION`/`MODULE_VERSION` become `subsys=`/`subsys_version=` modinfo entries.

Rules for subsystem sources:

- One `module_init` and one `module_exit`; no other initcalls.
- No new non-static global symbols that can clash with another subsystem.
- Strong references to module exports only for `bridge`, `ipv6`, `nf_conntrack` and `led-class`.
  Anything else (vendor modules, `mv_giu_drv`) is a weak reference or a `symbol_get` at start, so
  `npu.ko` does not depend on it at load time. `kbuild.sh npu` checks this.
- A failed start cleans up after itself; stop may be called at any time after a successful start.
- Do not rely on `KBUILD_MODNAME` being the subsystem name; it is `npu`.
- Vendor structure offsets are fixed and verified by a load-time self-check in the subsystem
  (see `../xgs_ndev.h`); a failed check disables that subsystem only.

## Control

- `/sys/module/npu/parameters/<name>` (0644): load parameter `npu.<name>=0|1` (default 1,
  dscpkeep 0). Writing 1 starts the subsystem and returns its error on failure; writing 0 stops it.
- `/proc/npu/status`: one line per subsystem,
  `<name> <off|running|failed|stopped> <errno> <starts> <reason> [key=value...]`.
- A release build logs a failed start as one line `npu: <name> failed to start (<errno>)`; a
  `VERBOSE=1` build logs the reason and ABI self-check detail.
- Replacing `npu.ko` means writing the file and rebooting. An online reload would leave the
  NPU-side devices in `init_net`.

## Dependencies

- modinfo `depends`: `bridge`, `led-class`, `ipv6`, `nf_conntrack`.
- npuctl takes `agnic_register_custom`/`agnic_send_custom_msg` with `symbol_get` at start; 6.6
  only resolves GPL exports that way, which `../mv_giu_drv/0101` provides. Without it npuctl does
  not start.
- `xfrm_steer_hook_register`/`unregister` (`patches/kernel/0003`) are weak; on a kernel without
  them l3dev IPsec stays in software.
- devstats takes `ppp_offload_stats_add` (`patches/kernel/0018`) at start; without it PPP units are
  not counted.
- vlif needs `usfp_firewall` loaded; fwdct, ruleev, perpkt, ttlkeep, l2fwd, nhkeep and devstats need
  the vendor sp2fp and sfos_hooks modules.
- The npuctl custom-message slot in the vendor driver has no deregister call: unload `npu.ko` only
  when the channel is no longer used.

`xt_xgsnh` stays a separate module: it is an xtables match loaded by iptables by name, touches no
vendor structure, and a rule holding a reference would pin `npu.ko`.

## Build

`bash scripts/build/kbuild.sh npu` (also part of `build`). Built with `-Werror`; the script checks
vermagic, the `struct module` size and init/exit offsets against the vendor kernel, and the
allowed strong and weak references.

Licence: GPL-2.0-only.
