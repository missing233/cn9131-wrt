# Kernel modules

Out-of-tree modules for the 6.6.116 host kernel (and two for the NPU's 4.14 kernel). Built by
`scripts/build/kbuild.sh` against the tree prepared with `patches/kernel/`; NPU-side modules by
`scripts/build/kbuild-npu.sh`.

## Project modules

| Directory | Description |
|---|---|
| `npu/` | `npu.ko`: every project kernel subsystem in one module. `sub_*.c` include the sources below; see `npu/README.md`. |
| `xgs_leds/` | Subsystem `leds`: front status lamp (MCU on the x86 SMBus) as LED class devices. |
| `xgs_portleds/` | Subsystem `portleds`: front port link/activity and speed lamps as LED class devices with netdev trigger offload; switchd drives the hardware. |
| `xgs_l2port/` | Subsystem `l2port`: x86-side port roles (hardware-only ports/VIDs, protected ports, BPDU filter, boot default) and STP state events for switchd. |
| `xgs_fwdct/` | Subsystem `fwdct`: marks forwarded connections for the vendor offload in the FORWARD hook; re-offload after retransmission bursts. |
| `xgs_ruleev/` | Subsystem `ruleev`: advances the vendor policy revision after rule, route or ipset changes that can affect an offloaded connection. |
| `xgs_brnh/` | Subsystem `brnh`: offload of connections routed through a bridge; NPU next hops for bridge neighbours. |
| `xgs_bondnh/` | Subsystem `bondnh`: per-member NPU next hops for routed bonds and their VLAN/bridge/macvlan uppers. |
| `xgs_l3dev/` | Subsystem `l3dev`: binds PPPoE and IPv6-tunnel WAN devices to an NPU underlay (RX redirect, TX next hop, ESP offload). |
| `xgs_lifmode/` | Subsystem `lifmode`: keeps each front-port LIF's L2/L3 mode in line with bridge membership. |
| `xgs_hwdom/` | Subsystem `hwdom`: switchdev hardware domains so Linux does not re-forward frames the switch chip already forwarded. |
| `xgs_npuctl/` | Subsystem `npuctl`: x86 end of the NPU control channel (`/proc/npu/ctl`). |
| `xgs_sfpm/` | Subsystem `sfpm`: native `ethtool -m` for the NPU SFP cages from a cache fed by npud. |
| `xgs_nhkeep/` | Subsystem `nhkeep`: keeps neighbours behind offloaded flows confirmed instead of letting them go STALE. |
| `xgs_l2fwd/` | Subsystem `l2fwd`: NPU forwarding of unicast IP flows bridged between two NPU-covered members. |
| `vlif/` | Subsystem `vlif`: NPU LIFs for the (port, VID) pairs bridged frames arrive on. |
| `xgs_devstats/` | Subsystem `devstats`: adds NPU-forwarded traffic to bridge, VLAN, PPP and tunnel device counters. |
| `xgs_ndev.h` | Vendor `net_device` field offsets shared by the subsystems. |
| `xt_xgsnh/` | `xt_xgsnh.ko` + `libxt_xgsnh.so`: iptables match on the routed next-hop gateway. Separate module, not part of `npu.ko`. |
| `nft_portset/` | `nft_portset.ko`: nftables `portset` expression, SNAT into a MAP-E port set. |
| `usfp_fix/` | `usfp_fix.ko` (NPU, 4.14): load-time code fixes for the vendor `usfp_rh` module. |

## Modules rebuilt from published source

| Directory | Base | Changes |
|---|---|---|
| `mv_pport/` | Vendor GPL `pport` driver (front-port netdevs) | iflink, asynchronous NPU requests, switch-port MTU, forced speed. |
| `mv_giu_drv/` | Vendor GPL AGNIC host driver (`pcie_ep_armada`) | NPU-reset detection on ring indices, GPL exports, rate-limited messages, restart after NPU reset. |
| `mv_pcinet/` | Vendor GPL `pcinet` (management link, both ends) | 1 ms hrtimer RX poll; quiet link lines. |
| `mv_nwa_host/` | Vendor GPL NetAgent host driver | ethtool reads from a cache, fast bond-member link down. |
| `usfp_firewall/` | Vendor GPL `usfp_firewall` (offload control) | IPsec offload on VLAN/bond/l3dev, ESN, TCP window handling, NAT-T ports, LIF handling. |
| `nft_fullcone/` | nft-fullcone (upstream, pinned commit) | 6.6 build, local-source and conntrack-event fixes. |

`oss-expand.sh` unpacks the vendor GPL archives and applies the vendor patch series, then the
patches in `mv_giu_drv/`, `mv_pcinet/` and `mv_nwa_host/`. Vendor binaries are not distributed;
the image build replaces them with these rebuilds.

Licence: project modules and patches GPL-2.0-only; rebuilt modules keep the licence of their source (GPL-2.0).
