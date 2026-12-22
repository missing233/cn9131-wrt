# Architecture

This document describes the hardware and software architecture of cn9131-wrt.
A single image supports the XGS 136 and the XGS 138. The model is identified at
boot; model-specific data is stored in board tables.

## Hardware

```
                     front ports                             front ports
        (switch ASIC ports: XGS136 Port1-8, F1, F2;     (NPU ports: XGS136 Port9-12;
                     XGS138 Port1-4)                     XGS138 Port5, Port6, F1, F2)
                           |                                       |
                 +---------+---------+                             |
                 |  Marvell 88E6193X |                             |
                 |   switch ASIC     |                             |
                 +---------+---------+                             |
                   CPU port p0 (DSA tagged)                        |
                           |                                       |
                 +---------+---------------------------------------+---+
                 |  Marvell CN9131 NPU (4 x Arm cores)                 |
                 |   DPDK port 0 = ASIC uplink, DPDK 1..4 = NPU ports   |
                 |   vendor NPU Linux 4.14 + USFP fast path + agent.so  |
                 |   ASIC management (MDIO) is driven from this side    |
                 +---------+-------------------------------------------+
                           | PCIe: GIU host queues (data) + mvmgmt0 (management)
                 +---------+-------------------------------------------+
                 |  x86 host: OpenWrt user space, kernel 6.6.116        |
                 |   storage, fan/temperature controller, status LED MCU|
                 +------------------------------------------------------+
```

- **x86 host.** Runs OpenWrt and the control plane. All
  configuration is stored on the host.
- **CN9131 NPU.** Runs the vendor's NPU Linux and its DPDK fast-path program
  USFP. Every front port is reached through the NPU: the NPU ports directly,
  the switch ASIC ports through the ASIC's CPU port on DPDK port 0.
- **88E6193X switch ASIC.** Layer 2 only (no routing). Forwards between its own
  ports at line rate when the configuration allows hardware forwarding.
- **x86 <-> NPU.** PCIe. Data frames that the NPU does not forward itself are
  delivered to the x86 over the GIU host queues and appear as one netdev per
  front port (`PortN`, created by the vendor `mv_pport` driver). A separate
  virtual Ethernet device, `mvmgmt0`, carries management traffic.

Port numbering, board tables and the per-model differences are in
[port-model.md](port-model.md).

## Software components

| Where | Component | Source | Role |
|---|---|---|---|
| x86 | OpenWrt 24.10.8 user space | upstream, `package/patched/*` | netifd, firewall4/nftables, dnsmasq, odhcpd, LuCI |
| x86 | kernel 6.6.116 | vendor GPL source + `patches/kernel` | built by `scripts/build/kbuild.sh` |
| x86 | vendor fast-path kernel modules | vendor tree, some rebuilt from vendor GPL source (`kmod/mv_*`, `kmod/usfp_firewall`) | slow path to fast path API, per-connection state, LIFs, IPsec SA offload |
| x86 | `npu.ko` | `kmod/npu` | project kernel module, one module with switchable subsystems |
| x86 | `npud` | `src/npud` | NPU control plane: acceleration, RSS, IPsec steering, shapers, SFP, watchdog |
| x86 | `switchd` | `src/switchd` | switch control plane: ASIC plan, L2 services, STP follow, port LEDs, status LED |
| x86 | `npucmd` | `src/switch/ml2` | client library/tool and session bootstrap for the management link |
| x86 | platform scripts and LuCI views | `src/platform` | board detection, sysinit helpers, rpcd backend, switch and acceleration pages |
| NPU | vendor NPU root, USFP | vendor, unmodified files | packet forwarding |
| NPU | `agent.so` | `src/offload` (+ shared sources from `src/switch`) | preloaded into USFP: protocol contexts, RSS/parser fixes, shapers, SFP, ASIC entry points, code fixes |
| NPU | `npucmdd` | `src/switch/ml2` | management link server; calls `agent.so` |
| NPU | `umsd-tcam.so` | `src/switch/src/umsd_tcam_shim.c` | preloaded into the vendor ASIC daemon; guards the ingress TCAM entries switchd owns |
| NPU | `usfp_fix.ko` | `kmod/usfp_fix` | load-time correction of the vendor `usfp_rh.ko` |

The vendor files the image needs are not in this repository; see
[vendor-files.md](vendor-files.md).

## Configuration ownership

The OpenWrt configuration is authoritative. The daemons are control plane
only: they read UCI through libuci, listen to netlink and ubus events, derive
hardware state, and never write `network`, `firewall` or `dhcp`.

| UCI file | Read by | Owns |
|---|---|---|
| `network` | netifd | interfaces, bridges, VLAN devices, bonds, PPPoE and tunnel protocols, addresses, routes |
| `firewall` | firewall4 | zones, rules, NAT, FullCone and MAP-E port sets (patched firewall4) |
| `dhcp` | dnsmasq, odhcpd | DHCP, DNS, RA, relay |
| `switchd` | switchd (npud reads the NPU part of QoS and the SFP port options) | `l2`, `port`, `asic_vlan`, `mirror`, `static_mac`, `lag`, `qos`, `wan_qos`, `led` |
| `npu` | npud (`npud`, `channel`, `accel`, `rss`, `watchdog`); sysinit and `module-settings` (`brnh`, `ruleev`, `lifmode`, `dscpkeep`, written to `npu.ko` parameters) | acceleration switches and tuning |
| `passthrough` | passthrough service, npud | IPv4 passthrough and PPPoE passthrough instances |
| `sqm` | sqm-scripts with the `npu.qos` script | per-interface NPU shapers, handed to npud over ubus |

State derived by the daemons (not stored in UCI):

- **switchd:** the chip plan (VLAN/FID/STU tables, port maps, trunks, ATU
  entries, PIRL storm resources, mirror and reserved-multicast registers,
  QoS cells), internal VIDs for router bridges, the x86 port guards written to
  `npu.ko` (`l2port_hwonly`, `l2port_protected`, `l2port_bpdu_filter`) and
  the hardware-forwarding bridge members (`hwdom_members`). It computes an
  ownership report: which ports and VIDs belong to the router (netifd), which
  to the switch, and every conflict with its reason.
- **npud:** NPU protocol contexts and their tags, `l3dev` bindings, RSS and
  parser masks, per-tunnel IPsec queue steering, NPU shapers and port rate
  limits, SFP settings.

If the router and the switch configuration conflict, netifd takes precedence
unless the switch VLAN is marked `locked`. This is implemented in
`winner()` in `src/switchd/src/l2_auto.c`. The only path that writes
`network` on behalf of the switch is the LuCI switch page itself, when the
user saves a switch VLAN handed to the router (it creates or updates the
bridge through the normal LuCI save/apply/rollback).

## Daemons

### npud

`src/npud`, init `START=98`. Event driven (uloop): netifd interface events,
rtnetlink link/address/route/neighbour/tc events, xfrm policy events, procd
reload. A worker thread runs all NPU work serially, because one round trip on
the management link takes a large fraction of a second; the ubus thread only
answers from snapshots. Low-rate checks only: NPU identity every 10 s,
watchdog probe every 15 s.

ubus object `npud`: `status`, `accel_status`, `rss_status`, `steer_status`,
`sfp_status`, `usfp_status`, `paths`, `channel`, `passthrough`, `sqm_set` /
`sqm_clear`, `reload`, `recover`, `tick`.

Responsibilities: WAN acceleration contexts and `l3dev` bindings, RSS/parser
fixes on the NPU's packet processor, IPsec steering, WAN QoS on NPU ports and
`npu.qos` shapers, SFP service, USFP watchdog (confirmed crash -> orderly
reboot), NPU firmware version check, management link session.

### switchd

`src/switchd`, init `START=22` (after sysinit's board detection and right
after netifd, `START=20`). Events: rtnetlink (links, bridge port STP
state, FDB, MDB), netifd ubus events, `npu.ko` change counters
(`brnf_gen`, `portleds_gen`), the STP state event file `/proc/npu/l2port_stp`.
On each change it rebuilds the plan; the plan is written only when its digest
differs from what is applied. A configuration or topology error keeps the
applied state (fail-safe).

ubus object `switchd`: `status`, `l2_status`, `facts`, `plan` (dry-run
compile, optionally with candidate config; used by the LuCI preview), `board`,
`ports`, `led`, `reload`.

A dedicated thread performs STP cuts: when Linux moves a bridge port out of
forwarding, the chip stops hardware-forwarding that port through a single
authenticated `STP_BATCH` message.

### Scope

LuCI-specific logic (candidate projection, page fields, texts) is in the rpcd
backend under `src/platform`. Neither daemon runs `uci`, `ubus`, `tc` or
`ebtables` commands. The remaining child processes are the vendor
`xgs-platform` tool, `bridge -j mdb show` and the policy transaction script.

## The x86 <-> NPU management link

```
 x86                                                   NPU
 npud / switchd / npucmd                               npucmdd --dlopen--> agent.so --> USFP (in-process)
   |  typed requests, HMAC-authenticated                   |                     \--> ASIC library -> 88E6193X
   +--- mvmgmt0 (EtherType 0x88B5) ------------------------+
   |
   +--- /proc/npu/ctl (npu.ko npuctl, vendor AGNIC custom messages): session bootstrap only
```

- Transport: fixed 574-byte Ethernet frames on `mvmgmt0`, EtherType `0x88B5`.
  Header with operation, session and sequence number; 512 bytes of fixed-layout
  parameters; HMAC-SHA256 (first 16 bytes) over header and parameters. No
  fragmentation; exact length is checked.
- No remote shell and no generic call interface: requests carry an operation
  number and fixed binary fields defined in `src/switch/ml2/typed.def`. The NPU
  validates each field before calling into the library.
- Sessions: `npud` bootstraps the session over `/proc/npu/ctl`. The NPU
  generates the key and returns it; sequence numbers are kept per session on
  both sides. STP cuts use a separate authentication domain so they never queue
  behind ordinary work.
- `mvmgmt0`, the GIU mux and the other NPU-side devices are moved into a
  private network namespace at boot (`src/platform/files/usr/lib/npu/netns.sh`);
  they are not visible to the default namespace, the LAN or the front ports.
- Version check: `agent.so` reports, in its hello, the NPU firmware version it
  was built for. npud compares it with `/opt/sophos/npu-fw/version` and
  reports a mismatch; components are compared by version only.

The vendor x86 -> NPU SSH key is kept for maintenance and NPU firmware
flashing (`/opt/sophos/bin/xgs-ssh.sh`). It is not used for runtime control.

## Boot sequence

```
GRUB (serial console)
  -> kernel 6.6.116 + external initrd (target/initrd/rootinit): mount the squashfs root and the overlay
  -> preinit: SMBIOS-based model name into /tmp/sysinfo (03_sysinfo_board);
              failsafe hook brings up the minimum NPU port path (35_failsafe_npu)
  -> procd, kmodloader (/etc/modules.d)
  -> /etc/init.d/platform (vendor platform init) -> /opt/sophos/bin/sysinit
  -> netifd (S20), switchd (S22), the rest of OpenWrt, npud (S98)
```

`target/overlay/opt/sophos/bin/sysinit`, in order:

1. Load `bridge`, then `npu.ko` with every subsystem off; start the status LED
   (green blinking).
2. Load the vendor fast-path chain (`ust`, `sp2fp`, `sfos_hooks`) and start
   the `npu.ko` subsystems that only need it: `fwdct`, `ruleev`, `perpkt`,
   `brnf`, `dscpkeep`, `ttlkeep`; load `prophandler` (corrected by `npu.ko` at
   load).
3. Vendor host startup: NPU host drivers, wait for the NPU to create its
   ports, rename them to `PortN`, set PF queue affinity, load `usfp_firewall`
   and the LIF map.
4. Board detection (`boardctl detect`): NPU part number, else the vendor
   platform log line, else DMI; cached in `/var/run/board`. An unknown board
   starts none of the NPU subsystems below and no service touches the ASIC or
   NPU: plain software forwarding.
5. Start `l2port` before any bridge exists. Its boot default keeps tagged
   frames of hardware-only VLANs out of Linux bridges until switchd has applied
   the first plan; configured BPDU-filter ports are set here.
6. Start the port-dependent subsystems: `portleds`, `brnh`, `l2fwd`, `vlif`,
   `l3dev`, `bondnh`, `nhkeep`, `devstats`, `lifmode`.
7. `portclose boot`: front ports that no configuration mentions are set down
   before netifd starts.
8. Start `npuctl` (management link bootstrap channel), move NPU-side devices
   into the private namespace.
9. First boot after a disk install only: check the NPU firmware and flash it
   once if needed (see below), then reboot.
10. `sfpm`, hardware monitoring, ESP offload modules, bonding (no default
    bond), offload gate from `npu.accel.offload`, USB, PoE.

switchd then applies the chip plan; npud bootstraps the management link,
checks the NPU firmware version, applies RSS and acceleration. The status LED
turns steady green when switchd sees all readiness signals (link session,
chip plan, `l2port` boot default released, npud boot summary, netifd
interfaces); a failure blinks red.

## NPU firmware

The NPU keeps the vendor 22.0.2.546 root partition layout; the image carries
a firmware package (`/opt/sophos/npu-fw/`) built from the vendor NPU root
plus this project's files:

- `/opt/sophos/agent/agent.so`, preloaded into `usfp` by the USFP start script;
- `/opt/sophos/agent/npucmdd` and its start script, started by the same script;
- `/opt/sophos/agent/umsd-tcam.so`, preloaded into the vendor ASIC daemon;
- `/opt/sophos/agent/usfp_fix.ko`, loaded before `usfp_rh.ko`;
- `mv_pcinet_trgt.ko` rebuilt from vendor GPL source (management link driver,
  paired with the x86 `mv_pcinet_drv`).

The vendor `usfp` and `usfp_rh.ko` binaries stay unmodified on disk. Code
fixes are written into process memory before `usfp`'s `main` (by `agent.so`)
and into `usfp_rh` before its initialisation (by `usfp_fix.ko`), each gated on
the hash of the vendor original and read back.

Flashing policy: `sysupgrade` flashes the NPU standby partition before writing
the x86 disk and aborts the upgrade if verification fails
(`target/overlay/lib/upgrade/npu-firmware.sh`). A disk install flashes once on
its first boot. Any other boot never flashes; a version mismatch is reported
(status LED, `npud status`) and `npu-flash` is run by hand.

## Image layout and assembly

Disk: `sda1` boot (vfat, 16 MiB: kernel, initrd, GRUB); `sda2` system (8 GiB:
squashfs root followed by an ext4 overlay created on first boot); `sda3` data,
created to the end of the disk on first boot.

`scripts/build/build-image.sh` assembles the image:

1. Overlay: `target/overlay`, the platform files from `src/platform`, the
   vendor platform tree from the vendor bundle, and the NPU firmware package
   (vendor NPU root + the files listed above + two edits of the USFP start
   scripts).
2. OpenWrt ImageBuilder 24.10.8 resolves the package set; project packages
   (`package/npud`, `package/switchd`, `package/npucmd`,
   `package/luci-app-passthrough`, `package/pbr`, `package/luci-app-pbr`) and
   patched upstream packages (`package/patched/*`, versioned `+xgsN` and held)
   come from a local feed.
3. The kernel and module tree are replaced: kernel built from source,
   vendor module tree pruned to the fast-path chain, vendor modules replaced by
   the ones rebuilt from GPL source after checking the vendor originals'
   hashes, `npu.ko` and the other project modules added, `kmod-*` packages
   regenerated for this kernel (`scripts/build/pkg`).
4. GRUB, the external initrd (`target/initrd`), squashfs, and the final disk
   image (`scripts/build/mkimage.py`). `.img` is written with `dd`; `.img.gz`
   is the `sysupgrade` file.

## Source tree

| Path | Content |
|---|---|
| `src/npud`, `src/switchd` | the two x86 daemons |
| `src/switch` | ASIC library and NPU tools, `ml2/` management link (x86 client, NPU server, protocol tables) |
| `src/offload` | `agent.so` (USFP preload) |
| `src/platform` | board tables, sysinit helpers, rpcd backend, LuCI views, translations, `sqm-npu` |
| `src/usfp-patches` | assembly sources and tests of the in-memory USFP code fixes |
| `kmod/` | `npu.ko` and its subsystems, rebuilt vendor GPL modules and their patches, `nft_fullcone`, `nft_portset` |
| `patches/kernel` | kernel patch series and config for 6.6.116 |
| `patches/base-files`, `patches/sfos_hooks` | image-time base-files patches; `sfos_hooks` load-time fix sources |
| `package/` | project packages and patched upstream packages |
| `target/overlay`, `target/initrd` | root file system overlay, external initrd |
| `scripts/build` | kernel/module builds, package feed generation, image assembly |
