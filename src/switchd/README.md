# switchd

Resident x86 daemon that owns the switch ASIC (88E6193X class, behind the NPU): it compiles
the Layer 2 plan from OpenWrt configuration and runtime facts, writes it to the chip
transactionally, and keeps FDB, STP, multicast, LAG, QoS, storm control, mirroring and port
LEDs in step with Linux. Written in C against libubox, libubus and libuci.

## Responsibility boundary

switchd follows the netifd/odhcpd model: it reads configuration through libuci, subscribes to
netlink and ubus events, compiles and applies a plan, and exposes generic ubus methods. It
does not contain WebUI logic (candidate previews, pending-path marking and page fields are
assembled by the rpcd backend, which then calls `plan`). It does not execute `uci` or
`ubus`.

The remaining subprocesses are those with no library or netlink interface: `bridge -j mdb
show`, the vendor platform tool used for board identification, and `policy-transaction`
(the firewall transaction lock is held by that script). x86-side isolation of hardware-only
ports, protected ports, BPDU filtering and the boot-time safe default are parameters of the
`npu.ko` l2port subsystem; switchd writes those parameters and never runs `tc` or `ebtables`.

## Layout

| Path | Content |
|---|---|
| `src/` | Daemon and pure planning logic |
| `tools/` | `board2json.lua` (board table Lua to JSON), `json.lua` |
| `boards/` | Generated JSON board tables (the Lua tables in `src/platform` are the source) |
| `CHIP-PROTOCOL.md` | Chip command set executed on the NPU |

Main sources: `plan.c` (plan build), `l2*.c` (VLAN/hardware-domain model, UCI mapping,
automatic port assignment, multicast, STP, facts), `l2_control.c` (chip transaction layer,
device I/O in `io_l2.c`), `lag.c`, `qos.c`, `storm.c`, `mcsnoop*.c` (IGMP/MLD snooping over
AF_PACKET), `led*.c` and `boot_led.c` (front panel and status LED), `lifmode.c`,
`fast_stp.c` / `stpcut.c` (STP cut path), `chip.c` / `chip_ml2.c` (chip client and its ML2
transport), `engine.c` (service core), `config.c` / `config_uci.c`, `nl_l2.c` (in-process
netlink for simple `ip`/`bridge` operations), `switchd.c` (uloop, ubus, netlink).

## Daemon

- **Events.** RTNL link, bridge port STP state, FDB and MDB (`ENOBUFS` forces a full
  recompile); netifd `network.*`; `npu.ko` bridge-netfilter verdict generation (edge
  triggered); procd reload (`ubus call switchd reload` or `SIGHUP`). Debounce: links 300 ms,
  netifd 200 ms, observed STP ports immediately.
- **Recompile.** Configuration + netifd device status + sysfs facts + `/proc/npu/brnf` are
  compiled by `plan_build`. The plan is applied only when its SHA-256 differs from the applied
  one. Configuration or topology errors keep the applied state (fail-safe).
- **Reconcile order.** Guards, hardware-domain transaction (armed apply), FDB pinning, LAG,
  protected ports, storm, QoS, BPDU/LACP reserved multicast, mirroring, multicast, admin
  state / static MAC / ageing, then `status.json`. Repeated every `-d` seconds (default 60);
  an NPU identity check runs every 10 s and an NPU restart triggers a full reconcile.
- **fdb-sync.** FDB/link/STP/MDB events run 50 ms after the last event plus a 1 s fallback
  tick (pinning, fast ageing on link loss, multicast ATU reconcile, LAG member tracking via
  `asic lag tick`).
- **STP cut.** A blocked port must stop forwarding in the chip before the next plan write.
  `npu.ko` exposes STP leaving-forwarding events (`/proc/npu/l2port_stp`); a dedicated thread
  merges up to 10 ports into one `STP_BATCH` frame on the STP authentication domain of the
  management link. It does not take the plan lock. If a cut lands during a plan write, the NPU
  restores the previous plan with the cut applied (see `src/switch/ml2/PROTOCOL.md`).
- **Shutdown** (`SIGTERM`): own multicast entries are removed in one batch.
- **Modes.** `active` (default) needs the NPU chip entry (`asic version`); if it cannot be
  probed, switchd compiles only (`status.daemon.mode=shadow`). `-s` forces shadow mode.
- **Locking.** `/var/lock/l2ctl.lock` serialises against maintenance tools; fdb-sync never
  waits, other jobs wait up to 300 s.

## ubus object `switchd`

`status`, `l2_status`, `facts`, `plan` (dry-run compile, never applied; optional `config`,
`changes` overlay and `facts`), `board`, `ports`, `led`, `reload`.

## Configuration and board

Only `/etc/config/switchd`. Valid section types: `daemon l2 port asic_vlan mirror static_mac
lag qos wan_qos led`; other types produce a warning and are ignored. A missing file is a
configuration error (applied state is kept). The model comes only from boot-time
identification (`/var/run/board`); failure is a hardware fault: error log, status LED red
blink, and switchd stays in shadow mode touching neither switch nor NPU. Persistent chip
baselines live in `/etc/switchd/`.

Chip ports not listed in the board table are not brought out: they are sent in the plan as
disabled and never join a VLAN.

## Build

The daemon is built by the OpenWrt package `package/switchd`. After editing a board table rerun
`tools/board2json.lua`.

Licence: GPL-2.0-only.
