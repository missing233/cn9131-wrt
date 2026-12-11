# npud

Resident x86 daemon that owns the NPU-side control plane: protocol acceleration contexts,
RSS/parser fixes, IPsec queue steering, SFP cage service, NPU shaping for sqm, passthrough
rules and the USFP watchdog. Written in C11 against libubox, libubus and libuci.

npud talks to the NPU only through the management link (`src/switch/ml2/`, see
`src/switch/ml2/PROTOCOL.md`). SSH and shell access to the NPU are not used.

## Structure

- **Threads.** The uloop thread receives events and answers ubus from snapshots the worker
  publishes. A single worker thread runs all control code serially (acceleration reconcile,
  RSS, steering, SFP, watchdog). One NPU round trip takes roughly 0.4 s, so it does not run
  on the ubus thread.
- **Events.**
  - netifd `network.interface` (ifup/ifdown/ifupdate) and rtnetlink link/addr/route/neigh:
    acceleration reconcile, debounced 300 ms.
  - rtnetlink tc (qdisc/filter add/remove): tc generation bump plus reconcile.
  - `SIGHUP` / procd reload: reread configuration and reconcile. RSS is re-sent only when
    enabled/mode/mask or the USFP identity changed.
  - USFP identity change (process id and start time reported by `hello`): RSS re-sent once the
    link is quiet, SFP settings pushed again.
  - xfrm policy events (NETLINK_XFRM, read-only): steering reconcile, debounced 300 ms.
- **Periodic work** is limited to the identity check (`npud.check_interval`, default 10 s:
  one `hello` plus a few file reads) and the watchdog probe (`watchdog.interval`, default
  15 s). SFP settings are retried every 20 s during the first 5 minutes after boot, then only
  on change.
- **I/O seam.** Every external fact and side effect goes through `src/acio.h`. The device
  implementation is `src/io_sys.c`.
- **NPU channel** (`src/npuchan.c`, `src/npuchan_ml2.c`). Transport is typed ML2 messages on
  `mvmgmt0`. Failure codes: 13/14 channel down or agent version mismatch (the error text names
  the running and expected agent version), 15 a line the NPU does not know (only that batch
  fails; the session is kept).
- **Version check.** Components compare version strings only. The agent's `hello` reports
  the NPU firmware version it was built against; the expected value is
  `/opt/sophos/npu-fw/version` on the x86. A mismatch, an aborted NPU flash from the last
  sysupgrade (`/etc/npu/npu-flash-failed`) or a channel down for 180 s or more is reported as
  `npu-firmware:failed` / `channel:failed` in the boot summary; switchd turns the status LED
  to red blink. npud never flashes the NPU.
- **Network namespace.** `npud ns-init | ns-move <dev> | ns-exec <cmd>` manage the private
  namespace that holds the NPU-facing devices (`mvmgmt0`, `mv-pcimux0` and the PCIe port
  device); sysinit uses these at boot.
- **Subprocesses.** Only `/sbin/reboot` after a confirmed USFP crash.

### IPsec queue steering

Input is the kernel xfrm policy table only. Outbound tunnel-mode policies with IPv4 inner and
outer addresses are grouped by peer: each peer gets a rule pinning inbound ESP to the
decrypt queue, each destination selector a rule pinning outbound clear traffic to the other
queue. Queues are assigned by npud and stay with their peer. One reconcile sends one batch
(`steer-begin`, peer/selector rules, `steer-commit`); unnamed rules are swept; an unchanged
plan is not sent. Steering shares the RSS transaction lock and runs after RSS in the same job.
A hardware rejection backs off 3, 6, ... 300 s; channel failures retry after 3 s; a full table
leaves that tunnel on RSS (`reason=capacity`). Failures affect queue selection only, never
encryption. With no tunnel policies and no marker of earlier steering, npud makes no NPU call.
`rss.steer=0` withdraws all rules.

## ubus object `npud`

| Method | Purpose |
|---|---|
| `status` | Overview: board, channel, config sources, boot summary, accel, RSS, steering, watchdog, SFP |
| `accel_status` | `{owner,status,offload,kernel}` of the acceleration service |
| `sfp_status` | SFP cages; `{fresh:true}` forces a read, otherwise cached 5 s; deferred reply |
| `usfp_status`, `usfp_ack` | USFP crash watchdog state and acknowledgement |
| `paths` | Raw NPU-side facts for `pathstatus` (each item `{data}` or `{error}`) |
| `rss_status`, `steer_status`, `steer_hits` | RSS/parser and steering state, steering hit counters |
| `channel` | Management link state |
| `passthrough` | Passthrough rule kinds and the front ports they use (event `npud.passthrough` on change) |
| `sqm_set`, `sqm_clear` | NPU shaper requests from the sqm `npu.qos` script |
| `reload`, `recover`, `tick` | Jobs |

npud does not assemble WebUI fields; the rpcd backend does that.

## Configuration

Single source: `/etc/config/npu` (sections `npud`, `channel`, `accel`, `rss`, `watchdog` are
read by npud; `brnh`, `ruleev`, `lifmode`, `dscpkeep` are applied to `npu.ko` by
`module-settings`). Port-level SFP options and QoS come from `/etc/config/switchd`.
The package default `package/npud/files/npu.config` is the factory state, and every
option's code default equals it: deleting an option behaves like the factory value.

The board model comes only from hardware identification (`/var/run/board`, else live: NPU
assembly part number, then DMI). There is no UCI or environment override. Failure is a
hardware fault: `LOG_ERR`, `status.board.known=false`, boot summary `board:failed`.

Persistent state: `/etc/npu/usfp-crash.log`; `/etc/npu/npu-flash-failed` is written by
`npu-flash` and only read here.

## Build

The OpenWrt package is `package/npud` (24.10 x86_64 SDK,
`make package/npud/compile`). It installs `/usr/sbin/npud`, `/etc/init.d/npud`,
`/etc/config/npu` and the board tables as JSON. The JSON tables are generated from
`src/platform/files/usr/share/platform/boards/*.lua` by `src/switchd/tools/board2json.lua`;
`make boards-check` checks they match.

## Implementation notes

`src/lt.c` (a Lua-table value model) and `src/lpat.c` (Lua 5.1 pattern matching) remain from
the port of the original Lua control plane. External interfaces (ubus replies, UCI, events) use libubox/libuci directly.

Licence: GPL-2.0-only.
