# switchd chip command protocol

switchd drives the switch ASIC through text commands executed on the NPU by the chip library
linked into `agent.so` (`src/switch/src/asic_cmd.c`, `asic_tools.c`, `asic_hw*.c`,
`asic_tcam.c`; entry `xgsasic_cmd`). `npucmdd` loads that library and runs the commands.

On the wire each command line is converted by the x86 client into a fixed typed ML2
operation (`src/switch/ml2/typed.def`, operations 200-231, 300-327, 400-427, 500-562,
600-606) and decoded back into the same text on the NPU; consecutive single-line commands are
packed into one `TYPED_MULTI` frame. The caller (`src/chip.c`) sees the same text replies as
if each line had been sent alone. Wire details: `src/switch/ml2/PROTOCOL.md`.

Replies are `OK <value>` or `ERR <code> <text>`. Multi-line results answer `OK <lines>`; the
lines are then read with `asic line <i>`.

## Commands

| Command | Reply / effect |
|---|---|
| `asic version` | `OK 1`. An agent without the chip entry answers `ERR -5`; switchd then stays in shadow mode |
| `asic plan-begin <sha256>` | Start staging a plan (`XGS_ASIC_PLAN_2`), discarding any unfinished one |
| `asic plan-line <line>` | Append one plan line (at most 9 words) |
| `asic plan-validate` | Check SHA-256 and format without touching the chip |
| `asic plan-apply [repair]` | Validate and write. `repair` writes only drifted fields. `OK 0` already equal, `OK 1` written, `ERR` chip unchanged or rolled back |
| `asic plan-arm [repair]` / `plan-go` / `plan-abort` | Two-phase apply: arm, then commit while the x86 holds the firewall transaction lock |
| `asic verify` | Compare chip with the applied plan field by field: `OK 0` equal, `OK <n>` drifted fields, `OK 99` tables differ too much |
| `asic snapshot` / `asic backup` | Read a full chip snapshot (`XGS_ASIC_SNAPSHOT_2`) / the snapshot taken before the last apply; `OK <lines>` |
| `asic restore-begin` / `restore-line <l>` / `restore-apply` | Stage and write a snapshot (baseline restore) |
| `asic restore-backup` | Return to the snapshot taken before the last apply |
| `asic info <args>` | Ports, MIB, ATU read/add/delete/flush, ageing, MAC, multicast trap/flood bits, PIRL, reserved multicast, mirroring, `batch` |
| `asic lag get\|apply\|restore\|tick` | LAG; `apply`/`restore` use text staged with `plan-begin`/`plan-line`; `tick` is one member-tracking pass |
| `asic qos get [P...] [dscp P,P]\|apply` | QoS cells |
| `asic tcam ...` | Ingress TCAM guard, see below |

`lag tick` is a single pass because nothing may loop inside the USFP control thread;
switchd calls it on link events and on its 1 s tick.

## Ordering invariants

- x86-side guards (`npu.ko` l2port parameters, hardware-domain marks) are in place before a
  chip write. On withdrawal the chip is returned to the CPU path first, then the guards are
  removed. Any failed step leaves the previous state in place (fail-closed).
- A plan is written only when complete and its SHA-256 verified. Write failure rolls back to
  the snapshot taken at prepare time.
- An STP cut arriving during a plan write aborts the write; the NPU restores the previous
  plan with every cut port kept blocked.
- switchd enters active mode only after `hello` and `asic version` succeed; otherwise the
  reason is in `status.daemon.channel_last_error`.

## Ingress TCAM guard

The switch TCAM normally belongs to the vendor `UMSD_NPU` process. Between `hold` and
`release` the chip library owns it; on the UMSD side the preload library `umsd-tcam.so`
(`src/switch/src/umsd_tcam_shim.c`) yields and later restores the vendor entries.

| Command | Effect |
|---|---|
| `asic tcam status` | `OK <held 0\|1> <entries> <port bitmap>`; reads the NPU state file only |
| `asic tcam hold` | `OK 0`; `ERR -4` if UMSD does not yield within 3 s (preload library missing) |
| `asic tcam release` | Turn off TCAM mode on guarded ports and hand back; done within the next UMSD chip command (limit 8 s) |
| `asic tcam begin` | Clear the staging area |
| `asic tcam entry <i> <spv> <kind> <vid> <plen> <a0>...<a7>` | Stage entry `i` (contiguous from 0). `spv` ingress port bitmap (ports 1-10); `kind` bit0 tagged (VID 1-4094, else 0), bit1 IPv6, bit2 match destination (not for IPv6); `a0-a7` 16-bit address words. Action: destination vector replaced by the CPU port |
| `asic tcam commit <ports>` | Requires hold. First commit of a hold flushes the whole table; entries go to the free half (0-95 / 96-191), are read back, the ports are switched to TCAM mode, then the old half is cleared. `OK <entries>`; readback mismatch clears the new entries and returns `ERR` |
| `asic tcam read <i>` | Requires hold. `OK <i>` and 60 hex words (pages 0-2) |

The vendor table is replayed after release spread over UMSD's following commands (8 chip
operations per command, about 40 s for the full table). It cannot be replayed at once: UMSD
holds the bus semaphore for a whole command, and the vendor NetAgent gives up on that
semaphore after 2 s and then posts it once too often, which breaks bus exclusion for every
user. A new `hold` during replay takes effect immediately; unreplayed entries are owed to the
next release.

NPU state files in `/tmp`: `umsd-tcam-hold` (flush marker, port bitmap, entry count, active
half; lets a restarted `npucmdd` resume), `umsd-tcam-held` (UMSD has yielded),
`umsd-tcam-release` (replay bound, present until the replay ends).

In plan apply/verify/repair, bits 1:0 of port register 13 are expected set exactly on guarded
ports; with no guard they are 0.

Licence: the NPU-side chip library is MIT; the switchd client is GPL-2.0-only.
