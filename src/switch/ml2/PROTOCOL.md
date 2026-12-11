# npucmd management link protocol (ML2 v6)

The management link carries every runtime request from the x86 to the NPU: chip operations
for switchd, agent operations for npud, STP cuts, PoE, sensors and SFP EEPROM access.

| Component | Side | Role |
|---|---|---|
| `npucmd` | x86 | CLI client; `npucmd bootstrap` provisions the session, `npucmd pppoe-sid` queries PPPoE sessions |
| `client.c` | x86 | Client library, statically linked into `npucmd`, npud and switchd |
| `npucmdd` | NPU | Daemon; ASIC/BSP calls directly, agent calls over the agent's local socket |

Internal symbols keep the `ml2_` prefix.

## Scope

- Fixed to `mvmgmt0`, EtherType `0x88B5`. Opening fails if the interface has a master.
- A request carries an operation number and fixed-layout parameters only. There is no remote
  shell, arbitrary path, symbol lookup or tool execution.
- The C callers keep their text command syntax locally; the client converts each line into a
  numbered typed operation (`typed.def`) with binary fields before sending.
- Results may be text and are returned in bounded chunks.
- Versions are not compatible with each other. A frame whose version byte is not 6 is
  dropped without reply, so requests between different versions time out. `npucmdd` on the NPU and the
  three x86 users (`npucmd`, npud, switchd) must be upgraded together.

## Frame

Network byte order, no FCS. 14-byte Ethernet header + 560-byte protocol body = 574 bytes.
Length must match exactly; no fragmentation.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `XGM2` |
| 4 | 1 | version `6` |
| 5 | 1 | `1` request / `2` reply |
| 6 | 2 | operation |
| 8 | 4 | session (non-zero) |
| 12 | 8 | sequence (non-zero) |
| 20 | 4 | status: request 0; reply 0 or negative errno |
| 24 | 8 | reserved, zero |
| 32 | 512 | parameters, unused bytes zero |
| 544 | 16 | first 16 bytes of HMAC-SHA256 over header and parameters |

Direction, source/destination MAC, interface, session, reserved bits and tag are all checked.

## Operations

| No. | Name | Parameters / reply |
|---|---|---|
| 1 | `HELLO` | Reply: u32 version, u32 capabilities |
| 2 | `STP_CUT` | u16 chip port 1-10, u16 peers (bits 1-10, non-zero, not self). Reply: u32 writes. Removes forwarding/learning and flushes dynamic ATU; a retry flushes again |
| 16 | `AGENT_READY` | Reply: u32 protection-ready flag (agent query budget 5 ms) |
| 32 | `WORK` | u16 job, u16 a, u16 b. Jobs: 1 PoE status, 2 PoE set (a = panel label 11/12, b = 0 on / 1 off), 3 temperature (a = include PHY), 4 USFP probe, 5 version, 6 ports, 7 MIB (a = chip port), 8 ATU (a = VID). Reply: u64 task id |
| 33 | `RESULT` | u64 task id, u32 offset, u16 release. `-EAGAIN` until done; then u32 total length, u16 chunk length, up to 504 bytes. With release = 1 the last chunk (or a task error) also frees the task; the reply is cached, so a retransmission gets the same answer |
| 34 | `RELEASE` | u64 task id. Frees a finished task or cancels one not yet started; `-EINPROGRESS` while running. Sent only after a failed fetch |
| 35 | `TYPED` | u16 schema id + fixed schema fields. Reply: u64 task id |
| 36 | `STP_BATCH` | u16 count 1-10 + up to 10 (u16 port, u16 peers). Executed in order after full validation; per-port u32 writes. Idempotent |
| 37 | `TYPED_MULTI` | u16 count + packed [u16 schema id + fields]. Each entry validated independently; any invalid entry rejects the frame (`-EINVAL`). Multi-line schemas may not be batched. Outputs are concatenated one line per entry; a business `ERR` line does not stop later entries, a library-boundary failure fails the whole task |

### Typed operations

`typed.def` is the single source for numbers, fields, targets and the multi-line attribute.
Numbers are only added, never reused.

| Range | Area |
|---|---|
| 100-126 | Agent identity, status, transactions, contexts, PP2, DSCP |
| 133 | Agent digest check |
| 140-144, 150-154 | RSS, parser (PRS) |
| 160-168 | SFP; 166 reread, 167 write (A0 bytes 0-95, at most 32 bytes per write), 168 write with the SFF-8472 password written to A2 123-126 first. The agent recomputes CC_BASE/CC_EXT, reads back and restores bytes that did not stick |
| 180-187 | IPsec queue steering (begin, peer, selector, commit, restore, status, rule, read-only dump) |
| 200, 202, 203 | ASIC identity, LED, digest of the agent loaded by `npucmdd` |
| 210-231 | ASIC version, plan, restore, snapshot, backup |
| 300-327, 400-427 | Plan lines, restore lines |
| 500-521, 550-553, 560-562 | Info, LAG, QoS |
| 600-606 | Ingress TCAM guard (`src/switchd/CHIP-PROTOCOL.md`) |

Retired numbers 125, 126, 130-132, 188, 201 must not be reassigned. Gaps are not valid
operations.

Field encoding: plain numbers 8 bytes with per-field range limits (signed values limited to
int32, sign-extended); enums u16 index; SHA-256 / IPv6 / DSCP map / MAC as 32 / 16 / 64 / 6
raw bytes; number lists 258 bytes (u16 count + 32 u64 slots); port lists 22 bytes (u16 count +
10 u16 slots); unused slots zero. LED (202) uses 5 bytes: target u8, op u8 (0-7), value u16,
extra u8. Paths and command words are local schema constants and never travel.

Client framing (`client.c`): consecutive single-line ASIC operations are packed up to 512
bytes into one `TYPED_MULTI` task. Agent-target operations travel one per task (`npucmdd`
allows 20 s per agent call). Multi-line operations, `asic line` (served from a local
snapshot) and `info batch` are sent alone after flushing the pending batch. `hello` and
`load` lines are gates: the batch ends and later lines wait for their reply.

## Threads, deadlines and errors

- `npucmdd`: one receive/transmit thread handles STP directly; one serial worker runs slow
  jobs (8 slots, results up to 512 KiB, unread results reclaimed after 60 s). Running jobs are
  never killed: vendor semaphores are shared.
- Client: 90 ms per frame, 25 s per task, 2 ms poll. A task is one submit frame plus at least
  one `RESULT` frame.
- Retransmission reuses the same sequence and request. A write with an unknown outcome is
  never repeated under a new sequence. Timeout does not prove the hardware did nothing; the
  next reconcile corrects state.
- An `AF_PACKET` socket bound to `mvmgmt0` holds a stale `ENETDOWN` after the link was down;
  the first send consumes it. `ENETDOWN` is therefore retried once with the same sequence; a
  second one means the link is down.
- STP and normal traffic use separate sequence locks, held only for allocation, persistence
  and first send.
- **STP priority on the NPU.** A cut enters the chip library as one batch
  (`xgsasic_stp_cut_batch`) and is not interleaved with plan writes. While a cut is pending,
  the worker starts no new register access, and ATU sequences yield at any register boundary
  and restart (they are idempotent). If a cut happens during a plan write, the write is
  refused and the NPU restores the prepare-time snapshot with the cut bits kept cleared
  ("apply failed and restored: STP cut interrupted the plan"). A cut after all plan writes
  were admitted is reported as success. `restore-backup` / `restore-apply` also keep cuts.
- x86 `chip_cb` treats a write as rolled back only if the snapshot equals the pre-write one,
  or the NPU reported "and restored" and the only difference is cleared bits in port
  registers 6/11. Anything else is handled as an unknown partial apply.

## Keys, sessions and replay

- Boot key record: 36 bytes, u32 session + 32-byte random secret, root 0600, symlinks
  refused. Request and reply HMAC keys are derived from it per direction.
- STP domain keys: HMAC-SHA256(normal direction key, `"ml2 stp v5"`). STP session = normal
  session + 1 (1 on wrap). The STP domain accepts only `HELLO`, `STP_CUT`, `STP_BATCH`.
  Authentication is checked before the high-water mark moves. Authentication is not encryption.
- **Bootstrap.** `npucmd bootstrap` sends only the fixed `ml2-peer` and `ml2-key [SESSION]`
  requests through the AGNIC channel (`/proc/npu/ctl`). The NPU generates the secret. It
  reuses the key only if `SESSION` matches and both sequence records are intact; otherwise it
  creates a new session, initialises both records, then publishes the key atomically. A new
  session makes the x86 write fresh sequence records and delete the old ones.
- Sequence records are created only by bootstrap. Clients and `npucmdd` refuse empty, short,
  wrong-session or bad-checksum records (`-ENOENT` makes npud bootstrap again).
- Files. x86: `/var/run/npucmd-key`, `/var/run/npucmd-peer`,
  `/var/run/npucmd-seq.<session>`, `/var/run/npucmd-seq.stp.<stp session>`.
  NPU: `/tmp/npucmd-key`, `/tmp/npucmd-peer`, `/tmp/npucmd-seq`, `/tmp/npucmd-seq.stp`.
- Per domain the high-water mark is persisted with `fsync` before execution. A 128-sequence
  window allows reordering and retransmission; an identical retransmission gets the cached
  reply; same sequence with different payload or out-of-window sequences are refused. After a
  restart the persisted mark is the floor.
- Delay: an attacker able to hold frames on the internal link could delay an authenticated
  request behind up to 127 newer ones. This is outside the threat model; timed-out writes are
  treated as unknown and reconciled.
- `npucmdd` checks the key every second; on change it stops taking requests, lets the worker
  finish and exits; the start script restarts it.

## Agent local socket

`/tmp/npu-ctl.sock` (0600 root), created by the agent inside USFP. One frame per connection:
`XGT3` + 512-byte schema request; reply `XGT3` + u32 length + up to 1023 bytes of text. The
agent validates schema and target again and accepts agent operations only. The 24-byte
`XGA2` readiness query is the only other format; anything else closes the connection.

The agent does not load arbitrary libraries; RSS, PRS, steering and SFP are built in.

## Build and use

```sh
make npucmd npucmdd     # host build
make test               # unit and wire tests
sh build-arm64.sh       # NPU: npucmdd-arm64 and umsd-tcam.so (aarch64, glibc 2.27 sysroot)
```

The OpenWrt package is `package/npucmd` (installs `/usr/lib/npu/npucmd`; npud and switchd
depend on it). On the NPU, `start-npucmdd.sh` waits for the boot records and supervises
`npucmdd`, which `dlopen`s `/opt/sophos/agent/agent.so` for the ASIC entries.

Debugging after bootstrap:

```sh
npucmd hello
npucmd version
npucmd poe-status
npucmd sensors 1
npucmd stp-cut 7 72
npucmd rss status
npucmd sfp-eeprom F1
```

`--peer MAC`, `--key FILE`, `--seq PREFIX` select records explicitly; `--seq` is a prefix to
which the client appends the session, and must be the shared prefix of its domain.

RSS/PRS transactions (`npucmd rss|prs status|restore|apply MASK`) share `/var/lock/rss.lock`
with npud. SFP EEPROM reads (`sfp_eeprom.c`, shared with npud) read four 128-byte pages that
must carry the same generation.

Licence: `npucmdd` is MIT; `npucmd` and `client.c` are GPL-2.0-only.
