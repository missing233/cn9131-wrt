# usfp-patches

In-place code fixes for the vendor NPU fast path: the Armada `usfp` executable of NPU
firmware 22.0.2.546 (1949296 bytes, SHA-256
`bbe194cc184736275f7249a860aceee2c7b6e02c4485fa905ca6486d1efcd8f9`) and, for one fix, its
kernel module `usfp_rh.ko`.

The image ships both vendor files unmodified. The fixes are applied at load time:

- **usfp:** `agent.so` (`src/offload/src/agent_init.c`, table `usfp_patches[]`) writes every
  block into the process image before USFP's `main` runs and reads it back. If a write fails
  the agent does not start (`xgsproto_init_state` 6).
- **usfp_rh.ko:** the kernel module `kmod/usfp_fix` is loaded by the USFP start script before
  `usfp_rh`; while `usfp_rh` is COMING it checks the vendor instructions, writes the fix and
  reads it back. Result in `/sys/module/usfp_fix/parameters/fix_state` (1 applied, -1 unknown
  build left alone, -2 write failed).

The scripts here are the reference for those tables: each `<name>.py IN OUT` applies one stage
to a file, checking the input hash (vendor original or the previous stage's output), the
original bytes at every site, and the output hash. `<name>.S` is the assemblable source of
the new code blocks (`llvm-mc -triple=aarch64`). The tests verify that `usfp_patches[]` applied
to the vendor file equals the output of the last stage.

File length, ELF headers and existing function addresses never change. New code blocks live
past `.eh_frame` in the last page of the first LOAD segment (zero in the file, mapped by the
loader); the agent's write window extends to `0x588000`. Sites do not overlap. Addresses below
are virtual (file offset + `0x400000`).

## Stages

Applied in this order.

| # | Script | Sites | Fix |
|---|---|---|---|
| 1 | `ipv6_dscp.py` | `0x473628` (20 B), `0x4767d0` (24 B) | IPv6 DSCP rewrite used the wrong byte order (`proc_from_ips`, `worker_ordered`) |
| 2 | `rc1_retrans.py` | `0x47cb54`, `0x47cb5c`; `usfp_rh.ko` two sites | Duplicate ACKs no longer hand a connection back to the x86: the retransmission counter saturates at 255. The x86 reads the counter for the conntrack retransmission timeout |
| 3 | `tcp_window_ignore.py` | `0x47cbcc`-`0x47cc23` (88 B) | TCP segments below the window are forwarded without state update, as Linux `tcp_in_window` returns IGNORE, instead of being punted. Upper-bound ACK failures still take the vendor failure path |
| 4 | `ttl_set.py` | `0x4766c4`, `0x4767bc`, `0x479398`; block `0x587d40` (284 B) | Offloads iptables TTL / ip6tables HL actions. The action word written by the x86 into an unused field of the microflow operation (set, add, subtract, before or after the forwarding decrement) replaces the plain decrement; results of 1 or less before forwarding go to the x86. Also carries the IPv4-in-IPv6 outer hop limit to the agent in free `ol_flags` bits (the mbuf hash cannot be used: the send stage overwrites it) |
| 5 | `esp_key.py` | `0x477a58`; block `0x587f00` (112 B); table in free `.bss` tail at `0x724900` | Inbound SA lookup key may use another port than the receiving one (bond slaves, bridge ports), per port or per (port, VID). The agent publishes the table with single-byte / single-word atomic stores so every lookup sees old or new entries, never a torn one. An empty table gives the vendor key |
| 6 | `mac_restore.py` | `0x4d0ce8` | No MAC list replay after `rte_eth_dev_start`. Each replay added the multicast list again to the MUSDK counter (limit 21, no dedup), so after a few speed changes new multicast addresses failed with `-ENOSPC` |
| 7 | `svc_in_worker.py` | `0x4bd0e0`, `0x406164`, `0x407110`, `0x49f858`, `0x41a2b4`, `0x415a30`, `0x4165cc`, `0x4166b0`, `0x49fde4`; block `0x587e84` (124 B) | Three forwarding workers instead of two plus a service lcore: the last worker runs the service function at its loop top as lcore 0; PP2 RSS table spread 11:11:10 over three queues; larger WIRE pool; worker count limit and private block sized for a third worker; a worker without a crypto lane skips the lane dequeue |
| 8 | `mflow_sa.py` | `0x4762d4`; block `0x587fc0` (44 B) | Microflow key of a decrypted frame includes its SA handle and revision, so a clear-text frame with the same 5-tuple cannot hit the tunnel's microflow and bypass the host xfrm policy. With no SA the key is the vendor key |
| 9 | `misc_pool.py` | `0x415a78` | MISC pool (control messages to the host) sized vendor count + 8192. The host out-queues can park up to 4 x 2047 buffers; with a smaller pool the workers spun in allocation retries and x86 -> NPU traffic stalled. Costs about 84 MB of hugepages |
| 10 | `natt_port.py` | `0x477a20`; block `0x587e60` (28 B) | Inbound NAT-T on UDP ports other than 4500, enabled by a configuration bit the x86 maintains. Lookup conditions stay the vendor's; the SA's NAT port is deliberately not compared, because the NPU sees the destination port before the host's conntrack restores it |
| 11 | `fin_done_reclaim.py` | `0x47c78c` | The ACK completing a TCP close hands the connection back to the host on the vendor hand-back path, so conntrack reaches TIME_WAIT at once and a nearly full port-set SNAT can reuse the port |

The second `usfp_rh.ko` fix in `kmod/usfp_fix` (inbound SA replay window handover to the x86
without the vendor's 2 s refusal) has no counterpart here.

## Constraints

- Blocks use only registers dead at their site and do not touch the stack unless stated in
  the `.S` source.
- Every stage refuses any input other than its exact predecessor; there is no partial or
  repeated application.
- Adding a stage: new site outside all registered ranges, a `<name>.py` taking the previous
  stage's output, and the same bytes in `agent_init.c`.

Licence: MIT.
