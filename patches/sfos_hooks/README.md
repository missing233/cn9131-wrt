# sfos_hooks local fwmark fix

Fix for the vendor x86 kernel module `sfos_hooks.ko` (vendor firmware 22.0.2.546, kernel
6.6.116, 35456 bytes, SHA-256
`334f9cb2da31f1909aebbb6c1d382338e4d928bba8ecb5d481de36e98f97a8fd`).

The image ships the vendor module unmodified. The fix is applied at load time by
`patches/kernel/0013-sfos_hooks-load-time-fwmark-fix.patch`, a built-in module notifier:
while `sfos_hooks` is COMING it checks the vendor bytes of the three blocks below, writes them
with `text_poke_copy` and reads them back. An unknown module version is left alone with an
error in the kernel log; a readback mismatch refuses the load.

`mark_localout.py` applies the same blocks to a file and is the test reference;
`mark_localout.S` is their assembler source (`llvm-mc -triple=x86_64`).

## Defect

The LOCAL_OUT hook `post_conntrack_init_local_out` (priority -199: after raw and conntrack,
before mangle) calls `check_update_sfos_mark_localout`, which overwrites the low 16 bits of
`skb->mark` with `ct->mark` in the original direction and with the input device's gateway
mark (always 0 here) in the reply direction. Marks set by `SO_MARK`, `ping -m` or raw-table
`MARK` are therefore erased before mangle and rerouting; mwan3 probes and WireGuard fwmark
routing break.

## Fix semantics

- Low 16 bits of `skb->mark` non-zero and the packet not the result of an xfrm transform
  (`IPCB`/`IP6CB` flags): keep the mark.
- Otherwise: write the vendor value as before.

The gateway probe branch, new/expected connection initialisation, the SD-WAN callback and
every write to `ct->mark` are unchanged.

## Sites

`.text` offsets (file offset = +0x70):

| Range | Size | Change |
|---|---|---|
| `0x17a4`-`0x17d8` | 53 B | Decision and write-back for both directions |
| `0x17de`-`0x17f3` | 22 B | Reply direction: load the input mark, jump to the decision; the original return sequence from `0x17f4` becomes dead code |
| `0x187f`-`0x1892` | 20 B | Probe test moved after the xfrm test; `ct` write-back from `0x1893` unchanged |

Section, symbol, relocation and ORC tables are unchanged; new code runs only inside ranges
where the ORC table describes a full stack frame.

## Usage

```sh
python3 mark_localout.py IN OUT      # IN must be the vendor module; a patched file is passed through
```

The vendor module is not
distributed.

Licence: GPL-2.0-only.
