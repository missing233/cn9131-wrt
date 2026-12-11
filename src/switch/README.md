# switch

NPU-side switch ASIC library, SFP cage service, the x86 <-> NPU management link, and a few
supporting tools. The x86 control plane that uses them is `src/switchd` (switch) and
`src/npud` (SFP, agent operations).

## Hardware and ownership model

- On the XGS 136, front ports 1-8 and F1/F2 are on the 88E6193X-class switch and the
  remaining front ports are NPU wire ports; the XGS 138 brings out fewer switch ports. Board tables (`src/platform/files/usr/share/platform/boards/`) map names to
  chip and NPU port numbers; code never assumes them.
- The vendor UMSD sources exclude the Route feature on 88E6193X, so the switch does Layer 2
  only. Routing, NAT, PPPoE and tunnels stay in Linux, optionally accelerated by the NPU agent
  (`src/offload`).
- OpenWrt configuration is authoritative: `/etc/config/network` via netifd for bridges,
  VLANs, addresses and routes; the firewall service for filtering and NAT; the standard
  DHCP/DNS/RA services. The switch code only programs the ASIC entries it owns and adapts to
  netifd's lifecycle. It does not keep a separate Layer 3 configuration, and it does not
  rewrite UCI or kernel objects on a timer.
- If the hardware cannot be kept consistent, the switch code withdraws its own state and
  leaves the software path working.

## Contents

| Path | Role |
|---|---|
| `src/asic.c`, `lag.c`, `qos.c`, `smi.c` | 88E6193X register, VTU/ATU, trunk and QoS access over the vendor `libsbsp` MDIO interface (`/dev/mvmdio-uio`). Each table transaction holds the vendor SDK semaphore for that table; the kernel `mdio_lock` serialises single frames |
| `src/asic_cmd.c`, `asic_tools.c`, `asic_hw.c`, `asic_hw2.c`, `asic_stp.c`, `asic_tcam.c`, `asic_sha256.c` | Chip command set (`xgsasic_cmd`): staged plans with SHA-256, apply/repair/verify, snapshot/restore, info/LAG/QoS tools, STP cut, ingress TCAM guard. Protocol: `src/switchd/CHIP-PROTOCOL.md` |
| `src/asic_led.c` | Port LEDs (switch port register 0x16 and the copper PHY LED registers only) |
| `src/sfp.c`, `sfp_core.h`, `sfp_dl.h` | SFP cage service: polls cages every 200 ms, reads EEPROM and DDM, optional TX_DISABLE hold for PON ONU modules, SERDES mode / in-band AN adaptation on cages behind the switch. Writes only C_MODE and SERDES BMCR of cage ports and, on explicit request, A0 bytes 0-95 and the A2 password entry |
| `src/umsd_tcam_shim.c` | `umsd-tcam.so`, `LD_PRELOAD`ed into the vendor `UMSD_NPU`: lends the switch TCAM to the chip library and replays the vendor entries afterwards |
| `src/runlimit.c` | Bounded local subprocess runner (see below) |
| `src/libxt_OUTDEV.c`, `src/iptables-1.8.3-six-hooks.patch`, `src/tappre-repair.c`, `build-xtables-linux.sh` | iptables extension and libiptc fix for the vendor 4.14 kernel ABI; not part of the OpenWrt image (see below) |
| `ml2/` | Management link: `npucmd` (x86 client), `npucmdd` (NPU daemon), `client.c`, `typed.def`. Protocol: `ml2/PROTOCOL.md` |

The chip library and the SFP service are linked into `agent.so` by `src/offload/build.sh`.
`npucmdd` `dlopen`s `agent.so` for the ASIC entries; USFP loads the same file through
`LD_PRELOAD` for the SFP service. The library does no driver init, switch reset or VTU flush.

### Constraints

- All waits are bounded; the code runs in `npucmdd`'s worker and STP threads and, for SFP,
  inside USFP.
- `UMSD_NPU` holds the bus semaphore for a whole command, and the vendor NetAgent gives up on
  it after 2 s and then over-posts it, which breaks bus exclusion. Anything that piggybacks on
  UMSD commands (the TCAM replay) must stay well below that.
- Vendor libraries used by `sfp.c` (`librt`, `libgpiod`, `libsbsp`) are opened on first
  hardware access, because `agent.so` is preloaded into USFP and must not add `DT_NEEDED`
  entries.
- Chip ports not listed in the board table are sent in every plan as disabled.

### runlimit

`runlimit` executes a command from a literal argv (no shell), with a `CLOCK_MONOTONIC`
deadline, merged and size-limited output, stdin from `/dev/null`, and no inherited lock, log
or management descriptors. It acts as subreaper and kills only its own descendants.

| Exit | Meaning |
|---|---|
| 0 / other | Command status |
| 124 | Deadline exceeded |
| 125 | Runner error, output limit, leftover descendant or forced stop |
| 127 | Program could not be executed |
| 128+N | Terminated by signal N |

These codes can collide with the program's own; callers treat every non-zero as failure. It
is meant for trusted controller commands, not as a sandbox.

Build: `gcc -std=c11 -O2 -Wall -Wextra -Werror -static -s src/runlimit.c -o runlimit`.
Installed as `/usr/libexec/runlimit`.

### OUTDEV / six-hook iptables (vendor 4.14 kernel only)

The vendor 4.14 kernel defines a sixth netfilter hook (`NF_INET_TAPPRE`) but its libiptc
knows five, so rewriting `mangle` aliased the sixth hook to entry 0. The patch adds the sixth
hook to both IPv4 and IPv6 APIs; `libxt_OUTDEV` exposes the vendor `OUTDEV` target (automatic
bridge/FDB classification, zero-filled payload, revision 0, PREROUTING only);
`tappre-repair` fixes an existing table once (inspection by default, `--repair` requires an
exclusive backup path). Build: `./build-xtables-linux.sh iptables-1.8.3.tar.bz2` from the
official, unmodified archive. The OpenWrt image does not use these.

## Build

```sh
sh ../offload/build.sh              # agent.so, including the chip library and SFP service
sh ml2/build-arm64.sh               # npucmdd and umsd-tcam.so for the NPU
make -C ml2 npucmd                  # x86 client of the management link (Linux)
```

Licence: NPU-side code (`agent.so` parts, `npucmdd`, `umsd-tcam.so`) is MIT; x86 userspace
(`npucmd`, `runlimit`) is GPL-2.0-only; the iptables patch, `libxt_OUTDEV.c` and
`tappre-repair.c` follow iptables (GPL-2.0-or-later, as their SPDX headers state).
