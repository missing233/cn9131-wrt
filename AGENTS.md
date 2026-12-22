# Repository guidelines

Instructions for coding agents and contributors. `CONTRIBUTING.md` applies as
well.

## Overview

OpenWrt 24.10.8 for Sophos XGS 136 and XGS 138: x86-64 host, Marvell CN9131 NPU,
88E6193X switch. This is not a complete OpenWrt tree. The image is assembled with
the official ImageBuilder, a vendor-based 6.6.116 kernel and the packages of this
repository.

Read before making changes:

- `docs/architecture.md`: components, daemons, boot process
- `docs/port-model.md`: ports, ownership of bridges and VLANs
- `docs/acceleration.md`: offload path
- `README.md` of the component to be modified

| Path | Content | Runs on |
|---|---|---|
| `src/npud`, `src/switchd` | Control plane daemons | x86 |
| `src/platform` | Board tables, rpcd backend, LuCI views | x86 |
| `src/switch` | Switch library, management link | x86 and NPU |
| `src/offload`, `src/usfp-patches` | `agent.so` and in-memory fixes for `usfp` | NPU |
| `kmod/` | Kernel modules | x86; `usfp_fix` and `mv_pcinet_trgt` on the NPU |
| `patches/kernel` | Kernel patch series | x86 |
| `package/patched` | Patches for upstream OpenWrt packages | x86 |
| `scripts/build` | Kernel, module and image build | build host |

## Architecture rules

- OpenWrt configuration is authoritative. The daemons derive hardware state from
  UCI, netlink and ubus, and never write `network`, `firewall` or `dhcp`.
- npud and switchd are control plane only. They use libuci, libubus and netlink
  and do not run `uci`, `ubus`, `tc` or `ebtables`. WebUI logic belongs in rpcd
  and LuCI.
- Runtime control of the NPU uses the typed management link (`src/switch/ml2`).
  Do not use SSH or add a generic command interface. Operation numbers in
  `typed.def` are never reused.
- Traffic which cannot be offloaded correctly must be forwarded by the host. Do
  not trade correct firewall, NAT or IPsec behaviour for offload.
- Fix the cause in the responsible component. Do not change sysctl defaults,
  filter the output of standard tools or require user configuration as a
  workaround.
- Do not keep two implementations of the same function and do not add checks
  without a specific failure they prevent.
- Model-specific data belongs in the board tables
  (`src/platform/files/usr/share/platform/boards/`). Do not test for model names
  in code.

## Compatibility constraints

- Vendor kernel modules are binary only. Kernel patches must not change the size
  or the member offsets of existing structures.
- `agent.so` and `src/usfp-patches` use fixed addresses of `usfp` from NPU
  firmware 22.0.2.546. They cannot be used with another version.
- `npu.ko`, `usfp_firewall.ko`, the kernel, `agent.so` and `usfp_fix.ko` depend on
  each other. Deploy them from the same build.
- `npucmd`, npud, switchd and `npucmdd` must use the same protocol version.
- Vendor files are not modified on disk; fixes are applied when they are loaded.
- At runtime, compare component versions, not file hashes.

## Working on hardware

- Do not reload `npu.ko` or the `mv_*` modules on a running system. Replace the
  file and reboot.
- Do not access the NPU I2C buses with `i2cdump`, `i2cget` or similar tools. This
  can stall USFP and reboot the device.
- Run only lightweight commands on the NPU. Core 0 is shared with the USFP
  control thread.
- Rebooting the host resets the NPU. All ports lose their link.
- The NPU is flashed by `sysupgrade` and on the first boot of a new installation
  only. Do not add flashing to the regular boot process.
- Keep access to the serial console (38400 baud) when testing a new kernel, NPU
  firmware or network configuration.
- Ask the user before flashing, rebooting or changing the network configuration
  of a device.

## Build

See `docs/building.md`. The repository contains no automated tests.

- Build the modified component and check the change on hardware. State what has
  not been tested.
- After editing a board table, regenerate the JSON files with
  `src/switchd/tools/board2json.lua`.
- After editing strings in LuCI views, run `sh src/platform/po/build-i18n.sh`.

## Code style

- Linux kernel style for kernel code, existing style of the file for other code,
  POSIX `sh` for scripts unless specified otherwise.
- Comments in English, short and technical. Describe hardware behaviour,
  constraints and locking. Do not restate the code, describe the change history or
  use the first person.
- Documentation follows the style of the OpenWrt documentation: neutral,
  impersonal, no marketing language.
- UI strings use `_()` and the terms already present in the translations.

## Commits

- Format `component: imperative subject`, at most 72 characters. The body
  describes the problem and the solution.
- One logical change per commit. Stage individual files; do not use
  `git add -A` or `git commit -a`.
- Do not add tool or AI attribution such as `Co-Authored-By` or
  `Generated with`.
- Never commit vendor binaries, keys, private addresses, MAC addresses, serial
  numbers or credentials.
- When a patch set in `package/patched/` changes, increase `+xgsN` and update
  `scripts/build/pkg/components.lst`.
