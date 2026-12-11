# mv_pcinet_drv.ko (x86) / mv_pcinet_trgt.ko (NPU)

The vendor's `pcinet` driver: the `mvmgmt0` management link between the x86 host and the NPU
Linux. Both ends are built from the same `pcinet.c`. Rebuilt from the vendor's published GPL
source with additional patches.

## Base and build

- Source: the `pcie_ep_armada` tree that `../oss-expand.sh` unpacks and patches (vendor SFOS
  22.0.0 OSS archive, vendor patch series, then `../mv_giu_drv/*.patch` and `0101`/`0102` here).
- x86: `bash scripts/build/kbuild.sh oss`; `Kbuild` here is appended to `../mv_giu_drv/Kbuild` in
  the same make. `host/0103` is applied only by the x86 build, after `oss-expand.sh`.
- NPU: `scripts/build/kbuild-npu.sh prepare` (once) and `kbuild-npu.sh oss`, against the NPU's
  4.14 kernel source with `npu-4.14.207.config` (the NPU image's IKCONFIG). Built with clang and
  ld.lld; the script checks vermagic, `struct module` size 0x300, the unresolved-symbol set and the
  absence of FP/SIMD registers. The NPU module is byte-identical when rebuilt from a fresh tree.
- The image build replaces the vendor binaries on both root filesystems; they are not shipped.

## Equivalence with the vendor binaries

Without 0101: x86 srcversion, `depends=mv_armada_drv`, vermagic and `this_module` 0x4c0 equal the
vendor module; NPU srcversion and the 50 unresolved symbols equal the vendor module, `this_module`
0x300. With 0101 the unresolved symbols change only by the hrtimer and parameter functions it uses
(all exported by the respective kernel).

## Patches

| Patch | Change |
|---|---|
| 0101 | RX poll on a 1 ms hrtimer instead of a jiffies timer (12 ms effective at HZ=250). `mvmgmt0` has no RX doorbell, so both ends poll; this cuts control-message latency, which dominates STP cut-over time. Timer and NAPI hand a single token back and forth so only one context ever owns the timer; stop disables NAPI before cancelling the timer, and an RX-on flag prevents a second `napi_disable` (which would spin forever under RTNL). Module parameter `poll_us` (default 1000, minimum 100) can be raised at runtime, because `pcinet` cannot be reloaded on a running system. |
| 0102 | `<dev>: started/stopped` lines only in a `-DXGS_VERBOSE` build (both ends). |
| host/0103 | `mvmgmt0` registration and init lines only in a `-DXGS_VERBOSE` build (x86 only; the NPU module is unchanged). |

Constraints:

- Old and new ends interoperate (the shared-memory protocol is unchanged), but the x86 module
  cannot be reloaded alone: its init waits for a handshake pattern the NPU writes only when its
  module loads. Both ends are replaced by an image update; any x86 reboot resets the NPU.
- On the NPU, unload only after `mvmgmt0` is down: the vendor remove path frees the rings before
  unregistering the netdev.

Licence: vendor source GPL-2.0; patches GPL-2.0-only.
