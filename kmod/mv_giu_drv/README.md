# mv_giu_drv.ko

The vendor's AGNIC host driver: the GIU NIC between the x86 host and the NPU (`mv-pcimux0`, the
carrier of all front-port traffic) and the custom-message channel `npu.ko` npuctl uses. Rebuilt
from the vendor's published GPL source with additional patches.

## Base and build

- Source: `npu/sources/pcie_ep_armada.tar.bz2` and `pport.tar.bz2` from the vendor's SFOS 22.0.0
  OSS release, with the vendor's patch series (`sdk-ext-sophos/patches/custom/common/
  {pport,pcie_ep_armada}/`).
- `../oss-expand.sh` unpacks the archives, applies the vendor series, then `mv_giu_drv/*.patch`
  and `mv_pcinet/*.patch` to the same `pcie_ep_armada` tree.
- `bash scripts/build/kbuild.sh oss` builds `mv_giu_drv` with this directory's `Kbuild` (and
  `mv_pcinet_drv` in the same make). `mv_armada_drv` stays the vendor's. The image build replaces
  the vendor binary; the vendor binary is not distributed.

## Equivalence with the vendor binary

Without the patches in this directory: identical string table (except source paths), identical
`.data`/`.rodata`/`__param`/`.bss`/`this_module` sizes, function set, imported symbols and modinfo
(`depends=mv_pport,mv_armada_drv`, vermagic). `.text` differs by inlining only. `netdev_priv` is at
0x940 in both.

## Patches

| Patch | Change |
|---|---|
| 0100 | TX completion only reclaims inside the range the host submitted. After an NPU reset the ring indices in the NPU's BAR read all-ones or zero; walking them frees skbs already freed (panic in `__slab_free`). Adds `agnic_peer_reset()`, which stops ring processing once a reset is detected. Replaces the vendor's NULL and PageSlab checks. |
| 0101 | `agnic_register_custom`/`agnic_send_custom_msg` become `EXPORT_SYMBOL_GPL`, so `npu.ko` can take them with `symbol_get` after `mv_giu_drv` loads (6.6 resolves only GPL exports that way). |
| 0102 | Reset detection by the index itself: an index outside the ring can only come from an NPU reset; an index inside the ring with `HOST_MGMT_READY` cleared means new NPU firmware. Logs `npu reset detected (ring index N, cfg status 0x...)` once; npud matches this line. |
| 0103 | After a reported reset, the "not reclaiming" message is not repeated on every TX completion. |
| 0104 | The three RX allocation-failure warnings are rate-limited. Under memory pressure they come at thousands per second on the 38400-baud console and stall a CPU with interrupts off. |
| 0105 | Probe lines naming the GIU mux are printed only in a `-DXGS_VERBOSE` build. |
| 0106 | After a detected NPU reset with uptime over 300 s, queue an emergency sync and an orderly reboot, with a forced restart 30 s later. AGNIC has no re-handshake: the NPU data path does not recover without a full restart. Uses `emergency_sync` from `patches/kernel/0025`. |

Constraint: `npu.ko` requires 0101; `mv_giu_drv` can only be replaced with a reboot, as `npu.ko`
and the management link sit on it.

Licence: vendor source GPL-2.0; patches GPL-2.0-only.
