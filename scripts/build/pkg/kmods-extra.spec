# kmod packages that OpenWrt 24.10.8 does not have (kmods-spec.py appends this file to kmods.spec).
# kmod-nft-fullcone: name, Depends and module as ImmortalWrt 24.10 (package/network/utils/fullconenat-nft); autoload as
# there (AutoProbe), so firewall4's nft -c probe finds the expression.

Package: kmod-nft-fullcone
Version: %K.2023.05.17~07d93b62-r2
Depends: kmod-nft-nat
License: GPL-2.0-only
Section: kernel
Description: nftables fullcone expression support
Modules: nft_fullcone
File: /etc/modules.d/nft-fullcone
 nft_fullcone

# kmod-nft-portset: portset expression (kmod/nft_portset), MAP-E port sets in firewall4; autoload for the same probe.

Package: kmod-nft-portset
Version: %K.1.0-r3
Depends: kmod-nft-nat
License: GPL-2.0
Section: kernel
Description: nftables portset expression (source NAT to the first free port of a port set)
Modules: nft_portset
File: /etc/modules.d/nft-portset
 nft_portset

# kmod-acpi-button: ACPI button driver (button.ko of the module tree). OpenWrt builds it into x86 kernels, so no official
# package exists; autoload so the power button input devices appear for acpid.

Package: kmod-acpi-button
Version: %K-r1
License: GPL-2.0-only
Section: kernel
Description: ACPI button driver (power button events for acpid)
Base: button
File: /etc/modules.d/acpi-button
 button

# kmod-nf-ipvs, kmod-fs-btrfs: empty placeholders, preinstalled, so that packages listing them only as a dependency
# install and upgrade from the official feeds (dockerd uses IPVS only for swarm services; containerd's btrfs-progs only
# serves the btrfs snapshotter). Neither can be built for this kernel: IP_VS changes struct net and sk_buff, BTRFS
# selects built-in block code. The packages carry no module.

Package: kmod-nf-ipvs
Version: %K-r1
License: GPL-2.0-only
Section: kernel
Description: Placeholder without a module: IP Virtual Server is not available on this kernel (swarm services, ipvsadm and keepalived LVS do not work)

Package: kmod-fs-btrfs
Version: %K-r1
License: GPL-2.0-only
Section: kernel
Description: Placeholder without a module: btrfs is not available on this kernel (btrfs volumes cannot be mounted)

# kmod-nft-offload, kmod-nf-flow: empty placeholders, so that firewall4 (which depends on kmod-nft-offload) installs.
# A software flowtable takes connections at ingress before the NPU offload sees them, and NF_FLOW_TABLE changes struct
# net and netns_ct. The packages carry no module.

Package: kmod-nf-flow
Version: %K-r1
License: GPL-2.0-only
Section: kernel
Description: Placeholder without a module: software flow tables are not available on this kernel (connections are offloaded to the NPU)

Package: kmod-nft-offload
Version: %K-r1
License: GPL-2.0-only
Section: kernel
Description: Placeholder without a module: nftables flow offload is not available on this kernel (connections are offloaded to the NPU)
