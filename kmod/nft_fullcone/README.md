# nft_fullcone.ko (kmod-nft-fullcone)

nftables full-cone NAT expression `fullcone`, used by firewall4 for IPv4 zones with full-cone
NAT enabled (`package/patched/firewall4/900-fullcone.patch`).

## Base

- Upstream: https://github.com/fullcone-nat-nftables/nft-fullcone, commit
  `07d93b626ce5ea885cd16f9ab07fac3213c355d9` (the same source ImmortalWrt's `fullconenat-nft`
  package uses).
- Archive: `codeload.github.com/fullcone-nat-nftables/nft-fullcone/tar.gz/<commit>`, saved as
  `nft-fullcone-07d93b6.tar.gz`; sha256 in `SOURCES.sha256`. It unpacks to the same files as the
  git tree of that commit.
- The source is not kept in this repository; the build fetches nothing and expects the archive at
  `$FULLCONE_TGZ` (default `$KB/dl/nft-fullcone-07d93b6.tar.gz`).

## Patches

Applied with `patch -p1 -F0`. Only the IPv4 path changes; the IPv6 expression is registered in
upstream (NAT66 is not used).

| Patch | Change |
|---|---|
| 0001 | ImmortalWrt's build fix for 6.6: `nft_expr_ops.validate` takes two arguments since 6.6.113, as in the vendor 6.6.116 tree. |
| 0002 | A connection whose original source is 0.0.0.0 is accepted without translation, as `nf_nat_masquerade_ipv4` does. |
| 0003 | UDP from a local address gets no full-cone mapping (handled as masquerade). Otherwise any host could reach the router's own sockets through the inbound rule, which firewall4 accepts as `ct status dnat`. |
| 0004 | Subscribe to conntrack destroy events through the notifier chain of `patches/kernel/0014`. |
| 0005 | Register the masquerade notifiers in module init/exit, so mappings are flushed when the WAN address or device goes away even if `nft_masq` is not loaded. |

To rebase: unpack the archive, `git init`, apply and commit each patch, regenerate with
`git diff`; the description stays at the top of each patch.

## Build

`bash scripts/build/kbuild.sh fullcone` (also called at the end of `build`). Upstream `src/Makefile`
serves as Kbuild (`nf_nat_fullcone.o` + `nft_ext_fullcone.o`, `-Werror`). The build checks zero
warnings, no undefined symbols, vermagic, `struct module` size and that no build path is embedded.
Packaged as `kmod-nft-fullcone` (`scripts/build/pkg/kmods-extra.spec`, depends `kmod-nft-nat`,
autoload). Loading the module changes no traffic.

## Limitations (as upstream)

- The mapping table and the conntrack event subscription are module-global: only the network
  namespace of the first rule is served; mappings are keyed by internal address:port, not by zone.
- Only UDP gets full-cone mappings; other protocols behave as masquerade. Without a mapping the
  inbound rule returns `NFT_CONTINUE`.
- The `fullcone` syntax comes from `package/patched/nftables/` and `package/patched/libnftnl/`.

Licence: upstream source GPL-2.0; patches GPL-2.0-only.
