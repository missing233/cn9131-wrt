# Contributing

## General

- Changes other than small fixes should be discussed in an issue first.
- Vendor files (binaries, NPU root archives, keys, firmware) must not be
  committed. The build reads them from a local bundle, see
  [docs/vendor-files.md](docs/vendor-files.md).
- Code and logs must not contain private addresses, MAC addresses, serial
  numbers or credentials. Use the documentation ranges (192.0.2.0/24,
  2001:db8::/32, 00:00:5e:00:53:xx) or synthetic values.

## Coding guidelines

- Fix a problem in the component that causes it (daemon, driver or NPU agent).
  Do not require additional user configuration.
- Use the standard kernel and OpenWrt interfaces (switchdev, netifd, UCI, ubus).
- The daemons implement the control plane only and read configuration through
  libuci. LuCI-specific logic belongs in rpcd and LuCI.
- Each safety check must address a specific failure. Remove an implementation
  when it is replaced.
- Comments and log messages are written in English and describe the current
  behaviour. Change history belongs in the commit message.
- Kernel code follows the Linux kernel coding style. C user space code follows
  the style of the existing file. Shell scripts are POSIX `sh` unless they
  specify `bash`.

## Patched upstream packages

Each directory in `package/patched/` contains the patches and a
`Makefile-xgs.diff` which sets the `+xgsN` release suffix. When the patch set
changes, increase N and update the version in
`scripts/build/pkg/components.lst`.

## Testing

State the configurations tested on hardware in the pull request.

## Submitting changes

- One logical change per commit.
- The subject line is written in the imperative, is limited to 72 characters and
  starts with the component: `npud: ...`, `switchd: ...`, `kmod/npu: ...`,
  `package/netifd: ...`, `build: ...`, `docs: ...`.
- The commit message describes the problem and the solution.
- Commits must contain a `Signed-off-by` line (`git commit -s`) certifying the
  [Developer Certificate of Origin](https://developercertificate.org/).
- Pull requests are squash-merged after review.
