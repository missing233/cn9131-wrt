# luci-app-passthrough

IPv4 and PPPoE passthrough service with a LuCI interface (*Network → Passthrough*).

| Section type | Handled by | Description |
|---|---|---|
| `ipv4` | `/etc/init.d/passthrough` | Assigns the IPv4 address or address block of an IPv4-over-IPv6 tunnel or PPPoE session to a device on a downstream port |
| `pppoe` | npud and the NPU agent | Allows devices on downstream ports to establish their own PPPoE sessions |

The package replaces luci-app-ip4passthrough 2.5.4. Configuration of the old
package is not migrated.

```
                 IPv4-over-IPv6 tunnel                    downstream port
 Internet ── BR/AFTR ══════════════════ router ──────────────────────── downstream device
                                                                       (tunnel IPv4 address)
```

## IPv4 passthrough

### Supported protocols

The mode is derived from the protocol of the tunnel interface.

| Protocol | Mode | Address assigned to the downstream device | Forwarding |
|---|---|---|---|
| `ipip6`, `ipip6h` (fleth) | `dedicated` | Public address or address block | Stateless in the NPU; otherwise tracked by the kernel, without NAT |
| `map` | `shared` | Shared public address | Tracked. Outbound source ports are translated into the MAP-E port set; inbound connections to a port of the set are forwarded unchanged |
| `dslite` | `dslite` | B4 address `192.0.0.2` | Stateless in the NPU; otherwise tracked. NAT is performed by the AFTR |
| `fleth` | `shared` or `dslite` | As above. DS-Lite if the tunnel address is in `192.0.0.0/29` | As above |
| `ipip6hp` (fleth) | not supported | - | Passthrough is provided by fleth |
| `pppoe` | `dedicated` | Address assigned by IPCP, or a block routed to it | As `ipip6` |

Other protocols require `option mode` (`dedicated`, `shared` or `dslite`). The
mode must match the tunnel address: addresses in `192.0.0.0/29` require
`dslite`, all other addresses require `dedicated` or `shared`.

An assigned address is not used by the router itself. With a single dedicated
address or MAP-E, the router has no IPv4 connectivity through the tunnel and
requires another uplink. Exceptions:

- DS-Lite: the router uses `own_ip` (default `192.0.0.3`) inside the tunnel.
- Address block with `gateway 'own'`: the router uses the gateway address.

### PPPoE sessions

The session may run on a port, a VLAN, a bond or a VLAN on a bond. The address is
removed from the `pppoe-*` device, and traffic from the downstream port with
this source address is routed into the session.

The service sets `defaultroute 0` and `peerdns 0` on the interface in
`/etc/config/network` and reloads netifd, because the default route of the
session would replace an existing default route with the same metric. Both
options are kept when the passthrough section is removed.

After a reconnect the service assigns the new address, removes the old lease, and
dnsmasq answers a renewal of the old address with a NAK. The default lease time
of PPPoE sections is 2 minutes, so the downstream device obtains the new address
within about one minute. While the session is down, traffic from the address
is rejected by an unreachable route and is not sent to another uplink.

### Addresses

`address` applies to `dedicated` mode only.

| Value | Description |
|---|---|
| not set | Address of the tunnel interface |
| Address block, e.g. `203.0.113.8/29` | Block routed to the tunnel by the provider |
| Single address | Used instead of the tunnel address |

### Gateway

| `gateway` | Downstream configuration | Reserved addresses |
|---|---|---|
| `private` (default) | Each address as a /32. The gateway is the private address `gateway_ip` (default `192.0.0.1`), outside of the subnet | none |
| `own` (/30 or larger) | Regular subnet with its netmask. The gateway is the tunnel address if it is located inside the block, otherwise the first address | 3 (network, broadcast, gateway) |
| `neighbour31`, `neighbour30` (single address) | Address with a /31 or /30 netmask. The gateway is the adjacent public address, for which the router answers ARP requests | none |

Use `own`, `neighbour31` or `neighbour30` for devices which do not support a
gateway outside of the subnet. DS-Lite always uses `192.0.0.2/29` with the
gateway `192.0.0.1`.

### DHCP

With `dhcp '1'` a separate dnsmasq instance leases the addresses, one per client.
With `gateway 'own'` the lowest free address is assigned first. Additional
addresses of the block may be configured statically on the downstream device.

With `dhcp '0'` the downstream device is configured manually; the status shows
the required settings. With `gateway 'private'` the router answers ARP requests
for all addresses not in use on the port, so any gateway outside of the
assigned addresses is accepted.

| Option | Description |
|---|---|
| `dns` | DNS servers announced to the client. Default: the router, which relays queries to its resolvers |
| `leasetime` | Lease time. Default: value of the port's interface in `/etc/config/dhcp`, otherwise 12 hours; 2 minutes for PPPoE |

Limitations:

- With `gateway 'private'` DHCP supports blocks of up to 1024 addresses (/22).
  Use `dhcp '0'` or `gateway 'own'` for larger blocks.
- dnsmasq does not lease addresses ending in `.0` or `.255` if the first octet is
  192-223. For example, 127 of the 128 addresses of `198.51.100.128/25` are
  leased. The status shows the number of available addresses; the remaining
  addresses require static configuration.
- Leases are stored in `/var/run`. They are kept when the service is restarted
  and lost on reboot. For blocks, dnsmasq pings an address before offering it,
  which delays a new lease by up to 3 seconds.
- With a single address the lease is removed on a link change of the port. If the
  downstream device is replaced without a link change, run
  `/etc/init.d/passthrough restart`.

### Routing and firewall

For each enabled `ipv4` section the service performs the following steps:

1. Removes the address from the tunnel device, if applicable.
2. Adds routes to the downstream port, and a routing table and rule for traffic
   from the port into the tunnel. Table number and rule priority start at 4600
   and are incremented per section.
3. Adds rules to the chains of firewall4:

   | Chain | Rules |
   |---|---|
   | `forward` | Accept traffic between port and tunnel for the assigned addresses |
   | `input` | Accept DHCP, ICMP echo to the gateway and DNS from the port |
   | `dstnat` | Exempt the addresses from port forwards |
   | `srcnat` | Exempt the addresses from masquerading (not for MAP-E) |
   | `mangle_forward` | Clamp the TCP MSS to the tunnel MTU minus 40 |
   | `passthrough_dns` | Source NAT for the DNS relay (separate chain, nat hook input) |

4. Starts the DHCP server, if enabled.

The port and the tunnel do not have to be assigned to a firewall zone. The rules
are written to `/var/run/passthrough/fw4-<chain>.nft` and included by firewall4
through links in `/usr/share/nftables.d/`. The firewall option
`auto_includes '0'` disables them.

Inbound traffic to an assigned address is accepted regardless of the connection
state. Filtering is the responsibility of the downstream device.

In `dedicated` and `dslite` mode, traffic is forwarded by the NPU without
connection tracking where supported. MAP-E is always tracked because of its NAT.

## PPPoE passthrough

A port bridged with other switch ports represents the switch VLAN it belongs to.
A port enslaved to a bond represents the bond. Bonds in active-backup,
balance-xor and 802.3ad mode are supported; the transmit port is selected by the
hash policy of the bond. A bridge containing both switch ports and other ports
is not supported as upstream interface.

## Configuration

`/etc/config/passthrough`:

```
config ipv4 'example'
	option enabled '1'
	option tunnel 'wan'
	option device 'eth1'

config pppoe 'example_pppoe'
	option enabled '1'
	option wan 'wan'
	list downstream 'Port6'
	list downstream 'bond0'
```

### Section `ipv4`

| Option | Default | Description |
|---|---|---|
| `enabled` | `1` | Enables the section |
| `tunnel` | - | Name of the tunnel or PPPoE interface |
| `device` | - | Downstream port |
| `address` | tunnel address | Address or address block (`dedicated` mode) |
| `gateway` | `private` | `private`, `own`, `neighbour31` or `neighbour30` |
| `gateway_ip` | `192.0.0.1` | Private address of the router on the port |
| `own_ip` | `192.0.0.3` | Address of the router inside a DS-Lite tunnel |
| `mode` | `auto` | Required for unknown protocols |
| `dhcp` | `1` | Enables the DHCP server |
| `dns` | router | List of DNS servers |
| `leasetime` | see above | DHCP lease time |

A port can be used by one section only. Port and addresses must not be used by a
fleth `ipip6hp` interface.

### Section `pppoe`

| Option | Description |
|---|---|
| `enabled` | Enables the section |
| `wan` | Upstream interface: a port, a VLAN, a bridge of switch ports, a bond or a VLAN on a bond |
| `downstream` | List of downstream devices: a port, a VLAN device (e.g. `Port6.100`), a bond, a VLAN on a bond or a VLAN of a filtering bridge (e.g. `br-lan.20`) |

## Usage

| Command | Description |
|---|---|
| `passthrough` | Shows the status |
| `passthrough json`, `ubus call passthrough status` | Shows the status in JSON format. `reason` and `detail` indicate why a section is not applied |
| `/etc/init.d/passthrough reload` | Applies configuration changes |
| `/etc/init.d/passthrough stop` | Removes all rules and returns the addresses to the tunnel interfaces |

The configuration is reloaded automatically by *Save & Apply* in LuCI, when an
interface comes up, and when a port is added, removed or changes its link state.
After `uci commit` run `reload_config` or `/etc/init.d/passthrough reload`.

`reload`, `restart` and package upgrades do not interrupt forwarding. `stop`
restarts the tunnel interface for fixed addresses and MAP-E, and reconnects PPPoE
sessions.

## Building

```sh
python3 mkpkg.py <outdir>
```

The translations are located in `src/platform/po`.
