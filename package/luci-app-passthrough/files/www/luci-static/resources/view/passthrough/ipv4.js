'use strict';
'require view';
'require form';
'require rpc';
'require poll';
'require dom';
'require network';
'require tools.widgets as widgets';
'require platform.common as X';

/* 'ipv4' sections of /etc/config/passthrough, applied by /etc/init.d/passthrough (ubus passthrough status) */

var callStatus = rpc.declare({
	object: 'passthrough',
	method: 'status',
	expect: { ipv4: {} }
});

/* tunnel type of a netifd protocol (fleth: MAP-E or DS-Lite, both without an address choice) */
var tunnelTypes = { ipip6: 'dedicated', ipip6h: 'dedicated', pppoe: 'dedicated', map: 'shared', dslite: 'dslite', fleth: 'shared' };

/* reason codes of /etc/init.d/passthrough; %s is the detail */
var reasons = {
	'tunnel-down':           _('Upstream interface %s: not up'),
	'port-missing':          _('Port %s: not present'),
	'no-address':            _('Upstream interface %s: no IPv4 address'),
	'bad-address':           _('Address %s: invalid'),
	'bad-gateway-ip':        _('Private address %s: invalid'),
	'gateway-ip-taken':      _('Private address %s: among the handed-over addresses'),
	'bad-own-ip':            _('DS-Lite address of this device %s: invalid'),
	'unknown-protocol':      _('Tunnel type: not detected for protocol %s'),
	'bad-mode':              _('Tunnel type %s: invalid'),
	'mode-mismatch':         _('Tunnel type %s: does not match the tunnel address'),
	'tunnel-is-passthrough': _('Upstream interface %s: in use by another passthrough instance'),
	'port-in-use':           _('Port: in use by %s'),
	'address-in-use':        _('Address: in use by %s'),
	'gateway-needs-single':  _('Gateway %s: not available for a block'),
	'gateway-needs-block':   _('Gateway %s: needs a block of addresses'),
	'no-neighbour':          _('Gateway: no neighbouring address for %s'),
	'block-too-large':       _('Block: DHCP leases at most %s addresses'),
	'block-too-small':       _('Block %s: needs /30 or larger for this gateway'),
	'dhcp-rejected':         _('DHCP: configuration rejected by dnsmasq')
};

function getStatus() {
	return L.resolveDefault(callStatus(), {});
}

/* badge and the sentence below it */
function renderState(s) {
	var why = s.reason ? (reasons[s.reason] || s.reason).format(s.detail) : null,
	    badge, line;

	if (!s.enabled)
		badge = X.badge('off');
	else if (s.unknown)
		badge = X.badge('unknown');
	else if (!s.active)
		badge = X.badge(s.reason == 'tunnel-down' || s.reason == 'port-missing' ? 'down' : 'fault'), line = why;
	else if (s.reason)
		badge = X.badge('warn'), line = why;
	else if (!s.carrier)
		badge = X.badge('down'), line = _('Port %s: no link').format(s.device);
	else
		badge = X.badge('ok'), line = (s.devices || []).length ? null
			: s.dhcp ? _('DHCP: waiting for a request') : _('Downstream: no device seen');

	return line ? [ badge, E('br'), E('small', {}, line) ] : badge;
}

function renderTunnel(s, tunnel) {
	var type = s.proto == 'pppoe' ? 'PPPoE' : { dedicated: _('Fixed IP'), shared: 'MAP-E', dslite: 'DS-Lite' }[s.mode];
	return type ? [ type, E('br'), E('small', {}, s.tunnel_device || tunnel) ] : tunnel;
}

/* the settings of the downstream side: the same lines for one address or many */
function renderOffer(s) {
	if (!s.active)
		return '-';

	var lines = [
		E('div', {}, (s.first == s.last)
			? _('Address: %s').format(s.first)
			: _('Addresses: %s – %s (%d)').format(s.first, s.last, +s.count)),
		E('div', {}, _('Netmask: %s').format(s.netmask || _('any'))),
		E('div', {}, (s.any_gateway
			? _('Gateway: %s, or any address outside these')
			: _('Gateway: %s')).format(s.gateway || '—')),
		E('div', {}, (s.dhcp ? _('DNS: %s') : _('DNS: %s (optional)')).format(s.dns)),
		E('div', {}, E('small', {}, s.dhcp ? _('DHCP: lease time %s').format(s.lease) : _('DHCP: off, set by hand')))
	];

	/* dnsmasq leases no x.y.z.0 and x.y.z.255 of 192.0.0.0–223.255.255.255 */
	if (s.dhcp && +s.dhcp_count < +s.count)
		lines.push(E('div', {}, E('small', {}, _('DHCP: %d of %d addresses; set .0 and .255 by hand').format(+s.dhcp_count, +s.count))));

	if (s.own_ip)
		lines.push(E('div', {}, E('small', {}, _('This device: %s').format(s.own_ip))));

	return lines;
}

function renderDevices(s) {
	var devices = s.devices || [];

	if (!s.active || !devices.length)
		return '-';

	return devices.map(function(d) {
		return E('div', {}, '%s — %s'.format(d.ip, d.name ? '%s (%s)'.format(d.name, d.mac) : d.mac));
	});
}

return view.extend({
	load: function() {
		return Promise.all([ getStatus(), L.resolveDefault(network.getNetworks(), []) ]);
	},

	render: function(data) {
		var status = data[0] || {}, types = {}, m, s, o;

		(data[1] || []).forEach(function(net) {
			types[net.getName()] = tunnelTypes[net.getProtocol()] || 'unknown';
		});

		/* Which options make sense depends on the kind of tunnel: `when` collects
		 * "this tunnel, and these other values" alternatives for an option. */
		function when(o, type, extra) {
			Object.keys(types).forEach(function(name) {
				if (types[name] != type)
					return;

				(extra || [ {} ]).forEach(function(cond) {
					o.depends(Object.assign({ tunnel: name }, cond));
				});
			});
			o.deps.length || o.depends('tunnel', '\0');	/* otherwise: never */
		}

		var one = /^[^\/]*$/, several = /\//;

		m = new form.Map('passthrough', _('IPv4 passthrough'),
			_('Hands the IPv4 addresses of the IPv4 over IPv6 tunnel or PPPoE session to the device on the specified downstream port.'));

		s = m.section(form.GridSection, 'ipv4');
		s.addremove = true;
		s.anonymous = true;
		s.nodescriptions = true;
		s.sectiontitle = function(section_id) {
			return this.map.data.get('passthrough', section_id, 'name') ||
				(/^cfg[0-9a-f]{6}$/.test(section_id) ? _('Unnamed instance') : section_id);
		};
		s.modaltitle = function(section_id) {
			return _('IPv4 passthrough') + ' » ' + this.sectiontitle(section_id);
		};

		s.tab('general', _('General Settings'));
		s.tab('advanced', _('Advanced Settings'));

		/* the row: state from ubus, refreshed by the poll below */
		var columns = {
			_status:  [ _('Status'), function(sid, st) { return renderState(st); } ],
			_tunnel:  [ _('Upstream interface'), function(sid, st) { return renderTunnel(st, this.map.data.get('passthrough', sid, 'tunnel') || '-'); } ],
			_port:    [ _('Downstream port'), function(sid, st) { return this.map.data.get('passthrough', sid, 'device') || '-'; } ],
			_offer:   [ _('Downstream settings'), function(sid, st) { return renderOffer(st); } ],
			_devices: [ _('Devices'), function(sid, st) { return renderDevices(st); } ],
			/* bytes through the tunnel device, in the same form as the PPPoE client table */
			_rx:      [ _('RX'), function(sid, st) { return st.active ? '%1024.2mB'.format(+st.rx_bytes) : '-'; } ],
			_tx:      [ _('TX'), function(sid, st) { return st.active ? '%1024.2mB'.format(+st.tx_bytes) : '-'; } ]
		};
		Object.keys(columns).forEach(function(name) {
			o = s.option(form.DummyValue, name, columns[name][0]);
			o.modalonly = false;
			o.textvalue = function(section_id) {
				return columns[name][1].call(this, section_id, status[section_id] || { unknown: true, enabled: this.map.data.get('passthrough', section_id, 'enabled') != '0' });
			};
		});

		o = s.taboption('general', form.Flag, 'enabled', _('Enable'));
		o.default = o.enabled;
		o.editable = true;

		o = s.taboption('general', form.Value, 'name', _('Name'));
		o.modalonly = true;
		/* a named section shows its own name, an anonymous one says it has none */
		o.renderWidget = function(section_id) {
			this.placeholder = /^cfg[0-9a-f]{6}$/.test(section_id) ? _('Unnamed instance') : section_id;
			return form.Value.prototype.renderWidget.apply(this, arguments);
		};

		o = s.taboption('general', widgets.NetworkSelect, 'tunnel', _('Upstream interface'),
			_('Fixed IP (IPIP6), MAP-E, DS-Lite or PPPoE interface.'));
		o.nocreate = true;
		o.rmempty = false;
		o.modalonly = true;

		o = s.taboption('general', widgets.DeviceSelect, 'device', _('Downstream port'),
			_('Port the downstream device is connected to.'));
		o.noaliases = true;
		o.rmempty = false;
		o.modalonly = true;

		/* only a fixed-IP tunnel or a PPPoE session can have an address other than its own, or several */
		o = s.taboption('general', form.Value, 'address', _('Address'),
			_('Empty for the address of the interface; a block such as 203.0.113.8/29 for several addresses.'));
		o.datatype = 'or(ip4addr("nomask"), cidr4)';
		o.placeholder = _('automatic');
		o.modalonly = true;
		when(o, 'dedicated');
		when(o, 'unknown', [ { mode: 'dedicated' } ]);

		/* the gateway: for one address ... */
		o = s.taboption('general', form.ListValue, '_gateway_one', _('Gateway'),
			_('For devices that do not accept a gateway outside the subnet.'));
		o.ucioption = 'gateway';
		o.retain = true;
		o.modalonly = true;
		o.value('private', _('Private address (recommended)'));
		o.value('neighbour31', _('Neighbouring address, /31'));
		o.value('neighbour30', _('Neighbouring address, /30'));
		o.default = 'private';
		when(o, 'shared');
		when(o, 'dedicated', [ { address: one } ]);
		when(o, 'unknown', [ { mode: 'shared' }, { mode: 'dedicated', address: one } ]);

		/* ... and for a block; DS-Lite has no choice at all */
		o = s.taboption('general', form.ListValue, '_gateway_block', _('Gateway'),
			_('For devices that do not accept a gateway outside the subnet; 3 fewer usable addresses.'));
		o.ucioption = 'gateway';
		o.retain = true;
		o.modalonly = true;
		o.value('private', _('Private address (recommended, every address usable)'));
		o.value('own', _('One address as the gateway (3 fewer usable)'));
		o.default = 'private';
		when(o, 'dedicated', [ { address: several } ]);
		when(o, 'unknown', [ { mode: 'dedicated', address: several } ]);

		o = s.taboption('general', form.ListValue, 'dhcp', _('Addressing'),
			_('Manual addressing uses the values in the Downstream settings column.'));
		o.value('1', 'DHCP');
		o.value('0', _('Manual'));
		o.default = '1';
		o.rmempty = false;
		o.modalonly = true;

		o = s.taboption('general', form.DynamicList, 'dns', _('DNS servers'),
			_('Empty for this device as DNS relay.'));
		o.datatype = 'ip4addr("nomask")';
		o.placeholder = _('this device');
		o.modalonly = true;
		o.depends('dhcp', '1');

		/* only where the protocol of the tunnel does not tell */
		o = s.taboption('advanced', form.ListValue, 'mode', _('Tunnel type'),
			_('Required when the protocol of the tunnel is not recognised.'));
		o.value('auto', _('Automatic'));
		o.value('dedicated', _('Fixed IP'));
		o.value('shared', 'MAP-E');
		o.value('dslite', 'DS-Lite');
		o.default = 'auto';
		o.modalonly = true;
		when(o, 'unknown');

		o = s.taboption('advanced', form.Value, 'gateway_ip', _('Private address of this device'),
			_('Gateway address on the downstream port; DHCP answers from it.'));
		o.datatype = 'ip4addr("nomask")';
		o.placeholder = '192.0.0.1';
		o.modalonly = true;

		o = s.taboption('advanced', form.Value, 'leasetime', _('Lease time'));
		o.placeholder = _('Same as the DHCP of this port, otherwise 12h');
		o.modalonly = true;
		o.depends('dhcp', '1');
		o.validate = function(section_id, value) {
			return (value == '' || /^[0-9]+[smhd]?$/.test(value)) ? true : _('Expecting: %s').format('12h, 30m, 3600');
		};

		return m.render().then(function(node) {
			poll.add(function() {
				return getStatus().then(function(res) {
					status = res || {};
					s.cfgsections().forEach(function(sid) {
						Object.keys(columns).forEach(function(name) {
							var td = node.querySelector('#cbi-passthrough-%s td[data-name="%s"]'.format(sid, name));
							if (td)
								dom.content(td, s.children.filter(function(c) { return c.option == name; })[0].textvalue(sid));
						});
					});
				});
			}, 5);

			return node;
		});
	}
});
