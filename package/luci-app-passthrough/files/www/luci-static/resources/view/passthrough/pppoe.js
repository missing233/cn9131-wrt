'use strict';
'require view';
'require form';
'require rpc';
'require poll';
'require dom';
'require uci';
'require platform.common as X';

/* 'pppoe' sections of /etc/config/passthrough and the clients the NPU switches for them
 * (ubus npud passthrough). */

var callStatus = rpc.declare({
	object: 'npud',
	method: 'passthrough',
	expect: { pppoe: {} }
});

/* why npud does not use a port, a VLAN or a link aggregation (also an upstream interface) */
var reasons = {
	'bond-member':      _('In use by link aggregation'),
	'wan-port':         _('In use by upstream interface'),
	'port-in-use':      _('In use by another PPPoE passthrough instance'),
	'not-a-port':       _('Not on a front-panel port'),
	'too-many-ports':   _('Downstream ports: limit reached'),
	'bond-mode':        _('Link aggregation: not supported (mode)'),
	'bond-down':        _('Link aggregation: no active member'),
	'too-many-members': _('Link aggregation: more than 8 active members')
};

/* why npud does not apply a section */
var states = {
	'no-such-interface':        _('Upstream interface: not found'),
	'too-many-wans':            _('Upstream interfaces: limit reached'),
	'no-mac':                   _('Upstream interface: no MAC address'),
	'no-downstream':            _('Downstream ports: none usable'),
	'port-in-switching-domain': _('Upstream interface: not supported (port bridged in the switch chip)'),
	'unsupported-underlay':     _('Upstream interface: not supported (underlying device)'),
	'invalid-underlay':         _('Upstream interface: invalid device name'),
	'invalid-vlan':             _('Upstream interface: invalid VLAN ID'),
	/* a bridge as the upstream: npud takes its ports only while Linux would forward unchanged */
	'bridge-firewall':           _('Upstream interface: off (bridge firewall rules present)'),
	'switchd-facts-unavailable': _('Upstream interface: off (bridge firewall check unavailable)'),
	'stp-blocked':               _('Upstream interface: off (bridge ports blocked by spanning tree)')
};

function getStatus() {
	return L.resolveDefault(callStatus(), {});
}

function sectionOf(status, sid) {
	return (status.sections || []).filter(function(x) { return x.name == sid; })[0];
}

return view.extend({
	load: function() {
		return Promise.all([ getStatus(), uci.load('passthrough') ]);
	},

	render: function(data) {
		var status = data[0] || {}, m, s, o;

		m = new form.Map('passthrough', _('PPPoE passthrough'),
			_('Lets devices on the downstream ports establish their own PPPoE connections.'));

		s = m.section(form.GridSection, 'pppoe');
		s.addremove = true;
		s.anonymous = true;
		s.nodescriptions = true;
		s.sectiontitle = function(section_id) {
			return this.map.data.get('passthrough', section_id, 'name') ||
				(/^cfg[0-9a-f]{6}$/.test(section_id) ? _('Unnamed instance') : section_id);
		};
		s.modaltitle = function(section_id) {
			return _('PPPoE passthrough') + ' » ' + this.sectiontitle(section_id);
		};

		s.tab('general', _('General Settings'));

		var columns = {
			_status: [ _('Status'), function(sid, r) {
				if (!r)
					return X.badge(this.map.data.get('passthrough', sid, 'enabled') == '1' ? 'unknown' : 'off', null, status.error);
				if (r.state == 'disabled')
					return X.badge('off');
				if (r.state == 'active')
					return X.badge('ok');
				return [ X.badge('fault'), E('br'), E('small', {}, states[r.state] || reasons[r.state] || r.state) ];
			} ],
			_wan: [ _('Upstream interface'), function(sid, r) {
				var wan = this.map.data.get('passthrough', sid, 'wan'),
				    w = (status.wans || []).filter(function(x) { return x.iface == wan; })[0];
				return wan ? (w && w.device ? '%s (%s)'.format(wan, w.device) : wan) : '-';
			} ],
			_ports: [ _('Downstream ports'), function(sid, r) {
				var ports = r ? r.downstream || [] : L.toArray(this.map.data.get('passthrough', sid, 'downstream')).map(function(n) { return { name: n }; });
				return ports.length ? ports.map(function(p) {
					var why = p.state && p.state != 'active' ? reasons[p.state] || p.state : null;
					return E('div', {}, why ? _('%s (%s)', 'port refused').format(p.name, why) : p.name);
				}) : '-';
			} ],
			_clients: [ _('Clients'), function(sid, r) {
				var ports = (r ? r.downstream || [] : []).map(function(p) { return p.name; });
				return String((status.clients || []).filter(function(c) { return ports.indexOf(c.port) >= 0; }).length);
			} ]
		};
		Object.keys(columns).forEach(function(name) {
			o = s.option(form.DummyValue, name, columns[name][0]);
			o.modalonly = false;
			o.textvalue = function(section_id) {
				return columns[name][1].call(this, section_id, sectionOf(status, section_id));
			};
		});

		o = s.taboption('general', form.Flag, 'enabled', _('Enable'));
		o.editable = true;

		o = s.taboption('general', form.Value, 'name', _('Name'));
		o.modalonly = true;
		/* a named section shows its own name, an anonymous one says it has none */
		o.renderWidget = function(section_id) {
			this.placeholder = /^cfg[0-9a-f]{6}$/.test(section_id) ? _('Unnamed instance') : section_id;
			return form.Value.prototype.renderWidget.apply(this, arguments);
		};

		/* LuCI hands null to the widget when an option has no choices: without npud's lists a new
		 * instance has none, and the dialog must still open */
		function anyChoices() {
			return form.ListValue.prototype.transformChoices.call(this) || {};
		}

		o = s.taboption('general', form.ListValue, 'wan', _('Upstream interface'));
		o.modalonly = true;
		o.transformChoices = anyChoices;
		(status.wans || []).forEach(function(w) {
			if (!w.reason)
				o.value(w.iface, '%s (%s)'.format(w.iface, w.device));
		});

		o = s.taboption('general', form.MultiValue, 'downstream', _('Downstream ports'));
		o.modalonly = true;
		o.transformChoices = anyChoices;
		var blocked = {};
		(status.ports || []).forEach(function(p) {
			var why = p.reason ? (reasons[p.reason] || p.reason) : null;
			if (why)
				blocked[p.name] = true;
			/* port name, refusal reason; the translations use full-width brackets like the rest of the WebUI */
			o.value(p.name, why ? _('%s (%s)', 'port refused').format(p.name, why) : p.name);
		});
		o.renderWidget = function(/* ... */) {
			var node = form.MultiValue.prototype.renderWidget.apply(this, arguments);
			node.querySelectorAll('li[data-value]').forEach(function(li) {
				if (blocked[li.getAttribute('data-value')]) {
					li.setAttribute('unselectable', '');
					li.style.opacity = '.5';
				}
			});
			return node;
		};
		o.validate = function(section_id, value) {
			var bad = L.toArray(value).filter(function(v) { return blocked[v] });
			return bad.length ? reasons[(status.ports || []).filter(function(p) { return p.name == bad[0] })[0].reason] || bad[0] : true;
		};

		/* without npud's lists the configured values stay selectable, so a save keeps them */
		uci.sections('passthrough', 'pppoe').forEach(function(sec) {
			var wo = s.children.filter(function(c) { return c.option == 'wan'; })[0],
			    dl = s.children.filter(function(c) { return c.option == 'downstream'; })[0];
			if (sec.wan && !(wo.keylist || []).includes(sec.wan))
				wo.value(sec.wan);
			L.toArray(sec.downstream).forEach(function(n) {
				if (!(dl.keylist || []).includes(n))
					dl.value(n);
			});
		});

		/* RX is what this device received from the client, TX what it sent to it */
		var table = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('MAC address')),
				E('th', { 'class': 'th' }, _('Port')),
				E('th', { 'class': 'th' }, _('Session ID')),
				E('th', { 'class': 'th' }, _('RX')),
				E('th', { 'class': 'th' }, _('TX'))
			])
		]);

		function update() {
			cbi_update_table(table, (status.clients || []).map(function(c) {
				return [
					c.mac.toUpperCase(),
					c.port || '-',
					c.session || '-',
					'%1024.2mB'.format(c.rx_bytes),
					'%1024.2mB'.format(c.tx_bytes)
				];
			}), E('em', _('No entries available')));
		}

		return m.render().then(function(node) {
			node.appendChild(E('div', { 'class': 'cbi-section' }, [ E('h3', {}, _('Clients')), table ]));
			update();

			poll.add(function() {
				return getStatus().then(function(res) {
					status = res || {};
					update();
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
