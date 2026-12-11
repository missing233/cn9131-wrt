'use strict';
'require baseclass';
'require rpc';

// Temperatures and fans. Data: ubus hardware sensors (NPU readings cached 30 s).
var callSensors = rpc.declare({
	object: 'platform',
	method: 'sensors',
	expect: { '': {} }
});

function row(label, value) {
	return E('tr', { 'class': 'tr' }, [
		E('td', { 'class': 'td left', 'width': '33%' }, [ label ]),
		E('td', { 'class': 'td left' }, [ value ])
	]);
}

return baseclass.extend({
	title: _('Temperature monitoring'),

	load: function() {
		return L.resolveDefault(callSensors(), {});
	},

	render: function(res) {
		var d = (res && res.ok) ? res.data : null,
		    shown = this.shown;

		// like the stock status includes: once shown, a failed read shows '?' instead of the last values
		if (!L.isObject(d) || !d.supported) {
			if (!shown)
				return null;
			var unknown = E('table', { 'class': 'table' });
			if (shown.host)
				unknown.appendChild(row(_('CPU / Board'), '?'));
			if (shown.npu)
				unknown.appendChild(row(_('NPU / Switch ASIC'), '?'));
			for (var i = 0; i < shown.fans; i++)
				unknown.appendChild(row(_('Fan'), '?'));
			return unknown;
		}

		var t = {}, why = {}, port = {};
		(d.temps || []).forEach(function(x) { t[x.id] = x.value; why[x.id] = x.reason; port[x.id] = x.port; });
		var part = function(name, ids) {
			var have = ids.filter(function(id) { return t[id] != null; }),
			    v = have.map(function(id) { return '%.1f'.format(t[id]); }),
			    at = have.map(function(id) { return port[id]; }).filter(Boolean);
			if (v.length)
				return '%s %s °C'.format(name, v.join(' / ')) + (at.length ? ' (%s)'.format(at.join(', ')) : '');
			// the switch ASIC sensor is powered with its port PHYs
			if (ids.some(function(id) { return why[id] == 'sensor-unpowered'; }))
				return '%s N/A'.format(name);
			return null;
		};
		// x86 ids come from the discovered controller: cpu, systin, the rest are board sensors
		var board = (d.temps || []).filter(function(x) { return x.source == 'x86' && x.id != 'cpu' && x.id != 'systin'; })
			.map(function(x) { return x.id; });
		var host = [ part(_('CPU'), [ 'cpu' ]), part(_('System'), [ 'systin' ]), part(_('Board'), board) ].filter(Boolean),
		    npu = [ part('NPU', [ 'npu' ]), part(_('Switch ASIC'), [ 'switch' ]) ].filter(Boolean),
		    table = E('table', { 'class': 'table' });

		var was = shown || { host: false, npu: false, fans: 0 },
		    fans = (d.fans || []).length;

		if (host.length || was.host)
			table.appendChild(row(_('CPU / Board'), host.length ? host.join(', ') : '?'));
		if (npu.length || was.npu)
			table.appendChild(row(_('NPU / Switch ASIC'), npu.length ? npu.join(', ') : '?'));
		(d.fans || []).forEach(function(f) {
			table.appendChild(row(_('Fan'), f.duty != null ? '%d%%'.format(f.duty) : '?'));
		});
		for (var j = fans; j < was.fans; j++)
			table.appendChild(row(_('Fan'), '?'));

		this.shown = { host: host.length > 0 || was.host, npu: npu.length > 0 || was.npu, fans: Math.max(fans, was.fans) };
		return table;
	}
});
