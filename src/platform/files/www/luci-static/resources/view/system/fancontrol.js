'use strict';
'require view';
'require dom';
'require poll';
'require rpc';
'require uci';
'require ui';
'require form';

// luci-app-fancontrol: UCI /etc/config/fancontrol, backend /etc/init.d/fancontrol. The fan controller
// is discovered by the backend (ubus hardware sensors); fan_control 'curve' = the chip runs the
// curve, anything else = monitoring only (no curve settings, guards only log).
var callSensors = rpc.declare({
	object: 'platform',
	method: 'sensors',
	expect: { '': {} }
});

function pct(pwm) {
	return Math.round((+pwm) * 100 / 255);
}

function pwmOf(p, keep) {
	if (keep != null && keep !== '' && pct(keep) == Math.round(+p))
		return +keep;
	return Math.round((+p) * 255 / 100);
}

// Sensor names come from the board table; the known ones are translated here.
var NAMES = { 'System (SYSTIN)': _('System (SYSTIN)'), 'Board (CPUTIN)': _('Board (CPUTIN)'), 'Board (AUXTIN1)': _('Board (AUXTIN1)'),
	'System fan': _('System fan'), 'System': _('System') };
function name(v) { return NAMES[v] || v; }

// fan guards: UCI section, title
var GUARDS = [ [ 'npu', _('NPU overheat protection') ], [ 'switch', _('Switch ASIC overheat protection') ] ];

function temp(t) {
	if (t.value != null)
		return '%.1f °C'.format(t.value) + (t.port ? ' (%s)'.format(t.port) : '');
	return (t.reason == 'sensor-unpowered') ? 'N/A' : '-';
}

function curveText(points) {
	return (points || []).map(function(p) {
		return '%d%% @ %d °C'.format(pct(p[0]), Math.round(p[1]));
	}).filter(function(t, i, a) { return t !== a[i - 1]; }).join(', ');
}

function sensorsData(res) {
	return (res && res.ok && L.isObject(res.data)) ? res.data : {};
}

return view.extend({
	load: function() {
		return Promise.all([
			L.resolveDefault(callSensors(), {}),
			uci.load('fancontrol')
		]);
	},

	renderLive: function(d) {
		var rows = [];

		(d.temps || []).forEach(function(t) {
			rows.push([ name(t.label), temp(t) ]);
		});

		(d.fans || []).forEach(function(f) {
			rows.push([ name(f.label), (f.rpm != null ? '%d RPM'.format(f.rpm) : '-') + (f.duty != null ? ' (%d%%)'.format(f.duty) : '') ]);
			if (f.curve)
				rows.push([ _('Active curve'), curveText(f.curve) ]);
		});

		var ctl = L.isObject(d.control) ? d.control : null;
		if (d.fan_control != 'curve' || (ctl && ctl.control && ctl.control != 'curve'))
			rows.push([ _('Fan control'), _('No controllable fan') ]);
		if (ctl) {
			GUARDS.forEach(function(gd) {
				var g = L.isObject(ctl.guards) ? ctl.guards[gd[0]] : null;
				if (!L.isObject(g))
					return;
				rows.push([ gd[1], uci.get('fancontrol', gd[0], 'enabled') === '0' ? _('Disabled') :
					g.active ? _('Triggered') + (g.reason && g.reason != 'hold' ? ' (%s)'.format(g.reason) : '') :
					g.reason == gd[0] + '-unpowered' ? _('Not triggered') + ' (%s)'.format(g.reason) : _('Not triggered') ]);
			});
			if (ctl.error)
				rows.push([ _('Warning'), ctl.error ]);
		}
		else {
			rows.push([ _('Fan control'), _('Not running') ]);
		}

		this.liveLabels = rows.map(function(r) { return r[0]; });
		return this.liveTable(rows);
	},

	// a failed read keeps the rows and shows '?' (as the stock status pages do), not the last values
	renderUnknown: function() {
		return this.liveTable((this.liveLabels || []).map(function(l) { return [ l, '?' ]; }));
	},

	liveTable: function(rows) {
		return E('table', { 'class': 'table' }, rows.map(function(r) {
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'width': '33%' }, [ r[0] ]),
				E('td', { 'class': 'td left' }, [ r[1] ])
			]);
		}));
	},

	render: function(data) {
		var d = sensorsData(data[0]),
		    self = this,
		    m, s, o;

		if (!d.supported)
			return E('div', { 'class': 'cbi-map' }, [
				E('h2', _('Fan Control')),
				E('p', { 'class': 'alert-message warning' }, _('No controllable fan'))
			]);

		var curve = (d.fan_control == 'curve');

		m = new form.Map('fancontrol', _('Fan Control'));

		(curve ? (d.fans || []) : []).forEach(function(f) {
			var base = L.isObject(f.baseline) ? f.baseline : null,
			    quiet = (f.presets || {}).quiet,
			    minPct = Math.ceil(f.min_pwm * 100 / 255),
			    sid = f.id;

			s = m.section(form.NamedSection, sid, 'fan', name(f.label));
			s.addremove = false;
			s.tab('general', _('General settings'));
			s.tab('curve', _('Fan curve'));

			o = s.taboption('general', form.ListValue, 'mode', _('Mode'));
			o.value('bios', _('Default'));
			o.value('custom', _('Custom'));
			o.default = 'bios';

			o = s.taboption('general', form.DummyValue, '_bios', _('Default curve'));
			o.cfgvalue = function() {
				return base ? curveText(base.points) : _('Not available');
			};

			o = s.taboption('curve', form.ListValue, 'temp_source', _('Sensor'));
			(d.sources || []).forEach(function(src) { o.value(src.id, name(src.label)); });
			o.depends('mode', 'custom');
			o.retain = true;

			var lookup = function(name, section_id) {
				var opt = m.lookupOption(name, section_id);
				return (opt && opt[0]) ? opt[0].formvalue(section_id) : null;
			};

			for (var i = 1; i <= f.points; i++) {
				(function(i) {
					o = s.taboption('curve', form.Value, 'point' + i + '_temp', _('Point %d (°C)').format(i));
					o.datatype = 'range(20,%d)'.format(f.max_temp);
					o.depends('mode', 'custom');
					o.retain = true;
					o.validate = function(section_id, value) {
						if (i > 1) {
							var prev = lookup('point' + (i - 1) + '_temp', section_id);
							if (prev !== '' && prev != null && +value < +prev)
								return _('Must not be lower than point %d').format(i - 1);
						}
						return true;
					};

					o = s.taboption('curve', form.Value, 'point' + i + '_pwm', _('Point %d duty (%%)').format(i));
					o.datatype = 'range(%d,100)'.format(minPct);
					o.depends('mode', 'custom');
					o.retain = true;
					o.cfgvalue = function(section_id) {
						var v = uci.get('fancontrol', section_id, this.option);
						return (v != null && v !== '') ? String(pct(v)) : null;
					};
					o.write = function(section_id, value) {
						uci.set('fancontrol', section_id, this.option, String(pwmOf(value, uci.get('fancontrol', section_id, this.option))));
					};
					o.validate = function(section_id, value) {
						if (i == f.points && +value != 100)
							return _('Last point must be 100%');
						if (i > 1) {
							var prev = lookup('point' + (i - 1) + '_pwm', section_id);
							if (prev !== '' && prev != null && +value < +prev)
								return _('Must not be lower than point %d').format(i - 1);
						}
						return true;
					};
				})(i);
			}

			var fill = function(section_id, mode, points, source) {
				var set = function(name, v) {
					var opt = m.lookupOption(name, section_id);
					if (opt && opt[0] && opt[0].getUIElement(section_id))
						opt[0].getUIElement(section_id).setValue(String(v));
				};
				// Hidden (inactive) fields are not parsed on save, so stage the values in UCI as well.
				if (source) {
					uci.set('fancontrol', section_id, 'temp_source', source);
					set('temp_source', source);
				}
				(points || []).forEach(function(p, idx) {
					uci.set('fancontrol', section_id, 'point' + (idx + 1) + '_temp', String(Math.round(p[1])));
					uci.set('fancontrol', section_id, 'point' + (idx + 1) + '_pwm', String(p[0]));
					set('point' + (idx + 1) + '_temp', Math.round(p[1]));
					set('point' + (idx + 1) + '_pwm', pct(p[0]));
				});
				set('mode', mode);
				m.checkDepends();
				ui.addNotification(null, E('p', _('Values loaded; effective after save.')), 'info');
			};

			o = s.taboption('general', form.Button, '_restore', '\u00a0');
			o.inputtitle = _('Restore default');
			o.inputstyle = 'reset';
			o.onclick = function(ev, section_id) {
				if (base)
					fill(section_id, 'bios', base.points, base.temp_source);
				else
					fill(section_id, 'bios', null, null);
			};

			if (base) {
				o = s.taboption('curve', form.Button, '_load_bios', _('Load curve'));
				o.inputtitle = _('Default curve');
				o.depends('mode', 'custom');
				o.onclick = function(ev, section_id) { fill(section_id, 'custom', base.points, base.temp_source); };
			}

			if (quiet) {
				o = s.taboption('general', form.Button, '_load_quiet', _('Preset'));
				o.inputtitle = _('Quiet');
				o.description = _('Quiet: %s.').format(curveText(quiet));
				o.onclick = function(ev, section_id) { fill(section_id, 'custom', quiet, 'cpu'); };
			}
		});

		GUARDS.forEach(function(gd) {
			var def = { npu: [ '75', '68' ], 'switch': [ '85', '78' ] }[gd[0]];

			// the switch guard section is created by the service on first start after an upgrade
			if (!uci.get('fancontrol', gd[0]))
				return;

			s = m.section(form.NamedSection, gd[0], 'guard', gd[1]);
			s.addremove = false;
			s.description = _('Between the lower and upper temperature the minimum duty rises in proportion; at the upper temperature, or when the temperature cannot be read, it is the full minimum duty.');
			if (gd[0] == 'switch')
				s.description += ' ' + _('The switch ASIC temperature is not readable while its ports are closed; the check is skipped then.');

			o = s.option(form.Flag, 'enabled', _('Enabled'));
			o.default = '1';
			o.rmempty = false;

			o = s.option(form.Value, 'high', _('Upper temperature (°C)'));
			o.datatype = 'range(40,100)';
			o.placeholder = def[0];

			o = s.option(form.Value, 'low', _('Lower temperature (°C)'));
			o.datatype = 'range(30,100)';
			o.placeholder = def[1];
			o.validate = function(section_id, value) {
				var hi = m.lookupOption('high', section_id)[0].formvalue(section_id) || def[0];
				return (value === '' || +value < +hi) ? true : _('Must be lower than upper temperature');
			};

			if (!curve)
				return;

			o = s.option(form.Value, 'floor_pwm', _('Minimum duty (%)'));
			o.datatype = 'range(0,100)';
			o.placeholder = '70';
			o.cfgvalue = function(section_id) {
				var v = uci.get('fancontrol', section_id, 'floor_pwm');
				return (v != null && v !== '') ? String(pct(v)) : null;
			};
			o.write = function(section_id, value) {
				uci.set('fancontrol', section_id, 'floor_pwm', String(pwmOf(value, uci.get('fancontrol', section_id, 'floor_pwm'))));
			};
		});

		var live = E('div', {}, [ this.renderLive(d) ]);

		poll.add(function() {
			return L.resolveDefault(callSensors(), {}).then(function(res) {
				var cur = sensorsData(res);
				dom.content(live, cur.supported ? self.renderLive(cur) : self.renderUnknown());
			});
		}, 5);

		return m.render().then(function(node) {
			node.insertBefore(E('div', { 'class': 'cbi-section' }, [ E('h3', _('Status')), live ]),
				node.querySelector('.cbi-section'));
			return node;
		});
	}
});
