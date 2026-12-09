'use strict';
'require form';
'require poll';
'require rpc';
'require uci';
'require ui';
'require validation';
'require view';

/* Strings follow luci-app-pbr 1.2.2/1.1.6 so that luci-i18n-pbr-* translates them. */

const URL = 'https://docs.openwrt.melmac.net/pbr/1.1.6-16/';

const callStatus = rpc.declare({ object: 'luci.pbr', method: 'getStatus', expect: { '': {} } });
const callInterfaces = rpc.declare({ object: 'luci.pbr', method: 'getInterfaces', expect: { interfaces: [] } });
const callPlatform = rpc.declare({ object: 'luci.pbr', method: 'getPlatform', expect: { '': {} } });
const callAction = rpc.declare({ object: 'luci.pbr', method: 'setInitAction', params: [ 'action' ], expect: { '': {} } });

/* luci-app-pbr text of the pbr init script ids; extra fills %s, other ids show the backend text */
const ERRORS = {
	errorConfigValidation: _('Config (%s) validation failure'),
	errorNoIptables: _('%s binary cannot be found'),
	errorNoIpset: _('Resolver set support (%s) requires ipset, but ipset binary cannot be found'),
	errorServiceDisabled: _('The %s service is currently disabled'),
	errorPolicyNoSrcDest: _("Policy '%s' has no source/destination parameters"),
	errorPolicyNoDns: _("Policy '%s' has no assigned DNS"),
	errorPolicyUnknownInterface: _("Policy '%s' has an unknown interface"),
	errorFailedSetup: _("Failed to set up '%s'"),
	errorUserFileNotFound: _("Custom user file '%s' not found or empty"),
	errorUserFileRunning: _("Error running custom user file '%s'"),
	errorNoGateways: _('Failed to set up any gateway'),
	errorPolicyProcessNoIpv6: _("Skipping IPv6 policy '%s' as IPv6 support is disabled"),
	errorPolicyProcessMismatchFamily: _("Mismatched IP family between in policy '%s'"),
	errorPolicyProcessUnknownProtocol: _("Unknown protocol in policy '%s'"),
	errorPolicyProcessInsertionFailedIpv4: _("Insertion failed for IPv4 for policy '%s'"),
	errorFailedToResolve: _("Failed to resolve '%s'"),
	errorTryFailed: _("Command failed: '%s'"),
	errorDownloadUrl: _("Failed to download '%s'")
};

const WARNINGS = {
	warningResolverNotSupported: _('Resolver set (%s) is not supported on this system.'),
	warningDnsmasqInstanceNoConfdir: _("Dnsmasq instance (%s) targeted in settings, but it doesn't have its own confdir")
};

const PROGRESS = {
	start: _('Starting %s service'),
	restart: _('Restarting %s service'),
	stop: _('Stopping %s service'),
	enable: _('Enabling %s service'),
	disable: _('Disabling %s service')
};

const LABEL = '[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?';
const RE_DOMAIN = new RegExp('^(?:' + LABEL + '\\.)*' + LABEL + '\\.?$', 'i');
const RE_MAC = /^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/i;
const RE_DEVICE = /^@[^\s\/@!]{1,15}$/;
const RE_URL = /^(?:https?|ftp|file):\/\/\S+$/;
const RE_SPLIT = /[\s;{}]+/;

function readme(anchor) {
	return '<a href="' + URL + anchor + '" target="_blank">';
}

/* luci-app-pbr text where it has one, else the backend text; errors end with "!", warnings with "." as on the 1.1.6 page */
function message(entry, table, end) {
	const text = table[entry.id] || String(entry.text || entry.id);
	const s = text.format(entry.extra || '');
	/* translations may already end with a full-width stop */
	return /[.!\u3002\uff01]$/.test(s) ? s : s + end;
}

function expecting() {
	return _('Expecting: %s').format(Array.prototype.join.call(arguments, ', '));
}

function tokens(value) {
	return String(value || '').split(RE_SPLIT).filter(t => t.length);
}

function isDomain(v) {
	return v.length <= 253 && RE_DOMAIN.test(v) && /[a-z]/i.test(v);
}

function isAddress(v) {
	const i = v.indexOf('/');
	const addr = i < 0 ? v : v.substring(0, i);
	const mask = i < 0 ? null : v.substring(i + 1);

	if (validation.parseIPv4(addr))
		return mask === null || (/^\d{1,2}$/.test(mask) && +mask <= 32) || !!validation.parseIPv4(mask);
	if (addr.indexOf(':') >= 0 && validation.parseIPv6(addr))
		return mask === null || (/^\d{1,3}$/.test(mask) && +mask <= 128);
	return false;
}

/* Each token of a pbr address field: [!] address[/mask] | domain | URL, plus MAC and @device for sources. */
function checkAddressList(value, local, nodomain) {
	for (const t of tokens(value)) {
		const v = t.charAt(0) === '!' ? t.substring(1) : t;
		if (!(isAddress(v) || (!nodomain && isDomain(v)) || RE_URL.test(v) || (local && (RE_MAC.test(v) || RE_DEVICE.test(v)))))
			return local ? expecting(_('valid IP address or prefix'), _('valid MAC address'), _('valid hostname'))
				: expecting(_('valid IP address or prefix'), _('valid hostname'));
	}
	return true;
}

function checkPortList(value) {
	for (const t of String(value || '').split(/[\s,;{}]+/).filter(x => x.length)) {
		const m = (t.charAt(0) === '!' ? t.substring(1) : t).match(/^(\d{1,5})(?:[-:](\d{1,5}))?$/);
		if (!m || +m[1] > 65535 || (m[2] !== undefined && (+m[2] > 65535 || +m[2] < +m[1])))
			return expecting(_('valid port value'));
	}
	return true;
}

function checkDnsList(value, names) {
	for (const t of tokens(value))
		if (!isAddress(t) && names.indexOf(t) < 0)
			return expecting(_('valid IP address'));
	return true;
}

/* Cross-field rules of the pbr init script; each lives on one option and is rechecked when another field changes. */
function checkPolicy(section, sid, option) {
	const v = k => String(section.formvalue(sid, k) || '');
	const name = v('name');
	const src = tokens(v('src_addr'));
	if (option === 'interface' && ![ 'src_addr', 'src_port', 'dest_addr', 'dest_port' ].some(k => /\S/.test(v(k))))
		return _("Policy '%s' has no source/destination parameters").format(name);
	if (option === 'proto' && /\S/.test(v('src_port') + v('dest_port')) &&
	    !tokens(v('proto')).every(p => [ 'tcp', 'udp', 'udplite', 'sctp', 'dccp' ].indexOf(p) >= 0))
		return _("Unknown protocol in policy '%s'").format(name);
	if (option === 'src_addr' && ((v('chain') === 'output' && src.some(t => RE_DEVICE.test(t.replace(/^!/, '')) || RE_MAC.test(t.replace(/^!/, '')))) ||
	    src.filter(t => t.charAt(0) === '!' && RE_DEVICE.test(t.substring(1))).length > 1))
		return _("Unknown entry in policy '%s'").format(name);
	return true;
}

function revalidatePolicy(ev, sid) {
	this.section.children.filter(c => c !== this && [ 'interface', 'proto', 'src_addr' ].indexOf(c.option) >= 0).forEach(c => c.triggerValidation(sid));
}

function row(label, value) {
	return E('div', { 'class': 'cbi-value' }, [
		E('label', { 'class': 'cbi-value-title' }, label),
		E('div', { 'class': 'cbi-value-field' }, value)
	]);
}

function table(titles, rows) {
	return E('table', { 'class': 'table' }, [
		E('tr', { 'class': 'tr table-titles' }, titles.map(t => E('th', { 'class': 'th' }, t)))
	].concat(rows.map(r => E('tr', { 'class': 'tr' }, r.map(c => E('td', { 'class': 'td' }, c))))));
}

return view.extend({
	load: function() {
		return Promise.all([
			L.resolveDefault(callStatus(), {}),
			L.resolveDefault(callInterfaces(), []),
			L.resolveDefault(callPlatform(), {}),
			uci.load('pbr')
		]);
	},

	statusNode: function(st) {
		const nodes = [];
		let text;

		if (!st.installed)
			text = _('Not installed or not found');
		else if (st.action)
			text = E('span', { 'class': 'spinning' }, PROGRESS[st.action].format('pbr'));
		else
			text = _('Version %s').format(st.version) + ' - ' + (st.running ? _('Running') + ' (' + _('nft mode') + ').'
				: st.boot ? _('Stopped.') : _('Stopped (Disabled).'));
		nodes.push(row(_('Service Status'), text));

		if ((st.gateways || []).length)
			nodes.push(row(_('Service Gateways'), [
				table([ _('Interface'), _('Device'), _('Gateway') ], st.gateways.map(g => [
					E('span', {}, [ g.name, g.default ? E('strong', {}, ' \u2713') : '' ]), g.device || '-', g.gateway || '-'
				])),
				E('div', { 'class': 'cbi-value-description' },
					_('The %s indicates default gateway. See the %sREADME%s for details.').format('<strong>\u2713</strong>', readme('#AWordAboutDefaultRouting'), '</a>'))
			]));

		const warnings = (st.warnings || []).map(w => message(w, WARNINGS, '.'));
		const errors = (st.errors || []).map(e => message(e, ERRORS, '!'));
		if (warnings.length)
			nodes.push(row(_('Service Warnings'), E('div', { 'class': 'alert-message warning' }, warnings.map(m => E('div', m)))));
		if (errors.length)
			nodes.push(row(_('Service Errors'), E('div', { 'class': 'alert-message error' }, errors.map(m => E('div', m)))));

		const busy = !st.installed || !!st.action;
		const button = (action, title, style, off) => E('button', {
			'class': 'btn cbi-button cbi-button-' + style,
			'disabled': (busy || off) ? '' : null,
			'click': ui.createHandlerFn(this, 'handleAction', action)
		}, title);

		nodes.push(row(_('Service Control'), [
			button('start', _('Start'), 'apply', !st.boot || st.running), ' ',
			button('restart', _('Restart'), 'apply', !st.boot || !st.running), ' ',
			button('stop', _('Stop'), 'reset', !st.boot || !st.running), '\u00a0\u00a0\u00a0\u00a0',
			button('enable', _('Enable'), 'apply', st.boot), ' ',
			button('disable', _('Disable'), 'reset', !st.boot)
		]));

		return E('div', { 'id': 'pbr-status' }, nodes);
	},

	refresh: function() {
		return L.resolveDefault(callStatus(), {}).then(st => {
			const s = document.getElementById('pbr-status');
			if (s)
				s.replaceWith(this.statusNode(st));
		});
	},

	handleAction: function(action) {
		return callAction(action).then(res => {
			if (res.error === 'not-installed' || res.result === false)
				ui.addNotification(null, E('p', res.error ? _('Not installed or not found') : _('Unknown error')), 'error');
			/* enable and disable also set pbr.config.enabled; reload so the form shows it */
			else if (!res.error && (action === 'enable' || action === 'disable'))
				return window.location.reload();
			return this.refresh();
		});
	},

	render: function(data) {
		const st = data[0];
		const ifaces = data[1];
		const platform = data[2];
		const targets = ifaces.filter(i => i.target).map(i => i.name);
		let m, s, o;

		m = new form.Map('pbr', _('Policy Based Routing'));
		m.tabbed = true;

		/* the sections of the global config get distinct tab ids: a tabbed map keys its tabs on sectiontype */
		s = m.section(form.NamedSection, 'config', 'status', _('Status'));
		s.render = () => E('div', { 'class': 'cbi-section', 'data-tab': 'status', 'data-tab-title': _('Status') }, this.statusNode(st));

		s = m.section(form.NamedSection, 'config', 'basic', _('Basic Configuration'));
		o = s.option(form.ListValue, 'verbosity', _('Output verbosity'),
			_('Controls both system log and console output verbosity.'));
		o.value('0', _('Suppress/No output'));
		o.value('1', _('Condensed output'));
		o.value('2', _('Verbose output'));
		o.default = '2';

		o = s.option(form.ListValue, 'strict_enforcement', _('Strict enforcement'),
			_('See the %sREADME%s for details.').format(readme('#StrictEnforcement'), '</a>'));
		o.value('0', _('Do not enforce policies when their gateway is down'));
		o.value('1', _('Strictly enforce policies when their gateway is down'));
		o.default = '1';

		o = s.option(form.ListValue, 'resolver_set', _('Use resolver set support for domains'),
			(platform.dnsmasq_nftset ? '' : _('The %s is not supported on this system.').format('<i>dnsmasq.nftset</i>') + '<br />') +
			_('Please check the %sREADME%s before changing this option.').format(readme('#UseResolversSetSupport'), '</a>'));
		o.value('none', _('Disabled'));
		o.value('dnsmasq.nftset', _('Dnsmasq nft set'));
		o.default = 'dnsmasq.nftset';

		o = s.option(form.ListValue, 'ipv6_enabled', _('IPv6 Support'));
		o.value('0', _('Disabled'));
		o.value('1', _('Enabled'));

		s = m.section(form.NamedSection, 'config', 'advanced', _('Advanced Configuration'),
			_('%sWARNING:%s Please make sure to check the %sREADME%s before changing anything in this section! Change any of the settings below with extreme caution!%s')
				.format('<b>', '</b>', readme('#ServiceConfigurationSettings'), '</a>', ''));

		o = s.option(form.DynamicList, 'supported_interface', _('Supported Interfaces'),
			_('Allows to specify the list of interface names to be explicitly supported by the service. Can be useful if your OpenVPN tunnels have dev option other than tun* or tap* or specific use cases of WireGuard servers. See the %sREADME%s for details.')
				.format(readme(''), '</a>'));
		o.optional = false;

		o = s.option(form.DynamicList, 'ignored_interface', _('Ignored Interfaces'),
			_('Allows to specify the list of interface names to be ignored by the service. Can be useful for an OpenVPN server running on OpenWrt device. WireGuard servers, which have a listen_port defined, are handled automatically, do not add those here.See the %sREADME%s for details.')
				.format(readme(''), '</a>'));
		o.optional = false;

		o = s.option(form.ListValue, 'rule_create_option', _('Rule Create option'),
			_('Select Add for -A/add and Insert for -I/Insert.'));
		o.value('add', _('Add'));
		o.value('insert', _('Insert'));
		o.default = 'add';

		o = s.option(form.ListValue, 'icmp_interface', _('Default ICMP Interface'),
			_('Force the ICMP protocol interface.'));
		o.value('', _('No Change'));
		targets.filter(n => n !== 'ignore').forEach(n => o.value(n));
		o.rmempty = true;

		o = s.option(form.Value, 'wan_mark', _('WAN Table FW Mark'),
			_('Starting (Uplink Interface) FW Mark for marks used by the service. High starting mark is used to avoid conflict with SQM/QoS. Change with caution together with') +
			' ' + _('Service FW Mask') + '.');
		o.rmempty = true;
		o.placeholder = '010000';
		o.datatype = 'and(hexstring,maxlength(8))';

		o = s.option(form.Value, 'fw_mask', _('Service FW Mask'),
			_('FW Mask used by the service. High mask is used to avoid conflict with SQM/QoS. Change with caution together with') +
			' ' + _('WAN Table FW Mark') + '.');
		o.rmempty = true;
		o.placeholder = 'ff0000';
		o.datatype = 'and(hexstring,maxlength(8))';

		o = s.option(form.ListValue, 'webui_show_ignore_target', _('Add Ignore Target'),
			_("Adds 'ignore' to the list of interfaces for policies. See the %sREADME%s for details.").format(readme('#IgnoreTarget'), '</a>'));
		o.value('0', _('Disabled'));
		o.value('1', _('Enabled'));
		o.default = '0';
		o.optional = false;

		o = s.option(form.DynamicList, 'webui_supported_protocol', _('Supported Protocols'),
			_('Display these protocols in protocol column in Web UI.'));
		o.optional = false;

		s = m.section(form.GridSection, 'policy', _('Policies'),
			_('Name, interface and at least one other field are required. Multiple local and remote addresses/devices/domains and ports can be space separated. Placeholders below represent just the format/syntax and will not be used if fields are left blank. For more information on options, check the %sREADME%s.')
				.format(readme('#PolicyOptions'), '</a>'));
		s.rowcolors = true;
		s.sortable = true;
		s.anonymous = true;
		s.addremove = true;

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.editable = true;
		o.rmempty = false;

		o = s.option(form.Value, 'name', _('Name'));
		o.rmempty = false;
		o.validate = (sid, v) => /\S/.test(v || '') ? true : expecting(_('non-empty value'));

		o = s.option(form.Value, 'src_addr', _('Local addresses / devices'));
		o.validate = function(sid, v) { const r = checkAddressList(v, true); return r === true ? checkPolicy(this.section, sid, 'src_addr') : r; };
		o.onchange = revalidatePolicy;

		o = s.option(form.Value, 'src_port', _('Local ports'));
		o.placeholder = '0-65535';
		o.validate = (sid, v) => checkPortList(v);
		o.onchange = revalidatePolicy;

		o = s.option(form.Value, 'dest_addr', _('Remote addresses / domains'));
		o.validate = (sid, v) => checkAddressList(v, false);
		o.onchange = revalidatePolicy;

		o = s.option(form.Value, 'dest_port', _('Remote ports'));
		o.placeholder = '0-65535';
		o.validate = (sid, v) => checkPortList(v);
		o.onchange = revalidatePolicy;

		o = s.option(form.ListValue, 'proto', _('Protocol'));
		o.value('', _('all'));
		o.default = '';
		o.textvalue = function(sid) { return this.cfgvalue(sid) || _('all'); };
		const protos = L.toArray(uci.get('pbr', 'config', 'webui_supported_protocol'));
		(protos.length ? protos : [ 'tcp', 'udp', 'tcp udp', 'icmp' ]).forEach(p => {
			if (p !== 'all')
				o.value(p.toLowerCase());
		});
		o.validate = function(sid, v) { return checkPolicy(this.section, sid, 'proto'); };

		o = s.option(form.ListValue, 'chain', _('Chain'));
		o.value('', 'prerouting');
		[ 'forward', 'output' ].forEach(c => o.value(c));
		o.default = '';
		/* 1.1.6 configurations may carry upper-case chain names */
		o.cfgvalue = function(sid) { return (uci.get('pbr', sid, 'chain') || '').toLowerCase(); };
		o.onchange = revalidatePolicy;

		o = s.option(form.ListValue, 'interface', _('Interface'));
		targets.forEach(n => o.value(n));
		/* keep a configured interface that is no longer a target selectable instead of silently replacing it */
		uci.sections('pbr', 'policy').forEach(p => {
			if (p.interface && !(o.keylist ?? []).includes(p.interface))
				o.value(p.interface);
		});
		o.rmempty = false;
		o.validate = function(sid, v) { return v ? checkPolicy(this.section, sid, 'interface') : expecting(_('non-empty value')); };

		s = m.section(form.GridSection, 'dns_policy', _('DNS Policies'),
			_('Name, local address and remote DNS fields are required. Multiple local addresses/devices can be space separated. For more information on options, check the %sREADME%s.')
				.format(readme('#DNSPolicyOptions'), '</a>'));
		s.rowcolors = true;
		s.sortable = true;
		s.anonymous = true;
		s.addremove = true;

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.editable = true;
		o.rmempty = false;

		o = s.option(form.Value, 'name', _('Name'));
		o.rmempty = false;
		o.validate = (sid, v) => /\S/.test(v || '') ? true : expecting(_('non-empty value'));

		o = s.option(form.Value, 'src_addr', _('Local addresses / devices'));
		o.rmempty = false;
		o.validate = (sid, v) => /\S/.test(v || '') ? checkAddressList(v, true, true) : expecting(_('non-empty value'));

		o = s.option(form.Value, 'dest_dns', _('Remote DNS'));
		targets.filter(n => n !== 'ignore').forEach(n => o.value(n));
		o.rmempty = false;
		o.validate = (sid, v) => /\S/.test(v || '') ? checkDnsList(v, targets) : expecting(_('non-empty value'));

		o = s.option(form.Value, 'dest_dns_port', _('Remote DNS Port'));
		o.datatype = 'port';
		o.placeholder = '53';

		s = m.section(form.NamedSection, 'config', 'dscp', _('DSCP Tagging'),
			_('Set DSCP tags (in range between 1 and 63) for specific interfaces. See the %sREADME%s for details.').format(readme('#DSCPTag-BasedPolicies'), '</a>'));
		targets.filter(n => n !== 'ignore').forEach(n => {
			o = s.option(form.Value, n + '_dscp', n.toUpperCase() + ' ' + _('DSCP Tag'));
			o.datatype = 'range(1,63)';
		});

		s = m.section(form.GridSection, 'include', _('Custom User File Includes'),
			_('Run the following user files after setting up but before restarting DNSMASQ. See the %sREADME%s for details.').format(readme('#CustomUserFiles'), '</a>'));
		s.sortable = true;
		s.anonymous = true;
		s.addremove = true;

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.editable = true;
		o.rmempty = false;

		o = s.option(form.Value, 'path', _('Path'));
		o.rmempty = false;
		o.validate = (sid, v) => /^\/\S+$/.test(v || '') ? true : expecting('/…');

		poll.add(L.bind(this.refresh, this), 5);

		return m.render();
	}
});
