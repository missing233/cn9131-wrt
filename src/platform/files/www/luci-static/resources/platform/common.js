'use strict';
'require baseclass';
'require rpc';
'require uci';
'require ui';
'require request';

var methods = {};
['paths', 'ports', 'macs', 'counters', 'l2_status', 'accel_status', 'npu_status', 'board', 'plan_preview', 'management', 'poe_status', 'poe_cycle', 'sfp_status', 'ownership', 'conflicts', 'led_status', 'led_identify', 'led_fault_clear', 'fullcone_status', 'serial_status'].forEach(function(name) {
 // Slow collectors (NPU round trips, several commands) go alone; the rest ride LuCI's batch.
 methods[name] = rpc.declare({ object: 'platform', method: name, nobatch: ['paths', 'ports', 'macs', 'counters', 'plan_preview', 'poe_status', 'poe_cycle', 'sfp_status', 'ownership', 'conflicts', 'led_identify', 'led_fault_clear'].indexOf(name) >= 0,
  params: name === 'plan_preview' ? ['switchd', 'network', 'client'] : name === 'conflicts' ? ['network', 'switchd', 'base'] : name === 'management' ? ['client'] : name === 'poe_cycle' ? ['port'] : name === 'led_identify' ? ['port', 'seconds'] : [],
  expect: { '': {} } });
});
function array(v) { return Array.isArray(v) ? v : []; }

// Forwarding paths: short nouns.
var PATHS = {
 'asic-hardware': _('Switch ASIC'), 'asic-hardware-only': _('Switch ASIC'), 'asic-hardware+cpu': _('Switch ASIC (CPU attached)'),
 'cpu': 'CPU', 'npu-native': 'NPU', 'npu-adapter': 'NPU', 'npu-bond-candidate': _('NPU (bond)'), 'npu-pp2-hw': 'NPU',
 'npu+cpu': _('NPU (CPU attached)'), 'asic-hardware+npu': _('Switch ASIC + NPU'),
 'software': 'CPU', 'unknown': _('Unknown'), 'unmanaged': '—', 'off': '—', 'pending': _('Pending'), 'baseline': '—',
 'asic-snoop': _('Switch ASIC'), 'asic-trunk': _('Switch ASIC'), 'flood': _('Flood'), 'routed': _('Routed (no switching)')
};
// Reason codes from the daemons: one plain sentence each, the raw code after it for support; an empty sentence is not shown.
// Codes with a ":detail" suffix are looked up by the part before the colon.
var REASONS = {
 'flow-offload-not-observed': '', 'device-capability': '', 'hardware-only-domain': '', 'not-queried (use --npu)': '',
 'asic-hw': '', 'asic-queues': '', 'asic-ingress-policer': '', 'npu-pp2-hw': '', 'switch-hardware': '', 'switch-to-router': '', 'stp-bpdu-to-cpu': '',
 'offload-disabled': _('NPU offload: disabled'), 'offload-mode-unknown': _('NPU offload: status unknown'), 'offload-disable-unknown': _('Device offload: status unknown'),
 'address-family-not-configured': _('Address: not configured'), 'address-family-not-in-context': _('Address: not configured'),
 'interface-down': _('Interface: down'), 'interface-up-unknown': _('Interface: status unknown'), 'invalid-interface-record': _('Interface: status unreadable'),
 'device-not-fp-capable': _('Device offload: not supported (device type)'), 'device-offload-disabled': _('Device offload: disabled'), 'device-not-up': _('Device: down'),
 'device-status-missing': _('Device: no status'), 'device-topology-missing': _('Device topology: unknown'), 'fp-capable-unknown': _('Device offload: support unknown'),
 'brnh-disabled': _('Bridge offload: disabled'), 'qinq-or-802.1ad': _('Offload: not supported (QinQ)'),
 'context-not-bound': _('WAN offload: not active'), 'kernel-not-bound': _('WAN offload: not active'), 'kernel-context-unreported': _('WAN offload: status unknown'),
 'kernel-context-mismatch': _('WAN offload: status inconsistent'), 'kernel-family-not-offloadable': _('WAN offload: not supported (address family)'),
 'context-family-invalid': _('WAN offload: status unreadable'), 'context-l3-device-mismatch': _('WAN offload: status inconsistent'), 'context-path-unknown': _('WAN offload: status unknown'),
 'accel-health-unknown-or-stopped': _('Acceleration service: not running'), 'adapter-contexts-exhausted': _('WAN offload: resources exhausted'),
 'unsupported-underlay': _('WAN offload: not supported (underlying device)'), 'policy-blocked': _('Offload: suspended (policy commit failed)'),
 'underlay-enslaved': _('WAN offload: not supported (device is a bridge or bond member)'), 'bridge-without-front-port': _('WAN offload: not supported (no front port in the bridge)'),
 'bridge-without-pvid': _('WAN offload: not supported (bridge without PVID)'), 'bridge-vlans-unreadable': _('WAN offload: status unreadable'),
 'bridge-peer-not-behind-a-port': _('WAN offload: waiting for the peer on a bridge port'),
 'retagged-leg-lif-pending': _('WAN offload: not active (bridge port VLAN not registered in the NPU)'),
 'config-error': _('Configuration: error'), 'stale-status': _('Status: outdated'), 'status-missing': _('Status: not available'), 'service-not-running': _('Service: not running'),
 'bondnh-unavailable': _('Bond offload: status unavailable'), 'member-without-lif': _('Bond offload: not active (non-NPU member ports)'),
 'member-offload-disabled': _('Bond offload: not active (member offload disabled)'), 'queue-id-override': _('Bond offload: not active (queue override)'),
 'bond-mode-not-representable': _('Bond offload: not supported (bond mode)'), 'no-usable-member': _('Bond: no active member'),
 'npu-port': _('Switching: router (NPU port)'), 'npu-direct': _('Switching: router (NPU port)'),
 'npu-l2fwd': '',
 'l2fwd-vlan-device': _('Switching: CPU (stacked VLAN device in the bridge)'), 'l2fwd-bond': _('Switching: CPU (bond mode or members the NPU cannot follow)'), 'npu-restarted': _('NPU: restarted'),
 'l2-disabled': _('Switch control: disabled'), 'l2-disabled-no-readback': _('Switch control: disabled'), 'l2-idle': _('Switch ASIC: no port in use'),
 'l2-idle-no-asic-port-in-use': _('Switch ASIC: no port in use'), 'l2-health-unknown-or-stopped': _('Switch service: not running'), 'l2-status-unverified': _('Switch status: not confirmed'),
 'lif-update-failed': _('Port mode: update failed'), 'linux-vlan-membership-only': _('VLAN: CPU only'),
 'cpu-peer-forwarding-disabled': _('Forwarding: CPU'), 'cpu-path': _('Forwarding: CPU'), 'cpu-only': _('Forwarding: CPU'), 'software': _('Forwarding: CPU'), 'switch-cpu': _('Forwarding: CPU'),
 'hwdom-module-missing': _('Hardware bridging: kernel module missing'), 'hwdom-changed': _('Hardware bridging: updating'), 'hwdom-transition-stage': _('Hardware bridging: updating'),
 'hwdom-marking-disabled': _('Hardware bridging: disabled'), 'hwdom-readback-mismatch': _('Hardware bridging: verification failed (CPU forwarding)'),
 'hwdom-verify-failed': _('Hardware bridging: verification failed (CPU forwarding)'), 'hwdom-status-missing': _('Hardware bridging: status unknown'),
 'asic-drift': _('Switch ASIC: configuration restored (external change)'), 'asic-trap-not-delivered': _('Control frames: not delivered to router'),
 'asic-snoop-needs-igmpv3-mldv2': _('Multicast snooping: not active (IGMPv3/MLDv2 required)'), 'control-to-cpu-unverified': _('Control frames to router: disabled'),
 'lag-changed': _('Link aggregation: updating'), 'lag-status-missing': _('Link aggregation: status unknown'), 'lag-watcher-missing': _('Link aggregation monitor: not running'),
 'not-aggregated': _('Hardware aggregation: inactive (CPU forwarding)'),
 'multicast-status-missing': _('Multicast snooping: status unknown'), 'no-querier': _('Multicast snooping: inactive (no querier), multicast sent to all ports'),
 'no-snoopable-port': _('Multicast snooping: inactive (no port to snoop), multicast sent to all ports'), 'not-running-fail-safe': _('Multicast snooping: stopped (flooding)'),
 'port-carries-cpu-vlans': _('Multicast snooping: limited (port carries router VLANs)'), 'port-shared-with-unsnooped-vlan': _('Multicast snooping: limited (port shared with unsnooped VLAN)'),
 'qos-status-missing': _('QoS: status unknown'), 'invalid-qos-status': _('QoS: status unreadable'), 'port-disabled': _('Port: disabled'), 'not-applied': _('Configuration: not applied'),
 'router-device-missing': _('Router bridge: not present'), 'router-kernel-vlan-unsupported': _('Forwarding: CPU (VLAN configuration)'),
 'router-owns-port': _('Port: in use by router'),
 'router-owns-vid': _('VLAN ID: in use by router, switch VLAN not applied'),
 'router-slot-locked': _('Port: reserved by a locked switch VLAN (router side not applied in the switch chip)'),
 'router-vid-locked': _('VLAN ID: reserved by a locked switch VLAN (router VLAN not applied in the switch chip)'),
 'router-shared-peer': _('Ports: shared with a CPU-only router VLAN (port removed from the switch VLAN)'),
 'switch-vlan-degraded': _('Switch VLAN: one port left. The port stays up but forwards nothing until another port joins.'),
 'router-port-disabled-in-switch': _('Port: unmanaged (in router bridge)'), 'router-port-in-multiple-domains': _('Port: in multiple router bridges'),
 'router-untagged-multi': _('Port: untagged in multiple router VLANs'),
 'stp-fewer-than-two-forwarding': _('Forwarding: CPU (fewer than two STP forwarding ports)'),
 'stp-or-unknown': _('Forwarding: CPU (STP)'), 'stp-participation-unsupported': _('STP: not supported in switch-only VLANs'),
 'stp-unsynced-failsafe': _('Forwarding: CPU (STP state not synchronized)'), 'stp-userspace-fast-transitions': _('Forwarding: CPU (RSTP)'),
 'stp-blocking': _('STP: port blocking'), 'sqm-active': _('Forwarding: CPU (SQM shaping)'), 'npu-shaping': _('Shaping: NPU (SQM)'),
 'superseded-by-npu-sqm': _('Hardware shaping: not applied (NPU shaping on the port)'), 'linux-bond-member': _('Forwarding: CPU (Linux bond member)'),
 'switch-member-not-in-bridge': _('Switch VLAN member: not in router bridge'), 'switch-vid-native-tagged': _('VLAN ID: conflicts with PVID'),
 'switch-vlan-ambiguous-bridge': _('Router bridge: ambiguous'), 'switch-vlan-too-few-members': _('VLAN: fewer than two ports'),
 'network-pending-runtime-verification': _('Status: pending apply'), 'linux-vlan-runtime-verification': _('Status: pending apply'), 'admission-removed': _('Status: removed')
};
// Firewall rule from npu.ko brnf, "<family>:<table>/<chain>/<handle>/<element>" → "inet fw4/forward_lan, handle 12 (reject)".
function ruleText(where) {
 var m = /^([a-z0-9]+):(.+)$/.exec(String(where)), p = m ? m[2].split('/') : [];
 if (p.length < 4 || !/^\d+$/.test(p[p.length - 2])) return String(where);
 return _('%s %s/%s, handle %s (%s)').format(m[1], p[0], p.slice(1, -2).join('/'), p[p.length - 2], p[p.length - 1]);
}
// host-ip-firewall:<place> | :port | :unknown:<why> (switchd, bridge netfilter verdict)
function ipFirewallText(detail) {
 if (detail === 'port') return _('Switch ASIC forwarding: off (firewall rules match the bridged traffic of member ports)');
 if (detail === 'unknown:stale') return _('Switch ASIC forwarding: off (bridge firewall check in progress)');
 if (/^unknown:/.test(detail)) return _('Switch ASIC forwarding: off (bridge firewall check unavailable)');
 return _('Switch ASIC forwarding: off (firewall rule %s may act on bridged traffic)').format(ruleText(detail));
}
function reasonText(code) {
 code = String(code);
 if (code.indexOf('host-ip-firewall:') === 0) return ipFirewallText(code.slice(17));
 var k = Object.prototype.hasOwnProperty.call(REASONS, code) ? code : code.split(':')[0];
 return Object.prototype.hasOwnProperty.call(REASONS, k) ? REASONS[k] : _('Unrecognized reason');
}
// Words used inside tables (roles, MAC entry types, STP states).
var WORDS = {
 'root': _('Root'), 'designated': _('Designated'), 'alternate': _('Alternate'), 'backup': _('Backup'), 'none': '—',
 'blocking': _('Blocking'), 'listening': _('Listening'), 'learning': _('Learning', 'STP port state'), 'forwarding': _('Forwarding'), 'disabled': _('Disabled'),
 'dynamic': _('Dynamic'), 'static': _('Static'), 'local': _('Local', 'MAC entry type'), 'mc-static': _('Multicast'),
 'linux': _('Kernel'), 'asic': _('Switch ASIC'), 'npu': 'NPU', 'router': _('Router'), 'switch': _('Switch'),
 'steered': _('Steered'), 'partial': _('Partly steered'), 'rss': _('RSS')
};
function label(v) {
 if (Object.prototype.hasOwnProperty.call(PATHS, v)) return PATHS[v];
 if (Object.prototype.hasOwnProperty.call(WORDS, v)) return WORDS[v];
 return v;
}
function text(v) {
 if (v == null || v === '') return '—';
 if (Array.isArray(v)) { var t = v.map(text).filter(function(x) { return x !== '' && x !== '—'; }); return t.length ? t.filter(function(x, i) { return t.indexOf(x) === i; }).join(', ') : '—'; }
 if (typeof v === 'string') { var l = label(v); return l === '' ? '—' : l; }
 if (typeof v === 'object') return Object.keys(v).map(function(k) { return k + ': ' + text(v[k]); }).join('; ');
 return String(v);
}
// Tooltip text: "sentence (code)", one per line; null when there is nothing to say.
function reasons(list) {
 var out = [];
 (Array.isArray(list) ? list : list == null || list === '' ? [] : [list]).forEach(function(c) {
  var t = reasonText(c), line = t ? t + ' (' + c + ')' : '';
  if (line && out.indexOf(line) < 0) out.push(line);
 });
 return out.length ? out.join('\n') : null;
}
// Visible reason cell: the sentences, codes in the tooltip.
function why(list) {
 var l = (Array.isArray(list) ? list : list == null || list === '' ? [] : [list]), texts = [];
 l.forEach(function(c) { var t = reasonText(c); if (t && texts.indexOf(t) < 0) texts.push(t); });
 return texts.length ? E('span', { 'data-tooltip': l.join(', '), 'style': 'cursor:help' }, texts.join('; ')) : '—';
}

// Router uses from switchd ownership ("interface wan", "bridge br-lan", "passthrough pppoe"): configured names stay as
// they are; a passthrough kind reads as the feature name.
var PASSTHROUGH = { 'pppoe': _('PPPoE passthrough'), 'ipv4': _('IPv4 passthrough') };
function passthrough(src) {
 var m = /^passthrough (\S+)$/.exec(String(src == null ? '' : src));
 return m && Object.prototype.hasOwnProperty.call(PASSTHROUGH, m[1]) ? PASSTHROUGH[m[1]] : null;
}
function source(src) { return passthrough(src) || src; }

// STP cell: role and port state; a role the daemon cannot tell shows the state alone.
function stpText(stp) {
 if (!stp || !stp.role || stp.role === 'none') return null;
 return stp.role === 'unknown' || stp.role === stp.state ? label(stp.state) : label(stp.role) + ', ' + label(stp.state);
}
// SFF-8472 connector (byte 2) and link lengths (bytes 14-19) from npud sfp_status, one line each.
var SFP_LENGTHS = [['smf_km', 'SMF', 'km'], ['smf_m', 'SMF', 'm'], ['om1_m', 'OM1', 'm'], ['om2_m', 'OM2', 'm'],
 ['om3_m', 'OM3', 'm'], ['om4_m', 'OM4', 'm'], ['copper_m', 'Copper', 'm']];
function sfpMedia(q) {
 var len = q.length || {}, lines = q.connector ? ['Connector ' + q.connector] : [];
 SFP_LENGTHS.forEach(function(x) {
  if (len[x[0]] != null && !(x[0] === 'smf_m' && len.smf_km != null)) lines.push('Length ' + x[1] + ' ' + len[x[0]] + ' ' + x[2]);
 });
 return lines;
}

// Status badges: the only state words the pages use.
var STATES = {
 ok: [_('Normal'), 'success'], off: [_('Disabled'), ''], down: [_('Not connected'), ''],
 fault: [_('Fault'), ''], wait: [_('Starting'), 'notice'], unknown: [_('Unknown'), 'warning'], warn: [_('Warning'), 'warning']
};
function badge(state, caption, tip) {
 var s = STATES[state] || STATES.unknown;
 var attrs = { 'class': 'label' + (s[1] ? ' ' + s[1] : ''), 'style': 'white-space:nowrap' + (state === 'fault' ? ';background-color:var(--error-color-high);color:var(--on-error-color)' : '') };
 if (tip) attrs['data-tooltip'] = tip;
 return E('span', attrs, caption != null ? caption : s[0]);
}
// Cell content with the secondary details in a hover tooltip.
function tip(content, details) {
 return details && content !== '—' ? E('span', { 'data-tooltip': details, 'style': 'cursor:help' }, content) : content;
}

// Native LuCI table. columns: titles, or { title, align: 'right', width }; empty: one sentence.
function table(columns, rows, empty) {
 var cols = columns.map(function(c) { return typeof c === 'object' && c !== null && !c.nodeType ? c : { title: c }; });
 function cell(c, v, tag) {
  var attrs = { 'class': tag === 'th' ? 'th' : 'td', 'data-title': typeof c.title === 'string' ? c.title : null };
  if (c.align === 'right') attrs.style = 'text-align:right;white-space:nowrap';
  if (c.width) attrs.width = c.width;
  return E(tag, attrs, [tag === 'th' ? c.title : (v && v.nodeType ? v : text(v))]);
 }
 var head = E('tr', { 'class': 'tr table-titles' }, cols.map(function(c) { return cell(c, null, 'th'); }));
 var body = rows.length ? rows.map(function(r) { return E('tr', { 'class': 'tr' }, r.map(function(v, i) { return cell(cols[i] || {}, v, 'td'); })); })
  : [E('tr', { 'class': 'tr placeholder' }, E('td', { 'class': 'td', colspan: cols.length }, E('em', {}, empty || _('No entries'))))];
 return E('table', { 'class': 'table' }, [head].concat(body));
}
// Two-column status list (as on Status → Overview).
function facts(rows) {
 return E('table', { 'class': 'table' }, rows.filter(Boolean).map(function(r) {
  return E('tr', { 'class': 'tr' }, [E('td', { 'class': 'td left', 'width': '33%' }, r[0]), E('td', { 'class': 'td left' }, [r[1] && r[1].nodeType ? r[1] : text(r[1])])]);
 }));
}
function section(title, content, descr) {
 return E('div', { 'class': 'cbi-section' }, [title ? E('h3', {}, title) : '', descr ? E('div', { 'class': 'cbi-section-descr' }, descr) : ''].concat(content));
}
function loading() { return E('em', { 'class': 'spinning' }, _('Collecting data...')); }
// Error state: one sentence; the technical message only in the tooltip.
function failed(e) { return E('div', { 'class': 'alert-message warning', 'data-tooltip': e && e.message ? e.message : String(e || '') }, _('Status retrieval failed')); }

function call(name) {
 var args = Array.prototype.slice.call(arguments, 1);
 return methods[name].apply(null, args).then(function(reply) {
  if (reply.ok !== true) throw new Error(reply.error || 'rpc-error');
  return reply.data;
 });
}
function candidate(config) {
 var values = {};
 uci.sections(config).forEach(function(s) { values[s['.name']] = s; });
 return { values: values };
}
function modal(title, body, caption, danger) {
 return new Promise(function(resolve) {
  ui.showModal(title, body.concat([E('div', { 'class': 'right' }, [
   E('button', { 'class': 'btn', click: function() { ui.hideModal(); resolve(false); } }, _('Cancel')), ' ',
   E('button', { 'class': 'btn cbi-button ' + (danger ? 'cbi-button-negative' : 'cbi-button-apply'),
    click: function() { ui.hideModal(); resolve(true); } }, caption)
  ])]));
 });
}
// Sections a page shows for every port but that exist only once something was saved into them.
var lazy = [];
function parse(maps) {
 var added = [];
 lazy.forEach(function(l) { if (!uci.get(l[0], l[2])) { uci.add(l[0], l[1], l[2]); added.push(l); } });
 return maps.reduce(function(task, m) { return task.then(function() { m.checkDepends(); return m.parse(); }); }, Promise.resolve())
  .then(function() {
   added.forEach(function(l) {
    var v = uci.get(l[0], l[2]);
    if (v && !Object.keys(v).some(function(k) { return k.charAt(0) !== '.'; })) uci.remove(l[0], l[2]);
   });
  });
}
function persist(maps) {
 return uci.save().then(function() { return ui.changes.init(); })
  .then(function() { return Promise.all(maps.map(function(m) { return m.load().then(m.renderContents.bind(m)); })); });
}
function preview(client) {
 return call('plan_preview', candidate('switchd'), candidate('network'), client).then(function(p) {
  var changed = array(p.vlans).filter(function(v) { return v.before !== v.after; });
  var body = [E('p', {}, _('Changed ports: %s').format(array(p.affected_ports).join(' ') || '—')),
   table(['VLAN', _('Now'), _('After'), _('Reason')], changed.map(function(v) {
    return [v.scope ? v.scope + ':' + v.vid : v.vid, v.before, v.after, why(v.reasons)];
   }), _('Forwarding paths: unchanged'))];
  if (p.error) body.push(E('div', { 'class': 'alert-message warning' }, p.error));
  var plan = p.plan || {};
  var refused = array((plan.qos || {}).refused);
  if (refused.length) body.push(table([_('Port'), 'QoS', _('Reason')], refused.map(function(q) { return [q.port, q.option, why(q.reason)]; })));
  var own = plan.ownership || {};
  if (array(own.conflicts).length) body.push(table([_('Conflict'), _('Port'), 'VLAN'], array(own.conflicts).map(function(c) { return [why(c.code), c.port, c.vid]; })));
  if (!p.valid) return modal(_('Configuration invalid'), body, _('Close')).then(function() { return false; });
  return modal(_('Change preview'), body, _('Apply')).then(function(ok) {
   if (!ok || !p.management_risk) return ok;
   var m = p.management || {};
   return modal(_('Management connection affected'), [E('p', {}, _('Management port/VLAN: %s').format([m.ip, array(m.ports).join(' ')].filter(Boolean).join(', ') || _('Unknown'))),
    E('p', {}, _('Changes are rolled back automatically if the connection is lost.'))], _('Confirm'), true);
  });
 });
}
return baseclass.extend({
 array: array, text: text, label: label, reasons: reasons, why: why, reasonText: reasonText, ruleText: ruleText, table: table, facts: facts, section: section,
 badge: badge, tip: tip, loading: loading, failed: failed, call: call, stpText: stpText, sfpMedia: sfpMedia, passthrough: passthrough, source: source,
 client: function() {
  return request.get(L.env.cgi_base + '/client-address', { cache: false }).then(function(r) {
   return r.json().address || '';
  }).catch(function() { return ''; });
 },
 // The model is only read from the board; not identifying it is a hardware fault (status lamp red).
 boardAlert: function(board) {
  if (!board || board.known !== false) return '';
  return E('div', { 'class': 'alert-message warning' },
   _('Board model: not identified (%s)').format(board.reason || board.model || '—'));
 },
 // Single sections come with the package defaults; only one removed by hand is staged again here.
 ensure: function(config, type, name) {
  if (!uci.get(config, name)) uci.add(config, type, name);
 },
 // Per-port sections: opening a page stages nothing, a save creates those it writes to.
 lazy: function(config, type, names) {
  names.forEach(function(n) { lazy.push([config, type, n]); });
 },
 // Also the header's "Unsaved changes" entry; always LuCI's apply with rollback.
 installApply: function(owner) {
  // this page previews conflicts itself: skip the conflict check that a preload module wraps around apply
  var nativeApply = this.nativeApply || (this.nativeApply = (ui.changes.apply.unwrapped || ui.changes.apply).bind(ui.changes));
  owner.apply = function() {
   if (owner.applying) return Promise.resolve();
   owner.applying = true;
   return parse(owner.maps)
    .then(function() { return preview(owner.clientIP || ''); })
    .then(function(ok) { if (ok) return persist(owner.maps).then(function() { return nativeApply(true); }); })
    .catch(function(e) { ui.addNotification(null, E('p', {}, [e.message]), 'error'); })
    .finally(function() { owner.applying = false; });
  };
  ui.changes.apply = owner.apply;
 },
 save: function(maps) { return parse(maps).then(function() { return persist(maps); }); }
});
