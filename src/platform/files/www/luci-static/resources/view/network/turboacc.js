'use strict';
'require view';
'require form';
'require rpc';
'require uci';
'require ui';
'require poll';
'require dom';
'require platform.common as X';

// Status first (one list of features with a state badge each), then the settings in short groups.

function isOn(v) { if (v && typeof v === 'object') v = v.enable; return /^\s*(Y|1|true)\b/.test(String(v)); }
// WAN QoS "sqm" mode writes the sqm-scripts queue turboacc_<name> (cake on the port itself, so PPPoE/VLAN WANs
// on that port are shaped too); other modes switch that queue off. Runs after the form maps were parsed.
function sqmSync(hasSqm) {
 return { checkDepends: function() {}, load: function() { return Promise.resolve(); }, renderContents: function() {},
  parse: function() {
   if (!hasSqm) return Promise.resolve();
   var mine = {};
   uci.sections('switchd', 'wan_qos').forEach(function(w) {
    var id = 'turboacc_' + w['.name'], dev = w.port;
    if (w.mode !== 'sqm' || !dev) return;
    mine[id] = true;
    if (!uci.get('sqm', id)) uci.add('sqm', 'queue', id);
    var v = { enabled: '1', interface: dev, upload: w.upload || '0', download: w.download || '0',
     qdisc: 'cake', script: 'npu.qos', linklayer: 'none', debug_logging: '0', verbosity: '5' };
    Object.keys(v).forEach(function(k) { if (uci.get('sqm', id, k) !== v[k]) uci.set('sqm', id, k, v[k]); });
   });
   uci.sections('sqm', 'queue').forEach(function(q) {
    if (/^turboacc_/.test(q['.name']) && !mine[q['.name']] && q.enabled !== '0') uci.set('sqm', q['.name'], 'enabled', '0');
   });
   return Promise.resolve();
  } };
}
var RULES_PER_PAGE = 10, rulesPage = 0;
// fw4 NAT exemption for traffic into an IPsec tunnel: zone srcnat rules come before the zone's masquerading.
// E() sets a string as HTML, so the placeholder is escaped
var IPSEC_EXEMPT = "config nat\n\toption name 'IPsec-exempt'\n\toption src 'wan'\n\toption dest_ip '&lt;remote subnet&gt;'\n\toption proto 'all'\n\toption target 'ACCEPT'";
function kbps(v) { v = Number(v); return !v ? '—' : v >= 1e6 ? (v / 1e6).toFixed(2) + ' Gbit/s' : v >= 1e3 ? (v / 1e3).toFixed(1) + ' Mbit/s' : v + ' kbit/s'; }

return view.extend({
 load: function() {
  return Promise.all([uci.load('npu'), uci.load('switchd'), uci.load('network'), X.call('board'), X.client(),
   uci.load('sqm').then(function() { return true; }).catch(function() { return false; }), uci.load('firewall')]);
 },
 render: function(data) {
  var board = data[3], hasSqm = data[5]; this.clientIP = data[4];
  ['accel', 'rss', 'brnh', 'ruleev', 'lifmode', 'dscpkeep'].forEach(function(n) { X.ensure('npu', n, n); });

  var m = new form.Map('npu'), qm = new form.Map('switchd'), s, o;

  // One settings block with tabs; options of the rss/brnh/lifmode/ruleev sections via ucisection.
  s = m.section(form.NamedSection, 'accel', 'accel', _('Settings'));
  s.anonymous = true;
  function at(tabName, kind, key, title, section, option) {
   var x = s.taboption(tabName, kind, key, title);
   if (section) { x.ucisection = section; x.ucioption = option || 'enabled'; }
   return x;
  }
  function flagged(x, def, descr) { x.default = def; x.rmempty = false; if (descr) x.description = descr; return x; }
  s.tab('offload', _('NPU offload'));
  flagged(at('offload', form.Flag, 'offload', _('NPU offload')), '1',
   _('Also controls IPsec offload and IPsec tunnel steering. Turning it off rekeys offloaded IPsec tunnels onto the CPU.'));
  o = flagged(at('offload', form.Flag, 'enabled', _('PPPoE and tunnel WAN offload')), '1', _('Supports PPPoE, DS-Lite, MAP-E and IPIP6.'));
  o.depends('offload', '1');
  o = at('offload', form.DynamicList, 'interface', _('WAN interfaces')); o.default = 'auto';
  o.value('auto', _('All supported'));
  uci.sections('network', 'interface').forEach(function(i) { if (i['.name'] !== 'loopback') o.value(i['.name']); });
  o.depends('enabled', '1');
  o.validate = function(sid, value) {
   var a = X.array(value); if (!a.length) a = String(value || '').split(/\s+/);
   return a.every(function(v) { return v === '' || /^[A-Za-z0-9_]+$/.test(v); }) ? true : _('Invalid interface name');
  };
  s.tab('bridge', _('Bridging'));
  flagged(at('bridge', form.Flag, 'brnh_enabled', _('Bridge offload'), 'brnh'), '1');
  flagged(at('bridge', form.Flag, 'lifmode_enabled', _('Bridge membership tracking'), 'lifmode'), '1');
  s.tab('queues', _('Receive queues'));
  flagged(at('queues', form.Flag, 'rss_enabled', 'RSS', 'rss'), '1');
  o = at('queues', form.ListValue, 'rss_mode', _('Hash mode'), 'rss', 'mode'); o.value('queue', _('Queue')); o.value('parser', _('Parser (inner PPPoE header)'));
  o.default = 'parser'; o.depends('rss_enabled', '1');
  o = at('queues', form.Value, 'rss_mask', _('Port mask'), 'rss', 'mask'); o.datatype = 'range(0,' + board.rss_max_mask + ')';
  o.description = _('Range 0–%d.').format(board.rss_max_mask);
  o.default = '31'; o.rmempty = false; o.depends('rss_enabled', '1');
  flagged(at('queues', form.Flag, 'rss_steer', _('IPsec tunnel steering'), 'rss', 'steer'), '1', _('Gives each IPsec tunnel its own receive queue.'));
  s.tab('rules', _('Rule changes'));
  flagged(at('rules', form.Flag, 'ruleev_enabled', _('Offloaded flow recheck'), 'ruleev'), '1', _('Firewall and ipset changes also apply to offloaded connections.'));
  o = at('rules', form.Value, 'ruleev_delay', _('Recheck delay (ms)'), 'ruleev', 'delay_ms'); o.datatype = 'range(0,60000)'; o.default = '200';
  o.description = _('0–60000 ms, 200 ms by default.');
  o.rmempty = false; o.depends('ruleev_enabled', '1');
  flagged(at('rules', form.Flag, 'dscpkeep_enabled', _('Keep DSCP on offloaded flows'), 'dscpkeep'), '1',
   _('Keeps the DSCP set by mangle rules after IPv4 and IPv6 flows are offloaded. ECN is not changed.'));

  // WAN QoS: one row per shaped WAN, edit dialog with the rates.
  s = qm.section(form.GridSection, 'wan_qos', _('WAN QoS'));
  s.anonymous = false; s.addremove = true; s.nodescriptions = true;
  s.modaltitle = function(sid) { return _('WAN QoS') + ' » ' + sid; };
  var front = X.array(board.ports);
  function portName(p) { return (p.panel && p.panel.label) ? p.panel.label.split('/')[0] : p.name; }
  function labelText(x) { x.textvalue = function(sid) { var v = this.cfgvalue(sid); if (v == null) v = this.default; var i = this.keylist.indexOf(String(v)); return i >= 0 ? this.vallist[i] : (v == null || v === '' ? '—' : String(v)); }; return x; }
  o = labelText(s.option(form.ListValue, 'mode', _('Mode')));
  o.value('hardware', _('Hardware'));
  o.value('sqm', hasSqm ? 'SQM (cake)' : _('SQM (not installed)'));
  o.value('off', _('Off'));
  o.default = 'hardware';
  o = labelText(s.option(form.ListValue, 'interface', _('Interface')));
  o.optional = true; o.modalonly = true;
  uci.sections('network', 'interface').forEach(function(i) { if (i['.name'] !== 'loopback') o.value(i['.name']); });
  o = labelText(s.option(form.ListValue, 'port', _('WAN port')));
  front.forEach(function(p) { o.value(p.name, portName(p)); });
  o.rmempty = false;
  o = s.option(form.Value, 'upload', _('Upload (kbit/s)')); o.datatype = 'range(100,10000000)'; o.description = _('Range 100–10000000 kbit/s.');
  o = s.option(form.Value, 'download', _('Download (kbit/s)')); o.datatype = 'range(100,10000000)';
  o.description = _('NPU WAN port: download port required.');
  o = labelText(s.option(form.ListValue, 'download_port', _('Download port')));
  o.optional = true; o.depends('mode', 'hardware'); o.modalonly = true;
  front.forEach(function(p) { o.value(p.name, portName(p)); });
  o = labelText(s.option(form.ListValue, 'priority', _('Priority queuing')));
  o.value('off', _('Off')); o.value('strict', 'SP'); o.value('wrr', 'WRR');
  o.default = 'off'; o.depends('mode', 'hardware'); o.modalonly = true;

  // FullCone NAT: fw4 options (defaults.fullcone, zone fullcone '0' opts a zone out); saving reloads the firewall
  var fc = new form.Map('firewall'), fs;
  fs = fc.section(form.TypedSection, 'defaults', _('FullCone NAT'),
   _('Using FullCone NAT can improve gaming performance effectively'));
  fs.anonymous = true; fs.addremove = false;
  flagged(fs.option(form.Flag, 'fullcone', _('Enable FullCone NAT')), '0');
  o = fs.option(form.MultiValue, '_fullcone_exclude', _('Excluded zones'), _('These zones keep plain masquerading.'));
  var masqZones = uci.sections('firewall', 'zone').filter(function(z) { return z.masq === '1' && z.name; });
  masqZones.forEach(function(z) { o.value(z['.name'], z.name); });
  o.optional = true; o.retain = true; o.depends('fullcone', '1');
  o.cfgvalue = function() { return masqZones.filter(function(z) { return uci.get('firewall', z['.name'], 'fullcone') === '0'; }).map(function(z) { return z['.name']; }); };
  o.write = function(sid, value) {
   var sel = X.array(value);
   masqZones.forEach(function(z) { uci.set('firewall', z['.name'], 'fullcone', sel.indexOf(z['.name']) >= 0 ? '0' : null); });
  };
  o.remove = function() { masqZones.forEach(function(z) { uci.unset('firewall', z['.name'], 'fullcone'); }); };

  this.maps = [m, qm, fc, sqmSync(hasSqm)]; X.installApply(this);

  var rows = {}, ifBox = E('div', {}, X.loading()), tunnelBox = E('div'), qosBox = E('div'), rulesBox = E('div'), alerts = E('div'), brnfAlert = E('div');
  function row(key, title) { rows[key] = E('span', {}, X.loading()); return [title, rows[key]]; }
  var statusList = X.facts([row('offload', _('NPU offload')), row('wan', _('PPPoE and tunnel WANs')), row('brnh', _('Bridge offload')),
   row('rss', _('RSS')), row('steer', _('IPsec tunnel steering')), row('ruleev', _('Rule recheck')), row('usfp', _('NPU fast path')),
   row('leaks', _('Unencrypted IPsec')), row('qos', _('WAN QoS')), row('fullcone', _('FullCone NAT'))]);
  function on(v, caption, tipText) { return v ? X.badge('ok', caption, tipText) : X.badge('off', null, tipText); }

  function refresh() {
   X.call('fullcone_status').then(function(f) {
    var zs = X.array(f.zones), act = zs.filter(function(z) { return z.state === 'active'; }).map(function(z) { return z.name; });
    var idle = zs.filter(function(z) { return z.state !== 'active' && z.state !== 'excluded'; });
    var why = { 'kernel-missing': _('kernel module nft_fullcone not loaded, masquerading kept'),
     'nft-missing': _('nftables without the fullcone statement, masquerading kept'),
     'not-applied': _('not applied, reload the firewall') };
    dom.content(rows.fullcone, !f.enabled ? X.badge('off') : idle.length ? X.badge(f.reason === 'not-applied' ? 'warn' : 'fault', null,
      idle.map(function(z) { return z.name; }).join(' ') + ': ' + (why[f.reason] || f.reason)) :
     act.length ? X.badge('ok', null, act.join(' ')) : X.badge('off', null, _('No zone with masquerading')));
   }).catch(function(e) { dom.content(rows.fullcone, X.badge('unknown', null, e.message)); });
   return Promise.all([X.call('accel_status'), X.call('paths'), X.call('npu_status').catch(function() { return {}; })]).then(function(d) {
    var a = d[0] || {}, p = d[1] || {}, ns = d[2] || {}, st = a.status || {}, mod = a.modules || {}, sum = p.summary || {};
    var ctx = st.contexts || {}, n = Object.keys(ctx).filter(function(k) { return ctx[k].path === 'npu'; }).length;
    var master = String(a.offload) === '1';
    dom.content(rows.offload, on(master, null, st.offload_override ? _('Runtime value differs from configuration') : null));
    dom.content(rows.wan, master && n > 0 ? X.badge('ok', null, _('%d active').format(n)) : on(false));
    dom.content(rows.brnh, on(isOn(mod.brnh)));
    var rss = ns.rss || sum.rss || {};
    dom.content(rows.rss, rss.state === 'active' ? X.badge('ok') : rss.state === 'disabled' || rss.enabled === '0' ? X.badge('off') :
     rss.state === 'pending' ? X.badge('wait') : X.badge('fault', null, rss.error || rss.state));
    var sr = ns.steer || {}, tl = X.array(sr.tunnels), steered = tl.filter(function(t) { return t.state === 'steered'; }).length;
    dom.content(rows.steer, !sr.state ? X.badge('unknown') : sr.enabled === '0' || sr.state === 'off-by-accel-switch' || sr.state === 'board-unsupported' ? X.badge('off') :
     sr.state === 'active' || sr.state === 'idle' ? X.badge('ok', null, tl.length ? _('Steered tunnels: %d/%d').format(steered, tl.length) : null) :
     sr.state === 'pending' || sr.state === 'waiting-npu' ? X.badge('wait') : X.badge('fault', null, sr.error || sr.state));
    dom.content(tunnelBox, tl.length ? X.section(_('IPsec tunnels'), [X.table([_('Peer'), { title: _('Decrypt queue'), align: 'right' }, { title: _('Encrypt queue'), align: 'right' }, _('Status')],
     tl.map(function(t) { return [t.peer, t.dec_queue, t.enc_queue, t.state === 'steered' ? X.badge('ok', null, X.label('steered')) : X.badge('warn', null, [X.label(t.state), X.reasons(t.reason)].filter(Boolean).join(' '))]; }))]) : '');
    dom.content(rows.ruleev, on(isOn(mod.ruleev)));
    var u = sum.usfp || {};
    dom.content(rows.usfp, u.warning ? X.badge('warn', null, _('Restarted after failure') + (u.last_crash && u.last_crash.time ? ' ' + u.last_crash.time.replace('T', ' ') : '')) :
     u.state === 'ok' || u.state === 'running' ? X.badge('ok') : X.badge('unknown'));
    // connections an IPsec policy matched before source NAT, then sent in clear
    var leaks = ns.ipsec_nat_leaks;
    dom.content(rows.leaks, typeof leaks !== 'number' ? X.badge('unknown') : !leaks ? X.badge('ok') : X.badge('warn', null, _('%d connections').format(leaks)));
    dom.content(alerts, leaks > 0 ? E('div', { 'class': 'alert-message warning' }, [
     E('strong', {}, _('IPsec traffic unencrypted after source NAT: %d connections').format(leaks)), E('br'),
     _('Add a NAT rule with action ACCEPT for the remote IPsec subnet under Firewall - NAT Rules, or add this section to /etc/config/firewall, then reload the firewall.'), ' ',
     E('a', { href: L.url('admin/network/firewall/snats') }, _('Firewall - NAT Rules')),
     E('pre', {}, IPSEC_EXEMPT)]) : '');
    // routed interfaces on front ports: path per family, reason in the tooltip
    dom.content(ifBox, X.table([_('Interface'), _('Device'), 'IPv4', 'IPv6'], X.array(p.interfaces).filter(function(i) { return X.array(i.ports).length; }).map(function(i) {
     var c = ctx[i.name] || {}, refused = (st.refused || {})[i.name];
     return [i.name, i.device, X.tip(X.label((i.ipv4 || {}).path), X.reasons(X.array((i.ipv4 || {}).reasons).concat(refused ? [refused] : []))),
      X.tip(X.label((i.ipv6 || {}).path), X.reasons(X.array((i.ipv6 || {}).reasons).concat(c.ipv6_refused ? [c.ipv6_refused] : [], refused ? [refused] : [])))];
    }), _('No interface on front ports')));
    // WAN QoS: what is shaped where, and whether acceleration is kept
    // a port shaped on the NPU (npu.qos) has no PP2 bucket: its hardware rows are left out
    var q = st.qos || {}, qrows = [], superseded = function(port) { return ((q.pp2 || {})[port] || {}).path === 'superseded-by-npu-sqm'; };
    Object.keys(q.pp2 || {}).sort().forEach(function(k) { if (!superseded(k)) qrows.push([k, _('Hardware'), kbps(q.pp2[k].kbps), X.badge('ok')]); });
    Object.keys(q.wan || {}).sort().forEach(function(k) {
     var w = q.wan[k];
     if (w.mode !== 'hardware' || superseded(w.port)) return;
     qrows.push([w.port + (w.interface ? ' (' + w.interface + ')' : ''), _('Hardware'), '↑ ' + kbps(w.upload) + ' ↓ ' + (w.download ? kbps(w.download) : '—'),
      X.badge('ok', null, X.reasons(w.notes))]);
    });
    Object.keys(q.shaped || {}).sort().forEach(function(k) {
     var x = q.shaped[k];
     qrows.push([k, 'CPU', [x.egress, x.ingress].filter(Boolean).join(' / '), x.offload ? X.badge('off', null, X.reasons(x.reason)) : X.badge('ok', null, X.reasons(x.reason))]);
    });
    Object.keys(q.sqm_npu || {}).sort().forEach(function(k) {
     var x = q.sqm_npu[k];
     qrows.push([k, _('NPU shaping'), '↑ ' + kbps(x.up) + ' ↓ ' + kbps(x.down),
      x.state === 'active' ? X.badge('ok', null, X.array(x.warnings).join('; ')) : X.badge('off', null, x.reason)]);
    });
    dom.content(rows.qos, q.error ? X.badge('fault', null, q.error) : qrows.length ? X.badge('ok', null, [_('Shaped ports: %d').format(qrows.length), X.reasons(q.warnings)].filter(Boolean).join(' ')) : X.badge('off'));
    dom.content(qosBox, qrows.length ? X.section(_('WAN QoS status'), [X.table([_('Port'), _('Shaping'), _('Rate'), _('Acceleration')], qrows)]) : '');
    // firewall rules the NPU cannot apply per packet: connections reaching them stay on the CPU
    // one row per rule (nft handle) and element, connections summed
    var groups = {}, order = [];
    X.array(sum.cpu_rules).forEach(function(r) {
     var k = [r.family, r.table, r.chain, r.handle, r.module].join('|');
     if (!groups[k]) { groups[k] = { r: r, conns: 0 }; order.push(k); }
     groups[k].conns += r.connections || 0;
    });
    var crows = order.map(function(k) { var g = groups[k];
     return [g.r.family, g.r.table, g.r.chain, g.r.handle != null ? g.r.handle : '—', g.r.name || '—', g.r.module, g.conns]; });
    var pages = Math.max(1, Math.ceil(crows.length / RULES_PER_PAGE));
    rulesPage = Math.min(rulesPage, pages - 1);
    function showRules() {
     var nav = pages > 1 ? E('div', { 'style': 'text-align:right' }, [
      E('button', { 'class': 'cbi-button', 'disabled': rulesPage === 0 ? '' : null, 'click': function() { rulesPage--; showRules(); } }, '«'), ' ',
      (rulesPage + 1) + ' / ' + pages, ' ',
      E('button', { 'class': 'cbi-button', 'disabled': rulesPage === pages - 1 ? '' : null, 'click': function() { rulesPage++; showRules(); } }, '»')]) : '';
     dom.content(rulesBox, crows.length ? X.section(_('Rules kept on the CPU'), [
      E('p', {}, _('Connections that reach these rules are forwarded by the CPU, so the rules take effect on every packet.')),
      X.table([_('Family'), _('Firewall table'), _('Chain'), { title: _('Rule'), align: 'right' }, _('Name'), _('Match / target'), { title: _('Connections'), align: 'right' }],
       crows.slice(rulesPage * RULES_PER_PAGE, (rulesPage + 1) * RULES_PER_PAGE)), nav]) : '');
    }
    showRules();
    // bridges with front ports whose rules may act on bridged frames (npu.ko brnf verdict); a switch that
    // is on but leaves every such bridge at pass needs no warning
    var hits = [], FAM = { ipv4: 'IPv4', ipv6: 'IPv6', arp: 'ARP' };
    X.array((sum.bridge_nf || {}).bridges).forEach(function(b) {
     if (!b.hardware) return;
     ['ipv4', 'ipv6', 'arp'].forEach(function(f) {
      var v = b[f] || {};
      if (v.state === 'filter') hits.push(_('%s, %s: rule %s').format(b.name, FAM[f], X.ruleText(v.rule)));
      else if (v.state === 'unknown') hits.push(_('%s, %s: no verdict (%s)').format(b.name, FAM[f], v.reason));
     });
     X.array(b.ports).forEach(function(p) { hits.push(_('%s, port %s, %s: rule %s').format(b.name, p.port, FAM[p.family] || p.family, X.ruleText(p.rule))); });
    });
    dom.content(brnfAlert, hits.length ? E('div', { 'class': 'alert-message warning' }, [
     E('strong', {}, _('Firewall rules may act on bridged traffic of hardware bridges')), E('br'),
     _('Bridged traffic of these bridges or ports is forwarded by the NPU per connection or by the CPU, not by the switch ASIC. Limiting the rules to other interfaces restores switch ASIC forwarding.'),
     E('ul', {}, hits.map(function(h) { return E('li', {}, h); }))]) : '');
   }).catch(function(e) {
    // no stale values: like the stock status pages, a failed read shows unknown
    Object.keys(rows).forEach(function(k) { if (k !== 'fullcone') dom.content(rows[k], X.badge('unknown')); });
    [alerts, tunnelBox, qosBox, rulesBox, brnfAlert].forEach(function(n) { dom.content(n, ''); });
    dom.content(ifBox, X.failed(e));
   });
  }
  return Promise.all([m.render(), qm.render(), fc.render()]).then(function(nodes) {
   poll.add(refresh, 5); refresh();
   return E('div', {}, [E('h2', {}, 'TurboACC'), X.boardAlert(board),
    alerts, brnfAlert, X.section(_('Status'), [statusList]), X.section(_('Interfaces'), [ifBox]), tunnelBox, qosBox, rulesBox, nodes[0], nodes[1], nodes[2]]);
  });
 },
 save: function() { return X.save(this.maps); },
 handleSave: function() { return this.save(); },
 handleSaveApply: function() { return this.apply(); },
 handleReset: function() { window.location.reload(); }
});
