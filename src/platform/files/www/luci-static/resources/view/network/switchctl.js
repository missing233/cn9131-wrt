'use strict';
'require view';
'require form';
'require rpc';
'require uci';
'require ui';
'require poll';
'require dom';
'require platform.common as X';
'require platform.vlan as V';

// Options go into the section's current tab (s.cur, set by tab()) when it has tabs.
function tab(s, name, title) { if (!s.tabs || !s.tabs[name]) s.tab(name, title); s.cur = name; return s; }
function opt(s, kind, key, title, datatype) {
 var o = s.cur ? s.taboption(s.cur, kind, key, title) : s.option(kind, key, title);
 if (datatype) o.datatype = datatype;
 o.textvalue = function(sid) { var v = this.cfgvalue(sid); if (v == null || v === '') v = this.default; return v == null || v === '' ? '—' : Array.isArray(v) ? v.join(' ') : String(v); };
 return o;
}
function choice(s, key, title, values, optional) {
 var o = opt(s, form.ListValue, key, title);
 if (optional) o.value('', optional === true ? _('Default') : optional);
 values.forEach(function(v) { o.value(Array.isArray(v) ? v[0] : v, Array.isArray(v) ? v[1] : v); });
 // grid cells show the choice's label, not its UCI value
 o.textvalue = function(sid) {
  var v = this.cfgvalue(sid); if (v == null) v = this.default; if (v == null) v = '';
  var i = this.keylist.indexOf(String(v));
  return i >= 0 ? this.vallist[i] : (v === '' ? '—' : String(v));
 };
 return o;
}
function onoff(s, key, title, def) { return choice(s, key, title, [['1', _('On')], ['0', _('Off')]], def ? _('Default (%s)').format(def) : true); }
function flag(s, key, title, def) {
 var o = opt(s, form.Flag, key, title); o.default = def || '0'; o.rmempty = false;
 o.textvalue = form.Flag.prototype.textvalue;
 return o;
}
function portlist(s, key, title, ports, names) {
 var o = opt(s, form.MultiValue, key, title);
 ports.forEach(function(p) { o.value(p.name, names ? names(p) : p.name); });
 o.placeholder = '—';
 o.textvalue = function(sid) { var v = X.array(this.cfgvalue(sid)); return v.length ? v.map(function(x) { var i = this.keylist.indexOf(x); return i >= 0 ? this.vallist[i] : x; }, this).join(' ') : '—'; };
 return o;
}
// Only some rows carry this option (SFP cages, chip ports): the other rows show a dash in the
// grid, and the option is left out of their edit dialog (see modal()).
function only(o, test) {
 o.onlyFor = test;
 ['renderWidget', 'write', 'remove'].forEach(function(f) {
  o[f] = (function(orig) { return function(sid) { return test(sid) ? orig.apply(this, arguments) : (f === 'renderWidget' ? E('span', {}, '—') : undefined); }; })(o[f]);
 });
 o.textvalue = (function(orig) { return function(sid) { return test(sid) ? orig.apply(this, arguments) : '—'; }; })(o.textvalue);
 return o;
}
// Grid section with an edit dialog: title per object, options of other rows (only()) and
// empty tabs dropped from the dialog; extra(o, sid) may drop more.
function modal(s, title, extra) {
 s.modaltitle = title;
 s.addModalOptions = function(ms, sid) {
  ms.children.forEach(function(o) { if ((o.onlyFor && !o.onlyFor(sid)) || (extra && extra(o, sid))) o.disable = true; });
  if (ms.tab_names) ms.tab_names = ms.tab_names.filter(function(t) { return ms.children.some(function(o) { return o.tab === t && !o.disable && o.modalonly !== false; }); });
 };
 return s;
}
// Live cell (filled by the status poll): rendered as a node in the grid, not in the dialog.
function readonly(s, key, title, render) {
 var o = opt(s, form.DummyValue, key, title);
 o.renderWidget = function(sid) { return render(sid); };
 o.editable = true; o.modalonly = false;
 return o;
}
function svgElement(tag, attrs, content) {
 var n = document.createElementNS('http://www.w3.org/2000/svg', tag);
 Object.keys(attrs || {}).forEach(function(k) { n.setAttribute(k, attrs[k]); });
 if (content != null) n.textContent = content;
 return n;
}
// SFP and SFP+ cages: on the switch chip (XGS136 F1/F2) or NPU-direct (XGS138 F1/F2)
function isCage(p) { return p.media === 'sfp' || p.media === 'sfp+'; }
function panel(board, jump, tip) {
 var layout = board.panel || {}, ports = X.array(board.ports), w = layout.width || 1620, h = layout.height || 230;
 var svg = svgElement('svg', { viewBox: '0 0 ' + w + ' ' + h, width: '100%', role: 'group', 'aria-label': _('Front panel'), 'class': 'hw-panel' });
 svg.appendChild(svgElement('style', {}, '.hw-jack{cursor:pointer}.hw-jack:hover rect.jack,.hw-jack.sel rect.jack{stroke:#0069d6;stroke-width:2.5}.hw-panel text{font-family:Arial,Helvetica,sans-serif}'));
 X.array(layout.shapes).forEach(function(sh) { svg.appendChild(svgElement(sh.tag, sh.a || {}, sh.text)); });
 ports.forEach(function(p, i) {
  var pos = p.panel || { x: 20 + i * 80, y: 46, top: true }, x = pos.x, y = pos.y, solo = pos.solo === true, top = solo || pos.top !== false, sfp = isCage(p);
  var g = svgElement('g', { 'class': 'hw-jack', tabindex: 0, role: 'button', 'aria-label': p.name, 'data-hw-jack': p.name });
  g.appendChild(svgElement('rect', { 'class': 'jack', x: x, y: y, width: 66, height: 56, rx: sfp ? 2 : 3, fill: sfp ? '#2b2d31' : '#2f3236', stroke: sfp ? '#8a8f96' : '#1f2124' }));
  if (sfp) {
   // stacked SFP cage as on the rear panel: dark cage, port opening with guide rails and contact block,
   // EMI fingers on the outer edge; a metal bar between the two ports carries each port's link light pipe,
   // a triangle pointing at its port, the two side by side in the middle (the upper port draws the bar)
   g.appendChild(svgElement('rect', { x: x + 5, y: y + 5, width: 56, height: 46, fill: '#121316' }));
   g.appendChild(svgElement('rect', { x: x + 8, y: y + 9, width: 3, height: 38, fill: '#2c2e33' }));
   g.appendChild(svgElement('rect', { x: x + 55, y: y + 9, width: 3, height: 38, fill: '#2c2e33' }));
   g.appendChild(svgElement('rect', { x: x + 15, y: top ? y + 31 : y + 7, width: 36, height: 18, rx: 1, fill: '#23252a' }));
   for (var c = 0; c < 6; c++)
    g.appendChild(svgElement('rect', { x: x + 19 + c * 5, y: top ? y + 34 : y + 10, width: 2, height: 12, fill: '#3b3e44' }));
   for (var f = 0; f < 3; f++)
    g.appendChild(svgElement('rect', { x: x + 12 + f * 19, y: top ? y : y + 54, width: 6, height: 2, fill: '#c9ccd1' }));
   if (solo) {
    // single cage: a light pipe below each lower corner; left green link, right amber with a 10G link
    g.appendChild(svgElement('rect', { x: x - 16, y: y + 58, width: 10, height: 5, fill: '#6b6f75', 'data-hw-led': p.name, 'data-hw-led-kind': 'link' }));
    g.appendChild(svgElement('rect', { x: x + 72, y: y + 58, width: 10, height: 5, fill: '#6b6f75', 'data-hw-led': p.name, 'data-hw-led-kind': 'sfp-speed' }));
   } else {
    if (top)
     g.appendChild(svgElement('rect', { x: x - 1, y: y + 56, width: 68, height: 22, fill: '#d3d6da', stroke: '#9aa0a6' }));
    var my = top ? y + 67 : y - 11, cx = top ? x + 27 : x + 39;
    g.appendChild(svgElement('polygon', { points: top ? [cx - 5, my + 4, cx + 5, my + 4, cx, my - 5].join(' ') : [cx - 5, my - 4, cx + 5, my - 4, cx, my + 5].join(' '),
     fill: '#6b6f75', stroke: '#4a4d52', 'data-hw-led': p.name, 'data-hw-led-kind': 'link' }));
   }
  } else {
   var ly = top ? y + 3 : y + 47;
   g.appendChild(svgElement('rect', { x: x + 21, y: top ? y + 38 : y + 4, width: 24, height: 14, fill: '#1a1b1d' }));
   g.appendChild(svgElement('rect', { x: x + 4, y: ly, width: 12, height: 6, fill: '#6b6f75', 'data-hw-led': p.name, 'data-hw-led-kind': 'link' }));
   g.appendChild(svgElement('rect', { x: x + 50, y: ly, width: 12, height: 6, fill: '#6b6f75', 'data-hw-led': p.name, 'data-hw-led-kind': 'speed' }));
  }
  g.appendChild(svgElement('text', { x: x + 33, y: top ? y - 8 : y + 74, 'text-anchor': 'middle', 'font-size': 14, fill: '#444' }, pos.label || p.name));
  function go() {
   svg.querySelectorAll('.hw-jack.sel').forEach(function(n) { n.classList.remove('sel'); });
   g.classList.add('sel'); jump('ports', p.name);
  }
  if (tip) {
   g.addEventListener('mouseenter', function(e) { tip.show(p.name, e); });
   g.addEventListener('mousemove', function(e) { tip.move(e); });
   g.addEventListener('mouseleave', function() { tip.hide(); });
   g.addEventListener('focus', function() { var r = g.getBoundingClientRect(); tip.show(p.name, { clientX: r.right, clientY: r.bottom }); });
   g.addEventListener('blur', function() { tip.hide(); });
  }
  g.addEventListener('click', go);
  g.addEventListener('keydown', function(e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
  svg.appendChild(g);
 });
 if (layout.com) {
  // COM jack: an RJ45 console plug is drawn while a cable is detected; the hover card has the parameters
  var c = layout.com, cg = svgElement('g', { 'class': 'hw-com', tabindex: 0, role: 'img', 'aria-label': 'COM' });
  var plug = svgElement('g', { 'data-hw-com-plug': '', visibility: 'hidden' });
  plug.appendChild(svgElement('rect', { x: c.x + 10, y: c.y + 6, width: c.width - 20, height: c.height - 12, rx: 2, fill: '#c6d0dc', stroke: '#7f8b99' }));
  for (var k = 0; k < 8; k++) plug.appendChild(svgElement('rect', { x: c.x + 15 + k * 5, y: c.y + 9, width: 2, height: 9, fill: '#c9a227' }));
  plug.appendChild(svgElement('rect', { x: c.x + 24, y: c.y + c.height - 14, width: c.width - 48, height: 8, fill: '#9aa6b4' }));
  cg.appendChild(plug);
  cg.appendChild(svgElement('rect', { x: c.x, y: c.y, width: c.width, height: c.height, fill: 'transparent' }));
  if (tip) {
   cg.addEventListener('mouseenter', function(e) { tip.show('COM', e); });
   cg.addEventListener('mousemove', function(e) { tip.move(e); });
   cg.addEventListener('mouseleave', function() { tip.hide(); });
   cg.addEventListener('focus', function() { var r = cg.getBoundingClientRect(); tip.show('COM', { clientX: r.right, clientY: r.bottom }); });
   cg.addEventListener('blur', function() { tip.hide(); });
  }
  svg.appendChild(cg);
 }
 return svg;
}
// Panel LEDs after the Sophos port lamp table: link green; speed lamp dark at 10M, green at 100M,
// amber at 1G, amber blinking at 2.5G and above; grey without link. Stacked SFP cages have the link lamp
// only (their speed is in the hover card); a single NPU cage (XGS138) also has a speed lamp (agent.so, as switchd
// sets it): amber at 10G, amber blinking at 2.5G as the copper ports (agent.so SFP_BLINK_MS = this animate's half
// period), green at 1G, dark otherwise.
function panelLeds(root, port) {
 root.querySelectorAll('[data-hw-led="' + port.name + '"]').forEach(function(n) {
  var up = port.link === true, kind = n.getAttribute('data-hw-led-kind'), sp = Number(port.speed);
  var fast = up && (kind === 'speed' ? sp >= 2500 : kind === 'sfp-speed' && sp === 2500), blink = n.querySelector('animate');
  if (kind === 'sfp-speed') n.setAttribute('fill', up && sp >= 2500 ? '#f0ad4e' : up && sp === 1000 ? '#6fe06f' : '#6b6f75');
  else n.setAttribute('fill', !up ? '#6b6f75' : kind === 'link' ? '#6fe06f' : sp >= 1000 ? '#f0ad4e' : sp === 100 ? '#6fe06f' : '#6b6f75');
  if (fast && !blink)
   n.appendChild(svgElement('animate', { attributeName: 'opacity', values: '1;0.15', keyTimes: '0;0.5', calcMode: 'discrete', dur: '2s', repeatCount: 'indefinite' }));
  else if (!fast && blink)
   n.removeChild(blink);
 });
}
function speedText(sp) { sp = Number(sp); return sp >= 1000 ? (sp / 1000) + 'G' : sp > 0 ? sp + 'M' : ''; }

return view.extend({
 load: function() { return Promise.all([uci.load('switchd'), uci.load('network'), X.call('board'), X.client()]); },
 render: function(data) {
  var self = this, board = data[2], ports = X.array(board.ports), asic = ports.filter(function(p) { return p.kind === 'asic'; });
  this.clientIP = data[3]; this.maps = []; this.latest = {}; this.samples = {};
  X.ensure('switchd', 'l2', 'l2');
  X.ensure('switchd', 'led', 'led');
  X.lazy('switchd', 'port', ports.map(function(p) { return p.name; }));
  var panes = {}, group = E('div');
  var root = E('div', {}, [E('h2', {}, _('Switch')), X.boardAlert(board), group]);
  function jump(tab, port) {
   var a = root.querySelector('.cbi-tabmenu [data-tab="' + tab + '"] a'); if (a) a.click();
   if (port) {
    var r = panes[tab].querySelector('[data-section-id="' + port + '"]');
    if (r) { r.scrollIntoView({ block: 'center' }); var input = r.querySelector('input'); if (input) input.focus(); }
   }
  }
  function pane(id, title, content) {
   panes[id] = E('div', { 'class': 'cbi-section-node', 'data-tab': id, 'data-tab-title': title }, content || []);
   group.appendChild(panes[id]); return panes[id];
  }
  function map() { var m = new form.Map('switchd'); self.maps.push(m); return m; }
  // one grid row per port, port label first, edit dialog for the details
  function portsGrid(m, title, list, descr) {
   var s = m.section(form.GridSection, 'port', title, descr); s.anonymous = true; s.addremove = false; s.nodescriptions = true;
   s.cfgsections = function() { return list.map(function(p) { return p.name; }); };
   // the edit dialog needs the section; ports nobody configured have none yet
   s.renderMoreOptionsModal = function(sid) {
    X.ensure('switchd', 'port', sid);
    return form.GridSection.prototype.renderMoreOptionsModal.apply(this, arguments);
   };
   readonly(s, '_port', _('Port'), function(sid) { return E('strong', {}, shortNameOf(sid)); });
   return s;
  }
  function bytes(n) { if (typeof n !== 'number') return '—'; var u = ['B', 'KB', 'MB', 'GB', 'TB'], i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return (i ? n.toFixed(1) : n) + ' ' + u[i]; }
  function bits(n) { if (typeof n !== 'number') return '—'; return n >= 1e9 ? (n / 1e9).toFixed(2) + ' Gbit/s' : n >= 1e6 ? (n / 1e6).toFixed(1) + ' Mbit/s' : n >= 1e3 ? (n / 1e3).toFixed(0) + ' kbit/s' : n + ' bit/s'; }
  function portOf(name) { return ports.filter(function(x) { return x.name === name; })[0]; }
  function shortName(p) { return (p.panel && p.panel.label) ? p.panel.label.split('/')[0] : p.name.replace(/^Port/, ''); }
  function shortNameOf(name) { var p = portOf(name); return p ? shortName(p) : name; }
  function shortPorts(list) {
   list = X.array(list);
   return ports.filter(function(p) { return list.indexOf(p.name) >= 0; }).map(shortName).join(' ');
  }
  function isSfp(name) { var p = portOf(name); return !!(p && isCage(p)); }
  // what a cage offers comes from the board (sfp.serdes on switch cages, sfp.speeds on NPU cages, sfp.an)
  function sfpCaps(name, key) { var p = portOf(name), l = p && isCage(p) && p.sfp ? X.array(p.sfp[key]).map(String) : []; return l.length ? l : null; }
  function hasLed(name) { var p = portOf(name); return !!(p && p.led); }
  var sfpPorts = ports.filter(isCage);
  function isAsic(name) { var p = portOf(name); return !!(p && p.kind === 'asic'); }
  // live cells: filled by the status poll
  function live(name, field) { return E('span', { 'data-hw-port': name, 'data-hw-field': field }, '—'); }
  function linkBadge(port, admin) {
   if (admin === false) return X.badge('off');
   if (!port || port.link == null || port.link === 'unknown') return X.badge('unknown');
   return port.link === true ? X.badge('ok', speedText(port.speed) || _('Connected')) : X.badge('down');
  }

  // Port hover card on the front panel (same style as the stock port status tooltips).
  self.portInfo = {}; self.portStats = {}; self.poe = {}; self.sfp = {}; self.com = {};
  var SFP_WARN = { 'eeprom-checksum-base': _('EEPROM checksum error'), 'eeprom-checksum-ext': _('EEPROM checksum error'),
   'eeprom-unrecognised': _('Unrecognized EEPROM'), '100m-not-supported': _('100M modules are not supported'),
   'speed-not-supported': _('Unsupported module') };
  function sfpText(name) {
   var q = self.sfp[name];
   if (!q) return '—';
   if (!q.present) return _('No module');
   return [q.vendor, q.pn].filter(Boolean).join(' ') || _('Unknown module');
  }
  /* SFF-8472 transceiver codes (bytes 3-10, as in ethtool): Ethernet and cable bits only */
  var SFP_CODES = [[0, 0x80, '10GBASE-ER'], [0, 0x40, '10GBASE-LRM'], [0, 0x20, '10GBASE-LR'], [0, 0x10, '10GBASE-SR'],
   [3, 0x80, 'BASE-PX'], [3, 0x40, 'BASE-BX10'], [3, 0x20, '100BASE-FX'], [3, 0x10, '100BASE-LX/LX10'],
   [3, 0x08, '1000BASE-T'], [3, 0x04, '1000BASE-CX'], [3, 0x02, '1000BASE-LX'], [3, 0x01, '1000BASE-SX'],
   [5, 0x04, 'passive cable'], [5, 0x08, 'active cable']];
  function sfpDetails(name, duplex) {
   var q = self.sfp[name], d = q && q.ddm;
   if (!q || !q.present) return null;
   var lines = [];
   if (q.serdes) {
    var mode = 'SERDES ' + String(q.serdes).toUpperCase() + '(' + (duplex ? duplex + ' duplex, ' : '') + 'autoneg ' + (q.an ? 'on' : 'off') + ')';
    lines.push(X.array(q.warnings).indexOf('2500base-x-experimental') >= 0 ? _('Experimental: %s').format(mode) : mode);
   }
   var comp = String(q.compliance || ''), types = /^[0-9a-f]{16}$/i.test(comp) ? SFP_CODES.filter(function(c) {
    return parseInt(comp.substr(c[0] * 2, 2), 16) & c[1]; }).map(function(c) { return c[2]; }) : [];
   var decl = types.concat(q.wavelength ? [q.wavelength + ' nm'] : [], q.bitrate_mbd ? [q.bitrate_mbd + ' MBd'] : []);
   if (decl.length) lines.push('EEPROM ' + decl.join(', '));
   lines = lines.concat(X.sfpMedia(q));
   if (q.vendor) lines.push('Vendor ' + q.vendor);
   if (q.pn) lines.push('PN ' + q.pn + (q.rev ? ' rev ' + q.rev : ''));
   if (q.sn) lines.push('SN ' + q.sn);
   var dc = String(q.date || '').match(/^(\d\d)(\d\d)(\d\d)/);
   if (dc) lines.push('Date 20' + dc[1] + '-' + dc[2] + '-' + dc[3]);
   if (d && d.temp_c != null) lines.push('Temperature ' + d.temp_c + ' °C');
   if (d && d.vcc_v != null) lines.push('Voltage ' + d.vcc_v + ' V');
   if (d && d.bias_ma != null) lines.push('Bias ' + d.bias_ma + ' mA');
   if (d && d.tx_dbm != null) lines.push('Tx ' + d.tx_dbm + ' dBm');
   if (d && d.rx_dbm != null) lines.push('Rx ' + d.rx_dbm + ' dBm');
   /* vendor SERDES rewrites are undone by the SFP service; the count stays in npud sfp_status (drift) */
   X.array(q.warnings).forEach(function(w) { if (w !== 'serdes-rewritten-by-vendor' && w !== '2500base-x-experimental') lines.push(SFP_WARN[w] || w); });
   return lines.join('\n');
  }
  function poeText(q) {
   if (!q) return null;
   return q.delivering ? _('Normal') + (q.power_w != null ? ', ' + q.power_w + ' W' : '') : q.enabled === false ? _('Disabled') : _('Not connected');
  }
  var tipEl = E('div', { 'class': 'cbi-tooltip', 'style': 'position:absolute;left:-10000px;top:0;pointer-events:none;white-space:nowrap;z-index:1000' });
  var panelBox = E('div', { 'style': 'position:relative' });
  var tip = {
   name: null,
   render: function() {
    if (!this.name) return;
    if (tip.name === 'COM') {
     var c = self.com || {};
     var flow = c.baud == null ? '—' : [c.rtscts ? 'RTS/CTS' : null, c.xon || c.xoff ? 'XON/XOFF' : null].filter(Boolean).join(' + ') || _('None');
     var rows = [[_('Cable'), c.cable === 'connected' ? _('Connected') : c.cable ? _('Not detected') : '—'],
      [_('Parameters'), c.baud ? c.baud + ' ' + (c.data_bits || '?') + ({ none: 'N', odd: 'O', even: 'E' }[c.parity] || '?') + (c.stop_bits || '?') : '—'],
      [_('Flow control'), flow], [_('Control lines'), X.array(c.signals).join(' ') || '—'],
      ['↓ / ↑', c.rx == null ? '—' : bytes(c.rx) + ' / ' + bytes(c.tx)]];
     dom.content(tipEl, [E('strong', {}, 'COM' + (c.device ? ' (' + c.device + ')' : ''))].concat(rows.reduce(function(a, l) {
      return a.concat([E('br'), l[0] + ': ', X.text(l[1])]);
     }, [])));
     return;
    }
    var p = portOf(tip.name) || { name: tip.name }, i = self.portInfo[tip.name] || {}, st = self.portStats[tip.name] || {};
    var desc = uci.get('switchd', tip.name, 'description');
    var lines = [desc ? [_('Description'), E('span', {}, desc)] : null, [_('Link'), i.linkText], ['VLAN', i.members], [_('L2 forwarding'), i.l2Text], [_('L3 forwarding'), i.l3Text],
     ['↓ / ↑', bytes(st.rx) + ' / ' + bytes(st.tx) + (typeof st.rxRate === 'number' ? '  (' + bits(st.rxRate) + ' / ' + bits(st.txRate) + ')' : '')],
     [_('Errors') + ' / ' + _('Drops'), (st.errors == null ? '—' : st.errors) + ' / ' + (st.drops == null ? '—' : st.drops)],
     i.stp ? [_('STP'), i.stp] : null, p.poe ? ['PoE', poeText(self.poe[tip.name])] : null, isCage(p) ? [_('Module'), sfpText(tip.name)] : null];
    dom.content(tipEl, [E('strong', {}, shortName(p) + ' (' + p.name + ')')].concat(lines.filter(Boolean).reduce(function(a, l) {
     return a.concat([E('br'), l[0] + ': ', l[1] && l[1].nodeType ? l[1] : X.text(l[1])]);
    }, [])));
   },
   show: function(name, e) { this.name = name; this.render(); this.move(e); tipEl.style.opacity = '1'; },
   move: function(e) { var r = panelBox.getBoundingClientRect(); tipEl.style.left = (e.clientX - r.left + 14) + 'px'; tipEl.style.top = (e.clientY - r.top + 14) + 'px'; },
   hide: function() { this.name = null; tipEl.style.opacity = '0'; tipEl.style.left = '-10000px'; }
  };
  panelBox.appendChild(panel(board, jump, tip)); panelBox.appendChild(tipEl);

  // ---- Overview
  var alerts = E('div'), portTable = E('div', {}, X.loading()), ifTable = E('div', {}, X.loading());
  pane('overview', _('Overview'), [alerts, X.section(null, [panelBox]), X.section(_('Ports'), [portTable]), X.section(_('Interfaces'), [ifTable])]);

  // ---- Ports: switch control (tabs), port grid with edit dialog, LEDs
  var m = map(), s, o;
  s = m.section(form.NamedSection, 'l2', 'l2', _('Switch control'));
  tab(s, 'general', _('General settings'));
  flag(s, 'enabled', _('Enable'), '1');
  o = choice(s, 'mode', _('Configuration mode'), [['auto', _('Automatic')], ['manual', _('Manual')]]); o.default = 'auto'; o.rmempty = true;
  o.description = _('Automatic mode follows the bridges and VLANs in Network → Interfaces.');
  tab(s, 'offload', _('Hardware forwarding'));
  onoff(s, 'router_hardware', _('Hardware forwarding'), _('On'));
  portlist(s, 'disabled', _('Unmanaged ports'), asic, shortName);
  s = portsGrid(m, _('Ports'), ports);
  modal(s, function(sid) { return _('Port %s').format(shortNameOf(sid)); });
  tab(s, 'general', _('General settings'));
  o = opt(s, form.Value, 'description', _('Description'), 'maxlength(64)');
  o.validate = function(sid, v) { return /[\x00-\x1f\x7f]/.test(v) || new TextEncoder().encode(v).length > 64 ? _('Up to 64 bytes, no control characters') : true; };
  flag(s, 'enabled', _('Enable'), '1');
  readonly(s, '_link', _('Link'), function(n) { return live(n, 'link'); });
  readonly(s, '_members', 'VLAN', function(n) { return live(n, 'members'); });
  tab(s, 'sfp', 'SFP');
  // a cage shows an option only when the board lists it, and only the values listed ('auto' always)
  // fits(sid, value): a further filter (the module's own modes); the saved value always stays listed
  function perCage(o, key, fits) {
   // 'auto' is the absence of the option
   o.write = function(sid, v) { if (v === 'auto') uci.unset('switchd', sid, this.option); else uci.set('switchd', sid, this.option, v); };
   o.remove = function(sid) { uci.unset('switchd', sid, this.option); };
   only(o, function(n) { return !!sfpCaps(n, key); });
   o.renderWidget = (function(orig) { return function(sid, idx, cfgvalue) {
    var keep = sfpCaps(sid, key) || [], k = this.keylist, v = this.vallist, cur = cfgvalue;
    this.keylist = []; this.vallist = [];
    k.forEach(function(x, i) {
     if (x === 'auto' || x === cur || (keep.indexOf(x) >= 0 && (!fits || fits(sid, x)))) { this.keylist.push(x); this.vallist.push(v[i]); }
    }, this);
    try { return orig.apply(this, arguments); } finally { this.keylist = k; this.vallist = v; }
   }; })(o.renderWidget);
   o.default = 'auto'; o.rmempty = true; o.modalonly = true;
   return o;
  }
  perCage(choice(s, 'sfp_serdes', _('Interface mode'), [['auto', _('Automatic')], ['1000base-x', '1000BASE-X'], ['sgmii', 'SGMII'], ['2500base-x', '2500BASE-X']]), 'serdes');
  // manual speeds a plugged module declares in its EEPROM (npud module_interfaces, as upstream sfp_parse_support);
  // 1000 is always offered, and with no module known the cage's own list stands
  var SPEED_IF = { '10000': '10gbase-r', '2500': '2500base-x' };
  perCage(choice(s, 'sfp_speed', _('Speed'), [['auto', _('Automatic')], ['10000', '10 Gbit/s'], ['2500', '2.5 Gbit/s'], ['1000', '1 Gbit/s']]), 'speeds',
   function(sid, x) { var m = X.array((sfpSpeed(sid) || {}).module_interfaces); return !SPEED_IF[x] || !m.length || m.indexOf(SPEED_IF[x]) >= 0; });
  perCage(choice(s, 'sfp_an', _('Auto-negotiation'), [['auto', _('Automatic')], ['on', _('On')], ['off', _('Off')]]), 'an');
  // NPU cages: the speed npud runs (npud sfp_status ports[].speed)
  var SPEED_WARN = { '2500base-x-unavailable': _('2.5 Gbit/s unavailable'), 'module-not-supported': _('Module not supported by this port'),
   'speed-mismatch': _('Link speed differs from the setting') };
  function sfpSpeed(n) { var q = self.sfp[n]; return q && q.speed; }
  function speedState(sid, field) {
   var sp = sfpSpeed(sid);
   if (!sp) return '—';
   if (field === 'link') return sp.link_speed ? (sp.link_autoneg ? _('%s, auto-negotiation on') : _('%s, auto-negotiation off')).format(speedText(sp.link_speed)) : _('No link');
   if (field === 'source') return { auto: _('Automatic'), manual: _('Manual'), forced: _('Network device settings') }[sp.source] || '—';
   var w = X.array(sp.warnings).map(function(x) { return SPEED_WARN[x] || x; });
   return w.length ? w.join(', ') : '—';
  }
  [['_sfp_link', _('Current link')], ['_sfp_source', _('Source', 'Speed source')], ['_sfp_warnings', _('Warning')]].forEach(function(d) {
   var f = d[0].slice(5);
   o = only(opt(s, form.DummyValue, d[0], d[1]), function(n) { return !!sfpCaps(n, 'speeds'); });
   o.modalonly = true;
   o.cfgvalue = function(sid) { return speedState(sid, f); };
  });
  o = only(choice(s, 'sfp_tx_disable', _('Laser when port disabled'), [['auto', _('Automatic')], ['never', _('On')], ['vendor', _('Off')]]), isSfp);
  o.default = 'auto'; o.rmempty = true; o.modalonly = true;
  function identify(port, secs) {
   return X.call('led_identify', port, secs).then(function() {
    ui.addNotification(null, E('p', {}, (port === 'all' ? _('All ports') : shortNameOf(port)) + ': ' + _('LEDs flash for %d s').format(secs)));
   }).catch(function(e) { ui.addNotification(null, E('p', {}, e.message), 'danger'); });
  }
  readonly(s, '_module', 'SFP', function(n) { return isSfp(n) ? live(n, 'module') : E('span', {}, '—'); });
  readonly(s, '_led_identify', _('LED'), function(n) {
   return hasLed(n) ? E('button', { 'class': 'btn cbi-button', click: ui.createHandlerFn(null, function() { return identify(n, 60); }) }, _('Locate')) : E('span');
  });
  var ledState = E('span', {}, '—');
  function ledRefresh() {
   return X.call('led_status').then(function(d) {
    var st = d && d.status_led;
    self.ledFault = !!(st && st.module && st.fault);
    dom.content(ledState, !st || !st.module ? X.badge('unknown') : st.fault ? X.badge('fault') : X.badge('ok'));
   }).catch(function(e) { dom.content(ledState, X.badge('unknown', null, e.message)); });
  }
  function clearFault() {
   return X.call('led_fault_clear').then(ledRefresh).then(function() { return stateRefresh(); })
    .catch(function(e) { ui.addNotification(null, E('p', {}, e.message), 'danger'); });
  }
  function hhmm(sid, v) { return v === '' || v == null || /^([01]?[0-9]|2[0-3]):[0-5][0-9]$/.test(v) ? true : _('Expecting: %s').format('HH:MM'); }
  s = m.section(form.NamedSection, 'led', 'led', _('LED'));
  tab(s, 'status', _('Status LED'));
  readonly(s, '_led_state', _('Status LED'), function() { return ledState; });
  readonly(s, '_led_actions', ' ', function() {
   return E('span', {}, [
    E('button', { 'class': 'btn cbi-button', click: ui.createHandlerFn(null, function() { return identify('all', 60); }) }, _('Locate all ports')), ' ',
    E('button', { 'class': 'btn cbi-button', click: ui.createHandlerFn(null, clearFault) }, _('Clear fault'))]);
  });
  tab(s, 'night', _('Night mode'));
  flag(s, 'night_mode', _('Night mode'), '0');
  o = opt(s, form.Value, 'night_start', _('Start time')); o.placeholder = '22:00'; o.validate = hhmm; o.depends('night_mode', '1');
  o = opt(s, form.Value, 'night_end', _('End time')); o.placeholder = '07:00'; o.validate = hhmm; o.depends('night_mode', '1');
  o = choice(s, 'night_status', _('Status LED at night'), [['fault', _('Faults only')], ['off', _('Off')]]); o.default = 'fault'; o.depends('night_mode', '1');
  pane('ports', _('Ports')); var portMap = m;

  // ---- VLANs: router-owned (read only, from netifd) and switch VLANs (grid, one row per VLAN, edit dialog).
  self.own = null;
  function auto() { return (uci.get('switchd', 'l2', 'mode') || 'auto') !== 'manual'; }
  var routerBox = E('div', {}, X.loading()), conflictBox = E('div');
  m = map(); s = m.section(form.GridSection, 'asic_vlan', _('Switch VLANs'));
  s.anonymous = true; s.addremove = true; s.nodescriptions = true;
  modal(s, function(sid) { var v = uci.get('switchd', sid, 'vid'); return v ? 'VLAN ' + v : _('New VLAN'); });
  tab(s, 'general', _('General settings'));
  function field(o, name, sid) { var f = o.map.lookupOption(name, sid); return f ? f[0] : null; }
  function valueOf(o, name, sid) { var f = field(o, name, sid); return f ? f.formvalue(sid) : uci.get('switchd', sid, name); }
  function state(sid, p) {
   if (p.kind === 'npu' && uci.get('switchd', sid, 'cpu') !== '0') return V.member(sid, p.name);
   return X.array(uci.get('switchd', sid, 'untagged')).indexOf(p.name) >= 0 ? 'u' :
    X.array(uci.get('switchd', sid, 'tagged')).indexOf(p.name) >= 0 ? 't' : '-';
  }
  function saved(sid, mode) { return ports.filter(function(p) { return state(sid, p) === mode; }).map(function(p) { return p.name; }); }
  // members as edited (in the dialog) or as saved
  function members(o, sid, fromForm) {
   var u = X.array(fromForm ? valueOf(o, '_untagged', sid) : saved(sid, 'u')), t = X.array(fromForm ? valueOf(o, '_tagged', sid) : saved(sid, 't')), out = {};
   ports.forEach(function(p) { out[p.name] = u.indexOf(p.name) >= 0 ? 'u' : t.indexOf(p.name) >= 0 ? 't' : '-'; });
   return out;
  }
  s.handleRemove = function(sid, ev) {
   var name = V.infer(sid), id = uci.get('switchd', sid, 'vid');
   if (uci.get('switchd', sid, 'cpu') !== '0' && name) {
    try { V.release(name, id, members(null, sid, false), !!uci.get('switchd', sid, 'device')); }
    catch (e) { ui.addNotification(null, E('p', {}, e.message), 'danger'); return Promise.resolve(); }
   }
   return form.GridSection.prototype.handleRemove.call(this, sid, ev);
  };
  var vid = opt(s, form.Value, 'vid', _('VLAN ID'), 'range(1,4094)'); vid.rmempty = false; vid.forcewrite = true;
  vid.validate = function(sid, v) {
   return uci.sections('switchd', 'asic_vlan').some(function(x) { return x['.name'] !== sid && String(x.vid) === String(v); }) ? _('VLAN ID already in use') : true;
  };
  vid.write = function(sid, value) {
   var tagged = [], untagged = [], now = members(this, sid, true), old = members(this, sid, false), cpu = valueOf(this, 'cpu', sid);
   var oldvid = uci.get('switchd', sid, 'vid'), olddev = V.infer(sid), explicit = uci.get('switchd', sid, 'device');
   ports.forEach(function(p) {
    var v = now[p.name];
    // NPU ports are not chip members: in a router VLAN they go to network only; in a switch-only VLAN the compiler refuses them.
    if (p.kind === 'asic' || cpu === '0') { if (v === 't') tagged.push(p.name); if (v === 'u') untagged.push(p.name); }
   });
   if (cpu !== '0') {
    var dev = valueOf(this, 'device', sid) || ('swvlan' + value);
    if (olddev && olddev !== dev && explicit && V.bridge(olddev)) V.rename(olddev, dev);
    V.ensure(dev, value, oldvid || value, (olddev === dev || (explicit && olddev)) ? old : {}, now);
    uci.set('switchd', sid, 'device', dev);
   } else {
    if (olddev && uci.get('switchd', sid, 'cpu') !== '0') V.release(olddev, oldvid, old, !!explicit);
    uci.unset('switchd', sid, 'device');
   }
   uci.set('switchd', sid, 'tagged', tagged); uci.set('switchd', sid, 'untagged', untagged);
   uci.set('switchd', sid, 'vid', value);
  };
  function memberOption(key, title, mode) {
   var o = portlist(s, key, title, ports, shortName);
   o.cfgvalue = function(sid) { return saved(sid, mode); };
   o.validate = function(sid, v) {
    var mine = X.array(this.formvalue(sid)), other = X.array(valueOf(this, mode === 'u' ? '_tagged' : '_untagged', sid));
    var both = mine.filter(function(p) { return other.indexOf(p) >= 0; });
    if (both.length) return _('Port %s: both untagged and tagged').format(shortPorts(both));
    if (mode === 'u') {
     var dup = mine.filter(function(p) { return uci.sections('switchd', 'asic_vlan').some(function(x) { return x['.name'] !== sid && saved(x['.name'], 'u').indexOf(p) >= 0; }); });
     if (dup.length) return _('Port %s: PVID already set by another VLAN').format(shortPorts(dup));
    }
    // The router has priority: ports and VLANs in use by the router cannot also be switch members.
    if (auto()) {
     var linked = valueOf(this, 'cpu', sid) !== '0' ? (valueOf(this, 'device', sid) || V.infer(sid)) : null;
     for (var i = 0; i < mine.length; i++) {
      var hit = V.conflict(self.own, mine[i], valueOf(this, 'vid', sid), mode, linked);
      // a passthrough name is a phrase, not a configured name: its own sentence (no space before the particle in zh/ja)
      var pt = hit && X.passthrough(hit);
      if (pt) return _('Port %s: in use by %s', 'passthrough').format(shortNameOf(mine[i]), pt);
      if (hit) return _('Port %s: in use by %s').format(shortNameOf(mine[i]), hit);
     }
    }
    return true;
   };
   o.write = function() {}; o.remove = function() {};
   return o;
  }
  memberOption('_untagged', _('Untagged ports'), 'u');
  memberOption('_tagged', _('Tagged ports'), 't');
  o = flag(s, 'cpu', _('Local'), '1');
  o.validate = function(sid, v) {
   var d = V.infer(sid), u = d ? V.users(d) : [];
   if (v === '0' && uci.get('switchd', sid, 'cpu') !== '0' && u.length) return _('Device %s in use by interface %s').format(d, u.join(', '));
   return true;
  };
  o.onchange = function(ev, sid, v) {
   var box = this.map.findElement('data-widget-id', 'widget.' + locked.cbid(sid));
   if (box) { box.disabled = v !== '0'; if (v !== '0') box.checked = false; }
  };
  // Router priority is the default; a locked switch-only VLAN keeps its ports and VLAN ID (switchd: router-slot-locked, router-vid-locked).
  var locked = flag(s, 'locked', _('Locked'), '0'); locked.rmempty = true; locked.modalonly = true;
  locked.description = _('Available for switch-only VLANs (Local off). Router configuration cannot use the ports or VLAN ID of a locked VLAN. On a conflict, the router side is not applied to the switch chip.');
  locked.renderWidget = function(sid) {
   var node = form.Flag.prototype.renderWidget.apply(this, arguments), box = node.querySelector && node.querySelector('input[type="checkbox"]');
   if (box && valueOf(this, 'cpu', sid) !== '0') { box.disabled = true; box.checked = false; }
   return node;
  };
  locked.write = function(sid, v) { if (v === '1' && valueOf(this, 'cpu', sid) === '0') uci.set('switchd', sid, 'locked', '1'); else uci.unset('switchd', sid, 'locked'); };
  locked.remove = function(sid) { uci.unset('switchd', sid, 'locked'); };
  o = opt(s, form.Value, 'device', _('Bridge'), 'netdevname'); o.depends('cpu', '1'); o.rmempty = true; o.modalonly = true;
  o.cfgvalue = function(sid) { return V.infer(sid); };
  o.placeholder = 'swvlan<VID>'; o.write = function() {}; o.remove = function() {};
  o = onoff(s, 'cpu_hardware', _('Hardware forwarding')); o.modalonly = true;
  readonly(s, '_state', _('Status'), function(sid) {
   return E('span', { 'data-hw-vlan': uci.get('switchd', sid, 'vid') || '', 'data-hw-dev': uci.get('switchd', sid, 'cpu') !== '0' ? V.infer(sid) || '' : '' }, '—');
  });
  var vlanMap = m; m.chain('network');
  function drawOwnership(own, l2vlans, portPaths) {
   self.own = own;
   // per VID: the member ports' paths (the NPU may switch members of a CPU VLAN), else the VLAN's own
   var path = {}, perPort = {};
   Object.keys(portPaths || {}).forEach(function(n) {
    X.array(portPaths[n]).forEach(function(pp) {
     if (pp.vid == null) return;
     var e = perPort[pp.vid] = perPort[pp.vid] || { paths: [], reasons: [] };
     if (e.paths.indexOf(pp.path) < 0) e.paths.push(pp.path);
     e.reasons = e.reasons.concat(X.array(pp.reasons));
    });
   });
   X.array(l2vlans).forEach(function(v) { path[v.vid] = perPort[v.vid] || { paths: [v.path], reasons: X.array(v.reasons) }; });
   var link = function(t) { return E('a', { href: L.url('admin/network/network') }, t); };
   var devs = X.array(own && own.devices).filter(function(d) {
    return X.array(d.members).some(function(x) { return !!portOf(x); }) || X.array(d.chip_vids).length;
   });
   dom.content(routerBox, X.table([_('Device'), _('Interface'), _('Ports'), _('Forwarding path')], devs.map(function(d) {
    var vids = X.array(d.chip_vids), why = vids.reduce(function(a, v) { return a.concat(X.array((path[v] || {}).reasons)); }, []);
    var paths = vids.reduce(function(a, v) { return a.concat(path[v] ? path[v].paths : ['unknown']); }, []).map(function(x) { return X.label(x || 'unknown'); })
     .filter(function(x, i, a) { return a.indexOf(x) === i; }).join(' / ') || 'CPU';
    return [link(d.name), d.interfaces && d.interfaces.length ? E('span', {}, X.array(d.interfaces).reduce(function(a, i) { return a.concat(a.length ? [' ', link(i)] : [link(i)]); }, [])) : '—',
     shortPorts(d.members) + (X.array(d.pending).length ? ' (+' + shortPorts(d.pending) + ')' : ''),
     X.tip(paths, [vids.length ? 'VLAN ' + vids.join(', ') : null, X.reasons(why)].filter(Boolean).join('\n') || null)];
   }), _('No router device on front ports')));
   var cs = X.array(own && own.conflicts);
   var RESULTS = {
    'router-owns-vid': _('Router configuration kept, switch VLAN not applied'),
    'router-slot-locked': _('Locked switch VLAN kept, router side not applied in the switch chip'),
    'router-vid-locked': _('Locked switch VLAN kept, router VLAN not applied in the switch chip'),
    'router-shared-peer': _('Router configuration kept, port removed from the switch VLAN'),
    'switch-vlan-degraded': _('Router configuration kept, switch VLAN left with one port')
   };
   dom.content(conflictBox, cs.length ? X.section(_('Conflicts'), [X.table([_('Port'), 'VLAN', _('Conflict'), _('Source', 'Conflict source'), _('Result')], cs.map(function(c) {
    return [c.port ? shortNameOf(c.port) : '—', c.vid || '—', X.why(c.code), c.detail ? X.source(c.detail) : '—', !c.applied ? _('Not enforced (manual mode)') :
     RESULTS[c.code] || (c.winner === 'router' ? _('Router configuration kept') : _('No router bridge'))];
   }))]) : '');
   root.querySelectorAll('[data-hw-vlan]').forEach(function(n) {
    var v = X.array(own && own.vlans).filter(function(x) { return String(x.vid) === n.getAttribute('data-hw-vlan') && x.owner === 'switch'; })[0];
    var lock = v && v.locked === true ? ' (' + _('Locked') + ')' : '';
    // a Local VLAN follows its bridge, and netifd only creates a bridge that an interface uses
    var dev = n.getAttribute('data-hw-dev'), idle = dev && !V.users(dev).length ? ' (' + _('Bridge %s is not part of any network').format(dev) + ')' : '';
    dom.content(n, !v ? X.badge('unknown') : v.active === false ? X.badge('off', _('Not applied') + (idle || lock), X.reasons(v.conflicts)) :
     X.badge(X.array(v.conflicts).length ? 'warn' : 'ok', (X.array(v.conflicts).length ? _('Warning') : _('Normal')) + lock,
      [_('Forwarding path') + ': ' + (path[v.vid] ? path[v.vid].paths : ['unknown']).map(function(x) { return X.label(x || 'unknown'); }).join(' / '), X.reasons(v.conflicts)].filter(Boolean).join('\n')));
   });
  }
  pane('vlans', _('VLAN'), [X.section(_('Router'), [routerBox, E('p', {}, E('a', { href: L.url('admin/network/network') }, _('Network → Interfaces')))]), conflictBox]);

  // ---- MAC table
  m = map(); s = m.section(form.NamedSection, 'l2', 'l2', _('MAC address aging'));
  o = opt(s, form.Value, 'age', _('Aging time (s)'), 'range(4,956)'); o.placeholder = '300';
  o.description = _('4–956 s, 300 s by default.');
  readonly(s, '_age_actual', _('Effective aging time (s)'), function() { return E('span', { 'data-hw-age': 'true' }, '—'); }).modalonly = null;
  s = m.section(form.GridSection, 'static_mac', _('Static MAC addresses')); s.anonymous = true; s.addremove = true;
  modal(s, function(sid) { return uci.get('switchd', sid, 'mac') || _('New static MAC address'); });
  o = opt(s, form.Value, 'mac', _('MAC address'), 'macaddr'); o.rmempty = false;
  o = opt(s, form.Value, 'vid', _('VLAN ID'), 'range(1,4094)'); o.rmempty = false;
  o = choice(s, 'port', _('Port'), ports.map(function(p) { return [p.name, shortName(p)]; })); o.rmempty = false;
  var macMap = m, macRows = [], macTable = E('div', {}, X.loading());
  var search = E('input', { 'type': 'search', 'class': 'cbi-input-text', 'placeholder': _('Filter'), 'style': 'width:16em;vertical-align:middle' });
  function drawMacs() {
   var q = search.value.toLowerCase();
   dom.content(macTable, X.table([_('MAC address'), 'VLAN', _('Port'), _('Type'), { title: _('Age (s)'), align: 'right' }], macRows.filter(function(r) {
    return !q || X.text(r).toLowerCase().indexOf(q) >= 0 || shortPorts(r.ports).toLowerCase().indexOf(q) >= 0;
   }).map(function(e) {
    return [e.mac, e.vid, shortPorts(e.ports) || X.text(e.ports), X.tip(X.label(e.type), X.label(e.source)), e.age_seconds == null ? e.age : e.age_seconds];
   }), q ? _('No matching entry') : _('No learned address')));
  }
  search.addEventListener('input', drawMacs);
  function refreshMacs() { return X.call('macs').then(function(rows) { macRows = X.array(rows); drawMacs(); }).catch(function(e) { dom.content(macTable, X.failed(e)); }); }
  pane('macs', _('MAC address table'), [X.section(_('Learned MAC addresses'), [E('div', { 'style': 'margin-bottom:.5em' }, [search, ' ',
   E('button', { 'class': 'btn cbi-button', 'style': 'vertical-align:middle', click: ui.createHandlerFn(null, refreshMacs) }, _('Refresh'))]), macTable])]);

  // ---- Port protection: port isolation, storm control, BPDU filter
  m = map();
  s = portsGrid(m, _('Port protection'), ports);
  modal(s, function(sid) { return _('Port %s').format(shortNameOf(sid)); });
  tab(s, 'isolation', _('Port isolation'));
  flag(s, 'protected', _('Port isolation'), '0');
  tab(s, 'storm', _('Storm control'));
  ['broadcast', 'multicast', 'unknown_unicast'].forEach(function(k, i) {
   o = only(opt(s, form.Value, 'storm_' + k, [_('Broadcast (kbit/s)'), _('Multicast (kbit/s)'), _('Unknown unicast (kbit/s)')][i], 'range(64,2500000)'), isAsic);
   o.description = _('Range 64–2500000 kbit/s. Leave empty for no limit.');
  });
  tab(s, 'bpdu', 'BPDU');
  only(flag(s, 'bpdu_filter', _('BPDU filter'), '0'), isAsic);
  var protectMap = m;

  // ---- Spanning tree: hardware follow (global) and STP per bridge (netifd bridge options)
  m = map();
  s = m.section(form.NamedSection, 'l2', 'l2', _('Spanning tree'));
  flag(s, 'stp_hardware', _('Hardware forwarding with STP'), '1');
  o = flag(s, 'stp_userspace_hardware', _('Hardware forwarding with RSTP'), '1'); o.depends('stp_hardware', '1');
  var stpGlobal = m;
  var stpMap = new form.Map('network'), bridges = function() { return uci.sections('network', 'device').filter(function(d) { return d.type === 'bridge'; }); };
  s = stpMap.section(form.GridSection, 'device', _('Bridges'));
  s.anonymous = true; s.addremove = false;
  s.cfgsections = function() { return bridges().map(function(d) { return d['.name']; }); };
  modal(s, function(sid) { return _('Bridge %s').format(uci.get('network', sid, 'name') || sid); });
  readonly(s, '_name', _('Bridge'), function(sid) { return E('span', {}, uci.get('network', sid, 'name') || sid); });
  readonly(s, '_ports', _('Ports'), function(sid) { return E('span', {}, shortPorts(X.array(uci.get('network', sid, 'ports')).map(function(p) { return p.split('.')[0]; })) || '—'); });
  o = opt(s, form.Flag, 'stp', 'STP'); o.default = '0'; o.rmempty = true; o.textvalue = form.Flag.prototype.textvalue;
  o = opt(s, form.Value, 'priority', _('Bridge priority'), 'range(0,65535)'); o.placeholder = '32767'; o.modalonly = true; o.depends('stp', '1');
  o = opt(s, form.Value, 'forward_delay', _('Forward delay (s)'), 'range(2,30)'); o.placeholder = '15'; o.modalonly = true; o.depends('stp', '1');
  o = opt(s, form.Value, 'hello_time', _('Hello time (s)'), 'range(1,10)'); o.placeholder = '2'; o.modalonly = true; o.depends('stp', '1');
  o = opt(s, form.Value, 'max_age', _('Max age (s)'), 'range(6,40)'); o.placeholder = '20'; o.modalonly = true; o.depends('stp', '1');
  readonly(s, '_stp_state', _('Port states'), function(sid) { return E('span', { 'data-hw-stp': uci.get('network', sid, 'name') || sid }, '—'); });

  // ---- Mirroring and link aggregation
  m = map();
  s = m.section(form.GridSection, 'mirror', _('Port mirroring')); s.anonymous = true; s.addremove = true;
  modal(s, function() { return _('Port mirroring'); });
  s.handleAdd = function() { if (uci.sections('switchd', 'mirror').length) return Promise.resolve(); return form.GridSection.prototype.handleAdd.apply(this, arguments); };
  flag(s, 'enabled', _('Enable'), '1'); choice(s, 'dest', _('Observing port'), asic.map(function(p) { return [p.name, shortName(p)]; }));
  portlist(s, 'ingress', _('Mirrored ports (ingress)'), asic, shortName); portlist(s, 'egress', _('Mirrored ports (egress)'), asic, shortName);
  s = m.section(form.GridSection, 'lag', _('Link aggregation')); s.anonymous = false; s.addremove = true;
  modal(s, function(sid) { return _('Aggregation group %s').format(sid); });
  flag(s, 'enabled', _('Enable'), '1'); choice(s, 'mode', _('Mode'), [['static', _('Static')], ['lacp', 'LACP']]);
  portlist(s, 'ports', _('Member ports'), ports, shortName);
  o = opt(s, form.Value, 'id', _('Trunk ID'), 'range(0,15)'); o.description = _('Range 0–15.');
  opt(s, form.Value, 'bond', _('Bond device'), 'netdevname');
  var mirrorMap = m;

  // ---- Multicast: global IGMP/MLD snooping (tabs) and per-VLAN snooping (grid, edit dialog)
  m = map();
  s = m.section(form.NamedSection, 'l2', 'l2', _('IGMP/MLD snooping'));
  onoff(s, 'igmp_snooping', _('IGMP/MLD snooping'), _('Off')); onoff(s, 'igmp_querier', _('Querier'), _('Off'));
  choice(s, 'unknown_multicast', _('Unknown multicast'), [['flood', _('Flood')], ['router', _('Router ports only')]], true);
  s = m.section(form.GridSection, 'asic_vlan', _('Snooping per VLAN')); s.anonymous = true; s.addremove = false;
  // switch-only VLANs take querier and version settings; router VLANs take snooping only
  var transparentOnly = function(o, sid) { return o.switchOnly && uci.get('switchd', sid, 'cpu') !== '0'; };
  modal(s, function(sid) { return 'VLAN ' + uci.get('switchd', sid, 'vid'); }, transparentOnly);
  readonly(s, '_vlan', 'VLAN', function(sid) { return E('span', {}, uci.get('switchd', sid, 'vid') || '—'); });
  tab(s, 'general', _('General settings'));
  onoff(s, 'igmp_snooping', _('IGMP/MLD snooping'));
  function transparent(o) { o.switchOnly = true; o.textvalue = (function(t) { return function(sid) { return uci.get('switchd', sid, 'cpu') === '0' ? t.call(this, sid) : '—'; }; })(o.textvalue); return o; }
  transparent(onoff(s, 'igmp_querier', _('Querier')));
  transparent(onoff(s, 'igmp_fast_leave', _('Fast leave'))).modalonly = true;
  transparent(choice(s, 'unknown_multicast', _('Unknown multicast'), [['flood', _('Flood')], ['router', _('Router ports only')]], true)).modalonly = true;
  tab(s, 'querier', _('Querier'));
  transparent(choice(s, 'igmp_version', _('IGMP version'), ['2', '3'], true));
  transparent(choice(s, 'mld_version', _('MLD version'), ['1', '2'], true));
  transparent(opt(s, form.Value, 'igmp_query_interval', _('Query interval (s)'), 'range(20,3600)')).modalonly = true;
  transparent(opt(s, form.Value, 'igmp_querier_address', _('IGMP querier address'), 'ip4addr')).modalonly = true;
  transparent(opt(s, form.Value, 'mld_querier_address', _('MLD querier address'), 'ip6addr')).modalonly = true;
  transparent(portlist(s, 'igmp_router_port', _('Router ports'), asic, shortName)).modalonly = true;
  var mcastMap = m;

  // ---- QoS and rate limiting
  m = map();
  s = portsGrid(m, _('QoS'), asic);
  modal(s, function(sid) { return _('Port %s').format(shortNameOf(sid)); });
  choice(s, 'qos_trust', _('Trust mode'), [['none', _('None')], ['pcp', 'PCP'], ['dscp', 'DSCP'], ['both', 'PCP + DSCP']], true);
  choice(s, 'qos_prefer', _('Priority source'), [['pcp', 'PCP'], ['dscp', 'DSCP']], true);
  o = opt(s, form.Value, 'qos_default', _('Default priority'), 'range(0,7)'); o.description = _('Range 0–7.');
  o = opt(s, form.DynamicList, 'qos_pcp_queue', _('PCP-to-queue mapping')); o.placeholder = '5:3'; o.modalonly = true;
  o.description = _('Enter as PCP:queue, both 0–7.');
  o.validate = function(sid, v) { return v == null || v === '' || /^[0-7]:[0-7]$/.test(v) ? true : _('Enter as PCP:queue, both 0–7.'); };
  choice(s, 'qos_sched', _('Scheduling'), [['wrr', 'WRR'], ['strict', 'SP'], ['strict1', 'SP (queue ≥ 1)'], ['strict2', 'SP (queue ≥ 2)'], ['strict3', 'SP (queue ≥ 3)'],
   ['strict4', 'SP (queue ≥ 4)'], ['strict5', 'SP (queue ≥ 5)'], ['strict6', 'SP (queue ≥ 6)']], true);
  // one rate table for every port: NPU ports only have the egress shaper
  s = portsGrid(m, _('Rate limiting'), ports, _('In kbit/s. Leave empty for no limit. NPU ports can limit egress only.'));
  modal(s, function(sid) { return _('Port %s').format(shortNameOf(sid)); });
  o = opt(s, form.Value, 'egress_rate', _('Egress rate (kbit/s)'), 'uinteger');
  o.validate = function(sid, v) {
   if (v == null || v === '') return true;
   var lo = isAsic(sid) ? 64 : 100;
   return +v >= lo && +v <= 10000000 ? true : _('Range %d–10000000').format(lo);
  };
  only(choice(s, 'egress_mode', _('Rate counting'), [['l1', 'L1'], ['l2', 'L2'], ['l3', 'L3']], true), isAsic).modalonly = true;
  only(opt(s, form.Value, 'ingress_rate', _('Ingress rate (kbit/s)'), 'range(64,10000000)'), isAsic);
  only(opt(s, form.Value, 'ingress_burst', _('Ingress burst (bytes)'), 'range(1600,8000000)'), isAsic).modalonly = true;
  var qosMap = m, advancedStatus = E('div');

  pane('protect', _('Port protection'));
  pane('stp', _('Spanning tree'));
  pane('mirror', _('Mirroring and aggregation'));
  pane('mcast', _('Multicast'));
  pane('qos', _('QoS'), [advancedStatus]);
  this.maps = [portMap, vlanMap, macMap, protectMap, stpGlobal, stpMap, mirrorMap, mcastMap, qosMap];
  X.installApply(this);

  function routeText(ifs) {
   var paths = [];
   ifs.forEach(function(i) { [i.ipv4, i.ipv6].forEach(function(f) { var t = X.label((f || {}).path); if (f && f.path !== 'software' || ifs.length === 1) paths.push(t); }); });
   paths = paths.filter(function(x, i) { return x && paths.indexOf(x) === i; });
   return paths.join(' / ') || X.label('software');
  }
  function stateRefresh() {
   return Promise.all([X.call('paths'), X.call('l2_status')]).then(function(data) {
    var p = data[0], l = data[1].status || {}; self.latest = p;
    var own = l.ownership || self.ownFallback || null;
    root.querySelectorAll('[data-hw-age]').forEach(function(n) { n.textContent = X.text(l.age_seconds); });
    var portRows = [], withDesc = false;
    X.array(p.ports).forEach(function(port) {
     var l2 = port.l2 || {}, ifs = X.array(p.interfaces).filter(function(i) { return X.array(i.ports).indexOf(port.name) >= 0; });
     var actual = X.array(port.vlans).map(function(v) { return String(v.vid) + (v.tagged === true ? 'T' : v.tagged === false ? 'U' : ''); });
     var po = own && own.ports && own.ports[port.name];
     var admin = uci.get('switchd', port.name, 'enabled') !== '0' && !(po && po.unassigned === true);
     var use = !po ? '—' : po.unassigned === true ? _('Unassigned') :
      X.array(po.router).map(function(u) { return u.bridge || u.interface || X.passthrough(u.source) || u.device; }).concat(X.array(po['switch']).map(function(u) { return 'VLAN ' + u.vid; }))
       .filter(function(x, i, a) { return x && a.indexOf(x) === i; }).join(', ') || X.label(po.owner);
     var why = X.reasons(l2.reasons);
     var routeTip = ifs.map(function(i) { return i.name + ': IPv4 ' + X.text((i.ipv4 || {}).path) + ', IPv6 ' + X.text((i.ipv6 || {}).path); })
      .concat(X.reasons(ifs.reduce(function(a, i) { return a.concat(X.array((i.ipv4 || {}).reasons), X.array((i.ipv6 || {}).reasons)); }, [])) || []).join('\n');
     var pp = X.array((l.port_paths || {})[port.name])[0] || {}, stp = pp.stp;
     var vals = {
      link: linkBadge(port, admin), members: actual.length ? actual.join(' ') : '—', module: sfpText(port.name),
      linkText: port.link === true ? speedText(port.speed) || _('Connected') : port.link === false ? _('Not connected') : _('Unknown'),
      l2Text: admin ? X.label(l2.path) : null, l3Text: ifs.length ? routeText(ifs) : null,
      stp: X.stpText(stp),
      duplex: port.link === true ? port.duplex : null
     };
     root.querySelectorAll('[data-hw-port="' + port.name + '"]').forEach(function(n) {
      var f = n.getAttribute('data-hw-field'), v = vals[f];
      if (f === 'module') dom.content(n, X.tip(v, sfpDetails(port.name, port.link === true ? port.duplex : null))); else dom.content(n, v && v.nodeType ? v : X.text(v));
     });
     panelLeds(root, port); self.portInfo[port.name] = vals;
     var desc = uci.get('switchd', port.name, 'description');
     if (desc) withDesc = true;
     portRows.push([E('a', { href: '#', click: function(ev) { ev.preventDefault(); jump('ports', port.name); } }, shortName(port)),
      desc ? E('span', {}, desc) : '—', linkBadge(port, admin), X.tip(use, actual.length ? 'VLAN ' + actual.join(' ') : null),
      X.tip(admin ? X.label(l2.path) : '—', why),
      ifs.length ? X.tip(routeText(ifs), routeTip) : '—']);
    });
    // the description column only when a port has one
    if (!withDesc) portRows.forEach(function(r) { r.splice(1, 1); });
    dom.content(portTable, X.table([{ title: _('Port'), width: '8%' }].concat(withDesc ? [_('Description')] : [], [{ title: _('Link'), width: '14%' }, _('Assigned to'), _('L2 forwarding'), _('L3 forwarding')]), portRows));
    dom.content(ifTable, X.table([_('Interface'), _('Ports'), 'IPv4', 'IPv6'], X.array(p.interfaces).filter(function(i) { return X.array(i.ports).length; }).map(function(i) {
     return [i.name, shortPorts(i.ports), X.tip(X.label((i.ipv4 || {}).path), X.reasons((i.ipv4 || {}).reasons)), X.tip(X.label((i.ipv6 || {}).path), X.reasons((i.ipv6 || {}).reasons))];
    }), _('No interface on front ports')));
    var stpByBridge = {};
    Object.keys(l.port_paths || {}).forEach(function(n) {
     X.array(l.port_paths[n]).forEach(function(pp) {
      if (pp.stp && pp.stp.bridge) (stpByBridge[pp.stp.bridge] = stpByBridge[pp.stp.bridge] || []).push(shortNameOf(n) + ' ' + X.label(pp.stp.state));
     });
    });
    root.querySelectorAll('[data-hw-stp]').forEach(function(n) { n.textContent = X.text(stpByBridge[n.getAttribute('data-hw-stp')]); });
    drawOwnership(own, l.vlans, l.port_paths);
    // Alerts: status LED fault, NPU fast path recovery, switch control errors.
    var sum = p.summary || {}, usfp = sum.usfp || {}, list = [];
    if (self.ledFault) list.push(E('div', { 'class': 'alert-message warning', 'style': 'display:flex;align-items:center;justify-content:space-between' }, [
     E('span', {}, _('Status LED: fault')), E('button', { 'class': 'btn cbi-button', click: ui.createHandlerFn(null, clearFault) }, _('Clear fault'))]));
    if (usfp.warning) list.push(E('div', { 'class': 'alert-message warning' }, _('NPU fast path: restarted after failure (%s)').format(usfp.last_crash && usfp.last_crash.time ? usfp.last_crash.time.replace('T', ' ') : '—')));
    if (l.error || l.phase === 'config-error' || l.phase === 'error') list.push(E('div', { 'class': 'alert-message warning' }, _('Switch configuration error: %s').format(l.error || X.reasonText(l.reason || l.phase))));
    dom.content(alerts, list);
    var sections = [];
    var refused = X.array((l.qos || {}).refused), lags = X.array((l.lag || {}).lags), mc = X.array((l.multicast || {}).plan);
    if (refused.length) sections.push(X.section(_('QoS not applied'), [X.table([_('Port'), _('Setting'), _('Reason')], refused.map(function(q) { return [shortNameOf(q.port), q.option, X.why(q.reason)]; }))]));
    if (lags.length) sections.push(X.section(_('Aggregation status'), [X.table([_('Group'), _('Path', 'Forwarding path'), _('Reason')], lags.map(function(g) { return [g.name, X.label(g.path), X.why(g.reasons || g.reason)]; }))]));
    if (mc.length) sections.push(X.section(_('Snooping status'), [X.table(['VLAN', _('Path', 'Forwarding path'), _('Reason')], mc.map(function(v) { return [v.vid, X.label(v.path), X.why(v.reasons)]; }))]));
    dom.content(advancedStatus, sections);
   }).catch(function(e) {
    // no stale values: like the stock status pages, a failed read shows unknown
    root.querySelectorAll('[data-hw-port]').forEach(function(n) { dom.content(n, X.badge('unknown')); });
    root.querySelectorAll('[data-hw-age], [data-hw-stp]').forEach(function(n) { n.textContent = '?'; });
    self.portInfo = {};
    dom.content(portTable, X.failed(e));
    [ifTable, routerBox].forEach(function(n) { dom.content(n, X.failed(e)); });
    [alerts, conflictBox, advancedStatus].forEach(function(n) { dom.content(n, ''); });
    tip.render();
   });
  }
  function counterRefresh() {
   if (panes.overview.getAttribute('data-tab-active') === 'false') return Promise.resolve();
   return X.call('counters').then(function(data) {
    var now = Date.now();
    ports.forEach(function(p) {
     var c = data[p.name] || {}, prev = self.samples[p.name];
     var rx = c.rx_bytes == null ? c.in_octets : c.rx_bytes, tx = c.tx_bytes == null ? c.out_octets : c.tx_bytes;
     var rate = prev && c.source === prev.source && rx >= prev.rx && tx >= prev.tx && now > prev.at ?
      [Math.round((rx - prev.rx) * 8000 / (now - prev.at)), Math.round((tx - prev.tx) * 8000 / (now - prev.at))] : [null, null];
     self.samples[p.name] = { rx: rx, tx: tx, at: now, source: c.source };
     function sum(re) { return Object.keys(c).filter(function(k) { return re.test(k); }).reduce(function(a, k) { return a + (Number(c[k]) || 0); }, 0); }
     self.portStats[p.name] = { rx: rx, tx: tx, rxRate: rate[0], txRate: rate[1],
      errors: sum(/err|bad|crc|fcs|jabber|fragment|undersize|oversize|collision/), drops: sum(/drop|discard|filtered/) };
    });
    tip.render();
   }).catch(function() { self.portStats = {}; self.samples = {}; tip.render(); });
  }
  return Promise.all(this.maps.map(function(x) { return x.render(); })).then(function(nodes) {
   panes.ports.appendChild(nodes[0]);
   panes.vlans.insertBefore(nodes[1], panes.vlans.lastChild);
   panes.macs.appendChild(nodes[2]);
   panes.protect.appendChild(nodes[3]);
   panes.stp.appendChild(nodes[4]); panes.stp.appendChild(nodes[5]);
   panes.mirror.appendChild(nodes[6]);
   panes.mcast.appendChild(nodes[7]);
   panes.qos.insertBefore(nodes[8], panes.qos.firstChild);
   ui.tabs.initTabGroup(group.childNodes);
   function poeRefresh() {
    if (!ports.some(function(p) { return p.poe; }) || panes.overview.getAttribute('data-tab-active') === 'false') return Promise.resolve();
    return X.call('poe_status').then(function(d) { X.array(d && d.ports).forEach(function(q) { self.poe[q.port] = q; }); tip.render(); })
     .catch(function() { self.poe = {}; tip.render(); });
   }
   function sfpRefresh() {
    if (!sfpPorts.length) return Promise.resolve();
    return X.call('sfp_status').then(function(d) {
     X.array(d && d.ports).forEach(function(q) { self.sfp[q.port] = q; });
     sfpPorts.forEach(function(p) { root.querySelectorAll('[data-hw-port="' + p.name + '"][data-hw-field="module"]').forEach(function(n) { dom.content(n, X.tip(sfpText(p.name), sfpDetails(p.name, self.portInfo[p.name] && self.portInfo[p.name].duplex))); }); });
     tip.render();
    }).catch(function() {
     self.sfp = {};
     sfpPorts.forEach(function(p) { root.querySelectorAll('[data-hw-port="' + p.name + '"][data-hw-field="module"]').forEach(function(n) { dom.content(n, '?'); }); });
     tip.render();
    });
   }
   X.call('ownership').then(function(r) { self.ownFallback = r && r.ownership; }).catch(function() {});
   function serialRefresh() {
    if (!(board.panel && board.panel.com)) return Promise.resolve();
    return X.call('serial_status').then(function(d) { self.com = d || {}; }).catch(function() { self.com = {}; }).then(function() {
     root.querySelectorAll('[data-hw-com-plug]').forEach(function(n) { n.setAttribute('visibility', self.com.cable === 'connected' ? 'visible' : 'hidden'); });
     tip.render();
    });
   }
   poll.add(function() { return ledRefresh().then(stateRefresh); }, 5); poll.add(counterRefresh, 2); poll.add(poeRefresh, 10); poll.add(sfpRefresh, 10); poll.add(serialRefresh, 5);
   ledRefresh().then(stateRefresh); refreshMacs(); poeRefresh(); sfpRefresh(); serialRefresh();
   return root;
  });
 },
 save: function() { return X.save(this.maps); },
 handleSave: function() { return this.save(); },
 handleSaveApply: function() { return this.apply(); },
 handleReset: function() { window.location.reload(); }
});
