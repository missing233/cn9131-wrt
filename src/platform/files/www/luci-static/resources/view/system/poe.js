'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require poll';
'require dom';
'require platform.common as X';

// PoE: power per port is UCI switchd.<Port>.poe; saving reloads xgs-poe, which only
// switches ports whose state differs (a powered device is never interrupted).
// Status and power cycle: rpcd platform poe_status / poe_cycle.

function watts(v) { return v == null ? '—' : (+v).toFixed(1) + ' W'; }

return view.extend({
 load: function() { return Promise.all([uci.load('switchd'), X.call('board')]); },
 render: function(data) {
  var board = data[1] || {}, ports = X.array(board.ports).filter(function(p) { return p.poe; });
  var live = {};
  X.lazy('switchd', 'port', ports.map(function(p) { return p.name; }));
  function label(p) { return (p.panel && p.panel.label) ? p.panel.label.split('/')[0] : p.name.replace(/^Port/, ''); }

  var m = new form.Map('switchd', _('PoE'));
  this.maps = [m];
  var summary = E('div', {}, X.loading());
  var s = m.section(form.GridSection, 'port', _('Ports'));
  s.anonymous = true; s.addremove = false; s.nodescriptions = true;
  s.cfgsections = function() { return ports.map(function(p) { return p.name; }); };
  s.modaltitle = function(sid) { return _('Port %s').format(title(sid)); };
  // the edit dialog needs the section; ports nobody configured have none yet
  s.renderMoreOptionsModal = function(sid) {
   X.ensure('switchd', 'port', sid);
   return form.GridSection.prototype.renderMoreOptionsModal.apply(this, arguments);
  };
  function liveCell(key, caption, render) {
   var d = s.option(form.DummyValue, key, caption);
   d.renderWidget = render; d.editable = true; d.modalonly = false;
   return d;
  }
  liveCell('_port', _('Port'), function(sid) { return E('strong', {}, title(sid)); });
  function title(sid) { var p = ports.filter(function(x) { return x.name === sid; })[0]; return p ? label(p) : sid; }
  var o = s.option(form.Flag, 'poe', _('PoE power supply'));
  o.default = '1'; o.rmempty = false;
  function cell(key, caption) {
   return liveCell('_' + key, caption, function(sid) { return E('span', { 'data-hw-poe': sid, 'data-hw-poe-field': key }, '—'); });
  }
  cell('status', _('Status'));
  cell('class', _('PoE class'));
  cell('power', _('Power consumption'));
  o = liveCell('_cycle', '', function(sid) {
   // the backend refuses a cycle on a port configured off (port-configured-off)
   return E('button', { 'class': 'btn cbi-button', disabled: uci.get('switchd', sid, 'poe') === '0' ? '' : null, click: ui.createHandlerFn(null, function() {
    return X.call('poe_cycle', sid).then(function() {
     ui.addNotification(null, E('p', {}, _('Port %s: power cycled').format(title(sid))));
     return refresh();
    }).catch(function(e) { ui.addNotification(null, E('p', {}, e.message), 'danger'); });
   }) }, _('Power cycle'));
  });

  // the PoE controller's detection results; a value not listed is shown as the chip reports it
  var detection = { 'Unknown': _('Unknown'), 'Valid': _('Valid'), 'Short': _('Short circuit'), 'Open Circuit': _('Open circuit') };
  function badge(q) {
   if (!q) return X.badge('unknown');
   var details = [q.detection ? _('Detection') + ': ' + (detection[q.detection] || q.detection) : null, q.voltage_v != null ? q.voltage_v + ' V' : null, q.current_ma != null ? q.current_ma + ' mA' : null].filter(Boolean).join(', ') || null;
   if (q.delivering) return X.badge('ok', null, details);
   if (q.enabled === false) return X.badge('off', null, details);
   return X.badge('down', null, details);
  }
  function refresh() {
   return X.call('poe_status').then(function(d) {
    d = d || {};
    X.array(d.ports).forEach(function(q) { live[q.port] = q; });
    var used = d.power_w != null ? +d.power_w : 0, budget = d.budget_w != null ? +d.budget_w : null;
    var bar = budget ? E('div', { 'class': 'cbi-progressbar', 'title': watts(used) + ' / ' + watts(budget) },
     E('div', { 'style': 'width:' + Math.min(100, Math.round(used * 100 / budget)) + '%' })) : watts(used);
    var mods = X.array(d.modules);
    dom.content(summary, d.ok === false ? X.failed(d.error || d.reason) : X.facts([
     [_('Controller'), mods.length ? (mods.every(function(x) { return /good/i.test(x.status); }) ? X.badge('ok') : X.badge('fault', null, mods.map(function(x) { return x.status; }).join(', '))) : X.badge('unknown')],
     [_('Power budget'), watts(budget)],
     [_('Power consumption'), bar]]));
    ports.forEach(function(p) {
     var q = live[p.name];
     var vals = { status: badge(q), 'class': q && q['class'] != null ? q['class'] : null, power: q && q.delivering ? watts(q.power_w) : null };
     document.querySelectorAll('[data-hw-poe="' + p.name + '"]').forEach(function(n) {
      var v = vals[n.getAttribute('data-hw-poe-field')];
      dom.content(n, v && v.nodeType ? v : X.text(v));
     });
    });
   }).catch(function(e) {
    // no stale values: like the stock status pages, a failed read shows unknown
    dom.content(summary, X.failed(e));
    live = {};
    ports.forEach(function(p) {
     var vals = { status: X.badge('unknown'), 'class': '?', power: '?' };
     document.querySelectorAll('[data-hw-poe="' + p.name + '"]').forEach(function(n) {
      var v = vals[n.getAttribute('data-hw-poe-field')];
      if (v != null) dom.content(n, v);
     });
    });
   });
  }
  return m.render().then(function(node) {
   var status = X.section(_('Status'), [summary]);
   if (!ports.length) {
    dom.content(summary, E('em', {}, _('No PoE ports')));
    return E('div', {}, [E('h2', {}, _('PoE')), X.boardAlert(board), status]);
   }
   node.insertBefore(status, node.querySelector('.cbi-section'));
   var fault = X.boardAlert(board);
   if (fault) node.insertBefore(fault, status);
   // numbers right-aligned, header included
   var right = [_('PoE class'), _('Power consumption')];
   node.querySelectorAll('.cbi-section-table th, .cbi-section-table .th').forEach(function(th, i) {
    if (right.indexOf(th.textContent.trim()) < 0) return;
    th.style.textAlign = 'right';
    node.querySelectorAll('.cbi-section-table-row').forEach(function(r) { var c = r.children[i]; if (c) c.style.textAlign = 'right'; });
   });
   poll.add(refresh, 10); refresh();
   return node;
  });
 },
 // port sections are created on save (X.lazy)
 handleSave: function() { return X.save(this.maps); }
});
