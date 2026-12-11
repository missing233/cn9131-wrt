'use strict';
'require baseclass';
'require ui';
'require uci';
'require dom';
'require platform.common as X';

// Warns when network settings take ports or VLAN IDs of switch VLANs. The verdict comes from switchd's
// dry-run compile (ubus platform conflicts); this module only assembles the candidate network config.
// Stock pages are not an API: when a field or ui.changes.apply cannot be read, nothing is checked.

var CBID = /^cbid\.network\.([^.]+)\.(.+)$/;
var MARK = 'data-switch-conflict';

function key(c) {
 return ['code', 'port', 'vid', 'section', 'detail'].map(function(f) { return c[f] == null ? '' : String(c[f]); }).join('|');
}
// luci.jsonc writes a table it has already encoded as null, so an entry may be missing
function entries(list) {
 return X.array(list).filter(function(c) { return c != null && typeof c === 'object'; });
}
function lines(list) {
 return list.map(function(c) {
  var where = [c.port, c.vid ? 'VLAN ' + c.vid : null].filter(Boolean).join(', ');
  return (where ? where + ': ' : '') + X.reasonText(c.code) + (c.detail ? ' (' + X.source(c.detail) + ')' : '');
 });
}
function snapshot(config) {
 var values = {};
 uci.sections(config).forEach(function(s) { values[s['.name']] = Object.assign({}, s); });
 return values;
}
// One edited field written into a copy of the network config, as the stock option would write it.
function put(values, edit) {
 var s = values[edit.sid];
 if (!s) return false;
 if (edit.port != null) {
  // bridge VLAN port cell (network.js cbiTagValue): "port" untagged, "port:t", "port:u*", "port:t*"
  var ports = L.toArray(s.ports).filter(function(p) { return p.split(':')[0] !== edit.port; });
  var state = L.toArray(edit.value).join('');
  if (state === 'u') ports.push(edit.port);
  else if (state && state !== '-') ports.push(edit.port + ':' + state);
  s.ports = ports;
 } else if (edit.value == null || edit.value === '' || (Array.isArray(edit.value) && !edit.value.length)) {
  delete s[edit.option];
 } else {
  s[edit.option] = edit.value;
 }
 return true;
}
function read(target) {
 var field = target && target.closest ? target.closest('[data-field]') : null;
 var m = field && CBID.exec(field.getAttribute('data-field') || '');
 var opt = m && dom.findClassInstance(field);
 if (!opt || typeof opt.formvalue !== 'function') return null;
 var name = opt.ucioption || opt.option, port = opt.port != null ? String(opt.port) : null;
 if (port == null && (!name || name.charAt(0) === '_')) return null;
 return { field: field, sid: opt.ucisection || m[1], option: name, port: port, value: opt.formvalue(m[1]) };
}
function widget(field) {
 return field.querySelector('.cbi-dropdown, .cbi-input-text, .cbi-input-select, input:not([type="hidden"]), select, textarea');
}
function mark(field, list) {
 var w = widget(field);
 if (!w) return null;
 if (!w.hasAttribute(MARK)) w.setAttribute(MARK, w.classList.contains('cbi-input-invalid') ? 'kept' : 'added');
 w.classList.add('cbi-input-invalid');
 w.setAttribute('title', lines(list).join('\n'));
 return w;
}
function unmark(w) {
 if (w.getAttribute(MARK) === 'added') w.classList.remove('cbi-input-invalid');
 w.removeAttribute(MARK);
 w.removeAttribute('title');
}
function confirmApply(list) {
 return new Promise(function(resolve) {
  function done(ok) { ui.hideModal(); resolve(ok); }
  ui.showModal(_('Switch VLAN conflicts'), [
   E('p', {}, _('The pending network changes conflict with switch VLANs:')),
   E('ul', {}, lines(list).map(function(l) { return E('li', {}, l); })),
   E('p', {}, _('See Network → Switch → VLAN for details.')),
   E('div', { 'class': 'right' }, [
    E('button', { 'class': 'btn', 'click': function() { done(false); } }, _('Cancel')), ' ',
    E('button', { 'class': 'btn cbi-button cbi-button-negative', 'click': function() { done(true); } }, _('Apply anyway'))
   ])
  ]);
 });
}

return baseclass.extend({
 __init__: function() {
  this.edits = {};    // data-field -> edit not yet in uci (open dialogs)
  this.marked = [];   // [{ widget, keys }]
  this.shown = {};    // conflict keys already alerted
  this.serial = 0;
  this.wrapApply();
  document.addEventListener('widget-change', L.bind(this.handleChange, this));
 },

 handleChange: function(ev) {
  var edit;
  // a stock page that renders fields differently is skipped, never broken
  try { edit = read(ev.target); } catch (e) { return; }
  if (!edit) return;
  this.edits[edit.field.getAttribute('data-field')] = edit;
  window.clearTimeout(this.timer);
  this.timer = window.setTimeout(L.bind(this.check, this, edit), 300);
 },

 check: function(edit) {
  var self = this, base = snapshot('network'), candidate = snapshot('network');
  Object.keys(this.edits).forEach(function(k) {
   var e = self.edits[k];
   // dialog closed: saved edits are in uci now, cancelled ones are void
   if (!e.field.isConnected) { delete self.edits[k]; return; }
   if (e !== edit && put(candidate, e)) put(base, e);
  });
  if (!edit.field.isConnected || !put(candidate, edit)) return Promise.resolve();
  var serial = ++this.serial;
  return X.call('conflicts', { values: candidate }, undefined, { values: base }).then(function(r) {
   if (serial !== self.serial || !r || r.error) return;
   var live = {};
   entries(r.conflicts).forEach(function(c) { live[key(c)] = true; });
   Object.keys(self.shown).forEach(function(k) { if (!live[k]) delete self.shown[k]; });
   self.marked = self.marked.filter(function(m) {
    if (m.widget.isConnected && m.keys.some(function(k) { return live[k]; })) return true;
    unmark(m.widget);
    return false;
   });
   var added = entries(r.added);
   if (!added.length) return;
   var w = mark(edit.field, added);
   if (w) self.marked.push({ widget: w, keys: added.map(key) });
   var fresh = added.filter(function(c) { return !self.shown[key(c)]; });
   added.forEach(function(c) { self.shown[key(c)] = true; });
   // window.alert leaves the stock device/interface dialog (ui.showModal) in place
   if (fresh.length) window.alert(_('This change conflicts with switch VLANs:') + '\n\n' + lines(fresh).join('\n') + '\n\n' + _('See Network → Switch → VLAN for details.'));
  }).catch(function() {});
 },

 // Full check of the staged network config before apply; the switch page runs its own preview (unwrapped).
 wrapApply: function() {
  var changes = ui.changes;
  if (!changes || typeof changes.apply !== 'function' || changes.apply.unwrapped) return;
  var apply = changes.apply, confirmed = null;
  var wrapped = function() {
   var args = arguments;
   return uci.changes().then(function(staged) {
    if (!staged || !staged.network) return [];
    return Promise.all([uci.load('network'), staged.switchd ? uci.load('switchd') : null]).then(function() {
     return X.call('conflicts', { values: snapshot('network') }, staged.switchd ? { values: snapshot('switchd') } : undefined);
    }).then(function(r) { return r && !r.error ? entries(r.added) : []; });
   }).catch(function() { return []; }).then(function(added) {
    var id = added.map(key).sort().join('\n');
    if (!added.length || id === confirmed) return true;
    return confirmApply(added).then(function(ok) { if (ok) confirmed = id; return ok; });
   }).then(function(ok) { if (ok) return apply.apply(changes, args); });
  };
  wrapped.unwrapped = apply;
  changes.apply = wrapped;
 }
});
