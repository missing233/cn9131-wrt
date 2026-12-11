'use strict';
'require baseclass';
'require uci';

// Switch VLAN <-> network linkage: network is changed through UCI only when the user saves on the
// switch page, applied by the standard LuCI apply/rollback. Background services never write
// network.
function list(v) { return Array.isArray(v) ? v : (v == null || v === '' ? [] : String(v).split(/\s+/)); }
function device(port, vid, mode) { return mode === 't' ? port + '.' + vid : port; }
function bridges() { return uci.sections('network', 'device').filter(function(s) { return s.type === 'bridge'; }); }
function bridge(name) { return bridges().filter(function(b) { return b.name === name; })[0]; }
function infer(sid) {
 var explicit = uci.get('switchd', sid, 'device');
 if (explicit) return explicit;
 var vid = uci.get('switchd', sid, 'vid'), devices = [];
 ['untagged', 'tagged'].forEach(function(k) {
  list(uci.get('switchd', sid, k)).forEach(function(p) { devices.push(device(p, vid, k === 'tagged' ? 't' : 'u')); });
 });
 var matches = bridges().filter(function(b) { return list(b.ports).some(function(p) { return devices.indexOf(p) >= 0; }); });
 return matches.length === 1 ? matches[0].name : '';
}
// native interfaces using a device (interface.device)
function users(name) {
 return uci.sections('network', 'interface').filter(function(s) { return list(s.device).indexOf(name) >= 0; }).map(function(s) { return s['.name']; });
}
function sync(name, vid, oldvid, old, members) {
 if (!name) return;
 var b = bridge(name);
 if (!b) throw new Error(_('Bridge %s not found').format(name));
 var removals = Object.keys(old).filter(function(p) { return old[p] !== '-'; }).map(function(p) { return device(p, oldvid, old[p]); });
 var additions = Object.keys(members).filter(function(p) { return members[p] !== '-'; }).map(function(p) { return device(p, vid, members[p]); });
 bridges().forEach(function(br) {
  var values = list(br.ports).filter(function(p) { return removals.indexOf(p) < 0 && additions.indexOf(p) < 0; });
  if (br['.name'] === b['.name']) values = values.concat(additions);
  uci.set('network', br['.name'], 'ports', values);
 });
}
return baseclass.extend({
 infer: infer,
 users: users,
 bridge: bridge,
 member: function(sid, port, name) {
  var vid = uci.get('switchd', sid, 'vid');
  var b = bridge(name || infer(sid));
  if (!b) return '-';
  if (list(b.ports).indexOf(port + '.' + vid) >= 0) return 't';
  return list(b.ports).indexOf(port) >= 0 ? 'u' : '-';
 },
 // change only the port membership of this VLAN; L3/addresses/DHCP stay with the native interface
 sync: sync,
 // hand to router: create the bridge if missing (type bridge, ipv6 1: VLAN subinterfaces inherit
 // disable_ipv6, so the bridge enables IPv6 explicitly), then sync members from the matrix
 ensure: function(name, vid, oldvid, old, members) {
  if (!bridge(name)) {
   var sid = uci.add('network', 'device');
   uci.set('network', sid, 'name', name); uci.set('network', sid, 'type', 'bridge'); uci.set('network', sid, 'ipv6', '1');
   uci.set('network', sid, 'ports', []);
  }
  sync(name, vid, oldvid, old, members);
 },
 // rename: the device section name and the interfaces referring to it change together
 rename: function(oldname, name) {
  var b = bridge(oldname);
  if (!b || oldname === name) return;
  if (bridge(name)) throw new Error(_('Bridge %s already exists').format(name));
  uci.set('network', b['.name'], 'name', name);
  uci.sections('network', 'interface').forEach(function(s) {
   var d = list(s.device);
   if (d.indexOf(oldname) >= 0) uci.set('network', s['.name'], 'device', d.length === 1 ? name : d.map(function(x) { return x === oldname ? name : x; }));
  });
 },
 // unhand / delete VLAN: remove the members; a bridge this VLAN created (device option, no other
 // members) goes too. Refused while an interface uses it (callers check users() first).
 release: function(name, vid, old, generated) {
  var b = bridge(name);
  if (!b) return;
  var u = users(name);
  if (u.length) throw new Error(_('Device %s in use by interface %s').format(name, u.join(', ')));
  sync(name, vid, vid, old, {});
  if (generated && !list(uci.get('network', b['.name'], 'ports')).length) uci.remove('network', b['.name']);
 },
 // conflict hint, same rule as the compiler (router first). own = l2ctl status.ownership; mode
 // 'u'/'t'; linked = bridge name this VLAN hands to the router (its members are no conflict).
 // Returns the reason text or null.
 conflict: function(own, port, vid, mode, linked) {
  var p = own && own.ports && own.ports[port];
  if (!p || mode === '-') return null;
  var uses = (Array.isArray(p.router) ? p.router : []).filter(function(u) { return !(linked && u.bridge === linked); });
  var hit = uses.filter(function(u) { return mode === 'u' ? true : (u.vid != null && String(u.vid) === String(vid)); })[0];
  if (hit) return hit.source || hit.device;
  var rv = (Array.isArray(own.vlans) ? own.vlans : []).filter(function(v) {
   return v.owner === 'router' && String(v.vid) === String(vid) && !(linked && (v.bridges || []).indexOf(linked) >= 0);
  })[0];
  return rv ? ((rv.sources || [])[0] || 'VLAN ' + vid) : null;
 }
});
