-- rpcd backend of the WebUI (Lua 5.1).
local M={}
function M.copy(t)
 if type(t)~='table' then return t end
 local o={};for k,v in pairs(t) do o[k]=M.copy(v) end;return o
end
function M.same(a,b)
 if type(a)~=type(b) then return false end
 if type(a)~='table' then return a==b end
 for k,v in pairs(a) do if k~='.index' and k~='.anonymous' and not M.same(v,b[k]) then return false end end
 for k in pairs(b) do if k~='.index' and k~='.anonymous' and a[k]==nil then return false end end
 return true
end
local function values(reply)
 assert(type(reply)=='table' and type(reply.values)=='table','uci-values-required')
 return reply.values
end
local function list(x) if type(x)=='table' then return x end;local r={};for n in tostring(x or ''):gmatch('%S+') do r[#r+1]=n end;return r end
-- Conservative candidate topology for a changed netifd config; never treated as kernel state.
function M.project_network(facts,old,new)
 local a,b=values(old),values(new)
 if M.same(a,b) then return facts end
 local f=M.copy(facts);f.preview_pending=true
 local function ownership(sections)
  local out={}
  for _,s in pairs(sections) do
   if s['.type']=='device' and s.type=='bridge' and s.name then
    out[s.name]={owned=true}
    for _,p in ipairs(list(s.ports)) do out[p]={owned=true,bridge=s.name} end
   elseif s['.type']=='interface' then
    for _,p in ipairs(list(s.device or s.ifname)) do out[p]=out[p] or {owned=true} end
   end
  end
  return out
 end
 local before,after=ownership(a),ownership(b)
 for dev,d in pairs(before) do
  local live=f.devices[dev]
  -- Keep facts of bridges/bonds that netifd does not own.
  if live and not after[dev] and live.owned and not live.bond and
     (not live.kernel_bridge or live.kernel_bridge==d.bridge) then
   f.devices[dev]={owned=false}
  end
 end
 for dev,d in pairs(after) do
  if not M.same(d,before[dev]) then
   local live=f.devices[dev] or {}
   if not live.kernel_bridge or live.kernel_bridge==(before[dev] or {}).bridge then
    f.devices[dev]=M.copy(d)
   end
  end
  if d.bridge then
   f.bridges[d.bridge]=f.bridges[d.bridge] or {}
   f.bridges[d.bridge].ports_safe=false
  end
 end
 return f
end
-- A projected topology is unverified until netifd applies it: show the compiled path as candidate_path.
function M.mark_pending(plan)
 if type(plan)=='table' and plan.enabled and type(plan.facts)=='table' and plan.facts.preview_pending and type(plan.vlans)=='table' then
  plan.topology_pending=true
  for _,v in ipairs(plan.vlans) do
   v.candidate_path=v.path;v.path='pending'
   v.reasons=v.reasons or {};v.reasons[#v.reasons+1]='network-pending-runtime-verification'
  end
 end
 return plan
end
-- Dry-run backend: ubus switchd facts/plan. io.switchd returns nil when the daemon is not running.
local function sw(io,method,args)
 local r=io.switchd and io.switchd(method,args or {})
 if type(r)~='table' then error('switchd-unavailable',0) end
 if r.error~=nil and r.read_only==nil and r.facts==nil then error(tostring(r.error),0) end
 return r
end
function M.current_plan(io)
 return sw(io,'plan')
end
-- live facts -> project candidate network -> dry-run compile candidate config on projected facts -> mark pending.
function M.candidate_plan(io,net,cfg,network)
 local live=sw(io,'facts')
 assert(type(live.facts)=='table','facts-unavailable')
 local facts=M.project_network(live.facts,net,network)
 return M.mark_pending(sw(io,'plan',{config={switchd=cfg,network=network},facts=facts}))
end
function M.conflict_key(c)
 local k={}
 for i,f in ipairs({'code','port','vid','section','detail'}) do k[i]=tostring(c[f]==nil and '' or c[f]) end
 return table.concat(k,'|')
end
local function given(c) return type(c)=='table' and type(c.values)=='table' end
local function uci_get(io,config) return io.run([[ /bin/ubus call uci get '{"config":"]]..config..[["}']]) end
-- Ownership conflicts of a candidate network config (dry-run compile) and those not present with the base config.
-- rpcd cannot see a session's staged changes: candidate and base come from the browser; defaults are the committed configs.
function M.conflicts(io,args)
 values(args.network)
 local net=uci_get(io,'network')
 local cfg=given(args.switchd) and args.switchd or uci_get(io,'switchd')
 local base=given(args.base) and args.base or net
 local live=sw(io,'facts')
 assert(type(live.facts)=='table','facts-unavailable')
 local function compile(network)
  local plan=sw(io,'plan',{config={switchd=cfg,network=network},facts=M.project_network(live.facts,net,network)})
  return type(plan.ownership)=='table' and type(plan.ownership.conflicts)=='table' and plan.ownership.conflicts or {}
 end
 local now=compile(args.network)
 local before=M.same(base.values,args.network.values) and now or compile(base)
 local seen,added={},{}
 for _,c in ipairs(before) do seen[M.conflict_key(c)]=true end
 -- copies: luci.jsonc encodes a table referenced twice in one reply as null the second time
 for _,c in ipairs(now) do if not seen[M.conflict_key(c)] then added[#added+1]=M.copy(c) end end
 return {conflicts=now,added=added}
end
function M.management(ip,neighbors,macs,board)
 local out={ip=ip,ports={},vids={},reason='neighbor-missing'}
 local found,vids={},{}
 for _,n in ipairs(neighbors or {}) do
  if n.dst==ip and type(n.lladdr)=='string' then
   out.mac=n.lladdr:lower();out.device=n.dev
   for _,e in ipairs(macs or {}) do
    if type(e.mac)=='string' and e.mac:lower()==out.mac and e.type~='local' then
     for _,p in ipairs(e.ports or {}) do if board.front_set[p] then found[p]=true end end
     if e.vid then vids[e.vid]=true end
    end
   end
   if board.front_set[n.dev] then found[n.dev]=true end
  end
 end
 for _,p in ipairs(board.front) do if found[p] then out.ports[#out.ports+1]=p end end
 for vid in pairs(vids) do out.vids[#out.vids+1]=vid end;table.sort(out.vids)
 out.reason=#out.ports==1 and 'fdb-neighbor' or #out.ports>1 and 'ambiguous-fdb' or out.mac and 'fdb-missing' or out.reason
 return out
end
local function contains(t,s)
 if type(t)~='table' then return t==s end
 for _,v in pairs(t) do if contains(v,s) then return true end end
 return false
end
function M.risk(old,new,netold,netnew,management)
 local a,b=values(old),values(new)
 if M.same(a,b) and M.same(values(netold),values(netnew)) then return false end
 if #management.ports~=1 or not M.same(values(netold),values(netnew)) then return true end
 local p=management.ports[1]
 local names={};for k in pairs(a) do names[k]=true end;for k in pairs(b) do names[k]=true end
 for k in pairs(names) do
  if not M.same(a[k],b[k]) then
   local s=b[k] or a[k];local kind=s['.type']
   if k==p or kind=='l2' or kind=='mirror' or kind=='lag' or contains(a[k],p) or contains(b[k],p) then return true end
   if kind=='asic_vlan' then
    for _,vid in ipairs(management.vids) do
     if tostring((a[k] or {}).vid)==tostring(vid) or tostring((b[k] or {}).vid)==tostring(vid) then return true end
    end
   end
  end
 end
 return false
end
M.methods={paths={},ports={},macs={},counters={},l2_status={},accel_status={},npu_status={},board={},
 plan_preview={switchd={},network={},client=''},management={client=''},
 -- PoE: poe_cycle needs ACL write; on/off is UCI switchd.<Port>.poe.
 poe_status={},poe_cycle={port=''},
 -- Sensors: NPU readings are cached 30 s.
 sensors={},
 -- Ownership from a dry-run plan, so it is shown while the L2 service is stopped.
 ownership={},
 -- Ownership conflicts of a candidate network: {conflicts, added (not in base), error}; base/switchd default to committed.
 conflicts={network={},switchd={},base={}},
 -- SFP: status also pushes the UCI settings (idempotent).
 sfp_status={},
 -- LEDs: identify takes a port or all, seconds 0..3600 (0 stops); fault_clear drops the status LED latch.
 -- Port lamp modes are LED class devices (system led sections); the night schedule is switchd.led.
 led_status={},led_identify={port='',seconds=0},led_fault_clear={},
 -- FullCone NAT (fw4 fullcone option): zones from the live fw4 table, reason when a zone is not converted
 fullcone_status={},
 -- COM jack: serial parameters and cable (read only)
 serial_status={}}
-- Methods that need ACL write (acl.d write.ubus)
M.write_methods={poe_cycle=true,led_identify=true,led_fault_clear=true}
local commands={paths='/usr/sbin/pathstatus',ports='/usr/sbin/switchinfo ports',macs='/usr/sbin/switchinfo macs',
 counters='/usr/sbin/switchinfo counters',poe_status='/usr/sbin/poectl --rpc status',sensors='/usr/sbin/hwsensors --rpc status'}
-- Served by the resident daemons over ubus: {daemon, method}.
-- npu_status = ubus npud status (overview: RSS, steering, IPsec NAT leak count) for the acceleration page.
local daemon_methods={l2_status={'switchd','l2_status'},accel_status={'npud','accel_status'},npu_status={'npud','status'},sfp_status={'npud','sfp_status'},led_status={'switchd','led',{action='status'}}}
local function daemon_call(io,method)
 local d=daemon_methods[method]
 local r=io[d[1]] and io[d[1]](d[2],d[3] or {})
 if type(r)~='table' then error(d[1]..'-unavailable',0) end
 if r.ok==false then error(tostring(r.error or (d[1]..'-failed')),0) end
 return r
end
-- Zone state from the live fw4 table: the IPv4 rule fw4 renders in srcnat_<zone>, told apart by its comment
-- (luci.jsonc turns the statement's JSON null into nil, so {"fullcone": null} and {"masquerade": null} both
-- parse as {}); the reason is what fw4 recorded in its state file when it fell back to masquerade.
function M.fullcone_status(io)
 local enabled,zones,active,order,masq=false,{},{},{},{}
 for line in (io.text('/sbin/uci -q show firewall') or ''):gmatch('[^\n]+') do
  local sid,opt,val=line:match("^firewall%.([^.=]+)%.([%w_]+)='(.*)'$")
  if sid=='@defaults[0]' and opt=='fullcone' then enabled=val=='1'
  elseif sid then zones[sid]=zones[sid] or {};zones[sid][opt]=val end
 end
 local excluded={}
 for _,z in pairs(zones) do if z.name and z.fullcone=='0' then excluded[z.name]=true end end
 local ruleset=io.json('/usr/sbin/nft -j list table inet fw4')
 for _,o in ipairs(type(ruleset)=='table' and type(ruleset.nftables)=='table' and ruleset.nftables or {}) do
  local r=type(o)=='table' and o.rule
  local z=type(r)=='table' and r.family=='inet' and r.table=='fw4' and type(r.chain)=='string' and r.chain:match('^srcnat_(.+)$')
  local c=z and type(r.comment)=='string' and r.comment
  local kind=c and (c:match('^!fw4: FullCone NAT IPv4 ') and 'fullcone' or c:match('^!fw4: Masquerade IPv4 ') and 'masq')
  if kind then
   if not masq[z] then masq[z]=true;order[#order+1]=z end
   if kind=='fullcone' then active[z]=true end
  end
 end
 local out,idle={enabled=enabled,zones={}},false
 for _,z in ipairs(order) do
  local st=active[z] and 'active' or not enabled and 'off' or excluded[z] and 'excluded' or 'inactive'
  if st=='inactive' then idle=true end
  out.zones[#out.zones+1]={name=z,state=st}
 end
 if idle then
  local state=io.json('/bin/cat /var/run/fw4.state')
  local missing=type(state)=='table' and type(state.defaults)=='table' and state.defaults.fullcone_missing
  out.reason=(missing=='nft' or missing=='kernel') and missing..'-missing' or 'not-applied'
 end
 return out
end
-- COM jack (board panel.com.tty). Settings are the port's termios (stty -a), read only while DTR is up, i.e.
-- while the console login holds the port open: then opening it once more and closing changes no line; a
-- closed port is not touched (its first open and last close would move DTR). The cable shows as CTS, which
-- the far end of an RJ45 console cable drives; a three-wire cable has no CTS, so no CTS reads as not detected.
function M.serial_status(io)
 local com=((io.board().board or {}).panel or {}).com
 local tty=com and com.tty
 if type(tty)~='string' or not tty:match('^tty%w+$') then return {present=false} end
 local r={present=true,device=tty,signals={},cable='not-detected'}
 local line=tonumber((io.text('/bin/cat /sys/class/tty/'..tty..'/line') or ''):match('%d+'))
 local open=false
 for l in (io.text('/bin/cat /proc/tty/driver/serial') or ''):gmatch('[^\n]+') do
  local n,rest=l:match('^(%d+): (.*)$')
  if n and line and tonumber(n)==line then
   r.tx=tonumber(rest:match('tx:(%d+)'));r.rx=tonumber(rest:match('rx:(%d+)'))
   for s in (rest:match('([A-Z|]+)$') or ''):gmatch('[A-Z]+') do
    r.signals[#r.signals+1]=s
    if s=='CTS' then r.cable='connected' elseif s=='DTR' then open=true end
   end
  end
 end
 if not open then return r end
 local st=io.text('/bin/stty -a -F /dev/'..tty) or ''
 local f={};for w in st:gmatch('%S+') do f[w]=true end
 r.baud=tonumber(st:match('speed (%d+) baud'))
 if not r.baud then return r end
 r.data_bits=tonumber((st:match('%f[%w]cs([5-8])%f[%W]')))
 r.parity=f['-parenb'] and 'none' or f.parenb and (f.parodd and 'odd' or 'even') or nil
 r.stop_bits=f.cstopb and 2 or f['-cstopb'] and 1 or nil
 r.rtscts=f.crtscts==true
 r.xon=f.ixon==true;r.xoff=f.ixoff==true
 return r
end
function M.dispatch(method,args,io)
 assert(M.methods[method],'unknown-method')
 args=args or {}
 if method=='fullcone_status' then return M.fullcone_status(io) end
 if method=='serial_status' then return M.serial_status(io) end
 if method=='poe_cycle' then
  local board=io.board()
  local port=args.port
  -- board PoE port names only (also rejects shell characters)
  if not (type(port)=='string' and board.front_set[port]) then error('invalid-port',0) end
  if not (board.poe and board.poe[port]) then error('port-has-no-poe: '..port,0) end
  local r=io.run('/usr/sbin/poectl --rpc cycle '..port)
  if not (type(r)=='table' and r.ok==true) then error(tostring(type(r)=='table' and r.error or 'poe-cycle-failed'),0) end
  return r
 end
 if method=='led_identify' or method=='led_fault_clear' then
  local request={action='fault',on=false}
  if method=='led_identify' then
   local board=io.board()
   local port,secs=args.port,args.seconds
   if secs==nil then secs=60 end
   -- board LED port names or all only (also rejects shell characters)
   if not (type(port)=='string' and (port=='all' or (board.led and board.led[port]))) then error('invalid-port',0) end
   if not (type(secs)=='number' and secs%1==0 and secs>=0 and secs<=3600) then error('invalid-seconds',0) end
   request={action='identify',port=port,seconds=secs}
  end
  local r=io.switchd and io.switchd('led',request)
  if type(r)~='table' then error('switchd-unavailable',0) end
  if not (type(r)=='table' and r.ok==true) then error(tostring(type(r)=='table' and r.error or method..'-failed'),0) end
  return r
 end
 if method=='ownership' then
  local r=M.current_plan(io)
  return {mode=r.mode,enabled=r.enabled,ownership=r.ownership}
 end
 if method=='conflicts' then
  local ok,r=pcall(M.conflicts,io,args)
  return ok and r or {conflicts={},added={},error=tostring(r)}
 end
 if commands[method] or daemon_methods[method] then
  local data=daemon_methods[method] and daemon_call(io,method) or io.run(commands[method])
  if method=='accel_status' then
   data.modules={}
   for _,s in ipairs({'brnh','ruleev','lifmode'}) do
    data.modules[s]={enable=io.read('/sys/module/npu/parameters/'..s..'_enable') or 'unknown'}
   end
   data.modules.ruleev.delay_ms=io.read('/sys/module/npu/parameters/ruleev_delay_ms') or 'unknown'
  end
  return data
 end
 local board=io.board()
 if method=='board' then return {model=board.model,known=board.known,reason=board.reason,
  ports=M.copy(board.ports),panel=M.copy((board.board or {}).panel),rss_max_mask=board.rss_max_mask} end
 local client=args.client
 assert(type(client)=='string' and #client<=64 and (client=='' or client:match('^[%x:.%%]+$')),'invalid-client-address')
 local ok,neighbors=pcall(io.run,'/sbin/ip -j neigh show')
 local good,macs=pcall(io.run,commands.macs)
 local mgmt=M.management(client,ok and neighbors or {},good and macs or {},board)
 if not ok or not good then mgmt.reason='management-source-failed' end
 if method=='management' then return mgmt end
 values(args.switchd);values(args.network)
 local old=io.run([[ /bin/ubus call uci get '{"config":"switchd"}']])
 local net=io.run([[ /bin/ubus call uci get '{"config":"network"}']])
 local out={read_only=true,management=mgmt,management_risk=M.risk(old,args.switchd,net,args.network,mgmt),vlans={}}
 out.affected_ports={}
 local network_changed=not M.same(net.values,args.network.values)
 local oldl2,newl2={},{ }
 for _,v in pairs(old.values) do if v['.type']=='l2' then oldl2=v end end
 for _,v in pairs(args.switchd.values) do if v['.type']=='l2' then newl2=v end end
 local global=not M.same(oldl2,newl2)
 for _,port in ipairs(board.front) do
  local affected=global or network_changed or not M.same(old.values[port],args.switchd.values[port])
  for name,v in pairs(old.values) do if contains(v,port) and not M.same(v,args.switchd.values[name]) then affected=true end end
  for name,v in pairs(args.switchd.values) do if contains(v,port) and not M.same(v,old.values[name]) then affected=true end end
  if affected then out.affected_ports[#out.affected_ports+1]=port end
 end
 local success,plan=pcall(M.candidate_plan,io,net,args.switchd,args.network)
 out.valid=success
 if not success then out.error=tostring(plan);return out end
 out.plan=plan
 local statusok,current=pcall(daemon_call,io,'l2_status')
 local prev={}
 for _,v in ipairs(statusok and ((current.status or {}).vlans or {}) or {}) do prev[tostring(v.vid)]=v end
 for _,v in ipairs(plan.vlans or {}) do
  local oldv=prev[tostring(v.vid)];prev[tostring(v.vid)]=nil
  out.vlans[#out.vlans+1]={vid=v.vid,before=oldv and oldv.path or 'unknown',after=v.path,reasons=v.reasons or {},members=v.members,owner=v.owner,internal=v.internal,device=v.device}
 end
 for _,v in pairs(args.network.values) do
  if v['.type']=='bridge-vlan' then
   out.vlans[#out.vlans+1]={vid=v.vlan,scope=v.device,before='unknown',after='pending',reasons={'linux-vlan-runtime-verification'}}
  end
 end
 for _,v in pairs(prev) do out.vlans[#out.vlans+1]={vid=v.vid,before=v.path,after='baseline',reasons={'admission-removed'}} end
 return out
end
return M
