-- Merge snapshots only: no file reads, no commands, inputs untouched. Lua 5.1.
local M={}
local function tab(x) return type(x)=='table' and x or {} end
local function str(x) return type(x)=='string' and x or nil end
local function num(x) return (type(x)=='number' or type(x)=='string') and tonumber(x) or nil end
local function copy(x,seen)
 if type(x)~='table' then
  if type(x)=='string' or type(x)=='number' or type(x)=='boolean' then return x end
  return nil
 end
 seen=seen or {};if seen[x] then return nil end;seen[x]=true
 local y={};for k,v in pairs(x) do if type(k)=='string' or type(k)=='number' then y[k]=copy(v,seen) end end
 seen[x]=nil;return y
end
local function add(t,v) if v~=nil then t[#t+1]=v end end
local function unique(t,v) if v==nil then return end;for _,x in ipairs(t) do if x==v then return end end;add(t,v) end
local function result(path,why) return {path=path or 'unknown',reasons=why and {why} or {}} end
local function unknown(why) return result('unknown',why) end
local function contains(t,v) for _,x in ipairs(tab(t)) do if x==v then return true end end;return false end
local function kv(text)
 local out={}
 for line in text:gmatch('[^\n]+') do
  if line:match('%S') then
   local name,rest=line:match('^(%S+)%s+(ifindex=.*)$')
   if not name or out[name] then return nil end
   local e={};for k,v in rest:gmatch('([%w_]+)=(%S+)') do e[k]=v end
   if not num(e.ifindex) then return nil end
   out[name]=e
  end
 end
 return out
end
local function lif(text)
 local out={}
 for line in text:gmatch('[^\n]+') do
  if line:match('%S') then
   local name,id,vid,mode,tail=line:match('^(%S+)%s+(%d+)%.(%d+)%s+(%S+)(.*)$')
   if not name or not ({L2=true,L3=true,BOTH=true,["?"]=true})[mode] then return nil end
   out[name]={lif=num(id),vid=num(vid),mode=mode=='?' and 'unknown' or mode,reasons=mode=='?' and {'lif-mode-unknown'} or {}}
   if tail:match('fail') then out[name].mode='unknown';out[name].reasons={'lif-update-failed'} end
  end
 end
 return out
end
local function mask(text,prefix)
 local n=text:match(prefix..'_RESULT=0 STATUS=(%d+)');return n and {mask=tonumber(n)}
end
local function enabled(text)
 local s=text:match('^%s*(%S+)%s*$')
 if s=='Y' or s=='1' then return {enabled=true} end
 if s=='N' or s=='0' then return {enabled=false} end
end
local function bond_status(text)
 local r={bonds={},next_hops={}}
 for line in text:gmatch('[^\n]+') do
  local fields={};for k,v in line:gmatch('([%w_]+)=(%S+)') do fields[k]=v end
  local name=line:match('^bond (%S+) ')
  if name then r.bonds[name]=fields
  elseif line:match('^nh ') then r.next_hops[#r.next_hops+1]=fields
  elseif line:match('^stats ') then r.stats=fields end
 end
 return r
end
local parsers={bondnh=bond_status,l3dev=kv,devs=kv,nhkeep=kv,lifmode=lif,brnh=enabled,
 rss=function(s) return mask(s,'XGS_RSS') end,prs=function(s) return mask(s,'XGS_PRS') end}

function M.merge(inputs)
 local input=tab(inputs)
 local out={version=1,ports={},interfaces={},summary={offload='unknown',services={},warnings={}}}
 local warnings=out.summary.warnings
 local function warn(source,reason) add(warnings,{source=source,reason=reason}) end
 local errors={}
 local function source(name,expected)
  local v=input[name]
  if type(v)=='table' and (v.data~=nil or v.error~=nil) then
   if v.error then errors[name]=str(v.error) or 'collection-failed';v=nil else v=v.data end
  end
  if parsers[name] and type(v)=='string' then local ok,r=pcall(parsers[name],v);v=ok and r or nil end
  if type(v)~=(expected or 'table') then
   errors[name]=errors[name] or (input[name]==nil and 'missing' or 'parse-failed')
   warn(name,errors[name]);return {}
  end
  return copy(v)
 end
 local b=source('board');local sw=source('switch');local net=source('netifd')
 local accel=source('accel');local l2=source('l2');local services=source('services')
 local ks=source('l3dev');local devs=source('devs');local lm=source('lifmode')
 local rss=source('rss');local prs=source('prs');local brnh=source('brnh');local links=source('links')
 out.summary.rss=source('rss_state')
 local bondnh=input.bondnh and source('bondnh') or {}
 if next(bondnh) then out.summary.bondnh=copy(bondnh) end
 -- devices whose neighbours are next hops of NPU flows that carried traffic (npu.ko nhkeep)
 local nhkeep=input.nhkeep and source('nhkeep') or {}
 local ast=tab(accel.status);local lst=tab(l2.status)
 local now=num(input.now)
 if type(b.known)~='boolean' or type(b.ports)~='table' then b={};warn('board','invalid-board-snapshot') end
 if type(brnh.enabled)~='boolean' then errors.brnh=errors.brnh or 'parse-failed' end
 local function health(name,st)
  local h={state='unknown',reasons={}}
  local svc=services[name];local running=false
  if not errors.services then
   if svc==nil then h.state='stopped';add(h.reasons,'service-not-running')
   elseif type(svc)=='table' and svc.instances==nil then h.state='stopped';add(h.reasons,'service-not-running')
   elseif type(svc)=='table' and type(svc.instances)=='table' then
    for _,i in pairs(svc.instances) do if tab(i).running==true then running=true end end
    h.state=running and 'running' or 'stopped';if not running then add(h.reasons,'service-not-running') end
   else add(h.reasons,'invalid-service-status') end
  else add(h.reasons,'services-'..errors.services) end
  if st then
   h.phase=str(st.phase) or 'unknown';h.updated=num(st.updated)
   if not str(st.phase) then h.state='unknown';add(h.reasons,'status-missing') end
   if st.error then h.state='degraded';add(h.reasons,str(st.error) or 'status-error') end
   if st.phase=='config-error' or st.phase=='error' or st.phase=='backoff' or st.phase=='policy-blocked' then h.state='degraded';add(h.reasons,st.phase) end
   -- the disabled state is written once on change, never aged out
   if (st.phase=='disabled' or st.phase=='off') and not st.error then h.state='disabled';h.reasons={}
   elseif now and h.updated and (now-h.updated> (num(input.max_age) or 120) or now<h.updated) then
    h.state='unknown';add(h.reasons,'stale-status')
   end
  end
  out.summary.services[name]=h
  if h.state~='running' and h.state~='disabled' then warn(name,h.reasons[1] or h.state) end
  return h.state=='running'
 end
 local ahealthy=health('npud',ast);local lhealthy=health('switchd',lst)
 for _,n in ipairs({'lifmode','l3dev','brnh'}) do
  out.summary.services['xgs_'..n]={state=errors[n] and 'unknown' or (n=='brnh' and not brnh.enabled and 'disabled' or 'available'),reasons=errors[n] and {errors[n]} or {}}
 end
 local mode=num(accel.offload)
 if mode==0 or mode==1 then out.summary.offload=mode==1 else warn('accel','offload-mode-unknown') end
 out.summary.offload_mode=mode or 'unknown'
 out.summary.board={model=str(b.model) or 'unknown',known=b.known==true,reason=b.reason}
 if not b.known then warn('board',str(b.reason) or 'board-unknown') end
 -- USFP watchdog (npud paths usfp): optional source, no warning when it fails. summary.usfp: last
 -- crash (time, reason, auto reboot) and watchdog reboots in the window.
 local uw=input.usfp
 if type(uw)=='table' and (uw.data~=nil or uw.error~=nil) then uw=uw.data end
 if type(uw)=='table' then
  local lc=type(uw.last_crash)=='table' and uw.last_crash or nil
  out.summary.usfp={enabled=uw.enabled==true,usfp_reboot=uw.usfp_reboot==true,state=str(uw.state),warning=str(uw.warning),
   reboots_window=num(uw.reboots_window),
   last_crash=lc and {time=str(lc.time),event=str(lc.event),reason=str(lc.reason),kmsg=str(lc.kmsg),probes=num(lc.probes)} or nil}
  if str(uw.warning) then warn('usfp',str(uw.warning)) end
 end
 local function failure(n) return n..'-'..(errors[n] or 'record-missing') end
 local switch={};for _,p in ipairs(sw) do if str(tab(p).name) then switch[p.name]=p end end
 local bydev={};for _,e in ipairs(links) do if str(tab(e).ifname) then bydev[e.ifname]=e end end
 local ports={}
 local function base(dev)
  if not str(dev) then return nil end
  for _,p in ipairs(tab(b.ports)) do
   if str(tab(p).name) and (dev==p.name or dev:sub(1,#p.name+1)==p.name..'.') then return p.name end
  end
 end
 -- follows VLANs, bridges and bonds; Port1 must not match Port10
 local function members(dev,seen)
  local found={};if not str(dev) then return found end
  seen=seen or {};if seen[dev] then return found end;seen[dev]=true
  local p=base(dev);if p then found[p]=true end
  local d=tab(devs[dev]);local e=tab(bydev[dev])
  local parent=str(d.parent) or str(d.real) or str(e.link)
  if parent then for n in pairs(members(parent,seen)) do found[n]=true end end
  for n,x in pairs(bydev) do if x.master==dev then for k in pairs(members(n,seen)) do found[k]=true end end end
  for n,x in pairs(switch) do if x.bridge==dev then found[n]=true end end
  return found
 end
 local paths_ok=lhealthy and lst.phase=='active' and type(lst.port_paths)=='table'
 -- idle (no ASIC port in use): switchd still reports the NPU ports, which npu.ko l2fwd may switch
 local idle=lhealthy and lst.phase=='idle'
 for _,bp in ipairs(b.known and tab(b.ports) or {}) do
  if str(tab(bp).name) then
   local name=bp.name;local s=tab(switch[name]);local reasons={}
   if type(s.link)~='boolean' then add(reasons,failure('switch')) end
   if num(s.speed)==nil or num(s.speed)<0 then add(reasons,'speed-unavailable') end
   local p={name=name,kind=(bp.kind=='npu' or bp.kind=='asic') and bp.kind or 'unknown',link=type(s.link)=='boolean' and s.link or 'unknown',speed=num(s.speed) and num(s.speed)>=0 and num(s.speed) or 'unknown',reasons=reasons,
    bridges={},vlans={},interfaces={},l2=unknown(failure('l2')),lif=copy(lm[name]) or {mode='unknown',reasons={failure('lifmode')}},
    hwdom=unknown('hwdom-status-missing'),rss=unknown(errors.prs and failure('prs') or failure('rss')),qos=unknown('qos-status-missing'),lag=unknown('lag-status-missing'),multicast=unknown('multicast-status-missing')}
   -- false must not turn into unknown through and/or
   if s.link==false then p.link=false end
   unique(p.bridges,str(s.bridge))
   if errors.netifd then add(p.reasons,failure('netifd')) end
   if errors.links then add(p.reasons,failure('links')) end
   if type(p.lif)~='table' or not str(p.lif.mode) then p.lif={mode='unknown',reasons={failure('lifmode')}} end
   -- ownership: router / switch / mixed / unused, from switchd l2_status (present while disabled
   -- too)
   local own=tab(tab(lst.ownership).ports)[name]
   if type(own)=='table' then p.owner=copy(own);p.owner.mode=str(lst.mode) or str(tab(lst.ownership).mode) end
   local pp=tab(tab(lst.port_paths)[name])
   if (paths_ok or idle) and #pp>0 then
    p.l2={path=nil,reasons={},vlans=copy(pp)}
    local routed=false
    for _,v in ipairs(pp) do
     v=tab(v);local path=str(v.path) or 'unknown'
     -- a VLAN only the router uses (an interface on the port, no bridge) is not switched: it is no
     -- CPU switching path, and its reasons are not faults
     local own=false
     for _,r in ipairs(tab(v.reasons)) do if (str(r) or ''):match('^unbridged%-or%-unowned') then own=true end end
     if own and path=='cpu' then routed=true else
      if path=='asic-hardware-only' then path='asic-hardware' end
      if path=='unknown' then unique(p.l2.reasons,'invalid-l2-path') end
      if not p.l2.path then p.l2.path=path elseif p.l2.path~=path then p.l2.path='mixed' end
      for _,r in ipairs(tab(v.reasons)) do unique(p.l2.reasons,str(r)) end
     end
    end
    if not p.l2.path and routed then p.l2.path='routed' end
   elseif idle then
    -- auto with no ASIC port in use (factory default): chip idle, unassigned ports closed
    p.l2={path='cpu',reasons={'l2-idle-no-asic-port-in-use'}}
   elseif lst.phase=='disabled' and out.summary.services['switchd'].state=='disabled' then
    p.l2={path='cpu',reasons={'l2-disabled'}}
    for _,k in ipairs({'hwdom','lag','multicast','qos'}) do p[k]={path='off',reasons={'l2-disabled'}} end
   elseif lhealthy and lst.phase=='disabled' then p.l2=unknown('l2-disabled-no-readback')
   elseif not lhealthy then p.l2=unknown('l2-health-unknown-or-stopped') end
   if idle then for _,k in ipairs({'hwdom','lag','multicast','qos'}) do p[k]={path='off',reasons={'l2-idle'}} end end
   for _,v in ipairs(tab(lst.vlans)) do
    for _,m in ipairs(tab(tab(v).members)) do if tab(m).port==name then
     add(p.vlans,{vid=v.vid,tagged=m.tagged,path=paths_ok and v.path or 'unknown',reasons=copy(v.reasons) or {}})
    end end
   end
   if #p.vlans==0 then for _,v in ipairs(tab(s.asic_vlans)) do
    if type(v)=='table' then add(p.vlans,{vid=v.vid,tagged=v.tagged,path='unknown',reported_path=v.path,reasons={'l2-status-unverified'}}) end
   end end
   for _,g in ipairs(tab(tab(lst.hwdom).groups)) do
    for _,d in ipairs(tab(tab(g).devices)) do if base(d)==name then unique(p.bridges,str(g.bridge)) end end
   end
   if paths_ok then
    if type(lst.hwdom)=='table' then
     p.hwdom={path=lst.hwdom.module==true and 'available' or 'unknown',groups={},reasons={}}
     for _,g in ipairs(tab(lst.hwdom.groups)) do for _,d in ipairs(tab(tab(g).devices)) do
      if base(d)==name then add(p.hwdom.groups,copy(g));break end
     end end
     p.hwdom.members=copy(lst.hwdom.members);p.hwdom.failed=copy(lst.hwdom.failed)
    end
    local q=tab(lst.qos)
    if type(q.ports)=='table' then p.qos=type(q.ports[name])=='table' and copy(q.ports[name]) or (q.ports[name]==nil and result('unmanaged') or unknown('invalid-qos-status'));p.qos.actual=copy(tab(q.actual)[tostring(bp.asic)]);p.qos.refused=copy(q.refused) end
    -- the NPU port PP2 shaper is applied by npud, not by the L2 service
    local aq=tab(tab(ast.qos).pp2)[name]
    if type(aq)=='table' then
     if type(p.qos)~='table' or p.qos.path=='unknown' or p.qos.path=='unmanaged' then p.qos={path='npu-pp2-hw',reasons={}} end
     -- an NPU shaper (sqm npu.qos) on the port takes the place of the PP2 bucket
     if aq.path=='superseded-by-npu-sqm' then p.qos.applied={path='none',reasons={'superseded-by-npu-sqm'}}
     else p.qos.applied={path='npu-pp2-hw',kbps=num(aq.kbps),burst_kb=num(aq.cbs)} end
    elseif tab(p.qos).path=='npu-pp2-hw' then p.qos.applied={path='none',reasons={str(tab(ast.qos).error) or 'not-applied-by-npud'}} end
    local sh=tab(tab(tab(ast.qos).shaped)[name])
    if next(sh) and type(p.qos)=='table' then p.qos.software={reason=str(sh.reason),egress=str(sh.egress),ingress=str(sh.ingress),offload=str(sh.offload)} end
    if type(lst.lag)=='table' then
     p.lag={path='none',groups={}}
     for _,g in ipairs(tab(lst.lag.lags)) do if contains(tab(g).ports,name) then add(p.lag.groups,copy(g));p.lag.path=str(g.path) or 'unknown' end end
     p.lag.active=copy(lst.lag.active)
    end
    if type(lst.multicast)=='table' then
     p.multicast={path='per-vlan',vlans={},sync=copy(lst.multicast.sync)}
     for _,v in ipairs(tab(lst.multicast.plan)) do for _,pv in ipairs(p.vlans) do if tab(v).vid==pv.vid then add(p.multicast.vlans,copy(v)) end end end
    end
   end
   local dpdk=bp.kind=='npu' and num(bp.dpdk) or num(b.uplink_dpdk)
   if dpdk and dpdk>=0 and dpdk<=31 and num(rss.mask) and num(prs.mask) and num(rss.mask)>=0 and num(prs.mask)>=0 and num(rss.mask)<=(num(b.rss_max_mask) or 0) and num(prs.mask)<=(num(b.rss_max_mask) or 0) then
    local q=math.floor(rss.mask/2^dpdk)%2==1;local r=math.floor(prs.mask/2^dpdk)%2==1
    p.rss={path=q and (r and 'queue+parser' or 'queue') or (r and 'parser' or 'default'),dpdk=dpdk,queue_mask=rss.mask,parser_mask=prs.mask,reasons={}}
   end
   add(out.ports,p);ports[name]=p
  end
 end
 local contexts=tab(ast.contexts)
 local function context(iface,l3)
  if type(contexts[iface])=='table' then return contexts[iface] end
  local hit
  for _,c in pairs(contexts) do if tab(c).l3_device==l3 and l3~=nil then if hit then return nil end;hit=c end end
  return hit
 end
 local function bond_of(dev,seen)
  if not str(dev) then return nil end
  seen=seen or {};if seen[dev] then return nil end;seen[dev]=true
  if tab(bondnh.bonds)[dev] then return dev end
  local link=tab(bydev[dev]);local kind=tab(link.linkinfo).info_kind
  if kind=='bond' then return dev end
  if kind=='vlan' then return bond_of(str(link.link),seen) end
  if kind=='bridge' then
   for name,x in pairs(bydev) do if x.master==dev then local b=bond_of(name,seen);if b then return b end end end
  end
 end
 local protocol={pppoe=true,dslite=true,ipip6=true,map=true}
 local function family(i,c,af)
  local why=tab(ast.refused)[i.interface] or tab(ast.why)[i.interface]
  if mode==0 then local r=result('software','offload-disabled');unique(r.reasons,str(why));return r end
  if not b.known then return unknown(str(b.reason) or 'board-unknown') end
  if i.up==false then return result('software','interface-down') end
  if i.up~=true then return unknown('interface-up-unknown') end
  if mode~=1 then return unknown('offload-mode-unknown') end
  if str(why) then return ahealthy and result('software',why) or unknown('accel-health-unknown-or-stopped') end
  if c then
   if not ahealthy then return unknown('accel-health-unknown-or-stopped') end
   if af==6 and str(c.ipv6_refused) then return result('software',c.ipv6_refused) end
   if c.l3_device~=i.l3_device then return unknown('context-l3-device-mismatch') end
   local fam=({['4']=1,['6']=2,['46']=3})[tostring(c.fam)]
   if not fam then return unknown('context-family-invalid') end
   if (af==4 and fam==2) or (af==6 and fam==1) then return result('software','address-family-not-in-context') end
   if c.path=='software' then return result('software',str(c.why) or 'context-not-bound') end
   if c.path~='npu' then return unknown('context-path-unknown') end
   if errors.l3dev then return unknown(failure('l3dev')) end
   local e=tab(ks[i.l3_device]);local hop=num(e['nhop'..af])
   if not next(e) then return result('software','kernel-not-bound') end
   if num(c.k)==nil or num(c.ifindex)==nil or num(e.ifindex)~=num(c.ifindex) or e.under~=c.device or not str(c.tag) or e.tag~=c.tag:lower() or num(e.fam)~=fam then return unknown('kernel-context-mismatch') end
   -- a bond underlay or bond leg (or a VLAN on one) has no static next hop: bondnh picks the slave per flow, npud decaps on each slave
   local lb=(num(e.bridge)==1 and bond_of(str(e.leg))) or (num(e.bond)==1 and str(e.real))
   if lb then
    local bs=tab(tab(bondnh.bonds)[lb])
    if not next(bs) then return errors.bondnh and unknown(failure('bondnh')) or unknown('bondnh-unavailable') end
    if bs.path=='software' then return result('software',bs.reason) end
    if num(e.marked)~=1 then return result('software','kernel-family-not-offloadable') end
    return {path='npu-adapter',context=c.k,bond=lb,reasons={},evidence='kernel-binding',leg=str(e.leg)}
   end
   -- a bridge underlay has a next hop only while the bridge FDB has the peer behind a front port
   if num(e.bridge)==1 and (not hop or hop<0) then return result('software','bridge-peer-not-behind-a-port') end
   if num(e.marked)~=1 or not hop or hop<0 then return result('software','kernel-family-not-offloadable') end
   return {path='npu-adapter',context=c.k,nhop=hop,reasons={},evidence='kernel-binding',leg=str(e.leg)}
  end
  if not c and next(tab(ks[i.l3_device])) then return unknown('kernel-context-unreported') end
  if protocol[i.proto] or (str(i.l3_device) and i.l3_device:match('^pppoe%-')) then
   if errors.accel or not ahealthy then return unknown(failure('accel')) end
   return result('software',str(ast.reason) or ('no-adapter-context:'..tostring(ast.phase)))
  end
  if errors.devs then return unknown(failure('devs')) end
  local d=tab(devs[i.l3_device])
  local bond=bond_of(i.l3_device)
  local bs=bond and tab(tab(bondnh.bonds)[bond]) or nil
  -- A bond master itself has no vendor device record: bondnh decides its path (OB-paths-bond).
  if not next(d) and not bond then return unknown('device-status-missing') end
  if next(d) then
   if num(d.l3dev_bound)==1 then return unknown('kernel-context-unreported') end
   if num(d.parent_is_vlan)==1 or d.proto=='88a8' then return result('software','qinq-or-802.1ad') end
   if num(d.fp_capable)~=1 then return num(d.fp_capable)==0 and result('software','device-not-fp-capable') or unknown('fp-capable-unknown') end
  end
  if bond then
   if not next(bs) then return errors.bondnh and unknown(failure('bondnh')) or unknown('bondnh-unavailable') end
   if bs.path=='software' then return result('software',bs.reason) end
  end
  local bridge=tab(tab(bydev[i.l3_device]).linkinfo).info_kind=='bridge'
  if bridge then
   if errors.brnh then return unknown(failure('brnh')) end
   if not brnh.enabled then return result('software','brnh-disabled') end
   -- brnh sets offload_disable=1 to stop the vendor's wrong nhop assignment; brnh's own offload
   -- stays
  elseif bond then
   -- bondnh owns the private next-hop; the shared neighbour stays disabled.
  elseif num(d.offload_disable)==1 then
   if errors.links or (num(d.lif)==127 and not next(tab(bydev[i.l3_device]))) then return unknown('device-topology-missing') end
   -- offload off because of SQM / tc shaping on this device or its port
   local origin=tab(tab(ast.qos).offload_disabled)[i.l3_device]
   local sh=type(origin)=='string' and tab(tab(ast.qos).shaped)[origin] or {}
   if str(sh.reason) then return result('software',sh.reason) end
   return result('software','device-offload-disabled')
  elseif num(d.offload_disable)~=0 then return unknown('offload-disable-unknown') end
  if next(d) and num(d.up)~=1 then return unknown('device-not-up') end
  local addresses=i['ipv4-address'];if af==6 then addresses=i['ipv6-address'] end
  local has=false
  for _,a in ipairs(tab(addresses)) do
   local address=str(tab(a).address)
   if address and ((af==4 and address:match('^%d+%.%d+%.%d+%.%d+$')) or (af==6 and address:find(':',1,true) and not address:lower():match('^fe[89ab]') and not address:lower():match('^ff') and address~='::' and address~='::1')) then has=true end
  end
  has=has or (af==6 and (#tab(i['ipv6-prefix'])>0 or #tab(i['ipv6-prefix-assignment'])>0))
  if not has then return result('software','address-family-not-configured') end
  local observed=(num(tab(nhkeep[i.l3_device])['nhops'..af]) or 0)>0
  if bond then
   local nh={}
   for _,e in ipairs(tab(bondnh.next_hops)) do if e.route==i.l3_device and e.eth==(af==4 and '0800' or '86dd') then nh[#nh+1]=copy(e) end end
   -- nhkeep counts the active private next hops of the bond's neighbours on the route device
   if #nh>0 and observed then return {path='npu-bond-candidate',bond=bond,next_hops=nh,reasons={},evidence='npu-traffic'} end
   return {path='npu-bond-candidate',bond=bond,next_hops=nh,reasons={'flow-offload-not-observed'},evidence=#nh>0 and 'next-hop-programmed' or 'device-capability'}
  end
  if observed then return {path='npu-native',reasons={},evidence='npu-traffic'} end
  return {path='npu-native',reasons={'flow-offload-not-observed'},evidence='device-capability'}
 end
 if type(net.interface)~='table' then warn('netifd','interface-list-missing') end
 for _,i in ipairs(tab(net.interface)) do
  if str(tab(i).interface) then
   local c=context(i.interface,i.l3_device)
   local under=c and str(c.device) or str(tab(ks[i.l3_device]).under) or str(i.device)
   if (i.proto=='dslite' or i.proto=='ipip6' or i.proto=='map') and under==i.l3_device then
    under=str(tab(bydev[i.l3_device]).link)
   end
   local f={reasons=under and {} or {'underlay-unavailable'},netifd_device=str(i.device) or 'unknown',name=i.interface,proto=str(i.proto) or 'unknown',device=under or 'unknown',l3_device=str(i.l3_device) or 'unknown',ports={}}
   -- a bad record degrades only this interface
   for _,af in ipairs({4,6}) do local ok,r=pcall(family,i,c,af);f['ipv'..af]=ok and r or unknown('invalid-interface-record') end
   -- shaped on the NPU (sqm npu.qos): offload stays, the reason says so
   if tab(tab(tab(ast.qos).sqm_npu)[str(i.l3_device) or ''] ).state=='active' then
    for _,af in ipairs({4,6}) do add(f['ipv'..af].reasons,'npu-shaping') end
   end
   for n in pairs(members(under)) do if ports[n] then add(f.ports,n);unique(ports[n].interfaces,i.interface) end end
   for n in pairs(members(i.l3_device)) do if ports[n] then unique(f.ports,n);unique(ports[n].interfaces,i.interface) end end
   table.sort(f.ports);add(out.interfaces,f)
   -- interfaces on no front port (loopback etc.) give no warning
   for _,af in ipairs(#f.ports>0 and {4,6} or {}) do
    local r=f['ipv'..af]
    for _,reason in ipairs(r.reasons) do
     if r.path=='unknown' or (r.path=='software' and reason~='offload-disabled' and reason~='interface-down' and reason~='address-family-not-configured' and reason~='address-family-not-in-context' and not reason:match('^sqm%-active:') and reason~='npu-shaping') then
      add(warnings,{source='interface',interface=f.name,family=af,reason=reason})
     end
    end
   end
  else warn('netifd','invalid-interface-record') end
 end
 for dev,e in pairs(bydev) do
  local info=tab(e.linkinfo);local data=tab(info.info_data)
  if info.info_kind=='vlan' then for name in pairs(members(dev)) do
   local p=ports[name];if p then
    -- a VID the switch status already lists for the port (PortN.VID, bond0.VID) only names its device
    local known
    for _,v in ipairs(p.vlans) do if v.source==nil and v.vid==num(data.id) and data.protocol=='802.1Q' then known=v end end
    if known then known.device=known.device or dev
    else add(p.vlans,{device=dev,vid=num(data.id) or 'unknown',protocol=str(data.protocol) or 'unknown',source='linux',path='unknown',reasons={'linux-vlan-membership-only'}}) end
    unique(p.bridges,str(e.master))
   end
  end end
 end
 for _,p in ipairs(out.ports) do
  table.sort(p.interfaces);table.sort(p.bridges)
  table.sort(p.vlans,function(a,b) if tostring(a.vid)==tostring(b.vid) then return tostring(a.device)<tostring(b.device) end;return tostring(a.vid)<tostring(b.vid) end)
 end
 if next(tab(tab(lst.hwdom).failed)) then warn('l2','hwdom-failed') end
 if tab(tab(lst.multicast).sync).daemon=='not-running-fail-safe' then warn('l2','multicast-not-running-fail-safe') end
 -- rules that keep connections on the CPU (npu.ko perpkt, through npud)
 out.summary.cpu_rules={}
 for _,r in ipairs(tab(accel.cpu_rules)) do
  local h=str(tab(r).reason) and num(r.handle)
  if str(tab(r).reason) then add(out.summary.cpu_rules,{family=str(r.family),table=str(r.table),chain=str(r.chain),
   handle=h,module=str(r.module),connections=num(r.connections),reason=r.reason,
   name=h and h%1==0 and str(tab(input.rule_names)[tostring(r.family)..' '..tostring(r.table)..' '..tostring(r.chain)..' '..string.format('%d',h)]) or nil}) end
 end
 -- bridge netfilter (npu.ko brnf): the global switches and, per bridge and family, whether its rules
 -- may act on bridged frames (pass/off: no; filter: the first such rule; unknown: no verdict).
 -- Bridges with front ports and a verdict other than pass/off are warned about.
 local bnf,byname,portline={bridges={}},{},{}
 local function bridge(name)
  if not byname[name] then byname[name]={name=name,ports={}};add(bnf.bridges,byname[name]) end
  return byname[name]
 end
 for line in (str(accel.brnf) or ''):gmatch('[^\n]+') do
  local w={};for x in line:gmatch('%S+') do w[#w+1]=x end
  if w[1]=='global' then
   for i=2,#w-1,2 do if w[i+1]=='0' or w[i+1]=='1' then bnf[w[i]]={on=w[i+1]=='1'} end end
  elseif w[1]=='bridge' and w[3]=='members' then
   local b=bridge(w[2]);b.members={};for m in (w[4] or ''):gmatch('[^,]+') do add(b.members,m) end
  elseif w[1]=='bridge' and (w[3]=='ipv4' or w[3]=='ipv6' or w[3]=='arp') then
   if w[4]=='off' or w[4]=='pass' then bridge(w[2])[w[3]]={state=w[4]}
   elseif w[4]=='filter' and w[5] then bridge(w[2])[w[3]]={state='filter',rule=w[5]}
   elseif w[4]=='unknown' and w[5] then bridge(w[2])[w[3]]={state='unknown',reason=w[5]} end
  elseif w[1]=='port' and (w[3]=='ipv4' or w[3]=='ipv6') and w[4]=='filter' and w[5] then
   add(portline,{port=w[2],family=w[3],rule=w[5]})
  end
 end
 for _,b in ipairs(bnf.bridges) do
  for _,m in ipairs(b.members or {}) do
   for _,e in ipairs(portline) do if e.port==m then add(b.ports,e) end end
  end
  b.members=nil
  b.hardware=next(members(b.name))~=nil
  if b.hardware then
   for _,f in ipairs({'ipv4','ipv6','arp'}) do
    local v=b[f]
    if v and v.state=='filter' then warn('bridge-nf','host-ip-firewall:'..v.rule)
    elseif v and v.state=='unknown' then warn('bridge-nf','host-ip-firewall:unknown:'..v.reason) end
   end
   for _,e in ipairs(b.ports) do if base(e.port) then warn('bridge-nf','host-ip-firewall:'..e.rule) end end
  end
 end
 table.sort(bnf.bridges,function(x,y) return x.name<y.name end)
 out.summary.bridge_nf=bnf
 return out
end

function M.filter(out,port,iface)
 local r=copy(out)
 local ps,is={},{}
 for _,p in ipairs(r.ports) do
  if (not port or p.name==port) and (not iface or contains(p.interfaces,iface)) then add(ps,p) end
 end
 for _,i in ipairs(r.interfaces) do
  if (not iface or i.name==iface) and (not port or contains(i.ports,port)) then add(is,i) end
 end
 r.ports=ps;r.interfaces=is
 return r
end
return M
