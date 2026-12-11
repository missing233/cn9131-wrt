-- Board table selection, validation and derivation. Lua 5.1, pure plus a few read-only I/O calls.
-- Order (active()): use(model), cache /var/run/board, live identification (NPU board number
-- first, then DMI). The model is never taken from configuration.
-- Any failure gives the unknown board: an empty derived table, so services leave the ASIC/NPU
-- alone; the reason is in reason.
local M={}

M.LIB_DPDK_MAX=4          -- DPDK port limit of the NPU adapter and RSS libraries (rss mask <= 31)
-- supported ASIC driver (ASIC entries of the NPU agent.so, switchd); board ports may use any subset of
-- the chip ports, the others are kept disabled
M.ASIC_DRIVER={chip='88E6193X',cpu_port=0,ports=10}
M.CACHE='/var/run/board'
M.PLATFORM='/opt/sophos/bin/xgs-platform'
M.DMI='/sys/class/dmi/id/'
M.DMI_KEYS={'sys_vendor','product_name','product_version','board_name','board_vendor','bios_version'}
-- This kernel has no DMI sysfs; the raw SMBIOS table (/sys/firmware/dmi/tables/DMI, root only) is
-- parsed instead.
M.DMI_RAW='/sys/firmware/dmi/tables/DMI'
M.NO_NPU=false            -- true: do not ask the NPU (early boot, DMI only)
M.SYSINFO_DIR='/tmp/sysinfo'  -- OpenWrt sysinfo directory (procd ubus system board reads model/board_name)

-- board directory, relative to this file (/usr/lib/lua/platform -> /usr/share/platform/boards)
local function here()
 local src=debug.getinfo(1,'S').source or ''
 return src:sub(1,1)=='@' and src:sub(2):match('^(.*)/[^/]*$') or '.'
end
M.dir=here()..'/../../../share/platform/boards'

local function read(p,n)
 local f=io.open(p,'rb');if not f then return nil end
 local s=f:read(n or 65536);f:close();return s
end
local function trim(s) return s and (s:gsub('^%s+',''):gsub('%s+$','')) or nil end
local function int(n,lo,hi) return type(n)=='number' and n%1==0 and n>=lo and n<=hi end
local function sorted_keys(t) local k={} for x in pairs(t) do k[#k+1]=x end table.sort(k) return k end

-- data only: empty environment, no bytecode
local function load_data(path)
 local s=read(path,1048576);if not s then return nil,'board-table-missing: '..path end
 if s:byte(1)==27 then return nil,'board-table-bytecode: '..path end
 local fn,err
 if setfenv then fn,err=loadstring(s,'@'..path);if fn then setfenv(fn,{}) end
 else fn,err=load(s,'@'..path,'t',{}) end
 if not fn then return nil,'board-table-syntax: '..tostring(err) end
 local ok,t=pcall(fn)
 if not ok or type(t)~='table' then return nil,'board-table-invalid: '..tostring(t) end
 return t
end

function M.validate(b)
 local function bad(m) return nil,'board-table-invalid: '..m end
 if type(b)~='table' then return bad('not a table') end
 if type(b.model)~='string' or not b.model:match('^[%w_%-]+$') or b.model=='unknown' then return bad('model') end
 local pre=b.name_prefix
 if type(pre)~='string' or not pre:match('^%a[%w]*$') then return bad('name_prefix') end
 if type(b.ports)~='table' or #b.ports==0 then return bad('ports') end
 local names,chip,dpdk,poe,ledphy={},{},{},{},{}
 local has_asic=false
 for i,p in ipairs(b.ports) do
  if type(p)~='table' or type(p.name)~='string' then return bad('port '..i) end
  local n=p.name
  if #n>15 or n:sub(1,#pre)~=pre or not n:sub(#pre+1):match('^%a*%d+$') then return bad('port name '..n) end
  if names[n] then return bad('duplicate port '..n) end
  names[n]=true
  if p.kind=='asic' then
   has_asic=true
   if not int(p.asic,1,63) or chip[p.asic] then return bad('asic port number of '..n) end
   chip[p.asic]=n
   if p.dpdk~=nil then return bad('asic port '..n..' has dpdk') end
  elseif p.kind=='npu' then
   if not int(p.dpdk,0,63) or dpdk[p.dpdk] then return bad('dpdk port number of '..n) end
   dpdk[p.dpdk]=n
   if p.asic~=nil then return bad('npu port '..n..' has asic') end
  else return bad('kind of '..n) end
  if p.lif~=nil and not int(p.lif,0,126) then return bad('lif of '..n) end
  if p.max_mbps~=nil and not int(p.max_mbps,10,400000) then return bad('max_mbps of '..n) end
  if p.media~=nil and p.media~='rj45' and p.media~='sfp' and p.media~='sfp+' then return bad('media of '..n) end
  if p.sfp~=nil then
   local s=p.sfp
   if type(s)~='table' or (p.media~='sfp' and p.media~='sfp+') then return bad('sfp of '..n) end
   local allowed={serdes={auto=1,['1000base-x']=1,sgmii=1,['2500base-x']=1},an={auto=1,on=1,off=1},duplex={full=1},speeds={[1000]=1,[2500]=1,[10000]=1}}
   for k,v in pairs(s) do
    if not allowed[k] or type(v)~='table' or #v==0 then return bad('sfp '..tostring(k)..' of '..n) end
    for _,x in ipairs(v) do if not allowed[k][x] then return bad('sfp '..k..' of '..n) end end
   end
  end
  if p.poe~=nil then
   local l=type(p.poe)=='table' and p.poe.label
   if type(l)~='string' or not l:match('^%w+$') or #l>8 or poe[l] then return bad('poe label of '..n) end
   poe[l]=n
  end
  -- LED PHY IDs are unique; AQR412C also needs its MDIO address.
  if p.led~=nil then
   local L=p.led
   if type(L)~='table' or not int(L.phy,0,31) or ledphy[L.phy] then return bad('led phy of '..n) end
   ledphy[L.phy]=n
   if L.chip=='88e6193x' then
    if p.kind~='asic' or not int(L.default,0,255) then return bad('led of '..n) end
   elseif L.chip=='aqr412c' then
    if not int(L.mdio,0,31) then return bad('led mdio of '..n) end
   elseif L.chip=='npu-gpio' then
    if p.kind~='npu' or (p.media~='sfp' and p.media~='sfp+') then return bad('led of '..n) end
   else return bad('led chip of '..n) end
  end
 end
 local a=b.asic
 if has_asic then
  if type(a)~='table' or type(a.chip)~='string' or not int(a.cpu_port,0,63) or not int(a.ports,1,63) or not int(a.uplink_dpdk,0,63) then
   return bad('asic')
  end
  if dpdk[a.uplink_dpdk] then return bad('asic uplink dpdk collides with '..dpdk[a.uplink_dpdk]) end
  for n in pairs(chip) do if n>a.ports or n==a.cpu_port then return bad('asic port '..n..' outside chip') end end
 elseif a~=nil then return bad('asic without asic ports') end
 -- OpenWrt model names for /tmp/sysinfo (optional)
 if b.board_name~=nil and (type(b.board_name)~='string' or not b.board_name:match('^[a-z0-9][a-z0-9_,%-]*$') or #b.board_name>63) then return bad('board_name') end
 if b.model_name~=nil and (type(b.model_name)~='string' or not b.model_name:match('^[%w][%w ._/%-]*$') or #b.model_name>63) then return bad('model_name') end
 local m=b.match
 if type(m)~='table' then return bad('match') end
 for _,k in ipairs({'partno','dmi'}) do if m[k]~=nil and type(m[k])~='table' then return bad('match.'..k) end end
 if b.rss~=nil and (type(b.rss)~='table' or (b.rss.default_mask~=nil and not int(b.rss.default_mask,0,2^31))) then return bad('rss') end
 if b.defaults~=nil and (type(b.defaults)~='table' or (b.defaults.wan~=nil and not names[b.defaults.wan]) or (b.defaults.lan~=nil and not names[b.defaults.lan])) then return bad('defaults') end
 if b.sensors~=nil then local ok,why=M.validate_sensors(b.sensors);if not ok then return bad('sensors: '..why) end end
 local sl=b.status_led
 if sl~=nil and (type(sl)~='table' or type(sl.green)~='string' or not sl.green:match('^[%w_:%-]+$')
  or type(sl.red)~='string' or not sl.red:match('^[%w_:%-]+$')) then return bad('status_led') end
 return true
end

-- sensors/fan section: optional overrides only; the x86 controller and its channels are found at
-- run time (sensors.discover). Fields that reach sysfs paths or NPU commands use restricted
-- characters.
function M.validate_sensors(s)
 if type(s)~='table' then return nil,'not a table' end
 local function id(v) return type(v)=='string' and v:match('^[%a][%w_]*$') and #v<=32 end
 local function text(v) return type(v)=='string' and #v<=64 and not v:find('[%c"\'\\]') end
 local ids={}
 for i,t in ipairs(type(s.temps)=='table' and s.temps or {}) do
  if type(t)~='table' or not id(t.id) or ids[t.id] or not text(t.label) then return nil,'temps '..i end
  ids[t.id]=true
 end
 local fids={}
 for i,f in ipairs(type(s.fans)=='table' and s.fans or {}) do
  if type(f)~='table' or not id(f.id) or fids[f.id] or not text(f.label)
   or (f.pwm~=nil and not (type(f.pwm)=='string' and f.pwm:match('^pwm%d+$')))
   or (f.min_pwm~=nil and not int(f.min_pwm,0,255)) or (f.max_temp~=nil and not int(f.max_temp,40,127)) then
   return nil,'fans '..i end
  fids[f.id]=true
 end
 if s.npu~=nil then
  if type(s.npu)~='table' or type(s.npu.zones)~='table' or #s.npu.zones==0 or (s.npu.label~=nil and not text(s.npu.label)) then return nil,'npu' end
  for _,z in ipairs(s.npu.zones) do if type(z)~='string' or not z:match('^[%w_%-%.]+$') then return nil,'npu zone' end end
 end
 for i,p in ipairs(type(s.phy)=='table' and s.phy or {}) do
  if type(p)~='table' or not id(p.id) or ids[p.id] or not (type(p.label)=='string' and p.label:match('^%w+$') and #p.label<=8) or not text(p.title)
   or (p.smi_port~=nil and not int(p.smi_port,0,31)) then
   return nil,'phy '..i end
  ids[p.id]=true
 end
 return true
end

-- names: port name list. style 'dash' -> "Port1-8, PortF1/F2"; 'dots' ->
-- "Port1..Port12/PortF1/PortF2".
function M.range(names,style,prefix)
 prefix=prefix or 'Port'
 local groups,order={},{}
 for _,n in ipairs(names or {}) do
  local l,d=n:sub(#prefix+1):match('^(%a*)(%d+)$')
  if l then
   if not groups[l] then groups[l]={};order[#order+1]=l end
   table.insert(groups[l],tonumber(d))
  end
 end
 local parts={}
 for _,l in ipairs(order) do
  local g=groups[l];table.sort(g)
  local runs,i={},1
  while i<=#g do
   local j=i;while j<#g and g[j+1]==g[j]+1 do j=j+1 end
   runs[#runs+1]={g[i],g[j]};i=j+1
  end
  local out={}
  for _,r in ipairs(runs) do
   local a,b=r[1],r[2]
   if style=='dots' then
    if b-a>=2 then out[#out+1]=prefix..l..a..'..'..prefix..l..b
    else for x=a,b do out[#out+1]=prefix..l..x end end
   else
    if b-a>=2 then out[#out+1]=prefix..l..a..'-'..b
    elseif b>a then out[#out+1]=prefix..l..a..'/'..l..b
    else out[#out+1]=prefix..l..a end
   end
  end
  parts[#parts+1]=table.concat(out,style=='dots' and '/' or ', ')
 end
 return table.concat(parts,style=='dots' and '/' or ', ')
end

local function empty(model,reason)
 return {model=model or 'unknown',known=false,reason=reason,ports={},front={},front_set={},kind={},
  npu={},npu_list={},asic={},asic_name={},asic_list={},asic_driver=false,npu_present=false,
  cpu_port=nil,uplink_dpdk=nil,dpdk_max=-1,rss_max_mask=0,rss_default_mask=0,
  poe={},poe_list={},led={},led_list={},status_led=nil,base_pattern='^(\255+)',ranges={asic='',npu='',front='',front_dots=''},defaults={}}
end
M.empty=empty

function M.derive(b)
 local D=empty(b.model,nil);D.known=true;D.description=b.description;D.board=b
 D.prefix=b.name_prefix;D.defaults=b.defaults or {}
 D.board_name=b.board_name;D.model_name=b.model_name  -- OpenWrt model names (sysinfo)
 D.sensors=b.sensors  -- sensors/fan (no section = not shown, fan not controlled)
 local letters={}
 for _,p in ipairs(b.ports) do
  D.ports[#D.ports+1]=p;D.front[#D.front+1]=p.name;D.front_set[p.name]=true;D.kind[p.name]=p.kind
  for c in p.name:sub(#b.name_prefix+1):gmatch('%a') do letters[c]=true end
  if p.kind=='npu' then D.npu[p.name]=p.dpdk;D.npu_list[#D.npu_list+1]=p.name
  else D.asic[p.name]=p.asic;D.asic_name[p.asic]=p.name end
  -- PoE ports: port name -> xgs-poe port label
  if p.poe then D.poe[p.name]=p.poe.label;D.poe_list[#D.poe_list+1]=p.name end
  -- port LEDs: port name -> {phy,chip,port|mdio,default}
  if p.led then
   D.led[p.name]={phy=p.led.phy,chip=p.led.chip,port=p.asic,mdio=p.led.mdio,default=p.led.default}
   D.led_list[#D.led_list+1]=p.name
  end
 end
 D.status_led=b.status_led
 for _,n in ipairs(sorted_keys(D.asic_name)) do D.asic_list[#D.asic_list+1]=D.asic_name[n] end
 -- Lua pattern of port names (XGS136: ^(Port[%dF]+))
 D.base_class='[%d'..table.concat(sorted_keys(letters))..']+'
 D.base_pattern='^('..b.name_prefix..D.base_class..')'
 local dp={}
 for _,d in pairs(D.npu) do dp[d]=true end
 if #D.asic_list>0 then D.cpu_port=b.asic.cpu_port;D.uplink_dpdk=b.asic.uplink_dpdk;dp[b.asic.uplink_dpdk]=true;D.asic_chip=b.asic.chip end
 for d in pairs(dp) do
  if d>D.dpdk_max then D.dpdk_max=d end
  local v=1;for _=1,d do v=v*2 end;D.rss_max_mask=D.rss_max_mask+v  -- integer (2^d is a float in 5.3+)
 end
 D.npu_present=next(dp)~=nil
 D.rss_default_mask=(b.rss and b.rss.default_mask) or D.rss_max_mask
 -- validate() keeps the board's chip ports within 1..ports
 local A=M.ASIC_DRIVER
 D.asic_driver=#D.asic_list>0 and b.asic.chip==A.chip and b.asic.cpu_port==A.cpu_port and b.asic.ports==A.ports
 if #D.asic_list>0 and not D.asic_driver then D.asic_reason='asic-driver-unsupported: '..tostring(b.asic.chip)..' ports '..#D.asic_list end
 D.ranges={asic=M.range(D.asic_list,'dash',b.name_prefix),npu=M.range(D.npu_list,'dash',b.name_prefix),
  front=M.range(D.front,'dash',b.name_prefix),front_dots=M.range(D.front,'dots',b.name_prefix)}
 return D
end

function M.load(model)
 if type(model)~='string' or not model:match('^[%w_%-]+$') then return nil,'board-model-invalid: '..tostring(model) end
 local b,err=load_data(M.dir..'/'..model..'.lua');if not b then return nil,err end
 local ok,why=M.validate(b);if not ok then return nil,why end
 if b.model~=model then return nil,'board-table-invalid: model '..tostring(b.model)..' in '..model..'.lua' end
 return b
end

function M.models()
 local out={}
 local p=io.popen('ls '..("'"..M.dir:gsub("'","'\\''").."'")..' 2>/dev/null')
 if p then for l in p:lines() do local m=l:match('^([%w_%-]+)%.lua$');if m then out[#out+1]=m end end;p:close() end
 table.sort(out);return out
end

-- Raw SMBIOS table to the sysfs key names. Structure: type(1) length(1) handle(2) + formatted area
-- (length bytes) + NUL-separated strings ending in a double NUL.
-- type 0 BIOS: vendor@4 version@5; type 1 system: manufacturer@4 product@5 version@6 serial@7; type
-- 2 board: the same offsets (string numbers from 1, 0 = none).
function M.parse_smbios(blob)
 local f={}
 if type(blob)~='string' then return f end
 local pos,n=1,#blob
 while pos+3<=n do
  local typ,len=blob:byte(pos,pos+1)
  if len<4 or pos+len-1>n then break end
  local strs,q=nil,pos+len
  strs={}
  while q<=n do
   local z=blob:find('\0',q,true)
   if not z then q=n+1;break end
   if z==q then                          -- empty string = end of the string set
    q=q+1
    if #strs==0 and blob:byte(q)==0 then q=q+1 end   -- an empty string set is two NULs
    break
   end
   strs[#strs+1]=blob:sub(q,z-1);q=z+1
  end
  local function str(off)
   local i=len>off and blob:byte(pos+off) or 0
   local v=i>0 and strs[i] or nil
   v=v and trim(v)
   if v and v~='' then return v end
  end
  local function put(k,off) local v=str(off);if v and f[k]==nil then f[k]=v end end
  if typ==0 then put('bios_version',5)
  elseif typ==1 then put('sys_vendor',4);put('product_name',5);put('product_version',6)
  elseif typ==2 then put('board_vendor',4);put('board_name',5);put('board_serial',7)
  elseif typ==127 then break end
  pos=q
 end
 return f
end

-- facts: {partno=,sys_vendor=,product_name=,board_name=,bios_version=,...}; readers injectable
-- (tests)
function M.facts(readf,run)
 readf=readf or function(p) return read(p,65536) end
 run=run or function(c) local p=io.popen(c..' 2>/dev/null');if not p then return nil end;local s=p:read('*a');p:close();return s end
 local f={}
 for _,k in ipairs(M.DMI_KEYS) do local v=trim(readf(M.DMI..k));if v and v~='' then f[k]=v end end
 -- keys sysfs cannot give come from the raw SMBIOS table
 for k,v in pairs(M.parse_smbios(readf(M.DMI_RAW))) do if f[k]==nil then f[k]=v end end
 if M.NO_NPU then return f end   -- early boot: the NPU is not up, do not run xgs-platform / dmesg
 -- xgs-platform reads /tmp/sophos_platform.bin copied from the NPU by xgs-host-startup; no output
 -- before the NPU is up
 local s=run(M.PLATFORM..' npu0.assembly.partno')
 local v=s and s:match('npu0%.assembly%.partno=([%w%-]+)')
 -- fallback: usfp_firewall logs "Detected platform XGS_DT2, Assembly AMDA0201-0003, ..." at load
 if not v then s=run("dmesg | grep -m1 'Detected platform'");v=s and s:match('Assembly (AMDA[%w%-]+)') end
 if v then f.partno=v end
 return f
end

local function match_all(spec,facts)
 for k,pat in pairs(spec) do
  if type(facts[k])~='string' or not facts[k]:match(pat) then return false end
 end
 return next(spec)~=nil
end
-- boards: {model=board,...}. Returns model,method or nil,reason.
function M.detect(facts,boards)
 local hit={}
 local method=facts.partno and 'partno' or 'dmi'
 for _,model in ipairs(sorted_keys(boards)) do
  local m=boards[model].match or {}
  if facts.partno then
   for _,pat in ipairs(m.partno or {}) do if facts.partno:match(pat) then hit[#hit+1]=model;break end end
  else
   for _,spec in ipairs(m.dmi or {}) do if match_all(spec,facts) then hit[#hit+1]=model;break end end
  end
 end
 local id=facts.partno and ('partno '..facts.partno) or ('dmi '..tostring(facts.product_name)..'/'..tostring(facts.board_name)..' bios '..tostring(facts.bios_version))
 if #hit==1 then return hit[1],method end
 if #hit==0 then return nil,'board-unknown: '..id end
 return nil,'board-ambiguous: '..table.concat(hit,',')..' ('..id..')'
end

local function all_boards()
 local t,errs={},{}
 for _,m in ipairs(M.models()) do local b,e=M.load(m);if b then t[m]=b else errs[#errs+1]=e end end
 return t,errs
end

local function from_model(model,method)
 local b,err=M.load(model)
 if not b then local D=empty(model,err);D.method=method;return D end
 local D=M.derive(b);D.method=method;return D
end

-- live identification (ignores use and the cache); returns the derived table, writes the cache on
-- success
function M.detect_live(write_cache)
 local boards,errs=all_boards()
 local facts=M.facts()
 local model,why=M.detect(facts,boards)
 local D
 if model then D=M.derive(boards[model]);D.method=why
 else D=empty('unknown',why..(#errs>0 and ('; '..table.concat(errs,'; ')) or ''));D.method='detect' end
 D.facts=facts
 if model and write_cache~=false then
  local f=io.open(M.CACHE..'.new','w')
  if f then f:write('model=',model,'\nmethod=',tostring(D.method),'\n');f:close();os.rename(M.CACHE..'.new',M.CACHE) end
 end
 return D
end

local active
function M.use(model) active=from_model(model,'use');return active end
function M.reset() active=nil end
function M.active()
 if active then return active end
 local c=read(M.CACHE)
 local cm=c and c:match('model=([%w_%-]+)')
 if cm then active=from_model(cm,'cache');return active end
 local ok,D=pcall(M.detect_live,false)
 if not ok then D=empty('unknown','board-detect-error: '..tostring(D));D.method='detect' end
 active=D;return active
end

-- OpenWrt sysinfo files /tmp/sysinfo/{model,board_name}, read by procd (ubus system board) and the
-- LuCI overview; the native preinit leaves them empty without DMI sysfs.
-- sysinfo(early) writes the board table names; early = preinit, DMI only, no cache. Returns
-- board_name,model_name or nil,reason.
local function put_file(path,text)
 local f=io.open(path..'.new','w');if not f then return false end
 f:write(text,'\n');f:close();return os.rename(path..'.new',path)
end
function M.sysinfo(early)
 local saved=M.NO_NPU
 M.NO_NPU=early and true or false;M.reset()
 local ok,D=pcall(M.active)
 M.NO_NPU=saved;M.reset()
 if not ok then return nil,'board-detect-error: '..tostring(D) end
 if not D.known then return nil,D.reason or 'board-unknown' end
 if not D.board_name or not D.model_name then return nil,'board-table-without-names' end
 os.execute("mkdir -p '"..M.SYSINFO_DIR:gsub("'","'\\''").."' 2>/dev/null")
 if not (put_file(M.SYSINFO_DIR..'/board_name',D.board_name) and put_file(M.SYSINFO_DIR..'/model',D.model_name)) then
  return nil,'sysinfo-write-failed'
 end
 return D.board_name,D.model_name
end

-- for sh
local function shq(s) return "'"..tostring(s):gsub("'","'\\''").."'" end
-- LED class names of a front port's lamps (<color>:<function>-<port label>): the link/activity lamp
-- green:lan-N, on RJ45 ports the speed lamp colours green/amber:speed-lan-N (mainline LED_FUNCTION_SPEED_LAN)
function M.led_class(D,name,speed)
 local n=name:sub(#D.prefix+1):lower()
 return speed=='1000' and 'amber:speed-lan-'..n or speed=='100' and 'green:speed-lan-'..n or 'green:lan-'..n
end

function M.env(D)
 local L={}
 local function put(k,v) L[#L+1]=k..'='..shq(v) end
 put('XGS_BOARD_MODEL',D.model);put('XGS_BOARD_KNOWN',D.known and 1 or 0);put('XGS_BOARD_REASON',D.reason or '')
 put('XGS_BOARD_METHOD',D.method or '')
 put('XGS_BOARD_ASIC',D.known and D.asic_driver and 1 or 0)
 put('XGS_BOARD_NPU',D.known and D.npu_present and 1 or 0)
 put('XGS_BOARD_FRONT',table.concat(D.front,' '))
 put('XGS_BOARD_ASIC_PORTS',table.concat(D.asic_list,' '))
 put('XGS_BOARD_NPU_PORTS',table.concat(D.npu_list,' '))
 local leds={}
 local media={}
 for _,p in ipairs(D.ports) do media[p.name]=p.media end
 for _,n in ipairs(D.led_list) do
  leds[#leds+1]=n..'='..M.led_class(D,n)
  if media[n]=='rj45' then
   leds[#leds+1]=n..'@100='..M.led_class(D,n,'100');leds[#leds+1]=n..'@1000='..M.led_class(D,n,'1000')
  end
 end
 put('XGS_BOARD_PORT_LEDS',table.concat(leds,','))
 put('XGS_RSS_MAX_MASK',string.format('%d',D.rss_max_mask))
 put('XGS_RSS_DEFAULT_MASK',string.format('%d',D.rss_default_mask))
 return table.concat(L,'\n')..'\n'
end

-- Factory port roles: lan = the only br-lan member (board defaults.lan, else the first front
-- port); wan only when the board names one. Returns {lan=,wan=}.
function M.defaults(D)
 assert(D.known,'board unknown: '..tostring(D.reason))
 return {lan=D.defaults.lan or D.front[1],wan=D.defaults.wan}
end

return M
