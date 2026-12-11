-- Temperature/fan pure functions (discover, parse, validate, plan). I/O is in hwsensors and
-- fancontrol. The x86 controller and its channels are discovered from sysfs; the board table only
-- adds overrides (shown temperatures, labels, fan limits).
-- Lua 5.1 compatible (OpenWrt Lua 5.1.5 int32): no integer division, goto or bit operators.
local M={}

M.NPU_CACHE='/var/run/hwsensors-npu.json'
M.NPU_MAX_AGE=30          -- seconds an NPU reading stays valid
M.BASELINE='/etc/fancontrol/fan-bios-baseline'
M.STATE='/var/run/fancontrol.state'

local function num(s) return tonumber(s) end
local function round(x) return math.floor(x+0.5) end
M.round=round
function M.pct(pwm) return round((tonumber(pwm) or 0)*100/255) end
-- percent -> pwm; keep = the current pwm, kept when it displays as this percent (avoids drift)
function M.pwm_of_pct(pct,keep)
 pct=tonumber(pct);if not pct then return nil end
 if keep and M.pct(keep)==round(pct) then return tonumber(keep) end
 return round(pct*255/100)
end

local function milli(v) v=num(v);if v then return v/1000 end end
-- valid temperature: the driver gives -128 without a sensor, 0 when invalid; >=125 is a floating
-- input
function M.valid_temp(c) return type(c)=='number' and c>0 and c<125 end

-- fan sysfs names (pwm2 -> pwm2_enable, pwm2_auto_point1_pwm...)
function M.files(fan)
 local p=fan.pwm
 local f={pwm=p,enable=p..'_enable',temp_sel=p..'_temp_sel',points={}}
 for i=1,fan.points do f.points[i]={pwm=p..'_auto_point'..i..'_pwm',temp=p..'_auto_point'..i..'_temp'} end
 return f
end

-- current chip curve: read(name) reads files of the hwmon dir ->
-- {enable=,temp_sel=,points={{pwm,temp}}}
function M.read_curve(fan,read)
 local f=M.files(fan)
 local c={enable=num(read(f.enable)),temp_sel=num(read(f.temp_sel)),points={}}
 for i,p in ipairs(f.points) do
  local pw,t=num(read(p.pwm)),milli(read(p.temp))
  if not pw or not t then return nil,'curve-unreadable: '..p.pwm end
  c.points[i]={pw,t}
 end
 return c
end

-- hwmon discovery. chips = { {dir=,name=,files={name=true}} } in hwmon order; read(dir,name) ->
-- trimmed string or nil; ov = board sensors section or nil. Returns
-- {temps={ {id,label,chip,ch,dir,input} }, sources={...on the fan chip}, fan={...}|nil,
--  control='curve'|'monitor'|'none', reason=nil|'no-hardware-curve'|'no-pwm'|'no-hwmon'}.
-- fan: {id,label,dir,chip,pwm,input,points,min_pwm,max_temp,curve_enable}.
-- Tiers: curve = chip runs a temperature curve itself (pwmN_auto_point* + pwmN_temp_sel), so the
-- fan keeps following it when the service dies; monitor = pwm without a hardware curve: software
-- control would leave the fan at a fixed duty if the service dies, so the BIOS setting stays and
-- guards only log; none = no pwm channel.

-- nct6775 driver family: pwm_enable 5 = Smart Fan IV, the mode that runs the auto_point curve.
M.CURVE_ENABLE={nct6106=5,nct6116=5,nct6775=5,nct6776=5,nct6779=5,nct6791=5,nct6792=5,nct6793=5,
 nct6795=5,nct6796=5,nct6797=5,nct6798=5,nct6799=5}

-- CPU sensor labels, best first. CPUTIN is a board diode next to the socket, not the CPU.
local CPU_LABELS={'^SMBUSMASTER','^TSI%d','^PECI','^Tctl$','^Tdie$','^Package id 0$','^CPU$'}
local function cpu_rank(label)
 for i,p in ipairs(CPU_LABELS) do if label:match(p) then return i end end
end
local function label_id(label)
 local s=label:lower():gsub('[^%w]+','_'):gsub('^_+',''):gsub('_+$','')
 if not s:match('^%a') then s='t_'..s end
 return s:sub(1,32)
end
local function sorted_channels(files,pat)
 local out={}
 for f in pairs(files) do local n=f:match(pat);if n then out[#out+1]=tonumber(n) end end
 table.sort(out);return out
end

function M.discover(chips,read,ov)
 ov=ov or {}
 local D={temps={},sources={},control='none'}
 -- controlled fan: preferred pwm (board), else one whose fan spins, then BIOS auto mode, then order
 local best,bscore
 local want=ov.fans and ov.fans[1] or {}
 for ci,c in ipairs(chips) do
  for _,n in ipairs(sorted_channels(c.files,'^pwm(%d+)$')) do
   local p='pwm'..n
   local rpm=num(read(c.dir,'fan'..n..'_input'))
   local en=num(read(c.dir,p..'_enable'))
   local score=(want.pwm==p and 8 or 0)+((rpm or 0)>0 and 4 or 0)+((en or 0)>=2 and 2 or 0)
   if not bscore or score>bscore then
    local pts=0
    while c.files[p..'_auto_point'..(pts+1)..'_pwm'] and c.files[p..'_auto_point'..(pts+1)..'_temp'] do pts=pts+1 end
    best={chip=ci,dir=c.dir,name=c.name,pwm=p,input=c.files['fan'..n..'_input'] and 'fan'..n or nil,points=pts,
     enable=en,temp_sel=c.files[p..'_temp_sel'] and num(read(c.dir,p..'_temp_sel')) or nil}
    bscore=score
   end
  end
 end
 if #chips==0 then D.reason='no-hwmon' elseif not best then D.reason='no-pwm' end
 -- temperatures; CPU = best CPU label, the one the BIOS curve uses first
 local cpu,crank
 for ci,c in ipairs(chips) do
  for _,n in ipairs(sorted_channels(c.files,'^temp(%d+)_input$')) do
   local label=read(c.dir,'temp'..n..'_label') or (c.name..' temp'..n)
   local t={chip=ci,ch=n,dir=c.dir,input='temp'..n,chip_label=label}
   D.temps[#D.temps+1]=t
   local r=cpu_rank(label)
   if r and M.valid_temp(milli(read(c.dir,t.input..'_input'))) then
    -- on the fan chip first (selectable as curve source), the BIOS curve source before others
    local k=(best and ci==best.chip and 0 or 100)+((best and ci==best.chip and n==best.temp_sel) and 0 or 10)+r
    if not crank or k<crank then cpu,crank=t,k end
   end
  end
 end
 local used={}
 for _,t in ipairs(D.temps) do
  if t==cpu then t.id='cpu'
  elseif cpu_rank(t.chip_label) then t.hidden=true   -- the same CPU sensor over another path
  else t.id=label_id(t.chip_label) end
  if t.id then
   if used[t.id] then t.id=(t.id..'_'..t.chip):sub(1,32) end
   used[t.id]=true
  end
 end
 -- board list: only those ids, in board order, with board labels; else every valid input
 local shown={}
 if ov.temps then
  for _,o in ipairs(ov.temps) do
   for _,t in ipairs(D.temps) do if t.id==o.id then t.label=o.label;shown[#shown+1]=t end end
  end
 else
  for _,t in ipairs(D.temps) do
   if t.id and M.valid_temp(milli(read(t.dir,t.input..'_input'))) then t.label=t.chip_label;shown[#shown+1]=t end
  end
 end
 D.temps=shown
 for _,t in ipairs(shown) do if best and t.chip==best.chip then D.sources[#D.sources+1]=t end end
 if best then
  local ce=M.CURVE_ENABLE[best.name] or ((best.enable or 0)>=2 and best.enable or nil)
  D.fan={id=want.id or 'system',label=want.label or 'System fan',chip=best.chip,dir=best.dir,name=best.name,
   pwm=best.pwm,input=best.input,points=best.points,min_pwm=want.min_pwm,max_temp=want.max_temp or 100,curve_enable=ce}
  if best.points>=2 and best.temp_sel and ce then D.control='curve' else D.control='monitor';D.reason='no-hardware-curve' end
 end
 return D
end

-- fan limits once the BIOS baseline is known: without a board value the lowest BIOS point is the
-- minimum duty (proven to spin this fan)
function M.min_pwm(fan,baseline)
 if fan.min_pwm then return fan.min_pwm end
 local m=255
 for _,p in ipairs(baseline and baseline.points or {}) do if p[1]<m then m=p[1] end end
 return m
end

-- temperature channel of the fan chip (pwmX_temp_sel value) <-> temp id
function M.source_id(D,sel)
 for _,t in ipairs(D.sources or {}) do if t.ch==sel then return t.id end end
end
function M.source_channel(D,id)
 for _,t in ipairs(D.sources or {}) do if t.id==id then return t.ch end end
end

local MODES={[0]='off',[1]='manual',[2]='thermal-cruise',[3]='speed-cruise',[4]='smart-fan-iii',[5]='smart-fan-iv'}
-- x86 readings: read(dir,name) reads hwmon files (nil = unreadable)
function M.read_local(D,read)
 local out={temps={},fans={}}
 for _,t in ipairs(D.temps or {}) do
  local c=milli(read(t.dir,t.input..'_input'))
  out.temps[#out.temps+1]={id=t.id,label=t.label,source='x86',value=M.valid_temp(c) and c or nil}
 end
 local f=D.fan
 if f then
  local rd=function(name) return read(f.dir,name) end
  local pwm=num(rd(f.pwm))
  local fan={id=f.id,label=f.label,rpm=f.input and num(rd(f.input..'_input')) or nil,pwm=pwm,duty=pwm and M.pct(pwm) or nil,
   max_temp=f.max_temp,points=f.points,chip=f.name,channel=f.pwm,control=D.control}
  local en=num(rd(f.pwm..'_enable'))
  fan.enable=en;fan.mode=en and (MODES[en] or tostring(en)) or nil
  if D.control=='curve' then
   local curve=M.read_curve(f,rd)
   if curve then fan.temp_source=M.source_id(D,curve.temp_sel);fan.curve=curve.points end
  end
  out.fans[1]=fan
 end
 return out
end

-- NPU: fixed ML2 operations; the PHY page save/restore runs in one BSP transaction on the NPU.
function M.npu_command(S,with_phy)
 return '/usr/lib/npu/npucmd sensors '..(with_phy and '1' or '0')
end

-- 88E6193X internal PHYs (board phy entry with smi_port): the NPU reads every ASIC PHY, one
-- "S <port> <millideg>|off|error" line each; off = PHY powered down (sensor reads 0, -75 C).
-- The entry's value is the hottest port; sensor-unpowered only when every PHY is off.
-- parse -> {zones={type=C}, max=C|nil, phy={id=C}|nil, phy_port={id=n}|nil,
--           phy_reason={id=sensor-unpowered|unreadable}|nil, phy_page_error=list|nil}
function M.parse_npu(text,S,with_phy)
 local want={}
 for _,z in ipairs(((S or {}).npu or {}).zones or {}) do want[z]=true end
 local zones,max={},nil
 local bylabel,asic={},nil
 for _,p in ipairs(S.phy or {}) do bylabel[p.label]=p.id;if p.smi_port then asic=p.id end end
 local phy=with_phy and {} or nil
 local port=with_phy and {} or nil
 local reason=with_phy and {} or nil
 local seen,off=0,0
 local page_err
 for line in (text or ''):gmatch('[^\n]+') do
  local zt,zv=line:match('^Z (%S+) (%-?%d+)%s*$')
  if zt and want[zt] then
   local c=tonumber(zv)/1000
   if M.valid_temp(c) then zones[zt]=c;if not max or c>max then max=c end end
  end
  local pl,rest=line:match('^P (%w+) (.*)$')
  if pl and phy and bylabel[pl] and bylabel[pl]~=asic then
   local v=tonumber(rest:match('^phy%d+ temperatures (%-?%d+) %-?%d+'))
   local c=v and v/1000
   if M.valid_temp(c) then phy[bylabel[pl]]=c end
  end
  local sp,sv=line:match('^S (%d+) (%S+)%s*$')
  if sp and phy and asic then
   seen=seen+1
   local c=tonumber(sv) and tonumber(sv)/1000
   if sv=='off' then off=off+1
   elseif M.valid_temp(c) and (not phy[asic] or c>phy[asic]) then phy[asic]=c;port[asic]=tonumber(sp) end
  end
  -- page register restore: a value differing from the one read before is reported (temperature
  -- unaffected)
  local gl,go,ga=line:match('^G (%w+) (%S+) (%S+)%s*$')
  if gl and phy and asic and go~=ga and go~='unavailable' then
   page_err=page_err or {}
   page_err[#page_err+1]=asic..' port '..gl..': page '..go..' -> '..ga
  end
 end
 if phy then
  if asic and phy[asic]==nil then reason[asic]=(seen>0 and off==seen) and 'sensor-unpowered' or 'unreadable' end
  for _,id in pairs(bylabel) do if phy[id]==nil and not reason[id] then reason[id]='unreadable' end end
  if not next(reason) then reason=nil end
  if not next(port) then port=nil end
 end
 return {zones=zones,max=max,phy=phy,phy_port=port,phy_reason=reason,phy_page_error=page_err}
end

-- quiet preset (chips with 5 points only); temperature in C, pwm 0..255
M.QUIET={{64,60},{102,70},{153,78},{204,85},{255,90}}
function M.preset(name,fan)
 if name=='quiet' and fan.points==#M.QUIET then
  local out={};for i,p in ipairs(M.QUIET) do out[i]={p[1],p[2]} end;return out
 end
end

-- validation: point count = chip points; temperature and pwm non-decreasing; temperature
-- 20..max_temp; pwm >= min_pwm; last point pwm 255
function M.validate(points,fan)
 if type(points)~='table' or #points~=fan.points then return nil,'curve needs '..fan.points..' points' end
 local lt,lp=nil,nil
 for i,p in ipairs(points) do
  local pw,t=p[1],p[2]
  if type(pw)~='number' or pw%1~=0 or pw<0 or pw>255 then return nil,'point '..i..': pwm must be 0-255' end
  if type(t)~='number' or t%1~=0 or t<20 or t>fan.max_temp then return nil,'point '..i..': temperature must be 20-'..fan.max_temp end
  if pw<fan.min_pwm then return nil,'point '..i..': pwm below minimum '..fan.min_pwm..' ('..M.pct(fan.min_pwm)..'%)' end
  if lt and t<lt then return nil,'point '..i..': temperature lower than previous point' end
  if lp and pw<lp then return nil,'point '..i..': pwm lower than previous point' end
  lt,lp=t,pw
 end
 if points[#points][1]~=255 then return nil,'last point must be 255 (100%)' end
 return true
end

-- guard: raise every point to at least floor (max keeps the curve monotonic)
function M.with_floor(points,floor)
 local out={}
 for i,p in ipairs(points) do out[i]={(floor and p[1]<floor) and floor or p[1],p[2]} end
 return out
end

-- write plan, in order: curve points, temperature source, enable last (Smart Fan IV keeps chip
-- control)
function M.writes(fan,curve)
 local f=M.files(fan)
 local w={}
 for i,p in ipairs(curve.points) do
  w[#w+1]={f.points[i].pwm,tostring(p[1])}
  w[#w+1]={f.points[i].temp,tostring(round(p[2]*1000))}
 end
 if curve.temp_sel then w[#w+1]={f.temp_sel,tostring(curve.temp_sel)} end
 w[#w+1]={f.enable,tostring(curve.enable)}
 return w
end

-- compare with the chip (rewrites values changed elsewhere)
function M.same_curve(a,b)
 if not a or not b or a.enable~=b.enable or (b.temp_sel and a.temp_sel~=b.temp_sel) or #a.points~=#b.points then return false end
 for i=1,#a.points do
  if a.points[i][1]~=b.points[i][1] or math.abs(a.points[i][2]-b.points[i][2])>0.5 then return false end
 end
 return true
end

-- BIOS baseline file: key=value lines; fan=<id> enable= temp_sel= pointN=<pwm>@<millideg>
function M.baseline_format(fan,curve)
 local l={'# BIOS fan curve captured before first change (fancontrol); restored when mode=bios or service stops',
  'fan='..fan.id,'chip='..fan.name,'pwm='..fan.pwm,'enable='..curve.enable,'temp_sel='..curve.temp_sel}
 for i,p in ipairs(curve.points) do l[#l+1]='point'..i..'='..p[1]..'@'..round(p[2]*1000) end
 return table.concat(l,'\n')..'\n'
end
function M.baseline_parse(text,fan)
 local kv={}
 for k,v in (text or ''):gmatch('([%w_]+)=([^\n]*)') do kv[k]=v end
 -- chip= is absent in files written before discovery (NCT6779D units)
 if kv.fan~=fan.id or kv.pwm~=fan.pwm or (kv.chip and kv.chip~=fan.name) then return nil,'baseline-mismatch' end
 local c={enable=num(kv.enable),temp_sel=num(kv.temp_sel),points={}}
 if not c.enable or not c.temp_sel then return nil,'baseline-invalid' end
 for i=1,fan.points do
  local pw,t=(kv['point'..i] or ''):match('^(%d+)@(%d+)$')
  if not pw then return nil,'baseline-invalid point'..i end
  c.points[i]={tonumber(pw),tonumber(t)/1000}
 end
 return c
end

-- UCI -> wanted curve. sec: fancontrol fan section (name = board fan id): mode bios|custom,
-- temp_source, pointN_pwm, pointN_temp. Returns {mode=,curve=} (curve nil = baseline) or nil,err.
function M.desired(sec,fan,D,baseline)
 sec=sec or {}
 if (sec.mode or 'bios')~='custom' then return {mode='bios',curve=baseline} end
 local pts={}
 for i=1,fan.points do pts[i]={tonumber(sec['point'..i..'_pwm']),tonumber(sec['point'..i..'_temp'])} end
 local ok,why=M.validate(pts,fan)
 if not ok then return nil,why end
 local sel=M.source_channel(D,sec.temp_source or 'cpu')
 if not sel then return nil,'unknown temp_source '..tostring(sec.temp_source) end
 return {mode='custom',curve={enable=fan.curve_enable,temp_sel=sel,points=pts}}
end

-- UCI defaults filled from the baseline when the section has no curve points
function M.uci_defaults(baseline,fan,D)
 local o={temp_source=M.source_id(D,baseline.temp_sel) or 'cpu'}
 for i,p in ipairs(baseline.points) do o['point'..i..'_pwm']=tostring(p[1]);o['point'..i..'_temp']=tostring(round(p[2])) end
 return o
end

-- Temperature guard state machine (NPU, switch ASIC). st={active=bool,fails=n}; temp = C or nil;
-- g={enabled,high,low,fail_limit}; name prefixes the reason. fail_limit unreadable reads in a row
-- count as overheating (fail safe); released only on a reading <= low. skip (e.g. 'unpowered'):
-- no reading by design, state and failure count stay as they are.
function M.guard(st,temp,g,name,skip)
 st={active=st and st.active or false,fails=st and st.fails or 0,floor=st and st.floor,ftemp=st and st.ftemp}
 name=name or 'npu'
 if not g.enabled then return {active=false,fails=0},'disabled' end
 if temp==nil then
  if skip then return st,name..'-'..skip end
  st.fails=st.fails+1
  if st.fails>=g.fail_limit then st.active=true;return st,name..'-unreadable' end
  return st,st.active and 'hold' or 'ok'
 end
 st.fails=0
 if temp>=g.high then st.active=true;return st,name..'-hot'
 elseif st.active and temp>g.low then return st,'hold'
 else st.active=false;return st,'ok' end
end

-- Fan floor (pwm) a guard asks for, nil = none. From low to high it rises in proportion from base
-- (the curve's lowest duty) to g.floor; at high and above, and in the fail-safe state, it is
-- g.floor. A falling reading lowers it only once it is FLOOR_HYST C below the reading that set it:
-- the sensors jitter by a degree, and every change rewrites the hardware curve. Without a reading
-- (sensor powered down, a single failed read) the last floor stays. st is the guard() state.
M.FLOOR_HYST=1.5
function M.guard_floor(st,temp,g,base)
 if not g.enabled then st.floor,st.ftemp=nil,nil;return nil end
 if temp==nil then
  if st.active and st.fails>=g.fail_limit then st.floor,st.ftemp=g.floor,nil end
  return st.floor
 end
 if st.ftemp and temp<st.ftemp and temp>st.ftemp-M.FLOOR_HYST then return st.floor end
 local f
 if temp>=g.high then f=g.floor
 elseif temp>g.low and (base or 0)<g.floor then f=math.floor(base+(g.floor-base)*(temp-g.low)/(g.high-g.low)+0.5) end
 st.floor,st.ftemp=f,temp
 return f
end

-- Defaults per guard section. npu: 10 C below the passive trip (85 C). switch: 88E6193X sensor,
-- idle 67-72 C.
M.GUARD_DEFAULTS={npu={high=75,low=68,floor=178},switch={high=85,low=78,floor=178}}

function M.guard_config(sec,name)
 sec=sec or {}
 local d=M.GUARD_DEFAULTS[name or 'npu'] or M.GUARD_DEFAULTS.npu
 local function n(k,dv,lo,hi) local v=tonumber(sec[k]);if not v or v<lo or v>hi then return dv end;return v end
 local g={enabled=(sec.enabled or '1')=='1',high=n('high',d.high,40,100),low=n('low',d.low,30,100),
  floor=n('floor_pwm',d.floor,0,255),fail_limit=n('fail_limit',4,1,100)}
 if g.low>=g.high then g.low=g.high-5 end
 return g
end

return M
