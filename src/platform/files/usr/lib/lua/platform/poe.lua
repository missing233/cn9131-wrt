-- PoE output parsing, status and apply plan (PD69104 via xgs-poe on the NPU). The tool shows no
-- on/off state: right after -o ON Detection reads Unknown for 1-3 s, so apply re-reads after
-- SETTLE_SECONDS.
local M={}

M.TOOL='/usr/bin/xgs-poe'
M.CYCLE_OFF_SECONDS=3
M.SETTLE_SECONDS=3   -- re-read delay before an ON (Unknown transition after ON)

local function trim(s) return (s:gsub('^%s+',''):gsub('%s+$','')) end
local function yes(s) if s=='Yes' then return true elseif s=='No' then return false end end
local function num(s) local n=s and tonumber(s);return n end

-- "Short(0)" / "Open Circuit(0)" / "Class 4(1)" -> 'Short',false etc.
local function valued(s)
 local text,flag=s:match('^(.-)%((%d+)%)$')
 if not text then return nil end
 return trim(text),flag~='0'
end

-- one port line: label yes/no yes/no text(n) text(n) priority limit [power voltage current]
function M.parse_port(line)
 local label,pe,pg,rest=line:match('^%s*(%w+)%s+(%a+)%s+(%a+)%s+(.*)$')
 if not label or yes(pe)==nil or yes(pg)==nil then return nil end
 local det,r2=rest:match('^(.-%(%d+%))%s+(.*)$')
 if not det then return nil end
 local cls,r3=r2:match('^(.-%(%d+%))%s*(.*)$')
 if not cls then return nil end
 local d,dv=valued(trim(det))
 local c,cv=valued(trim(cls))
 if not d or not c then return nil end
 local t={}
 for w in r3:gmatch('%S+') do t[#t+1]=w end
 if #t>5 then return nil end
 return {label=label,power_enabled=yes(pe),power_good=yes(pg),detection=d,detection_valid=dv,
  classification=c,classification_valid=cv,priority=t[1],limit=t[2],
  power_w=num(t[3]),voltage_v=num(t[4]),current_ma=num(t[5])}
end

-- returns {modules={{id=,status=,ports={labels},budget_w=}}, ports={[label]=port}, order={labels}},
-- or nil,err
function M.parse(text)
 if type(text)~='string' then return nil,'poe-output-missing' end
 local out={modules={},ports={},order={}}
 local section
 for line in text:gmatch('[^\r\n]+') do
  if line:match('^%s*Module ID|') then section='module'
  elseif line:match('^%s*Port Label|') then section='port'
  elseif line:match('^%s*|%-') then -- "Instantaneous" decoration line
  elseif line:match('%S') then
   if section=='module' then
    local t={}
    for w in line:gmatch('%S+') do t[#t+1]=w end
    -- id status labels... budget
    if #t>=3 and t[1]:match('^%d+$') and tonumber(t[#t]) then
     local m={id=tonumber(t[1]),status=t[2],budget_w=tonumber(t[#t]),ports={}}
     for i=3,#t-1 do m.ports[#m.ports+1]=t[i] end
     out.modules[#out.modules+1]=m
    else section=nil end
   elseif section=='port' then
    local p=M.parse_port(line)
    if p then
     if out.ports[p.label] then return nil,'poe-output-duplicate-port: '..p.label end
     out.ports[p.label]=p;out.order[#out.order+1]=p.label
    else section=nil end
   end
  end
 end
 if #out.modules==0 then return nil,'poe-output-no-module' end
 if #out.order==0 then return nil,'poe-output-no-port' end
 return out
end

function M.enabled(p)
 return not (p.detection=='Unknown' and not p.power_enabled)
end
function M.delivering(p) return p.power_enabled==true end

-- UCI switchd port sections (name = port) option poe '0|1', default 1. values: the uci get
-- values table. Returns {[port]=true/false} for PoE ports only.
function M.desired(values,board)
 local out={}
 for _,name in ipairs(board.poe_list or {}) do
  local s=values and values[name]
  local v=s and (s['.type']==nil or s['.type']=='port') and s.poe
  out[name]=not (v=='0' or v=='off' or v=='false')
 end
 return out
end

-- read-only status (poectl status JSON)
function M.status(parsed,board,desired)
 local out={ok=true,modules={},budget_w=0,ports={}}
 for _,m in ipairs(parsed.modules) do
  out.modules[#out.modules+1]={id=m.id,status=m.status,budget_w=m.budget_w,labels=m.ports}
  out.budget_w=out.budget_w+(m.budget_w or 0)
 end
 local drawn=0
 for _,name in ipairs(board.poe_list or {}) do
  local label=board.poe[name]
  local p=parsed.ports[label]
  local e={port=name,label=label,configured=desired[name]~=false}
  if p then
   e.enabled=M.enabled(p);e.delivering=M.delivering(p);e.power_good=p.power_good
   e.detection=p.detection;e.detection_valid=p.detection_valid
   e.class=p.classification;e.class_valid=p.classification_valid
   e.priority=p.priority;e.limit=p.limit
   e.power_w=p.power_w;e.voltage_v=p.voltage_v;e.current_ma=p.current_ma
   if p.power_w then drawn=drawn+p.power_w end
  else e.error='port-missing-from-controller' end
  out.ports[#out.ports+1]=e
 end
 out.power_w=drawn
 return out
end

-- apply plan: configured off and on now -> OFF; configured on and off now -> ON; nothing else. A
-- powered port is never touched unless configured off.
function M.plan(parsed,board,desired)
 local acts,errs={},{}
 for _,name in ipairs(board.poe_list or {}) do
  local label=board.poe[name]
  local p=parsed.ports[label]
  if not p then errs[#errs+1]=name..': port-missing-from-controller'
  else
   local on=M.enabled(p)
   if desired[name]==false and on then acts[#acts+1]={port=name,label=label,power='OFF'}
   elseif desired[name]~=false and not on and not M.delivering(p) then acts[#acts+1]={port=name,label=label,power='ON'} end
  end
 end
 return acts,errs
end

-- port name -> label; nil,err for a non-PoE port
function M.label(board,name)
 if type(name)~='string' or not board.front_set or not board.front_set[name] then return nil,'unknown-port: '..tostring(name) end
 local l=board.poe and board.poe[name]
 if not l then return nil,'port-has-no-poe: '..name end
 return l
end

-- power cycle precondition: PoE port, configured on, on now
function M.cycle_check(parsed,board,desired,name)
 local label,err=M.label(board,name);if not label then return nil,err end
 if desired[name]==false then return nil,'port-configured-off: '..name..' (switch it on instead)' end
 local p=parsed.ports[label]
 if not p then return nil,'port-missing-from-controller: '..name end
 if not M.enabled(p) then return nil,'port-switched-off: '..name..' (run apply or switch it on)' end
 return label
end

-- command arguments (labels validated by the board table; power is ON/OFF only)
function M.power_args(label,power)
 assert(type(label)=='string' and label:match('^%w+$'),'bad-label')
 assert(power=='ON' or power=='OFF','bad-power')
 return '-p '..label..' -o '..power
end

return M
