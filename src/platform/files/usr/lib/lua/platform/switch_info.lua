-- Pure parsers for switchinfo (read-only port/MAC views). Lua 5.1.
local M={}

-- From the board table (xgs.board): FRONT = front ports in display order, ASIC = name → chip port.
local BD=require'platform.board'.active()
M.FRONT=BD.front
M.ASIC=BD.asic
local ASIC_NAME={} for n,i in pairs(M.ASIC) do ASIC_NAME[i]=n end
M.ASIC_NAME=ASIC_NAME

local function kv(line)
 local t={}
 for k,v in line:gmatch('(%w[%w_]*)=(%S+)') do t[k]=tonumber(v) or v end
 return t
end

-- "PORT port=.. link=.. ..." lines → map name → status
function M.ports(text)
 local out={}
 for line in (text or ''):gmatch('[^\n]+') do
  if line:match('^PORT ') then
   local t=kv(line);local n=ASIC_NAME[t.port]
   if n then out[n]={link=t.link==1,duplex=t.duplex,speed=tonumber(t.speed) or t.speed,forwarding=t.state==3,state=t.state} end
  end
 end
 return out
end

-- "MIB port=N k=v ..." → name → counters (octets combined to 64-bit)
function M.mib(text)
 local out={}
 for line in (text or ''):gmatch('[^\n]+') do
  if line:match('^MIB ') then
   local t=kv(line);local n=ASIC_NAME[t.port]
   if n then
    t.port=nil
    t.in_octets=(t.in_octets_hi or 0)*4294967296+(t.in_octets_lo or 0)
    t.out_octets=(t.out_octets_hi or 0)*4294967296+(t.out_octets_lo or 0)
    t.in_octets_hi,t.in_octets_lo,t.out_octets_hi,t.out_octets_lo=nil,nil,nil,nil
    out[n]=t
   end
  end
 end
 return out
end

-- ATU port vector → list of names (bit 0 = CPU/NPU uplink)
function M.vector(v)
 local out={}
 for i=0,10 do
  if math.floor(v/2^i)%2==1 then out[#out+1]=i==0 and 'cpu' or ASIC_NAME[i] end
 end
 return out
end

-- "ATU fid=.. mac=.. ports=.. state=.." → entries
function M.atu(text)
 local out={}
 for line in (text or ''):gmatch('[^\n]+') do
  if line:match('^ATU ') then
   local t=kv(line)
   -- trunk=1: the ports field holds the trunk id.
   local trunk=t.trunk==1
   -- Multicast MACs (I/G bit) never age: state 7 is MC_STATIC.
   local mcast=type(t.mac)=='string' and tonumber(t.mac:sub(2,2),16) and tonumber(t.mac:sub(2,2),16)%2==1
   local kind=mcast and (t.state==7 and 'mc-static' or ('mc-state-'..t.state))
    or t.state==14 and 'static' or (t.state>=1 and t.state<=7) and 'dynamic' or ('state-'..t.state)
   out[#out+1]={vid=t.fid,mac=t.mac,ports=trunk and {'trunk'..t.ports} or M.vector(t.ports),trunk=trunk and t.ports or nil,type=kind,
    age=(not mcast and t.state>=1 and t.state<=7) and t.state or nil,source='asic'}
  end
 end
 return out
end

-- VLAN ids present in an XGS_ASIC_SNAPSHOT_2 (FID == VID in managed plans)
function M.snapshot_fids(snap)
 local out={}
 for vid,fid in (snap or ''):gmatch('\nVLAN (%d+) (%d+) ') do out[#out+1]=tonumber(fid) end
 return out
end

-- brctl showmacs output → entries (port names resolved via port_no map)
function M.brctl_macs(bridge,text,ports)
 local out={}
 for line in (text or ''):gmatch('[^\n]+') do
  local no,mac,islocal,age=line:match('^%s*(%d+)%s+(%x%x:%x%x:%x%x:%x%x:%x%x:%x%x)%s+(%a+)%s+([%d.]+)')
  if no and islocal=='no' then
   out[#out+1]={bridge=bridge,mac=mac:lower(),ports={ports[tonumber(no)] or ('port'..no)},type='dynamic',age_seconds=tonumber(age),source='linux'}
  end
 end
 return out
end

-- Kernel bridge FDB from /sys/class/net/<br>/brforward (binary). struct __fdb_entry is 16 bytes
-- (mac[6], port_no, is_local, ageing_timer_value u32, port_hi, pad, unused u16); the SFOS kernel
-- appends 4 more bytes. busybox brctl has no showmacs.
-- The stride is detected: accepted only if every is_local is 0/1 and every port_hi is 0.
local function fdb_valid(blob,stride)
 if #blob==0 or #blob%stride~=0 then return false end
 for i=1,#blob,stride do
  local isl,hi=blob:byte(i+7),blob:byte(i+12)
  if isl>1 or hi~=0 then return false end
 end
 return true
end

function M.fdb_stride(blob)
 if type(blob)~='string' or #blob==0 then return nil end
 local s20,s16=fdb_valid(blob,20),fdb_valid(blob,16)
 if s20 and not s16 then return 20 end
 if s16 and not s20 then return 16 end
 if s20 and s16 then return nil end -- ambiguous: refuse rather than guess
 return nil
end

-- include_local=true also returns the bridge's own MACs with type='local' (CPU-domain FDB sync)
function M.brforward(bridge,blob,ports,include_local)
 local out={}
 if type(blob)~='string' or #blob==0 then return out end
 local stride=M.fdb_stride(blob)
 if not stride then return nil,'unrecognised-fdb-layout' end
 for i=1,#blob,stride do
  local b={blob:byte(i,i+11)}
  if b[8]==0 or include_local then
   local mac=string.format('%02x:%02x:%02x:%02x:%02x:%02x',b[1],b[2],b[3],b[4],b[5],b[6])
   local no=b[7]+blob:byte(i+12)*256
   local age=b[9]+b[10]*256+b[11]*65536+b[12]*16777216
   out[#out+1]={bridge=bridge,mac=mac,ports={ports[no] or ('port'..no)},type=b[8]==0 and 'dynamic' or 'local',age_seconds=age/100,source='linux'}
  end
 end
 return out
end

return M
