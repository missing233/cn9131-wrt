-- Persistent syslog records. The daemons log through standard syslog (facility daemon, tags in M.TAGS);
-- logkeep follows `logread -f`, keeps the project tags at or above the configured level, deduplicates
-- (dedup_sec), applies a daily byte limit (only crit beyond it) and appends to a bounded ring of
-- two files.
-- Pure logic, no external dependencies; Lua 5.1-5.5.
local M={}

M.LEVELS={emerg=0,alert=1,crit=2,err=3,warn=4,notice=5,info=6,debug=7}
local ALIAS={critical='crit',error='err',warning='warn'}
M.DEFAULTS={level='warn',max_kb=8192,dedup_sec=60,daily_kb=2048,flush_sec=15}
M.LIMITS={max_kb={256,65536},dedup_sec={0,3600},daily_kb={64,65536},flush_sec={5,300}}
-- tags of the resident daemons and of the hardware scripts
M.TAGS={npud=true,switchd=true,l2ctl=true,fancontrol=true,poe=true,preinit=true,datapart=true,
 ['component-check']=true,switchinfo=true,logkeep=true,['pppoe-session']=true,['ipsec-l3dev']=true,['opkg-hold']=true}

local function env(k,d) local v=os.getenv(k);if v and v~='' then return v end;return d end
function M.paths()
 if M._paths then return M._paths end -- injected by tests
 local run=env('XGS_LOGKEEP_RUN','/var/run/logkeep')
 return {run=run,spool=run..'/spool',work=run..'/spool.work',state=run..'/state',lock=run..'/lock',
  vol=env('XGS_LOGKEEP_VOL','/data/log'),fallback=env('XGS_LOGKEEP_FALLBACK','/etc/logkeep'),
  uci=env('XGS_LOGKEEP_UCI','/etc/config/logkeep')}
end
local function q(s) return "'"..tostring(s):gsub("'","'\\''").."'" end
local function exists(p) local f=io.open(p,'r');if f then f:close();return true end;return false end
local function readall(p,maxbytes)
 local f=io.open(p,'rb');if not f then return nil end
 local sz=f:seek('end') or 0
 if maxbytes and sz>maxbytes then f:seek('set',sz-maxbytes) else f:seek('set',0) end
 local s=f:read('*a');f:close();return s
end
local function size(p) local f=io.open(p,'rb');if not f then return 0 end;local n=f:seek('end') or 0;f:close();return n end
local function mkdirp(d) os.execute('mkdir -p '..q(d)..' 2>/dev/null') end

function M.norm(l)
 l=tostring(l or ''):lower();l=ALIAS[l] or l
 return M.LEVELS[l] and l or nil
end

-- raw UCI values to a validated config; invalid values fall back to defaults. tags: extra tags to
-- keep besides M.TAGS
function M.config(raw)
 raw=raw or {}
 local c={level=M.norm(raw.level) or M.DEFAULTS.level,tags={}}
 for k,lim in pairs(M.LIMITS) do
  local v=tonumber(raw[k])
  if v then v=math.floor(v) end
  if not v or v<lim[1] or v>lim[2] then v=M.DEFAULTS[k] end
  c[k]=v
 end
 for t in tostring(raw.tags or ''):gmatch('[%w_%.%-]+') do c.tags[t]=true end
 return c
end
-- /etc/config/logkeep (options and list tags, no uci process)
function M.read_uci(path)
 local raw={}
 local s='\n'..(readall(path or M.paths().uci) or '')
 for k,v in s:gmatch("\n%s*option%s+([%w_]+)%s+'?\"?([^'\"\n]*)") do raw[k]=v end
 for v in s:gmatch("\n%s*list%s+tags%s+'?\"?([^'\"\n]*)") do raw.tags=(raw.tags or '')..' '..v end
 return M.config(raw)
end

local MON={Jan=1,Feb=2,Mar=3,Apr=4,May=5,Jun=6,Jul=7,Aug=8,Sep=9,Oct=10,Nov=11,Dec=12}
-- logread line -> {ts,fac,level,tag,msg,raw}; `Wed Oct 28 14:41:19 2026 daemon.warn l2ctl[123]:
-- msg`
function M.parse_line(line)
 local mon,d,H,Mi,S,Y,fac,lv,tag,msg=line:match('^%a%a%a (%a%a%a) +(%d+) (%d+):(%d+):(%d+) (%d+) (%a+)%.(%a+) ([^%s:]+): ?(.*)$')
 if not mon or not MON[mon] then return nil end
 local ts=os.time{year=tonumber(Y),month=MON[mon],day=tonumber(d),hour=tonumber(H),min=tonumber(Mi),sec=tonumber(S)}
 tag=tag:gsub('%[%d+%]$','')
 return {ts=ts,fac=fac,level=M.norm(lv) or 'info',tag=tag,msg=msg,raw=line}
end
function M.date(ts)
 return os.date('%a %b ',ts)..string.format('%2d',tonumber(os.date('%d',ts)))..os.date(' %H:%M:%S %Y',ts)
end
function M.wanted(cfg,e)
 if not e or M.LEVELS[e.level]>M.LEVELS[cfg.level] then return false end
 return M.TAGS[e.tag]==true or cfg.tags[e.tag]==true
end

-- dedup + daily limit. entries from parse_line; st={day,bytes,over,seen}; returns lines, st.
function M.process(cfg,entries,st,now)
 st=st or {};st.seen=st.seen or {};st.bytes=st.bytes or 0
 local out={}
 local limit=cfg.daily_kb*1024
 local function synth(ts,level,tag,msg) return M.date(ts)..' daemon.'..level..' '..tag..': '..msg end
 local function put(ts,level,line)
  local day=os.date('%Y%m%d',ts)
  if st.day~=day then st.day=day;st.bytes=0;st.over=false end
  if level~='crit' and level~='alert' and level~='emerg' and st.bytes+#line+1>limit then
   if not st.over then
    st.over=true
    out[#out+1]=synth(ts,'warn','logkeep','daily write budget ('..cfg.daily_kb..' KiB) reached; only crit and above are stored until midnight')
   end
   return
  end
  st.bytes=st.bytes+#line+1
  out[#out+1]=line
 end
 local function repeat_line(s)
  put(s.last,s.level,synth(s.last,s.level,s.tag,'last message repeated '..s.sup..' more time'..(s.sup==1 and '' or 's')..' within '..(s.last-s.first)..' s'))
 end
 for _,e in ipairs(entries) do
  local k=e.tag..'\0'..e.msg
  local s=st.seen[k]
  if s and cfg.dedup_sec>0 and e.ts-s.first<cfg.dedup_sec then
   s.sup=s.sup+1;s.last=e.ts
  else
   if s and s.sup>0 then repeat_line(s) end
   st.seen[k]={first=e.ts,last=e.ts,sup=0,level=e.level,tag=e.tag}
   put(e.ts,e.level,e.raw)
  end
 end
 for k,s in pairs(st.seen) do
  if now-s.first>=cfg.dedup_sec then
   if s.sup>0 then repeat_line(s) end
   st.seen[k]=nil
  end
 end
 return out,st
end

function M.state_save(path,st)
 local f=io.open(path..'.tmp','w');if not f then return false end
 f:write('D\t',st.day or '','\t',st.bytes or 0,'\t',st.over and 1 or 0,'\n')
 for k,s in pairs(st.seen or {}) do
  local tag,msg=k:match('^(.-)%z(.*)$')
  if tag then f:write('K\t',s.first,'\t',s.last,'\t',s.sup,'\t',s.level,'\t',tag,'\t',msg,'\n') end
 end
 f:close();return os.rename(path..'.tmp',path)
end
function M.state_load(path)
 local st={seen={},bytes=0}
 for line in (readall(path) or ''):gmatch('[^\n]+') do
  local d,b,o=line:match('^D\t([^\t]*)\t(%d+)\t(%d)$')
  if d then st.day=(d~='' and d or nil);st.bytes=tonumber(b);st.over=(o=='1') end
  local f1,l1,su,lv,tag,msg=line:match('^K\t(%d+)\t(%d+)\t(%d+)\t(%a+)\t([^\t]*)\t(.*)$')
  if f1 then st.seen[tag..'\0'..msg]={first=tonumber(f1),last=tonumber(l1),sup=tonumber(su),level=lv,tag=tag} end
 end
 return st
end

-- ring: syslog.log rotates to syslog.log.1 at max/2, total <= max_kb
function M.ring_append(dir,max_kb,text)
 if text=='' then return true end
 local half=math.floor(max_kb*1024/2)
 if #text>half then text=text:sub(-half):gsub('^[^\n]*\n','') end
 local cur,old=dir..'/syslog.log',dir..'/syslog.log.1'
 if size(cur)+#text>half then os.remove(old);os.rename(cur,old) end
 local f=io.open(cur,'a');if not f then return false end
 f:write(text);f:close();return true
end

function M.storage_dir()
 local P=M.paths()
 if exists(P.vol..'/.logkeep') then return P.vol,'persistent' end
 return P.fallback,'fallback'
end

local function lock(P)
 local ok,nixio=pcall(require,'nixio')
 if not ok then return function() end end
 local f=nixio.open(P.lock,nixio.open_flags('creat','rdwr'),'600')
 if not f then return function() end end
 f:lock('lock')
 return function() f:lock('ulock');f:close() end
end

-- one line from the follower: queue it and return the parsed entry (caller flushes crit and above
-- at once), else false
function M.accept(cfg,line)
 local e=M.parse_line(line)
 if not M.wanted(cfg,e) then return false end
 local P=M.paths()
 local f=io.open(P.spool,'a')
 if not f then mkdirp(P.run);f=io.open(P.spool,'a') end
 if not f then return false end
 f:write(line,'\n');f:close()
 return e
end

-- write the spool to the ring; returns the number of lines
function M.flush(o)
 o=o or {}
 local P=M.paths();mkdirp(P.run)
 local unlock=lock(P)
 local now=(o.now or os.time)()
 local cfg=o.cfg or M.read_uci()
 local prev=readall(P.work) or ''
 os.rename(P.spool,P.work..'.new')
 local fresh=readall(P.work..'.new') or ''
 os.remove(P.work..'.new')
 local entries={}
 for line in (prev..fresh):gmatch('[^\n]+') do
  local e=M.parse_line(line);if e then entries[#entries+1]=e end
 end
 local st=M.state_load(P.state)
 local lines
 lines,st=M.process(cfg,entries,st,now)
 local dir=M.storage_dir()
 mkdirp(dir)
 local ok=true
 if #lines>0 then ok=M.ring_append(dir,cfg.max_kb,table.concat(lines,'\n')..'\n') end
 if ok then os.remove(P.work) else
  local f=io.open(P.work,'w');if f then f:write(prev..fresh);f:close() end
 end
 M.state_save(P.state,st)
 unlock()
 return #lines
end

-- persisted lines, oldest first, at most tail
function M.read(dir,tail)
 tail=math.min(math.max(math.floor(tonumber(tail) or 2000),1),20000)
 local text=(readall(dir..'/syslog.log.1',16777216) or '')..(readall(dir..'/syslog.log',16777216) or '')
 local all={}
 for line in text:gmatch('[^\n]+') do all[#all+1]=line end
 local out={}
 for i=math.max(1,#all-tail+1),#all do out[#out+1]=all[i] end
 return out,#all
end

function M.clear(o)
 o=o or {}
 local P=M.paths();mkdirp(P.run)
 local dir=M.storage_dir()
 local unlock=lock(P)
 os.remove(dir..'/syslog.log');os.remove(dir..'/syslog.log.1');os.remove(P.spool);os.remove(P.work)
 local st=M.state_load(P.state);st.seen={};st.bytes=0;st.over=false;M.state_save(P.state,st)
 mkdirp(dir)
 M.ring_append(dir,M.read_uci().max_kb,M.date((o.now or os.time)())..' daemon.notice logkeep: persistent log cleared by user\n')
 unlock()
 return true
end

function M.status()
 local P=M.paths()
 local dir,mode=M.storage_dir()
 local cfg=M.read_uci()
 local st=M.state_load(P.state)
 return {dir=dir,mode=mode,max_kb=cfg.max_kb,level=cfg.level,dedup_sec=cfg.dedup_sec,daily_kb=cfg.daily_kb,flush_sec=cfg.flush_sec,
  used_bytes=size(dir..'/syslog.log')+size(dir..'/syslog.log.1'),today_bytes=st.bytes or 0,budget_exceeded=st.over and true or false,
  pending_bytes=size(P.spool)+size(P.work)}
end

-- rpcd logkeep: method signatures (empty tables written as {} by the plugin) and handlers
M.methods={
 read={tail=0},
 status={},
 clear={},
 get_config={},
 set_config={level='',max_kb=0,dedup_sec=0,daily_kb=0,flush_sec=0},
}
function M.rpc(method,args,o)
 args=type(args)=='table' and args or {}
 o=o or {}
 if method=='read' then
  local lines,total=M.read((M.storage_dir()),args.tail)
  return {lines=lines,total=total}
 elseif method=='status' then return M.status()
 elseif method=='clear' then M.clear(o);return {ok=true}
 elseif method=='get_config' then
  local c=M.read_uci();c.tags=nil;c.limits=M.LIMITS;c.defaults=M.DEFAULTS;return c
 elseif method=='set_config' then
  local exec=o.exec or os.execute
  local cmd={'uci -q get logkeep.main >/dev/null || uci set logkeep.main=logkeep'}
  if args.level~=nil and args.level~='' then
   local l=M.norm(args.level);if not l or M.LEVELS[l]<2 then return {error='bad-level'} end
   cmd[#cmd+1]='uci set logkeep.main.level='..q(l)
  end
  for k,lim in pairs(M.LIMITS) do
   local v=tonumber(args[k])
   if v and v~=0 then
    v=math.floor(v)
    if v<lim[1] or v>lim[2] then return {error='bad-'..k} end
    cmd[#cmd+1]='uci set logkeep.main.'..k..'='..q(tostring(v))
   end
  end
  cmd[#cmd+1]='uci commit logkeep'
  exec(table.concat(cmd,' && '))
  return {ok=true}
 end
 return {error='unknown-method'}
end

return M
