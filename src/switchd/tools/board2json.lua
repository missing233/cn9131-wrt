-- Board table Lua -> JSON (switchd reads JSON). usage: lua board2json.lua <boards/xgs136.lua> > xgs136.json
-- The Lua board table is the only file to edit; rerun this script after changing it (tests/run.sh checks that both match).
local here=(arg[0]:match('^(.*)/[^/]*$') or '.')
local J=dofile(here..'/json.lua')
local path=assert(arg[1],'usage: board2json.lua <board.lua>')
local f=assert(io.open(path,'rb'));local s=f:read('*a');f:close()
local fn
if setfenv then fn=assert(loadstring(s,'@'..path));setfenv(fn,{}) else fn=assert(load(s,'@'..path,'t',{})) end
local t=fn()
-- one line per top-level key, one line per port in ports (easy to diff)
local ks={};for k in pairs(t) do ks[#ks+1]=k end;table.sort(ks)
local out={}
for _,k in ipairs(ks) do
 local v=t[k]
 if k=='ports' then
  local p={};for i,x in ipairs(v) do p[i]='  '..J.encode(x) end
  out[#out+1]=' "ports":[\n'..table.concat(p,',\n')..'\n ]'
 else out[#out+1]=' '..J.encode(k)..':'..J.encode(v) end
end
io.write('{\n'..table.concat(out,',\n')..'\n}\n')
