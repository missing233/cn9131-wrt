-- Canonical JSON encode/decode (shared by the switchd tools and the diff tests). Lua 5.1-5.5.
-- Encoding: object keys sorted by bytes; a table with consecutive integer keys 1..n is an array; an empty table is {};
-- numbers with an integer value (5.3+ float 8.0 included) are integers, as Lua 5.1 + luci.jsonc on the device writes them.
-- Numeric keys of non-array tables become decimal string keys. Functions/userdata encode as "<function>".
local M={}
local function isarray(t)
 local n=0
 for k in pairs(t) do
  if type(k)~='number' or k<1 or k%1~=0 then return false end
  n=n+1
 end
 for i=1,n do if t[i]==nil then return false end end
 return n>0
end
M.isarray=isarray
local function esc(s)
 return '"'..s:gsub('[%c"\\]',function(c)
  if c=='"' then return '\\"' elseif c=='\\' then return '\\\\' elseif c=='\n' then return '\\n'
  elseif c=='\t' then return '\\t' elseif c=='\r' then return '\\r' end
  return string.format('\\u%04x',c:byte())
 end)..'"'
end
local function num(n)
 if n~=n or n==math.huge or n==-math.huge then return 'null' end
 if n%1==0 and n>-2^53 and n<2^53 then return string.format('%d',n) end
 return string.format('%.17g',n)
end
local function key(k)
 if type(k)=='number' then return num(k) end
 return tostring(k)
end
function M.encode(v,seen)
 local t=type(v)
 if t=='nil' then return 'null'
 elseif t=='boolean' then return v and 'true' or 'false'
 elseif t=='number' then return num(v)
 elseif t=='string' then return esc(v)
 elseif t=='table' then
  seen=seen or {}
  if seen[v] then error('json: cycle') end
  seen[v]=true
  local out
  if isarray(v) then
   out={};for i=1,#v do out[i]=M.encode(v[i],seen) end
   out='['..table.concat(out,',')..']'
  else
   local ks={};local map={}
   for k in pairs(v) do local s=key(k);ks[#ks+1]=s;map[s]=v[k] end
   table.sort(ks)
   out={};for _,k in ipairs(ks) do out[#out+1]=esc(k)..':'..M.encode(map[k],seen) end
   out='{'..table.concat(out,',')..'}'
  end
  seen[v]=nil
  return out
 end
 return '"<'..t..'>"'
end
-- decoding (array -> sequence, object -> table; null left out)
function M.decode(s)
 local i=1
 local function ws() i=s:find('[^ \t\r\n]',i) or #s+1 end
 local val
 local function str()
  local out={};i=i+1
  while true do
   local c=s:sub(i,i)
   if c=='' then error('json: unterminated string') end
   if c=='"' then i=i+1;break end
   if c=='\\' then
    local e=s:sub(i+1,i+1)
    if e=='u' then
     local h=tonumber(s:sub(i+2,i+5),16);i=i+6
     if h>=0xD800 and h<0xDC00 and s:sub(i,i+1)=='\\u' then
      local l=tonumber(s:sub(i+2,i+5),16);h=0x10000+(h-0xD800)*1024+(l-0xDC00);i=i+6
     end
     if h<0x80 then out[#out+1]=string.char(h)
     elseif h<0x800 then out[#out+1]=string.char(0xC0+math.floor(h/64),0x80+h%64)
     elseif h<0x10000 then out[#out+1]=string.char(0xE0+math.floor(h/4096),0x80+math.floor(h/64)%64,0x80+h%64)
     else out[#out+1]=string.char(0xF0+math.floor(h/262144),0x80+math.floor(h/4096)%64,0x80+math.floor(h/64)%64,0x80+h%64) end
    else
     out[#out+1]=({n='\n',t='\t',r='\r',b='\b',f='\f'})[e] or e;i=i+2
    end
   else out[#out+1]=c;i=i+1 end
  end
  return table.concat(out)
 end
 function val()
  ws()
  local c=s:sub(i,i)
  if c=='{' then
   local t={};i=i+1;ws()
   if s:sub(i,i)=='}' then i=i+1;return t end
   while true do
    ws();local k=str();ws();assert(s:sub(i,i)==':','json: expected :');i=i+1
    t[k]=val();ws()
    local d=s:sub(i,i);i=i+1
    if d=='}' then return t end
    assert(d==',','json: expected ,')
   end
  elseif c=='[' then
   local t={};i=i+1;ws()
   if s:sub(i,i)==']' then i=i+1;return t end
   local n=0
   while true do
    n=n+1;t[n]=val();ws()
    local d=s:sub(i,i);i=i+1
    if d==']' then return t end
    assert(d==',','json: expected ,')
   end
  elseif c=='"' then return str()
  elseif s:sub(i,i+3)=='true' then i=i+4;return true
  elseif s:sub(i,i+4)=='false' then i=i+5;return false
  elseif s:sub(i,i+3)=='null' then i=i+4;return nil
  else
   local n=s:match('^-?%d+%.?%d*[eE]?[-+]?%d*',i)
   assert(n and #n>0,'json: bad value at '..i)
   i=i+#n;return tonumber(n)
  end
 end
 local v=val();ws()
 return v
end
return M
