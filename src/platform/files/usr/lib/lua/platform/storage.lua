-- Data partition: sda1 boot, sda2 system (squashfs + overlay), sda3 data = the rest of the disk.
-- Pure logic used by datapart.
-- plan() only appends or grows partition 3 to the disk end; anything uncertain is unsafe with a
-- reason. foreign() names any other filesystem signature found, which is never formatted.
local M={}

M.TYPE_LINUX='0FC63DAF-8483-4772-8E79-3D69D8477DE4'
M.TYPE_BIOS='21686148-6449-6E6F-744E-656564454649'
M.ALIGN=2048          -- sectors (1 MiB)
M.MIN_SECTORS=131072  -- data partition of at least 64 MiB, else none (root partition fallback)
M.GROW_MIN=M.ALIGN    -- grow only when >= 1 MiB is free at the disk end
M.DATA_N=3
M.LABEL='data'
M.GPT_TAIL=33         -- backup GPT: 32 sectors of entries + 1 header sector

-- `sfdisk -d /dev/sda`: label: gpt / first-lba: 34 / last-lba: N / sector-size: 512; /dev/sda1 :
-- start=512, size=32768, type=..., uuid=..., name="..."
function M.parse_dump(text)
 local t={parts={}}
 for line in tostring(text or ''):gmatch('[^\n]+') do
  local k,v=line:match('^([%w%-]+):%s*(.-)%s*$')
  if k=='label' then t.label=v
  elseif k=='last-lba' then t.lastlba=tonumber(v)
  elseif k=='first-lba' then t.firstlba=tonumber(v)
  elseif k=='sector-size' then t.sector=tonumber(v)
  else
   local node,rest=line:match('^(%S+)%s*:%s*(.*)$')
   if node and rest:match('start=') then
    local n=tonumber(node:match('(%d+)$'))
    local p={node=node}
    for kk,vv in rest:gmatch('(%w+)=%s*("?[^,"]*"?)') do p[kk]=vv:gsub('^"',''):gsub('"$','') end
    p.start=tonumber(p.start);p.size=tonumber(p.size)
    if p.type then p.type=p.type:upper() end
    if not n or not p.start or not p.size then return nil,'unparsable partition line: '..line end
    if t.parts[n] then return nil,'duplicate partition '..n end
    t.parts[n]=p
   end
  end
 end
 return t
end

local function align_up(x,a) return math.ceil(x/a)*a end

-- t: parse_dump result; dev_sectors: disk size in sectors; rootn: root partition number (2).
-- Returns {action='none'|'create'|'grow'|'unsafe', reason=, start=, size=, old_size=}
function M.plan(t,dev_sectors,rootn)
 rootn=rootn or 2
 local function unsafe(r) return {action='unsafe',reason=r} end
 if not t then return unsafe('no partition table') end
 if t.label~='gpt' then return unsafe('partition table is '..tostring(t.label)..', not gpt') end
 if t.sector and t.sector~=512 then return unsafe('sector size '..t.sector..' not supported') end
 dev_sectors=tonumber(dev_sectors)
 if not dev_sectors or dev_sectors<=0 then return unsafe('unknown disk size') end
 local root=t.parts[rootn]
 if not t.parts[1] or not root then return unsafe('partition 1 or root partition '..rootn..' missing') end
 if rootn~=2 then return unsafe('root is partition '..rootn..', expected 2') end
 local usable_last=dev_sectors-M.GPT_TAIL-1           -- backup GPT goes to the last usable sectors at the disk end
 local root_end=root.start+root.size-1
 for n,p in pairs(t.parts) do
  if n~=1 and n~=2 and n~=M.DATA_N and n~=128 then return unsafe('unexpected partition '..n) end
  if p.size<=0 then return unsafe('partition '..n..' has no size') end
  if n~=M.DATA_N and p.start+p.size-1>root_end then return unsafe('partition '..n..' lies after the root partition') end
  if p.start+p.size-1>usable_last then return unsafe('partition '..n..' extends beyond the disk') end
 end
 local d=t.parts[M.DATA_N]
 if not d then
  local start=align_up(root_end+1,M.ALIGN)
  local size=math.floor((usable_last-start+1)/M.ALIGN)*M.ALIGN
  if size<M.MIN_SECTORS then return {action='none',reason='free space after root too small ('..math.max(size,0)..' sectors)'} end
  return {action='create',start=start,size=size}
 end
 if d.start<=root_end then return unsafe('partition 3 starts inside or before the root partition') end
 if d.type and d.type~=M.TYPE_LINUX then return unsafe('partition 3 has type '..d.type..', not Linux filesystem') end
 local size=math.floor((usable_last-d.start+1)/M.ALIGN)*M.ALIGN
 if size-d.size>=M.GROW_MIN then return {action='grow',start=d.start,size=size,old_size=d.size} end
 return {action='none',reason='partition 3 already reaches the end of the disk'}
end

local function u(s,o,n) local v=0;for i=n,1,-1 do v=v*256+(s:byte(o+i) or 0) end;return v end -- o: 0-based offset, little endian
M.u=u

-- ext2/3/4 superblock at offset 1024: magic 0xEF53 @+56, block count lo @+4 / hi @+0x150 (64bit),
-- log_block_size @+24, label @+120 (16 bytes)
function M.superblock(s)
 if not s or #s<2048 then return nil end
 if u(s,1024+56,2)~=0xEF53 then return nil end
 local bs=1024*2^u(s,1024+24,4)
 local incompat=u(s,1024+96,4)
 local blocks=u(s,1024+4,4)
 if math.floor(incompat/0x80)%2==1 then blocks=blocks+u(s,1024+0x150,4)*4294967296 end
 local label=s:sub(1024+121,1024+136)
 local z=label:find('\0',1,true);if z then label=label:sub(1,z-1) end
 return {label=label,bytes=blocks*bs,block_size=bs}
end

-- name a known signature (called when not ext4). s is at least 68 KiB (btrfs superblock at 64 KiB).
function M.foreign(s)
 s=s or ''
 local function at(o,sig) return s:sub(o+1,o+#sig)==sig end
 if at(0,'hsqs') then return 'squashfs' end
 if at(0,'XFSB') then return 'xfs' end
 if at(0,'LUKS\186\190') then return 'luks' end
 if at(3,'NTFS    ') then return 'ntfs' end
 if at(3,'EXFAT   ') then return 'exfat' end
 if at(512,'EFI PART') then return 'gpt' end
 if at(512,'LABELONE') or at(0,'LABELONE') then return 'lvm2' end
 if at(4086,'SWAPSPACE2') or at(4086,'SWAP-SPACE') then return 'swap' end
 if u(s,1024,4)==0xF2F52010 then return 'f2fs' end
 if at(0x10040,'_BHRfS_M') then return 'btrfs' end
 if at(32769,'CD001') then return 'iso9660' end
 if at(510,'\85\170') and (at(54,'FAT') or at(82,'FAT32')) then return 'vfat' end
 if at(510,'\85\170') then return 'mbr/boot sector' end
 return nil
end

function M.allzero(s) s=tostring(s);return s==string.rep('\0',#s) end

return M
