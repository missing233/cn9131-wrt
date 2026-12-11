-- Close unassigned front ports early at boot (portclose boot; pure, Lua 5.1). Until netifd and
-- the L2 service run, a port no config mentions must not pass traffic.
-- The criterion is a mention in the config text (PortN in network, ports of asic_vlan): a superset
-- of the ownership result. The first L2 reconcile converges exactly and reopens assigned ports
-- nobody brought up.
local M={}

-- front ports mentioned in config text (uci -q show output)
function M.mentioned(texts,front)
 local set={};local names={};for _,n in ipairs(front) do names[n]=true end
 for _,t in ipairs(texts) do
  for tok in tostring(t or ''):gmatch('Port[%w]+') do if names[tok] then set[tok]=true end end
 end
 return set
end

-- from uci -q show switchd only the asic_vlan port lists (untagged/tagged) count as assignment
function M.switch_vlan_lines(show)
 local out={}
 for line in tostring(show or ''):gmatch('[^\n]+') do
  if line:match('%.untagged=') or line:match('%.tagged=') then out[#out+1]=line end
 end
 return table.concat(out,'\n')
end

-- ports to close: not mentioned in front, netdev present
function M.boot_plan(front,used,exists)
 local close={}
 for _,n in ipairs(front) do if not used[n] and exists(n) then close[#close+1]=n end end
 return close
end

-- same format as switchd admin.json ({"owned":[...]}), so the steady-state reconcile takes these
-- ports over
function M.owned_json(list)
 local q={};for i,n in ipairs(list) do q[i]='"'..n..'"' end
 return '{"owned":['..table.concat(q,',')..']}'
end

-- run only in auto mode with l2.enabled=1 and close_unassigned != 0
function M.wanted(l2)
 l2=l2 or {}
 return l2.enabled=='1' and l2.mode~='manual' and l2.close_unassigned~='0'
end

return M
