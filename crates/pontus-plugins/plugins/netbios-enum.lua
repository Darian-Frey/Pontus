-- netbios-enum.lua — enumerate a host's NetBIOS name table (F-046) via a
-- node-status (NBSTAT) query over the host-mediated, scope-enforced
-- `pontus.netbios_names` capability (F-021). The names a Windows/Samba host
-- announces reveal its machine name, workgroup/domain and the roles it plays
-- (file server, domain controller, master browser).
--
-- Needs 137/udp observed, so scan with `--udp-ports 137`. Clean-room (RFC 1002
-- NetBIOS name service + well-known suffix codes, C-001). Entry point: check(target).

local function nbt_open(target)
  for _, p in ipairs(target.ports) do
    if p.proto == "udp" and p.port == 137 then return true end
  end
  return false
end

function check(target)
  local out = {}
  if not nbt_open(target) then return out end

  local names = pontus.netbios_names(target.ip)
  if not names or #names == 0 then return out end

  -- Summarise the machine + workgroup, then list every announced name/role.
  local labels = {}
  for _, n in ipairs(names) do
    labels[#labels + 1] = n.name .. " (" .. n.service .. ")"
  end
  out[#out + 1] = {
    title = "NetBIOS names disclosed",
    severity = "low",
    description = "Node status returned " .. #names .. " NetBIOS name(s): "
      .. table.concat(labels, ", "),
    metadata = { count = tostring(#names) },
  }
  return out
end
