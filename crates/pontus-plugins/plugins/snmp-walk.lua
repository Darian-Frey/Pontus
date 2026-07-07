-- snmp-walk.lua — deep SNMP enumeration (F-046). Where `snmp-info` GETs a handful
-- of system scalars, this *walks* the system group (and the interface names) with
-- GetNext over the host-mediated, scope-enforced `pontus.snmp_walk` capability
-- (F-021), pulling whatever the agent will disclose. A device that answers a
-- default community leaks a detailed inventory of itself.
--
-- Needs 161/udp observed, so scan with `--udp-ports 161`. Clean-room (well-known
-- SNMPv2-MIB / IF-MIB OIDs, C-001). Entry point: check(target).

local COMMUNITIES = { "public", "private" }

-- Subtrees worth walking: the whole system group, plus interface descriptions.
local SUBTREES = {
  { oid = "1.3.6.1.2.1.1", label = "system" },
  { oid = "1.3.6.1.2.1.2.2.1.2", label = "interfaces (ifDescr)" },
}

-- Friendly names for the system-group leaves (last two OID arcs).
local SYS_LEAF = {
  ["1.0"] = "sysDescr", ["2.0"] = "sysObjectID", ["3.0"] = "sysUpTime",
  ["4.0"] = "sysContact", ["5.0"] = "sysName", ["6.0"] = "sysLocation",
}

local function snmp_open(target)
  for _, p in ipairs(target.ports) do
    if p.proto == "udp" and p.port == 161 then return true end
  end
  return false
end

function check(target)
  local out = {}
  if not snmp_open(target) then return out end

  for _, community in ipairs(COMMUNITIES) do
    -- Probe the system subtree first; if it walks, this community works.
    local sys = pontus.snmp_walk(target.ip, community, SUBTREES[1].oid)
    if sys and #sys > 0 then
      out[#out + 1] = {
        title = "SNMP walkable with community '" .. community .. "'",
        severity = "medium",
        description = "The SNMP agent answered a GetNext walk to the default "
          .. "community '" .. community .. "' — it discloses its full system group.",
        metadata = { community = community },
      }
      -- Record the readable system scalars.
      for _, vb in ipairs(sys) do
        local leaf = vb.oid:match("1%.3%.6%.1%.2%.1%.1%.(%d+%.%d+)$")
        local name = leaf and SYS_LEAF[leaf] or vb.oid
        if vb.value ~= "" then
          out[#out + 1] = {
            title = name .. " disclosed via SNMP",
            severity = "info",
            description = name .. ": " .. vb.value,
            metadata = { community = community, oid = vb.oid },
          }
        end
      end
      -- Then the interface list (best-effort; may be empty on a host with none).
      local ifs = pontus.snmp_walk(target.ip, community, SUBTREES[2].oid)
      local names = {}
      for _, vb in ipairs(ifs or {}) do
        if vb.value ~= "" then names[#names + 1] = vb.value end
      end
      if #names > 0 then
        out[#out + 1] = {
          title = "Network interfaces disclosed via SNMP",
          severity = "info",
          description = "Interfaces: " .. table.concat(names, ", "),
          metadata = { community = community, count = tostring(#names) },
        }
      end
      break -- one working community is enough
    end
  end
  return out
end
