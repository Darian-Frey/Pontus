-- unauth-services.lua — flag data/management services that answer *without
-- authentication*, a classic exposure that complements CVE intel (F-045). It
-- actively but non-disruptively probes each candidate service over the host-
-- mediated, scope-enforced `pontus.tcp_probe` / `pontus.http_get` capabilities
-- (F-021), so it only ever touches hosts already in the scan's scope. It reads;
-- it never writes, authenticates, or exploits.
--
-- Covers: Redis (PING), memcached (stats), Elasticsearch (/), Docker Engine API
-- (/version). Clean-room (well-known default ports + published handshake strings,
-- C-001). Entry point: check(target).

local function add(out, port, title, sev, desc)
  out[#out + 1] = { title = title, severity = sev, description = desc, metadata = { port = tostring(port) } }
end

-- True if `tbl` contains `port`/tcp among the observed ports.
local function has_tcp(target, port)
  for _, p in ipairs(target.ports) do
    if p.proto == "tcp" and p.port == port then return true end
  end
  return false
end

-- Redis: an unauthenticated server replies "+PONG" to PING; one requiring a
-- password replies with "-NOAUTH ..." (or "-ERR ... authentication").
local function check_redis(out, target, port)
  local ok, resp = pcall(pontus.tcp_probe, target.ip, port, "PING\r\n")
  if not ok or not resp then return end
  if resp:find("+PONG", 1, true) then
    add(out, port, "Unauthenticated Redis", "high",
        "Redis answered PING with +PONG without authentication — full read/write "
        .. "access to the datastore is exposed.")
  end
end

-- memcached: "stats\r\n" returns "STAT ..." lines on an open instance.
local function check_memcached(out, target, port)
  local ok, resp = pcall(pontus.tcp_probe, target.ip, port, "stats\r\n")
  if not ok or not resp then return end
  if resp:find("STAT ", 1, true) then
    add(out, port, "Unauthenticated memcached", "high",
        "memcached returned statistics to an unauthenticated `stats` command — "
        .. "cached data is exposed and the instance may be abusable for amplification.")
  end
end

-- Elasticsearch: GET / returns JSON with a "cluster_name" and (on an open node)
-- HTTP 200 rather than 401.
local function check_elasticsearch(out, target, port)
  local ok, r = pcall(pontus.http_get, "http://" .. target.ip .. ":" .. port .. "/")
  if not ok or not r then return end
  if r.status == 200 and r.body and r.body:find("cluster_name", 1, true) then
    add(out, port, "Unauthenticated Elasticsearch", "high",
        "Elasticsearch answered GET / with cluster info and no authentication — "
        .. "indexed data is readable and possibly writable.")
  end
end

-- Docker Engine API: GET /version returns JSON with "ApiVersion" when the daemon
-- socket is exposed over TCP without TLS auth.
local function check_docker(out, target, port)
  local ok, r = pcall(pontus.http_get, "http://" .. target.ip .. ":" .. port .. "/version")
  if not ok or not r then return end
  if r.status == 200 and r.body and r.body:find("ApiVersion", 1, true) then
    add(out, port, "Exposed Docker Engine API", "critical",
        "The Docker daemon API answered /version without authentication — this "
        .. "grants effective root on the host (arbitrary container/volume control).")
  end
end

function check(target)
  local out = {}
  if has_tcp(target, 6379) then check_redis(out, target, 6379) end
  if has_tcp(target, 11211) then check_memcached(out, target, 11211) end
  if has_tcp(target, 9200) then check_elasticsearch(out, target, 9200) end
  -- Docker's plaintext API port is 2375 (2376 is TLS); only probe the plaintext one.
  if has_tcp(target, 2375) then check_docker(out, target, 2375) end
  return out
end
