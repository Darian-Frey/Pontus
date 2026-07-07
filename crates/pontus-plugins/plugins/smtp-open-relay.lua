-- smtp-open-relay.lua — test whether an SMTP server will relay mail for an
-- external domain (an "open relay"), a serious misconfiguration abused for spam
-- (F-045). Uses the host-mediated, scope-enforced `pontus.smtp_relay_test`
-- capability (F-021), which performs the standard *non-disruptive* check: it
-- offers `MAIL FROM` / an external `RCPT TO` and observes whether the server
-- accepts it — it never sends message DATA, so no mail is ever relayed.
--
-- Clean-room (RFC 5321 SMTP verbs, C-001). Entry point: check(target).

-- Ports that commonly speak SMTP (25 = MTA, 587 = submission, 465 = smtps).
local SMTP_PORTS = { [25] = true, [587] = true }

function check(target)
  local out = {}
  for _, p in ipairs(target.ports) do
    if p.proto == "tcp" and SMTP_PORTS[p.port] then
      -- pcall: an unreachable/out-of-scope endpoint must not abort the plugin.
      local ok, r = pcall(pontus.smtp_relay_test, target.ip, p.port)
      if ok and r and r.relay_open then
        out[#out + 1] = {
          title = "SMTP open relay",
          severity = "high",
          description = "The mail server accepted an external recipient for relay "
            .. "(RCPT TO an outside domain) — an open relay abusable for spam. "
            .. "Server said: " .. (r.detail or ""),
          metadata = { port = tostring(p.port), banner = r.banner or "" },
        }
      end
    end
  end
  return out
end
