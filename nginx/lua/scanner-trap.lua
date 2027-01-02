-- edge-guard v2.0 / nginx/lua/scanner-trap.lua
-- Global case-insensitive secret/exploit/AI-agent/OAST/behavioral scanner trap for ngx_http_lua_module.
-- Fully backward-compatible with edge-guard v1 (`EDGE_GUARD_TRAP` error-log format for Fail2ban
-- `edge-guard-lua.conf`), while adding v2.0 Counter-AI capabilities when `lua_shared_dict eg_scores 32m;`
-- is configured:
--   * RFC 5952 IPv6 `::` expansion & `/64` prefix behavioral bucketing (defeats `/128` proxy rotation)
--   * ARTEX / ARTEX-Ultra / Decepticon / Plumb / Strix / Shannon / REA signatures & OAST callbacks
--   * Multi-signal OODA-loop `4xx` burst + JA4 + `.js.map` / `/openapi.json` weighted correlation
--   * Non-blocking coroutine tarpit (`ngx.sleep` + `ngx.flush`) capped at 128 concurrent connections
--   * Preserves legitimate API documentation and query surfaces on single benign hits.
--
-- Usage in nginx.conf (http {}):
--   lua_shared_dict eg_scores 32m; -- optional, enables stateful OODA behavioral scoring & tarpit cap
--   lua_package_path "/etc/nginx/lua/?.lua;;";
--   access_by_lua_file /etc/nginx/lua/scanner-trap.lua;

local ok_sigs, sigs_mod = pcall(require, "eg_signatures")
local dict = ngx.shared and ngx.shared.eg_scores or nil

local raw_uri = ngx.var.request_uri or ngx.var.uri or ""
local uri_only = ngx.var.uri or ""
local host = ngx.var.host or "-"
local method = ngx.req.get_method() or ""
local ua = ngx.var.http_user_agent or ""
local low_ua = string.lower(ua)
local ja4 = ngx.var.http_x_ja4_fingerprint or ""
local remote_addr = ngx.var.remote_addr or "0.0.0.0"

local function sanitize_token(s, max_len)
    local sub = string.sub(s or "-", 1, max_len or 200)
    sub = string.gsub(sub, "[%c%s,\"']", "_")
    if sub == "" then
        return "-"
    end
    return sub
end

local function trap(reason, code)
    local safe_reason = sanitize_token(reason, 64)
    local safe_host = sanitize_token(host, 120)
    local safe_method = sanitize_token(method, 16)
    local safe_uri = sanitize_token(raw_uri, 200)
    -- Strict format matching fail2ban/filter.d/edge-guard-lua.conf:
    -- EDGE_GUARD_TRAP reason=\S+ host=\S+ method=\S+ uri=\S*, client: <HOST>
    ngx.log(ngx.ERR, "EDGE_GUARD_TRAP reason=", safe_reason, " host=", safe_host, " method=", safe_method, " uri=", safe_uri)
    return ngx.exit(code or 444)
end

-- Expand compressed IPv6 `::` per RFC 5952 and bucket by `/64` prefix
local function client_bucket_key(ip)
    if not string.find(ip, ":", 1, true) then
        return "v4:" .. ip
    end
    local left, right = string.match(ip, "^(.-)::(.*)$")
    local hextets = {}
    if left ~= nil then
        local lparts, rparts = {}, {}
        for seg in string.gmatch(left, "([0-9a-fA-F]+)") do
            lparts[#lparts + 1] = string.format("%x", tonumber(seg, 16) or 0)
        end
        for seg in string.gmatch(right, "([0-9a-fA-F]+)") do
            rparts[#rparts + 1] = string.format("%x", tonumber(seg, 16) or 0)
        end
        local missing = 8 - (#lparts + #rparts)
        for i = 1, #lparts do hextets[#hextets + 1] = lparts[i] end
        for _ = 1, missing do hextets[#hextets + 1] = "0" end
        for i = 1, #rparts do hextets[#hextets + 1] = rparts[i] end
    else
        for seg in string.gmatch(ip, "([0-9a-fA-F]+)") do
            hextets[#hextets + 1] = string.format("%x", tonumber(seg, 16) or 0)
        end
    end
    while #hextets < 4 do hextets[#hextets + 1] = "0" end
    return string.format("v6:%s:%s:%s:%s::/64", hextets[1], hextets[2], hextets[3], hextets[4])
end

-- 1. Disallowed HTTP methods
if method == "TRACE" or method == "TRACK" or method == "CONNECT" then
    return trap("bad_method", ngx.HTTP_NOT_ALLOWED)
end

-- 2. Explicit allowlist for legitimate RFC .well-known & health endpoints (zero false positives)
local low_uri_only = string.lower(uri_only)
if string.sub(low_uri_only, 1, 27) == "/.well-known/acme-challenge"
    or string.sub(low_uri_only, 1, 23) == "/.well-known/openpgpkey"
    or low_uri_only == "/.well-known/security.txt"
    or low_uri_only == "/.well-known/mta-sts.txt"
    or low_uri_only == "/healthz"
    or low_uri_only == "/readyz" then
    return
end

-- 3. Multi-pass URL decoding (up to 3 rounds)
local decoded_uri = uri_only
local decoded_full = raw_uri
for _ = 1, 3 do
    local d_uri = ngx.unescape_uri(decoded_uri)
    local d_full = ngx.unescape_uri(decoded_full)
    if d_uri == decoded_uri and d_full == decoded_full then
        break
    end
    decoded_uri = d_uri
    decoded_full = d_full
end

local auth_hdr = ngx.var.http_authorization or ""
local inspect_full = decoded_full .. " " .. auth_hdr
local bucket = client_bucket_key(remote_addr)

-- 4. Fast compiled signature & behavioral engine when eg_signatures.lua is present
if ok_sigs and type(sigs_mod) == "table" and sigs_mod.signatures and ngx.re then
    local policy = sigs_mod.policy
    local function add_score(pts)
        if not dict then
            return pts
        end
        local nv = dict:incr("score:" .. bucket, pts, 0, policy.window_seconds)
        return nv or pts
    end

    local cur_score = dict and (dict:get("score:" .. bucket) or 0) or 0
    local matched_id = nil
    local matched_act = nil

    for _, sig in ipairs(sigs_mod.signatures) do
        local subj = decoded_uri
        if sig.target == "user_agent" then
            subj = ua
        elseif sig.target == "full_request" then
            subj = inspect_full
        end
        local from = ngx.re.find(subj, sig.pattern, "ijo")
        if from then
            cur_score = add_score(sig.weight)
            matched_id = sig.id
            matched_act = sig.action
            if sig.action == "ban" or sig.action == "canary" or sig.action == "decoy_proxy" then
                break
            end
        end
    end

    if cur_score > 0 then
        if ja4 ~= "" and policy.ja4_watch and policy.ja4_watch[ja4] then
            cur_score = add_score(policy.ja4_score_bonus)
        elseif ngx.re.find(ua, policy.programmatic_client_ua_regex, "ijo") then
            cur_score = add_score(policy.programmatic_client_score_bonus)
        end
    end

    if dict then
        -- Synchronized state-mutating race-burst detector (counters H1 last-byte / H2 single-packet waves)
        local rb_count = policy.race_burst_count or 6
        local rb_win_s = math.max(1, math.ceil((policy.race_burst_window_ms or 1000) / 1000.0))
        local rb_bonus = policy.race_burst_score_bonus or 100
        local rb_exempt = policy.race_burst_exempt and policy.race_burst_exempt[low_uri_only]
        if rb_count > 0 and (method == "POST" or method == "PUT" or method == "PATCH" or method == "DELETE") and not rb_exempt then
            local rkey = "race:" .. bucket .. ":" .. method .. ":" .. string.sub(low_uri_only, 1, 96)
            local r_hits = dict:incr(rkey, 1, 0, rb_win_s) or 1
            if r_hits >= rb_count then
                cur_score = add_score(rb_bonus)
                if not matched_id then
                    matched_id = "EG-BEHAVIOR-RACE-BURST"
                    matched_act = "ban"
                end
            end
        end

        local err_burst = dict:get("err4xx:" .. bucket) or 0
        if err_burst >= policy.ooda_burst_4xx_count then
            cur_score = add_score(policy.ooda_burst_score_bonus)
            if not matched_id then
                matched_id = "EG-BEHAVIOR-OODA-BURST"
                matched_act = "ban"
            end
        end
    end

    -- Allow interactive decoy routes (/mcp, /internal/graphql, /portal/api/client-register)
    -- to pass through to the local decoy microservice if configured, while emitting trap telemetry!
    if matched_act == "decoy_proxy" and ngx.var.eg_enable_decoy_upstream == "1" then
        ngx.log(ngx.ERR, "EDGE_GUARD_TRAP reason=", sanitize_token(matched_id, 64), " host=", sanitize_token(host, 120), " method=", sanitize_token(method, 16), " uri=", sanitize_token(raw_uri, 200))
        return
    end

    if matched_act == "canary" or matched_act == "decoy_proxy" then
        if dict then
            local active = dict:incr("tarpit_active", 1, 0, 60) or 1
            if active <= policy.tarpit_max_concurrent then
                ngx.sleep((policy.tarpit_chunk_delay_ms or 1200) / 1000.0)
            end
            dict:incr("tarpit_active", -1)
        end
        return trap(matched_id, 444)
    elseif matched_act == "ban" or cur_score >= policy.ban_threshold_score then
        return trap(matched_id or "EG-SCORE-THRESHOLD", 444)
    end
    return
end

-- 5. Standalone fallback mode (if eg_signatures.lua is not loaded)
local bad_uas = {
    "artex-enrich", "artex-auth-pentest", "artex-selfupdate", "spa-api-recon",
    "artex-recon", "verify-911-probe", "norma/0.", "katana", "caido",
    "sqlmap", "nikto", "nuclei", "wpscan", "dirbuster", "gobuster",
    "feroxbuster", "ffuf", "fuzz faster u fool", "masscan", "zgrab", "acunetix",
    "nessus", "openvas", "nmap", "hydra", "havij", "zmeu", "whatweb", "w3af",
    "skipfish", "netsparker", "jaeles", "dirsearch", "burpcollaborator"
}
for _, sig in ipairs(bad_uas) do
    if string.find(low_ua, sig, 1, true) then
        return trap("scanner_ua_" .. string.gsub(sig, "[^%w]", "_"), 444)
    end
end

local blocked_prefixes = {
    "/agents.md", "/claude.md", "/gemini.md", "/.cursorrules", "/.windsurfrules",
    "/.mcp.json", "/.well-known/mcp.json",
    "/.env", "/.git", "/.svn", "/.hg", "/.bzr", "/.htaccess", "/.htpasswd",
    "/.ds_store", "/.aws", "/.ssh", "/.docker", "/.kube", "/.npmrc", "/.pypirc",
    "/.netrc", "/.bash_history", "/id_rsa", "/id_ed25519", "/secrets", "/credentials",
    "/config.php", "/config.json", "/config.yml", "/config.yaml", "/settings.py",
    "/web.config", "/composer.json", "/composer.lock", "/package-lock.json",
    "/backup.sql", "/dump.sql", "/db.sql", "/database.sql", "/backup.zip", "/backup.tar",
    "/wp-login.php", "/wp-admin", "/wp-content", "/wp-includes", "/xmlrpc.php",
    "/phpmyadmin", "/pma", "/adminer", "/vendor/phpunit", "/eval-stdin.php",
    "/cgi-bin", "/boaform", "/actuator", "/jolokia", "/h2-console",
    "/telescope", "/horizon", "/_profiler", "/_ignition", "/debug/pprof",
    "/server-status", "/server-info", "/phpinfo", "/info.php", "/shell.php", "/cmd.php",
    "/solr", "/jenkins", "/manager/html", "/invoker", "/autodiscover"
}

local blocked_exts = {
    ".env", ".bak", ".sql", ".old", ".orig", ".swp", ".pem", ".key", ".p12", ".pfx", ".ini"
}

local bad_patterns = {
    "../", "..\\", "/etc/passwd", "/etc/shadow", "/proc/self",
    "169.254.169.254", "metadata.google.internal",
    "${jndi:", "union select", "union+select", "union%20select",
    "benchmark(", "waitfor delay", "base64_decode(", "<script",
    "__proto__", "constructor[prototype]", "{{7*7}}", "${7*7}",
    "eyjhbgcioijub25lin0", "<|im_start|>", "<|im_end|>",
    "interact.sh", "oast.pro", "oast.fun", "oast.live", "oast.site",
    "oast.online", "webhook.site", "dnslog.cn", "ceye.io", "sslip.io"
}

local low_dec = string.lower(decoded_uri)
local low_full = string.lower(inspect_full)

for _, prefix in ipairs(blocked_prefixes) do
    if string.sub(low_dec, 1, #prefix) == prefix then
        return trap("blocked_prefix", 444)
    end
end

for _, ext in ipairs(blocked_exts) do
    if #low_dec >= #ext and string.sub(low_dec, -#ext) == ext then
        return trap("secret_ext", 444)
    end
end

for _, pat in ipairs(bad_patterns) do
    if string.find(low_full, pat, 1, true) then
        return trap("exploit_payload", 444)
    end
end
