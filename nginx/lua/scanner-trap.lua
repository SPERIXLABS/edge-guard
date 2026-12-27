-- edge-guard / scanner-trap.lua
-- Global case-insensitive secret/exploit/UA scanner trap for ngx_http_lua_module.
-- Decodes URL encoding up to 3 rounds, explicitly allowlists legitimate /.well-known/
-- endpoints, emits unspoofable EDGE_GUARD_TRAP error-log telemetry, and drops with 444.
--
-- Usage in nginx.conf (http {}):
--   access_by_lua_file /etc/nginx/lua/scanner-trap.lua;

local raw_uri = ngx.var.request_uri or ngx.var.uri or ""
local uri_only = ngx.var.uri or ""
local host = ngx.var.host or "-"
local method = ngx.req.get_method() or ""
local ua = ngx.var.http_user_agent or ""
local low_ua = string.lower(ua)

local function trap(reason, code)
    local safe_uri = string.gsub(string.sub(raw_uri, 1, 200), "[%c\"]", "_")
    ngx.log(ngx.ERR, "EDGE_GUARD_TRAP reason=", reason, " host=", host, " method=", method, " uri=", safe_uri)
    return ngx.exit(code or 444)
end

-- 1. Disallowed HTTP methods
if method == "TRACE" or method == "TRACK" or method == "CONNECT" then
    return trap("bad_method", ngx.HTTP_NOT_ALLOWED)
end

-- 2. Explicit allowlist for legitimate RFC .well-known endpoints (zero false positives)
local low_uri_only = string.lower(uri_only)
if string.sub(low_uri_only, 1, 27) == "/.well-known/acme-challenge"
    or string.sub(low_uri_only, 1, 23) == "/.well-known/openpgpkey"
    or low_uri_only == "/.well-known/security.txt"
    or low_uri_only == "/.well-known/mta-sts.txt" then
    return
end

-- 3. Known offensive vulnerability scanner User-Agents
local bad_uas = {
    "sqlmap", "nikto", "nuclei", "wpscan", "dirbuster", "gobuster",
    "feroxbuster", "ffuf", "masscan", "zgrab", "acunetix", "nessus",
    "openvas", "nmap", "hydra", "havij", "zmeu", "whatweb", "w3af",
    "skipfish", "netsparker", "jaeles", "dirsearch", "burpcollaborator"
}
for _, sig in ipairs(bad_uas) do
    if string.find(low_ua, sig, 1, true) then
        return trap("scanner_ua_" .. sig, 444)
    end
end

-- 4. Secret, VCS, config, backup, CMS, and exploit prefixes
local blocked_prefixes = {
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
    "${jndi:", "union select", "union+select", "union%20select",
    "benchmark(", "waitfor delay", "base64_decode(", "<script"
}

local function check_decoded(u, full_req)
    local low = string.lower(u)
    local low_full = string.lower(full_req)

    if string.find(low, "/%.env$", 1, false)
        or string.find(low, "/%.env%.", 1, false)
        or string.find(low, "/%.env/", 1, false)
        or string.find(low, "/%.git$", 1, false)
        or string.find(low, "/%.git/", 1, false)
        or string.find(low, "/%.aws$", 1, false)
        or string.find(low, "/%.aws/", 1, false) then
        return "secret_dotpath"
    end

    for _, prefix in ipairs(blocked_prefixes) do
        if string.sub(low, 1, #prefix) == prefix then
            return "blocked_prefix"
        end
    end

    for _, ext in ipairs(blocked_exts) do
        if #low >= #ext and string.sub(low, -#ext) == ext then
            return "secret_ext"
        end
    end

    for _, pat in ipairs(bad_patterns) do
        if string.find(low_full, pat, 1, true) then
            return "exploit_payload"
        end
    end

    return nil
end

local cur_uri = uri_only
local cur_full = raw_uri
for _ = 1, 3 do
    local reason = check_decoded(cur_uri, cur_full)
    if reason then
        return trap(reason, 444)
    end
    local d_uri = ngx.unescape_uri(cur_uri)
    local d_full = ngx.unescape_uri(cur_full)
    if d_uri == cur_uri and d_full == cur_full then
        break
    end
    cur_uri = d_uri
    cur_full = d_full
end
