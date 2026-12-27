-- edge-guard v2.0 / nginx/lua/eg_log_hook.lua
-- Optional `log_by_lua_file` hook recording 4xx OODA-loop error bursts per IPv4 /32 or IPv6 /64.
local ok_sigs, sigs_mod = pcall(require, "eg_signatures")
local dict = ngx.shared and ngx.shared.eg_scores or nil
if not dict or not ok_sigs then
    return
end

local status = tonumber(ngx.var.status) or 200
if status == 400 or status == 401 or status == 403 or status == 404 or status == 422 then
    local ip = ngx.var.remote_addr or "0.0.0.0"
    local bucket
    if not string.find(ip, ":", 1, true) then
        bucket = "v4:" .. ip
    else
        local left, right = string.match(ip, "^(.-)::(.*)$")
        local hextets = {}
        if left ~= nil then
            local lparts, rparts = {}, {}
            for seg in string.gmatch(left, "([0-9a-fA-F]+)") do lparts[#lparts + 1] = string.format("%x", tonumber(seg, 16) or 0) end
            for seg in string.gmatch(right, "([0-9a-fA-F]+)") do rparts[#rparts + 1] = string.format("%x", tonumber(seg, 16) or 0) end
            local missing = 8 - (#lparts + #rparts)
            for i = 1, #lparts do hextets[#hextets + 1] = lparts[i] end
            for _ = 1, missing do hextets[#hextets + 1] = "0" end
            for i = 1, #rparts do hextets[#hextets + 1] = rparts[i] end
        else
            for seg in string.gmatch(ip, "([0-9a-fA-F]+)") do hextets[#hextets + 1] = string.format("%x", tonumber(seg, 16) or 0) end
        end
        while #hextets < 4 do hextets[#hextets + 1] = "0" end
        bucket = string.format("v6:%s:%s:%s:%s::/64", hextets[1], hextets[2], hextets[3], hextets[4])
    end
    dict:incr("err4xx:" .. bucket, 1, 0, sigs_mod.policy.ooda_burst_window_seconds or 25)
end
