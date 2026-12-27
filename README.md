<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/SPERIXLABS/.github/main/assets/sperixlabs-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/SPERIXLABS/.github/main/assets/sperixlabs-lockup-light.svg">
    <img alt="SPERIXLABS LTD" src="https://raw.githubusercontent.com/SPERIXLABS/.github/main/assets/sperixlabs-lockup-light.svg" height="36">
  </picture>
</p>

# edge-guard

Production Linux & Nginx edge hardening suite by **[SPERIXLABS LTD](https://sperixlabs.org)**—turning passive `404` scanner responses into explicit-tag firewall auto-banning that reduces false-positive ban risk versus broad 404 regexes, hardened `systemd` sandboxing, and kernel `sysctl` defense-in-depth.

> [!WARNING]
> **Safe Defaults Before Enabling:** Add your admin/VPN IPs to `ignoreip` in `/etc/fail2ban/jail.local` and validate filter matches with `fail2ban-regex` before starting jails on a live host so you do not lock yourself out.

## Why `edge-guard`?

Standard Nginx setups either ignore vulnerability scanners (`404`) or rely on brittle generic `404` `fail2ban` jails that accidentally ban legitimate users on broken links. `edge-guard` cleanly separates **unmistakable hostile probes** from normal traffic:

1. **Zero-false-positive `.well-known/` allowlist:** Explicitly permits `/.well-known/acme-challenge/`, `/.well-known/security.txt`, `/.well-known/openpgpkey/`, and `/.well-known/mta-sts.txt` before evaluating secret/dotfile rules.
2. **Two drop-in Nginx modes:**
   - **Lua mode (`nginx/lua/scanner-trap.lua`):** 3-pass URL-decoding (`%252e%252e`, `%2eenv`), case-insensitive secret/VCS/CMS/exploit/payload/scanner-UA matching, unspoofable `EDGE_GUARD_TRAP` error-log telemetry, instant `444` drop (`405` on `TRACE`/`TRACK`/`CONNECT`).
   - **Native Nginx `map` mode (`nginx/native/`):** Zero extra modules required; writes dedicated `/var/log/nginx/scanner-traps.log` via conditional logging (`if=$eg_is_trap`) and drops with `444`.
3. **Progressive UFW `fail2ban` + `recidive` (`fail2ban/`):**
   - `2` trap hits in `10m` → **24h UFW ban**, doubling progressively up to **30 days**.
   - `3` bans in `24h` across SSH or Nginx → **7-day all-port UFW ban** (`[recidive]`).
4. **Systemd Sandboxing (`systemd/hardened-service-preset.conf`):** Hardened unit drop-in taking typical services from `9.0 UNSAFE` down to `~2.0 OK` in `systemd-analyze security`.
5. **Kernel `sysctl` baseline (`sysctl/99-edge-guard.conf`):** `kptr_restrict=2`, `yama.ptrace_scope=1`, `tcp_rfc1337=1`, `protected_fifos/regular=2`, IPv4/IPv6 redirect & RA rejection.

## Quick Start

### Option A — Nginx with `ngx_http_lua_module`
```bash
sudo install -m 644 nginx/common/00-hardening.conf /etc/nginx/conf.d/00-hardening.conf
sudo install -d /etc/nginx/lua
sudo install -m 644 nginx/lua/scanner-trap.lua /etc/nginx/lua/scanner-trap.lua
# Add inside http {} in /etc/nginx/nginx.conf:
#   access_by_lua_file /etc/nginx/lua/scanner-trap.lua;
sudo install -m 644 fail2ban/filter.d/edge-guard-lua.conf /etc/fail2ban/filter.d/edge-guard-lua.conf
sudo install -m 644 fail2ban/jail.local /etc/fail2ban/jail.local
# Edit ignoreip in /etc/fail2ban/jail.local to include your admin/VPN IPs!
sudo nginx -t && sudo systemctl reload nginx && sudo systemctl restart fail2ban
```

### Option B — Standard Nginx (No Lua Required)
```bash
sudo install -m 644 nginx/common/00-hardening.conf /etc/nginx/conf.d/00-hardening.conf
sudo install -m 644 nginx/native/01-scanner-trap.conf /etc/nginx/conf.d/01-scanner-trap.conf
sudo install -m 644 nginx/native/scanner-trap-snippet.conf /etc/nginx/snippets/scanner-trap.conf
# Add inside each enabled server {} block:
#   include /etc/nginx/snippets/scanner-trap.conf;
sudo touch /var/log/nginx/scanner-traps.log && sudo chown www-data:adm /var/log/nginx/scanner-traps.log
sudo install -m 644 fail2ban/filter.d/edge-guard-native.conf /etc/fail2ban/filter.d/edge-guard-native.conf
# Set filter = edge-guard-native and logpath = /var/log/nginx/scanner-traps.log in /etc/fail2ban/jail.local
sudo nginx -t && sudo systemctl reload nginx && sudo systemctl restart fail2ban
```

## Verification

```bash
python3 tests/test_filters.py
```

On a live server, verify your filter against real log lines before relying on it:
```bash
sudo fail2ban-regex /var/log/nginx/scanner-traps.log /etc/fail2ban/filter.d/edge-guard-native.conf
sudo fail2ban-client status edge-guard-scanner
```

## License

MIT License — Copyright (c) 2026 SPERIXLABS LTD.
