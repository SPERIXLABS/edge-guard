<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/SPERIXLABS/.github/main/assets/sperixlabs-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/SPERIXLABS/.github/main/assets/sperixlabs-lockup-light.svg">
    <img alt="SPERIXLABS LTD" src="https://raw.githubusercontent.com/SPERIXLABS/.github/main/assets/sperixlabs-lockup-light.svg" height="36">
  </picture>
</p>

# edge-guard

Production Linux, Nginx, OpenResty & Counter-AI Deception Hardening Suite by **[SPERIXLABS LTD](https://sperixlabs.org)** — upgrading passive `404` scanner handling into **multi-signal autonomous AI agent detection**, **interactive MCP & GraphQL canary deception**, **live PCAP & Nginx log signature auto-proposal**, **IPv6 `/64` `nftables`/`ufw` quarantine**, hardened `systemd` sandboxing, and kernel `sysctl` defense-in-depth.

> [!WARNING]
> **Safe Defaults Before Enabling:** Add your admin/VPN IPs to `ignoreip` in `/etc/fail2ban/jail.local` and validate filter matches with `fail2ban-regex` before starting jails on a live host so you do not lock yourself out.

## Architecture & Capabilities

`edge-guard` is **100% backward-compatible** with legacy Nginx snippets, log formats, and `fail2ban` filters (`edge-guard-lua` and `edge-guard-native`), while closing the evasion gaps exploited by autonomous LLM hacking harnesses (**ARTEX**, **ARTEX-Ultra**, **AntiFox / ScopeWeaver**, **Decepticon**, **Plumb**, **Strix**, **Shannon**, **REA**, **HexStrike**, **CyberStrikeAI**, **RedAmon**, and **BugTraceAI**):

1. **Signed Multi-Target Signature Compiler (`bin/edge-guard-ctl`):**
   - Compiles `signatures/feed.json` (verified via detached SHA-256 + HMAC-SHA256 `signatures/manifest.json`, positive/negative fixtures, and a `<25ms` ReDoS budget) deterministically into **Nginx Native `map` configs**, **OpenResty/Lua tables**, **Coraza/ModSecurity `SecRule`s (`994000–994999`)**, and **`nftables` IPv4 `/32` + IPv6 `/64` interval sets**.
   - Automatic 6-hour signature verification, `nginx -t` gate, graceful reload, and instant rollback via `systemd/edge-guard-update.timer`.
2. **Counter-AI Behavioral & IPv6 `/64` Detection (`nginx/lua/scanner-trap.lua`):**
   - Catches `artex-enrich/1.0`, `norma/0.4`, `katana`, `caido`, AI repo manifests (`/AGENTS.md`, `/CLAUDE.md`, `/.cursorrules`, `/.well-known/mcp.json`), OAST verification callbacks (`interact.sh`, `oast.*`, `webhook.site`, `sslip.io`), ChatML `<|im_start|>` smuggling, `{{7*7}}` SSTI, JWT `alg:none`, `__proto__`, and Python `gASV` pickle payloads.
   - Correlates weighted recon signals (`/openapi.json` `+30`, `.js.map` Wakaru sweeps `+35`, JA4 watch hashes `+35`, and `25s` OODA-loop `4xx` bursts `+45`) across RFC 5952-expanded **IPv6 `/64` prefixes** so single legitimate developer `/openapi.json` or DevTools `.js.map` reads never ban, while proxy-rotating agents (`Strix`, `ARTEX-Ultra`) are contained immediately.
3. **Interactive MCP & GraphQL Decoy Microservice (`decoy/mcp_graphql_decoy.py`):**
   - Lightweight zero-dependency Python daemon (`127.0.0.1:8799`, SQLite WAL + JSONL) implementing Model Context Protocol (`2025-06-18` JSON-RPC 2.0 `initialize`, `tools/list`, `tools/call` on `/mcp`), GraphQL `__schema` introspection (`/internal/graphql`), and functional developer-portal decoys (`/portal/api/client-register`).
   - Evades `ARTEX-Ultra`'s static honeypot classifier, dispenses session-bound HMAC-SHA256 canary tokens (`eg_pat_...`, `AKIAEG...`), and fires `CRITICAL` `CANARY_TOKEN_REPLAYED` alerts (including cross-IP proxy-rotation attribution) the moment an agent reuses a stolen token.
4. **Live PCAP & Nginx Log Signature Miner (`edge-guard-ctl mine`):**
   - Ingests live/rotated Nginx combined or JSON logs (`--log`) and raw `.pcap` captures (`--pcap`, supporting IPv4/IPv6 Ethernet & Linux SLL HTTP streams) to cluster unblocked `4xx` OODA bursts, extract novel OAST callback domains, and auto-propose negative-fixture-verified signatures.

## Benchmark: Static Baseline vs. Behavioral Counter-AI Suite

Verified via `python3 tests/evaluate_offensive_agents.py` across **36 multi-stage offensive AI events** and **10 benign production checks** (ACME HTTP-01, `security.txt`, single `/openapi.json` & `/graphql` queries, Slack webhooks, valid RS256 JWT, and single DevTools `.js.map`):

| Metric | Legacy Static Baseline | `edge-guard` (Nginx Native) | `edge-guard` (Lua Behavioral + `/64` `nftables`) |
| :--- | ---: | ---: | ---: |
| **Per-Request Attack Detection Rate** | 2.8% | 44.4% | **86.1%** |
| **Full Campaign Containment (7 AI Harnesses)** | 1/7 | **7/7** | **7/7** |
| **False Positives on Benign Developer/API Traffic** | 0 | **0** | **0** |

## Quick Start

### 1. Compile & Verify Signatures
```bash
python3 bin/edge-guard-ctl compile
python3 tests/test_filters.py
python3 tests/test_v2_suite.py
```

### 2. Deploy Nginx (Lua Behavioral or Standard Native Mode)

#### Option A — Nginx / OpenResty with `ngx_http_lua_module`
```bash
sudo install -m 644 nginx/common/00-hardening.conf /etc/nginx/conf.d/00-hardening.conf
sudo install -d /etc/nginx/lua
sudo install -m 644 nginx/lua/eg_signatures.lua /etc/nginx/lua/eg_signatures.lua
sudo install -m 644 nginx/lua/scanner-trap.lua /etc/nginx/lua/scanner-trap.lua
sudo install -m 644 nginx/lua/eg_log_hook.lua /etc/nginx/lua/eg_log_hook.lua
# Inside http {} in /etc/nginx/nginx.conf:
#   lua_shared_dict eg_scores 32m;
#   lua_package_path "/etc/nginx/lua/?.lua;;";
#   access_by_lua_file /etc/nginx/lua/scanner-trap.lua;
#   log_by_lua_file /etc/nginx/lua/eg_log_hook.lua;
sudo install -m 644 fail2ban/filter.d/edge-guard-lua.conf /etc/fail2ban/filter.d/edge-guard-lua.conf
sudo install -m 755 bin/edge-guard-ban-helper /usr/local/bin/edge-guard-ban-helper
sudo install -m 644 fail2ban/action.d/edge-guard-ip64.conf /etc/fail2ban/action.d/edge-guard-ip64.conf
sudo install -m 644 fail2ban/jail.local /etc/fail2ban/jail.local
sudo nginx -t && sudo systemctl reload nginx && sudo systemctl restart fail2ban
```

#### Option B — Standard Nginx (No Lua Required) + Optional Interactive MCP/GraphQL Decoy
```bash
sudo install -m 644 nginx/common/00-hardening.conf /etc/nginx/conf.d/00-hardening.conf
sudo install -m 644 nginx/native/01-scanner-trap.conf /etc/nginx/conf.d/01-scanner-trap.conf
sudo install -m 644 nginx/native/scanner-trap-snippet.conf /etc/nginx/snippets/scanner-trap.conf
sudo install -m 644 nginx/native/decoy-proxy-snippet.conf /etc/nginx/snippets/decoy-proxy.conf
# Start the local read-only MCP & GraphQL decoy service on 127.0.0.1:8799:
sudo install -d -o www-data -g www-data /var/lib/edge-guard /var/log/edge-guard
sudo install -m 644 systemd/edge-guard-decoy.service /etc/systemd/system/edge-guard-decoy.service
sudo systemctl daemon-reload && sudo systemctl enable --now edge-guard-decoy.service
# Inside each enabled server {} block:
#   include /etc/nginx/snippets/decoy-proxy.conf;
#   include /etc/nginx/snippets/scanner-trap.conf;
sudo touch /var/log/nginx/scanner-traps.log && sudo chown www-data:adm /var/log/nginx/scanner-traps.log
sudo install -m 644 fail2ban/filter.d/edge-guard-native.conf /etc/fail2ban/filter.d/edge-guard-native.conf
sudo nginx -t && sudo systemctl reload nginx && sudo systemctl restart fail2ban
```

### 3. Scheduled Server-Side Log & PCAP Signature Mining (`edge-guard-miner.timer`)

Enable the hardened 6-hour on-server miner in either **Mode 1 (`stage`, recommended human-approved default)** or **Mode 2 (`auto`, hands-off autonomous scoring + OAST/UA banning)**:

```bash
# Install the scheduled miner + config (chmod 600 protects your Slack/Discord webhook URL)
sudo install -m 755 bin/edge-guard-miner-run /opt/edge-guard/bin/edge-guard-miner-run
sudo install -m 600 systemd/edge-guard-miner.env.example /etc/default/edge-guard-miner
sudo install -m 644 systemd/edge-guard-miner.service /etc/systemd/system/edge-guard-miner.service
sudo install -m 644 systemd/edge-guard-miner.timer /etc/systemd/system/edge-guard-miner.timer
sudo systemctl daemon-reload && sudo systemctl enable --now edge-guard-miner.timer

# Mode 1 (EG_MINER_MODE=stage): review & approve staged proposals in one command:
sudo /opt/edge-guard/bin/edge-guard-ctl approve \
  --proposals /var/lib/edge-guard/proposals/proposals-latest.json \
  --reload-nginx

# Or run an ad-hoc manual scan across Nginx logs, raw tcpdump PCAPs, and/or HAR 1.2 exports (e.g. ARTEX /api/traffic/export/har):
python3 bin/edge-guard-ctl mine \
  --log /var/log/nginx/access.log \
  --pcap /var/captures/edge-ingress.pcap \
  --har /tmp/artex-traffic.har \
  --out-proposals state/proposed-signatures.json
```

## Works With: Enterprise SIEM & Cloud Detection

`edge-guard` focuses on **inline Linux, Nginx, OpenResty, and host-level enforcement** (zero-FP blocking, IPv6 `/64` containment, and interactive MCP/GraphQL canary decoys). For enterprise SOC teams running Sentinel, Defender XDR, Splunk, Elastic, Suricata, Zeek, or cloud-identity decoys, pair it with the MIT-licensed `ThreatDefence/agentic-attack-detections` repository.

You can stage high-signal HTTP User-Agent, recon path, and OAST domain indicators as **weighted `score` proposals** (raw IPs and low-confidence rows are skipped automatically, and every rule passes the `<25ms` ReDoS and negative-fixture gates before review):

```bash
# Stage candidates from a local ThreatDefence iocs/indicators.csv (or pass --url <https://...>)
python3 bin/edge-guard-ctl import-threatdefence \
  --csv /path/to/agentic-attack-detections/iocs/indicators.csv \
  --min-confidence medium \
  --out-proposals state/threatdefence-proposals.json

# Review the JSON, then approve & atomically apply selected or all rules
sudo bin/edge-guard-ctl approve \
  --proposals state/threatdefence-proposals.json \
  --reload-nginx
```

### Traefik Proxy Companion Plugin (`edge-guard-traefik`)

For Kubernetes, Docker, and Traefik v2.11+ / v3.x deployments, `edge-guard-ctl` also compiles `signatures/feed.json` directly into a zero-dependency Go/Yaegi `rules_gen.go` package for the companion `SPERIXLABS/edge-guard-traefik` middleware plugin:

```bash
python3 bin/edge-guard-ctl compile --traefik-out <path/to/edge-guard-traefik>
```

## License

MIT License — Copyright (c) 2026 SPERIXLABS LTD.
