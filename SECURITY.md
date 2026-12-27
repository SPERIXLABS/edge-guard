# Security Policy

**SPERIXLABS LTD** welcomes responsible disclosure of security issues affecting `edge-guard`.

- **Email:** `security@sperixlabs.org`
- **OpenPGP WKD:** `gpg --locate-external-keys security@sperixlabs.org`
- **Trust Center & Keys:** https://sperixlabs.org/trust/
- **Canonical Policy:** https://sperixlabs.org/.well-known/security.txt

Please do not open public GitHub issues for unpatched security vulnerabilities.

## Active Defense & Legal Boundaries (v2.0+)

`edge-guard` v2.0 implements **strictly non-destructive, legal active defense**:
- Zero remote code execution, reverse-exploitation, or exploit payloads against external scanner/agent containers.
- All MCP, GraphQL, and REST canary endpoints emit **synthetic, read-only, HMAC-SHA256 watermarked honeytokens** and log telemetry locally so Fail2ban / `ufw` / `nftables` can quarantine offending IPv4 `/32` and IPv6 `/64` prefixes on your own infrastructure.
