#!/usr/bin/env python3
"""Verify edge-guard fail2ban filter regexes and config invariants against attack & benign logs."""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

HOST_RE = r"(?P<host>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+)"


def load_failregex(path: pathlib.Path) -> re.Pattern:
    for line in path.read_text().splitlines():
        if line.strip().startswith("failregex"):
            raw = line.split("=", 1)[1].strip()
            return re.compile(raw.replace("<HOST>", HOST_RE))
    raise RuntimeError(f"No failregex in {path}")


def main() -> int:
    # 1. Verify Lua filter regex (IPv4 + IPv6 + benign false-positive & spoof guard)
    lua_re = load_failregex(ROOT / "fail2ban/filter.d/edge-guard-lua.conf")
    lua_hits = [
        ('198.51.100.42', '2026/12/26 04:52:27 [error] 4127#4127: *55 [lua] scanner-trap.lua:12: EDGE_GUARD_TRAP reason=secret_dotpath host=example.org method=GET uri=/.env, client: 198.51.100.42, server: example.org, request: "GET /.env HTTP/2.0"'),
        ('203.0.113.9', '2026/12/26 04:53:01 [error] 4127#4127: *58 [lua] scanner-trap.lua:12: EDGE_GUARD_TRAP reason=scanner_ua_sqlmap host=example.org method=GET uri=/, client: 203.0.113.9, server: example.org'),
        ('2001:db8::42', '2026/12/26 04:54:12 [error] 4127#4127: *61 [lua] scanner-trap.lua:12: EDGE_GUARD_TRAP reason=exploit_path host=example.org method=GET uri=/wp-login.php, client: 2001:db8::42, server: example.org'),
        ('198.51.100.77', '[error] 4127#4127: *62 [lua] scanner-trap.lua:18: EDGE_GUARD_TRAP reason=bad_method host=example.org method=TRACE uri=/, client: 198.51.100.77, server: example.org'),
    ]
    lua_benign = [
        '2026/12/26 04:52:27 [error] 4127#4127: *56 open() "/var/www/missing.png" failed (2: No such file or directory), client: 198.51.100.42',
        '2026/12/26 04:52:29 [error] 4127#4127: *57 upstream timed out (110: Connection timed out), client: 203.0.113.9, server: example.org',
        '2026/12/26 04:55:00 [error] 4127#4127: *58 open() "/var/www/EDGE_GUARD_TRAP" failed (2: No such file or directory), client: 203.0.113.9, server: example.org',
        '2026/12/26 04:55:05 [warn] 4127#4127: *59 [lua] other.lua:10: EDGE_GUARD_TRAP reason=test host=example.org method=GET uri=/, client: 203.0.113.9',
    ]
    for expected_ip, ln in lua_hits:
        m = lua_re.search(ln)
        assert m and m.group("host") == expected_ip, f"Lua filter missed {expected_ip}: {ln}"
    for ln in lua_benign:
        assert not lua_re.search(ln), f"Lua filter false-positive: {ln}"

    # 2. Verify Native map filter regex (IPv4 + IPv6 + benign non-trap & trailing junk guard)
    nat_re = load_failregex(ROOT / "fail2ban/filter.d/edge-guard-native.conf")
    nat_hits = [
        ('198.51.100.42', ' 198.51.100.42 "api.example.org" "GET /.env HTTP/2.0" 444 "curl/8.13.0" reason=secret_path'),
        ('203.0.113.9', '203.0.113.9 "api.example.org" "TRACE / HTTP/1.1" 405 "nikto/2.5" reason=bad_method'),
        ('2001:db8::99', ' 2001:db8::99 "api.example.org" "GET /.git/HEAD HTTP/2.0" 444 "python-requests" reason=secret_path'),
    ]
    nat_benign = [
        '198.51.100.42 "api.example.org" "GET /.well-known/security.txt HTTP/2.0" 200 "Mozilla/5.0"',
        '198.51.100.42 "api.example.org" "GET /health HTTP/2.0" 200 "curl/8.13.0" reason=',
        '198.51.100.42 "api.example.org" "GET /.env HTTP/2.0" 444 "curl/8.13.0" reason=secret_path extra=junk',
    ]
    for expected_ip, ln in nat_hits:
        m = nat_re.search(ln)
        assert m and m.group("host") == expected_ip, f"Native filter missed {expected_ip}: {ln}"
    for ln in nat_benign:
        assert not nat_re.search(ln), f"Native filter false-positive: {ln}"

    # 3. Structural security invariants on shipped configs
    hardening = (ROOT / "nginx/common/00-hardening.conf").read_text()
    assert "server_tokens off;" in hardening
    assert "$binary_remote_addr" in hardening
    assert "limit_req_zone  $http_x_real_ip" not in hardening

    native_trap = (ROOT / "nginx/native/01-scanner-trap.conf").read_text()
    for exempt in ("acme-challenge", "openpgpkey", "security.txt", "mta-sts.txt"):
        assert exempt in native_trap, f"Missing safe-list exemption: {exempt}"

    # 4. Verify native map secret_path & exploit_path do not match benign API/doc/slug paths
    map_lines = re.findall(r'"~\*(.*?)"\s+"(secret_path|exploit_path)";', native_trap)
    assert len(map_lines) == 2, f"Expected secret_path and exploit_path map entries, got {len(map_lines)}"
    compiled_maps = [(re.compile(pat, re.IGNORECASE), label) for pat, label in map_lines]

    must_trap = ["/.env", "/.env.local", "/.git/HEAD", "/.git/config", "/wp-login.php", "/phpmyadmin"]
    must_allow = [
        "/docs/my.env-guide",
        "/api?repo=my.github",
        "/blog/.gitignore-tips",
        "/graphql",
        "/swagger",
        "/openapi.json",
        "/api-docs",
        "/redoc",
    ]
    for uri in must_trap:
        assert any(rx.search(uri) for rx, _ in compiled_maps), f"Native trap missed attack URI: {uri}"
    for uri in must_allow:
        assert not any(rx.search(uri) for rx, _ in compiled_maps), f"Native trap false-positive on benign URI: {uri}"

    # Verify Lua script omits default doc/API traps
    lua_trap = (ROOT / "nginx/lua/scanner-trap.lua").read_text()
    for removed in ('"/swagger"', '"/openapi.json"', '"/api-docs"', '"/redoc"', '"/graphql"', '"/graphiql"', '"/explorer"'):
        assert removed not in lua_trap, f"Lua trap still blocks benign API/doc path: {removed}"

    for rel in (
        "fail2ban/jail.local",
        "sysctl/99-edge-guard.conf",
        "systemd/hardened-service-preset.conf",
        "nginx/native/scanner-trap-snippet.conf",
    ):
        assert (ROOT / rel).read_text().strip(), f"Empty config: {rel}"

    print("OK: edge-guard Lua/native filters (IPv4+IPv6), negative FP tests, and config invariants verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
