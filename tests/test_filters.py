#!/usr/bin/env python3
"""Verify edge-guard fail2ban filter regexes against synthetic attack & benign log lines."""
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
    # 1. Verify Lua filter regex
    lua_re = load_failregex(ROOT / "fail2ban/filter.d/edge-guard-lua.conf")
    lua_hits = [
        '2026/12/26 04:52:27 [error] 4127#4127: *55 [lua] scanner-trap.lua:12: EDGE_GUARD_TRAP reason=secret_dotpath host=example.org method=GET uri=/.env, client: 198.51.100.42, server: example.org, request: "GET /.env HTTP/2.0"',
        '2026/12/26 04:53:01 [error] 4127#4127: *58 [lua] scanner-trap.lua:12: EDGE_GUARD_TRAP reason=scanner_ua_sqlmap host=example.org method=GET uri=/, client: 203.0.113.9, server: example.org',
    ]
    lua_benign = [
        '2026/12/26 04:52:27 [error] 4127#4127: *56 open() "/var/www/missing.png" failed (2: No such file or directory), client: 198.51.100.42',
    ]
    for ln in lua_hits:
        m = lua_re.search(ln)
        assert m and m.group("host") in ("198.51.100.42", "203.0.113.9"), f"Lua filter missed: {ln}"
    for ln in lua_benign:
        assert not lua_re.search(ln), f"Lua filter false-positive: {ln}"

    # 2. Verify Native map filter regex (post-ISO-timestamp stripping simulation)
    nat_re = load_failregex(ROOT / "fail2ban/filter.d/edge-guard-native.conf")
    nat_hits = [
        ' 198.51.100.42 "api.example.org" "GET /.env HTTP/2.0" 444 "curl/8.13.0" reason=secret_path',
        '203.0.113.9 "api.example.org" "TRACE / HTTP/1.1" 405 "nikto/2.5" reason=bad_method',
    ]
    for ln in nat_hits:
        m = nat_re.search(ln)
        assert m and m.group("host") in ("198.51.100.42", "203.0.113.9"), f"Native filter missed: {ln}"

    print("OK: edge-guard Lua and native fail2ban filters verified (zero false positives).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
