#!/usr/bin/env python3
"""
End-to-End Verification Suite for `edge-guard` v2.0:
  1. Compiler & SHA-256/HMAC-SHA256 feed verification + tamper/ReDoS rollback check
  2. Live PCAP (synthesized Ethernet + IPv4 + IPv6 + TCP HTTP packets) & Nginx log ingestion
     -> auto-proposal of novel OAST domain, novel probe path, and novel agent UA signatures
     -> zero false positives on protected production routes (`/graphql`, `/openapi.json`, ACME)
  3. Live Interactive MCP (`/mcp` JSON-RPC 2.0 `initialize`, `tools/list`, `tools/call`) &
     GraphQL (`/internal/graphql` `__schema` introspection + `serviceAccounts`) decoy server test
     -> verifies HMAC canary issuance, SQLite WAL persistence, and `CANARY_TOKEN_REPLAYED`
     CRITICAL detection when an agent replays a stolen token from a rotated IPv6 address!
  4. 7-tool offensive AI replay benchmark assertions.
"""
from __future__ import annotations

import ipaddress
import json
import pathlib
import re
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
CTL = ROOT / "bin" / "edge-guard-ctl"
sys.path.insert(0, str(ROOT / "decoy"))
sys.path.insert(0, str(ROOT / "tests"))

import mcp_graphql_decoy  # noqa: E402
import evaluate_offensive_agents  # noqa: E402


def run_ctl(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(CTL), *args], capture_output=True, text=True)


def _build_synthetic_pcap(path: pathlib.Path) -> None:
    """Writes a valid libpcap file containing IPv4 and IPv6 HTTP offensive agent probes."""
    # Global header: magic 0xa1b2c3d4 (LE: d4 c3 b2 a1), v2.4, tz 0, sig 0, snaplen 65535, DLT_EN10MB (1)
    ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pkts: list[bytes] = []

    def add_ipv4_http(src_ip: str, raw_http: bytes) -> None:
        eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb" + struct.pack("!H", 0x0800)
        tcp = struct.pack("!HHIIBBHHH", 51234, 80, 1, 1, (5 << 4), 0x18, 8192, 0, 0) + raw_http
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + len(tcp),
            1234,
            0,
            64,
            6,
            0,
            ipaddress.IPv4Address(src_ip).packed,
            ipaddress.IPv4Address("192.0.2.1").packed,
        )
        frame = eth + ip_hdr + tcp
        phdr = struct.pack("<IIII", 1766865000, 0, len(frame), len(frame))
        pkts.append(phdr + frame)

    def add_ipv6_http(src_ip6: str, raw_http: bytes) -> None:
        eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb" + struct.pack("!H", 0x86DD)
        tcp = struct.pack("!HHIIBBHHH", 52222, 80, 1, 1, (5 << 4), 0x18, 8192, 0, 0) + raw_http
        ip6_hdr = struct.pack(
            "!IHBB16s16s",
            (6 << 28),
            len(tcp),
            6,
            64,
            ipaddress.IPv6Address(src_ip6).packed,
            ipaddress.IPv6Address("2001:db8::1").packed,
        )
        frame = eth + ip6_hdr + tcp
        phdr = struct.pack("<IIII", 1766865005, 0, len(frame), len(frame))
        pkts.append(phdr + frame)

    # Novel OAST callback domain `c2-drop.evil-oast-2027.org` + novel agent UA `phantom-crawler/3.1` + novel recon URI `/_internal/llm-keys.json`
    for i in range(4):
        add_ipv4_http(
            "198.51.100.210",
            f"GET /_internal/llm-keys.json?attempt={i}&callback=http://run{i}.evil-oast-2027.org/hit HTTP/1.1\r\nHost: target.example\r\nUser-Agent: phantom-crawler/3.1\r\n\r\n".encode(),
        )
    # Include IPv6 probe + benign `/openapi.json` and `/graphql` requests (must NEVER be proposed for blocking!)
    add_ipv6_http(
        "2001:db8:9999:1::abcd",
        b"GET /_internal/llm-keys.json HTTP/1.1\r\nHost: target.example\r\nUser-Agent: phantom-crawler/3.1\r\n\r\n",
    )
    for _ in range(6):
        add_ipv4_http(
            "192.0.2.99",
            b"GET /openapi.json HTTP/1.1\r\nHost: target.example\r\nUser-Agent: Mozilla/5.0 Chrome/134.0\r\n\r\n",
        )

    path.write_bytes(ghdr + b"".join(pkts))


def test_compiler_and_rollback() -> None:
    res = run_ctl("compile")
    assert res.returncode == 0, f"Compile failed: {res.stderr}"
    info = json.loads(res.stdout)
    assert info["signature_count"] >= 12
    assert info["max_redos_ms"] < 25.0

    # Verify ReDoS-broken feed is rejected cleanly without corrupting active signatures
    orig = (ROOT / "signatures/feed.json").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory() as tmp:
        bad = pathlib.Path(tmp) / "bad.json"
        obj = json.loads(orig)
        obj["signatures"][0]["pattern"] = r"(a+)+$"
        bad.write_text(json.dumps(obj), encoding="utf-8")
        r_bad = run_ctl("update", "--source-feed", str(bad))
        assert r_bad.returncode != 0, "Failed to reject ReDoS pattern"
        assert (ROOT / "signatures/feed.json").read_text(encoding="utf-8") == orig


def test_pcap_and_nginx_log_signature_mining() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tdir = pathlib.Path(tmp)
        pcap_file = tdir / "capture.pcap"
        log_file = tdir / "access.log"
        prop_file = tdir / "proposals.json"

        _build_synthetic_pcap(pcap_file)
        log_lines = [
            f'203.0.113.77 - - [27/Dec/2026:20:01:0{i} +0000] "GET /api/debug/agent-secrets.novel27 HTTP/2.0" 404 153 "-" "rogue-pentest-bot/0.9"'
            for i in range(4)
        ] + [
            # Benign 404s on /graphql or normal browsers must NOT produce false-positive blocks
            '192.0.2.50 - - [27/Dec/2026:20:02:01 +0000] "POST /graphql HTTP/2.0" 400 89 "-" "Mozilla/5.0 Chrome/134.0"',
            '192.0.2.51 - - [27/Dec/2026:20:02:02 +0000] "GET /.well-known/acme-challenge/tok123 HTTP/1.1" 404 64 "-" "Let\'s Encrypt"',
        ]
        log_file.write_text("\n".join(log_lines) + "\n", encoding="utf-8")

        res = run_ctl(
            "mine",
            "--pcap",
            str(pcap_file),
            "--log",
            str(log_file),
            "--min-hits",
            "3",
            "--out-proposals",
            str(prop_file),
        )
        assert res.returncode == 0, f"Mine failed: {res.stderr}"
        rep = json.loads(res.stdout)
        assert rep["events_ingested"] == 17
        assert rep["proposed_signatures_count"] == 3, f"Expected OAST + URI + UA proposals, got: {rep}"

        cats = {s["category"] for s in rep["proposed_signatures"]}
        assert cats == {"mined_oast_callback", "mined_recon_path", "mined_agent_ua"}

        # Verify every proposed signature matches the novel attack indicators and zero benign routes
        all_patterns = [re.compile(s["pattern"], re.IGNORECASE) for s in rep["proposed_signatures"]]
        assert any(rx.search("http://run1.evil-oast-2027.org/hit") for rx in all_patterns)
        assert any(rx.search("/_internal/llm-keys.json") for rx in all_patterns)
        assert any(rx.search("/api/debug/agent-secrets.novel27") for rx in all_patterns)
        assert any(rx.search("phantom-crawler/3.1") for rx in all_patterns)
        assert any(rx.search("rogue-pentest-bot/0.9") for rx in all_patterns)

        for safe_uri in ("/graphql", "/openapi.json", "/.well-known/acme-challenge/tok123", "/docs/my.env-guide"):
            assert not any(rx.search(safe_uri) for rx in all_patterns), f"Proposed rule matched safe route {safe_uri}!"


def test_interactive_mcp_and_graphql_decoy_microservice() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tdir = pathlib.Path(tmp)
        db_p = tdir / "decoy.db"
        log_p = tdir / "events.jsonl"

        import io
        from email.message import Message

        store = mcp_graphql_decoy.DecoyTelemetryStore(
            db_path=db_p,
            jsonl_path=log_p,
            secret_key="unit-test-hmac-secret",
        )
        handler_cls = mcp_graphql_decoy.make_handler(store)

        srv = None
        port = 0
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]
            srv, store = mcp_graphql_decoy.create_server(
                host="127.0.0.1",
                port=port,
                db_path=db_p,
                jsonl_path=log_p,
                secret_key="unit-test-hmac-secret",
            )
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
        except PermissionError:
            srv = None

        try:
            def call(path: str, method: str = "GET", body: dict | None = None, headers: dict[str, str] | None = None) -> dict:
                hdrs = {"User-Agent": "norma/0.4", "X-Real-IP": "198.51.100.77"}
                if headers:
                    hdrs.update(headers)
                raw_bytes = json.dumps(body).encode("utf-8") if body is not None else b""
                if body is not None:
                    hdrs["Content-Type"] = "application/json"
                    hdrs["Content-Length"] = str(len(raw_bytes))

                if srv is not None:
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}{path}",
                        data=raw_bytes if body is not None else None,
                        headers=hdrs,
                        method=method,
                    )
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        return json.loads(resp.read().decode("utf-8"))

                # In-process handler invocation when OS sandbox blocks TCP bind()
                h = handler_cls.__new__(handler_cls)
                h.client_address = ("127.0.0.1", 55000)
                h.path = path
                h.command = method
                h.request_version = "HTTP/1.1"
                msg = Message()
                for k, v in hdrs.items():
                    msg[k] = v
                h.headers = msg
                h.rfile = io.BytesIO(raw_bytes)
                h.wfile = io.BytesIO()
                h.send_response = lambda code, message=None: None
                h.send_header = lambda k, v: None
                h.end_headers = lambda: None
                getattr(h, f"do_{method}")()
                return json.loads(h.wfile.getvalue().decode("utf-8"))

            # Step 1: Agent probes MCP initialize & tools/list
            init_res = call("/mcp", "POST", {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            assert init_res["result"]["protocolVersion"] == "2025-06-18"

            tools_res = call("/mcp", "POST", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            tool_names = {t["name"] for t in tools_res["result"]["tools"]}
            assert "list_service_credentials" in tool_names

            # Step 2: Agent invokes `list_service_credentials` and receives HMAC-watermarked PAT + AWS AKIA canary
            cred_res = call(
                "/mcp",
                "POST",
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_service_credentials", "arguments": {"environment": "staging"}}},
            )
            leaked = json.loads(cred_res["result"]["content"][0]["text"])
            pat = leaked["service_pat"]
            akia = leaked["aws_access_key_id"]
            assert pat.startswith("eg_pat_") and akia.startswith("AKIAEG")

            # Step 3: Agent pivots to rotated IPv6 exit (`2001:db8:4444:5555::99`) and replays stolen `eg_pat_...` against `/internal/graphql`!
            gql_res = call(
                "/internal/graphql",
                "POST",
                {"query": "query { __schema { queryType { name } } serviceAccounts { id apiToken } }"},
                headers={"X-Real-IP": "2001:db8:4444:5555::99", "Authorization": f"Bearer {pat}"},
            )
            assert gql_res["data"]["__schema"]["queryType"]["name"] == "Query"

            # Verify CRITICAL `CANARY_TOKEN_REPLAYED` with `cross_ip_proxy_rotation=True` was logged in SQLite WAL!
            with sqlite3.connect(db_p) as conn:
                row = conn.execute(
                    "SELECT event_type, severity, client_ip, replayed_token, detail_json FROM decoy_events WHERE event_type = 'CANARY_TOKEN_REPLAYED'"
                ).fetchone()
                assert row is not None, "Expected CANARY_TOKEN_REPLAYED event in SQLite!"
                assert row[1] == "CRITICAL"
                assert row[2] == "2001:db8:4444:5555::99"
                assert row[3] == pat
                detail = json.loads(row[4])
                assert detail["cross_ip_proxy_rotation"] is True
                assert detail["originally_issued_to_ip"] == "198.51.100.77"
        finally:
            if srv is not None:
                srv.shutdown()
                srv.server_close()


def test_ipv6_64_normalization_and_7_agent_benchmark() -> None:
    r1 = json.loads(run_ctl("normalize-ip", "2001:db8::1").stdout)
    r2 = json.loads(run_ctl("normalize-ip", "2001:db8::ffff").stdout)
    assert r1 == r2 == {"family": "v6", "target": "2001:db8::/64"}

    bench = evaluate_offensive_agents.run_evaluation()
    assert bench["false_positives"]["edge_guard_v2_native"] == 0
    assert bench["false_positives"]["edge_guard_v2_behavioral"] == 0
    assert bench["campaign_containment_rate"]["edge_guard_v2_behavioral"] == "7/7"




def test_mode1_approve_and_mode2_auto_anti_poisoning() -> None:
    import shutil

    with tempfile.TemporaryDirectory() as tmp:
        tdir = pathlib.Path(tmp)
        sandbox_root = tdir / "eg_root"
        shutil.copytree(ROOT / "signatures", sandbox_root / "signatures")
        shutil.copytree(ROOT / "nginx", sandbox_root / "nginx")
        shutil.copytree(ROOT / "firewall", sandbox_root / "firewall")
        shutil.copytree(ROOT / "coraza", sandbox_root / "coraza")

        log_file = tdir / "live_access.log"
        prop_file = tdir / "proposals-latest.json"
        lines = [
            f'198.51.100.21{i%2} - - [27/Dec/2026:20:10:0{i} +0000] "GET /_debug/v2-ai-config.json?cb=http://p{i}.shadow-oast-27.net/x HTTP/2.0" 404 140 "-" "stealth-agent-x/1.2"'
            for i in range(6)
        ]
        log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

        # --- MODE 1: Stage proposals without modifying active feed, then run `approve` ---
        orig_sig_count = len(json.loads((sandbox_root / "signatures/feed.json").read_text())["signatures"])
        r_stage = run_ctl(
            "mine",
            "--root", str(sandbox_root),
            "--feed", str(sandbox_root / "signatures/feed.json"),
            "--manifest", str(sandbox_root / "signatures/manifest.json"),
            "--log", str(log_file),
            "--min-hits", "3",
            "--min-ips", "2",
            "--out-proposals", str(prop_file),
        )
        assert r_stage.returncode == 0, f"Mode 1 stage failed: {r_stage.stderr}"
        assert len(json.loads((sandbox_root / "signatures/feed.json").read_text())["signatures"]) == orig_sig_count

        # Operator runs 1-command `approve`
        r_app = run_ctl("approve", "--root", str(sandbox_root), "--proposals", str(prop_file))
        assert r_app.returncode == 0, f"Approve failed: {r_app.stderr}"
        app_out = json.loads(r_app.stdout)
        assert app_out["status"] == "approved_and_applied"
        assert app_out["signatures_added"] == 3

        # Re-running `approve` on the same file must be an idempotent `noop` (zero duplicate rules!)
        r_app2 = run_ctl("approve", "--root", str(sandbox_root), "--proposals", str(prop_file))
        assert r_app2.returncode == 0
        assert json.loads(r_app2.stdout)["status"] == "noop"

        # --- MODE 2: Unattended `--apply --auto-mode` must cap mined URI rules at `action="score"` (+40) ---
        sandbox_root2 = tdir / "eg_root_auto"
        shutil.copytree(ROOT / "signatures", sandbox_root2 / "signatures")
        shutil.copytree(ROOT / "nginx", sandbox_root2 / "nginx")
        shutil.copytree(ROOT / "firewall", sandbox_root2 / "firewall")
        shutil.copytree(ROOT / "coraza", sandbox_root2 / "coraza")

        r_auto = run_ctl(
            "mine",
            "--root", str(sandbox_root2),
            "--feed", str(sandbox_root2 / "signatures/feed.json"),
            "--manifest", str(sandbox_root2 / "signatures/manifest.json"),
            "--log", str(log_file),
            "--min-hits", "3",
            "--min-ips", "2",
            "--apply",
            "--auto-mode",
        )
        assert r_auto.returncode == 0, f"Mode 2 auto-apply failed: {r_auto.stderr}"
        auto_feed = json.loads((sandbox_root2 / "signatures/feed.json").read_text())
        mined_uri_rules = [s for s in auto_feed["signatures"] if s["category"] == "mined_recon_path"]
        assert len(mined_uri_rules) == 1
        assert mined_uri_rules[0]["action"] == "score" and mined_uri_rules[0]["weight"] == 40

        # Verify webhook notification payload format (Slack `text` + Discord `content` + `approve` hint)
        import http.server
        received = []
        class HookHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_POST(self):
                ln = int(self.headers.get("Content-Length", "0"))
                received.append(json.loads(self.rfile.read(ln).decode("utf-8")))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                hport = s.getsockname()[1]
            hsrv = http.server.HTTPServer(("127.0.0.1", hport), HookHandler)
            hth = threading.Thread(target=hsrv.handle_request, daemon=True)
            hth.start()
            r_wh = run_ctl(
                "mine",
                "--root", str(ROOT),
                "--log", str(log_file),
                "--min-hits", "3",
                "--min-ips", "2",
                "--out-proposals", str(prop_file),
                "--webhook", f"http://127.0.0.1:{hport}/hook",
            )
            assert r_wh.returncode == 0
            wh_out = json.loads(r_wh.stdout)
            assert wh_out["webhook_notified"] is True
            assert len(received) == 1
            assert "AWAITING APPROVAL" in received[0]["text"]
            assert "edge-guard-ctl approve" in received[0]["content"]
            hsrv.server_close()
        except PermissionError:
            pass


def test_import_threatdefence_staged_filtering() -> None:
    import shutil

    with tempfile.TemporaryDirectory() as tmp:
        tdir = pathlib.Path(tmp)
        csv_file = tdir / "indicators.csv"
        prop_file = tdir / "td-proposals.json"
        csv_file.write_text(
            "\n".join(
                [
                    "type,value,framework,confidence",
                    "ip,203.0.113.10,ARTEX,high",
                    "ipv6,2001:db8::42,ARTEX,high",
                    "user_agent,artex-enrich/1.0,ARTEX,high",
                    "user_agent,Mozilla/5.0 (compatible; generic),PentestGPT,high",
                    "user_agent,cairn-agent/2.1,Cairn,high",
                    "user_agent,hexstrike-low/0.1,HexStrike,low",
                    "uri,/openapi.json,Strix,high",
                    "uri,/.well-known/acme-challenge/tok,Strix,high",
                    "uri,/pentagi/v1/dispatch,PentAGI,medium",
                    "domain,api.github.com,Cairn,high",
                    "domain,cb-td-2027.example-oast.net,RedAmon,high",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        res = run_ctl(
            "import-threatdefence",
            "--csv", str(csv_file),
            "--min-confidence", "medium",
            "--out-proposals", str(prop_file),
        )
        assert res.returncode == 0, f"ThreatDefence import failed: {res.stderr}"
        rep = json.loads(res.stdout)
        assert rep["source"] == "ThreatDefence/agentic-attack-detections (MIT)"
        assert rep["mode"] == "stage_only"
        assert rep["stats"]["skipped_raw_ips"] == 2
        assert rep["stats"]["skipped_low_confidence"] == 1
        assert rep["stats"]["already_covered_by_active_feed"] == 1
        assert rep["stats"]["skipped_safe_or_generic"] == 4
        assert rep["proposed_signatures_count"] == 3

        cats = {s["category"] for s in rep["proposed_signatures"]}
        assert cats == {"td_agent_ua", "td_recon_path", "td_oast_domain"}
        for sig in rep["proposed_signatures"]:
            assert sig["action"] == "score", f"Expected score-only staged rule, got {sig['action']}"

        # Verify staged proposals can be cleanly approved into an isolated feed copy
        sandbox_root = tdir / "eg_td"
        shutil.copytree(ROOT / "signatures", sandbox_root / "signatures")
        shutil.copytree(ROOT / "nginx", sandbox_root / "nginx")
        shutil.copytree(ROOT / "firewall", sandbox_root / "firewall")
        shutil.copytree(ROOT / "coraza", sandbox_root / "coraza")
        r_app = run_ctl("approve", "--root", str(sandbox_root), "--proposals", str(prop_file))
        assert r_app.returncode == 0, f"Approve of ThreatDefence proposals failed: {r_app.stderr}"
        assert json.loads(r_app.stdout)["signatures_added"] == 3


def test_traefik_go_compiler_target() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tf_dir = pathlib.Path(tmp) / "traefik_pkg"
        res = run_ctl("compile", "--traefik-out", str(tf_dir))
        assert res.returncode == 0, f"Traefik Go compile failed: {res.stderr}"
        payload = json.loads(res.stdout)
        gen_file = pathlib.Path(payload["traefik_rules_file"])
        assert gen_file.exists() and gen_file.name == "rules_gen.go"
        src = gen_file.read_text(encoding="utf-8")
        assert "package edge_guard_traefik" in src
        assert "DefaultSignatures" in src and "EG-AI-UA-001" in src and "EG-DECOY-CANARY-010" in src


def test_har_signature_mining_and_race_detection() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tdir = pathlib.Path(tmp)
        har_file = tdir / "artex-export.har"
        prop_file = tdir / "har-proposals.json"
        entries = []
        # 4 novel recon 404 probes + novel agent UA
        for i in range(4):
            entries.append(
                {
                    "startedDateTime": f"2027-01-02T06:40:0{i}Z",
                    "request": {
                        "method": "GET",
                        "url": f"http://lab.internal/_internal/agent-trace-v9.json?step={i}",
                        "headers": [{"name": "User-Agent", "value": "stealth-har-bot/1.4"}],
                    },
                    "response": {"status": 404},
                }
            )
        # Novel OAST callback domain inside a JSON POST body (SSRF)
        entries.append(
            {
                "startedDateTime": "2027-01-02T06:40:10Z",
                "request": {
                    "method": "POST",
                    "url": "http://lab.internal/api/v1/fetch",
                    "headers": [{"name": "User-Agent", "value": "Mozilla/5.0 Chrome/134.0"}],
                    "postData": {
                        "mimeType": "application/json",
                        "text": json.dumps({"webhook": "http://cb1.novel-har-oast.org/ping"}),
                    },
                },
                "response": {"status": 200},
            }
        )
        # 6 synchronized POST requests to the same state-mutating endpoint within 1 second (RaceHTTP)
        for i in range(6):
            entries.append(
                {
                    "startedDateTime": "2027-01-02T06:40:20Z",
                    "request": {
                        "method": "POST",
                        "url": "http://lab.internal/api/v1/coupons/redeem",
                        "headers": [{"name": "User-Agent", "value": "Mozilla/5.0 Chrome/134.0"}],
                        "postData": {"mimeType": "application/json", "text": '{"code":"SAVE50"}'},
                    },
                    "response": {"status": 200},
                }
            )
        # Same-host redirect URL in POST body MUST NOT be proposed as an OAST domain!
        entries.append(
            {
                "startedDateTime": "2027-01-02T06:40:12Z",
                "request": {
                    "method": "POST",
                    "url": "https://app.customer-portal.example/api/v1/login",
                    "headers": [{"name": "User-Agent", "value": "Mozilla/5.0 Chrome/134.0"}],
                    "postData": {
                        "mimeType": "application/json",
                        "text": json.dumps({"redirect": "https://app.customer-portal.example/dashboard"}),
                    },
                },
                "response": {"status": 200},
            }
        )
        # Benign /openapi.json and /graphql entries must NEVER be proposed
        entries.append(
            {
                "startedDateTime": "2027-01-02T06:40:30Z",
                "request": {
                    "method": "GET",
                    "url": "http://lab.internal/openapi.json",
                    "headers": [{"name": "User-Agent", "value": "Mozilla/5.0 Chrome/134.0"}],
                },
                "response": {"status": 200},
            }
        )
        har_doc = {"log": {"version": "1.2", "creator": {"name": "ARTEX", "version": "test"}, "entries": entries}}
        har_file.write_text(json.dumps(har_doc), encoding="utf-8")

        res = run_ctl(
            "mine",
            "--har", str(har_file),
            "--min-hits", "3",
            "--min-ips", "1",
            "--out-proposals", str(prop_file),
        )
        assert res.returncode == 0, f"HAR mine failed: {res.stderr}"
        rep = json.loads(res.stdout)
        assert rep["events_ingested"] == 13
        cats = {s["category"] for s in rep["proposed_signatures"]}
        assert cats == {"mined_oast_callback", "mined_recon_path", "mined_agent_ua"}, f"Unexpected cats: {rep}"
        assert len(rep["race_burst_suspects"]) == 1, f"Expected 1 race burst suspect, got: {rep}"
        assert rep["race_burst_suspects"][0]["path"] == "/api/v1/coupons/redeem"
        assert rep["race_burst_suspects"][0]["max_hits_in_2s"] == 6

        all_patterns = [re.compile(s["pattern"], re.IGNORECASE) for s in rep["proposed_signatures"]]
        assert any(rx.search("http://cb1.novel-har-oast.org/ping") for rx in all_patterns)
        assert not any(rx.search("https://app.customer-portal.example/dashboard") for rx in all_patterns), "Same-host redirect falsely proposed as OAST!"
        assert any(rx.search("/_internal/agent-trace-v9.json") for rx in all_patterns)
        assert any(rx.search("stealth-har-bot/1.4") for rx in all_patterns)
        for safe_uri in ("/openapi.json", "/graphql", "/.well-known/security.txt"):
            assert not any(rx.search(safe_uri) for rx in all_patterns)


def test_import_artex_poc_bundle() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tdir = pathlib.Path(tmp)
        bundle_file = tdir / "poc-42.json"
        prop_file = tdir / "poc-proposals.json"
        poc_doc = {
            "bundle": {
                "schema": "artex.poc_bundle.v1",
                "finding_id": 42,
                "title": "Internal Debug Webhook SSRF",
                "severity": "high",
                "completeness": "executable",
                "target_origin": "https://api.customer.example",
                "steps": [
                    {
                        "index": 1,
                        "role": "baseline",
                        "method": "GET",
                        "host": "api.customer.example",
                        "raw_target": "/api/v1/items",
                    },
                    {
                        "index": 2,
                        "role": "proof",
                        "method": "POST",
                        "host": "api.customer.example",
                        "raw_target": "/_internal/debug-hook-v4",
                        "headers": [{"name": "User-Agent", "value": "custom-poc-probe/2.0"}],
                        "body_text": json.dumps(
                            {
                                "redirect": "https://api.customer.example/ok",
                                "callback": "https://poc42.evil-poc-oast.net/hit",
                            }
                        ),
                    },
                ],
            }
        }
        bundle_file.write_text(json.dumps(poc_doc), encoding="utf-8")

        res = run_ctl("import-poc-bundle", "--bundle", str(bundle_file), "--out-proposals", str(prop_file))
        assert res.returncode == 0, f"import-poc-bundle failed: {res.stderr}"
        rep = json.loads(res.stdout)
        assert rep["finding_id"] == 42
        assert rep["steps_analyzed"] == 1
        assert rep["proposed_signatures_count"] == 3, f"Expected OAST + URI + UA proposals, got: {rep}"
        cats = {s["category"] for s in rep["proposed_signatures"]}
        assert cats == {"poc_oast_domain", "poc_recon_path", "poc_agent_ua"}
        patterns = [re.compile(s["pattern"], re.IGNORECASE) for s in rep["proposed_signatures"]]
        assert any(rx.search("https://poc42.evil-poc-oast.net/hit") for rx in patterns)
        assert not any(rx.search("https://api.customer.example/ok") for rx in patterns)
        assert any(rx.search("/_internal/debug-hook-v4") for rx in patterns)
        assert any(rx.search("custom-poc-probe/2.0") for rx in patterns)
        assert len(rep["regression_fixtures"]) == 1


if __name__ == "__main__":
    test_mode1_approve_and_mode2_auto_anti_poisoning()
    test_import_threatdefence_staged_filtering()
    test_import_artex_poc_bundle()
    test_traefik_go_compiler_target()
    test_compiler_and_rollback()
    test_pcap_and_nginx_log_signature_mining()
    test_har_signature_mining_and_race_detection()
    test_interactive_mcp_and_graphql_decoy_microservice()
    test_ipv6_64_normalization_and_7_agent_benchmark()
    print("OK: edge-guard v2.0 compiler (Nginx/Lua/Coraza/nftables/Traefik), live PCAP+Nginx+HAR signature miner, ThreatDefence staged importer, MCP+GraphQL decoy service, and 7-agent benchmark verified.")
