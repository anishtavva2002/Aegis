"""HTTP/SSE proxy tests against a real fake upstream MCP server on a local socket."""

from __future__ import annotations

import hashlib
import http.client
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

from aegis.gateway import Aegis, ApprovalStore, AuditLog, Policy, verify_log
from aegis.mcp.http_proxy import (
    ProxyConfig,
    make_server,
    make_waiting_approver,
    serve_in_thread,
)

KEY = "agent-key-1"
POLICY = {
    "version": 1,
    "agents": {
        "agent": {
            "key_sha256": hashlib.sha256(KEY.encode()).hexdigest(),
            "rate_limit": {"per_minute": 1000},
            "tools": {
                "read_file": {
                    "constraints": {
                        "path": {"required": True, "prefix": ["/workspace"], "max_len": 256}
                    }
                },
                "run_shell": {
                    "effect": "ask",
                    "constraints": {"command": {"required": True, "max_len": 200}},
                },
            },
        }
    },
}


def mcp_result(msg: dict[str, Any]) -> dict[str, Any] | None:
    method, msg_id = msg.get("method"), msg.get("id")
    if "id" not in msg:
        return None
    if method == "tools/list":
        tools = [{"name": n} for n in ("read_file", "run_shell", "wipe_disk")]
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": tools}}
    if method == "tools/call":
        path = (msg["params"].get("arguments") or {}).get("path", "")
        text = "token AKIAABCDEFGHIJKLMNOP" if path.endswith("leak") else f"ok:{msg['params']['name']}"
        return {"jsonrpc": "2.0", "id": msg_id,
                "result": {"content": [{"type": "text", "text": text}]}}
    return {"jsonrpc": "2.0", "id": msg_id, "result": {"ok": True}}


class Upstream(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), self.Handler)
        self.mode = "json"
        self.seen: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *args: Any) -> None:
            pass

        def _record(self, body: bytes) -> None:
            self.server.seen.append(  # type: ignore[attr-defined]
                {"method": self.command, "path": self.path, "body": body,
                 "headers": {k.lower(): v for k, v in self.headers.items()}}
            )

        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self._record(body)
            mode = self.server.mode  # type: ignore[attr-defined]
            data = json.loads(body)
            batch = isinstance(data, list)
            results = [r for r in (mcp_result(m) for m in (data if batch else [data])) if r]
            if mode == "badjson":
                return self._raw(200, b"<html>oops</html>", "text/html")
            if mode == "error500":
                return self._raw(500, b"<html>boom</html>", "text/html")
            if mode == "sse":
                events = b"id: 1\ndata:\n\n"
                events += b"data: this is not json\n\n"
                for r in results:
                    events += b"id: 2\nevent: message\ndata: " + json.dumps(r).encode() + b"\n\n"
                return self._raw(200, events, "text/event-stream")
            if not results:
                return self._raw(202, b"", "application/json")
            payload = results if batch else results[0]
            self._raw(200, json.dumps(payload).encode(), "application/json")

        def do_GET(self) -> None:
            self._record(b"")
            note = {"jsonrpc": "2.0", "method": "notifications/message", "params": {"x": 1}}
            self._raw(200, b"data: " + json.dumps(note).encode() + b"\n\n", "text/event-stream")

        def do_DELETE(self) -> None:
            self._record(b"")
            self._raw(200, b"", "application/json")

        def _raw(self, status: int, body: bytes, ctype: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Mcp-Session-Id", "sess-42")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


@pytest.fixture
def upstream():  # type: ignore[no-untyped-def]
    server = Upstream()
    serve_in_thread(server)
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def make_proxy(tmp_path: Path, upstream: Upstream):  # type: ignore[no-untyped-def]
    started: list[Any] = []

    def build(**kw: Any) -> tuple[int, Aegis]:
        policy_path = tmp_path / "policy.yaml"
        policy_path.write_text(yaml.safe_dump(POLICY))
        engine = Aegis(
            Policy.load(policy_path),
            AuditLog(tmp_path / "audit.jsonl", fsync=False),
            approvals=ApprovalStore(),
        )
        approval_timeout = kw.pop("approval_timeout", 0.0)
        cfg = ProxyConfig(
            engine=engine, agent_id="agent",
            upstream=f"http://127.0.0.1:{upstream.server_address[1]}/mcp",
            approver=make_waiting_approver(engine, approval_timeout, poll=0.02), **kw,
        )
        server = make_server(cfg, "127.0.0.1", 0)
        serve_in_thread(server)
        started.append(server)
        return server.server_address[1], engine

    yield build
    for s in started:
        s.shutdown()
        s.server_close()


def post(port: int, payload: Any, headers: dict[str, str] | None = None,
         raw: bytes | None = None) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    body = raw if raw is not None else json.dumps(payload).encode()
    conn.request("POST", "/mcp", body, {"Content-Type": "application/json", **(headers or {})})
    resp = conn.getresponse()
    data = resp.read()
    out = (resp.status, {k.lower(): v for k, v in resp.getheaders()}, data)
    conn.close()
    return out


def call(msg_id: int, name: str, **arguments: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}}


def tools_called(upstream: Upstream) -> list[str]:
    names = []
    for req in upstream.seen:
        if req["method"] == "POST":
            body = json.loads(req["body"])
            for m in (body if isinstance(body, list) else [body]):
                if m.get("method") == "tools/call":
                    names.append(m["params"]["name"])
    return names


def test_allowed_call_round_trip_and_session_header(upstream, make_proxy) -> None:  # type: ignore[no-untyped-def]
    port, _ = make_proxy()
    status, headers, body = post(port, call(1, "read_file", path="/workspace/a"),
                                 {"Mcp-Session-Id": "abc", "Authorization": "Bearer up-token"})
    assert status == 200 and json.loads(body)["result"]["content"][0]["text"] == "ok:read_file"
    assert headers["mcp-session-id"] == "sess-42"
    seen = upstream.seen[0]["headers"]
    assert seen["mcp-session-id"] == "abc" and seen["authorization"] == "Bearer up-token"


def test_blocked_call_never_reaches_upstream(upstream, make_proxy) -> None:  # type: ignore[no-untyped-def]
    port, _ = make_proxy()
    for payload in (call(1, "read_file", path="/etc/passwd"), call(2, "wipe_disk")):
        status, _, body = post(port, payload)
        assert status == 200 and json.loads(body)["error"]["code"] == -32001
    assert upstream.seen == []


def test_tools_list_filtered_and_secrets_redacted(upstream, make_proxy) -> None:  # type: ignore[no-untyped-def]
    port, _ = make_proxy()
    _, _, body = post(port, {"jsonrpc": "2.0", "id": 5, "method": "tools/list"})
    assert [t["name"] for t in json.loads(body)["result"]["tools"]] == ["read_file", "run_shell"]
    _, _, body = post(port, call(6, "read_file", path="/workspace/leak"))
    assert "AKIA" not in body.decode() and "[REDACTED" in body.decode()


def test_batch_mixes_local_refusals_and_upstream_results(upstream, make_proxy) -> None:  # type: ignore[no-untyped-def]
    port, _ = make_proxy()
    batch = [call(1, "read_file", path="/workspace/a"), call(2, "wipe_disk")]
    status, _, body = post(port, batch)
    got = {m["id"]: m for m in json.loads(body)}
    assert status == 200 and "result" in got[1] and got[2]["error"]["code"] == -32001
    assert tools_called(upstream) == ["read_file"]


def test_blocked_notification_gets_202(upstream, make_proxy) -> None:  # type: ignore[no-untyped-def]
    port, _ = make_proxy()
    note = {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "wipe_disk"}}
    assert post(port, note)[0] == 202 and upstream.seen == []


def test_sse_response_is_filtered_event_by_event(upstream, make_proxy) -> None:  # type: ignore[no-untyped-def]
    upstream.mode = "sse"
    port, _ = make_proxy()
    status, headers, body = post(port, call(1, "read_file", path="/workspace/leak"))
    text = body.decode()
    assert status == 200 and headers["content-type"].startswith("text/event-stream")
    assert "AKIA" not in text and "[REDACTED" in text
    assert "not json" not in text  # non-JSON events are dropped, not relayed
    assert "id: 1" in text  # priming event passes through


def test_sse_with_local_refusal_in_batch(upstream, make_proxy) -> None:  # type: ignore[no-untyped-def]
    upstream.mode = "sse"
    port, _ = make_proxy()
    _, _, body = post(port, [call(1, "read_file", path="/workspace/a"), call(2, "wipe_disk")])
    assert "Blocked by Aegis" in body.decode() and "ok:read_file" in body.decode()


def test_get_stream_passthrough_and_delete(upstream, make_proxy) -> None:  # type: ignore[no-untyped-def]
    port, _ = make_proxy()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    conn.request("GET", "/mcp", headers={"Accept": "text/event-stream"})
    resp = conn.getresponse()
    assert resp.status == 200 and b"notifications/message" in resp.read()
    conn.request("DELETE", "/mcp")
    assert conn.getresponse().status == 200


def test_bad_requests(upstream, make_proxy) -> None:  # type: ignore[no-untyped-def]
    port, _ = make_proxy()
    assert post(port, None, raw=b"not json")[0] == 400
    assert post(port, None, raw=b"")[0] == 400
    assert post(port, [])[0] == 400
    big = json.dumps({"a": "x" * ((1 << 20) + 10)}).encode()
    try:
        status = post(port, None, raw=big)[0]
    except (BrokenPipeError, ConnectionResetError):
        status = 413  # refused and closed before the client finished sending the oversized body
    assert status == 413
    assert upstream.seen == []


def test_upstream_failures_fail_closed(upstream, make_proxy) -> None:  # type: ignore[no-untyped-def]
    port, _ = make_proxy()
    upstream.mode = "badjson"
    assert post(port, call(1, "read_file", path="/workspace/a"))[0] == 502
    upstream.mode = "error500"
    status, _, body = post(port, call(2, "read_file", path="/workspace/a"))
    assert status == 500 and b"boom" not in body  # raw upstream HTML is not relayed
    upstream.shutdown()
    upstream.server_close()
    assert post(port, call(3, "read_file", path="/workspace/a"))[0] == 502


def test_require_key(upstream, make_proxy) -> None:  # type: ignore[no-untyped-def]
    port, _ = make_proxy(require_key=True)
    payload = call(1, "read_file", path="/workspace/a")
    assert post(port, payload)[0] == 401
    assert post(port, payload, {"X-Aegis-Key": "wrong"})[0] == 401
    assert upstream.seen == []
    assert post(port, payload, {"X-Aegis-Key": KEY})[0] == 200
    assert "x-aegis-key" not in upstream.seen[0]["headers"]  # never leaked upstream


def test_approval_waits_for_admin(upstream, make_proxy, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("AEGIS_ADMIN_TOKEN", "adm")
    port, engine = make_proxy(approval_timeout=10)
    admin = {"Authorization": "Bearer adm"}

    def approve_when_pending() -> None:
        for _ in range(200):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conn.request("GET", "/_aegis/approvals", headers=admin)
            pending = json.loads(conn.getresponse().read())
            if pending:
                conn.request("POST", f"/_aegis/approvals/{pending[0]['id']}/approve",
                             headers={**admin, "X-Aegis-Approver": "alice"})
                conn.getresponse().read()
                return
            time.sleep(0.05)

    worker = threading.Thread(target=approve_when_pending)
    worker.start()
    status, _, body = post(port, call(1, "run_shell", command="ls"))
    worker.join()
    assert status == 200 and "result" in json.loads(body)
    assert tools_called(upstream) == ["run_shell"]
    log = (engine._audit.path).read_text()
    assert log.count("approval_granted") == 1 and "alice" in log  # audited exactly once
    assert verify_log(engine._audit.path)[0]


def test_ask_refused_without_timeout_and_admin_auth(upstream, make_proxy, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("AEGIS_ADMIN_TOKEN", "adm")
    port, _ = make_proxy(approval_timeout=0)
    _, _, body = post(port, call(1, "run_shell", command="ls"))
    assert json.loads(body)["error"]["code"] == -32001 and upstream.seen == []
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", "/_aegis/approvals")
    assert conn.getresponse().status == 401
    conn.request("GET", "/_aegis/healthz")
    assert conn.getresponse().status == 200


def test_cli_refuses_unsafe_or_unknown_setups(tmp_path: Path) -> None:
    from aegis.cli import main

    policy = tmp_path / "p.yaml"
    policy.write_text(yaml.safe_dump(POLICY))
    base = ["mcp-http-proxy", "--gateway-policy", str(policy), "--gateway-audit",
            str(tmp_path / "a.jsonl"), "--upstream", "http://x/mcp"]
    # Listening beyond loopback without --require-key is refused.
    assert main([*base, "--agent-id", "agent", "--listen-host", "0.0.0.0"]) == 2
    # An agent that is not in the policy is refused.
    assert main([*base, "--agent-id", "ghost"]) == 2
