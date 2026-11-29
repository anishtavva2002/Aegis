"""Streamable-HTTP MCP proxy (standard library only).

    agent  --HTTP-->  aegis mcp-http-proxy  --HTTP-->  remote MCP server

Same guarantees as the stdio proxy: blocked `tools/call` requests never reach the upstream,
`tools/list` is filtered, tool output is redacted, and anything malformed is rejected. Both
plain JSON responses and SSE streams are inspected before being returned to the agent.
"""

from __future__ import annotations

import hmac
import http.client
import json
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from aegis.gateway.engine import Aegis
from aegis.mcp.proxy import PARSE_ERROR, Approver, McpGuard, _error

MAX_BODY = 1 << 20  # 1 MiB request
MAX_RESPONSE = 8 << 20  # 8 MiB buffered (non-SSE) upstream response
MAX_SSE_LINE = 1 << 16
UPSTREAM_UNAVAILABLE = -32002

FORWARD_REQUEST = (
    "accept", "content-type", "mcp-session-id", "mcp-protocol-version", "last-event-id",
    "authorization",
)
FORWARD_RESPONSE = ("mcp-session-id", "cache-control", "www-authenticate")


@dataclass
class ProxyConfig:
    engine: Aegis
    agent_id: str
    upstream: str
    approver: Approver | None = None
    redact: bool = True
    block_injection: bool = False
    require_key: bool = False
    upstream_timeout: float = 120.0


def make_waiting_approver(
    engine: Aegis,
    timeout: float,
    poll: float = 0.25,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> Approver:
    """Block the request until an admin resolves the approval, or `timeout` seconds pass."""

    def approve(call: Any, decision: Any) -> bool:
        if timeout <= 0 or engine.approvals is None or not decision.approval_id:
            return False
        deadline = clock() + timeout
        while clock() < deadline:
            item = engine.approvals.get(decision.approval_id)
            if item is None:
                return False
            if item.status == "approved":
                return True
            if item.status != "pending":
                return False
            sleep(poll)
        return False

    return approve


def make_handler(cfg: ProxyConfig) -> type[BaseHTTPRequestHandler]:
    upstream = urlsplit(cfg.upstream)
    if upstream.scheme not in ("http", "https") or not upstream.hostname:
        raise ValueError("upstream must be an http(s) URL")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"  # streaming bodies end when the connection closes
        server_version = "aegis-mcp"

        def log_message(self, *args: Any) -> None:  # keep stdout clean
            pass

        # -- helpers --------------------------------------------------------
        def _guard(self) -> McpGuard:
            return McpGuard(cfg.engine, cfg.agent_id, cfg.approver, cfg.redact, cfg.block_injection)

        def _send(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None,
                  ctype: str = "application/json") -> None:
            self.send_response(status)
            if body:
                self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _send_json(self, status: int, obj: Any, headers: dict[str, str] | None = None) -> None:
            self._send(status, json.dumps(obj, separators=(",", ":")).encode(), headers)

        def _authed(self) -> bool:
            if not cfg.require_key:
                return True
            key = self.headers.get("X-Aegis-Key", "")
            return bool(key) and cfg.engine.authenticate(cfg.agent_id, key)

        def _open_upstream(self, method: str, body: bytes | None):  # type: ignore[no-untyped-def]
            conn_cls = (
                http.client.HTTPSConnection if upstream.scheme == "https"
                else http.client.HTTPConnection
            )
            conn = conn_cls(upstream.hostname, upstream.port, timeout=cfg.upstream_timeout)
            path = (upstream.path or "/") + (f"?{upstream.query}" if upstream.query else "")
            headers = {k: v for k in FORWARD_REQUEST if (v := self.headers.get(k))}
            try:
                conn.request(method, path, body=body, headers=headers)
                return conn, conn.getresponse()
            except BaseException:
                conn.close()
                raise

        def _resp_headers(self, resp: http.client.HTTPResponse) -> dict[str, str]:
            return {k.title(): v for k in FORWARD_RESPONSE if (v := resp.getheader(k))}

        # -- SSE ------------------------------------------------------------
        def _write_event(self, event_id: str | None, name: str | None, data: str) -> None:
            lines = []
            if event_id is not None:
                lines.append(f"id: {event_id}")
            if name is not None:
                lines.append(f"event: {name}")
            lines.append(f"data: {data}")
            self.wfile.write(("\n".join(lines) + "\n\n").encode())
            self.wfile.flush()

        def _relay_sse(self, resp: http.client.HTTPResponse, guard: McpGuard,
                       local_replies: list[Any]) -> None:
            self.send_response(resp.status)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "close")
            for k, v in self._resp_headers(resp).items():
                self.send_header(k, v)
            self.end_headers()
            try:
                for reply in local_replies:
                    self._write_event(None, "message", json.dumps(reply, separators=(",", ":")))
                event_id: str | None = None
                name: str | None = None
                data: list[str] = []

                def flush() -> None:
                    nonlocal event_id, name, data
                    if event_id is None and name is None and not data:
                        return
                    payload = "\n".join(data)
                    if not payload:  # priming / keep-alive event with no message
                        self._write_event(event_id, name, "")
                    else:
                        try:
                            msg = json.loads(payload)
                        except ValueError:
                            print("[aegis] dropped non-JSON SSE event", flush=True)
                            msg = None
                        if msg is not None:
                            items = msg if isinstance(msg, list) else [msg]
                            out = [m for m in (guard.handle_server_message(i) for i in items)
                                   if m is not None]
                            if out:
                                body = out if isinstance(msg, list) else out[0]
                                self._write_event(
                                    event_id, name, json.dumps(body, separators=(",", ":"))
                                )
                    event_id, name, data = None, None, []

                while True:
                    raw = resp.readline(MAX_SSE_LINE + 1)
                    if not raw or len(raw) > MAX_SSE_LINE:
                        break
                    line = raw.decode("utf-8", "replace").rstrip("\r\n")
                    if line == "":
                        flush()
                    elif line.startswith(":"):
                        continue
                    else:
                        field, _, value = line.partition(":")
                        value = value[1:] if value.startswith(" ") else value
                        if field == "data":
                            data.append(value)
                        elif field == "id":
                            event_id = value
                        elif field == "event":
                            name = value
                flush()
            except (BrokenPipeError, ConnectionResetError):
                pass

        # -- relay ----------------------------------------------------------
        def _relay(self, method: str, body: bytes | None, guard: McpGuard,
                   local_replies: list[Any], is_batch: bool) -> None:
            try:
                conn, resp = self._open_upstream(method, body)
            except (OSError, http.client.HTTPException):
                self._send_json(502, _error(None, UPSTREAM_UNAVAILABLE, "upstream unavailable"))
                return
            try:
                if resp.getheader("Content-Type", "").startswith("text/event-stream"):
                    self._relay_sse(resp, guard, local_replies)
                    return
                raw = resp.read(MAX_RESPONSE + 1)
                headers = self._resp_headers(resp)
                if len(raw) > MAX_RESPONSE:
                    self._send_json(502, _error(None, UPSTREAM_UNAVAILABLE, "response too large"))
                    return
                if not raw:
                    if local_replies:
                        self._send_json(200, local_replies if is_batch else local_replies[0],
                                        headers)
                    else:
                        self._send(resp.status, headers=headers)
                    return
                try:
                    data = json.loads(raw)
                except ValueError:
                    if resp.status >= 400:  # e.g. an HTML error page: do not relay it raw
                        self._send_json(resp.status, {"error": "upstream error"}, headers)
                    else:
                        self._send_json(
                            502, _error(None, UPSTREAM_UNAVAILABLE, "upstream sent invalid JSON")
                        )
                    return
                items = data if isinstance(data, list) else [data]
                out = local_replies + [
                    m for m in (guard.handle_server_message(i) for i in items) if m is not None
                ]
                body_obj: Any = out if is_batch or isinstance(data, list) else out[0]
                self._send_json(resp.status, body_obj, headers)
            finally:
                conn.close()

        # -- verbs ----------------------------------------------------------
        def do_POST(self) -> None:
            if self.path.startswith("/_aegis/"):
                return self._admin("POST")
            if not self._authed():
                return self._send_json(401, {"error": "authentication failed"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._send_json(400, _error(None, PARSE_ERROR, "bad Content-Length"))
            if length > MAX_BODY:
                return self._send_json(413, {"error": "request too large"})
            if length <= 0:
                return self._send_json(400, _error(None, PARSE_ERROR, "empty body"))
            raw = self.rfile.read(length)
            try:
                msg = json.loads(raw)
            except ValueError:
                return self._send_json(400, _error(None, PARSE_ERROR, "parse error"))
            is_batch = isinstance(msg, list)
            items = msg if is_batch else [msg]
            if not items:
                return self._send_json(400, _error(None, -32600, "empty batch"))

            guard = self._guard()
            replies: list[Any] = []
            forward: list[Any] = []
            for item in items:
                fwd, reply = guard.handle_client_message(item)
                if reply is not None:
                    replies.append(reply)
                if fwd is not None:
                    forward.append(fwd)
            if not forward:
                if not replies:
                    return self._send(202)  # only notifications, all blocked
                return self._send_json(200, replies if is_batch else replies[0])
            payload = forward if is_batch else forward[0]
            self._relay("POST", json.dumps(payload).encode(), guard, replies, is_batch)

        def do_GET(self) -> None:
            if self.path.startswith("/_aegis/"):
                return self._admin("GET")
            if not self._authed():
                return self._send_json(401, {"error": "authentication failed"})
            self._relay("GET", None, self._guard(), [], False)

        def do_DELETE(self) -> None:
            if not self._authed():
                return self._send_json(401, {"error": "authentication failed"})
            self._relay("DELETE", None, self._guard(), [], False)

        # -- admin (approvals) ---------------------------------------------
        def _admin(self, method: str) -> None:
            parts = self.path.split("?")[0].strip("/").split("/")  # _aegis, approvals, id, action
            if parts == ["_aegis", "healthz"] and method == "GET":
                return self._send_json(200, {"status": "ok"})
            token = os.environ.get("AEGIS_ADMIN_TOKEN", "")
            supplied = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            if not token or not hmac.compare_digest(supplied, token):
                return self._send_json(401, {"error": "authentication failed"})
            store = cfg.engine.approvals
            if parts == ["_aegis", "approvals"] and method == "GET":
                pending = [a.summary() for a in store.pending()] if store else []
                return self._send_json(200, pending)
            if len(parts) == 4 and parts[:2] == ["_aegis", "approvals"] and method == "POST" \
                    and parts[3] in ("approve", "deny"):
                try:
                    item = cfg.engine.resolve_approval(
                        parts[2], parts[3] == "approve",
                        (self.headers.get("X-Aegis-Approver") or "admin")[:64],
                    )
                except Exception:  # noqa: BLE001 - audit unwritable: leave pending
                    return self._send_json(503, {"error": "audit unavailable"})
                if item is None:
                    return self._send_json(404, {"error": "not found or not pending"})
                return self._send_json(200, item.summary())
            self._send_json(404, {"error": "not found"})

    return Handler


def make_server(cfg: ProxyConfig, host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), make_handler(cfg))
    server.daemon_threads = True
    return server


def serve_in_thread(server: ThreadingHTTPServer) -> threading.Thread:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread
