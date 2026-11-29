import argparse
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="AEGIS: sandbox and AI-agent tool-call gateway")
    parser.add_argument("--audit", default="aegis-audit.jsonl")
    parser.add_argument("--policy", default=None, help="sandbox policy (JSON)")
    sub = parser.add_subparsers(dest="command", required=True)

    inspect = sub.add_parser("inspect", help="Statically inspect a Python file")
    inspect.add_argument("script")
    run = sub.add_parser("run", help="Inspect and execute a Python file in Docker")
    run.add_argument("script")
    run.add_argument("--approve", action="store_true",
                     help="Explicitly approve execution when policy requests approval")

    sub.add_parser("hash-key", help="Generate an agent API key and its sha256 for the policy")
    check = sub.add_parser("check-policy", help="Validate a gateway policy (YAML)")
    check.add_argument("gateway_policy")
    verify = sub.add_parser("verify-log", help="Verify an audit log's hash chain")
    verify.add_argument("log")
    serve = sub.add_parser("serve", help="Run the tool-call gateway")
    serve.add_argument("--gateway-policy", required=True)
    serve.add_argument("--gateway-audit", required=True)
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    serve.add_argument("--redis-url", default=None,
                       help="Share rate limits and approvals across replicas (or AEGIS_REDIS_URL)")

    mcp = sub.add_parser("mcp-proxy", help="Guard an MCP server over stdio")
    mcp.add_argument("--gateway-policy", required=True)
    mcp.add_argument("--gateway-audit", required=True)
    mcp.add_argument("--agent-id", required=True)
    mcp.add_argument("--approve-prompt", action="store_true",
                     help="Ask on the terminal when a call needs approval (default: refuse)")
    mcp.add_argument("--block-injection", action="store_true",
                     help="Block tool output that looks like prompt injection")
    mcp.add_argument("--no-redact", action="store_true", help="Do not redact secrets in output")
    mcp.add_argument("server_cmd", nargs=argparse.REMAINDER,
                     help="-- followed by the MCP server command")

    http = sub.add_parser("mcp-http-proxy", help="Guard a remote (streamable HTTP) MCP server")
    http.add_argument("--gateway-policy", required=True)
    http.add_argument("--gateway-audit", required=True)
    http.add_argument("--agent-id", required=True)
    http.add_argument("--upstream", required=True, help="URL of the real MCP endpoint")
    http.add_argument("--listen-host", default="127.0.0.1")
    http.add_argument("--listen-port", type=int, default=8765)
    http.add_argument("--require-key", action="store_true",
                      help="Require the agent's key in X-Aegis-Key (needed off loopback)")
    http.add_argument("--approval-timeout", type=float, default=0.0,
                      help="Seconds to wait for an admin to approve 'ask' calls (0 = refuse)")
    http.add_argument("--redis-url", default=None, help="Share rate limits and approvals via Redis")
    http.add_argument("--block-injection", action="store_true")
    http.add_argument("--no-redact", action="store_true")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.command in {"inspect", "run"}:
        from .service import AegisService

        source = Path(args.script).read_text(encoding="utf-8")
        runner = None
        if args.command == "run":  # Docker is only needed to execute, not to inspect
            from .runner import DockerRunner

            runner = DockerRunner()
        service = AegisService(runner, args.audit, args.policy)
        if args.command == "inspect":
            result = service.inspect(source)
        else:
            result = service.execute(source, approved=args.approve)
        print(json.dumps(result, indent=2))
        return 2 if result.get("status") in {"denied", "approval_required", "failed"} else 0

    if args.command == "hash-key":
        key = secrets.token_urlsafe(32)
        print(f"key (give to the agent, shown once): {key}")
        print(f"key_sha256 (put in policy):          {hashlib.sha256(key.encode()).hexdigest()}")
        return 0

    if args.command == "check-policy":
        from .gateway.policy import Policy

        print(f"OK: {len(Policy.load(args.gateway_policy).agents)} agent(s)")
        return 0

    if args.command == "verify-log":
        from .audit import verify_chain
        from .gateway.audit import verify_log

        # Gateway logs carry a "seq" field; sandbox logs do not.
        path = Path(args.log)
        first = path.read_text(encoding="utf-8").splitlines()[:1] if path.exists() else []
        try:
            is_gateway = bool(first) and "seq" in json.loads(first[0])
        except ValueError:
            is_gateway = False  # malformed; verify_chain will report it
        ok, count, error = verify_log(args.log) if is_gateway else verify_chain(args.log)
        print(f"OK: {count} record(s)" if ok else f"TAMPERED after {count} record(s): {error}")
        return 0 if ok else 1

    if args.command == "mcp-proxy":
        from .gateway import Aegis, AuditLog, Policy
        from .mcp import McpGuard, run_stdio_proxy
        from .mcp.proxy import tty_approver

        cmd = args.server_cmd[1:] if args.server_cmd[:1] == ["--"] else args.server_cmd
        if not cmd:
            print("error: missing MCP server command after --", file=sys.stderr)
            return 2
        policy = Policy.load(args.gateway_policy)
        if args.agent_id not in policy.agents:
            print(f"error: agent {args.agent_id!r} is not in the policy", file=sys.stderr)
            return 2
        engine = Aegis(policy, AuditLog(args.gateway_audit))
        guard = McpGuard(
            engine, args.agent_id,
            approver=tty_approver if args.approve_prompt else None,
            redact=not args.no_redact,
            block_injection=args.block_injection,
        )
        return run_stdio_proxy(guard, cmd)

    if args.command == "mcp-http-proxy":
        from .gateway import Aegis, AuditLog, Policy, create_backends
        from .mcp.http_proxy import ProxyConfig, make_server, make_waiting_approver

        policy = Policy.load(args.gateway_policy)
        if args.agent_id not in policy.agents:
            print(f"error: agent {args.agent_id!r} is not in the policy", file=sys.stderr)
            return 2
        if args.listen_host not in {"127.0.0.1", "localhost", "::1"} and not args.require_key:
            print("error: listening beyond loopback requires --require-key", file=sys.stderr)
            return 2
        limiter, approvals = create_backends(args.redis_url or os.environ.get("AEGIS_REDIS_URL"))
        engine = Aegis(policy, AuditLog(args.gateway_audit), limiter=limiter, approvals=approvals)
        cfg = ProxyConfig(
            engine=engine, agent_id=args.agent_id, upstream=args.upstream,
            approver=make_waiting_approver(engine, args.approval_timeout),
            redact=not args.no_redact, block_injection=args.block_injection,
            require_key=args.require_key,
        )
        server = make_server(cfg, args.listen_host, args.listen_port)
        print(f"aegis: guarding {args.upstream} on http://{args.listen_host}:{args.listen_port}",
              file=sys.stderr)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        return 0

    if args.command == "serve":
        import uvicorn

        from .gateway.app import create_app

        app = create_app(args.gateway_policy, args.gateway_audit, redis_url=args.redis_url)
        uvicorn.run(app, host=args.host, port=args.port)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
