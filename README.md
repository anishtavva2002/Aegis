# AEGIS — Policy-Based Execution Sandbox

AEGIS statically inspects Python scripts, applies a configurable policy, and (when permitted)
runs them in a constrained Docker container. It is designed for local developer experimentation.

## Security model and important limitations

This is **not** a guarantee of safe execution and is not a production boundary for hostile code.
Static analysis is heuristic and can miss obfuscated or indirect behavior. Containers share the
host kernel. Run untrusted workloads only on a dedicated disposable VM/host with a properly
secured Docker daemon. Never expose the Docker socket to a workload or public service.

The v1 runner uses:
- network disabled;
- read-only container root filesystem;
- read-only mounted script directory;
- non-root UID/GID 65534;
- all Linux capabilities dropped;
- `no-new-privileges`;
- bounded memory, CPU, PID count and runtime;
- ephemeral container cleanup.

## Requirements

- Python 3.11+
- Docker Engine/Desktop running and accessible to your account
- Internet access only for the initial `python:3.12-slim` image pull (or pre-pull it)
- Linux is recommended for the strongest and most predictable container controls

## Install

```bash
git clone https://github.com/anishtavva2002/Aegis.git
cd Aegis
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -e ".[dev]"
docker pull python:3.12-slim
```

## Inspect and run

```bash
aegis inspect examples/hello.py
aegis run examples/hello.py
aegis inspect examples/network_attempt.py
aegis run examples/file_write.py
```

A script matching a medium-risk rule requires an explicit `--approve` flag:

```bash
aegis inspect examples/network_attempt.py
aegis run examples/network_attempt.py --approve
```

High-risk scripts are denied even when `--approve` is supplied. The CLI emits JSON and appends
audit records to `aegis-audit.jsonl` by default.

## Policy configuration

See `policies/default.json`. v1 intentionally rejects policies that enable networking or disable
the read-only root filesystem. CPU, memory, PID and timeout bounds are validated.

## Architecture

```text
CLI
 |
ScriptAnalyzer (Python AST heuristics)
 |
PolicyEngine (thresholds + hard constraints)
 |
Decision: ALLOW / APPROVAL_REQUIRED / DENY
 |
DockerRunner (only after policy and approval)
 |
JSON result + append-only JSONL audit trail
```

## Tests

The test suite uses a fake runner for service-level tests, so unit tests do not require Docker:

```bash
pytest
ruff check aegis tests
```

## Known limitations / next hardening steps

- Static AST analysis is not a malware detector and is bypassable.
- The runner currently handles Python scripts only.
- Workspace mount is read-only; artifacts are not exported from the container.
- The Docker daemon is a powerful host-level trust boundary.
- For stronger isolation, use a disposable VM, gVisor, Kata Containers or a dedicated microVM
  execution service, with careful operational review.
- Add signed policy bundles, structured provenance, container image pinning by digest, and
  independent security review before production use.

## License

MIT. See [LICENSE](LICENSE).


## Tool-call gateway

Besides the sandbox, AEGIS ships a gateway that sits between an AI agent and its tools. The agent
(or a thin wrapper around it) POSTs each proposed tool call to `/v1/decide` and enforces the
returned `allow` / `ask` / `deny`.

```bash
aegis hash-key                     # make an agent key; put the sha256 in the policy
aegis check-policy policies/gateway.example.yaml
aegis serve --gateway-policy policies/gateway.example.yaml --gateway-audit audit.jsonl
```

```bash
curl -s localhost:8080/v1/decide -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"agent_id":"research-agent","tool":"read_file","args":{"path":"/workspace/notes.txt"}}'
```

- **Deny by default.** Unknown agents, unlisted tools and undeclared arguments are blocked.
- **Argument rules** per tool: path prefix (with `..` collapsed), regex allow/deny, URL host
  allowlist, length limits.
- **Risk scoring** flags destructive commands, pipe-to-shell, cloud metadata URLs, leaked keys and
  prompt-injection phrases; high scores are denied, medium ones need approval.
- **`analyze_python: true`** on an argument runs the sandbox's static analyzer over it.
- **Per-agent rate limits** (in-memory token bucket; one process only).
- **Fails closed:** an internal error or an unwritable audit log results in `deny`.
- **Tamper-evident audit:** hash-chained JSONL. `aegis verify-log audit.jsonl` detects edits,
  deletions and reordering. The sandbox audit log uses the same chaining.
- **Hot reload:** `POST /v1/admin/reload` with `AEGIS_ADMIN_TOKEN`; an invalid policy keeps the
  previous one.
- **Human approval:** calls that return `ask` get an `approval_id`; a human approves or denies via
  the admin API (single-use, expires in 5 minutes, audited).
- **Metrics:** Prometheus text at `/metrics` (decisions by effect and rule, latency histogram).

Limitations: in `/v1/decide` mode the agent runtime must honor the decision; use the MCP proxy
below to enforce it in the data path. Risk scoring is heuristic and can be evaded. Rate limits and approvals
are per process unless you pass `--redis-url` (see below).

## MCP proxy

Put Aegis between an agent and any stdio MCP server. Blocked calls never reach the server, tool
lists are filtered to what the agent may use, and secrets in tool output are redacted:

```bash
aegis mcp-proxy --gateway-policy policy.yaml --gateway-audit audit.jsonl \
  --agent-id research-agent -- npx -y @modelcontextprotocol/server-filesystem /workspace
```

For remote (streamable HTTP / SSE) servers use `aegis mcp-http-proxy --upstream <url>`.
See [docs/MCP.md](docs/MCP.md) for client configuration.

## See it work

```bash
python examples/rogue_agent_demo.py   # a prompt-injected agent tries 15 things; see what happens
python scripts/bench.py               # decision latency on your machine
```

On the development container, a decision took a median of 0.03 ms (p99 0.07 ms) without fsync and
0.18 ms (p99 0.7 ms) with a durable write per audit record. Your numbers will differ.

## Docs and deployment

- [Policy reference](docs/POLICY.md) and [threat model](docs/THREAT_MODEL.md)
- `deploy/docker-compose.yml` for local use; `deploy/helm/aegis` for Kubernetes (single replica)
- Set `runtime` to `runsc` in the sandbox policy JSON to run sandboxed code under gVisor.

## Scaling out

Pass `--redis-url redis://host:6379/0` (or set `AEGIS_REDIS_URL`) to `aegis serve` or
`aegis mcp-http-proxy` and replicas share one rate-limit budget and one approval queue. Audit logs
remain per replica (`--gateway-audit audit-{hostname}.jsonl`). Install the client with
`pip install "aegis-execution-sandbox[redis]"`.
