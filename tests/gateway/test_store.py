"""Rate-limiter and approval-queue contract, run against memory always and Redis when available.

Set AEGIS_TEST_REDIS_URL (CI does) to exercise the Redis backend.
"""

from __future__ import annotations

import os
import socket
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from aegis.gateway import Aegis, AuditLog, Effect, Policy, ToolCall, create_backends
from aegis.gateway.approvals import ApprovalStore
from aegis.gateway.ratelimit import TokenBucket

REDIS_URL = os.environ.get("AEGIS_TEST_REDIS_URL")

Factory = Callable[..., tuple[Any, Any]]


def shell(command: str = "ls") -> ToolCall:
    return ToolCall(agent_id="bot", tool="run_shell", args={"command": command})


@pytest.fixture(params=["memory", "redis"])
def kind(request: pytest.FixtureRequest) -> str:
    if request.param == "redis" and not REDIS_URL:
        pytest.skip("AEGIS_TEST_REDIS_URL not set")
    return str(request.param)


@pytest.fixture
def make(kind: str) -> Factory:
    """Build (limiter, approvals). Calling it again simulates another replica."""
    prefix = f"test-{uuid.uuid4().hex[:8]}"
    client = None
    if kind == "redis":
        pytest.importorskip("redis")
        from aegis.gateway.redis_store import connect

        client = connect(REDIS_URL or "")

    def build(ttl: float = 300.0, max_pending: int = 1000) -> tuple[Any, Any]:
        if kind == "memory":
            return TokenBucket(), ApprovalStore(ttl=ttl, max_pending=max_pending)
        from aegis.gateway.redis_store import RedisApprovalStore, RedisTokenBucket

        return (
            RedisTokenBucket(client, prefix),
            RedisApprovalStore(client, ttl=ttl, max_pending=max_pending, prefix=prefix),
        )

    return build


@pytest.fixture
def redis_only(kind: str) -> None:
    if kind != "redis":
        pytest.skip("needs a shared backend")


# -- rate limiter ---------------------------------------------------------
def test_limiter_allows_burst_then_denies(make: Factory) -> None:
    limiter, _ = make()
    assert [limiter.allow("a", 5) for _ in range(7)] == [True] * 5 + [False] * 2


def test_limiter_keys_are_independent(make: Factory) -> None:
    limiter, _ = make()
    assert all(limiter.allow("a", 3) for _ in range(3))
    assert not limiter.allow("a", 3)
    assert limiter.allow("b", 3)


def test_limiter_refills_over_time(make: Factory) -> None:
    limiter, _ = make()
    assert all(limiter.allow("a", 60) for _ in range(60))
    assert not limiter.allow("a", 60)
    time.sleep(1.3)  # 60/min refills 1 token per second
    assert limiter.allow("a", 60)


# -- approvals ------------------------------------------------------------
def test_create_get_and_list_pending(make: Factory) -> None:
    _, store = make()
    item = store.create(shell())
    assert item is not None and item.status == "pending"
    got = store.get(item.id)
    assert got is not None and got.call.tool == "run_shell" and got.call.agent_id == "bot"
    assert [a.id for a in store.pending()] == [item.id]


def test_call_arguments_survive_storage(make: Factory) -> None:
    _, store = make()
    args = {"empty_list": [], "empty_dict": {}, "nested": [1, {"k": None}], "text": "café"}
    item = store.create(ToolCall(agent_id="bot", tool="t", args=args))
    assert item is not None
    assert store.get(item.id).call.args == args  # type: ignore[union-attr]


def test_resolve_exactly_once(make: Factory) -> None:
    _, store = make()
    item = store.create(shell())
    assert item is not None
    done = store.resolve(item.id, True, "alice")
    assert done is not None and done.status == "approved" and done.resolved_by == "alice"
    assert store.resolve(item.id, False, "mallory") is None
    assert store.get(item.id).status == "approved"  # type: ignore[union-attr]
    assert store.pending() == []


def test_deny_resolution(make: Factory) -> None:
    _, store = make()
    item = store.create(shell())
    assert item is not None
    assert store.resolve(item.id, False, "bob").status == "denied"  # type: ignore[union-attr]


def test_approvals_expire(make: Factory) -> None:
    _, store = make(ttl=0.4)
    item = store.create(shell())
    assert item is not None
    time.sleep(0.7)
    assert store.get(item.id).status == "expired"  # type: ignore[union-attr]
    assert store.resolve(item.id, True, "late") is None
    assert store.pending() == []


def test_queue_limit(make: Factory) -> None:
    _, store = make(max_pending=1)
    first = store.create(shell())
    assert first is not None and store.create(shell()) is None
    store.resolve(first.id, True, "x")  # frees a slot
    assert store.create(shell()) is not None


def test_unknown_ids(make: Factory) -> None:
    _, store = make()
    assert store.get("nope") is None and store.resolve("nope", True, "x") is None


def test_concurrent_resolution_has_one_winner(make: Factory) -> None:
    _, store = make()
    item = store.create(shell())
    assert item is not None
    results: list[Any] = []

    def worker(n: int) -> None:
        results.append(store.resolve(item.id, n % 2 == 0, f"admin{n}"))

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(r is not None for r in results) == 1


# -- sharing between replicas --------------------------------------------
def test_replicas_share_rate_limit(make: Factory, redis_only: None) -> None:
    a, _ = make()
    b, _ = make()
    allowed = [a.allow("k", 5), a.allow("k", 5), a.allow("k", 5), b.allow("k", 5), b.allow("k", 5)]
    assert all(allowed)
    assert not a.allow("k", 5) and not b.allow("k", 5)


def test_replicas_share_approvals(make: Factory, redis_only: None) -> None:
    _, a = make()
    _, b = make()
    item = a.create(shell())
    assert item is not None
    assert [p.id for p in b.pending()] == [item.id]
    assert b.resolve(item.id, True, "alice") is not None
    assert a.get(item.id).status == "approved"  # type: ignore[union-attr]
    assert a.resolve(item.id, False, "bob") is None


def test_two_gateways_enforce_one_budget(
    make: Factory, redis_only: None, policy_path: Path, tmp_path: Path
) -> None:
    """The conftest policy allows 5 calls/minute; two replicas must share that budget."""

    def gateway(name: str) -> Aegis:
        limiter, approvals = make()
        # `make()` yields separate clients but the same key prefix, so they share state.
        return Aegis(
            Policy.load(policy_path),
            AuditLog(tmp_path / f"audit-{name}.jsonl", fsync=False),
            limiter=limiter,
            approvals=approvals,
        )

    a, b = gateway("a"), gateway("b")
    call = ToolCall(agent_id="bot", tool="note", args={"text": "x"})
    effects = [a.decide(call).effect for _ in range(4)] + [b.decide(call).effect for _ in range(4)]
    assert effects.count(Effect.ALLOW) == 5 and effects.count(Effect.DENY) == 3


# -- configuration --------------------------------------------------------
def test_default_backends_are_in_memory() -> None:
    limiter, approvals = create_backends(None)
    assert isinstance(limiter, TokenBucket) and isinstance(approvals, ApprovalStore)


def test_unreachable_redis_fails_loudly() -> None:
    pytest.importorskip("redis")
    with pytest.raises(Exception):  # noqa: B017 - redis raises its own ConnectionError
        create_backends("redis://127.0.0.1:1/0")


def test_audit_path_hostname_placeholder(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit-{hostname}.jsonl", fsync=False)
    assert socket.gethostname() in log.path.name and "{" not in log.path.name
