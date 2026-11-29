"""Redis-backed rate limiter and approval queue, so several gateway replicas share state.

Both use server-side Lua scripts, so each operation is atomic across replicas.
"""

from __future__ import annotations

import secrets
import time
from typing import Any

from aegis.gateway.approvals import APPROVED, DENIED, EXPIRED, PENDING, Approval
from aegis.gateway.models import ToolCall

# Token bucket using Redis' own clock, so replica clock skew does not matter.
_BUCKET = """
local cap = tonumber(ARGV[1])
local t = redis.call('TIME')
local now = tonumber(t[1]) + tonumber(t[2]) / 1000000
local data = redis.call('HMGET', KEYS[1], 'tokens', 'ts')
local tokens = tonumber(data[1])
local ts = tonumber(data[2])
if tokens == nil then tokens = cap; ts = now end
tokens = math.min(cap, tokens + (now - ts) * cap / 60)
local allowed = 0
if tokens >= 1 then tokens = tokens - 1; allowed = 1 end
redis.call('HSET', KEYS[1], 'tokens', tostring(tokens), 'ts', tostring(now))
redis.call('EXPIRE', KEYS[1], 120)
return allowed
"""

# Resolve exactly once: only a still-pending, unexpired approval can change state.
_RESOLVE = """
if redis.call('HGET', KEYS[1], 'status') ~= 'pending' then return 0 end
local created = tonumber(redis.call('HGET', KEYS[1], 'created'))
if created == nil or created + tonumber(ARGV[3]) < tonumber(ARGV[4]) then return 0 end
redis.call('HSET', KEYS[1], 'status', ARGV[1], 'resolved_by', ARGV[2])
redis.call('SREM', KEYS[2], ARGV[5])
return 1
"""

RETAIN_SECONDS = 3600  # keep resolved approvals so agents can still poll their outcome


def connect(url: str) -> Any:
    try:
        import redis
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise RuntimeError("redis support needs the 'redis' package: pip install redis") from exc
    client = redis.Redis.from_url(url, decode_responses=True, socket_timeout=2.0)
    client.ping()
    return client


class RedisTokenBucket:
    def __init__(self, client: Any, prefix: str = "aegis") -> None:
        self._client = client
        self._prefix = prefix
        self._script = client.register_script(_BUCKET)

    def allow(self, key: str, per_minute: int) -> bool:
        return int(self._script(keys=[f"{self._prefix}:rl:{key}"], args=[per_minute])) == 1


class RedisApprovalStore:
    def __init__(
        self,
        client: Any,
        ttl: float = 300.0,
        max_pending: int = 1000,
        prefix: str = "aegis",
    ) -> None:
        self._r = client
        self._ttl = ttl
        self._max_pending = max_pending
        self._prefix = prefix
        self._index = f"{prefix}:approvals:pending"
        self._resolve = client.register_script(_RESOLVE)

    def _key(self, approval_id: str) -> str:
        return f"{self._prefix}:approval:{approval_id}"

    def _load(self, approval_id: str, now: float) -> Approval | None:
        data = self._r.hgetall(self._key(approval_id))
        if not data:
            return None
        created = float(data["created"])
        status = data["status"]
        if status == PENDING and created + self._ttl < now:
            status = EXPIRED
        return Approval(
            id=approval_id,
            call=ToolCall.model_validate_json(data["call"]),
            created=created,
            status=status,
            resolved_by=data.get("resolved_by") or None,
        )

    def _sweep(self, now: float) -> list[Approval]:
        """Drop index entries that are no longer pending; return the ones that still are."""
        live = []
        for approval_id in self._r.smembers(self._index):
            item = self._load(approval_id, now)
            if item is None or item.status != PENDING:
                self._r.srem(self._index, approval_id)
            else:
                live.append(item)
        return live

    def create(self, call: ToolCall) -> Approval | None:
        now = time.time()
        if self._r.scard(self._index) >= self._max_pending:
            if len(self._sweep(now)) >= self._max_pending:
                return None
        approval_id = secrets.token_urlsafe(12)
        pipe = self._r.pipeline()
        pipe.hset(
            self._key(approval_id),
            mapping={
                "call": call.model_dump_json(),
                "status": PENDING,
                "created": repr(now),
                "resolved_by": "",
            },
        )
        pipe.expire(self._key(approval_id), int(self._ttl) + RETAIN_SECONDS)
        pipe.sadd(self._index, approval_id)
        pipe.execute()
        return Approval(id=approval_id, call=call, created=now)

    def get(self, approval_id: str) -> Approval | None:
        return self._load(approval_id, time.time())

    def pending(self) -> list[Approval]:
        return self._sweep(time.time())

    def resolve(self, approval_id: str, approve: bool, by: str) -> Approval | None:
        now = time.time()
        done = self._resolve(
            keys=[self._key(approval_id), self._index],
            args=[APPROVED if approve else DENIED, by, self._ttl, now, approval_id],
        )
        return self._load(approval_id, now) if int(done) == 1 else None
