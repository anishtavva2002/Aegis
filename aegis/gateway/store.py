"""Choose where rate limits and approvals live: in this process, or in Redis."""

from __future__ import annotations

from aegis.gateway.approvals import ApprovalBackend, ApprovalStore
from aegis.gateway.ratelimit import RateLimiter, TokenBucket


def create_backends(
    redis_url: str | None, approval_ttl: float = 300.0, prefix: str = "aegis"
) -> tuple[RateLimiter, ApprovalBackend]:
    """Return (rate_limiter, approvals). With no URL, both are in-memory and per process."""
    if not redis_url:
        return TokenBucket(), ApprovalStore(ttl=approval_ttl)
    from aegis.gateway.redis_store import RedisApprovalStore, RedisTokenBucket, connect

    client = connect(redis_url)
    return RedisTokenBucket(client, prefix), RedisApprovalStore(
        client, ttl=approval_ttl, prefix=prefix
    )
