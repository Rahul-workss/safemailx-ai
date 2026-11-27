"""Shared Redis connection pooling and quota/outage circuit breaker.

Prevents creating a new TCP+TLS connection on every request and avoids
repeatedly blocking callers when Redis is unreachable or has exhausted
its command quota (e.g., Upstash free-tier 500K request limit).
"""
from __future__ import annotations

import threading
import time
from typing import Any

import redis


_DEFAULT_COOLDOWN_SECONDS = 60.0

_pools_lock = threading.Lock()
_connection_pools: dict[tuple[str, float, float], redis.ConnectionPool] = {}

_cooldown_lock = threading.Lock()
# url -> {"until": float, "reason": str, "require_write_probe": bool}
_cooldowns: dict[str, dict[str, Any]] = {}


def _get_pool(redis_url: str, connect_timeout: float, socket_timeout: float) -> redis.ConnectionPool:
    key = (redis_url, float(connect_timeout), float(socket_timeout))
    with _pools_lock:
        pool = _connection_pools.get(key)
        if pool is None:
            pool = redis.ConnectionPool.from_url(
                redis_url,
                socket_connect_timeout=connect_timeout,
                socket_timeout=socket_timeout,
                max_connections=20,
                health_check_interval=30,
                retry_on_timeout=False,
            )
            _connection_pools[key] = pool
        return pool


def is_redis_in_cooldown(redis_url: str) -> bool:
    if not redis_url:
        return True
    now = time.monotonic()
    with _cooldown_lock:
        entry = _cooldowns.get(redis_url)
        if not entry:
            return False
        return now < float(entry["until"])


def requires_write_probe(redis_url: str) -> bool:
    with _cooldown_lock:
        entry = _cooldowns.get(redis_url)
        return bool(entry and entry.get("require_write_probe"))


def trip_redis_cooldown(
    redis_url: str,
    reason: str = "",
    *,
    cooldown_seconds: float = _DEFAULT_COOLDOWN_SECONDS,
    require_write_probe: bool = False,
) -> None:
    if not redis_url:
        return
    now = time.monotonic()
    until = now + max(1.0, float(cooldown_seconds))
    should_log = False
    with _cooldown_lock:
        prev = _cooldowns.get(redis_url)
        if prev is None or now >= float(prev["until"]):
            should_log = True
        merged_write_probe = bool((prev and prev.get("require_write_probe")) or require_write_probe)
        _cooldowns[redis_url] = {
            "until": until,
            "reason": reason,
            "require_write_probe": merged_write_probe,
        }
    if should_log:
        print(f"[REDIS] Circuit breaker open for {int(cooldown_seconds)}s: {reason or 'unavailable'}")


def clear_redis_cooldown(redis_url: str) -> None:
    if not redis_url:
        return
    with _cooldown_lock:
        existed = _cooldowns.pop(redis_url, None)
    if existed is not None:
        print("[REDIS] Circuit breaker closed — Redis available again.")


def get_redis_client(
    redis_url: str,
    *,
    connect_timeout: float = 1.5,
    socket_timeout: float = 1.5,
    ignore_cooldown: bool = False,
) -> redis.Redis | None:
    if not redis_url or not redis_url.strip():
        return None
    if not ignore_cooldown and is_redis_in_cooldown(redis_url):
        return None
    try:
        pool = _get_pool(redis_url, connect_timeout, socket_timeout)
        return redis.Redis(connection_pool=pool)
    except Exception:
        return None


def probe_redis_writable(
    redis_url: str,
    *,
    connect_timeout: float = 2.0,
    socket_timeout: float = 2.0,
) -> bool:
    """Verify Redis accepts writes (not just PING) before exiting cooldown.

    Upstash returns PING -> True even when writes/blpop reject with
    'max requests limit exceeded'. A short-TTL SET confirms real usability.
    """
    client = get_redis_client(
        redis_url,
        connect_timeout=connect_timeout,
        socket_timeout=socket_timeout,
        ignore_cooldown=True,
    )
    if client is None:
        trip_redis_cooldown(redis_url, "could not create client", require_write_probe=True)
        return False
    try:
        client.set("safemailx:health:probe", "1", ex=15)
        clear_redis_cooldown(redis_url)
        return True
    except redis.RedisError as exc:
        trip_redis_cooldown(redis_url, str(exc), require_write_probe=True)
        return False
