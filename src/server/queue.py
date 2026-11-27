import json
import queue
from typing import Any

import redis

from server.redis_pool import (
    clear_redis_cooldown,
    get_redis_client,
    is_redis_in_cooldown,
    probe_redis_writable,
    requires_write_probe,
    trip_redis_cooldown,
)
from server.settings import REDIS_URL


QUEUE_NAME = "safemailx:scan-jobs"

# ---------------------------------------------------------------------------
# In-process fallback queue — used automatically when Redis is unavailable.
# Shared between ScanQueue.enqueue() and the worker so jobs are never lost
# within the same process lifetime.
# ---------------------------------------------------------------------------
_fallback_queue: queue.Queue = queue.Queue()
_redis_unavailable = False


def _mark_redis_unavailable() -> None:
    global _redis_unavailable
    _redis_unavailable = True


def _mark_redis_available() -> None:
    global _redis_unavailable
    _redis_unavailable = False


def is_redis_unavailable() -> bool:
    return _redis_unavailable or is_redis_in_cooldown(REDIS_URL)


class QueueUnavailable(RuntimeError):
    pass


class ScanQueue:
    def __init__(self, redis_url: str = REDIS_URL, queue_name: str = QUEUE_NAME) -> None:
        self.redis_url = redis_url
        self.queue_name = queue_name

    def _client(self):
        return get_redis_client(
            self.redis_url,
            connect_timeout=2.0,
            socket_timeout=2.0,
            ignore_cooldown=False,
        )

    def enqueue(self, job: dict[str, Any]) -> int:
        # Try Redis first when healthy; otherwise route directly to in-memory fallback.
        if not is_redis_in_cooldown(self.redis_url):
            client = self._client()
            if client is not None:
                try:
                    payload = json.dumps(job)
                    result = int(client.rpush(self.queue_name, payload))
                    _mark_redis_available()
                    clear_redis_cooldown(self.redis_url)
                    return result
                except redis.RedisError as exc:
                    trip_redis_cooldown(
                        self.redis_url,
                        str(exc),
                        require_write_probe=True,
                    )
                    _mark_redis_unavailable()

        _fallback_queue.put(job)
        print(f"[QUEUE] Job queued in-memory (fallback). Queue size: ~{_fallback_queue.qsize()}")
        return _fallback_queue.qsize()

    def ping(self) -> bool:
        if is_redis_in_cooldown(self.redis_url):
            return False
        if requires_write_probe(self.redis_url):
            ok = probe_redis_writable(self.redis_url, connect_timeout=2.0, socket_timeout=2.0)
            if ok:
                _mark_redis_available()
            else:
                _mark_redis_unavailable()
            return ok
        client = get_redis_client(self.redis_url, connect_timeout=2.0, socket_timeout=2.0)
        if client is None:
            return False
        try:
            ok = bool(client.ping())
            if ok:
                _mark_redis_available()
                clear_redis_cooldown(self.redis_url)
            return ok
        except redis.RedisError as exc:
            trip_redis_cooldown(self.redis_url, str(exc), require_write_probe=True)
            _mark_redis_unavailable()
            return False
