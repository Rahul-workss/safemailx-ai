import json
import queue
import threading
from typing import Any

import redis

from server.settings import REDIS_URL


QUEUE_NAME = "safemailx:scan-jobs"

# ---------------------------------------------------------------------------
# In-process fallback queue — used automatically when Redis is unavailable.
# A single deque shared between ScanQueue.enqueue() and the worker's
# _fallback_blpop() so jobs are never lost within the same process lifetime.
# ---------------------------------------------------------------------------
_fallback_queue: queue.Queue = queue.Queue()
_fallback_lock = threading.Lock()
_redis_unavailable = False   # flips True after first Redis failure; reset on success


def _mark_redis_unavailable() -> None:
    global _redis_unavailable
    _redis_unavailable = True


def _mark_redis_available() -> None:
    global _redis_unavailable
    _redis_unavailable = False


def is_redis_unavailable() -> bool:
    return _redis_unavailable


class QueueUnavailable(RuntimeError):
    pass


class ScanQueue:
    def __init__(self, redis_url: str = REDIS_URL, queue_name: str = QUEUE_NAME) -> None:
        self.redis_url = redis_url
        self.queue_name = queue_name

    def _client(self):
        return redis.from_url(self.redis_url, socket_connect_timeout=2, socket_timeout=2)

    def enqueue(self, job: dict[str, Any]) -> int:
        # Try Redis first; fall back to in-process queue on any error.
        if not _redis_unavailable:
            try:
                payload = json.dumps(job)
                result = int(self._client().rpush(self.queue_name, payload))
                _mark_redis_available()
                return result
            except redis.RedisError as exc:
                print(f"[QUEUE] Redis enqueue failed ({exc}), switching to in-memory fallback.")
                _mark_redis_unavailable()

        # In-memory fallback path
        _fallback_queue.put(job)
        print(f"[QUEUE] Job queued in-memory (fallback). Queue size: ~{_fallback_queue.qsize()}")
        return _fallback_queue.qsize()

    def ping(self) -> bool:
        try:
            ok = bool(self._client().ping())
            if ok:
                _mark_redis_available()
            return ok
        except redis.RedisError:
            _mark_redis_unavailable()
            return False
