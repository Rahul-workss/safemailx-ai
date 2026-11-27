import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import redis
from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from server import auth, queue, redis_pool, repository, security
import server.app as server_app


class Phase1ResilienceTests(unittest.TestCase):
    def tearDown(self):
        redis_pool.clear_redis_cooldown("redis://test-quota:6379/0")
        redis_pool.clear_redis_cooldown("redis://test-ok:6379/0")

    def test_quota_error_keeps_ping_offline_even_if_redis_ping_returns_true(self):
        """Upstash PING succeeds at 500k/500k while writes fail; ScanQueue must stay in cooldown until SET succeeds."""
        url = "redis://test-quota:6379/0"
        fake_client = MagicMock()
        fake_client.rpush.side_effect = redis.ResponseError(
            "max requests limit exceeded. Limit: 500000, Usage: 500000."
        )
        fake_client.ping.return_value = True

        q = queue.ScanQueue(redis_url=url)
        with patch.object(redis_pool, "get_redis_client", return_value=fake_client):
            size = q.enqueue({"type": "manual_text", "scan_id": "s1"})
            self.assertGreaterEqual(size, 1)
            self.assertTrue(redis_pool.is_redis_in_cooldown(url))
            self.assertTrue(redis_pool.requires_write_probe(url))
            # While cooldown is open, ping() must short-circuit False (not flip online via PING=True)
            self.assertFalse(q.ping())

        # Drain our item from fallback queue so it doesn't leak to other tests
        while not queue._fallback_queue.empty():
            queue._fallback_queue.get_nowait()

    def test_write_probe_closes_circuit_breaker_only_when_set_succeeds(self):
        url = "redis://test-ok:6379/0"
        fake_client = MagicMock()
        fake_client.set.side_effect = redis.ResponseError("max requests limit exceeded")
        with patch.object(redis_pool, "get_redis_client", return_value=fake_client):
            self.assertFalse(redis_pool.probe_redis_writable(url))
            self.assertTrue(redis_pool.is_redis_in_cooldown(url))

        fake_client.set.side_effect = None
        fake_client.set.return_value = True
        with patch.object(redis_pool, "get_redis_client", return_value=fake_client):
            self.assertTrue(redis_pool.probe_redis_writable(url))
            self.assertFalse(redis_pool.is_redis_in_cooldown(url))

    def test_consume_rate_limit_trips_cooldown_and_falls_back_to_memory(self):
        fake_client = MagicMock()
        fake_client.incr.side_effect = redis.ResponseError("max requests limit exceeded")
        with patch.object(security, "_redis_client", return_value=fake_client), \
             patch.object(security, "trip_redis_cooldown") as trip_mock:
            allowed, retry_after = security.consume_rate_limit("k1", "5/minute")
            self.assertTrue(allowed)
            self.assertGreaterEqual(retry_after, 1)
            trip_mock.assert_called_once()

    def test_rate_limit_middleware_runs_nonblocking_and_exempts_polling_gets(self):
        client = TestClient(server_app.app)
        with patch.object(security, "SAFEMAILX_PRODUCTION", True), \
             patch.object(security, "consume_rate_limit", return_value=(False, 30)) as rl_mock:
            # Exempt polling endpoints must never trigger rate limiter
            health_resp = client.get("/api/health")
            self.assertEqual(health_resp.status_code, 200)
            backup_resp = client.get("/api/backup/oauth/status")
            prefs_resp = client.get("/api/notifications/preferences")
            # Even if 401/200 depending on auth settings, middleware passed through without 429
            self.assertNotEqual(backup_resp.status_code, 429)
            self.assertNotEqual(prefs_resp.status_code, 429)
            rl_mock.assert_not_called()

            # Mutating PUT must still be rate limited when consume_rate_limit blocks
            put_resp = client.put(
                "/api/notifications/preferences",
                json={"critical_alerts": True, "weekly_summary": True},
            )
            self.assertEqual(put_resp.status_code, 429)
            rl_mock.assert_called_once()

    def test_postgres_init_runs_once_and_pool_reuses_and_discards_broken(self):
        pg_url = "postgresql://user:pass@localhost:5432/testdb_pool_unique"
        repository._initialized_pg_urls.discard(pg_url)
        conn1 = MagicMock()
        conn1.closed = False
        conn2 = MagicMock()
        conn2.closed = False

        with patch.object(repository, "DATABASE_URL", pg_url), \
             patch.object(repository.ScanRepository, "_connect", side_effect=[conn1, conn2]) as connect_mock:
            r1 = repository.ScanRepository()
            r2 = repository.ScanRepository()
            # _init_db ran once on r1, skipped on r2; ping reuses pooled conn1
            self.assertEqual(connect_mock.call_count, 1)
            self.assertTrue(r2.ping())
            self.assertEqual(connect_mock.call_count, 1)

            # Simulate OperationalError on pooled connection -> discarded cleanly
            class OperationalError(Exception):
                pass
            conn1.execute.side_effect = OperationalError("SSL connection closed unexpectedly")
            with self.assertRaises(OperationalError):
                with r2._db() as c:
                    c.execute("SELECT 1")
            conn1.close.assert_called()

    def test_list_scans_returns_summary_without_evidence_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_url = f"sqlite:///{Path(tmp) / 'summary.db'}"
            with patch.object(repository, "DATABASE_URL", db_url):
                repo = repository.ScanRepository()
                sid = repo.create_scan(
                    user_id="u1",
                    subject="Test subj",
                    sender="sender@example.com",
                    final_label="suspicious",
                    final_score=0.55,
                    llm_used=True,
                    degraded=False,
                    evidence={"heavy": "x" * 1000},
                    report_pdf=None,
                    report_json=None,
                )
                scans = repo.list_scans("u1")
                self.assertEqual(len(scans), 1)
                self.assertEqual(scans[0]["id"], sid)
                self.assertEqual(scans[0]["subject"], "Test subj")
                self.assertNotIn("evidence", scans[0])
                detail = repo.get_scan(sid, user_id="u1")
                self.assertEqual(detail["evidence"]["heavy"], "x" * 1000)

    def test_concurrent_health_probe_handles_failures_gracefully(self):
        with patch.object(server_app.scan_queue, "ping", side_effect=RuntimeError("boom")), \
             patch.object(server_app.repository, "ping", return_value=True):
            redis_status, db_status = server_app._probe_backend_statuses()
            self.assertEqual(redis_status, "offline")
            self.assertEqual(db_status, "online")


if __name__ == "__main__":
    unittest.main()
