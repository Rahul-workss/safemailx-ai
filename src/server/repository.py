import json
import queue
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from server.settings import DATABASE_URL
from utils.config import PROJECT_ROOT


_PG_POOL_MAX_SIZE = 10
_PG_IDLE_CHECK_SECONDS = 60.0
_pg_pools_lock = threading.Lock()
_pg_pools: dict[str, queue.LifoQueue[tuple[Any, float]]] = {}
_init_lock = threading.Lock()
_initialized_pg_urls: set[str] = set()


def _pg_pool(database_url: str) -> queue.LifoQueue[tuple[Any, float]]:
    with _pg_pools_lock:
        pool = _pg_pools.get(database_url)
        if pool is None:
            pool = queue.LifoQueue(maxsize=_PG_POOL_MAX_SIZE)
            _pg_pools[database_url] = pool
        return pool


def _close_quietly(conn: Any) -> None:
    try:
        conn.close()
    except Exception:
        pass


def _sqlite_path() -> Path:
    if DATABASE_URL.startswith("sqlite:///"):
        path = Path(DATABASE_URL.replace("sqlite:///", "", 1))
        return path if path.is_absolute() else PROJECT_ROOT / path
    # The production plan uses PostgreSQL; this sqlite adapter keeps local
    # development and tests lightweight until the Postgres adapter is added.
    return PROJECT_ROOT / "trustmail_app.db"


class ScanRepository:
    def __init__(self) -> None:
        self.database_url = DATABASE_URL
        self.is_postgres = self.database_url.startswith(("postgres://", "postgresql://"))
        self.db_path = _sqlite_path()
        if not self.is_postgres:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._init_db()
            return
        # Run Postgres schema/migration DDL once per database URL per process so
        # background threads and helper callers never re-acquire table locks.
        with _init_lock:
            if self.database_url not in _initialized_pg_urls:
                self._init_db()
                _initialized_pg_urls.add(self.database_url)

    def _connect(self):
        if self.is_postgres:
            try:
                import psycopg
                from psycopg.rows import dict_row
            except ImportError as exc:
                raise RuntimeError("psycopg is required for PostgreSQL DATABASE_URL") from exc
            return psycopg.connect(self.database_url, row_factory=dict_row, connect_timeout=5)
        return sqlite3.connect(self.db_path)

    def _checkout_pg(self):
        pool = _pg_pool(self.database_url)
        now = time.monotonic()
        while True:
            try:
                conn, last_used = pool.get_nowait()
            except queue.Empty:
                return self._connect()
            if getattr(conn, "closed", False):
                _close_quietly(conn)
                continue
            if now - last_used > _PG_IDLE_CHECK_SECONDS:
                try:
                    conn.execute("SELECT 1")
                    conn.rollback()
                except Exception:
                    _close_quietly(conn)
                    continue
            return conn

    def _checkin_pg(self, conn: Any, *, broken: bool) -> None:
        if broken or getattr(conn, "closed", False):
            _close_quietly(conn)
            return
        try:
            _pg_pool(self.database_url).put_nowait((conn, time.monotonic()))
        except queue.Full:
            _close_quietly(conn)

    @contextmanager
    def _db(self):
        if not self.is_postgres:
            conn = self._connect()
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
            return

        conn = self._checkout_pg()
        broken = False
        try:
            yield conn
            conn.commit()
        except Exception as exc:
            try:
                conn.rollback()
            except Exception:
                broken = True
            if exc.__class__.__name__ in {"OperationalError", "InterfaceError"} or getattr(conn, "closed", False):
                broken = True
            raise
        finally:
            self._checkin_pg(conn, broken=broken)

    def _init_db(self) -> None:
        try:
            with self._db() as conn:
                if self.is_postgres:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS scans (
                            id TEXT PRIMARY KEY,
                            user_id TEXT NOT NULL DEFAULT 'local',
                            subject TEXT NOT NULL,
                            sender TEXT NOT NULL,
                            final_label TEXT NOT NULL,
                            final_score DOUBLE PRECISION NOT NULL,
                            llm_used BOOLEAN NOT NULL,
                            degraded BOOLEAN NOT NULL,
                            evidence_json TEXT NOT NULL,
                            report_pdf TEXT,
                            report_json TEXT,
                            created_at TIMESTAMPTZ NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS push_tokens (
                            token TEXT PRIMARY KEY,
                            user_id TEXT NOT NULL DEFAULT 'local',
                            platform TEXT NOT NULL,
                            created_at TIMESTAMPTZ NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS gmail_tokens (
                            user_id TEXT PRIMARY KEY,
                            token_blob TEXT NOT NULL,
                            updated_at TIMESTAMPTZ NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS password_reset_tokens (
                            token TEXT PRIMARY KEY,
                            user_id TEXT NOT NULL,
                            expires_at TIMESTAMPTZ NOT NULL,
                            created_at TIMESTAMPTZ NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS oauth_exchange_codes (
                            code_hash TEXT PRIMARY KEY,
                            email TEXT NOT NULL,
                            user_id TEXT NOT NULL,
                            name TEXT NOT NULL,
                            expires_at TIMESTAMPTZ NOT NULL,
                            created_at TIMESTAMPTZ NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS outlook_tokens (
                            user_id           TEXT PRIMARY KEY,
                            token_blob        TEXT NOT NULL,
                            account_email     TEXT,
                            status            TEXT NOT NULL DEFAULT 'active',
                            categories_ready  INTEGER NOT NULL DEFAULT 0,
                            updated_at        TIMESTAMPTZ NOT NULL
                        )
                        """
                    )
                else:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS scans (
                            id TEXT PRIMARY KEY,
                            user_id TEXT NOT NULL DEFAULT 'local',
                            subject TEXT NOT NULL,
                            sender TEXT NOT NULL,
                            final_label TEXT NOT NULL,
                            final_score REAL NOT NULL,
                            llm_used INTEGER NOT NULL,
                            degraded INTEGER NOT NULL,
                            evidence_json TEXT NOT NULL,
                            report_pdf TEXT,
                            report_json TEXT,
                            created_at TEXT NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS push_tokens (
                            token TEXT PRIMARY KEY,
                            user_id TEXT NOT NULL DEFAULT 'local',
                            platform TEXT NOT NULL,
                            created_at TEXT NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS gmail_tokens (
                            user_id TEXT PRIMARY KEY,
                            token_blob TEXT NOT NULL,
                            updated_at TEXT NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS password_reset_tokens (
                            token TEXT PRIMARY KEY,
                            user_id TEXT NOT NULL,
                            expires_at TEXT NOT NULL,
                            created_at TEXT NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS oauth_exchange_codes (
                            code_hash TEXT PRIMARY KEY,
                            email TEXT NOT NULL,
                            user_id TEXT NOT NULL,
                            name TEXT NOT NULL,
                            expires_at TEXT NOT NULL,
                            created_at TEXT NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS outlook_tokens (
                            user_id           TEXT PRIMARY KEY,
                            token_blob        TEXT NOT NULL,
                            account_email     TEXT,
                            status            TEXT NOT NULL DEFAULT 'active',
                            categories_ready  INTEGER NOT NULL DEFAULT 0,
                            updated_at        TEXT NOT NULL
                        )
                        """
                    )
                conn.execute("UPDATE scans SET final_label = 'queued' WHERE final_label = 'pending'")
                self._ensure_column(conn, "scans", "user_id", "TEXT NOT NULL DEFAULT 'local'")
                self._ensure_column(conn, "push_tokens", "user_id", "TEXT NOT NULL DEFAULT 'local'")
                for table, column, definition in (
                    ("gmail_tokens", "auto_protect", "INTEGER NOT NULL DEFAULT 0"),
                    ("gmail_tokens", "history_id", "TEXT"),
                    ("outlook_tokens", "auto_protect", "INTEGER NOT NULL DEFAULT 0"),
                    ("outlook_tokens", "delta_link", "TEXT"),
                ):
                    self._ensure_column(conn, table, column, definition)
                # Repair: if any flag column was previously created as BOOLEAN
                # (from an older migration), cast it to INTEGER so that plain
                # integer writes (0/1) are accepted by PostgreSQL.
                for _fix_table, _fix_col in (
                    ("outlook_tokens", "categories_ready"),
                    ("outlook_tokens", "auto_protect"),
                    ("gmail_tokens", "auto_protect"),
                ):
                    self._ensure_int_column(conn, _fix_table, _fix_col)
                conn.execute("CREATE TABLE IF NOT EXISTS automatic_scan_claims (provider TEXT NOT NULL, user_id TEXT NOT NULL, message_id TEXT NOT NULL, scan_id TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(provider, user_id, message_id))")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS users (
                        id TEXT PRIMARY KEY,
                        email TEXT NOT NULL UNIQUE,
                        password_hash TEXT NOT NULL,
                        salt TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scan_fingerprints (
                        scan_id        TEXT NOT NULL,
                        user_id        TEXT NOT NULL DEFAULT 'local',
                        fingerprint    TEXT NOT NULL,
                        sender_domain  TEXT NOT NULL DEFAULT '',
                        intent         TEXT NOT NULL DEFAULT 'unknown',
                        created_at     TEXT NOT NULL,
                        PRIMARY KEY (scan_id)
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_sf_user_fp "
                    "ON scan_fingerprints (user_id, fingerprint, created_at)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_scans_user_created "
                    "ON scans (user_id, created_at DESC)"
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS rescan_events (
                        scan_id       TEXT NOT NULL PRIMARY KEY,
                        old_verdict   TEXT NOT NULL DEFAULT '',
                        new_verdict   TEXT NOT NULL DEFAULT '',
                        rescanned_at  TEXT NOT NULL
                    )
                    """
                )
        except Exception as e:
            print(f"[DB INIT] Concurrent initialization warning ignored: {e}")

    def _ensure_column(self, conn, table: str, column: str, definition: str) -> None:
        try:
            if self.is_postgres:
                conn.execute("SAVEPOINT ensure_col")
                try:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} {definition}")
                    conn.execute("RELEASE SAVEPOINT ensure_col")
                except Exception:
                    conn.execute("ROLLBACK TO SAVEPOINT ensure_col")
                return

            existing = conn.execute(f"PRAGMA table_info({table})").fetchall()
            if any(row[1] == column for row in existing):
                return
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
        except Exception:
            pass

    def _ensure_int_column(self, conn, table: str, column: str) -> None:
        """On PostgreSQL, guarantee that a column intended to store 0/1 flags
        is typed as INTEGER, not BOOLEAN.  Rows with an existing BOOLEAN value
        are cast safely.  On SQLite this is a no-op (all numeric types are
        stored as INTEGER anyway)."""
        if not self.is_postgres:
            return
        try:
            conn.execute("SAVEPOINT fix_col_type")
            try:
                # Use CASE WHEN col = TRUE to handle both BOOLEAN and INTEGER columns.
                # If the column is already INTEGER this ALTER succeeds as a no-op cast.
                conn.execute(
                    f"""
                    ALTER TABLE {table}
                    ALTER COLUMN {column} TYPE INTEGER
                    USING CASE WHEN {column} = TRUE THEN 1
                               WHEN {column} IS NULL THEN 0
                               ELSE ({column}::INTEGER) END
                    """
                )
                conn.execute("RELEASE SAVEPOINT fix_col_type")
            except Exception:
                # Column is already INTEGER or table/column does not exist —
                # either way safe to ignore.
                conn.execute("ROLLBACK TO SAVEPOINT fix_col_type")
        except Exception:
            pass

    def create_queued_scan(
        self,
        *,
        subject: str,
        sender: str,
        evidence: dict[str, Any] | None = None,
        user_id: str = "local",
    ) -> str:
        return self.create_scan(
            user_id=user_id,
            subject=subject,
            sender=sender,
            final_label="queued",
            final_score=0.0,
            llm_used=False,
            degraded=False,
            evidence=evidence or {"status": "queued"},
            report_pdf=None,
            report_json=None,
        )

    def create_scan(
        self,
        *,
        subject: str,
        sender: str,
        final_label: str,
        final_score: float,
        llm_used: bool,
        degraded: bool,
        evidence: dict[str, Any],
        report_pdf: str | None,
        report_json: str | None,
        user_id: str = "local",
    ) -> str:
        scan_id = str(uuid.uuid4())
        created_at = datetime.now(timezone.utc).isoformat()
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            conn.execute(
                f"""
                INSERT INTO scans (
                    id, user_id, subject, sender, final_label, final_score, llm_used,
                    degraded, evidence_json, report_pdf, report_json, created_at
                ) VALUES ({placeholder}, {placeholder}, {placeholder}, {placeholder}, {placeholder}, {placeholder}, {placeholder}, {placeholder}, {placeholder}, {placeholder}, {placeholder}, {placeholder})
                """,
                (
                    scan_id,
                    user_id,
                    subject,
                    sender,
                    final_label,
                    float(final_score),
                    llm_used if self.is_postgres else 1 if llm_used else 0,
                    degraded if self.is_postgres else 1 if degraded else 0,
                    json.dumps(evidence),
                    report_pdf,
                    report_json,
                    created_at,
                ),
            )
        return scan_id

    def complete_scan(
        self,
        scan_id: str,
        *,
        subject: str,
        sender: str,
        final_label: str,
        final_score: float,
        llm_used: bool,
        degraded: bool,
        evidence: dict[str, Any],
        report_pdf: str | None,
        report_json: str | None,
    ) -> None:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            conn.execute(
                f"""
                UPDATE scans
                SET subject = {placeholder}, sender = {placeholder}, final_label = {placeholder}, final_score = {placeholder},
                    llm_used = {placeholder}, degraded = {placeholder}, evidence_json = {placeholder},
                    report_pdf = {placeholder}, report_json = {placeholder}
                WHERE id = {placeholder}
                """,
                (
                    subject,
                    sender,
                    final_label,
                    float(final_score),
                    llm_used if self.is_postgres else 1 if llm_used else 0,
                    degraded if self.is_postgres else 1 if degraded else 0,
                    json.dumps(evidence),
                    report_pdf,
                    report_json,
                    scan_id,
                ),
            )

    def fail_scan(self, scan_id: str, error: str) -> None:
        scan = self.get_scan(scan_id)
        if scan is None:
            return
        evidence = scan.get("evidence") or {}
        evidence["status"] = "failed"
        evidence["error"] = error
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            conn.execute(
                f"""
                UPDATE scans
                SET final_label = {placeholder}, degraded = {placeholder}, evidence_json = {placeholder}
                WHERE id = {placeholder}
                """,
                ("failed", True if self.is_postgres else 1, json.dumps(evidence), scan_id),
            )

    # Feature 6: Rescan support methods

    def update_scan_verdict(self, scan_id: str, new_verdict: str) -> None:
        """Update the final_label of an existing scan (used by rescan job)."""
        placeholder = "%s" if self.is_postgres else "?"
        try:
            with self._db() as conn:
                conn.execute(
                    f"UPDATE scans SET final_label = {placeholder} WHERE id = {placeholder}",
                    (new_verdict, scan_id),
                )
        except Exception as exc:
            import logging
            logging.getLogger("REPOSITORY").warning(
                "update_scan_verdict failed for %s: %s", scan_id, exc
            )

    def update_report_paths(self, scan_id: str, report_pdf: str | None = None, report_json: str | None = None) -> None:
        """Update report_pdf and/or report_json file paths for a scan."""
        placeholder = "%s" if self.is_postgres else "?"
        updates = []
        params = []
        if report_pdf is not None:
            updates.append(f"report_pdf = {placeholder}")
            params.append(report_pdf)
        if report_json is not None:
            updates.append(f"report_json = {placeholder}")
            params.append(report_json)
        if not updates:
            return
        params.append(scan_id)
        try:
            with self._db() as conn:
                conn.execute(
                    f"UPDATE scans SET {', '.join(updates)} WHERE id = {placeholder}",
                    tuple(params),
                )
        except Exception as exc:
            import logging
            logging.getLogger("REPOSITORY").warning(
                "update_report_paths failed for %s: %s", scan_id, exc
            )

    def update_evidence(self, scan_id: str, evidence: dict) -> None:
        """Overwrite evidence_json for an existing scan."""
        placeholder = "%s" if self.is_postgres else "?"
        try:
            with self._db() as conn:
                conn.execute(
                    f"UPDATE scans SET evidence_json = {placeholder} WHERE id = {placeholder}",
                    (json.dumps(evidence), scan_id),
                )
        except Exception as exc:
            import logging
            logging.getLogger("REPOSITORY").warning(
                "update_evidence failed for %s: %s", scan_id, exc
            )

    def list_scans(self, user_id: str = "local") -> list[dict[str, Any]]:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            if not self.is_postgres:
                conn.row_factory = sqlite3.Row
            rows = conn.execute(
                f"""
                SELECT id, user_id, subject, sender, final_label, final_score,
                       llm_used, degraded, report_pdf, report_json, created_at
                FROM scans
                WHERE user_id = {placeholder}
                ORDER BY created_at DESC
                """,
                (user_id,),
            ).fetchall()
        return [self._row_to_summary(row) for row in rows]

    def get_scan(self, scan_id: str, user_id: str | None = None) -> dict[str, Any] | None:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            if not self.is_postgres:
                conn.row_factory = sqlite3.Row
            if user_id is None:
                row = conn.execute(f"SELECT * FROM scans WHERE id = {placeholder}", (scan_id,)).fetchone()
            else:
                row = conn.execute(
                    f"SELECT * FROM scans WHERE id = {placeholder} AND user_id = {placeholder}",
                    (scan_id, user_id),
                ).fetchone()
        if row is None:
            return None
        data = self._row_to_summary(row)
        data["evidence"] = json.loads(row["evidence_json"])
        data["report_pdf"] = row["report_pdf"]
        data["report_json"] = row["report_json"]
        return data

    def dashboard_counts(self, user_id: str = "local") -> dict[str, Any]:
        scans = self.list_scans(user_id=user_id)
        return {
            "total_scans": len(scans),
            "safe_count": sum(1 for s in scans if s["final_label"] == "legitimate"),
            "suspicious_count": sum(1 for s in scans if s["final_label"] == "suspicious"),
            "phishing_count": sum(1 for s in scans if s["final_label"] == "phishing"),
            "latest_scan": scans[0] if scans else None,
        }

    def ping(self) -> bool:
        try:
            with self._db() as conn:
                conn.execute("SELECT 1")
            return True
        except Exception:
            return False

    def upsert_push_token(self, token: str, platform: str, user_id: str = "local") -> None:
        created_at = datetime.now(timezone.utc).isoformat()
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            if self.is_postgres:
                conn.execute(
                    """
                    INSERT INTO push_tokens (token, user_id, platform, created_at)
                    VALUES (%s, %s, %s, %s)
                    ON CONFLICT (token) DO UPDATE
                    SET user_id = EXCLUDED.user_id, platform = EXCLUDED.platform
                    """,
                    (token, user_id, platform, created_at),
                )
            else:
                conn.execute(
                    f"""
                    INSERT INTO push_tokens (token, user_id, platform, created_at)
                    VALUES ({placeholder}, {placeholder}, {placeholder}, {placeholder})
                    ON CONFLICT(token) DO UPDATE SET user_id = excluded.user_id, platform = excluded.platform
                    """,
                    (token, user_id, platform, created_at),
                )

    def list_push_tokens(self, user_id: str = "local") -> list[str]:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            rows = conn.execute(
                f"SELECT token FROM push_tokens WHERE user_id = {placeholder} ORDER BY created_at DESC",
                (user_id,),
            ).fetchall()
        return [row["token"] if isinstance(row, dict) else row[0] for row in rows]

    def create_user(self, *, email: str, password_hash: str, salt: str) -> str:
        user_id = str(uuid.uuid4())
        created_at = datetime.now(timezone.utc).isoformat()
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            conn.execute(
                f"""
                INSERT INTO users (id, email, password_hash, salt, created_at)
                VALUES ({placeholder}, {placeholder}, {placeholder}, {placeholder}, {placeholder})
                """,
                (user_id, email.lower(), password_hash, salt, created_at),
            )
        return user_id

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            if not self.is_postgres:
                conn.row_factory = sqlite3.Row
            row = conn.execute(
                f"SELECT * FROM users WHERE email = {placeholder}",
                (email.lower(),),
            ).fetchone()
        return dict(row) if row else None

    def get_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            if not self.is_postgres:
                conn.row_factory = sqlite3.Row
            row = conn.execute(f"SELECT * FROM users WHERE id = {placeholder}", (user_id,)).fetchone()
        return dict(row) if row else None

    def store_gmail_token(self, user_id: str, token_blob: str) -> None:
        updated_at = datetime.now(timezone.utc).isoformat()
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            if self.is_postgres:
                conn.execute(
                    """
                    INSERT INTO gmail_tokens (user_id, token_blob, updated_at)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (user_id) DO UPDATE
                    SET token_blob = EXCLUDED.token_blob, updated_at = EXCLUDED.updated_at
                    """,
                    (user_id, token_blob, updated_at),
                )
            else:
                conn.execute(
                    f"""
                    INSERT INTO gmail_tokens (user_id, token_blob, updated_at)
                    VALUES ({placeholder}, {placeholder}, {placeholder})
                    ON CONFLICT(user_id) DO UPDATE
                    SET token_blob = excluded.token_blob, updated_at = excluded.updated_at
                    """,
                    (user_id, token_blob, updated_at),
                )

    def get_gmail_token(self, user_id: str) -> str | None:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            if not self.is_postgres:
                conn.row_factory = sqlite3.Row
            row = conn.execute(
                f"SELECT token_blob FROM gmail_tokens WHERE user_id = {placeholder}",
                (user_id,),
            ).fetchone()
        if not row:
            return None
        return row["token_blob"] if isinstance(row, dict) else row["token_blob"]

    def delete_gmail_token(self, user_id: str) -> None:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            conn.execute(
                f"DELETE FROM gmail_tokens WHERE user_id = {placeholder}",
                (user_id,),
            )

    def list_gmail_user_ids(self) -> list[str]:
        with self._db() as conn:
            rows = conn.execute("SELECT user_id FROM gmail_tokens ORDER BY updated_at DESC").fetchall()
        return [row["user_id"] if isinstance(row, dict) else row[0] for row in rows]

    def get_gmail_protection(self, user_id: str) -> dict:
        with self._db() as conn:
            if not self.is_postgres: conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT auto_protect, history_id FROM gmail_tokens WHERE user_id = ?" if not self.is_postgres else "SELECT auto_protect, history_id FROM gmail_tokens WHERE user_id = %s", (user_id,)).fetchone()
        return dict(row) if row else {"auto_protect": False, "history_id": None}

    def set_gmail_protection(self, user_id: str, enabled: bool, history_id: str | None = None) -> None:
        with self._db() as conn:
            sql = "UPDATE gmail_tokens SET auto_protect = ?, history_id = COALESCE(?, history_id) WHERE user_id = ?" if not self.is_postgres else "UPDATE gmail_tokens SET auto_protect = %s, history_id = COALESCE(%s, history_id) WHERE user_id = %s"
            # The schema deliberately stores provider preferences as INTEGER
            # on both SQLite and PostgreSQL; psycopg does not coerce bool to int.
            conn.execute(sql, (int(bool(enabled)), history_id, user_id))

    def list_gmail_protection_users(self) -> list[str]:
        with self._db() as conn:
            rows = conn.execute("SELECT user_id FROM gmail_tokens WHERE auto_protect = 1").fetchall()
        return [row["user_id"] if isinstance(row, dict) else row[0] for row in rows]

    def claim_automatic_scan(self, provider: str, user_id: str, message_id: str) -> str | None:
        # Avoid generating a user-visible scan row for an already-claimed
        # message. The unique constraint below remains the race-safe guard.
        if self.get_automatic_scan_claim(provider, user_id, message_id):
            return None
        scan_id = self.create_queued_scan(subject=f"Automatic {provider} scan", sender="automatic_protection", user_id=user_id, evidence={"status":"queued", "source":"automatic_protection", "provider":provider})
        try:
            with self._db() as conn:
                ph = "%s" if self.is_postgres else "?"
                conn.execute(f"INSERT INTO automatic_scan_claims(provider,user_id,message_id,scan_id,created_at) VALUES ({ph},{ph},{ph},{ph},{ph})", (provider,user_id,message_id,scan_id,datetime.now(timezone.utc).isoformat()))
            return scan_id
        except Exception:
            # A concurrent poll may win the unique claim after our initial
            # check. Remove our orphan queued row instead of displaying a
            # fabricated zero-score FAILED result.
            try:
                with self._db() as conn:
                    ph = "%s" if self.is_postgres else "?"
                    conn.execute(f"DELETE FROM scans WHERE id={ph} AND user_id={ph}", (scan_id, user_id))
            except Exception:
                pass
            return None

    def get_automatic_scan_claim(self, provider: str, user_id: str, message_id: str) -> bool:
        ph = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            row=conn.execute(f"SELECT 1 FROM automatic_scan_claims WHERE provider={ph} AND user_id={ph} AND message_id={ph}",(provider,user_id,message_id)).fetchone()
        return bool(row)

    def release_automatic_scan_claim(self, provider: str, user_id: str, message_id: str) -> None:
        ph = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            row = conn.execute(f"SELECT scan_id FROM automatic_scan_claims WHERE provider={ph} AND user_id={ph} AND message_id={ph}", (provider,user_id,message_id)).fetchone()
            if row:
                scan_id = row[0] if not isinstance(row, dict) else row["scan_id"]
                conn.execute(f"DELETE FROM automatic_scan_claims WHERE provider={ph} AND user_id={ph} AND message_id={ph}", (provider,user_id,message_id))
                conn.execute(f"UPDATE scans SET final_label='failed' WHERE id={ph}", (scan_id,))

    # ── Outlook / Office 365 token methods ───────────────────────────────────

    def store_outlook_token(
        self,
        user_id: str,
        token_blob: str,
        account_email: str | None = None,
    ) -> None:
        updated_at = datetime.now(timezone.utc).isoformat()
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            if self.is_postgres:
                conn.execute(
                    """
                    INSERT INTO outlook_tokens
                        (user_id, token_blob, account_email, status, categories_ready, updated_at)
                    VALUES (%s, %s, %s, 'active', 0, %s)
                    ON CONFLICT (user_id) DO UPDATE
                    SET token_blob = EXCLUDED.token_blob,
                        account_email = COALESCE(EXCLUDED.account_email, outlook_tokens.account_email),
                        status = 'active',
                        updated_at = EXCLUDED.updated_at
                    """,
                    (user_id, token_blob, account_email, updated_at),
                )
            else:
                conn.execute(
                    f"""
                    INSERT INTO outlook_tokens
                        (user_id, token_blob, account_email, status, categories_ready, updated_at)
                    VALUES ({placeholder}, {placeholder}, {placeholder}, 'active', 0, {placeholder})
                    ON CONFLICT(user_id) DO UPDATE
                    SET token_blob = excluded.token_blob,
                        account_email = COALESCE(excluded.account_email, outlook_tokens.account_email),
                        status = 'active',
                        updated_at = excluded.updated_at
                    """,
                    (user_id, token_blob, account_email, updated_at),
                )

    def update_outlook_token_blob(self, user_id: str, token_blob: str) -> None:
        updated_at = datetime.now(timezone.utc).isoformat()
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            conn.execute(
                f"UPDATE outlook_tokens SET token_blob = {placeholder}, updated_at = {placeholder} WHERE user_id = {placeholder}",
                (token_blob, updated_at, user_id),
            )

    def get_outlook_connection(self, user_id: str) -> dict | None:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            if not self.is_postgres:
                conn.row_factory = sqlite3.Row
            row = conn.execute(
                f"SELECT * FROM outlook_tokens WHERE user_id = {placeholder}",
                (user_id,),
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        # Normalize categories_ready to bool
        d["categories_ready"] = bool(d.get("categories_ready"))
        return d

    def set_outlook_status(self, user_id: str, status: str) -> None:
        updated_at = datetime.now(timezone.utc).isoformat()
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            conn.execute(
                f"UPDATE outlook_tokens SET status = {placeholder}, updated_at = {placeholder} WHERE user_id = {placeholder}",
                (status, updated_at, user_id),
            )

    def set_outlook_categories_ready(self, user_id: str, ready: bool) -> None:
        updated_at = datetime.now(timezone.utc).isoformat()
        # categories_ready is stored as INTEGER (0/1) in both PostgreSQL and SQLite.
        # We always write the integer form so the value is accepted regardless of
        # whether the column was previously typed as BOOLEAN or INTEGER on Postgres.
        value = 1 if ready else 0
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            conn.execute(
                f"UPDATE outlook_tokens SET categories_ready = {placeholder}, updated_at = {placeholder} WHERE user_id = {placeholder}",
                (value, updated_at, user_id),
            )

    def delete_outlook_token(self, user_id: str) -> None:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            conn.execute(
                f"DELETE FROM outlook_tokens WHERE user_id = {placeholder}",
                (user_id,),
            )

    def list_outlook_user_ids(self, active_only: bool = True) -> list[str]:
        with self._db() as conn:
            if active_only:
                rows = conn.execute(
                    "SELECT user_id FROM outlook_tokens WHERE status = 'active' ORDER BY updated_at DESC"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT user_id FROM outlook_tokens ORDER BY updated_at DESC"
                ).fetchall()
        return [row["user_id"] if isinstance(row, dict) else row[0] for row in rows]

    def set_outlook_protection(self, user_id: str, enabled: bool, delta_link: str | None = None) -> None:
        ph = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            conn.execute(f"UPDATE outlook_tokens SET auto_protect={ph}, delta_link=COALESCE({ph}, delta_link) WHERE user_id={ph}", (int(bool(enabled)), delta_link, user_id))

    def list_outlook_protection_users(self) -> list[str]:
        with self._db() as conn:
            rows=conn.execute("SELECT user_id FROM outlook_tokens WHERE status='active' AND auto_protect=1").fetchall()
        return [row["user_id"] if isinstance(row, dict) else row[0] for row in rows]

    def update_outlook_delta_link(self, user_id: str, delta_link: str) -> None:
        ph = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            conn.execute(f"UPDATE outlook_tokens SET delta_link={ph} WHERE user_id={ph}", (delta_link,user_id))

    def create_password_reset_token(self, token: str, user_id: str, expires_at: str) -> None:
        created_at = datetime.now(timezone.utc).isoformat()
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            if self.is_postgres:
                conn.execute(
                    """
                    INSERT INTO password_reset_tokens (token, user_id, expires_at, created_at)
                    VALUES (%s, %s, %s, %s)
                    ON CONFLICT (token) DO UPDATE SET
                        user_id = EXCLUDED.user_id,
                        expires_at = EXCLUDED.expires_at,
                        created_at = EXCLUDED.created_at
                    """,
                    (token, user_id, expires_at, created_at),
                )
            else:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO password_reset_tokens (token, user_id, expires_at, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (token, user_id, expires_at, created_at),
                )

    def get_password_reset_token(self, token: str) -> dict[str, Any] | None:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            if not self.is_postgres:
                conn.row_factory = sqlite3.Row
            row = conn.execute(
                f"SELECT * FROM password_reset_tokens WHERE token = {placeholder}",
                (token,),
            ).fetchone()
        return dict(row) if row else None

    def delete_password_reset_token(self, token: str) -> None:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            conn.execute(
                f"DELETE FROM password_reset_tokens WHERE token = {placeholder}",
                (token,),
            )

    @staticmethod
    def _oauth_code_hash(code: str) -> str:
        import hashlib

        return hashlib.sha256(code.encode("utf-8")).hexdigest()

    def store_oauth_exchange_code(self, code: str, payload: dict[str, str], expires_seconds: int) -> bool:
        """Store a hashed, short-lived OAuth handoff code for shared fallback use."""
        email = payload.get("email")
        user_id = payload.get("uid")
        name = payload.get("name", "User")
        if not isinstance(email, str) or not email or not isinstance(user_id, str) or not user_id:
            return False

        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=expires_seconds)
        code_hash = self._oauth_code_hash(code)
        placeholder = "%s" if self.is_postgres else "?"
        try:
            with self._db() as conn:
                if self.is_postgres:
                    conn.execute("DELETE FROM oauth_exchange_codes WHERE expires_at <= NOW()")
                    conn.execute(
                        """
                        INSERT INTO oauth_exchange_codes (code_hash, email, user_id, name, expires_at, created_at)
                        VALUES (%s, %s, %s, %s, %s, %s)
                        ON CONFLICT (code_hash) DO UPDATE SET
                            email = EXCLUDED.email,
                            user_id = EXCLUDED.user_id,
                            name = EXCLUDED.name,
                            expires_at = EXCLUDED.expires_at,
                            created_at = EXCLUDED.created_at
                        """,
                        (code_hash, email, user_id, name, expires_at, now),
                    )
                else:
                    conn.execute("DELETE FROM oauth_exchange_codes WHERE expires_at <= ?", (now.isoformat(),))
                    conn.execute(
                        """
                        INSERT INTO oauth_exchange_codes (code_hash, email, user_id, name, expires_at, created_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(code_hash) DO UPDATE SET
                            email = excluded.email,
                            user_id = excluded.user_id,
                            name = excluded.name,
                            expires_at = excluded.expires_at,
                            created_at = excluded.created_at
                        """,
                        (code_hash, email, user_id, name, expires_at.isoformat(), now.isoformat()),
                    )
            return True
        except Exception:
            return False

    def consume_oauth_exchange_code(self, code: str) -> dict[str, str] | None:
        """Atomically consume a valid OAuth handoff code from the shared database."""
        code_hash = self._oauth_code_hash(code)
        placeholder = "%s" if self.is_postgres else "?"
        try:
            with self._db() as conn:
                if self.is_postgres:
                    row = conn.execute(
                        """
                        DELETE FROM oauth_exchange_codes
                        WHERE code_hash = %s AND expires_at > NOW()
                        RETURNING email, user_id, name
                        """,
                        (code_hash,),
                    ).fetchone()
                else:
                    conn.row_factory = sqlite3.Row
                    row = conn.execute(
                        """
                        DELETE FROM oauth_exchange_codes
                        WHERE code_hash = ? AND expires_at > ?
                        RETURNING email, user_id, name
                        """,
                        (code_hash, datetime.now(timezone.utc).isoformat()),
                    ).fetchone()
        except Exception:
            return None

        if not row:
            return None
        return {
            "email": row["email"] if isinstance(row, dict) else row["email"],
            "uid": row["user_id"] if isinstance(row, dict) else row["user_id"],
            "name": row["name"] if isinstance(row, dict) else row["name"],
        }

    def update_user_password(self, user_id: str, password_hash: str, salt: str) -> None:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            conn.execute(
                f"""
                UPDATE users
                SET password_hash = {placeholder}, salt = {placeholder}
                WHERE id = {placeholder}
                """,
                (password_hash, salt, user_id),
            )

    @staticmethod
    def _row_to_summary(row) -> dict[str, Any]:
        created_at = row["created_at"]
        if hasattr(created_at, "isoformat"):
            created_at = created_at.isoformat()
        return {
            "id": row["id"],
            "user_id": row["user_id"],
            "subject": row["subject"],
            "sender": row["sender"],
            "final_label": row["final_label"],
            "final_score": row["final_score"],
            "llm_used": bool(row["llm_used"]),
            "degraded": bool(row["degraded"]),
            "report_pdf": row["report_pdf"],
            "report_json": row["report_json"],
            "created_at": created_at,
        }


    def store_otp(self, email: str, otp: str, expires_at: str) -> None:
        created_at = datetime.now(timezone.utc).isoformat()
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            conn.execute(
                f"CREATE TABLE IF NOT EXISTS otp_tokens (email TEXT PRIMARY KEY, otp TEXT NOT NULL, expires_at TEXT NOT NULL, created_at TEXT NOT NULL)"
            )
            if self.is_postgres:
                conn.execute(
                    f"INSERT INTO otp_tokens (email, otp, expires_at, created_at) VALUES ({placeholder}, {placeholder}, {placeholder}, {placeholder}) ON CONFLICT (email) DO UPDATE SET otp = EXCLUDED.otp, expires_at = EXCLUDED.expires_at",
                    (email, otp, expires_at, created_at)
                )
            else:
                conn.execute(
                    f"INSERT INTO otp_tokens (email, otp, expires_at, created_at) VALUES ({placeholder}, {placeholder}, {placeholder}, {placeholder}) ON CONFLICT(email) DO UPDATE SET otp = excluded.otp, expires_at = excluded.expires_at",
                    (email, otp, expires_at, created_at)
                )

    def get_otp(self, email: str) -> dict | None:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            try:
                if not self.is_postgres:
                    conn.row_factory = sqlite3.Row
                row = conn.execute(f"SELECT * FROM otp_tokens WHERE email = {placeholder}", (email,)).fetchone()
                if not row:
                    return None
                return dict(row)
            except Exception:
                return None

    def delete_otp(self, email: str) -> None:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            try:
                conn.execute(f"DELETE FROM otp_tokens WHERE email = {placeholder}", (email,))
            except Exception:
                pass

    def store_backup_token(self, user_id: str, email: str, name: str, token_blob: str) -> None:
        updated_at = datetime.now(timezone.utc).isoformat()
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            conn.execute(
                f"CREATE TABLE IF NOT EXISTS google_backup_tokens (user_id TEXT PRIMARY KEY, email TEXT NOT NULL, name TEXT NOT NULL, token_blob TEXT NOT NULL, updated_at TEXT NOT NULL)"
            )
            if self.is_postgres:
                conn.execute(
                    f"INSERT INTO google_backup_tokens (user_id, email, name, token_blob, updated_at) VALUES ({placeholder}, {placeholder}, {placeholder}, {placeholder}, {placeholder}) ON CONFLICT (user_id) DO UPDATE SET token_blob = EXCLUDED.token_blob, email = EXCLUDED.email, name = EXCLUDED.name, updated_at = EXCLUDED.updated_at",
                    (user_id, email, name, token_blob, updated_at)
                )
            else:
                conn.execute(
                    f"INSERT INTO google_backup_tokens (user_id, email, name, token_blob, updated_at) VALUES ({placeholder}, {placeholder}, {placeholder}, {placeholder}, {placeholder}) ON CONFLICT(user_id) DO UPDATE SET token_blob = excluded.token_blob, email = excluded.email, name = excluded.name, updated_at = excluded.updated_at",
                    (user_id, email, name, token_blob, updated_at)
                )

    def get_backup_token(self, user_id: str) -> str | None:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            try:
                row = conn.execute(f"SELECT token_blob FROM google_backup_tokens WHERE user_id = {placeholder}", (user_id,)).fetchone()
                if not row:
                    return None
                return row["token_blob"] if isinstance(row, dict) else row[0]
            except Exception:
                return None

    def delete_backup_token(self, user_id: str) -> None:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            try:
                conn.execute(f"DELETE FROM google_backup_tokens WHERE user_id = {placeholder}", (user_id,))
            except Exception:
                pass

    def upsert_notification_preferences(self, user_id: str, critical_alerts: bool, weekly_summary: bool) -> None:
        updated_at = datetime.now(timezone.utc).isoformat()
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            if self.is_postgres:
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS notification_preferences (user_id TEXT PRIMARY KEY, critical_alerts BOOLEAN NOT NULL, weekly_summary BOOLEAN NOT NULL, updated_at TEXT NOT NULL)"
                )
                conn.execute(
                    f"INSERT INTO notification_preferences (user_id, critical_alerts, weekly_summary, updated_at) VALUES ({placeholder}, {placeholder}, {placeholder}, {placeholder}) ON CONFLICT (user_id) DO UPDATE SET critical_alerts = EXCLUDED.critical_alerts, weekly_summary = EXCLUDED.weekly_summary, updated_at = EXCLUDED.updated_at",
                    (user_id, critical_alerts, weekly_summary, updated_at)
                )
            else:
                critical_int = 1 if critical_alerts else 0
                weekly_int = 1 if weekly_summary else 0
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS notification_preferences (user_id TEXT PRIMARY KEY, critical_alerts INTEGER NOT NULL, weekly_summary INTEGER NOT NULL, updated_at TEXT NOT NULL)"
                )
                conn.execute(
                    f"INSERT INTO notification_preferences (user_id, critical_alerts, weekly_summary, updated_at) VALUES ({placeholder}, {placeholder}, {placeholder}, {placeholder}) ON CONFLICT(user_id) DO UPDATE SET critical_alerts = excluded.critical_alerts, weekly_summary = excluded.weekly_summary, updated_at = excluded.updated_at",
                    (user_id, critical_int, weekly_int, updated_at)
                )

    def get_notification_preferences(self, user_id: str) -> dict | None:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            try:
                if not self.is_postgres:
                    conn.row_factory = sqlite3.Row
                row = conn.execute(f"SELECT * FROM notification_preferences WHERE user_id = {placeholder}", (user_id,)).fetchone()
                if not row:
                    return None
                d = dict(row)
                d['critical_alerts'] = bool(d.get('critical_alerts', 1))
                d['weekly_summary'] = bool(d.get('weekly_summary', 1))
                return d
            except Exception:
                return None

    def store_google_contacts_token(self, user_id: str, token_blob: str) -> None:
        updated_at = datetime.now(timezone.utc).isoformat()
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            conn.execute(
                f"CREATE TABLE IF NOT EXISTS google_contacts_tokens (user_id TEXT PRIMARY KEY, token_blob TEXT NOT NULL, updated_at TEXT NOT NULL)"
            )
            if self.is_postgres:
                conn.execute(
                    f"INSERT INTO google_contacts_tokens (user_id, token_blob, updated_at) VALUES ({placeholder}, {placeholder}, {placeholder}) ON CONFLICT (user_id) DO UPDATE SET token_blob = EXCLUDED.token_blob, updated_at = EXCLUDED.updated_at",
                    (user_id, token_blob, updated_at)
                )
            else:
                conn.execute(
                    f"INSERT INTO google_contacts_tokens (user_id, token_blob, updated_at) VALUES ({placeholder}, {placeholder}, {placeholder}) ON CONFLICT(user_id) DO UPDATE SET token_blob = excluded.token_blob, updated_at = excluded.updated_at",
                    (user_id, token_blob, updated_at)
                )

    def get_google_contacts_token(self, user_id: str) -> str | None:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            try:
                row = conn.execute(f"SELECT token_blob FROM google_contacts_tokens WHERE user_id = {placeholder}", (user_id,)).fetchone()
                if not row:
                    return None
                return row["token_blob"] if isinstance(row, dict) else row[0]
            except Exception:
                return None
                
    def delete_google_contacts_token(self, user_id: str) -> None:
        placeholder = "%s" if self.is_postgres else "?"
        with self._db() as conn:
            try:
                conn.execute(f"DELETE FROM google_contacts_tokens WHERE user_id = {placeholder}", (user_id,))
            except Exception:
                pass

    def save_trust_rules(self, user_id: str, auto_trust_contacts: bool, whitelist: list[str], blacklist: list[str]) -> None:
        updated_at = datetime.now(timezone.utc).isoformat()
        placeholder = "%s" if self.is_postgres else "?"
        auto_trust = 1 if auto_trust_contacts else 0
        import json
        with self._db() as conn:
            conn.execute(
                f"CREATE TABLE IF NOT EXISTS trust_rules (user_id TEXT PRIMARY KEY, auto_trust_contacts INTEGER NOT NULL, whitelist TEXT NOT NULL, blacklist TEXT NOT NULL, updated_at TEXT NOT NULL)"
            )
            if self.is_postgres:
                conn.execute(
                    f"INSERT INTO trust_rules (user_id, auto_trust_contacts, whitelist, blacklist, updated_at) VALUES ({placeholder}, {placeholder}, {placeholder}, {placeholder}, {placeholder}) ON CONFLICT (user_id) DO UPDATE SET auto_trust_contacts = EXCLUDED.auto_trust_contacts, whitelist = EXCLUDED.whitelist, blacklist = EXCLUDED.blacklist, updated_at = EXCLUDED.updated_at",
                    (user_id, auto_trust, json.dumps(whitelist), json.dumps(blacklist), updated_at)
                )
            else:
                conn.execute(
                    f"INSERT INTO trust_rules (user_id, auto_trust_contacts, whitelist, blacklist, updated_at) VALUES ({placeholder}, {placeholder}, {placeholder}, {placeholder}, {placeholder}) ON CONFLICT(user_id) DO UPDATE SET auto_trust_contacts = excluded.auto_trust_contacts, whitelist = excluded.whitelist, blacklist = excluded.blacklist, updated_at = excluded.updated_at",
                    (user_id, auto_trust, json.dumps(whitelist), json.dumps(blacklist), updated_at)
                )

    def get_trust_rules(self, user_id: str) -> dict | None:
        placeholder = "%s" if self.is_postgres else "?"
        import json
        with self._db() as conn:
            try:
                if not self.is_postgres:
                    conn.row_factory = sqlite3.Row
                row = conn.execute(f"SELECT * FROM trust_rules WHERE user_id = {placeholder}", (user_id,)).fetchone()
                if not row:
                    return None
                d = dict(row)
                d['auto_trust_contacts'] = bool(d.get('auto_trust_contacts', 0))
                d['whitelist'] = json.loads(d.get('whitelist', '[]'))
                d['blacklist'] = json.loads(d.get('blacklist', '[]'))
                return d
            except Exception:
                return None

    def set_scan_feedback(self, scan_id: str, user_id: str, feedback: str, note: str) -> dict | None:
        placeholder = "%s" if self.is_postgres else "?"
        updated_at = datetime.now(timezone.utc).isoformat()
        import json
        with self._db() as conn:
            if not self.is_postgres:
                conn.row_factory = sqlite3.Row
            row = conn.execute(f"SELECT evidence_json FROM scans WHERE id = {placeholder} AND user_id = {placeholder}", (scan_id, user_id)).fetchone()
            if not row:
                return None
            
            try:
                evidence = json.loads(row["evidence_json"] if isinstance(row, dict) else row[0])
            except Exception:
                evidence = {}
            
            evidence["review_feedback"] = {
                "feedback": feedback,
                "note": note,
                "updated_at": updated_at
            }
            
            conn.execute(
                f"UPDATE scans SET evidence_json = {placeholder} WHERE id = {placeholder} AND user_id = {placeholder}",
                (json.dumps(evidence), scan_id, user_id)
            )
        return self.get_scan(scan_id, user_id)

