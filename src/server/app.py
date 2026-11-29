from html import escape as html_escape
from pathlib import Path
from typing import Optional
from urllib.parse import urlencode, urlparse

from fastapi import BackgroundTasks, Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile, WebSocket
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse

from server.auth import (
    consume_ws_ticket,
    consume_oauth_state,
    create_oauth_exchange_code,
    create_access_token,
    create_refresh_token,
    create_signed_token,
    create_ws_ticket,
    consume_oauth_exchange_code,
    require_auth,
    revoke_token,
    validate_login,
    verify_access_token,
)
from server.gmail_watcher import enqueue_unread_forwarded_messages
from server.gmail_oauth import build_authorization_url, build_gmail_service_from_blob, encode_credentials, exchange_code_for_token
try:
    from server.gmail_labels import SAFEMAILX_LABELS, ensure_safemailx_labels
except ImportError:
    SAFEMAILX_LABELS = {"scan": "SafeMail X Scan", "queued": "SafeMail X Queued", "safe": "SafeMail X Safe", "suspicious": "SafeMail X Suspicious", "phishing": "SafeMail X Phishing", "failed": "SafeMail X Failed"}
    ensure_safemailx_labels = None
from server.health import build_health, check_llm_health
from server.mailer import send_password_reset_email, smtp_configured
from server.persistence_checks import check_database_persistence
from google.auth.exceptions import RefreshError
from server.queue import QueueUnavailable, ScanQueue
from server.readiness import build_readiness
from server.repository import ScanRepository
from server.scan_service import SCAN_STAGES, ScanService
from server.schemas import (
    AadhaarDecodeRequest,
    AadhaarAddressResponse,
    AadhaarDecodeResponse,
    DashboardResponse,
    ForgotPasswordRequest,
    GmailOAuthStartResponse,
    GmailOAuthStatusResponse,
    GmailLabelsResponse,
    AutomaticProtectionUpdate,
    HealthResponse,
    InstantEmailScanRequest,
    LoginRequest,
    ManualScanRequest,
    ManualSmsScanRequest,
    NotificationPreferences,
    OAuthExchangeRequest,
    PushTokenRequest,
    PushTokenResponse,
    ReadinessResponse,
    RefreshRequest,
    ReportDownloadLinkResponse,
    ResetPasswordRequest,
    ScanFeedbackRequest,
    ScanFeedbackResponse,
    ScanDetail,
    ScanSummary,
    CallAnalysisResponse,
    SettingsResponse, SettingsUpdateRequest,
    TokenResponse,
    UrlScanRequest,
    InstantSmsScanRequest,
    InstantUrlScanRequest,
    InstantScanResult,
    QRScanResponse,
    QRUrlVerdict,
)
from server.inline_scan_service import InlineScanService
try:
    from server.settings import GMAIL_OAUTH_REDIRECT_URI, MAX_UPLOAD_BYTES
except ImportError:
    from server.settings import MAX_UPLOAD_BYTES
    GMAIL_OAUTH_REDIRECT_URI = ""
from server.settings import (
    CORS_ALLOWED_ORIGINS,
    DATABASE_URL,
    FEATURE_REFRESH_TOKEN_ENABLED,
    SAFEMAILX_PRODUCTION,
    WS_MAX_SECONDS,
    validate_security_settings,
)
from server.security import (
    MaxBodySizeMiddleware,
    RateLimitMiddleware,
    SecurityHeadersMiddleware,
    clear_login_failures,
    login_lock_status,
    record_login_failure,
)
from server.uploads import SUPPORTED_UPLOAD_EXTENSIONS, extract_upload_text, validate_upload_bytes
from server.uploads import IMAGE_EXTENSIONS
from engines.url_analyzer import is_safe_external_url
try:
    from utils.config import SIGNIN_CREDENTIALS_PATH
except ImportError:
    SIGNIN_CREDENTIALS_PATH = None

# Outlook / Office 365 integration
try:
    from server.settings import (
        FEATURE_OUTLOOK_ENABLED,
        OUTLOOK_AUTO_POLL_ENABLED,
        OUTLOOK_CLIENT_ID,
        OUTLOOK_REDIRECT_URI,
    )
    from server.outlook_oauth import (
        OutlookReauthRequired,
        build_outlook_authorization_url,
        decrypt_token_blob,
        encrypt_token_blob,
        exchange_code_for_outlook_token,
        fetch_account_email,
    )
    _OUTLOOK_AVAILABLE = True
except ImportError:
    FEATURE_OUTLOOK_ENABLED = False
    OUTLOOK_AUTO_POLL_ENABLED = False
    OUTLOOK_CLIENT_ID = ""
    OUTLOOK_REDIRECT_URI = ""
    _OUTLOOK_AVAILABLE = False

# Feature 5: Adaptive Trust Baseline
try:
    from utils.config import FEATURE_ADAPTIVE_TRUST_ENABLED, ADAPTIVE_TRUST_MIN_SCANS
    from engines.adaptive_trust_engine import (
        list_baseline_summary,
        clear_all_baseline_data,
    )
    _ADAPTIVE_TRUST_APP_AVAILABLE = True
except ImportError:
    FEATURE_ADAPTIVE_TRUST_ENABLED = False
    ADAPTIVE_TRUST_MIN_SCANS = 3
    _ADAPTIVE_TRUST_APP_AVAILABLE = False
    def list_baseline_summary(user_id, **kw): return []  # type: ignore[misc]
    def clear_all_baseline_data(user_id, **kw): return 0  # type: ignore[misc]



from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(
    title="SafeMail X AI API",
    version="0.1.0",
    docs_url=None if SAFEMAILX_PRODUCTION else "/docs",
    redoc_url=None if SAFEMAILX_PRODUCTION else "/redoc",
    openapi_url=None if SAFEMAILX_PRODUCTION else "/openapi.json",
)

app.add_middleware(MaxBodySizeMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(SecurityHeadersMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Bypass-Tunnel-Reminder"],
    max_age=3600,
)

import logging
import traceback

logger = logging.getLogger("safemailx")


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        {"detail": "Invalid request. Check your inputs and try again."},
        status_code=422,
    )


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(
        "Unhandled exception on %s %s\n%s",
        request.method,
        request.url.path,
        traceback.format_exc(),
    )
    return JSONResponse(
        {"detail": "An unexpected error occurred. Please try again."},
        status_code=500,
    )
import threading
import time
from server.worker import run_worker
from server.gmail_watcher import run_gmail_watcher


def _resilient_thread(name: str, target_fn):
    """Wraps a worker function in an infinite restart loop so
    the thread NEVER permanently dies — it auto-restarts after
    any crash with a 5-second backoff. The sleep only happens
    on crashes, not on a clean return."""
    def wrapper():
        while True:
            try:
                print(f"[APP] {name} thread starting...")
                target_fn()
                # target_fn() returned without crashing — restart immediately
                print(f"[APP] {name} thread exited cleanly. Restarting...")
            except Exception as exc:
                print(f"[APP] {name} thread crashed: {exc}. Restarting in 5s...")
                time.sleep(5)
    return wrapper


@app.on_event("startup")
def startup_event():
    validate_security_settings()
    print("[APP] Starting background worker threads...")
    persistence_warning = check_database_persistence(DATABASE_URL)
    if persistence_warning:
        print(persistence_warning)
    threading.Thread(
        target=_resilient_thread("Worker", run_worker),
        daemon=True,
        name="scan-worker",
    ).start()
    threading.Thread(
        target=_resilient_thread("GmailWatcher", run_gmail_watcher),
        daemon=True,
        name="gmail-watcher",
    ).start()

    # -- Outlook auto-poller (only when both flags are on) --
    if FEATURE_OUTLOOK_ENABLED:
        from server.outlook_watcher import run_outlook_auto_poller
        threading.Thread(
            target=_resilient_thread("OutlookPoller", run_outlook_auto_poller),
            daemon=True,
            name="outlook-poller",
        ).start()
        print("[APP] Outlook auto-poller thread started.")

    # -- Keep-alive self-ping (prevents Render free-tier sleep) --
    def _keep_alive_ping():
        import time, requests as _req, os
        base_url = os.getenv("RENDER_EXTERNAL_URL", "").strip()
        if not base_url:
            # Fallback: construct from known domain
            base_url = "https://safemailx-ai.onrender.com"
        health_url = f"{base_url}/api/health"
        interval = 600  # 10 minutes
        print(f"[KEEP-ALIVE] Pinging {health_url} every {interval}s to prevent sleep")
        while True:
            time.sleep(interval)
            try:
                r = _req.get(health_url, timeout=30)
                print(f"[KEEP-ALIVE] Ping OK: {r.status_code}")
            except Exception as e:
                print(f"[KEEP-ALIVE] Ping failed: {e}")

    _on_render = __import__("os").getenv("RENDER") or __import__("os").getenv("SAFEMAILX_PRODUCTION", "").lower() in {"true", "1", "yes"}
    if _on_render:
        threading.Thread(target=_keep_alive_ping, daemon=True, name="keep-alive").start()

repository = ScanRepository()
scan_service = ScanService(repository)
inline_scan_service = InlineScanService(repository)
scan_queue = ScanQueue()
settings_state = SettingsResponse()


def _user_id(auth_payload) -> str:
    if not auth_payload:
        return "local"
    return auth_payload.get("uid") or "local"


async def _read_upload_with_limit(file: UploadFile) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Uploaded file exceeds size limit")
        chunks.append(chunk)
    return b"".join(chunks)


@app.post("/auth/login", response_model=TokenResponse)
def login(payload: LoginRequest):
    retry_after = login_lock_status(payload.email)
    if retry_after:
        raise HTTPException(
            status_code=429,
            detail="Too many failed login attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )
    user = validate_login(repository, payload.email, payload.password)
    if not user:
        lockout = record_login_failure(payload.email)
        if lockout:
            raise HTTPException(
                status_code=429,
                detail="Too many failed login attempts. Please try again later.",
                headers={"Retry-After": str(lockout)},
            )
        raise HTTPException(status_code=401, detail="Invalid credentials")
    clear_login_failures(payload.email)
    return TokenResponse(
        access_token=create_access_token(user["email"], user["id"]),
        refresh_token=create_refresh_token(user["email"], user["id"]),
    )

import secrets
from datetime import datetime, timedelta, timezone

from server.auth import hash_password
from server.schemas import RegisterRequest, SendOtpRequest
from server.mailer import send_otp_email

@app.post("/auth/send-otp")
def send_otp(payload: SendOtpRequest):
    existing_user = repository.get_user_by_email(payload.email)
    if existing_user:
        raise HTTPException(status_code=400, detail="User already exists")
    
    otp = "".join(secrets.choice("0123456789") for _ in range(6))
    expires_at = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
    
    repository.store_otp(payload.email, otp, expires_at)
    
    try:
        send_otp_email(payload.email, otp)
    except Exception:
        logger.warning("Failed sending registration email", exc_info=True)
    return {"status": "OTP sent"}

@app.post("/auth/register", response_model=TokenResponse)
def register(payload: RegisterRequest):
    existing_user = repository.get_user_by_email(payload.email)
    if existing_user:
        raise HTTPException(status_code=400, detail="User already exists")
        
    otp_record = repository.get_otp(payload.email)
    if not otp_record:
        raise HTTPException(status_code=400, detail="No OTP requested or OTP expired")
        
    expires_at = otp_record["expires_at"]
    if isinstance(expires_at, str):
        expires_at = datetime.fromisoformat(expires_at)
    if expires_at < datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="OTP has expired")
        
    if str(otp_record["otp"]) != str(payload.otp):
        raise HTTPException(status_code=400, detail="Invalid OTP")
        
    repository.delete_otp(payload.email)
    
    password_hash, salt = hash_password(payload.password)
    user_id = repository.create_user(
        email=payload.email,
        password_hash=password_hash,
        salt=salt
    )
    return TokenResponse(
        access_token=create_access_token(payload.email, user_id),
        refresh_token=create_refresh_token(payload.email, user_id),
    )


@app.post("/auth/refresh", response_model=TokenResponse)
def refresh_token(payload: RefreshRequest):
    if not FEATURE_REFRESH_TOKEN_ENABLED:
        raise HTTPException(status_code=404, detail="Refresh token flow disabled")

    # Keep the established client-facing error for a valid access token while
    # requiring an explicit refresh-token type for this endpoint.
    decoded = verify_access_token(payload.refresh_token)
    if decoded.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Not a refresh token")

    user = repository.get_user_by_id(decoded.get("uid", ""))
    if not user:
        raise HTTPException(status_code=401, detail="Account no longer exists")

    return TokenResponse(
        access_token=create_access_token(user["email"], user["id"]),
        refresh_token=create_refresh_token(user["email"], user["id"]),
    )


@app.post("/auth/oauth/exchange", response_model=TokenResponse)
def exchange_oauth_code(payload: OAuthExchangeRequest):
    exchanged = consume_oauth_exchange_code(
        payload.code,
        durable_consumer=repository.consume_oauth_exchange_code,
    )
    if not exchanged:
        raise HTTPException(status_code=401, detail="Invalid or expired OAuth code")
    return TokenResponse(
        access_token=create_access_token(exchanged["email"], exchanged["uid"], exchanged.get("name")),
        refresh_token=create_refresh_token(exchanged["email"], exchanged["uid"]),
        email=exchanged["email"],
    )


@app.post("/auth/logout")
def logout(_auth=Depends(require_auth)):
    if _auth and _auth.get("jti"):
        revoke_token(_auth)
    return {"status": "logged out"}


@app.post("/auth/forgot-password")
def forgot_password(payload: ForgotPasswordRequest):
    # In production the startup check (validate_security_settings) already
    # ensures SMTP is configured, so this guard only fires in dev/staging.
    if not smtp_configured():
        if SAFEMAILX_PRODUCTION:
            # Should never reach here — startup would have raised already.
            raise HTTPException(status_code=503, detail="Email delivery is not configured")
        # Dev/staging: give developers a clear signal instead of silent success.
        return JSONResponse(
            status_code=202,
            content={"status": "SMTP not configured — reset email was not sent (dev/staging only)"},
        )
    clean_email = payload.email.strip().lower()
    user = repository.get_user_by_email(clean_email)
    if user:
        from datetime import datetime, timedelta, timezone
        import uuid
        token = str(uuid.uuid4())
        expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        repository.create_password_reset_token(token, user["id"], expires)
        try:
            sent = send_password_reset_email(clean_email, token)
            if not sent:
                logger.warning("send_password_reset_email returned False for %s", clean_email)
        except Exception:
            logger.warning("Failed sending password reset email", exc_info=True)
    # Always return generic 200 to prevent email enumeration
    return {"status": "If an account with that email exists, a password reset link has been sent."}


@app.post("/auth/reset-password")
def reset_password(payload: ResetPasswordRequest):
    reset_record = repository.get_password_reset_token(payload.token)
    if not reset_record:
        raise HTTPException(status_code=400, detail="Invalid or expired reset token")
    
    from datetime import datetime, timezone
    # SQLite returns text, Postgres might return datetime
    expires_at = reset_record["expires_at"]
    if isinstance(expires_at, str):
        expires_at = datetime.fromisoformat(expires_at)
        
    if expires_at < datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="Reset token has expired")

    from server.auth import hash_password
    password_hash, salt = hash_password(payload.new_password)
    repository.update_user_password(reset_record["user_id"], password_hash, salt)
    repository.delete_password_reset_token(payload.token)
    return {"status": "Password has been successfully reset"}


@app.get("/", include_in_schema=False)
@app.head("/", include_in_schema=False)
def root_ping():
    return {"status": "ok", "service": "safemailx-ai"}


from concurrent.futures import ThreadPoolExecutor

_health_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="health-probe")


def _safe_ping(fn) -> bool:
    try:
        return bool(fn())
    except Exception:
        return False


def _probe_backend_statuses() -> tuple[str, str]:
    redis_future = _health_executor.submit(_safe_ping, scan_queue.ping)
    db_future = _health_executor.submit(_safe_ping, repository.ping)
    redis_status = "online" if redis_future.result() else "offline"
    database_status = "online" if db_future.result() else "offline"
    return redis_status, database_status


@app.get("/api/health", response_model=HealthResponse)
@app.head("/api/health", include_in_schema=False)
def health():
    redis_status, database_status = _probe_backend_statuses()
    return build_health(redis_status=redis_status, database_status=database_status)


@app.post("/api/admin/migrate-db", include_in_schema=False)
def admin_migrate_db():
    """One-time repair endpoint: casts any BOOLEAN flag columns to INTEGER on
    the live PostgreSQL database.  Safe to call repeatedly — idempotent.
    Does nothing on SQLite (types are flexible there already).
    """
    if not repository.is_postgres:
        return {"status": "skipped", "reason": "not postgres"}
    repairs: list[str] = []
    errors: list[str] = []
    pairs = [
        ("outlook_tokens", "categories_ready"),
        ("outlook_tokens", "auto_protect"),
        ("gmail_tokens",   "auto_protect"),
    ]
    try:
        with repository._db() as conn:
            for table, col in pairs:
                try:
                    conn.execute("SAVEPOINT fix_col_type")
                    try:
                        conn.execute(
                            f"""
                            ALTER TABLE {table}
                            ALTER COLUMN {col} TYPE INTEGER
                            USING CASE WHEN {col} = TRUE THEN 1
                                       WHEN {col} IS NULL THEN 0
                                       ELSE ({col}::INTEGER) END
                            """
                        )
                        conn.execute("RELEASE SAVEPOINT fix_col_type")
                        repairs.append(f"{table}.{col}")
                    except Exception as col_exc:
                        conn.execute("ROLLBACK TO SAVEPOINT fix_col_type")
                        # Column is already INTEGER — that is the desired state
                        errors.append(f"{table}.{col}: {col_exc}")
                except Exception as sp_exc:
                    errors.append(f"savepoint({table}.{col}): {sp_exc}")
    except Exception as exc:
        return {"status": "error", "detail": str(exc)}
    return {"status": "ok", "repaired": repairs, "already_ok": errors}



@app.get("/api/health/llm")
def llm_health():
    status, detail = check_llm_health()
    return {"status": status, **detail}


@app.get("/api/readiness", response_model=ReadinessResponse)
def readiness(_auth=Depends(require_auth)):
    return build_readiness()


@app.get("/api/dashboard", response_model=DashboardResponse)
def dashboard(_auth=Depends(require_auth)):
    counts = repository.dashboard_counts(user_id=_user_id(_auth))
    redis_status, database_status = _probe_backend_statuses()
    return DashboardResponse(
        **counts,
        health=HealthResponse(**build_health(redis_status=redis_status, database_status=database_status)),
    )


@app.get("/api/scans", response_model=list[ScanSummary])
def list_scans(_auth=Depends(require_auth)):
    return repository.list_scans(user_id=_user_id(_auth))


@app.get("/api/scans/{scan_id}", response_model=ScanDetail)
def get_scan(scan_id: str, _auth=Depends(require_auth)):
    scan = repository.get_scan(scan_id, user_id=_user_id(_auth))
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@app.post("/api/scans/{scan_id}/feedback", response_model=ScanFeedbackResponse)
def set_scan_feedback(scan_id: str, payload: ScanFeedbackRequest, _auth=Depends(require_auth)):
    stored = repository.set_scan_feedback(
        scan_id,
        user_id=_user_id(_auth),
        feedback=payload.feedback,
        note=payload.note,
    )
    if stored is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    evidence = stored.get("evidence", {})
    review = evidence.get("review_feedback", {})
    return ScanFeedbackResponse(
        scan_id=scan_id,
        feedback=review.get("feedback", payload.feedback),
        note=review.get("note", payload.note),
        updated_at=review.get("updated_at", "")
    )


@app.post("/api/scans/manual", response_model=ScanDetail)
def manual_scan(payload: ManualScanRequest, _auth=Depends(require_auth)):
    return scan_service.run_manual_text_scan(
        subject=payload.subject,
        sender=payload.sender,
        body=payload.body,
        scan_mode=payload.scan_mode,
        user_id=_user_id(_auth),
    )


@app.post("/api/scans/manual/queue", response_model=ScanDetail, status_code=202)
def queue_manual_scan(payload: ManualScanRequest, background_tasks: BackgroundTasks, _auth=Depends(require_auth)):
    user_id = _user_id(_auth)
    scan_id = repository.create_queued_scan(
        subject=payload.subject,
        sender=payload.sender,
        user_id=user_id,
        evidence={
            "status": "queued",
            "scan_mode": payload.scan_mode,
            "source": "manual_text",
        },
    )
    job = {
        "type": "manual_text",
        "scan_id": scan_id,
        "user_id": user_id,
        "subject": payload.subject,
        "sender": payload.sender,
        "body": payload.body,
        "scan_mode": payload.scan_mode,
    }
    enqueued = False
    try:
        scan_queue.enqueue(job)
        enqueued = True
    except QueueUnavailable as exc:
        print(f"[APP] Redis queue unavailable ({exc}); running scan via background task")

    if not enqueued:
        from server.worker import process_scan_job
        background_tasks.add_task(process_scan_job, job)

    scan = repository.get_scan(scan_id, user_id=user_id)
    if scan is None:
        raise HTTPException(status_code=500, detail="Queued scan was not persisted")
    return scan


@app.post("/api/scans/upload", response_model=ScanDetail)
@app.post("/api/scans/screenshot", response_model=ScanDetail)
async def upload_scan(
    file: UploadFile = File(...),
    subject: str = Form("Uploaded SafeMail X Scan"),
    sender: str = Form("uploaded_file"),
    scan_mode: str = Form("balanced"),
    _auth=Depends(require_auth),
):
    user_id = _user_id(_auth)
    filename = file.filename or "upload.bin"
    suffix = Path(filename).suffix.lower()
    if suffix not in SUPPORTED_UPLOAD_EXTENSIONS:
        raise HTTPException(
            status_code=415,
            detail=f"Unsupported upload type: {suffix or 'unknown'}",
        )
    if scan_mode not in {"strict", "balanced", "fast"}:
        raise HTTPException(status_code=422, detail="Invalid scan_mode")

    file_bytes = await _read_upload_with_limit(file)
    if not file_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    if len(file_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds size limit")
    try:
        validate_upload_bytes(filename, file_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    result = inline_scan_service.scan_file(
        filename,
        file.content_type or "application/octet-stream",
        file_bytes,
        user_id,
        subject=subject,
        sender=sender,
        scan_mode=scan_mode,
    )
    
    scan_id = result.scan_id
    scan = repository.get_scan(scan_id, user_id=user_id)
    if scan is not None:
        evidence = dict(scan.get("evidence") or {})
        evidence["upload"] = {
            "filename": filename,
            "content_type": file.content_type or "application/octet-stream",
            "size_bytes": len(file_bytes),
            "source": "screenshot" if suffix in IMAGE_EXTENSIONS else "upload",
        }
        scan["evidence"] = evidence
    return scan


@app.post("/api/scans/{scan_id}/rescan")
def rescan(scan_id: str, _auth=Depends(require_auth)):
    user_id = _user_id(_auth)
    scan = repository.get_scan(scan_id, user_id=user_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    body = scan.get("evidence", {}).get("scan_input", {}).get("body_text")
    if not body:
        raise HTTPException(status_code=409, detail="Original scan text is not available for rescan")
    queued_id = repository.create_queued_scan(
        subject=scan["subject"],
        sender=scan["sender"],
        user_id=user_id,
        evidence={"status": "queued", "source": "rescan", "source_scan_id": scan_id},
    )
    try:
        scan_queue.enqueue({
            "type": "manual_text",
            "scan_id": queued_id,
            "user_id": user_id,
            "subject": scan["subject"],
            "sender": scan["sender"],
            "body": body,
            "scan_mode": settings_state.scan_mode,
        })
    except QueueUnavailable as exc:
        repository.fail_scan(queued_id, f"Redis queue unavailable: {exc}")
        raise HTTPException(status_code=503, detail="Scan queue unavailable") from exc

    queued_scan = repository.get_scan(queued_id, user_id=user_id)
    if queued_scan is None:
        raise HTTPException(status_code=500, detail="Queued rescan was not persisted")
    return queued_scan


def _ensure_report_file(scan: dict, kind: str) -> Path:
    from utils.pdf_report import generate_pdf_report
    from utils.json_report import save_json_report
    
    report_key = "report_pdf" if kind == "pdf" else "report_json"
    path_value = scan.get(report_key)
    if path_value:
        path = Path(path_value)
        if path.exists() and path.stat().st_size > 0:
            return path
            
    # File is missing on disk (ephemeral Railway container filesystem reset, or instant scan).
    # Re-generate on-the-fly from persisted evidence in DB!
    evidence = scan.get("evidence") or {}
    evidence = dict(evidence)
    evidence.setdefault("case_id", scan.get("id"))
    evidence.setdefault("timestamp", scan.get("created_at"))
    evidence.setdefault("subject", scan.get("subject"))
    evidence.setdefault("sender", scan.get("sender"))
    evidence.setdefault("final_score", scan.get("final_score", 0.0))
    evidence.setdefault("final_label", scan.get("final_label", "suspicious"))
    
    if kind == "pdf":
        new_path_str = generate_pdf_report(evidence)
    else:
        new_path_str = save_json_report(evidence)
        
    new_path = Path(new_path_str)
    try:
        if kind == "pdf":
            repository.update_report_paths(scan["id"], report_pdf=str(new_path))
        else:
            repository.update_report_paths(scan["id"], report_json=str(new_path))
    except Exception as exc:
        print(f"[REPORTS] Could not update scan report path in DB: {exc}")
        
    return new_path


@app.get("/api/scans/{scan_id}/report.pdf")
def report_pdf(scan_id: str, _auth=Depends(require_auth)):
    scan = repository.get_scan(scan_id, user_id=_user_id(_auth))
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    try:
        path = _ensure_report_file(scan, "pdf")
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to generate PDF: {exc}")
    filename = f"SafeMailX_Report_{scan_id[:8]}.pdf"
    return FileResponse(
        path,
        media_type="application/pdf",
        filename=filename,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


@app.get("/api/scans/{scan_id}/evidence.json")
def report_json(scan_id: str, _auth=Depends(require_auth)):
    scan = repository.get_scan(scan_id, user_id=_user_id(_auth))
    if not scan:
        raise HTTPException(status_code=404, detail="Evidence JSON not found")
    try:
        path = _ensure_report_file(scan, "json")
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to generate JSON: {exc}")
    filename = f"SafeMailX_Evidence_{scan_id[:8]}.json"
    return FileResponse(
        path,
        media_type="application/json",
        filename=filename,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


@app.post("/api/scans/{scan_id}/report-link", response_model=ReportDownloadLinkResponse)
def report_download_link(
    scan_id: str,
    request: Request,
    kind: str = Query("pdf", pattern="^(pdf|json)$"),
    _auth=Depends(require_auth),
):
    user_id = _user_id(_auth)
    scan = repository.get_scan(scan_id, user_id=user_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    try:
        _ensure_report_file(scan, kind)
    except Exception as exc:
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"Failed to generate {kind.upper()} report: {exc}")

    expires_minutes = 10
    token = create_signed_token(
        {"sub": _auth.get("sub", "local"), "uid": user_id, "sid": scan_id, "kind": kind, "purpose": "report_download"},
        expires_minutes=expires_minutes,
    )
    absolute_url = f"{request.url_for('download_report_with_token')}?token={token}"
    return ReportDownloadLinkResponse(url=absolute_url, expires_in_seconds=expires_minutes * 60)


@app.get("/api/reports/download", name="download_report_with_token")
def download_report_with_token(token: str = Query(...)):
    payload = verify_access_token(token)
    if payload.get("purpose") != "report_download":
        raise HTTPException(status_code=401, detail="Invalid report download token")
    scan_id = payload.get("sid")
    user_id = payload.get("uid")
    kind = payload.get("kind")
    if kind not in {"pdf", "json"} or not scan_id or not user_id:
        raise HTTPException(status_code=401, detail="Invalid report download token")

    scan = repository.get_scan(scan_id, user_id=user_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    try:
        path = _ensure_report_file(scan, kind)
    except Exception as exc:
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"Failed to generate {kind.upper()} report: {exc}")

    if not path.exists():
        raise HTTPException(status_code=404, detail="Report file missing")

    media_type = "application/pdf" if kind == "pdf" else "application/json"
    filename = f"SafeMailX_Report_{scan_id[:8]}.{kind}"
    return FileResponse(
        path,
        media_type=media_type,
        filename=filename,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


@app.post("/api/gmail/connect")
def gmail_connect(_auth=Depends(require_auth)):
    return {
        "status": "oauth_available",
        "message": "Use /api/gmail/oauth/start to connect Gmail for this user.",
    }


@app.get("/api/gmail/oauth/status", response_model=GmailOAuthStatusResponse)
def gmail_oauth_status(_auth=Depends(require_auth)):
    uid = _user_id(_auth)
    token = repository.get_gmail_token(uid)
    connected = token is not None
    return GmailOAuthStatusResponse(
        connected=connected,
        privacy_mode="label_only",
        scan_label="SafeMail X Scan",
        queued_label="SafeMail X Queued",
        result_labels={"safe": "SafeMail X Safe", "suspicious": "SafeMail X Suspicious", "phishing": "SafeMail X Phishing", "failed": "SafeMail X Failed"}
        ,auto_protect=bool(repository.get_gmail_protection(uid).get("auto_protect"))
    )


@app.patch("/api/gmail/automatic-protection")
def gmail_automatic_protection(payload: AutomaticProtectionUpdate, _auth=Depends(require_auth)):
    uid = _user_id(_auth)
    token = repository.get_gmail_token(uid)
    if not token: raise HTTPException(status_code=409, detail="gmail_not_connected")
    history_id = None
    if payload.enabled:
        # The mobile UI's label-ready flag is a local cache and can outlive an
        # account switch. Reconcile labels for the currently connected account
        # here so stale client state cannot make protection impossible to turn on.
        # Only create missing SafeMailX labels; do not rename or delete labels.
        try:
            svc = build_gmail_service_from_blob(token, repository=repository, user_id=uid)
            if not SAFEMAILX_LABELS:
                raise HTTPException(status_code=503, detail="gmail_labels_unavailable")
            from server.gmail_labels import list_gmail_labels
            available = {label.get("name") for label in list_gmail_labels(svc)}
            for label_name in SAFEMAILX_LABELS.values():
                if label_name not in available:
                    svc.users().labels().create(
                        userId="me",
                        body={
                            "name": label_name,
                            "labelListVisibility": "labelShow",
                            "messageListVisibility": "show",
                        },
                    ).execute()
            history_id = svc.users().getProfile(userId="me").execute().get("historyId")
        except RuntimeError as exc:
            if "could not be refreshed" in str(exc).lower():
                logger.warning("Gmail protection enable failed: token refresh required")
                raise HTTPException(status_code=409, detail="gmail_reauth_required") from exc
            logger.warning("Gmail protection enable failed: service setup error (%s)", type(exc).__name__)
            raise HTTPException(status_code=502, detail="gmail_protection_setup_failed") from exc
        except HTTPException:
            raise
        except Exception as exc:
            # Log only the exception type and provider status. Do not log provider
            # response bodies, OAuth credentials, or mailbox content.
            provider_status = getattr(getattr(exc, "resp", None), "status", None)
            logger.warning(
                "Gmail protection enable failed: error_type=%s provider_status=%s",
                type(exc).__name__, provider_status or "unknown",
            )
            if provider_status in (401, 403):
                raise HTTPException(status_code=409, detail="gmail_access_denied") from exc
            if provider_status == 429:
                raise HTTPException(status_code=503, detail="gmail_rate_limited") from exc
            if isinstance(provider_status, int) and provider_status >= 500:
                raise HTTPException(status_code=503, detail="gmail_provider_unavailable") from exc
            raise HTTPException(status_code=502, detail="gmail_protection_setup_failed") from exc
        if not history_id: raise HTTPException(status_code=502, detail="gmail_sync_baseline_failed")
    try:
        repository.set_gmail_protection(uid, payload.enabled, history_id)
    except Exception as exc:
        logger.warning("Gmail protection preference save failed: error_type=%s", type(exc).__name__)
        raise HTTPException(status_code=503, detail="gmail_protection_storage_failed") from exc
    return {"enabled": payload.enabled}



@app.post("/api/gmail/run-once")
def gmail_run_once(_auth=Depends(require_auth)):
    user_id = _user_id(_auth)
    token_blob = repository.get_gmail_token(user_id)
    if not token_blob:
        raise HTTPException(status_code=400, detail="Gmail not connected")
        
    try:
        from server.gmail_watcher import enqueue_labeled_gmail_messages
        service = build_gmail_service_from_blob(token_blob)
        count = enqueue_labeled_gmail_messages(
            service=service,
            repository=repository,
            scan_queue=scan_queue,
            user_id=user_id,
        )
    except QueueUnavailable as exc:
        print(f"[APP] Redis queue unavailable ({exc}); jobs processed in background thread")
        count = 0
    except RefreshError as exc:
        repository.delete_gmail_token(user_id)
        raise HTTPException(status_code=409, detail="gmail_reauth_required") from exc
    except Exception as exc:
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=502, detail=f"Gmail polling failed: {exc}") from exc
    return {"status": "ok", "enqueued": count, "scanned_label": "SafeMail X Scan"}


# ─────────────────────────── Outlook / Office 365 ────────────────────────────

def _require_outlook_enabled():
    """Return 404 when the Outlook feature flag is off."""
    if not FEATURE_OUTLOOK_ENABLED:
        raise HTTPException(status_code=404, detail="Outlook integration is not enabled")


@app.get("/api/outlook/oauth/status")
def outlook_oauth_status(_auth=Depends(require_auth)):
    if not FEATURE_OUTLOOK_ENABLED:
        return {"enabled": False, "connected": False, "status": "disabled"}
    user_id = _user_id(_auth)
    conn = repository.get_outlook_connection(user_id)
    if not conn:
        return {
            "enabled": True,
            "connected": False,
            "account_email": None,
            "status": "not_connected",
            "categories_ready": False,
            "auto_protect": False,
        }
    return {
        "enabled": True,
        "connected": True,
        "account_email": conn.get("account_email"),
        "status": conn.get("status", "active"),
        "categories_ready": bool(conn.get("categories_ready")),
        "auto_protect": bool(conn.get("auto_protect")),
    }


@app.patch("/api/outlook/automatic-protection")
def outlook_automatic_protection(payload: AutomaticProtectionUpdate, _auth=Depends(require_auth)):
    _require_outlook_enabled()
    uid = _user_id(_auth)
    conn = repository.get_outlook_connection(uid)
    if not conn: raise HTTPException(status_code=409, detail="outlook_not_connected")
    if conn.get("status") == "reauth_required":
        raise HTTPException(status_code=409, detail="outlook_reauth_required")
    delta_link = None
    if payload.enabled:
        try:
            from server.outlook_graph import GraphClient, initialize_inbox_delta_cursor
            from server.outlook_categories import SAFEMAILX_CATEGORIES, ensure_safemailx_categories
            client = GraphClient(uid, repository)
            # Protection must be usable even if the user has not pressed the
            # separate category setup action. Ensure only our categories, then
            # verify the provider actually created them before saving enabled.
            ensure_safemailx_categories(client)
            categories = client.get("/me/outlook/masterCategories").get("value", [])
            available = {
                str(category.get("displayName", "")).casefold()
                for category in categories
                if isinstance(category, dict)
            }
            required = {name.casefold() for name, _color in SAFEMAILX_CATEGORIES.values()}
            if not required.issubset(available):
                raise RuntimeError("SafeMailX categories could not be verified")
            repository.set_outlook_categories_ready(uid, True)
            delta_link = initialize_inbox_delta_cursor(client)
        except Exception as exc:
            from server.outlook_graph import GraphError
            status = exc.status if isinstance(exc, GraphError) else None
            logger.warning(
                "Outlook protection baseline failed: error_type=%s provider_status=%s",
                type(exc).__name__, status or "unknown",
            )
            if status == 401:
                raise HTTPException(status_code=409, detail="outlook_reauth_required") from exc
            if status == 403:
                raise HTTPException(status_code=409, detail="outlook_access_denied") from exc
            if status == 429:
                raise HTTPException(status_code=503, detail="outlook_rate_limited") from exc
            if isinstance(status, int) and status >= 500:
                raise HTTPException(status_code=503, detail="outlook_provider_unavailable") from exc
            raise HTTPException(status_code=502, detail="outlook_sync_baseline_failed") from exc
    try:
        repository.set_outlook_protection(uid, payload.enabled, delta_link)
    except Exception as exc:
        logger.warning("Outlook protection preference save failed: error_type=%s", type(exc).__name__)
        raise HTTPException(status_code=503, detail="outlook_protection_storage_failed") from exc
    return {"enabled": payload.enabled}


@app.get("/api/outlook/oauth/start")
def outlook_oauth_start(request: Request, return_url: str | None = Query(None), _auth=Depends(require_auth)):
    _require_outlook_enabled()
    return_url = _safe_oauth_return_url(return_url)
    configured_host = urlparse(OUTLOOK_REDIRECT_URI).hostname if OUTLOOK_REDIRECT_URI else None
    if configured_host in {None, "127.0.0.1", "localhost"}:
        redirect_uri = str(request.base_url).rstrip("/") + "/api/outlook/oauth/callback"
    else:
        redirect_uri = OUTLOOK_REDIRECT_URI
    state = create_signed_token({
        "sub": _auth.get("sub", "local"),
        "uid": _user_id(_auth),
        "oauth_redirect_uri": redirect_uri,
        "purpose": "outlook",
        "return_url": return_url,
    })
    authorization_url = build_outlook_authorization_url(state, redirect_uri=redirect_uri)
    return {"authorization_url": authorization_url, "redirect_uri": redirect_uri}


@app.get("/api/outlook/oauth/callback")
def outlook_oauth_callback(
    state: str = Query(...),
    code: str | None = Query(None),
    error: str | None = Query(None),
):
    _require_outlook_enabled()
    payload = verify_access_token(state)
    if not consume_oauth_state(payload):
        raise HTTPException(status_code=400, detail="Invalid or expired OAuth state")
    if payload.get("purpose") != "outlook":
        raise HTTPException(status_code=400, detail="Invalid OAuth state purpose")

    deep_link_base = _safe_oauth_return_url(payload.get("return_url"))
    join_char = "&" if "?" in deep_link_base else "?"
    user_id = payload.get("uid")
    redirect_uri = payload.get("oauth_redirect_uri") or OUTLOOK_REDIRECT_URI

    if error or not code:
        from fastapi.responses import HTMLResponse
        err_param = error or "access_denied"
        error_link = f"{deep_link_base}{join_char}error={err_param}&service=outlook"
        safe_error_link = html_escape(error_link, quote=True)
        html = (
            "<!DOCTYPE html><html><head><meta charset=\"UTF-8\"><title>SafeMail X Outlook</title>"
            f"<meta http-equiv=\"refresh\" content=\"2;url={safe_error_link}\"></head>"
            "<body style=\"font-family:sans-serif;text-align:center;padding:40px;background:#111;color:#fff;\">"
            "<h2>Outlook connection cancelled.</h2><p>Returning to app...</p>"
            f"<script>setTimeout(()=>window.location.href=\'{safe_error_link}\',500)</script>"
            "</body></html>"
        )
        return HTMLResponse(content=html)

    try:
        token = exchange_code_for_outlook_token(code, redirect_uri=redirect_uri)
    except Exception as exc:
        logger.warning("Outlook token exchange failed: %s", exc)
        raise HTTPException(status_code=400, detail="Outlook OAuth token exchange failed") from exc

    account_email = ""
    try:
        account_email = fetch_account_email(token["access_token"])
    except Exception:
        pass

    repository.store_outlook_token(user_id, encrypt_token_blob(token), account_email or None)

    exchange_code = create_oauth_exchange_code(
        account_email or user_id,
        user_id,
        "Outlook User",
        durable_store=repository.store_oauth_exchange_code,
    )
    deep_link_url = (
        f"{deep_link_base}{join_char}"
        + urlencode({"code": exchange_code, "status": "connected", "service": "outlook"})
    )
    from fastapi.responses import HTMLResponse
    safe_deep_link_url = html_escape(deep_link_url, quote=True)
    html = (
        "<!DOCTYPE html><html><head><meta charset=\"UTF-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">"
        "<title>SafeMail X Outlook</title>"
        f"<meta http-equiv=\"refresh\" content=\"3;url={safe_deep_link_url}\">"
        "<style>body{font-family:-apple-system,sans-serif;text-align:center;padding:60px;"
        "background:#0f172a;color:#e2e8f0}h2{color:#818cf8}p{color:#94a3b8}</style>"
        "</head><body>"
        "<h2>Outlook Connected!</h2>"
        "<p>Your Outlook inbox is now linked to SafeMail X AI.</p>"
        "<p>Returning to the app...</p>"
        f"<script>setTimeout(()=>window.location.href=\'{safe_deep_link_url}\',1000)</script>"
        "</body></html>"
    )
    return HTMLResponse(content=html)


@app.post("/api/outlook/categories/ensure")
def outlook_categories_ensure(_auth=Depends(require_auth)):
    _require_outlook_enabled()
    user_id = _user_id(_auth)
    conn = repository.get_outlook_connection(user_id)
    if not conn:
        raise HTTPException(status_code=409, detail="outlook_not_connected")
    if conn.get("status") == "reauth_required":
        raise HTTPException(status_code=409, detail="outlook_reauth_required")
    try:
        from server.outlook_graph import GraphClient
        from server.outlook_categories import ensure_safemailx_categories
        client = GraphClient(user_id, repository)
        result = ensure_safemailx_categories(client)
        repository.set_outlook_categories_ready(user_id, True)
        return {"status": "ok", "categories": result}
    except OutlookReauthRequired:
        raise HTTPException(status_code=409, detail="outlook_reauth_required")
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Category setup failed: {exc}") from exc


@app.post("/api/outlook/run-once")
def outlook_run_once(_auth=Depends(require_auth)):
    _require_outlook_enabled()
    user_id = _user_id(_auth)
    conn = repository.get_outlook_connection(user_id)
    if not conn:
        raise HTTPException(status_code=409, detail="outlook_not_connected")
    if conn.get("status") == "reauth_required":
        raise HTTPException(status_code=409, detail="outlook_reauth_required")
    try:
        from server.outlook_watcher import enqueue_labeled_outlook_messages
        count = enqueue_labeled_outlook_messages(
            user_id=user_id,
            repository=repository,
            scan_queue=scan_queue,
        )
    except OutlookReauthRequired:
        raise HTTPException(status_code=409, detail="outlook_reauth_required")
    except Exception as exc:
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=502, detail=f"Outlook polling failed: {exc}") from exc
    return {"status": "ok", "enqueued": count, "scanned_category": "SafeMail X Scan"}


@app.delete("/api/outlook/oauth/disconnect")
def outlook_oauth_disconnect(_auth=Depends(require_auth)):
    _require_outlook_enabled()
    user_id = _user_id(_auth)
    repository.delete_outlook_token(user_id)
    return {"status": "ok"}


# ─────────────────────────────────────────────────────────────────────────────

@app.get("/api/settings", response_model=SettingsResponse)
def get_settings(_auth=Depends(require_auth)):
    user_id = _user_id(_auth)
    rules = repository.get_trust_rules(user_id)
    if rules:
        return SettingsResponse(
            auto_trust_contacts=rules["auto_trust_contacts"],
            whitelist=rules["whitelist"],
            blacklist=rules["blacklist"]
        )
    return SettingsResponse()


@app.post("/api/settings", response_model=SettingsResponse)
def update_settings(payload: SettingsUpdateRequest, _auth=Depends(require_auth)):
    user_id = _user_id(_auth)
    rules = repository.get_trust_rules(user_id) or {
        "auto_trust_contacts": False,
        "whitelist": [],
        "blacklist": []
    }
    
    if payload.auto_trust_contacts is not None:
        rules["auto_trust_contacts"] = payload.auto_trust_contacts
    if payload.whitelist is not None:
        rules["whitelist"] = payload.whitelist
    if payload.blacklist is not None:
        rules["blacklist"] = payload.blacklist
        
    repository.save_trust_rules(
        user_id,
        rules["auto_trust_contacts"],
        rules["whitelist"],
        rules["blacklist"]
    )
    
    return SettingsResponse(
        auto_trust_contacts=rules["auto_trust_contacts"],
        whitelist=rules["whitelist"],
        blacklist=rules["blacklist"]
    )


# â”€â”€ Feature 5: Adaptive Trust Baseline API Endpoints â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

@app.get("/api/settings/adaptive-trust/data")
def get_adaptive_trust_data(_auth=Depends(require_auth)):
    """Return a summary of all trusted sender domains for the current user."""
    user_id = _user_id(_auth)
    if not FEATURE_ADAPTIVE_TRUST_ENABLED or not _ADAPTIVE_TRUST_APP_AVAILABLE:
        return {"enabled": False, "trusted_domains": [], "count": 0}
    entries = list_baseline_summary(user_id)
    return {"enabled": True, "trusted_domains": entries, "count": len(entries)}


@app.delete("/api/settings/adaptive-trust/data")
def clear_adaptive_trust_data(_auth=Depends(require_auth)):
    """Delete all adaptive trust baseline data for the current user."""
    user_id = _user_id(_auth)
    if not FEATURE_ADAPTIVE_TRUST_ENABLED or not _ADAPTIVE_TRUST_APP_AVAILABLE:
        return {"deleted": 0, "message": "Adaptive trust is disabled"}
    deleted = clear_all_baseline_data(user_id)
    return {"deleted": deleted, "message": f"Cleared {deleted} trusted domain record(s)"}


@app.post("/api/notifications/register", response_model=PushTokenResponse)
def register_push_token(payload: PushTokenRequest, _auth=Depends(require_auth)):
    user_id = _user_id(_auth)
    repository.upsert_push_token(payload.token, payload.platform, user_id=user_id)
    return PushTokenResponse(status="registered", token_count=len(repository.list_push_tokens(user_id=user_id)))


@app.post("/api/scans/{scan_id}/events-ticket")
def scan_events_ticket(scan_id: str, _auth=Depends(require_auth)):
    if repository.get_scan(scan_id, user_id=_user_id(_auth)) is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {"ticket": create_ws_ticket(_user_id(_auth), scan_id), "expires_in_seconds": 60}


@app.websocket("/api/scans/{scan_id}/events")
async def scan_events(websocket: WebSocket, scan_id: str):
    await websocket.accept()
    ticket = websocket.query_params.get("ticket")
    if not ticket:
        await websocket.close(code=1008)
        return
    try:
        user_id = consume_ws_ticket(ticket, scan_id)
        if not user_id:
            await websocket.close(code=1008)
            return
        scan = repository.get_scan(scan_id, user_id=user_id)
        if scan is None:
            await websocket.close(code=1008)
            return

        import asyncio

        async def stream_events():
            for stage in SCAN_STAGES:
                await websocket.send_json({
                    "scan_id": scan_id,
                    "event": "stage_completed",
                    "stage": stage,
                    "message": f"{stage.replace('_', ' ').title()} completed",
                    "payload": {},
                })
            await websocket.send_json({"scan_id": scan_id, "event": "scan_completed"})

        await asyncio.wait_for(stream_events(), timeout=WS_MAX_SECONDS)
    except Exception:
        await websocket.close(code=1008)
        return
    await websocket.close()


def _safe_oauth_return_url(return_url: str | None) -> str:
    candidate = (return_url or "safemailxai://oauth-callback").strip()
    parsed = urlparse(candidate)

    # Mobile deep-link scheme — always allowed
    if parsed.scheme == "safemailxai":
        if (
            parsed.username
            or parsed.password
            or parsed.fragment
            or parsed.query
            or parsed.netloc not in {"", "oauth-callback"}
            or parsed.path not in {"", "/", "/oauth-callback"}
        ):
            raise HTTPException(status_code=400, detail="Unsupported OAuth return URL")
        return candidate

    # Web HTTP/HTTPS return URLs — allow localhost and the production domain
    ALLOWED_WEB_HOSTS = {
        "localhost",
        "127.0.0.1",
        "safemailx-ai.onrender.com",
        "safemailx-ai-production.up.railway.app",
    }
    if parsed.scheme in {"http", "https"} and parsed.hostname in ALLOWED_WEB_HOSTS:
        # Block credentials or fragments in redirect URL
        if parsed.username or parsed.password or parsed.fragment:
            raise HTTPException(status_code=400, detail="Unsupported OAuth return URL")
        # Only allow known web paths (query strings like ?tab=email are fine)
        allowed_paths = {"/auth/callback", "/auth/login", "/dashboard", "/scan", "/settings"}
        if not any(parsed.path.startswith(p) for p in allowed_paths):
            raise HTTPException(status_code=400, detail="Unsupported OAuth return URL path")
        return candidate

    raise HTTPException(status_code=400, detail="Unsupported OAuth return URL")


def _oauth_redirect_uri_for_request(request: Request) -> str:
    configured = GMAIL_OAUTH_REDIRECT_URI
    configured_host = urlparse(configured).hostname if configured else None
    if configured_host not in {"127.0.0.1", "localhost"}:
        return configured
    return str(request.base_url).rstrip("/") + "/api/gmail/oauth/callback"


@app.get("/api/gmail/oauth/start", response_model=GmailOAuthStartResponse)
def gmail_oauth_start(request: Request, return_url: str | None = Query(None), _auth=Depends(require_auth)):
    return_url = _safe_oauth_return_url(return_url)
    redirect_uri = _oauth_redirect_uri_for_request(request)
    state = create_signed_token({
        "sub": _auth.get("sub", "local"),
        "uid": _user_id(_auth),
        "oauth_redirect_uri": redirect_uri,
        "purpose": "gmail",
        "return_url": return_url,
    })
    return GmailOAuthStartResponse(
        authorization_url=build_authorization_url(state, redirect_uri=redirect_uri),
        redirect_uri=redirect_uri,
    )


@app.get("/api/auth/google/start")
def auth_google_start(request: Request, return_url: str | None = Query(None)):
    return_url = _safe_oauth_return_url(return_url)
    base_uri = _oauth_redirect_uri_for_request(request).replace("/api/gmail/oauth/callback", "")
    redirect_uri = f"{base_uri}/api/auth/google/callback"
    state = create_signed_token({
        "sub": "guest",
        "uid": "temp_guest",
        "oauth_redirect_uri": redirect_uri,
        "purpose": "auth",
        "return_url": return_url,
    })
    auth_scopes = [
        "openid",
        "https://www.googleapis.com/auth/userinfo.email",
        "https://www.googleapis.com/auth/userinfo.profile",
    ]
    auth_url = build_authorization_url(state, redirect_uri=redirect_uri, scopes=auth_scopes, credentials_path=SIGNIN_CREDENTIALS_PATH, force_consent=False)
    return {"authorization_url": auth_url, "redirect_uri": redirect_uri}


@app.get("/api/gmail/oauth/callback")
@app.get("/api/auth/google/callback")
def auth_google_callback(code: str = Query(...), state: str = Query(...)):
    payload = verify_access_token(state)
    if not consume_oauth_state(payload):
        raise HTTPException(status_code=401, detail="Invalid or expired OAuth state")
    user_id = payload.get("uid")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid OAuth state")

    purpose = payload.get("purpose", "auth")
    if purpose not in {"auth", "gmail", "backup"}:
        raise HTTPException(status_code=401, detail="Invalid OAuth state")
    redirect_uri = payload.get("oauth_redirect_uri") or GMAIL_OAUTH_REDIRECT_URI

    backup_scopes = [
        "openid",
        "https://www.googleapis.com/auth/userinfo.email",
        "https://www.googleapis.com/auth/userinfo.profile",
        "https://www.googleapis.com/auth/drive.file",
    ]

    auth_scopes = [
        "openid",
        "https://www.googleapis.com/auth/userinfo.email",
        "https://www.googleapis.com/auth/userinfo.profile",
    ]

    try:
        if purpose == "backup":
            creds = exchange_code_for_token(code, state, redirect_uri=redirect_uri, scopes=backup_scopes)
        elif purpose == "auth":
            creds = exchange_code_for_token(code, state, redirect_uri=redirect_uri, scopes=auth_scopes, credentials_path=SIGNIN_CREDENTIALS_PATH)
        else:
            creds = exchange_code_for_token(code, state, redirect_uri=redirect_uri)
    except Exception as exc:
        logger.warning("OAuth token exchange failed for purpose=%s", purpose)
        raise HTTPException(status_code=400, detail="OAuth token exchange failed") from exc

    if purpose == "gmail":
        # Gmail-only tokens don't have userinfo scopes, just store the token directly
        repository.store_gmail_token(user_id, encode_credentials(creds))
        email = payload.get("sub", "")
        name = "User"
    elif purpose in ("backup", "auth"):
        from googleapiclient.discovery import build
        user_info_service = build("oauth2", "v2", credentials=creds)
        user_info = user_info_service.userinfo().get().execute()
        email = user_info.get("email")
        name = user_info.get("name", "User")

        user = repository.get_user_by_email(email)
        if not user:
            import uuid
            print(
                f"[AUTH] Creating new user record for {email} via Google OAuth "
                "(new account; no credential or token data logged)"
            )
            user_id = repository.create_user(
                email=email,
                password_hash="google-oauth-user-" + str(uuid.uuid4()),
                salt="google"
            )
        else:
            user_id = user["id"]

        if purpose == "backup":
            # Store backup token in database
            repository.store_backup_token(user_id, email, name, encode_credentials(creds))
            
            # Trigger initial sync in the background
            from server.google_backup import GoogleBackupService
            import threading
            backup_svc = GoogleBackupService(repository)
            threading.Thread(target=backup_svc.sync_scans_to_drive, args=(user_id,), daemon=True).start()

    exchange_code = create_oauth_exchange_code(
        email,
        user_id,
        name,
        durable_store=repository.store_oauth_exchange_code,
    )
    deep_link_base = _safe_oauth_return_url(payload.get("return_url"))
    join_char = "&" if "?" in deep_link_base else "?"
    
    if purpose == "auth":
        deep_link_url = f"{deep_link_base}{join_char}{urlencode({'code': exchange_code})}"
        title_text = "SafeMail X AI Authenticated"
        header_text = "Signed In Successfully!"
        body_text = f"Welcome, {name}! You have successfully signed in as {email}."
    elif purpose == "backup":
        deep_link_url = f"{deep_link_base}{join_char}{urlencode({'code': exchange_code, 'status': 'connected', 'service': 'backup'})}"
        title_text = "SafeMail X AI Cloud Backup"
        header_text = "Backup Activated!"
        body_text = f"Welcome, {name}! Your SafeMail X AI reports and analysis history are now securely synced to {email}."
    else: # gmail
        deep_link_url = f"{deep_link_base}{join_char}{urlencode({'code': exchange_code, 'status': 'connected', 'service': 'gmail'})}"
        title_text = "SafeMail X AI Gmail Sync"
        header_text = "Gmail Connected!"
        body_text = f"Welcome, {name}! SafeMail X AI is now successfully configured to scan and secure your Gmail inbox at {email}."

    from fastapi.responses import HTMLResponse
    safe_deep_link_url = html_escape(deep_link_url, quote=True)
    return HTMLResponse(content=f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>{title_text}</title>
        <style>
            body {{
                background-color: #000000;
                color: #f2eafd;
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
                display: flex;
                justify-content: center;
                align-items: center;
                height: 100vh;
                margin: 0;
            }}
            .card {{
                background: rgba(255, 255, 255, 0.03);
                border: 1px solid rgba(0, 240, 255, 0.16);
                border-radius: 20px;
                padding: 40px;
                text-align: center;
                max-width: 400px;
                box-shadow: 0 16px 20px rgba(0,0,0,0.8);
                backdrop-filter: blur(20px);
            }}
            .icon {{
                font-size: 48px;
                color: #6fd9b8;
                margin-bottom: 20px;
            }}
            h1 {{
                font-size: 22px;
                margin-bottom: 10px;
                font-weight: 700;
                letter-spacing: 0.5px;
            }}
            p {{
                color: #83808c;
                font-size: 14px;
                line-height: 1.6;
                margin-bottom: 30px;
            }}
            .btn {{
                background: #3b41bf;
                color: white;
                border: none;
                padding: 12px 30px;
                border-radius: 12px;
                font-weight: 600;
                cursor: pointer;
                text-decoration: none;
                display: inline-block;
            }}
        </style>
    </head>
    <body>
        <div class="card">
            <div class="icon">&#10004;</div>
            <h1>{header_text}</h1>
            <p>{html_escape(body_text)}</p>
            <p style="color: #6fd9b8; font-size: 12px; margin-top: -15px; margin-bottom: 25px;">Redirecting back to app...</p>
            <a class="btn" href="{safe_deep_link_url}" id="redirect-link">Return to App</a>
        </div>
        <script>
            window.onload = function() {{
                setTimeout(function() {{
                    var link = document.getElementById('redirect-link');
                    if (link) link.click();
                }}, 800);
            }};
        </script>
    </body>
    </html>
    """)


@app.post("/api/gmail/labels/ensure")
def gmail_labels_ensure(_auth=Depends(require_auth)):
    user_id = _user_id(_auth)
    token_blob = repository.get_gmail_token(user_id)
    if not token_blob:
        raise HTTPException(status_code=400, detail="Gmail is not connected")
    service = build_gmail_service_from_blob(token_blob)
    if ensure_safemailx_labels is None:
        raise HTTPException(status_code=501, detail="Gmail labels module not available")
    labels = ensure_safemailx_labels(service)
    return {
        "privacy_mode": "label_only",
        "labels": {key: value["name"] for key, value in labels.items()},
    }


@app.post("/api/scans/sms", response_model=ScanDetail)
def scan_sms(payload: ManualSmsScanRequest, _auth=Depends(require_auth)):
    user_id = _user_id(_auth)
    sender = payload.sender_number or "Unknown"
    subject = f"SMS from {sender}"
    body_text = payload.text
    queued_id = repository.create_queued_scan(
        subject=subject, sender=sender, user_id=user_id,
        evidence={"status": "queued", "source": "sms"},
    )
    try:
        scan_queue.enqueue({
            "type": "manual_text",
            "scan_id": queued_id,
            "user_id": user_id,
            "subject": subject,
            "sender": sender,
            "body": body_text,
            "source_type": "sms",
            "scan_mode": settings_state.scan_mode,
        })
    except QueueUnavailable as exc:
        repository.fail_scan(queued_id, f"Redis queue unavailable: {exc}")
        raise HTTPException(status_code=503, detail="Scan queue unavailable") from exc
    scan = repository.get_scan(queued_id, user_id=user_id)
    if scan is None:
        raise HTTPException(status_code=500, detail="Queued SMS scan was not persisted")
    return scan


@app.post("/api/scans/url", response_model=ScanDetail)
def scan_url(payload: UrlScanRequest, _auth=Depends(require_auth)):
    user_id = _user_id(_auth)
    url_str = str(payload.url)
    if not is_safe_external_url(url_str):
        raise HTTPException(status_code=400, detail="Only safe public HTTP(S) URLs can be scanned")
    subject = f"URL Scan: {url_str[:80]}"
    sender = "url_checker"
    queued_id = repository.create_queued_scan(
        subject=subject, sender=sender, user_id=user_id,
        evidence={"status": "queued", "source": "url"},
    )
    try:
        scan_queue.enqueue({
            "type": "manual_text",
            "scan_id": queued_id,
            "user_id": user_id,
            "subject": subject,
            "sender": sender,
            "body": f"Please analyze this URL for threats: {url_str}",
            "source_type": "url",
            "scan_mode": settings_state.scan_mode,
        })
    except QueueUnavailable as exc:
        repository.fail_scan(queued_id, f"Redis queue unavailable: {exc}")
        raise HTTPException(status_code=503, detail="Scan queue unavailable") from exc
    scan = repository.get_scan(queued_id, user_id=user_id)
    if scan is None:
        raise HTTPException(status_code=500, detail="Queued URL scan was not persisted")
    return scan


@app.get("/api/notifications/preferences", response_model=NotificationPreferences)
def get_notification_preferences(_auth=Depends(require_auth)):
    prefs = repository.get_notification_preferences(_user_id(_auth))
    if prefs is None:
        return NotificationPreferences(critical_alerts=True, weekly_summary=True)
    return NotificationPreferences(**prefs)


@app.put("/api/notifications/preferences", response_model=NotificationPreferences)
def update_notification_preferences(payload: NotificationPreferences, _auth=Depends(require_auth)):
    user_id = _user_id(_auth)
    repository.upsert_notification_preferences(
        user_id=user_id,
        critical_alerts=payload.critical_alerts,
        weekly_summary=payload.weekly_summary,
    )
    prefs = repository.get_notification_preferences(user_id)
    if prefs is None:
        return NotificationPreferences(critical_alerts=True, weekly_summary=True)
    return NotificationPreferences(**prefs)


@app.post("/api/instant/sms", response_model=InstantScanResult)
def instant_scan_sms(payload: InstantSmsScanRequest, _auth=Depends(require_auth)):
    return inline_scan_service.scan_sms(payload, _user_id(_auth))

@app.post("/api/instant/url", response_model=InstantScanResult)
def instant_scan_url(payload: InstantUrlScanRequest, _auth=Depends(require_auth)):
    url_str = str(payload.url).strip()
    if not url_str.startswith(("http://", "https://")):
        url_str = "https://" + url_str
    if not is_safe_external_url(url_str):
        raise HTTPException(status_code=400, detail="Only safe public HTTP(S) URLs can be scanned")
    payload.url = url_str
    return inline_scan_service.scan_url(payload, _user_id(_auth))

@app.post("/api/instant/file", response_model=InstantScanResult)
async def instant_scan_file(
    file: UploadFile = File(...),
    scan_mode: str = Form("balanced"),
    _auth=Depends(require_auth)
):
    if scan_mode not in {"strict", "balanced", "fast"}:
        raise HTTPException(status_code=422, detail="Invalid scan_mode")
    file_bytes = await _read_upload_with_limit(file)
    if not file_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    if len(file_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds size limit")
    try:
        validate_upload_bytes(file.filename or "upload.bin", file_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return inline_scan_service.scan_file(
        file.filename or "upload.bin",
        file.content_type or "application/octet-stream",
        file_bytes,
        _user_id(_auth),
        scan_mode=scan_mode,
    )


@app.post("/api/instant/email", response_model=InstantScanResult)
def instant_scan_email(payload: InstantEmailScanRequest, _auth=Depends(require_auth)):
    """Instantly scan an email body using Qwen 3 + rule engine.
    Use this for manual email submission from the Scan Center.
    Gmail-connected scans go through the worker queue (/api/gmail/run-once).
    """
    return inline_scan_service.scan_email(payload, _user_id(_auth))



@app.post("/api/instant/aadhaar", response_model=AadhaarDecodeResponse)
async def instant_decode_aadhaar(
    payload: AadhaarDecodeRequest,
    _auth=Depends(require_auth)
):
    """
    Decode an Aadhaar Secure QR code payload.

    The frontend passes the raw decimal string returned by the device QR
    scanner. This endpoint uses the same algorithm as pyaadhaar (stdlib
    zlib gzip + ISO-8859-1 field decode) to extract demographic data.

    Privacy: The decoded data is NEVER stored. It is computed in-memory
    and returned immediately. No PII is written to any database or log.
    """
    import logging
    _logger = logging.getLogger("AADHAAR_ENDPOINT")

    qr_data = (payload.qr_data or "").strip()
    if not qr_data:
        return AadhaarDecodeResponse(success=False, error="qr_data is required")
    if not qr_data.isdigit():
        return AadhaarDecodeResponse(success=False, error="Not a numeric Aadhaar QR payload")
    if len(qr_data) < 50:
        return AadhaarDecodeResponse(success=False, error="Payload too short to be a valid Aadhaar Secure QR")

    try:
        from engines.aadhaar_decoder import decode_aadhaar_secure_qr
        result = decode_aadhaar_secure_qr(qr_data)
    except Exception as e:
        _logger.error("[AADHAAR] Decode error: %s", e)
        return AadhaarDecodeResponse(success=False, error=f"Decoder error: {e}")

    if not result.get("success"):
        return AadhaarDecodeResponse(success=False, error=result.get("error", "Unknown decode error"))

    addr_raw = result.get("address", {})
    return AadhaarDecodeResponse(
        success=True,
        name=result.get("name", ""),
        dob=result.get("dob", ""),
        gender=result.get("gender", ""),
        uid_last4=result.get("uid_last4", ""),
        address=AadhaarAddressResponse(
            careOf=addr_raw.get("careOf", ""),
            district=addr_raw.get("district", ""),
            house=addr_raw.get("house", ""),
            locality=addr_raw.get("locality", ""),
            pincode=addr_raw.get("pincode", ""),
            state=addr_raw.get("state", ""),
            street=addr_raw.get("street", ""),
            vtc=addr_raw.get("vtc", ""),
        ),
        email_linked=result.get("email_linked", False),
        mobile_linked=result.get("mobile_linked", False),
        format=result.get("format", "SECURE_QR"),
        signature_valid=result.get("signature_valid", None),
        photo_base64=result.get("photo_base64"),
    )


@app.post("/api/instant/qr", response_model=QRScanResponse)
async def instant_scan_qr(
    file: UploadFile = File(...),
    _auth=Depends(require_auth)
):
    """Decode QR codes from an uploaded image and analyze any embedded URLs
    for phishing. Also detects UPI payment QR scams (India-specific)."""
    import logging
    logger = logging.getLogger("QR_ENDPOINT")

    file_bytes = await _read_upload_with_limit(file)
    if not file_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    if len(file_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds size limit")

    # -- Decode QR codes --
    try:
        from engines.qr_analyzer import analyze_qr_from_bytes
        from utils.config import FEATURE_QR_DETECTION_ENABLED
    except ImportError:
        raise HTTPException(status_code=501, detail="QR analyzer not available on this server")

    if not FEATURE_QR_DETECTION_ENABLED:
        raise HTTPException(status_code=501, detail="QR detection feature is disabled")

    suffix = "." + (file.filename or "image.png").rsplit(".", 1)[-1] if file.filename else ".png"
    qr_result = analyze_qr_from_bytes(file_bytes, suffix=suffix)

    if qr_result["qr_codes_found"] == 0:
        return QRScanResponse(
            qr_codes_found=0,
            summary="No QR code detected in this image. Try pointing the camera directly at the QR code.",
        )

    decoded = qr_result["qr_decoded_payloads"]
    urls = qr_result["qr_urls"]
    non_urls = [p for p in decoded if p not in urls]

    # -- Detect UPI payment QR (India scam vector) --
    is_upi = False
    upi_details: dict | None = None
    for payload in decoded:
        if payload.lower().startswith("upi://pay"):
            is_upi = True
            # Parse UPI params
            try:
                from urllib.parse import urlparse, parse_qs
                parsed = urlparse(payload)
                params = parse_qs(parsed.query)
                upi_details = {
                    "raw": payload,
                    "payee_name": params.get("pn", ["Unknown"])[0],
                    "payee_vpa": params.get("pa", ["Unknown"])[0],
                    "amount": params.get("am", [None])[0],
                    "note": params.get("tn", [None])[0],
                }
            except Exception:
                upi_details = {"raw": payload}
            break

    # -- Analyze each URL for phishing --
    url_verdicts: list[QRUrlVerdict] = []
    max_risk = 0.0

    for url in urls:
        try:
            scan_result = inline_scan_service.scan_url(
                type("Req", (), {"url": url, "scan_mode": "balanced"})(),
                _user_id(_auth),
            )
            verdict_str = scan_result.verdict
            risk = scan_result.risk_score / 100.0  # normalize 0-100 → 0-1
            summary = scan_result.summary or ""
        except Exception as exc:
            logger.warning("[QR] URL scan failed for %s: %s", url, exc)
            verdict_str = "unknown"
            risk = 0.3
            summary = "Could not analyze this URL"

        url_verdicts.append(QRUrlVerdict(
            url=url,
            verdict=verdict_str,
            risk_score=round(risk, 3),
            summary=summary,
        ))
        max_risk = max(max_risk, risk)

    # -- UPI scam scoring --
    if is_upi:
        max_risk = max(max_risk, 0.65)
        url_verdicts.append(QRUrlVerdict(
            url=upi_details.get("raw", "upi://pay") if upi_details else "upi://pay",
            verdict="suspicious",
            risk_score=0.65,
            summary=f"UPI payment QR detected. Payee: {upi_details.get('payee_name', '?')} ({upi_details.get('payee_vpa', '?')})"
                    + (f", Amount: Rs.{upi_details['amount']}" if upi_details and upi_details.get('amount') else "")
                    + ". Never scan & pay QR codes from unknown callers.",
        ))

    # -- Overall verdict --
    if max_risk >= 0.7:
        overall = "dangerous"
        summary = "DANGER: This QR code contains a phishing or scam link. Do NOT open the URL."
    elif max_risk >= 0.35:
        overall = "suspicious"
        summary = "WARNING: This QR code looks suspicious. Verify the source before proceeding."
        if is_upi:
            summary = "WARNING: This is a payment QR code. Never pay via QR from unknown sources."
    elif len(urls) > 0 or is_upi:
        overall = "safe"
        summary = "This QR code appears safe, but always verify the destination before entering personal info."
    else:
        overall = "safe"
        summary = f"QR code contains non-URL data: {', '.join(non_urls[:3])}"

    return QRScanResponse(
        qr_codes_found=qr_result["qr_codes_found"],
        decoded_payloads=decoded,
        urls_found=urls,
        non_url_payloads=non_urls,
        url_verdicts=url_verdicts,
        overall_verdict=overall,
        overall_risk_score=round(max_risk, 3),
        summary=summary,
        is_upi_payment=is_upi,
        upi_details=upi_details,
    )


@app.post("/api/voice/analyze-call", response_model=CallAnalysisResponse)
async def analyze_call_description(
    input_mode: str = Form(...),
    audio: Optional[UploadFile] = File(None),
    org_claimed: str = Form(""),
    actions_requested: str = Form("[]"),
    warning_phrases: str = Form("[]"),
    transcript: str = Form(""),   # Direct transcript from on-device STT (Speak It mode)
    _auth=Depends(require_auth)
):
    """
    Hold + Describe: Analyze a suspicious phone call.
    Supports three input modes:
    - voice: User records a 20-second voice description (Whisper transcribes)
    - transcript: On-device STT transcript sent directly (no audio upload)
    - structured: User taps checkboxes describing what happened
    """
    from utils.config import FEATURE_CALL_ANALYSIS_ENABLED
    if not FEATURE_CALL_ANALYSIS_ENABLED:
        raise HTTPException(status_code=503, detail="Call analysis feature is disabled.")

    import json as _json
    try:
        actions = _json.loads(actions_requested) if actions_requested else []
        phrases = _json.loads(warning_phrases) if warning_phrases else []
    except Exception:
        actions = []
        phrases = []

    final_transcript = ""

    # Path A: Voice recording → Whisper transcription
    if input_mode == "voice" and audio is not None:
        audio_bytes = await audio.read()
        if len(audio_bytes) > 5 * 1024 * 1024:  # 5MB limit
            raise HTTPException(status_code=413, detail="Audio file too large. Max 5MB.")
        if len(audio_bytes) < 500:  # Too small = empty recording
            raise HTTPException(status_code=422, detail="Audio recording is too short or empty. Please use structured input instead.")
        try:
            from engines.vishing_analyzer import transcribe_voice_description
            result = transcribe_voice_description(audio_bytes, filename=audio.filename or "description.wav")
            if result.get("success"):
                final_transcript = result.get("transcript", "")
            else:
                # Transcription failed — fall back to structured if we have it
                if not org_claimed and not actions:
                    raise HTTPException(status_code=422, detail="Voice transcription failed. Please use the tap form instead.")
        except ImportError:
            if not org_claimed and not actions:
                raise HTTPException(status_code=503, detail="Transcription service unavailable. Please use structured input.")

    # Path B: On-device STT transcript (Speak It mode — no audio upload needed)
    elif input_mode == "transcript":
        cleaned = transcript.strip()
        if not cleaned:
            raise HTTPException(status_code=422, detail="Transcript is empty. Please speak clearly and try again.")
        final_transcript = cleaned

    # Path C: Structured input — transcript will be built by engine from form fields
    elif input_mode == "structured":
        if not org_claimed and not actions and not phrases:
            raise HTTPException(status_code=422, detail="Please select at least one option.")

    else:
        raise HTTPException(status_code=422, detail="Invalid input_mode. Use 'voice', 'transcript', or 'structured'.")

    from engines.scam_intelligence_engine import analyze as scam_analyze
    result = scam_analyze({
        "transcript": final_transcript,
        "org_claimed": org_claimed,
        "actions_requested": actions,
        "warning_phrases": phrases,
        "input_mode": input_mode,
    })

    return CallAnalysisResponse(**result)


MYMEMORY_LANG_MAP = {
    "hi": "hi-IN",
    "bn": "bn-IN",
    "te": "te-IN",
    "mr": "mr-IN",
    "ta": "ta-IN",
    "ur": "ur-PK",
    "gu": "gu-IN",
    "kn": "kn-IN",
    "ml": "ml-IN",
    "pa": "pa-IN",
    "or": "or-IN",
}

# MyMemory free unauthenticated API: 500 chars MAX per request (no API key)
_MYMEMORY_URL = "https://api.mymemory.translated.net/get"
# Google Translate public endpoint: ~15 KB per request, no key needed
_GTRANS_URL = "https://translate.googleapis.com/translate_a/single"

_TRANSLATE_TIMEOUT = 15.0  # seconds per attempt

# Strings that MyMemory returns instead of a translation (errors / quota notices)
_MYMEMORY_REJECTED = ("MYMEMORY WARNING", "QUERY LENGTH LIMIT", "PLEASE SELECT")


async def _gtrans_translate(text: str, target: str):
    """
    PRIMARY translator: Google Translate public endpoint.
    Handles the full text in one shot (~15 KB limit). No API key required.
    Returns translated string, or None on failure.
    """
    import httpx
    params = {"client": "gtx", "sl": "en", "tl": target, "dt": "t", "q": text}
    async with httpx.AsyncClient(timeout=_TRANSLATE_TIMEOUT) as client:
        r = await client.get(_GTRANS_URL, params=params)
        r.raise_for_status()
        data = r.json()
        # Response: [ [ ["translated","original",...], ... ], ... ]
        parts = [chunk[0] for chunk in data[0] if chunk and chunk[0]]
        result = "".join(parts).strip()
        return result if result else None


async def _mymemory_translate_chunk(text: str, target: str):
    """
    FALLBACK translator: MyMemory REST API (500-char free limit per request).
    Only call this with pre-chunked text of at most 480 chars.
    Returns translated string, or None on error/quota message.
    """
    import httpx
    mm_target = MYMEMORY_LANG_MAP.get(target, "{}-{}".format(target, target.upper()))
    params = {"q": text, "langpair": "en-US|{}".format(mm_target)}
    async with httpx.AsyncClient(timeout=_TRANSLATE_TIMEOUT) as client:
        r = await client.get(_MYMEMORY_URL, params=params)
        r.raise_for_status()
        data = r.json()
        translated = data.get("responseData", {}).get("translatedText", "")
        # Reject quota/error strings MyMemory returns in the translated field
        if translated and not any(translated.upper().startswith(w) for w in _MYMEMORY_REJECTED):
            return translated
    return None


def _chunk_text(text: str, max_chars: int) -> list:
    """
    Split text into chunks of at most max_chars characters.
    Splits at paragraph boundaries (\n\n) first, then at sentence boundaries.
    """
    if len(text) <= max_chars:
        return [text]
    chunks, current = [], ""
    for para in text.split("\n\n"):
        if len(current) + len(para) + 2 <= max_chars:
            current = (current + "\n\n" + para).lstrip("\n")
        else:
            if current:
                chunks.append(current)
            if len(para) > max_chars:
                # Para too long: split at sentences
                for sentence in para.replace(". ", ".\n").split("\n"):
                    if len(current) + len(sentence) + 1 <= max_chars:
                        current = (current + " " + sentence).strip()
                    else:
                        if current:
                            chunks.append(current)
                        current = sentence[:max_chars]
            else:
                current = para
    if current:
        chunks.append(current)
    return chunks


@app.post("/api/translate")
async def translate_text(request: Request):
    """
    Translate English text to a supported Indian language.
    Body: {"text": "...", "target_lang": "hi"}

    Priority:
      1. Google Translate (primary) - full text, no char-limit issues
      2. MyMemory in 480-char chunks (fallback) - if Google fails
      3. Return original text unchanged (never 500)
    """
    _log = logging.getLogger("TRANSLATE")
    data = {}
    try:
        data = await request.json()
    except Exception:
        pass

    text = data.get("text", "").strip() if isinstance(data, dict) else ""
    target_lang = data.get("target_lang", "hi").lower().strip() if isinstance(data, dict) else "hi"

    if not text or target_lang == "en":
        return {"translated_text": text}

    # 1. Primary: Google Translate
    try:
        translated = await _gtrans_translate(text, target_lang)
        if translated:
            _log.info("TRANSLATE Google OK: lang=%s chars=%d->%d", target_lang, len(text), len(translated))
            return {"translated_text": translated}
    except Exception as e:
        _log.warning("TRANSLATE Google failed: lang=%s err=%s", target_lang, e)

    # 2. Fallback: MyMemory in 480-char chunks
    try:
        chunks = _chunk_text(text, max_chars=480)
        translated_parts = []
        for chunk in chunks:
            part = await _mymemory_translate_chunk(chunk, target_lang)
            translated_parts.append(part if part else chunk)  # keep original on chunk failure
        result = "\n\n".join(translated_parts)
        if result and result != text:
            _log.info("TRANSLATE MyMemory OK: lang=%s chunks=%d", target_lang, len(chunks))
            return {"translated_text": result}
    except Exception as e:
        _log.warning("TRANSLATE MyMemory fallback failed: lang=%s err=%s", target_lang, e)

    # 3. Last resort: return original unchanged (never return 500)
    _log.error("TRANSLATE all methods failed for lang=%s - returning original", target_lang)
    return {"translated_text": text}


import urllib.request
import xml.etree.ElementTree as ET

@app.get("/api/threat-bulletin")
def get_threat_bulletin():
    try:
        url = "https://feeds.feedburner.com/TheHackersNews"
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=5) as response:
            xml_data = response.read()
        root = ET.fromstring(xml_data)
        items = []
        for item in root.findall('.//item')[:10]:
            title = item.findtext('title', '')
            link = item.findtext('link', '')
            if title and link:
                items.append({"title": title, "link": link})
        return {"items": items}
    except Exception:
        return {"items": []}


@app.get("/api/backup/oauth/status")
def backup_oauth_status(_auth=Depends(require_auth)):
    user_id = _user_id(_auth)
    token = repository.get_backup_token(user_id) if hasattr(repository, 'get_backup_token') else None
    if token:
        return {"connected": True, "email": token.get("email"), "name": token.get("name"), "last_sync": token.get("last_sync")}
    return {"connected": False, "email": None, "name": None, "last_sync": None}


@app.get("/api/backup/oauth/start", response_model=GmailOAuthStartResponse)
def backup_oauth_start(request: Request, return_url: str | None = Query(None), _auth=Depends(require_auth)):
    return_url = _safe_oauth_return_url(return_url)
    base_uri = _oauth_redirect_uri_for_request(request).replace("/api/gmail/oauth/callback", "")
    redirect_uri = f"{base_uri}/api/auth/google/callback"
    state = create_signed_token({
        "sub": _auth.get("sub", "local"),
        "uid": _user_id(_auth),
        "oauth_redirect_uri": redirect_uri,
        "purpose": "backup",
        "return_url": return_url,
    })
    backup_scopes = [
        "openid",
        "https://www.googleapis.com/auth/userinfo.email",
        "https://www.googleapis.com/auth/userinfo.profile",
        "https://www.googleapis.com/auth/drive.file",
    ]
    return GmailOAuthStartResponse(
        authorization_url=build_authorization_url(
            state,
            redirect_uri=redirect_uri,
            scopes=backup_scopes,
            credentials_path=SIGNIN_CREDENTIALS_PATH,
            force_consent=True,
        ),
        redirect_uri=redirect_uri,
    )


@app.post("/api/backup/sync")
def backup_sync(_auth=Depends(require_auth)):
    user_id = _user_id(_auth)
    token = repository.get_backup_token(user_id) if hasattr(repository, "get_backup_token") else None
    if not token:
        raise HTTPException(status_code=400, detail="Google Drive backup is not connected")
    from server.google_backup import GoogleBackupService
    backup_svc = GoogleBackupService(repository)
    return backup_svc.sync_scans_to_drive(user_id)


@app.post("/api/backup/oauth/disconnect")
def backup_oauth_disconnect(_auth=Depends(require_auth)):
    user_id = _user_id(_auth)
    if hasattr(repository, "delete_backup_token"):
        repository.delete_backup_token(user_id)
    return {"status": "disconnected"}


from server.google_contacts import exchange_code_for_token as gc_exchange_code_for_token, fetch_user_info, fetch_contacts, router as contacts_router
app.include_router(contacts_router)

@app.get("/api/auth/google-contacts/callback")
async def google_contacts_callback(code: str, state: str = None):
    # This callback doesn't have the user's JWT because it's a redirect from Google
    # For a real implementation, 'state' would contain the JWT or session token to identify the user.
    # In this local version, we assume user_id="local" or extract it from state if we set it.
    user_id = "local"
    if state and state.startswith("user_"):
        user_id = state.replace("user_", "")
        
    try:
        token_data = await gc_exchange_code_for_token(code)
        access_token = token_data.get("access_token")
        
        # Get user profile
        user_info = await fetch_user_info(access_token)
        email = user_info.get("email", "")
        name = user_info.get("name", "User")
        
        # Store the token (in a real app, securely encrypt it!)
        import json
        repository.store_google_contacts_token(user_id, email, name, json.dumps(token_data))
        
        # We can also fetch their contacts immediately to populate the cache/whitelist
        # but that can be done asynchronously. For now we just return success.
        
        return fastapi.responses.RedirectResponse(url="http://localhost:3000/settings?contacts_connected=true")
    except Exception as exc:
        return fastapi.responses.RedirectResponse(url=f"http://localhost:3000/settings?contacts_error=failed")

@app.delete("/api/auth/google-contacts")
def disconnect_google_contacts(_auth=Depends(require_auth)):
    user_id = _user_id(_auth)
    repository.delete_google_contacts_token(user_id)
    return {"status": "ok"}

@app.get("/api/auth/google-contacts/status")
def google_contacts_status(_auth=Depends(require_auth)):
    user_id = _user_id(_auth)
    record = repository.get_google_contacts_token(user_id)
    return {"connected": record is not None, "email": record["email"] if record else None}


# ===========================================================================
# Feature: SMS Bot Integration — WhatsApp (Twilio) + Telegram Webhooks
# All new routes are /api/webhooks/* and are fully additive.
# Existing routes are untouched.
# ===========================================================================

try:
    from server.sms_webhook_handler import handle_whatsapp_webhook, handle_telegram_webhook, register_telegram_webhook
    from server.settings import FEATURE_WHATSAPP_BOT_ENABLED, FEATURE_TELEGRAM_BOT_ENABLED, BACKEND_URL
    _SMS_BOT_AVAILABLE = True
except ImportError:
    _SMS_BOT_AVAILABLE = False
    FEATURE_WHATSAPP_BOT_ENABLED = False
    FEATURE_TELEGRAM_BOT_ENABLED = False


@app.on_event("startup")
def _register_telegram_webhook_on_startup():
    """Register Telegram webhook URL with BotFather on every cold start."""
    if not _SMS_BOT_AVAILABLE or not FEATURE_TELEGRAM_BOT_ENABLED:
        return
    import threading as _threading
    _threading.Thread(
        target=register_telegram_webhook,
        args=(BACKEND_URL,),
        daemon=True,
        name="telegram-webhook-reg",
    ).start()


@app.post("/api/webhooks/whatsapp", include_in_schema=False)
async def whatsapp_webhook(request: Request):
    """
    Inbound WhatsApp messages via Twilio.
    Twilio sends application/x-www-form-urlencoded POST.
    Always returns TwiML XML (200 OK) — never 4xx/5xx to Twilio.
    """
    from fastapi.responses import Response as _Response
    if not _SMS_BOT_AVAILABLE or not FEATURE_WHATSAPP_BOT_ENABLED:
        return _Response(
            content='<?xml version="1.0"?><Response></Response>',
            media_type="application/xml",
        )
    form_data = dict(await request.form())
    form_str = {k: str(v) for k, v in form_data.items()}
    x_sig = request.headers.get("X-Twilio-Signature", "")
    webhook_url = str(request.url)
    twiml = handle_whatsapp_webhook(
        form_data=form_str,
        x_twilio_signature=x_sig,
        webhook_url=webhook_url,
        inline_scan_service=inline_scan_service,
    )
    return _Response(content=twiml, media_type="application/xml")


@app.post("/api/webhooks/telegram", include_in_schema=False)
async def telegram_webhook(request: Request):
    """
    Inbound Telegram updates via webhook.
    Telegram requires a 200 OK response immediately.
    Actual reply is sent asynchronously via Telegram Bot API.
    """
    if not _SMS_BOT_AVAILABLE or not FEATURE_TELEGRAM_BOT_ENABLED:
        return {"ok": True}
    try:
        update = await request.json()
    except Exception:
        return {"ok": True}
    x_secret = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
    import asyncio as _asyncio
    import concurrent.futures as _cf
    loop = _asyncio.get_event_loop()
    loop.run_in_executor(
        None,
        handle_telegram_webhook,
        update,
        x_secret,
        inline_scan_service,
    )
    return {"ok": True}
