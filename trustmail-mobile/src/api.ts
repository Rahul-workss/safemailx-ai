import { loadRefreshToken, loadSession, saveSession, triggerSessionExpired } from "./session";

// Render is the production API. The OAuth callback and one-use code exchange
// must use this same host; its Google redirect URI is configured in Render.
const configuredApiBaseUrl = process.env.EXPO_PUBLIC_API_BASE_URL || "https://safemailx-ai.onrender.com";
let apiBaseUrl = configuredApiBaseUrl;

let accessToken = "";
const DEFAULT_TIMEOUT_MS = 20000;
let refreshPromise: Promise<boolean> | null = null;

export type AuthTokenSet = {
  accessToken: string;
  refreshToken?: string | null;
  email?: string | null;
};

// ─── Typed error classes ──────────────────────────────────────────────────────
/** Thrown when the server returns HTTP 401. Triggers the global logout flow. */
export class UnauthorizedError extends Error {
  constructor(message = "Session expired. Please sign in again.") {
    super(message);
    this.name = "UnauthorizedError";
  }
}

/** Thrown when the request never gets a response (timeout, no internet, etc). */
export class NetworkError extends Error {
  constructor(message = "Network request failed.") {
    super(message);
    this.name = "NetworkError";
  }
}

async function attemptSilentRefresh(): Promise<boolean> {
  if (refreshPromise) return refreshPromise;

  refreshPromise = (async () => {
    try {
      const storedRefreshToken = await loadRefreshToken();
      if (!storedRefreshToken) return false;

      const session = await loadSession();
      const storedEmail = session?.email || "";
      const response = await fetch(`${apiBaseUrl}/auth/refresh`, {
        method: "POST",
        headers: {
          "Bypass-Tunnel-Reminder": "true",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ refresh_token: storedRefreshToken }),
      });
      if (!response.ok) return false;

      const payload = await response.json();
      setAccessToken(payload.access_token);
      await saveSession(payload.access_token, storedEmail, payload.refresh_token || null);
      return true;
    } catch {
      return false;
    } finally {
      refreshPromise = null;
    }
  })();

  return refreshPromise;
}

async function apiFetch(path: string, options: RequestInit = {}, timeoutMs = DEFAULT_TIMEOUT_MS, allowRefresh = true) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
  const isPublicAuthEndpoint = new Set([
    "/auth/login",
    "/auth/register",
    "/auth/send-otp",
    "/auth/forgot-password",
    "/auth/reset-password",
    "/auth/refresh",
    "/auth/oauth/exchange",
  ]).has(path);

  const headers = {
    "Bypass-Tunnel-Reminder": "true",
    ...(options.headers || {})
  } as Record<string, string>;
  if (!isPublicAuthEndpoint && accessToken) {
    headers["Authorization"] = `Bearer ${accessToken}`;
  }

  let response: Response;
  try {
    response = await fetch(`${apiBaseUrl}${path}`, {
      ...options,
      headers,
      signal: controller.signal
    });
  } catch (error: any) {
    clearTimeout(timeoutId);
    if (error?.name === "AbortError") {
      throw new NetworkError(`Request timed out. Check the API server URL: ${apiBaseUrl}`);
    }
    throw new NetworkError(`Network request failed. Check the API server URL: ${apiBaseUrl}`);
  } finally {
    clearTimeout(timeoutId);
  }

  // 401 — token is invalid or expired. Trigger exactly-once logout flow.
  // EXCEPT for auth endpoints where 401 means "wrong credentials", not "expired session".
  if (response.status === 401 && !isPublicAuthEndpoint) {
    if (allowRefresh) {
      const refreshed = await attemptSilentRefresh();
      if (refreshed) {
        return apiFetch(path, options, timeoutMs, false);
      }
    }
    triggerSessionExpired();
    throw new UnauthorizedError();
  }

  return response;
}

export function getApiBaseUrl() {
  return apiBaseUrl;
}

export function setApiBaseUrl(url: string): boolean {
  // Release builds use the EAS-provided API only. Developer builds can still
  // point at a local LAN server for testing, but never silently downgrade a
  // release build to an attacker-controlled endpoint.
  if (!__DEV__) return false;
  try {
    const parsed = new URL(url.trim());
    if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password || parsed.search || parsed.hash) {
      return false;
    }
    apiBaseUrl = parsed.toString().replace(/\/+$/, "");
    return true;
  } catch {
    return false;
  }
}

export function setAccessToken(token: string) {
  accessToken = token;
}

export async function logoutSession(): Promise<void> {
  if (!accessToken) return;
  try {
    await apiFetch("/auth/logout", { method: "POST", headers: authHeaders() }, 10000, false);
  } catch {
    // Local cleanup still runs if the network is unavailable.
  }
}

function authHeaders(extra: Record<string, string> = {}) {
  const headers: Record<string, string> = {
    "Bypass-Tunnel-Reminder": "true",
    ...extra
  };
  if (accessToken) {
    headers["Authorization"] = `Bearer ${accessToken}`;
  }
  return headers;
}

export type Health = {
  api: string;
  database: string;
  redis: string;
  ocr: string;
  llm: string;
  gmail_watcher: string;
  outlook_watcher?: string;
};

export type ScanSummary = {
  id: string;
  subject: string;
  sender: string;
  final_label: "legitimate" | "suspicious" | "phishing" | "queued" | "failed";
  final_score: number;
  llm_used: boolean;
  degraded: boolean;
  report_pdf?: string | null;
  report_json?: string | null;
  created_at: string;
};

export type QuickScanSignal = {
  name: string;
  description: string;
  severity: "low" | "medium" | "high" | "critical";
  confidence: number;
};

export type QuickScanArtifacts = {
  urls?: string[];
  domains?: string[];
  phone_numbers?: string[];
  email_addresses?: string[];
  sender_id?: string | null;
  sender_type?: string | null;
  brand_claims?: string[];
  urgency_markers?: string[];
  intent_markers?: string[];
  submitted_url?: string | null;
  normalized_url?: string | null;
  final_url?: string | null;
  final_domain?: string | null;
  detected_type?: string | null;
  detected_file_type?: string | null;
  filename?: string | null;
  extraction_method?: string | null;
  parser_quality?: string | null;
  redirect_chain?: string[];
  landing_page_title?: string | null;
  reputation_hits?: string[];
  extracted_urls?: string[];
  document_malware_risk?: number | null;
  social_engineering_risk?: number | null;
  embedded_active_content?: string[];
  attachment_names?: string[];
};

export type InstantScanResult = {
  scan_id: string;
  channel: "sms" | "url" | "file";
  verdict: "legitimate" | "suspicious" | "phishing";
  risk_score: number;
  confidence: number;
  summary: string;
  top_signals: QuickScanSignal[];
  artifacts: QuickScanArtifacts;
  recommended_action: string;
  degraded: boolean;
  saved_to_history: boolean;
  llm_reasoning?: string;
  evidence_quality?: "high" | "medium" | "low";
  analysis_mode?: "local_only" | "hybrid_cloud";
  external_checks_used?: string[];
  external_checks_failed?: string[];
  degraded_reasons?: string[];
  privacy_notice?: string | null;
  scan_category?: string | null;
  structural_score?: number | null;
  reputation_score?: number | null;
  llm_score?: number | null;
};

export type ScanFeedbackChoice = "correct" | "false_positive" | "false_negative";

export type ScanFeedbackResult = {
  scan_id: string;
  feedback: ScanFeedbackChoice;
  note?: string | null;
  updated_at: string;
};

export type GmailStatus = {
  connected: boolean;
  privacy_mode: string;
  scan_label: string;
  queued_label: string;
  result_labels: Record<string, string>;
  auto_protect?: boolean;
};

export type OutlookStatus = {
  enabled: boolean;
  connected: boolean;
  account_email: string | null;
  status: string;          // "active" | "reauth_required" | "not_connected" | "disabled"
  categories_ready: boolean;
  auto_protect?: boolean;
};

export type NotificationPreferences = {
  critical_alerts: boolean;
  weekly_summary: boolean;
};

export async function fetchHealth(): Promise<Health> {
  const response = await apiFetch("/api/health", {}, 12000);
  if (!response.ok) throw new Error("Health check failed");
  return response.json();
}

export async function login(email: string, password: string): Promise<AuthTokenSet> {
  const response = await apiFetch("/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password })
  }, 20000);
  if (!response.ok) throw new Error("Login failed");
  const payload = await response.json();
  setAccessToken(payload.access_token);
  return {
    accessToken: payload.access_token,
    refreshToken: payload.refresh_token || null,
  };
}

export async function sendRegistrationOtp(email: string): Promise<void> {
  const response = await apiFetch("/auth/send-otp", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email })
  }, 10000);
  
  if (!response.ok) {
    let errMsg = "Failed to send OTP";
    try {
        const errorData = await response.json();
        if (errorData.detail) {
          errMsg = Array.isArray(errorData.detail) 
            ? errorData.detail.map((e: any) => e.msg).join(", ")
            : typeof errorData.detail === "string" ? errorData.detail : JSON.stringify(errorData.detail);
        }
    } catch (e) {}
    throw new Error(errMsg);
  }
}

export async function register(email: string, name: string, password: string, otp: string): Promise<AuthTokenSet> {
  const response = await apiFetch("/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, name, password, otp })
  }, 10000);
  
  if (!response.ok) {
    let errMsg = "Registration failed";
    try {
        const errorData = await response.json();
        if (errorData.detail) {
          errMsg = Array.isArray(errorData.detail) 
            ? errorData.detail.map((e: any) => e.msg).join(", ")
            : typeof errorData.detail === "string" ? errorData.detail : JSON.stringify(errorData.detail);
        }
    } catch (e) {}
    throw new Error(errMsg);
  }
  
  const payload = await response.json();
  setAccessToken(payload.access_token);
  return {
    accessToken: payload.access_token,
    refreshToken: payload.refresh_token || null,
  };
}

export async function requestPasswordReset(email: string): Promise<void> {
  const response = await apiFetch("/auth/forgot-password", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email })
  });
  if (!response.ok) throw new Error("Password reset request failed");
}

export async function confirmPasswordReset(token: string, newPassword: string): Promise<void> {
  const response = await apiFetch("/auth/reset-password", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token, new_password: newPassword })
  });
  if (!response.ok) throw new Error("Password reset confirmation failed");
}

export async function exchangeOAuthCode(code: string): Promise<AuthTokenSet> {
  const response = await apiFetch("/auth/oauth/exchange", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code }),
  }, 10000, false);
  if (!response.ok) {
    if (response.status === 401 || response.status === 404) {
      throw new Error("This sign-in link has expired or was already used. Please start Google sign-in again.");
    }
    if (response.status >= 500) {
      throw new Error("Google sign-in service is temporarily unavailable. Please try again.");
    }
    throw new Error("Google sign-in could not be completed. Please try again.");
  }
  const payload = await response.json();
  return {
    accessToken: payload.access_token,
    refreshToken: payload.refresh_token || null,
    email: payload.email || null,
  };
}

export async function fetchScans(): Promise<ScanSummary[]> {
  const response = await apiFetch("/api/scans", {
    headers: authHeaders()
  });
  if (!response.ok) throw new Error("Scan list failed");
  return response.json();
}

export async function createManualScan(body: string): Promise<ScanSummary> {
  const payload = {
    subject: "Mobile Manual Scan",
    sender: "mobile-app",
    body,
    scan_mode: "balanced"
  };

  // Try direct synchronous scan first so user gets instant Qwen3 analysis without getting stuck in queued
  let response = await apiFetch("/api/scans/manual", {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(payload)
  }, 45000);

  if (!response.ok) {
    response = await apiFetch("/api/scans/manual/queue", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(payload)
    }, 15000);
  }

  if (!response.ok) throw new Error("Manual scan failed");
  return response.json();
}

export async function scanSms(text: string, senderNumber?: string): Promise<InstantScanResult> {
  const payload = {
    text,
    sender_number: senderNumber || null,
    scan_mode: "balanced"
  };

  const response = await apiFetch("/api/instant/sms", {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(payload)
  }, 15000);

  if (!response.ok) throw new Error("SMS scan failed");
  return response.json();
}

export async function uploadScanFile(file: {
  uri: string;
  name: string;
  mimeType?: string;
}): Promise<ScanSummary> {
  return uploadMultipartScan("/api/scans/upload", file, "Uploaded file");
}

export async function uploadScreenshot(file: {
  uri: string;
  name: string;
  mimeType?: string;
}): Promise<ScanSummary> {
  return uploadMultipartScan("/api/scans/screenshot", file, "Screenshot scan");
}

async function uploadMultipartScan(
  path: string,
  file: {
    uri: string;
    name: string;
    mimeType?: string;
  },
  subjectPrefix: string
): Promise<ScanSummary> {
  const form = new FormData();
  form.append("subject", `${subjectPrefix}: ${file.name}`);
  form.append("sender", "mobile-upload");
  form.append("file", {
    uri: file.uri,
    name: file.name,
    type: file.mimeType || "application/octet-stream"
  } as unknown as Blob);

  const response = await apiFetch(path, {
    method: "POST",
    headers: authHeaders(),
    body: form
  }, 60000);
  if (!response.ok) throw new Error("Upload scan failed");
  return response.json();
}

export async function scanInstantFile(file: {
  uri: string;
  name: string;
  mimeType?: string;
}): Promise<InstantScanResult> {
  const form = new FormData();
  form.append("file", {
    uri: file.uri,
    name: file.name,
    type: file.mimeType || "application/octet-stream"
  } as unknown as Blob);
  form.append("scan_mode", "balanced");

  const response = await apiFetch("/api/instant/file", {
    method: "POST",
    headers: authHeaders(),
    body: form
  }, 60000);
  if (!response.ok) throw new Error("File scan failed");
  return response.json();
}

export async function scanUrl(url: string): Promise<InstantScanResult> {
  const trimmed = (url || "").trim();
  const cleanUrl = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  const response = await apiFetch("/api/instant/url", {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ url: cleanUrl, scan_mode: "balanced" })
  }, 45000);
  if (!response.ok) throw new Error("URL scan failed");
  return response.json();
}

// ── QR Scan (Quishing Detection) ─────────────────────────────────────────────
export type QRUrlVerdict = {
  url: string;
  verdict: string;
  risk_score: number;
  summary: string;
};

export type QRScanResult = {
  qr_codes_found: number;
  decoded_payloads: string[];
  urls_found: string[];
  non_url_payloads: string[];
  url_verdicts: QRUrlVerdict[];
  overall_verdict: string;
  overall_risk_score: number;
  summary: string;
  is_upi_payment: boolean;
  upi_details: {
    raw?: string;
    payee_name?: string;
    payee_vpa?: string;
    amount?: string | null;
    note?: string | null;
  } | null;
};

export async function scanQrCode(file: {
  uri: string; name: string; mimeType: string;
}): Promise<QRScanResult> {
  const form = new FormData();
  form.append("file", {
    uri: file.uri,
    name: file.name || "qr_scan.jpg",
    type: file.mimeType || "image/jpeg",
  } as any);
  // 75s timeout — Render free tier takes 30-60s to cold-start when sleeping.
  // The preprocessing pipeline also adds ~2-5s for PVC card images.
  const response = await apiFetch("/api/instant/qr", {
    method: "POST",
    headers: authHeaders(),
    body: form,
  }, 75000);
  if (!response.ok) throw new Error(`QR scan failed (HTTP ${response.status})`);
  return response.json();
}

export async function decodeAadhaarQR(qrData: string): Promise<any> {
  /** Send raw Aadhaar QR decimal string to backend for decoding.
   *  Uses pyaadhaar-equivalent Python algorithm (stdlib zlib gzip + ISO-8859-1).
   *  Returns parsed demographic fields. Never stores PII. */
  const response = await apiFetch("/api/instant/aadhaar", {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ qr_data: qrData }),
  }, 20000);
  if (!response.ok) throw new Error(`Aadhaar decode failed (HTTP ${response.status})`);
  return response.json();
}

export async function submitScanFeedback(
  scanId: string,
  feedback: ScanFeedbackChoice,
  note?: string
): Promise<ScanFeedbackResult> {
  const response = await apiFetch(`/api/scans/${scanId}/feedback`, {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ feedback, note: note || null })
  }, 10000);
  if (!response.ok) throw new Error("Failed to save scan feedback");
  return response.json();
}

export async function registerPushToken(token: string, platform: string): Promise<void> {
  const response = await apiFetch("/api/notifications/register", {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ token, platform })
  });
  if (!response.ok) throw new Error("Push token registration failed");
}

export async function fetchNotificationPreferences(): Promise<NotificationPreferences> {
  const response = await apiFetch("/api/notifications/preferences", {
    headers: authHeaders()
  });
  if (!response.ok) throw new Error("Notification preferences fetch failed");
  return response.json();
}

export async function saveNotificationPreferences(
  preferences: NotificationPreferences
): Promise<NotificationPreferences> {
  const response = await apiFetch("/api/notifications/preferences", {
    method: "PUT",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(preferences)
  });
  if (!response.ok) throw new Error("Notification preferences update failed");
  return response.json();
}

export async function fetchGmailOAuthStatus(): Promise<GmailStatus> {
  const response = await apiFetch("/api/gmail/oauth/status", {
    headers: authHeaders()
  });
  if (!response.ok) throw new Error("Gmail status failed");
  return response.json();
}

export async function setGmailAutomaticProtection(enabled: boolean): Promise<boolean> {
  const r = await apiFetch('/api/gmail/automatic-protection', {method:'PATCH', headers:authHeaders({'Content-Type':'application/json'}), body:JSON.stringify({enabled})});
  if (!r.ok) throw new Error(await automaticProtectionError('Gmail', r));
  return Boolean((await r.json()).enabled);
}

async function automaticProtectionError(provider: "Gmail" | "Outlook", response: Response): Promise<string> {
  const payload = await response.json().catch(() => ({})) as { detail?: unknown };
  const detail = typeof payload.detail === "string" ? payload.detail : "";
  if (detail.endsWith("_not_connected")) return `Connect your ${provider} account first.`;
  if (detail.endsWith("_reauth_required")) return `Reconnect your ${provider} account, then try again.`;
  if (detail === "gmail_labels_unavailable") return "Gmail labels are temporarily unavailable. Please try again later.";
  if (detail === "gmail_access_denied") return "Google denied a Gmail permission needed for protection. Reconnect Gmail and try again.";
  if (detail === "gmail_rate_limited") return "Gmail is rate-limiting requests. Wait a minute, then try again.";
  if (detail === "gmail_provider_unavailable") return "Gmail is temporarily unavailable. Please try again shortly.";
  if (detail === "gmail_protection_storage_failed") return "SafeMailX could not save this setting. Please try again shortly.";
  if (detail === "outlook_access_denied") return "Microsoft denied an Outlook permission needed for protection. Reconnect Outlook and try again.";
  if (detail === "outlook_rate_limited") return "Outlook is rate-limiting requests. Wait a minute, then try again.";
  if (detail === "outlook_provider_unavailable") return "Outlook is temporarily unavailable. Please try again shortly.";
  if (detail === "outlook_protection_storage_failed") return "SafeMailX could not save this setting. Please try again shortly.";
  if (detail === "gmail_labels_not_initialized") return "Initialize Gmail labels, then try again.";
  if (detail.endsWith("_setup_failed") || detail.endsWith("_baseline_failed")) {
    return `Could not prepare ${provider} protection. Check the connection and try again.`;
  }
  if (response.status >= 500) return `${provider} protection is temporarily unavailable. Please try again.`;
  return `Could not update ${provider} protection (${response.status}).`;
}

export async function startGmailOAuth(returnUrl?: string): Promise<string> {
  const url = returnUrl ? `/api/gmail/oauth/start?return_url=${encodeURIComponent(returnUrl)}` : "/api/gmail/oauth/start";
  const response = await apiFetch(url, {
    headers: authHeaders()
  });
  if (!response.ok) throw new Error("Gmail OAuth start failed");
  const payload = await response.json();
  return payload.authorization_url;
}

export async function startGoogleAuthLogin(returnUrl?: string): Promise<string> {
  const url = returnUrl ? `/api/auth/google/start?return_url=${encodeURIComponent(returnUrl)}` : "/api/auth/google/start";
  const response = await apiFetch(url);
  if (!response.ok) throw new Error("Google Sign-In start failed");
  const payload = await response.json();
  return payload.authorization_url;
}

export async function ensureGmailLabels(): Promise<Record<string, string>> {
  const response = await apiFetch("/api/gmail/labels/ensure", {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: "{}"
  }, 20000);
  if (!response.ok) throw new Error("Gmail label setup failed");
  const payload = await response.json();
  return payload.labels;
}

export async function runGmailLabelScan(): Promise<{ status: string; enqueued: number; scanned_label: string }> {
  const response = await apiFetch("/api/gmail/run-once", {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: "{}"
  }, 20000);
  if (!response.ok) throw new Error("Gmail label scan failed");
  return response.json();
}

export async function getReportDownloadUrl(scanId: string, kind: "pdf" | "json"): Promise<string> {
  const response = await apiFetch(`/api/scans/${scanId}/report-link?kind=${kind}`, {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: "{}"
  });
  if (!response.ok) throw new Error(`${kind.toUpperCase()} report is not available yet`);
  const payload = await response.json();
  return payload.url;
}

export async function fetchThreatBulletin(): Promise<{ title: string; link: string }[]> {
  const response = await apiFetch("/api/threat-bulletin");
  if (!response.ok) throw new Error("Failed to fetch threat bulletin");
  const payload = await response.json();
  return payload.items || [];
}

export type GoogleBackupStatus = {
  connected: boolean;
  email: string | null;
  name: string | null;
  last_sync: string | null;
};

export async function fetchGoogleBackupStatus(): Promise<GoogleBackupStatus> {
  const response = await apiFetch("/api/backup/oauth/status", {
    headers: authHeaders()
  });
  if (!response.ok) throw new Error("Google backup status failed");
  return response.json();
}

export async function startGoogleBackupOAuth(returnUrl?: string): Promise<string> {
  const url = returnUrl ? `/api/backup/oauth/start?return_url=${encodeURIComponent(returnUrl)}` : "/api/backup/oauth/start";
  const response = await apiFetch(url, {
    headers: authHeaders()
  });
  if (!response.ok) throw new Error("Google Backup start failed");
  const payload = await response.json();
  return payload.authorization_url;
}

export async function triggerGoogleBackupSync(): Promise<any> {
  const response = await apiFetch("/api/backup/sync", {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: "{}"
  });
  if (!response.ok) throw new Error("Google Backup Sync failed");
  return response.json();
}

export async function disconnectGoogleBackup(): Promise<void> {
  const response = await apiFetch("/api/backup/oauth/disconnect", {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: "{}"
  });
  if (!response.ok) throw new Error("Google Backup disconnect failed");
}

export type LivePolicyCheck = {
  checked: boolean;
  policy_allows: boolean | null;
  verdict_text: string;
  policy_quote: string | null;
  source_url: string | null;
  source_label: string | null;
  confidence: number;
  error: string | null;
};

export type CallReportFinding = {
  id: string;
  title: string;
  observation: string;
  policy_basis: string;
  risk_mechanism: string;
  assessment: string;
  severity: string;
  sources: { label: string; url: string }[];
};

export type CallReport = {
  headline: string;
  summary: string;
  findings: CallReportFinding[];
  impact: string;
  actions: string[];
  if_already_shared: string[];
  caller_check: string | null;
  confidence: { value: number; basis: string };
  generated_by: 'rules' | 'rules+llm';
};

export type CallAnalysisResult = {
  final_score: number;
  risk_band: 'SAFE' | 'SUSPICIOUS' | 'HIGH RISK' | 'CRITICAL';  // 4-band
  score_display: number;
  org_claimed: string;
  org_resolved: string;
  org_resolution_source: 'claimed' | 'transcript' | 'none';
  purpose_detected: string;
  why_flagged: string[];
  recommended_action: string;
  official_callback_number: string;
  report_url: string;
  signals_fired: string[];
  hard_floors_triggered: string[];
  full_explanation: string;
  composite_score: number;
  floor_score: number;
  layer_results: Record<string, any>;
  // Qwen3 thinking-mode fields
  qwen_available: boolean;
  qwen_confidence: number | null;
  plain_english: string;
  tactics_detected: string[];
  // Live policy fact-check
  live_policy_check: LivePolicyCheck | null;
  // Personalisation & accuracy fields
  confidence_score: number;
  deterministic_explanation: string;
  means_for_you: string;
  next_tactics: string[];
  how_to_verify: string[];
  // Structured report (new UI)
  report: CallReport | null;
};

export async function analyzeCall(params: {
  inputMode: 'voice' | 'structured' | 'transcript';
  audioUri?: string;
  transcript?: string;
  orgClaimed?: string;
  actionsRequested?: string[];
  warningPhrases?: string[];
}): Promise<CallAnalysisResult> {
  const form = new FormData();

  if (params.inputMode === 'voice' && params.audioUri) {
    // Legacy: audio file upload → server runs Whisper
    form.append('input_mode', 'voice');
    form.append('audio', {
      uri: params.audioUri,
      name: 'description.wav',
      type: 'audio/wav',
    } as any);
  } else if (params.inputMode === 'transcript' && params.transcript) {
    // On-device STT transcript — send directly to the new 'transcript' backend path
    form.append('input_mode', 'transcript');
    form.append('transcript', params.transcript.trim());
  } else {
    // Structured form
    form.append('input_mode', 'structured');
    form.append('org_claimed', params.orgClaimed || '');
    form.append('actions_requested', JSON.stringify(params.actionsRequested || []));
    form.append('warning_phrases', JSON.stringify(params.warningPhrases || []));
  }

  const response = await apiFetch('/api/voice/analyze-call', {
    method: 'POST',
    body: form,
    headers: authHeaders(),
  }, 120000); // 120s — Qwen3 thinking mode + live policy search

  if (!response.ok) {
    let msg = 'Call analysis failed';
    try {
      const err = await response.json();
      if (err.detail) msg = err.detail;
    } catch (e) {}
    throw new Error(msg);
  }

  return response.json();
}


// ── Language code map: app lang codes → MyMemory langpair codes ──────────────
const MM_LANG_MAP: Record<string, string> = {
  hi: 'hi-IN',
  bn: 'bn-IN',
  te: 'te-IN',
  mr: 'mr-IN',
  ta: 'ta-IN',
  ur: 'ur-PK',
  gu: 'gu-IN',
  kn: 'kn-IN',
  ml: 'ml-IN',
  pa: 'pa-IN',
  or: 'or-IN',
};

const MM_REJECTED_PREFIXES = [
  'MYMEMORY WARNING',
  'QUERY LENGTH LIMIT',
  'PLEASE SELECT',
  'YOU USED ALL AVAILABLE',
  'INVALID LANGUAGE PAIR',
];

function isMMRejected(t: string): boolean {
  const up = t.trim().toUpperCase();
  return MM_REJECTED_PREFIXES.some(p => up.startsWith(p));
}

function fetchWithTimeout(url: string, timeoutMs = 12000): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  return fetch(url, { signal: controller.signal }).finally(() => clearTimeout(timer));
}

/**
 * Split arbitrarily long text into chunks <= maxLen chars while preserving
 * paragraph boundaries (`\n\n`) whenever possible, breaking oversized
 * paragraphs at sentence or word boundaries.
 */
function chunkForTranslation(text: string, maxLen: number): Array<{ text: string; sep: string }> {
  if (text.length <= maxLen) return [{ text, sep: '' }];

  const paragraphs = text.split(/\n{2,}/);
  const packed: Array<{ text: string; sep: string }> = [];
  let buf = '';

  const flushOverlongParagraph = (para: string, trailingSep: string) => {
    const sentences: string[] = [];
    const sentenceRe = /[.!?।]\s+/g;
    let last = 0;
    let match: RegExpExecArray | null;
    while ((match = sentenceRe.exec(para)) !== null) {
      sentences.push(para.slice(last, match.index + match[0].length));
      last = match.index + match[0].length;
    }
    if (last < para.length) sentences.push(para.slice(last));

    let cur = '';
    const subChunks: string[] = [];
    for (const seg of sentences) {
      if (seg.length > maxLen) {
        if (cur.trim()) {
          subChunks.push(cur.trimEnd());
          cur = '';
        }
        // Hard-wrap by word boundaries when single sentence exceeds maxLen
        let rem = seg;
        while (rem.length > maxLen) {
          let splitAt = rem.lastIndexOf(' ', maxLen);
          if (splitAt <= 0) splitAt = maxLen;
          subChunks.push(rem.slice(0, splitAt).trimEnd());
          rem = rem.slice(splitAt).trimStart();
        }
        if (rem.length > 0) cur = rem;
      } else if ((cur + seg).length > maxLen && cur.trim()) {
        subChunks.push(cur.trimEnd());
        cur = seg;
      } else {
        cur += seg;
      }
    }
    if (cur.trim()) subChunks.push(cur.trimEnd());

    subChunks.forEach((sc, idx) => {
      packed.push({
        text: sc,
        sep: idx < subChunks.length - 1 ? ' ' : trailingSep,
      });
    });
  };

  paragraphs.forEach((para, idx) => {
    const isLast = idx === paragraphs.length - 1;
    const candidate = buf ? `${buf}\n\n${para}` : para;
    if (candidate.length <= maxLen) {
      buf = candidate;
    } else {
      if (buf) {
        packed.push({ text: buf, sep: '\n\n' });
        buf = '';
      }
      if (para.length <= maxLen) {
        buf = para;
      } else {
        flushOverlongParagraph(para, isLast ? '' : '\n\n');
      }
    }
    if (isLast && buf) {
      packed.push({ text: buf, sep: '' });
      buf = '';
    }
  });

  if (packed.length > 0) packed[packed.length - 1].sep = '';
  return packed;
}

async function translateViaGoogleClients5(chunk: string, targetLang: string): Promise<string> {
  const url = `https://clients5.google.com/translate_a/t?client=dict-chrome-ex&sl=en&tl=${encodeURIComponent(targetLang)}&q=${encodeURIComponent(chunk)}`;
  const r = await fetchWithTimeout(url, 12000);
  if (!r.ok) throw new Error(`clients5 HTTP ${r.status}`);
  const data = await r.json();
  if (Array.isArray(data)) {
    const out = data.map((item: any) => (Array.isArray(item) ? String(item[0] ?? '') : String(item ?? ''))).join('');
    if (out.trim()) return out;
  }
  throw new Error('clients5 invalid response');
}

async function translateViaGoogleGtx(chunk: string, targetLang: string): Promise<string> {
  const url = `https://translate.googleapis.com/translate_a/single?client=gtx&sl=en&tl=${encodeURIComponent(targetLang)}&dt=t&q=${encodeURIComponent(chunk)}`;
  const r = await fetchWithTimeout(url, 12000);
  if (!r.ok) throw new Error(`gtx HTTP ${r.status}`);
  const data = await r.json();
  if (Array.isArray(data?.[0])) {
    const out = data[0].map((seg: any) => (seg?.[0] ? String(seg[0]) : '')).join('');
    if (out.trim()) return out;
  }
  throw new Error('gtx invalid response');
}

async function translateViaMyMemory(chunk: string, targetLang: string): Promise<string> {
  const mmTarget = MM_LANG_MAP[targetLang] ?? `${targetLang}-${targetLang.toUpperCase()}`;
  const subChunks = chunkForTranslation(chunk, 450);
  let out = '';
  for (const part of subChunks) {
    const url = `https://api.mymemory.translated.net/get?q=${encodeURIComponent(part.text)}&langpair=en-US|${encodeURIComponent(mmTarget)}`;
    const r = await fetchWithTimeout(url, 12000);
    if (!r.ok) throw new Error(`MyMemory HTTP ${r.status}`);
    const data = await r.json();
    const t: string = data?.responseData?.translatedText || '';
    if (!t || isMMRejected(t)) {
      throw new Error(`MyMemory rejected: ${t.slice(0, 60)}`);
    }
    out += t + part.sep;
  }
  return out;
}

async function translateChunkWaterfall(chunk: string, targetLang: string): Promise<string> {
  try {
    return await translateViaGoogleClients5(chunk, targetLang);
  } catch {
    try {
      return await translateViaGoogleGtx(chunk, targetLang);
    } catch {
      return await translateViaMyMemory(chunk, targetLang);
    }
  }
}

/**
 * Translate arbitrarily long `text` to `targetLang` directly on the device:
 *   1. Google `clients5` (handles long paragraphs natively, ~500ms)
 *   2. Google `gtx` fallback
 *   3. MyMemory fallback (<=450-char chunks, filters warning strings)
 * Chunks at <=900 chars preserving `\n\n` paragraph breaks; zero length limit.
 * Throws if all translation engines fail so the UI does not show untranslated text as translated.
 */
export async function translateText(text: string, targetLang: string): Promise<string> {
  if (!text || !text.trim() || targetLang === 'en') return text;
  const parts = chunkForTranslation(text, 900);
  const results: string[] = [];
  for (let i = 0; i < parts.length; i += 3) {
    const batch = parts.slice(i, i + 3);
    const batchResults = await Promise.all(
      batch.map(async (p) => (await translateChunkWaterfall(p.text, targetLang)) + p.sep),
    );
    results.push(...batchResults);
  }
  return results.join('');
}

// ── Outlook / Office 365 API ──────────────────────────────────────────────────

export async function fetchOutlookStatus(): Promise<OutlookStatus> {
  const response = await apiFetch('/api/outlook/oauth/status', {
    headers: authHeaders(),
  });
  if (!response.ok) throw new Error('Outlook status check failed');
  return response.json();
}

export async function setOutlookAutomaticProtection(enabled: boolean): Promise<boolean> {
  const r = await apiFetch('/api/outlook/automatic-protection', {method:'PATCH', headers:authHeaders({'Content-Type':'application/json'}), body:JSON.stringify({enabled})});
  if (!r.ok) throw new Error(await automaticProtectionError('Outlook', r));
  return Boolean((await r.json()).enabled);
}

export async function startOutlookOAuth(returnUrl?: string): Promise<string> {
  const url = returnUrl
    ? `/api/outlook/oauth/start?return_url=${encodeURIComponent(returnUrl)}`
    : '/api/outlook/oauth/start';
  const response = await apiFetch(url, { headers: authHeaders() });
  if (!response.ok) throw new Error('Outlook OAuth start failed');
  const payload = await response.json();
  // Backend returns "authorization_url" (not "auth_url")
  return payload.authorization_url;
}

export async function ensureOutlookCategories(): Promise<Record<string, string>> {
  const response = await apiFetch('/api/outlook/categories/ensure', {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: '{}',
  }, 20000);
  if (!response.ok) {
    const err = await response.json().catch(() => ({}));
    throw new Error(err.detail || 'Outlook category setup failed');
  }
  const payload = await response.json();
  return payload.categories;
}

export async function runOutlookScan(): Promise<{ status: string; enqueued: number; scanned_category: string }> {
  const response = await apiFetch('/api/outlook/run-once', {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: '{}',
  }, 20000);
  if (response.status === 409) {
    const err = await response.json().catch(() => ({}));
    throw new Error(err.detail || 'outlook_reauth_required');
  }
  if (!response.ok) throw new Error('Outlook scan failed');
  return response.json();
}

export async function disconnectOutlook(): Promise<void> {
  const response = await apiFetch('/api/outlook/oauth/disconnect', {
    method: 'DELETE',
    headers: authHeaders(),
  });
  if (!response.ok) throw new Error('Outlook disconnect failed');
}
