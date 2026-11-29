"""
Layer 1 — Policy Verification Engine
Checks whether caller's actions violate the real-world policies of the claimed org.
"""
import json
import logging
import re
from pathlib import Path
from typing import Optional

logger = logging.getLogger("POLICY_VERIFICATION")

# ── Action Normalisation ───────────────────────────────────────────────────────
# Maps free-text action strings (and transcript fragments) to canonical keys.
# Canonical keys are also used to pick the matching never_via_call rule text.

_CANONICAL_ACTION_PATTERNS = [
    ("otp",           [r"\botp\b", r"\bone.?time.?password\b", r"\bverification.?code\b", r"\bsecurity.?code\b"]),
    ("pin",           [r"\bpin\b", r"\bmpin\b", r"\batm.?pin\b", r"\bdebit.?pin\b"]),
    ("password",      [r"\bpassword\b", r"\bnet.?banking.?pass", r"\binternet.?banking.?pass", r"\blogin.?pass"]),
    ("cvv",           [r"\bcvv\b", r"\bcvc\b", r"\bcard.?verification"]),
    ("card_number",   [r"\bcard.?number\b", r"\bfull.?card\b", r"\b16.?digit\b", r"\bdebit.?card.?num", r"\bcredit.?card.?num"]),
    ("upi_pin",       [r"\bupi.?pin\b", r"\bupi.?password\b"]),
    ("money_transfer",[r"\btransfer.?money\b", r"\bsend.?money\b", r"\bsafe.?account\b", r"\btransfer.?fund", r"\bmoney.?transfer\b"]),
    ("remote_app",    [r"\banydesk\b", r"\bteamviewer\b", r"\bremote.?access\b", r"\binstall.?app\b", r"\bdownload.?app\b"]),
    ("screen_share",  [r"\bshare.?screen\b", r"\bscreen.?share\b", r"\bscreen.?sharing\b"]),
    ("aadhaar",       [r"\baadhaar\b", r"\baadhar\b", r"\buid\b"]),
    ("kyc_update",    [r"\bkyc\b", r"\bknow.?your.?customer\b"]),
]

# Maps canonical key → phrase to look for in never_via_call rule list
_CANONICAL_TO_RULE_HINT = {
    "otp":           ["otp", "one time password", "one-time password"],
    "pin":           ["pin", "atm pin", "debit card pin", "mpin", "upi pin"],
    "password":      ["password", "net banking password", "internet banking password"],
    "cvv":           ["cvv", "cvc"],
    "card_number":   ["full card number", "card number"],
    "upi_pin":       ["upi pin", "mpin"],
    "money_transfer":["transfer money", "safe account"],
    "remote_app":    ["install", "remote access"],
    "screen_share":  ["share your screen", "screen"],
    "aadhaar":       ["aadhaar", "aadhar"],
    "kyc_update":    ["kyc"],
}


def normalize_actions(actions: list, transcript: str = "") -> list:
    """
    Map free-text action strings + transcript fragments to canonical keys.
    Returns a list of unique canonical key strings (e.g. ['otp', 'kyc_update']).
    Never returns an empty-string key.
    """
    combined = " ".join(actions).lower() + " " + (transcript or "").lower()
    found = []
    for key, patterns in _CANONICAL_ACTION_PATTERNS:
        for pat in patterns:
            if re.search(pat, combined, re.IGNORECASE):
                if key not in found:
                    found.append(key)
                break
    return found


def _find_matching_rule(canonical_key: str, never_list: list) -> Optional[str]:
    """Find the first never_via_call rule that matches the canonical action key."""
    hints = _CANONICAL_TO_RULE_HINT.get(canonical_key, [])
    for rule in never_list:
        rule_lower = rule.lower()
        for hint in hints:
            if hint in rule_lower:
                return rule
    return None

_ORG_POLICIES: Optional[dict] = None
_ORG_POLICIES_PATH = Path(__file__).resolve().parents[2] / "data" / "org_policies.json"

# Special: these orgs NEVER legitimately call citizens at all
NEVER_CALL_ORGS = ["uidai", "rbi", "reserve bank", "aadhaar"]

# Special: law enforcement / customs never arrest or demand payment via phone
# Use word-boundary patterns to avoid "ed " matching "asked", "claimed" etc.
LAW_ENFORCEMENT_KEYWORDS = ["cbi", "enforcement directorate", "cyber crime", "narcotics", "customs", "dri"]
LAW_ENFORCEMENT_WB_KEYWORDS = [r"\bpolice\b", r"\bed\b"]

# Special: tax authorities never collect payment via phone
NEVER_PAYMENT_ORGS = ["income tax", "income-tax", "tax department", "tax officer", "tds"]
PAYMENT_DEMAND_KEYWORDS = ["upi", "payment", "pay", "transfer", "money", "dues", "fine", "fee", "rupees", "amount"]


def _load_policies() -> dict:
    global _ORG_POLICIES
    if _ORG_POLICIES is not None:
        return _ORG_POLICIES
    try:
        with open(_ORG_POLICIES_PATH, "r", encoding="utf-8") as f:
            _ORG_POLICIES = json.load(f)
        logger.info("[POLICY] Loaded %d org policies.", len(_ORG_POLICIES))
    except Exception as e:
        logger.warning("[POLICY] Failed to load org_policies.json: %s", e)
        _ORG_POLICIES = {}
    return _ORG_POLICIES


def _find_org(org_claimed: str) -> Optional[dict]:
    """Fuzzy match org_claimed to a policy entry via aliases."""
    policies = _load_policies()
    org_lower = org_claimed.lower()
    for key, entry in policies.items():
        # Check canonical name
        if entry.get("name", "").lower() in org_lower or org_lower in entry.get("name", "").lower():
            return entry
        # Check aliases
        for alias in entry.get("aliases", []):
            if alias.lower() in org_lower or org_lower in alias.lower():
                return entry
    return None


def analyze(transcript: str, claims: Optional[dict] = None) -> dict:
    org_claimed = ""
    actions_requested = []

    if claims:
        org_claimed = claims.get("org_claimed", "")
        actions_requested = claims.get("actions_requested", [])

    # If no org is claimed at all, still check for universally-forbidden actions (OTP, PIN, etc.)
    if not org_claimed or not org_claimed.strip():
        ALWAYS_FORBIDDEN_NO_ORG = {
            "otp":            ("OTP",           0.90, "No organisation asks for an OTP over a phone call — an OTP authorises a login or payment and is known only to the recipient."),
            "pin":            ("PIN/password",  0.90, "No legitimate caller asks for your PIN, password, or MPIN — these credentials must remain secret."),
            "cvv":            ("CVV",           0.88, "CVV is a card-security code — sharing it over a phone call enables the caller to make transactions on your card."),
            "money_transfer": ("money transfer",0.85, "Legitimate organisations do not instruct customers to transfer money during a phone call."),
            "remote_app":     ("app install",   0.83, "Installing an app at a caller's request may give them remote access to your device."),
            "screen_share":   ("screen share",  0.82, "Screen sharing gives the caller real-time visibility of your banking apps and credentials."),
            "card_number":    ("card number",   0.87, "Full card details over a phone call are a hallmark of card fraud."),
        }
        canonical_found = normalize_actions(actions_requested, transcript)
        for key in canonical_found:
            if key in ALWAYS_FORBIDDEN_NO_ORG:
                label, score, reason = ALWAYS_FORBIDDEN_NO_ORG[key]
                return {
                    "score":         score,
                    "finding":       "unknown_org_forbidden_action",
                    "plain_english": (
                        f"The caller (identified as an unidentified caller) requested {label}, "
                        f"which no legitimate organisation asks for over a phone call. {reason}"
                    ),
                    "evidence":      {"org_claimed": "unidentified", "forbidden_action": label},
                    "hard_floor":    round(score - 0.05, 2),
                    "official_callback": "",
                }
        # No red-flag action and no org — neutral/cautious
        return {
            "score": 0.25,
            "finding": "no_org_claimed",
            "plain_english": "No organization name was provided. Cannot run policy verification. If the caller did not identify their organization, this itself is a warning sign.",
            "evidence": {},
            "hard_floor": None,
            "official_callback": ""
        }

    org_lower = org_claimed.lower()

    # Special case: orgs that NEVER call citizens (only when org is actually named)
    if org_lower:
        for never_call in NEVER_CALL_ORGS:
            if never_call in org_lower:
                return {
                    "score": 0.97,
                    "finding": "org_never_calls_citizens",
                    "plain_english": f"{org_claimed.title()} does not contact citizens directly for any reason. A call claiming to be from this organisation is inconsistent with how it operates.",
                    "evidence": {"org_claimed": org_claimed, "rule": "never_calls_citizens"},
                    "hard_floor": 0.97,
                    "official_callback": "1947 (UIDAI Helpline)" if "uidai" in never_call or "aadhaar" in never_call else ""
                }

        # Special case: law enforcement / customs digital arrest or payment demand
        def _is_law_enforcement(text: str) -> bool:
            for kw in LAW_ENFORCEMENT_KEYWORDS:
                if kw in text:
                    return True
            for pat in LAW_ENFORCEMENT_WB_KEYWORDS:
                if re.search(pat, text, re.IGNORECASE):
                    return True
            return False

        if _is_law_enforcement(org_lower):
            is_customs = "customs" in org_lower or "dri" in org_lower
            msg = (
                "Indian Customs does not contact citizens by phone to demand payment. "
                "Any call claiming a parcel contains illegal items and requesting a money transfer "
                "is inconsistent with how Customs operates — this matches a known fraud pattern."
                if is_customs else
                f"Law enforcement agencies in India do not arrest citizens by phone or video call. "
                f"'Digital arrest' is not a recognised legal procedure. "
                f"This call is inconsistent with how {org_claimed.title()} operates."
            )
            return {
                "score": 0.96,
                "finding": "law_enforcement_phone_scam",
                "plain_english": msg,
                "evidence": {"org_claimed": org_claimed, "rule": "no_phone_arrests"},
                "hard_floor": 0.96,
                "official_callback": "1930 (Cyber Crime Helpline)"
            }

        # Special case: income tax / tax orgs demanding payment via phone call
        for tax_kw in NEVER_PAYMENT_ORGS:
            if tax_kw in org_lower:
                all_actions_text = " ".join(actions_requested).lower()
                if any(pk in all_actions_text for pk in PAYMENT_DEMAND_KEYWORDS):
                    return {
                        "score": 0.95,
                        "finding": "tax_payment_phone_scam",
                        "plain_english": (
                            f"POLICY VIOLATION: The Income Tax Department NEVER collects payments over the phone. "
                            "Tax dues are paid only via the official portal at incometax.gov.in. This call is a scam."
                        ),
                        "evidence": {"org_claimed": org_claimed, "rule": "no_phone_payment_collection"},
                        "hard_floor": 0.92,
                        "official_callback": "1800-103-0025 (Income Tax Helpline)"
                    }

    # Look up org in policy database
    org_entry = _find_org(org_claimed)

    if not org_entry:
        # Unknown org — score from canonical action normalisation (robust to short tokens like OTP).
        ALWAYS_FORBIDDEN_ACTIONS = {
            "otp":            ("OTP",           0.90, "No organisation asks for an OTP over a phone call — an OTP authorises a login or payment and is known only to the recipient."),
            "pin":            ("PIN/password",  0.90, "No legitimate caller asks for your PIN, password, or MPIN — these credentials must remain secret."),
            "cvv":            ("CVV",           0.88, "CVV is a card-security code — sharing it over a phone call enables the caller to make transactions on your card."),
            "money_transfer": ("money transfer",0.85, "Legitimate organisations do not instruct customers to transfer money during a phone call."),
            "remote_app":     ("app install",   0.83, "Installing an app at a caller's request may give them remote access to your device."),
            "screen_share":   ("screen share",  0.82, "Screen sharing gives the caller real-time visibility of your banking apps and credentials."),
            "aadhaar":        ("Aadhaar number",0.80, "Your Aadhaar number should not be shared with an unverified caller."),
            "card_number":    ("card number",   0.87, "Full card details over a phone call are a hallmark of card fraud."),
        }
        canonical_found = normalize_actions(actions_requested, transcript)
        for key in canonical_found:
            if key in ALWAYS_FORBIDDEN_ACTIONS:
                label, score, reason = ALWAYS_FORBIDDEN_ACTIONS[key]
                org_display = org_claimed if org_claimed else "an unidentified caller"
                logger.info("[POLICY] Unidentified caller '%s', forbidden action '%s' → score=%.2f",
                            org_display, label, score)
                return {
                    "score":         score,
                    "finding":       "unknown_org_forbidden_action",
                    "plain_english": (
                        f"The caller (identified as '{org_display}') requested {label}, "
                        f"which no legitimate organisation asks for over a phone call. "
                        f"{reason}"
                    ),
                    "evidence":      {"org_claimed": org_claimed or "unidentified", "forbidden_action": label},
                    "hard_floor":    round(score - 0.05, 2),
                    "official_callback": ""
                }
        # Unknown org + no red-flag action = cautious neutral
        org_display = org_claimed if org_claimed else "an unidentified caller"
        return {
            "score":         0.30,
            "finding":       "unknown_org_no_red_flags",
            "plain_english": (
                f"No policy record was found for '{org_display}'. The described request does not "
                f"immediately match a known forbidden action, but always verify by calling the "
                f"organisation's official number from its own website — not the number the caller provided."
            ),
            "evidence":      {"org_claimed": org_claimed or "unidentified"},
            "hard_floor":    None,
            "official_callback": ""
        }

    # ── Canonical action normalisation + policy rule matching ─────────────────
    # Uses normalize_actions() so short tokens like "OTP", "PIN", "CVV" always
    # match their policy rule, regardless of word length.
    never_list = org_entry.get("never_via_call", [])
    violations = []

    canonical_keys = normalize_actions(actions_requested, transcript if not actions_requested else "")
    for canon_key in canonical_keys:
        matched_rule = _find_matching_rule(canon_key, never_list)
        if matched_rule:
            label = actions_requested[0] if actions_requested else canon_key.replace("_", " ").upper()
            violations.append({"action": label, "policy_rule": matched_rule, "canonical": canon_key})

    # Fallback: also scan transcript when no structured actions AND transcript is real
    # (keeps old behaviour for free-text descriptions not caught by canonical map)
    if not actions_requested and not violations and transcript and len(transcript.strip()) > 60:
        transcript_lower = transcript.lower()
        for forbidden in never_list:
            forbidden_words = [w for w in forbidden.lower().split() if len(w) > 2]
            hits = sum(1 for word in forbidden_words if word in transcript_lower)
            if hits >= 2:
                violations.append({"action": "detected in description", "policy_rule": forbidden, "canonical": ""})

    official_numbers = org_entry.get("official_numbers", [])
    callback = official_numbers[0] if official_numbers else ""
    org_name = org_entry.get("name", org_claimed)
    verified_source = org_entry.get("verified_source", "")
    source_note = f" (Source: {verified_source})" if verified_source else ""

    if violations:
        v = violations[0]
        rule_text = v["policy_rule"]
        return {
            "score": 0.92,
            "finding": "policy_violation",
            "plain_english": (
                f"{org_name} states it does not '{rule_text}'. "
                f"This request is inconsistent with {org_name}'s published policy.{source_note} "
                f"To verify, contact {org_name} directly at {callback}."
            ) if callback else (
                f"{org_name} states it does not '{rule_text}'. "
                f"This request is inconsistent with {org_name}'s published policy.{source_note}"
            ),
            "evidence": {
                "org": org_name,
                "violations": violations,
                "policy_source": verified_source,
                "policy_urls": org_entry.get("policy_urls", []),
            },
            "hard_floor": 0.88,
            "official_callback": callback,
        }
    else:
        return {
            "score": 0.10,
            "finding": "no_policy_violation",
            "plain_english": (
                f"The described request does not appear to match a known policy violation for {org_name}. "
                f"If still unsure, contact {org_name} directly at {callback}."
            ) if callback else (
                f"The described request does not appear to match a known policy violation for {org_name}. "
                f"Always verify by calling the official number from {org_name}'s website."
            ),
            "evidence": {"org": org_name},
            "hard_floor": None,
            "official_callback": callback,
        }
