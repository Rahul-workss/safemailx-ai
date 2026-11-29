"""
Layer 3 — Information Asymmetry Detector
If the claimed org generates or possesses the credential/item being requested,
asking the user to provide it is inconsistent with the org's known practices.

Fixes vs. original:
  - Word-boundary regex matching (removes "ed " substring false-positive)
  - Empty-string actions no longer match everything
  - Neutral, cited language ("inconsistent with … published policy")
  - Returns structured evidence including org_type and requested_item
"""
import logging
import re
from typing import Optional

logger = logging.getLogger("INFO_ASYMMETRY")

# ── Org type classification ───────────────────────────────────────────────────
# Word patterns (compiled at import time). No bare short strings like "ed ".
ORG_TYPE_PATTERNS = {
    "bank": [
        r"\bsbi\b", r"\bhdfc\b", r"\bicici\b", r"\baxis bank\b", r"\baxis\b",
        r"\bkotak\b", r"\bpnb\b", r"\bbank\b", r"\byes bank\b", r"\bcanara\b",
        r"\bidfc\b", r"\bbob\b", r"\bbank of baroda\b", r"\bunion bank\b",
    ],
    "uidai": [r"\buidai\b", r"\baadhaar\b", r"\baadhar\b", r"\bunique identification\b"],
    "courier": [
        r"\bfedex\b", r"\bdhl\b", r"\bdtdc\b", r"\bbluedart\b", r"\bcustoms\b",
        r"\bcourier\b", r"\bparcel\b", r"\bamazon delivery\b", r"\bindia post\b",
    ],
    "income_tax": [
        r"\bincome tax\b", r"\bgst\b", r"\btax department\b", r"\btds\b",
        r"\bit department\b", r"\bincome-tax\b", r"\btax officer\b",
    ],
    "law_enforcement": [
        r"\bcbi\b", r"\bpolice\b",
        r"\benforcement directorate\b", r"\b(?<!\w)ed(?!\w)\b",
        r"\bcyber crime\b", r"\bnarcotics\b", r"\bcourt\b", r"\bjudiciary\b",
    ],
    "telecom": [r"\btrai\b", r"\bjio\b", r"\bairtel\b", r"\bvodafone\b", r"\bbsnl\b", r"\btelecom\b"],
    "payment":  [r"\bpaytm\b", r"\bphonepe\b", r"\bgoogle pay\b", r"\bgpay\b", r"\bbhim\b"],
}

# Items each org already possesses — illegitimate to request from the customer
NEVER_LEGITIMATE = {
    "bank": ["otp", "one time password", "one-time password",
             "full card number", "card number", "cvv", "cvc",
             "internet banking password", "net banking password", "password",
             "upi pin", "mpin", "atm pin", "debit card pin",
             "aadhaar number", "aadhar number"],
    "uidai": ["aadhaar number", "aadhar number", "biometric",
              "otp", "registered mobile", "personal details"],
    "courier": ["customs duty", "processing fee", "card details", "otp",
                "payment to release", "bank account"],
    "income_tax": ["payment over phone", "bank account number", "otp",
                   "upi transfer", "google pay payment"],
    "law_enforcement": ["money transfer", "safe account", "bail amount",
                        "otp", "bank details", "upi payment", "google pay"],
    "telecom": ["otp", "bank details", "payment to unblock", "card number", "upi pin"],
    "payment": ["otp", "upi pin", "mpin", "password", "card details", "cvv"],
}

# Neutral, cited explanation per org type (no "LOGICAL PROOF", no "thief", no caps)
_NEUTRAL_REASON = {
    "bank": (
        "{org} generates the OTP it sends to customers — it already knows what it is. "
        "A caller asking you to read back an OTP is not acting in accordance with "
        "{org}'s published policy, which states it does not ask for OTPs over phone calls."
    ),
    "uidai": (
        "UIDAI does not contact citizens by phone for any purpose. "
        "Aadhaar updates are completed at an Aadhaar Seva Kendra or via myaadhaar.uidai.gov.in."
    ),
    "courier": (
        "Legitimate courier companies do not request payment over a phone call to release a parcel."
    ),
    "income_tax": (
        "The Income Tax Department does not collect payments or OTPs via phone call. "
        "Tax dues are settled through the official portal at incometax.gov.in."
    ),
    "law_enforcement": (
        "Law enforcement agencies in India do not arrest citizens by phone or video call, "
        "and do not request money transfers to 'safe accounts'."
    ),
    "telecom": (
        "{org} does not ask for OTP or payment over a phone call to unblock a SIM."
    ),
    "payment": (
        "{org} does not ask for UPI PIN, OTP, or passwords — "
        "these are credentials that only the account holder should know."
    ),
}


def _classify_org(text: str) -> tuple:
    """Word-boundary regex matching. Returns (org_type, matched_keyword) or (None, '')."""
    text_lower = text.lower()
    for org_type, patterns in ORG_TYPE_PATTERNS.items():
        for pat in patterns:
            m = re.search(pat, text_lower, re.IGNORECASE)
            if m:
                return org_type, m.group(0).strip()
    return None, ""


def _find_violations(org_type: str, actions: list) -> list:
    """Return forbidden items found in actions (skips empty strings)."""
    violations = []
    never_list = NEVER_LEGITIMATE.get(org_type, [])
    for action in actions:
        action_lower = action.lower().strip()
        if not action_lower:          # ← fix: skip empty strings
            continue
        for forbidden in never_list:
            if forbidden in action_lower or action_lower in forbidden:
                violations.append(f"{action} (inconsistent with {org_type} policy)")
                break
    return violations


def analyze(transcript: str, claims: Optional[dict] = None) -> dict:
    """
    Check for information asymmetry violations.
    Works on both transcript (Path A) and structured claims (Path B).
    """
    org_claimed = ""
    actions_requested = []

    if claims:
        org_claimed = claims.get("org_claimed", "")
        actions_requested = claims.get("actions_requested", [])

    org_type = None
    matched_entity = ""

    # Try explicit org_claimed first
    if org_claimed:
        org_type, matched_entity = _classify_org(org_claimed)
        if not matched_entity:
            matched_entity = org_claimed

    # Fall back to scanning the transcript
    if not org_type and transcript:
        org_type, matched_entity = _classify_org(transcript)

    if not org_type:
        return {
            "score":       0.0,
            "finding":     "no_org_claimed",
            "plain_english": "No recognised organisation identity found — cannot assess information asymmetry.",
            "evidence":    {},
            "hard_floor":  None,
        }

    violations = _find_violations(org_type, actions_requested)

    # Scan transcript for forbidden items when no structured actions provided
    if not actions_requested and transcript:
        transcript_lower = transcript.lower()
        for forbidden in NEVER_LEGITIMATE.get(org_type, []):
            if forbidden in transcript_lower:
                violations.append(forbidden)

    if violations:
        # Build display name
        if len(matched_entity) <= 4:
            org_display = matched_entity.upper()
        else:
            org_display = matched_entity.title()

        reason_template = _NEUTRAL_REASON.get(
            org_type,
            "The request is inconsistent with {org}'s published policy — a legitimate representative of {org} would not make this request."
        )
        reason = reason_template.replace("{org}", org_display)

        logger.info("[INFO_ASYMMETRY] Violations found for %s: %s", org_type, violations)
        return {
            "score":    0.95,
            "finding":  "information_asymmetry_violation",
            "plain_english": reason,
            "evidence": {
                "org_claimed":    org_claimed,
                "org_type":       org_type,
                "requested_item": violations[0] if violations else "",
                "violations":     violations,
            },
            "hard_floor": 0.90,
        }
    else:
        return {
            "score":    0.0,
            "finding":  "no_asymmetry_detected",
            "plain_english": "No information asymmetry pattern detected.",
            "evidence": {"org_claimed": org_claimed, "org_type": org_type},
            "hard_floor": None,
        }
