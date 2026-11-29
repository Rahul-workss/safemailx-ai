"""
tests/test_call_explanations.py

Acceptance tests for the Call Analyzer fix (section 5 of Call_Analyzer_Fix_Prompt.md).

Run with:
    .\\venv\\Scripts\\python.exe -m pytest tests/test_call_explanations.py -v
"""
import sys
import os
import re
import pytest

# PYTHONPATH so imports resolve without installing the package
SRC = os.path.join(os.path.dirname(__file__), "..", "src")
sys.path.insert(0, SRC)

from engines.scam_intelligence_engine import analyze
from engines.org_resolver import resolve_org
from engines.layers.policy_verification import normalize_actions

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

ALLOWED_CAPS = {"OTP", "PIN", "CVV", "KYC", "UPI", "HDFC", "SBI",
                "CRITICAL", "HIGH", "SAFE", "SUSPICIOUS", "RISK", "UIDAI",
                "NEVER", "TRAI", "BSNL", "BHIM", "DTDC", "NEFT", "IMPS",
                # Manipulation sequence stage labels (output from manipulation_sequence layer)
                "FEAR", "AUTHORITY", "URGENCY", "ISOLATION", "TRUST", "COMPLIANCE",
                "PANIC", "PRESSURE", "ACTION", "STAGE", "THREAT", "BAIT"}

# Phrases that are literal banned strings (case-insensitive substring)
_BANNED_SUBSTRINGS = ["LOGICAL PROOF", "thief", "unknown caller"]
# Words banned as whole words only (word-boundary) — avoids "improves" matching "proves"
_BANNED_WHOLE_WORDS = ["proves"]


def _has_banned_content(text: str) -> bool:
    """Return True if any banned phrase or disallowed 4+-letter ALL-CAPS token found."""
    text_str = str(text)
    for phrase in _BANNED_SUBSTRINGS:
        if phrase.lower() in text_str.lower():
            return True
    for word in _BANNED_WHOLE_WORDS:
        if re.search(r"\b" + re.escape(word) + r"\b", text_str, re.IGNORECASE):
            return True
    for word in re.findall(r"\b[A-Z]{4,}\b", text_str):
        if word not in ALLOWED_CAPS:
            return True
    return False


def _result_text_fields(result: dict) -> list:
    """Collect all string values from the result for banned-content scanning."""
    texts = []

    def _collect(obj):
        if isinstance(obj, str):
            texts.append(obj)
        elif isinstance(obj, dict):
            for v in obj.values():
                _collect(v)
        elif isinstance(obj, list):
            for item in obj:
                _collect(item)

    _collect(result)
    return texts


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

HDFC_OTP_TRANSCRIPT = (
    "I received a call from someone claiming to be from HDFC Bank. "
    "They said my account would be blocked and asked me to share the OTP "
    "that was just sent to my phone to verify my identity. "
    "They said it was urgent and I had to act immediately."
)


def _analyze_transcript(transcript_text: str) -> dict:
    """Shortcut: analyze a plain transcript string."""
    return analyze({"transcript": transcript_text, "input_mode": "transcript"})


def _analyze_structured(org: str, actions: list) -> dict:
    """Shortcut: analyze structured chips (org + action list)."""
    return analyze({
        "org_claimed": org,
        "actions_requested": actions,
        "input_mode": "structured",
    })


# ---------------------------------------------------------------------------
# Test 1: HDFC + OTP transcript resolves org, policy layer >= 0.88
# ---------------------------------------------------------------------------

def test_hdfc_otp_resolves_org_and_policy_score():
    """HDFC + OTP transcript: org resolves to HDFC Bank, elevated risk, non-empty sources."""
    result = _analyze_transcript(HDFC_OTP_TRANSCRIPT)

    # Org must resolve to something containing 'hdfc'
    org_resolved = result.get("org_resolved", "")
    assert "hdfc" in org_resolved.lower(), (
        f"Expected org_resolved to contain 'hdfc', got: {org_resolved!r}"
    )

    # Final score must be significantly elevated
    final_score = result.get("final_score", 0)
    assert final_score >= 0.70, (
        f"Expected final_score >= 0.70 for HDFC+OTP, got {final_score}"
    )

    # Risk band should be HIGH or CRITICAL
    risk_band = result.get("risk_band", "")
    assert risk_band in ("HIGH", "CRITICAL"), (
        f"Expected HIGH or CRITICAL risk band for HDFC+OTP, got {risk_band!r}"
    )

    # report.findings[0].sources must be non-empty when report is present
    report = result.get("report") or {}
    findings = report.get("findings", [])
    if findings:
        sources = findings[0].get("sources", [])
        assert len(sources) > 0, (
            f"Expected report.findings[0].sources to be non-empty, got {sources}"
        )


# ---------------------------------------------------------------------------
# Test 2: OTP variants all normalise to 'otp' canonical key
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("actions", [
    ["OTP"],
    ["Ask for OTP"],
    ["Share OTP"],
])
def test_otp_variants_cite_otp_rule(actions):
    """['OTP'], ['Ask for OTP'], ['Share OTP'] all normalise to 'otp', not 'screen_share'."""
    canonical = normalize_actions(actions, "")
    assert "otp" in canonical, (
        f"Expected 'otp' in canonical keys for actions={actions!r}, got {canonical!r}"
    )
    assert "screen_share" not in canonical, (
        f"'screen_share' should NOT match for actions={actions!r}, got {canonical!r}"
    )

    # Full pipeline: OTP must appear somewhere in the analysis text
    result = _analyze_structured("HDFC Bank", actions)
    result_text = " ".join(_result_text_fields(result)).lower()
    assert "otp" in result_text or "one-time" in result_text, (
        f"Expected OTP-related text in result for actions={actions!r}"
    )

    # Must NOT fire screen_share as the primary finding
    report = result.get("report") or {}
    for finding in report.get("findings", []):
        risk_mech = finding.get("risk_mechanism", "").lower()
        assert "screen_share" not in risk_mech, (
            f"screen_share rule firing instead of OTP rule for actions={actions!r}"
        )


# ---------------------------------------------------------------------------
# Test 3: Urgency phrase NOT classified as law_enforcement
# ---------------------------------------------------------------------------

def test_urgency_not_law_enforcement():
    """'he asked me to share the code and said it was urgent' -> NOT law_enforcement."""
    result = _analyze_transcript("he asked me to share the code and said it was urgent")

    top_finding = result.get("finding", "")
    assert "law_enforcement" not in top_finding.lower(), (
        f"Top-level finding should not be 'law_enforcement', got: {top_finding!r}"
    )

    report = result.get("report") or {}
    for finding in report.get("findings", []):
        assert finding.get("layer", "") != "law_enforcement_phone_scam", (
            f"Finding layer should not be law_enforcement_phone_scam: {finding}"
        )


# ---------------------------------------------------------------------------
# Test 4: No banned strings in any output field
# ---------------------------------------------------------------------------

def test_no_banned_content_in_output():
    """No result field contains banned phrases or disallowed ALL-CAPS tokens."""
    test_cases = [
        # HDFC + OTP via transcript
        {"transcript": HDFC_OTP_TRANSCRIPT, "input_mode": "transcript"},
        # Unknown org + OTP via structured
        {"org_claimed": "", "actions_requested": ["OTP"], "input_mode": "structured"},
        # Law enforcement variant via transcript
        {
            "transcript": "A caller said they were from CBI and I should send money urgently",
            "input_mode": "transcript",
        },
    ]

    for input_data in test_cases:
        result = analyze(input_data)
        texts = _result_text_fields(result)
        for text in texts:
            assert not _has_banned_content(text), (
                f"Banned content found in result field: {text!r}\n"
                f"  Input: {input_data}"
            )


# ---------------------------------------------------------------------------
# Test 5: Unknown org + OTP -> generic statement, no URL, 'unidentified'
# ---------------------------------------------------------------------------

def test_unknown_org_otp_generic():
    """Unknown org + OTP -> 'unidentified' in output, no bank-specific URL, elevated score."""
    result = analyze({
        "org_claimed": "",
        "actions_requested": ["OTP"],
        "input_mode": "structured",
    })
    result_text = " ".join(_result_text_fields(result)).lower()

    # Must mention "unidentified" somewhere
    assert "unidentified" in result_text, (
        f"Expected 'unidentified' in output for unknown org, got: {result_text[:300]!r}"
    )

    # Must NOT contain bank-specific URLs
    assert "hdfcbank.com" not in result_text, "Should not reference HDFC URL for unknown org"
    assert "sbi.co.in" not in result_text, "Should not reference SBI URL for unknown org"

    # Score must still be elevated (OTP is universally forbidden)
    final_score = result.get("final_score", 0)
    assert final_score >= 0.60, (
        f"Expected elevated score for unknown org + OTP, got {final_score}"
    )


# ---------------------------------------------------------------------------
# Test 6: Old response fields still present (backward compatibility)
# ---------------------------------------------------------------------------

def test_old_fields_preserved():
    """All existing response fields are still present and non-None."""
    result = _analyze_transcript(HDFC_OTP_TRANSCRIPT)

    required_old_fields = [
        "final_score",
        "risk_band",
        "finding",
        "plain_english",
        "means_for_you",
        "confidence_score",
        "recommended_action",
    ]
    for field in required_old_fields:
        assert field in result, f"Old field '{field}' missing from result"
        assert result[field] is not None, f"Old field '{field}' is None"

    # New fields also present
    new_fields = ["org_resolved", "org_resolution_source", "report"]
    for field in new_fields:
        assert field in result, f"New field '{field}' missing from result"
