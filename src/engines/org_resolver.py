"""
SafeMailX — Org Resolver
Extracts the claimed organisation from either an explicit org_claimed string or
a free-text transcript, using word-boundary regex matching against org_policies.json
aliases plus the ORG_TYPE_MAP keyword list.

Returns a dict:
  display_name  : str  — canonical display name ("HDFC Bank"), or "" if unresolved
  org_type      : str  — "bank" | "uidai" | "law_enforcement" | … | "" if unknown
  policy_key    : str  — key in org_policies.json, or ""
  source        : "claimed" | "transcript" | "none"
"""
import json
import logging
import re
from pathlib import Path
from typing import Optional

logger = logging.getLogger("ORG_RESOLVER")

_ORG_POLICIES_PATH = Path(__file__).resolve().parents[1] / "data" / "org_policies.json"
_ORG_POLICIES: Optional[dict] = None

# Fallback keyword → (display_name, org_type) for orgs not in org_policies.json
_KEYWORD_FALLBACK = [
    # Banks
    (["hdfc", "housing development finance"], "HDFC Bank", "bank"),
    (["sbi", "state bank"], "State Bank of India", "bank"),
    (["icici"], "ICICI Bank", "bank"),
    (["axis bank", "axis"], "Axis Bank", "bank"),
    (["kotak mahindra", "kotak bank", "kotak"], "Kotak Mahindra Bank", "bank"),
    (["pnb", "punjab national"], "Punjab National Bank", "bank"),
    (["canara"], "Canara Bank", "bank"),
    (["idfc"], "IDFC FIRST Bank", "bank"),
    (["bank of baroda", "bob"], "Bank of Baroda", "bank"),
    (["union bank"], "Union Bank of India", "bank"),
    (["yes bank"], "Yes Bank", "bank"),
    (["bank"], "Bank", "bank"),
    # Regulators
    (["rbi", "reserve bank"], "Reserve Bank of India", "regulatory"),
    (["uidai", "aadhaar", "aadhar", "unique identification"], "UIDAI", "uidai"),
    (["trai", "telecom regulatory"], "TRAI", "regulatory"),
    # Tax
    (["income tax", "it department", "income-tax", "tds", "tax department", "tax officer"], "Income Tax Department", "income_tax"),
    (["gst"], "GST Department", "income_tax"),
    # Law enforcement
    (["cbi"], "CBI", "law_enforcement"),
    (["enforcement directorate", "ed"], "Enforcement Directorate", "law_enforcement"),
    (["police", "cyber crime", "cyber police", "narcotics", "ncib"], "Police", "law_enforcement"),
    (["customs", "dri", "indian customs"], "Customs Department", "law_enforcement"),
    (["court", "judiciary", "supreme court"], "Court", "law_enforcement"),
    # Telecom
    (["jio", "reliance jio"], "Jio", "telecom"),
    (["airtel", "bharti airtel"], "Airtel", "telecom"),
    (["vodafone"], "Vodafone", "telecom"),
    (["bsnl"], "BSNL", "telecom"),
    # Payment
    (["paytm"], "Paytm", "payment"),
    (["phonepe", "phone pe"], "PhonePe", "payment"),
    (["google pay", "gpay"], "Google Pay", "payment"),
    (["bhim"], "BHIM", "payment"),
    # E-commerce / courier
    (["amazon"], "Amazon India", "ecommerce"),
    (["flipkart"], "Flipkart", "ecommerce"),
    (["fedex"], "FedEx", "courier"),
    (["dhl"], "DHL", "courier"),
    (["bluedart", "blue dart"], "BlueDart", "courier"),
    (["dtdc"], "DTDC", "courier"),
    (["india post"], "India Post", "courier"),
]


def _load_policies() -> dict:
    global _ORG_POLICIES
    if _ORG_POLICIES is not None:
        return _ORG_POLICIES
    try:
        with open(_ORG_POLICIES_PATH, "r", encoding="utf-8") as f:
            _ORG_POLICIES = json.load(f)
    except Exception as e:
        logger.warning("[ORG_RESOLVER] Cannot load org_policies.json: %s", e)
        _ORG_POLICIES = {}
    return _ORG_POLICIES


def _word_boundary_match(keyword: str, text: str) -> bool:
    """Case-insensitive word-boundary regex match (safe for short patterns like 'ed')."""
    if len(keyword.strip()) <= 2:
        # Very short strings: require exact word match to avoid false positives
        pattern = r"\b" + re.escape(keyword.strip()) + r"\b"
    else:
        pattern = r"\b" + re.escape(keyword.strip()) + r"\b"
    return bool(re.search(pattern, text, re.IGNORECASE))


def _try_policy_db(text: str) -> Optional[tuple]:
    """
    Try to match text against org_policies.json aliases.
    Returns (policy_key, entry) for the longest-alias match, or None.
    """
    policies = _load_policies()
    best_len = 0
    best_key = None
    best_entry = None

    for key, entry in policies.items():
        candidates = [entry.get("name", "")] + entry.get("aliases", [])
        # Sort longest-first so "HDFC Bank" matches before "HDFC"
        for alias in sorted(candidates, key=len, reverse=True):
            if not alias:
                continue
            if _word_boundary_match(alias, text):
                if len(alias) > best_len:
                    best_len = len(alias)
                    best_key = key
                    best_entry = entry
                break  # found a match in this entry; don't double-count

    if best_key:
        return best_key, best_entry
    return None


def _try_keyword_fallback(text: str) -> Optional[tuple]:
    """
    Try the keyword fallback list.
    Returns (display_name, org_type) for the longest keyword match, or None.
    """
    text_lower = text.lower()
    best_len = 0
    best_display = None
    best_type = None

    for keywords, display_name, org_type in _KEYWORD_FALLBACK:
        for kw in sorted(keywords, key=len, reverse=True):
            if _word_boundary_match(kw, text_lower):
                if len(kw) > best_len:
                    best_len = len(kw)
                    best_display = display_name
                    best_type = org_type
                break

    if best_display:
        return best_display, best_type
    return None


def resolve_org(org_claimed: str, transcript: str) -> dict:
    """
    Resolve the organisation from org_claimed (explicit) or transcript (inferred).

    Returns:
        {
          "display_name": str,
          "org_type": str,
          "policy_key": str,
          "policy_entry": dict | None,
          "source": "claimed" | "transcript" | "none",
        }
    """
    empty = {
        "display_name": "",
        "org_type": "",
        "policy_key": "",
        "policy_entry": None,
        "source": "none",
    }

    # ── 1. Try explicit org_claimed first ─────────────────────────────────────
    for text, source in [(org_claimed, "claimed"), (transcript, "transcript")]:
        if not text or not text.strip():
            continue

        # Try policy DB (authoritative)
        match = _try_policy_db(text)
        if match:
            policy_key, entry = match
            return {
                "display_name": entry.get("name", org_claimed),
                "org_type":     entry.get("org_type", ""),
                "policy_key":   policy_key,
                "policy_entry": entry,
                "source":       source,
            }

        # Try keyword fallback
        fb = _try_keyword_fallback(text)
        if fb:
            display_name, org_type = fb
            return {
                "display_name": display_name,
                "org_type":     org_type,
                "policy_key":   "",
                "policy_entry": None,
                "source":       source,
            }

    return empty
