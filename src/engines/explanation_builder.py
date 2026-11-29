"""
SafeMailX — Explanation Builder
Generates a structured `report` dict from layer evidence, resolved org and policy data.

Templates are keyed by canonical action × org_type in call_explanation_templates.json.
Source URLs come only from org_policies.json — never invented.
"""
import json
import logging
from pathlib import Path
from typing import Optional

logger = logging.getLogger("EXPLANATION_BUILDER")

_TEMPLATES_PATH = Path(__file__).resolve().parents[1] / "data" / "call_explanation_templates.json"
_TEMPLATES: Optional[dict] = None

# Writing standards (§4): words never allowed in generated output
_BANNED_PHRASES = ["LOGICAL PROOF", "thief", "proves", "claiming to be an unknown caller",
                   "NEVER", "certainly", "almost certainly"]

# 4+ letter all-caps words allowed (acronyms)
_ALLOWED_ALLCAPS = {"OTP", "PIN", "CVV", "KYC", "UPI", "HDFC", "SBI", "ICICI", "CBI",
                    "RBI", "UIDAI", "TRAI", "PNB", "DTDC", "DHL", "DRI", "NCIB"}


def _load_templates() -> dict:
    global _TEMPLATES
    if _TEMPLATES is not None:
        return _TEMPLATES
    try:
        with open(_TEMPLATES_PATH, "r", encoding="utf-8") as f:
            _TEMPLATES = json.load(f)
    except Exception as e:
        logger.warning("[EXPL_BUILDER] Cannot load templates: %s", e)
        _TEMPLATES = {}
    return _TEMPLATES


def _fill(template_str: str, org: str) -> str:
    """Replace {org} placeholder with the org display name."""
    return template_str.replace("{org}", org)


def _fill_list(lst: list, org: str) -> list:
    return [_fill(item, org) for item in lst]


def _pick_template(canonical_key: str, org_type: str) -> Optional[dict]:
    """Find the best template for (canonical_key, org_type), falling back to 'default'."""
    templates = _load_templates()
    section = templates.get(canonical_key)
    if not section:
        return None
    return section.get(org_type) or section.get("default")


def _sources_from_policy(policy_entry: Optional[dict]) -> list:
    """Build sources list from org_policies.json data only — never invent URLs."""
    if not policy_entry:
        return []
    sources = []
    verified = policy_entry.get("verified_source", "")
    if verified:
        sources.append({"label": "Official fraud-awareness page", "url": verified})
    for url in policy_entry.get("policy_urls", []):
        if url != verified:
            sources.append({"label": url, "url": url})
    return sources[:2]  # cap at 2 sources per finding


def build_report(
    org_resolved: dict,
    canonical_actions: list,
    layer_results: dict,
    risk_band: str,
    final_score: float,
    confidence_score: float,
    qwen_available: bool,
) -> dict:
    """
    Build the structured `report` dict.

    Args:
        org_resolved    : dict from org_resolver.resolve_org()
        canonical_actions: list of canonical action keys from normalize_actions()
        layer_results   : raw layer dict from scam_intelligence_engine
        risk_band       : SAFE | SUSPICIOUS | HIGH RISK | CRITICAL
        final_score     : float
        confidence_score: float
        qwen_available  : bool

    Returns:
        dict with keys: headline, summary, findings, impact, actions,
                        if_already_shared, caller_check, confidence, generated_by
    """
    display_name   = org_resolved.get("display_name", "")
    org_type       = org_resolved.get("org_type", "")
    policy_entry   = org_resolved.get("policy_entry")
    org_source     = org_resolved.get("source", "none")  # claimed | transcript | none

    # Determine the primary canonical action to drive template selection
    primary_action = canonical_actions[0] if canonical_actions else None

    # Determine template key
    if primary_action:
        tmpl_key = primary_action
        # Map authority/arrest to a named template
        if org_type == "law_enforcement" and primary_action in ("money_transfer", "otp", "pin"):
            tmpl_key = "authority_arrest"
    elif not display_name:
        tmpl_key = "unknown_org"
    else:
        tmpl_key = "unknown_org"

    tmpl = _pick_template(tmpl_key, org_type) or _pick_template("unknown_org", "default") or {}

    org_label = display_name if display_name else "an unidentified caller"

    headline      = _fill(tmpl.get("headline",      f"Risk detected: {risk_band.lower()} ({org_label})"), org_label)
    summary       = _fill(tmpl.get("observation",   f"A call was received from {org_label}."), org_label)
    policy_basis  = _fill(tmpl.get("policy_basis",  ""), org_label)
    risk_mech     = _fill(tmpl.get("risk_mechanism",""), org_label)
    assessment    = _fill(tmpl.get("assessment",    ""), org_label)
    impact        = _fill(tmpl.get("impact",        ""), org_label)
    actions_list  = _fill_list(tmpl.get("actions",  []), org_label)
    already_list  = _fill_list(tmpl.get("if_already_shared", []), org_label)
    sources       = _sources_from_policy(policy_entry)

    # Build findings list (one primary finding)
    findings = []
    if policy_basis:
        findings.append({
            "id":           "primary",
            "title":        f"Policy analysis: {org_label}",
            "observation":  summary,
            "policy_basis": policy_basis,
            "risk_mechanism": risk_mech,
            "assessment":   assessment,
            "severity":     risk_band,
            "sources":      sources,
        })

    # caller_check: official number from policy data only
    caller_check = None
    if policy_entry:
        official_numbers = policy_entry.get("official_numbers", [])
        if official_numbers:
            caller_check = (
                f"{org_label} contacts customers from its official helpline numbers. "
                f"You may verify by calling: {', '.join(official_numbers[:2])}."
            )

    return {
        "headline":         headline,
        "summary":          summary,
        "findings":         findings,
        "impact":           impact,
        "actions":          actions_list,
        "if_already_shared": already_list,
        "caller_check":     caller_check,
        "confidence": {
            "value": round(confidence_score, 2),
            "basis": "rules+llm" if qwen_available else "rules",
        },
        "generated_by":     "rules+llm" if qwen_available else "rules",
    }


def sanitise_text(text: str) -> str:
    """
    Post-processing: strip banned phrases and disallowed ALL-CAPS words.
    Used as a validation pass on LLM output before exposing it to the user.
    """
    import re
    for phrase in _BANNED_PHRASES:
        text = re.sub(re.escape(phrase), "", text, flags=re.IGNORECASE)

    # Strip 4+ letter all-caps words not in the allowed list
    def _replace_caps(m):
        word = m.group(0)
        if word in _ALLOWED_ALLCAPS:
            return word
        return word.capitalize()

    text = re.sub(r"\b[A-Z]{4,}\b", _replace_caps, text)
    return text.strip()


def has_banned_content(text: str) -> bool:
    """Return True if text contains any banned phrase (used to detect bad LLM output)."""
    import re
    text_lower = text.lower()
    for phrase in _BANNED_PHRASES:
        if phrase.lower() in text_lower:
            return True
    # Also flag 4+ letter ALL-CAPS words not in allowed list
    for m in re.finditer(r"\b[A-Z]{4,}\b", text):
        if m.group(0) not in _ALLOWED_ALLCAPS:
            return True
    return False
