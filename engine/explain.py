import re
import time
from .rules import BRANDS, CONFUSABLES

DEADLINE_MS = 2500

PHRASES = {
    "rule_urgent_suspension_match": "pressures you to act urgently by threatening to suspend or block an account",
    "rule_urgent_suspension_with_link": "pressures you to act urgently by threatening to suspend or block an account and points you to a link",
    "rule_credential_request_match": "asks for sensitive details such as an OTP, password or KYC information",
    "rule_credential_request_with_link": "asks for sensitive details such as an OTP, password or KYC information through a link",
    "rule_authority_impersonation_arrest": "claims to come from the police or a government agency and threatens arrest",
    "rule_advance_fee_prize": "promises a prize but asks you to pay a fee first",
    "rule_brand_impersonation": "uses a web address that imitates a well-known brand",
    "rule_mixed_script_host": "uses a web address that mixes different alphabets to imitate another site",
    "rule_punycode_host": "uses a web address with disguised characters",
    "rule_ip_host": "links to a raw IP address instead of a normal website name",
    "rule_suspicious_tld_with_keyword": "uses an unusual web address ending together with login or verification words",
    "rule_url_shortener": "uses a shortened link that hides the real destination",
    "sms_model_flagged": "has wording that matches known scam messages",
    "url_model_flagged": "has a web address that looks like known phishing links",
    "whitelisted_domain": "links to a well-known website",
}

ACTIONS = {
    "high_risk": "Do not click any link or reply. Do not share OTPs, passwords or card details. "
                 "If it mentions your bank, contact them through their official app or number.",
    "suspicious": "Be careful. Do not click the link or share personal details until you have "
                  "verified the sender through an official channel.",
    "inconclusive": "The signals conflict, so check the sender through an official app or website "
                    "before taking any action.",
    "safe_unverified": "Nothing suspicious was found, but this is not a guarantee. "
                       "Stay careful with links and requests for personal details.",
    "unsupported_input": "This input could not be analyzed. Paste the message text or a link.",
}

LABELS = {"high_risk": "High risk", "suspicious": "Suspicious", "inconclusive": "Inconclusive",
          "safe_unverified": "Safe-looking but unverified", "unsupported_input": "Unsupported input"}


def _reasons(ev):
    sigs = []
    for d in ev.get("detector_results", []):
        sigs += d.get("signals", [])
    out = []
    for s in dict.fromkeys(sigs):
        p = PHRASES.get(s)
        if p and p not in out:
            out.append(p)
    return out


def template_explanation(ev):
    verdict = ev["policy_evaluation"]["verdict"]
    reasons = [r for r in _reasons(ev) if r != PHRASES["whitelisted_domain"]]
    if verdict in ("high_risk", "suspicious") and reasons:
        shown = reasons[:3]
        joined = shown[0] if len(shown) == 1 else ", ".join(shown[:-1]) + " and " + shown[-1]
        lead = "Flagged as high risk" if verdict == "high_risk" else "Flagged as suspicious"
        return f"{lead} because it {joined}. {ACTIONS[verdict]}"
    return ACTIONS[verdict]


def build_prompt(ev):
    verdict = ev["policy_evaluation"]["verdict"]
    lines = "\n".join(f"- {r}" for r in _reasons(ev)) or "- (no specific signals)"
    return (
        "You are a security assistant explaining a message analysis result to a non-expert.\n"
        f"The authoritative verdict is: {LABELS[verdict].upper()}.\n"
        f"Detected evidence:\n{lines}\n\n"
        "Write exactly 2 short sentences in plain language. Do NOT change the verdict. "
        "Do NOT mention anything that is not listed above."
    )


BAD_FOR_RISKY = re.compile(r"(?<!un)\b(safe|legitimate|genuine|trustworthy|harmless)\b|nothing to worry|no risk", re.I)
BAD_FOR_SAFE = re.compile(r"guarantee|100 ?%|completely safe|definitely safe|\bscam\b|\bphishing\b|high risk|dangerous", re.I)
URL_IN_TEXT = re.compile(r"(?i)(?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,}")


def validate(text, ev):
    verdict = ev["policy_evaluation"]["verdict"]
    if not text or len(text) > 500 or text.count(".") > 5:
        return False, "bad_length"
    if verdict in ("high_risk", "suspicious") and BAD_FOR_RISKY.search(text):
        return False, "verdict_contradiction"
    if verdict == "safe_unverified" and BAD_FOR_SAFE.search(text):
        return False, "overclaim_for_safe_verdict"
    urls = " ".join(ev.get("extracted_entities", {}).get("urls", [])).lower()
    for m in URL_IN_TEXT.finditer(text):
        if m.group(0).lower().rstrip(".") not in urls:
            return False, "unknown_url_in_output"
    haystack = urls.translate(CONFUSABLES)
    for brand in BRANDS:
        if brand in text.lower() and brand not in haystack:
            return False, "unknown_brand_in_output"
    return True, "ok"


def explain(ev, llm_fn=None):
    """llm_fn(prompt) -> str. When None, or on any failure, the template is used."""
    if ev["policy_evaluation"]["verdict"] == "unsupported_input" or llm_fn is None:
        ev["explanation"] = {"generator_id": "template", "generator_status": "fallback_template",
                             "summary_text": template_explanation(ev), "validated": True}
        return ev
    status, text = "success", ""
    t0 = time.time()
    try:
        text = llm_fn(build_prompt(ev)).strip()
        if (time.time() - t0) * 1000 > DEADLINE_MS:
            status = "timeout"
        else:
            ok, why = validate(text, ev)
            if not ok:
                status = "validation_rejected"
    except MemoryError:
        status = "oom"
    except Exception:
        status = "fallback_template"
    if status != "success":
        text = template_explanation(ev)
    ev["explanation"] = {"generator_id": "local-llm-llama3.2-1b" if status == "success" else "template",
                         "generator_status": status, "summary_text": text, "validated": True}
    return ev