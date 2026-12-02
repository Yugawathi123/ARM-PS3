import json
import uuid
import time
import hashlib
import unicodedata

from .normalizer import normalize, extract_urls, extract_phones, classify_input
from .rules import text_rules, url_rules, HARD_RULES
from .whitelist import Whitelist
from . import detectors
from ml.paths import DATA_RAW
from .policy import decide

WL = Whitelist(DATA_RAW / "tranco.csv")
MAX_LEN = 2000


def _base(raw_text, input_type, urls, phones):
    return {
        "version": "1.0.0",
        "event_id": str(uuid.uuid4()),
        "timestamp_epoch_ms": int(time.time() * 1000),
        "source": {"type": "manual_entry"},
        "input_digest_sha256": hashlib.sha256(raw_text.encode("utf-8")).hexdigest(),
        "input_type": input_type,
        "extracted_entities": {"urls": urls, "phone_numbers": phones},
    }


def _has_bad_chars(text):
    # control, surrogate or private-use characters mean garbage or binary input
    return any(unicodedata.category(c) in ("Cc", "Cs", "Co") for c in text)


def analyze(raw):
    text = normalize(raw)
    if not text or len(text) > MAX_LEN or _has_bad_chars(text):
        ev = _base(text, "unsupported", [], [])
        ev["detector_results"] = []
        ev["policy_evaluation"] = {
            "verdict": "unsupported_input",
            "aggregate_risk_score": 0.0,
            "primary_reason": "Empty, too long or unreadable input.",
        }
        return ev

    urls = extract_urls(text)[:5]
    input_type = classify_input(text, urls)
    wl_urls = [u for u in urls if WL.matches(u)]
    open_urls = [u for u in urls if u not in wl_urls]

    signals = []
    if input_type == "sms":
        signals += text_rules(text, has_unverified_link=bool(open_urls))
    for u in open_urls:
        signals += url_rules(u)
    signals = list(dict.fromkeys(signals))

    sms_prob = detectors.sms_probability(text) if input_type == "sms" else None
    url_probs = {}
    for u in open_urls:
        try:
            url_probs[u] = detectors.url_probability(u)
        except ValueError:        # malformed link: no model evidence for it
            pass
    verdict, score, reason = decide(sms_prob, url_probs, signals, wl_urls)

    results = []
    rule_score = 1.0 if any(s in HARD_RULES for s in signals) else (0.5 if signals else 0.0)
    results.append({
        "detector_id": "fast-rule-engine",
        "detector_version": "0.1.0",
        "raw_score": rule_score,
        "calibrated_score": rule_score,
        "signals": signals,
    })
    if sms_prob is not None:
        results.append({
            "detector_id": "sms-classifier",
            "detector_version": "0.1.0",
            "raw_score": round(sms_prob, 4),
            "calibrated_score": None,
            "signals": ["sms_model_flagged"] if sms_prob >= detectors.SMS_THRESHOLD else [],
        })
    for u, p in url_probs.items():
        results.append({
            "detector_id": "url-classifier",
            "detector_version": "0.1.0",
            "url": u,
            "raw_score": round(p, 4),
            "calibrated_score": round(p, 4),
            "signals": ["url_model_flagged"] if p >= detectors.URL_THRESHOLD else [],
        })
    for u in wl_urls:
        results.append({
            "detector_id": "whitelist",
            "detector_version": "0.1.0",
            "url": u,
            "raw_score": 0.0,
            "calibrated_score": 0.0,
            "signals": ["whitelisted_domain"],
        })

    ev = _base(text, input_type, urls, extract_phones(text))
    ev["detector_results"] = results
    ev["policy_evaluation"] = {
        "policy_version": "0.1.0",
        "verdict": verdict,
        "aggregate_risk_score": round(score, 4),
        "primary_reason": reason,
    }
    ev["explanation"] = None      # filled later by the Llama layer
    return ev


if __name__ == "__main__":
    print("Threat engine test. Empty line to quit.")
    while True:
        s = input("\nInput: ")
        if not s.strip():
            break
        print(json.dumps(analyze(s), indent=2, ensure_ascii=False))