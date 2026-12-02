from .rules import HARD_RULES
from .detectors import SMS_THRESHOLD, URL_THRESHOLD

HIGH_SCORE = 0.80


def decide(sms_prob, url_probs, rule_signals, whitelisted_urls):
    hard = [s for s in rule_signals if s in HARD_RULES]
    soft = [s for s in rule_signals if s not in HARD_RULES]

    flagged = []
    if sms_prob is not None and sms_prob >= SMS_THRESHOLD:
        flagged.append("sms_model_flagged")
    if any(p >= URL_THRESHOLD for p in url_probs.values()):
        flagged.append("url_model_flagged")
    top = max([sms_prob or 0.0] + list(url_probs.values()))

    # 1. a hard rule always wins, whatever the models say
    if hard:
        return "high_risk", max(0.95, top), f"Hard rule matched: {', '.join(hard)}."

    # 2. known-good link but the text itself looks flagged -> conflicting evidence
    if whitelisted_urls and flagged == ["sms_model_flagged"] and not soft:
        return "inconclusive", top, "The link is a known site, but the message text looks suspicious."

    # 3. model evidence, strengthened by soft rules
    if flagged:
        if top >= HIGH_SCORE or soft:
            return "high_risk", top, f"Detectors flagged it ({', '.join(flagged + soft)})."
        return "suspicious", top, f"Detectors flagged it ({', '.join(flagged)})."

    # 4. rules only
    if soft:
        return "suspicious", max(top, 0.40), f"Warning signs found: {', '.join(soft)}."

    # 5. nothing found: never say "safe"
    return "safe_unverified", top, "No known threat signals found. This is not a guarantee of safety."