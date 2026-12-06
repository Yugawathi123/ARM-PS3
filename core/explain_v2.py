"""Explanations (arch 4.4-4.5): signal cards -> Llama prompt (jobs A + B in one call), the template explainer, and
the validator that decides whether a Llama answer may replace the template.

Pure Python (json, re, yaml): used by the engine (.venv) and by the Llama runner (~/et-env). The Kotlin port
(PromptBuilder.kt, ExplanationValidator.kt) must give the same prompt and the same decisions; the shared fixtures in
artifacts/android/llm_fixtures.json check that.

The model never sees the raw message: only the verdict, the signal cards (id + one-line fact) and the allowed actions.
The verdict is fixed before Llama runs; Llama can only explain it, never change it.
"""
import csv
import json
import re
from functools import lru_cache
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "shared" / "llm" / "action_catalog.yaml"
SYSTEM = ROOT / "shared" / "llm" / "system_prompt.txt"
BRANDS = ROOT / "shared" / "brands" / "brand_list.csv"

PROMPT_VERSION = "2.3.0"   # 2.x guided JSON; 2.2 headline + actions prompt; 2.3 headline start forced by verdict
MAX_CARDS = 6
# Llama runs AFTER the verdict (the template is on screen at once) and replaces the headline when it is ready.
# The architecture's 8 s could not be met on a mid-range phone: Phase 7 measured 54-77 s per explanation on an
# OPPO CPH2553 (MT6833), so the budget is 120 s (user decision at CHECKPOINT 7, option 1a).
DEADLINE_MS = 120_000
LIMITS = {"headline": 100, "reason": 220, "reasons": 3, "actions": 4, "total": 700}
ASSISTANT_PREFIX = '{"headline": "'     # the answer is forced to start as our JSON object

VERDICT_LINE = {
    "HIGH_RISK": "HIGH_RISK (very likely a scam or phishing)",
    "SUSPICIOUS": "SUSPICIOUS (warning signs were found; it could be a scam)",
    "INCONCLUSIVE": "INCONCLUSIVE (some checks could not run, so no clear answer)",
    "SAFE_UNVERIFIED": "SAFE_UNVERIFIED (no warning signs were found, but that does not prove it is safe)",
}
TEMPLATE_HEADLINE = {
    "HIGH_RISK": "High risk: this looks like a scam.",
    "SUSPICIOUS": "Be careful: this message has warning signs.",
    "INCONCLUSIVE": "We could not finish checking this message.",
    "SAFE_UNVERIFIED": "No warning signs found, but this is not a guarantee.",
}
# The runner writes the start of the headline from the verdict; the model only finishes the sentence. Without this the
# 1B model wrote "This could be a scam" for most HIGH_RISK cases (softening the verdict) in the Phase 5 dev run.
HEADLINE_START = {"HIGH_RISK": "This is very likely a scam", "SUSPICIOUS": "This could be a scam"}
SEVERITY_ORDER = {"critical": 0, "medium": 1, "high": 2, "flag": 3, "low": 4}

# One worked example (few-shot). Its ids are not real signals of the case being explained, so the validator would
# reject a copy of it.
EXAMPLE_USER = """VERDICT: HIGH_RISK (very likely a scam or phishing)
SIGNALS:
- example.otp: Asks you to share a one-time password (OTP)
- example.deadline: Threatens to block something within a short deadline
ACTIONS:
- dont_click: don't open the link or reply
- never_share_otp: never share OTP, PIN or password
- call_1930: call helpline 1930 if money was lost"""
EXAMPLE_ASSISTANT = ('{"headline": "This is very likely a scam to steal your OTP.", "reasons": [], '
                     '"action_ids": ["never_share_otp", "dont_click"]}')
EXAMPLE_SAFE_USER = """VERDICT: SAFE_UNVERIFIED (no warning signs were found, but that does not prove it is safe)
SIGNALS:
(none)
ACTIONS:
- open_official_app: check only in the official app or website
- check_with_sender: contact the sender through a trusted number or app"""
EXAMPLE_SAFE_ASSISTANT = ('{"headline": "No warning signs were found in this message.", "reasons": [], '
                          '"action_ids": ["check_with_sender"]}')
# Llama runs only for HIGH_RISK / SUSPICIOUS, so the SAFE example (prompt <= 2.1) is no longer sent: every prompt
# token is processed on each request, twice on Android 1.4.0 (see LlmEngineV2.kt).
# Tried on dev without any example (2.4): the model then only closed the forced headline start and copied the whole
# action list, adding nothing over the template. With the example it names a warning sign, but sometimes copies the
# example's "OTP" into unrelated cases (see docs/EVALUATION_NOTES.md 6).
EXAMPLES = [(EXAMPLE_USER, EXAMPLE_ASSISTANT)]


@lru_cache(maxsize=1)
def catalog():
    c = yaml.safe_load(open(CATALOG, encoding="utf-8"))
    c["by_id"] = {a["id"]: a for a in c["actions"]}
    return c


def allowed_actions(verdict):
    """The actions Llama is offered for this verdict (catalog `offer`), each also allowed for the verdict."""
    c = catalog()
    return [c["by_id"][i] for i in c["offer"].get(verdict, []) if verdict in c["by_id"][i]["verdicts"]]


@lru_cache(maxsize=1)
def system_prompt():
    return open(SYSTEM, encoding="utf-8").read().strip()


@lru_cache(maxsize=1)
def brand_words():
    """Brand names and tokens (3+ letters) the validator treats as entities."""
    out = set()
    for row in csv.DictReader(l for l in open(BRANDS, encoding="utf-8") if not l.startswith("#")):
        out.add(row["name"].lower())
        out.update(t.lstrip("=").lower() for t in row["tokens"].split() if len(t.lstrip("=")) >= 3)
    return sorted(out)


def _one_line(s):
    """One line, and no chat-control markers: the phone's tokenizer reads "<|...|>" in the prompt as special tokens,
    so text that came from the message (a domain, a brand) must never be able to form one."""
    return " ".join(str(s).split()).replace("<|", "< |").replace("|>", "| >")


def cards(ev):
    """Signal cards: (id, fact), strongest first, one per id, at most MAX_CARDS.
    Only for HIGH_RISK and SUSPICIOUS: under SAFE_UNVERIFIED or INCONCLUSIVE the signals present (low checks, or an
    ML band the allowlist cancelled) did NOT count, and listing them as reasons would contradict the headline
    ("No warning signs found" + "The wording resembles known scam messages")."""
    if ev.get("policy", {}).get("verdict") not in ("HIGH_RISK", "SUSPICIOUS"):
        return []
    sigs = [s for s in ev.get("signals", []) if isinstance(s, dict) and s.get("id") and s.get("fact")]
    sigs.sort(key=lambda s: SEVERITY_ORDER.get(s.get("severity") or s.get("band"), 9))
    out, seen = [], set()
    for s in sigs:
        if s["id"] in seen:
            continue
        seen.add(s["id"])
        out.append((s["id"], _one_line(s["fact"])))
    return out[:MAX_CARDS]


def user_prompt(ev):
    v = ev["policy"]["verdict"]
    lines = [f"VERDICT: {VERDICT_LINE[v]}", "SIGNALS:"]
    cs = cards(ev)
    lines += [f"- {i}: {f}" for i, f in cs] if cs else ["(none)"]
    lines.append("ACTIONS:")
    lines += [f"- {a['id']}: {a['prompt']}" for a in allowed_actions(v)]
    return "\n".join(lines)


def _turn(role, text):
    return f"<|start_header_id|>{role}<|end_header_id|>\n\n{text}<|eot_id|>"


def static_prefix():
    """The constant start of every prompt (system prompt + worked examples). The runtime computes it once and keeps
    it in the KV cache, so each request only processes its own part."""
    out = "<|begin_of_text|>" + _turn("system", system_prompt())
    for u, a in EXAMPLES:
        out += _turn("user", u) + _turn("assistant", a)
    return out


def headline_start(ev):
    return HEADLINE_START.get(ev["policy"]["verdict"], "")


def chat_prompt(ev):
    """The full Llama 3 chat prompt, ending with the forced start of the answer (JSON + start of the headline)."""
    return (static_prefix() + _turn("user", user_prompt(ev))
            + "<|start_header_id|>assistant<|end_header_id|>\n\n" + ASSISTANT_PREFIX + headline_start(ev))


# Llama writes the headline (job A) and picks the actions (job B). Reason sentences come from the fixed facts:
# in the Phase 5 hand review, 13 of 64 Llama-written reason sentences on the held-out split were wrong or misleading
# (e.g. "Requesting a PIN to pay is a red flag" for a PIN-to-RECEIVE scam), while headlines and action picks were
# reliable. Set LLM_REASONS = True only for a model that passes that review (docs/EVALUATION_NOTES.md 6).
LLM_REASONS = False


def reason_ids(ev, llm_reasons=None):
    """Signals that get a Llama-written reason in guided generation (none unless LLM_REASONS)."""
    on = LLM_REASONS if llm_reasons is None else llm_reasons
    return [i for i, _ in cards(ev)][:LIMITS["reasons"]] if on else []


def llm_applicable(ev):
    """Llama runs only when there is evidence to explain. For SAFE_UNVERIFIED and INCONCLUSIVE it added nothing in
    the Phase 5 run (125/125 SAFE answers had the same headline), so the template is shown."""
    return ev["policy"]["verdict"] in ("HIGH_RISK", "SUSPICIOUS")


def template(ev):
    """Deterministic explanation, shown at once; Llama may replace it only after validation."""
    v = ev["policy"]["verdict"]
    if v not in TEMPLATE_HEADLINE:
        return {"headline": "This input can't be checked (empty, too long or not text).", "reasons": [],
                "action_ids": []}
    return {"headline": TEMPLATE_HEADLINE[v],
            "reasons": [{"signal_id": i, "text": f} for i, f in cards(ev)[:LIMITS["reasons"]]],
            "action_ids": list(catalog()["defaults"][v])}


# ---------------------------------------------------------------------------------------------------- validator
_NUM = re.compile(r"\d[\d,]*(?:\.\d+)?")
_DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b")
# Words that contradict the verdict. Phrases, not single words: "stay safe" is fine advice under HIGH_RISK.
_CLAIMS_SAFE = re.compile(
    r"\b(?:is|looks|seems|appears|it's|its)\s+(?:completely\s+|totally\s+|probably\s+|likely\s+)?(?:safe|legit|"
    r"legitimate|genuine|fine|harmless|trustworthy|authentic)\b|\bnot\s+(?:a\s+)?(?:scam|fraud|"
    r"phishing|dangerous|risky)\b|\bno\s+(?:risk|danger|threat)\b|\bnothing\s+to\s+worry\b|\bsafe\s+to\s+"
    r"(?:click|open|reply|use|pay|share|trust)\b|\byou\s+can\s+(?:trust|click|open|safely)\b", re.I)
_CLAIMS_SCAM = re.compile(
    r"\b(?:is|looks|seems|appears|it's|its)\s+(?:definitely\s+|clearly\s+|likely\s+|probably\s+)?(?:a\s+)?"
    r"(?:scam|fraud|fake|phishing|malicious|dangerous)\b|\bhigh\s+risk\b", re.I)
_CLAIMS_CERTAIN_SAFE = re.compile(r"\b(?:verified|guaranteed|definitely|certainly|100%)\s+(?:safe|genuine|real|"
                                  r"legitimate)\b|\bconfirmed\s+(?:safe|genuine)\b", re.I)


# Grounding: what the scam is ABOUT must come from the signal facts, not from the action labels or the example.
# (In the Phase 5 test review, 39/64 headlines said "to steal your OTP" with no OTP signal: "OTP" was only in the
# action label "never share OTP, PIN or password" and in the worked example.) A topic word in Llama's text must
# occur in the facts (singular or plural).
TOPIC_WORDS = ["otp", "pin", "password", "kyc", "card", "login", "upi", "aadhaar", "pan", "refund", "prize", "lottery",
               "loan", "parcel", "electricity", "arrest", "police", "apk", "app", "job", "reward", "cashback", "account",
               "bank", "tax", "challan", "customs", "delivery", "fee"]
_TOPIC = re.compile(r"\b(" + "|".join(TOPIC_WORDS) + r")s?\b", re.I)


def _facts_text(ev):
    return "\n".join(f for _, f in cards(ev))


def _topic_error(text, facts):
    have = {m.group(1).lower() for m in _TOPIC.finditer(facts)}
    for m in _TOPIC.finditer(text):
        if m.group(1).lower() not in have:
            return f"topic {m.group(0)!r} is not in the signal facts"
    return None


def _norm_num(s):
    return s.replace(",", "").rstrip(".")


def _wording_error(verdict, text):
    if verdict in ("HIGH_RISK", "SUSPICIOUS"):
        m = _CLAIMS_SAFE.search(text)
    elif verdict == "SAFE_UNVERIFIED":
        m = _CLAIMS_SCAM.search(text) or _CLAIMS_CERTAIN_SAFE.search(text)
    else:   # INCONCLUSIVE: neither a safe nor a scam claim
        m = _CLAIMS_SAFE.search(text) or _CLAIMS_SCAM.search(text) or _CLAIMS_CERTAIN_SAFE.search(text)
    return f"contradicts {verdict}: {m.group(0)!r}" if m else None


def _entity_error(text, corpus):
    low, c = text.lower(), corpus.lower()
    cnum = _norm_num(c)
    for n in _NUM.findall(low):
        if _norm_num(n) not in cnum:
            return f"number {n!r} is not in the input"
    for d in _DOMAIN.findall(low):
        if d not in c:
            return f"domain {d!r} is not in the input"
    for b in brand_words():
        if re.search(r"(?<![a-z0-9])" + re.escape(b) + r"(?![a-z0-9])", low) and b not in c:
            return f"brand {b!r} is not in the input"
    return None


def parse_completion(completion):
    """completion = ASSISTANT_PREFIX + generated text. Returns (obj, error, repaired).

    One format repair, lossless and unambiguous: a reason written as {"<signal_id>": "<text>"} (one key) becomes
    {"signal_id": "<signal_id>", "text": "<text>"}. The 1B model often writes that shape. Every check (ids, entities,
    wording, length) still runs on the result. `repaired` is reported so the strict rate stays visible."""
    s = completion.strip()
    try:
        obj = json.loads(s)
    except (ValueError, TypeError) as e:
        return None, f"not valid JSON ({type(e).__name__})", False
    repaired = False
    if isinstance(obj, dict) and isinstance(obj.get("reasons"), list):
        fixed = []
        for r in obj["reasons"]:
            if isinstance(r, dict) and len(r) == 1 and "signal_id" not in r and "text" not in r:
                (k, v), = r.items()
                if isinstance(v, str):
                    r, repaired = {"signal_id": k, "text": v}, True
            fixed.append(r)
        obj["reasons"] = fixed
    return obj, None, repaired


def validate(completion, ev, elapsed_ms=0, llm_reasons=None):
    """-> {"status": validated | timeout | rejected_json | rejected_length | rejected_ids | rejected_entities |
    rejected_ungrounded | rejected_wording, "text": the explanation to SHOW (Llama's if validated, else the template), "error": ...}"""
    tmpl = template(ev)

    def reject(status, err):
        return {"status": status, "text": tmpl, "error": err}

    if elapsed_ms > DEADLINE_MS:
        return reject("timeout", f"{elapsed_ms:.0f} ms > {DEADLINE_MS} ms")
    obj, err, repaired = parse_completion(completion)
    if err:
        return reject("rejected_json", err)
    if not isinstance(obj, dict) or set(obj) != {"headline", "reasons", "action_ids"}:
        return reject("rejected_json", f"wrong keys: {sorted(obj) if isinstance(obj, dict) else type(obj).__name__}")
    h, rs, acts = obj["headline"], obj["reasons"], obj["action_ids"]
    if not isinstance(h, str) or not isinstance(rs, list) or not isinstance(acts, list) \
            or not all(isinstance(r, dict) and set(r) == {"signal_id", "text"} and isinstance(r["signal_id"], str)
                       and isinstance(r["text"], str) for r in rs) or not all(isinstance(a, str) for a in acts):
        return reject("rejected_json", "wrong value types")

    # length
    texts = [h] + [r["text"] for r in rs]
    if not h.strip() or len(h) > LIMITS["headline"] or len(rs) > LIMITS["reasons"] or not 1 <= len(acts) <= \
            LIMITS["actions"] or any(not r["text"].strip() or len(r["text"]) > LIMITS["reason"] for r in rs) \
            or sum(map(len, texts)) > LIMITS["total"]:
        return reject("rejected_length", "length or count out of limits")

    # ids
    v = ev["policy"]["verdict"]
    card_ids = [i for i, _ in cards(ev)]
    sids = [r["signal_id"] for r in rs]
    if any(s not in card_ids for s in sids) or len(set(sids)) != len(sids):
        return reject("rejected_ids", f"signal ids {sids} not all in {card_ids} (or repeated)")
    on = LLM_REASONS if llm_reasons is None else llm_reasons
    if on and card_ids and not rs:
        return reject("rejected_ids", "no reason given although signals exist")
    if not on and rs:
        return reject("rejected_ids", "reasons must be empty when Llama does not write them")
    allowed = {a["id"] for a in allowed_actions(v)}
    if any(a not in allowed for a in acts) or len(set(acts)) != len(acts):
        return reject("rejected_ids", f"action ids {acts} not all allowed for {v} (or repeated)")

    # entities: everything concrete must come from what the model was shown
    corpus = user_prompt(ev)
    for t in texts:
        e = _entity_error(t, corpus)
        if e:
            return reject("rejected_entities", e)

    facts = _facts_text(ev)
    for t in texts:
        e = _topic_error(t, facts)
        if e:
            return reject("rejected_ungrounded", e)

    # wording
    for t in texts:
        e = _wording_error(v, t)
        if e:
            return reject("rejected_wording", e)
    shown_reasons = rs if on else tmpl["reasons"]           # fixed facts unless Llama reasons are switched on
    return {"status": "validated", "text": {"headline": h.strip(), "reasons": shown_reasons, "action_ids": acts},
            "error": None, "repaired": repaired, "llm_reasons": on}
