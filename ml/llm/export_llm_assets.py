"""Export the explanation layer for Android (.venv):

artifacts/android/llm_config.json    everything the Kotlin port needs to build the SAME prompt and make the SAME
                                     validator decisions: system prompt, worked examples, verdict lines, template
                                     headlines, action catalog (offer/defaults), limits, brand words and the
                                     validator's regular expressions (exported as strings, so both sides use one copy)
artifacts/android/llm_fixtures.json  Python results the Kotlin unit test must reproduce:
                                     - prompt cases: ev -> user_prompt, chat_prompt, static_prefix, reason_ids, template
                                     - validator cases: (completion, ev, llm_reasons) -> status
                                       (the hand-written tests/test_explain_v2.py cases + every real Llama output from
                                       the Phase 5 evaluation)
Run: .venv/bin/python ml/llm/export_llm_assets.py
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from core import explain_v2 as X        # noqa: E402

ART = ROOT / "artifacts" / "android"


def config():
    c = X.catalog()
    return {
        "prompt_version": X.PROMPT_VERSION,
        "system_prompt": X.system_prompt(),
        "examples": [{"user": u, "assistant": a} for u, a in X.EXAMPLES],
        "assistant_prefix": X.ASSISTANT_PREFIX,
        "verdict_line": X.VERDICT_LINE,
        "template_headline": X.TEMPLATE_HEADLINE,
        "headline_start": X.HEADLINE_START,
        "unsupported_headline": X.template({"policy": {"verdict": "UNSUPPORTED_INPUT"}})["headline"],
        "severity_order": X.SEVERITY_ORDER,
        "max_cards": X.MAX_CARDS,
        "limits": X.LIMITS,
        "deadline_ms": X.DEADLINE_MS,
        "llm_reasons": X.LLM_REASONS,
        "llm_verdicts": ["HIGH_RISK", "SUSPICIOUS"],
        "catalog": {"version": c["version"], "actions": c["actions"], "offer": c["offer"], "defaults": c["defaults"]},
        "brand_words": X.brand_words(),
        "regex": {"number": X._NUM.pattern, "domain": X._DOMAIN.pattern, "claims_safe": X._CLAIMS_SAFE.pattern,
                  "claims_scam": X._CLAIMS_SCAM.pattern, "claims_certain_safe": X._CLAIMS_CERTAIN_SAFE.pattern,
                  "topic": X._TOPIC.pattern},
    }


def main():
    sys.path.insert(0, str(ROOT / "tests"))
    import test_explain_v2 as T
    cfg = config()
    bundles = [json.loads(l) for l in open(ROOT / "artifacts" / "llm" / "bundles.jsonl", encoding="utf-8")]
    prompt_cases = [{"id": b["id"], "ev": b["ev"], "user_prompt": X.user_prompt(b["ev"]),
                     "chat_prompt": X.chat_prompt(b["ev"]), "reason_ids": X.reason_ids(b["ev"]),
                     "reason_ids_llm": X.reason_ids(b["ev"], True), "template": X.template(b["ev"]), "headline_start": X.headline_start(b["ev"]),
                     "llm_applicable": X.llm_applicable(b["ev"])} for b in bundles]
    val_cases = []
    for name, v, comp, _ in T.CASES:
        for mode in (True, False):
            r = X.validate(comp, T.EV[v], llm_reasons=mode)
            val_cases.append({"name": name, "ev": T.EV[v], "completion": comp, "llm_reasons": mode,
                              "status": r["status"], "text": r["text"]})
    by_id = {b["id"]: b for b in bundles}
    inj = ROOT / "artifacts" / "llm" / "bundles_injection.jsonl"      # Phase 7 prompt-injection set (optional)
    if inj.exists():
        by_id.update({b["id"]: b for b in map(json.loads, open(inj, encoding="utf-8"))})
    for gf in sorted((ROOT / "artifacts" / "llm").glob("generations_*.jsonl")):
        for l in open(gf, encoding="utf-8"):
            g = json.loads(l)
            ev = by_id[g["id"]]["ev"]
            for mode in (True, False):
                r = X.validate(g["output"], ev, llm_reasons=mode)
                val_cases.append({"name": f"{gf.stem}:{g['id']}", "ev": ev, "completion": g["output"],
                                  "llm_reasons": mode, "status": r["status"], "text": r["text"]})
    ART.mkdir(parents=True, exist_ok=True)
    json.dump(cfg, open(ART / "llm_config.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    json.dump({"static_prefix": X.static_prefix(), "prompt_cases": prompt_cases, "validator_cases": val_cases},
              open(ART / "llm_fixtures.json", "w", encoding="utf-8"), ensure_ascii=False)
    h = hashlib.sha256((ART / "llm_config.json").read_bytes()).hexdigest()[:16]
    print(f"llm_config.json sha256 {h}; fixtures: {len(prompt_cases)} prompt cases, {len(val_cases)} validator cases")


if __name__ == "__main__":
    main()
