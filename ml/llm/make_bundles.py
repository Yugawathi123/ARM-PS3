"""Step 1 of the Llama evaluation (.venv): run the engine on every golden case and write what Llama will see.

-> artifacts/llm/bundles.jsonl: {id, label, verdict, ev (policy + signal cards only), user_prompt, chat_prompt}
The raw message is NOT written to the bundle's ev or prompt (it is only kept as `input` for reading the results).
Run: .venv/bin/python ml/llm/make_bundles.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from core.engine import Engine             # noqa: E402
from core import explain_v2 as X           # noqa: E402

OUT = ROOT / "artifacts" / "llm" / "bundles.jsonl"


def main():
    E = Engine()
    cases = [json.loads(l) for l in open(ROOT / "shared" / "golden" / "golden_cases.jsonl", encoding="utf-8")]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(OUT, "w", encoding="utf-8") as f:
        for c in cases:
            ev = E.analyze(c["input"], source="test", fail=frozenset(c.get("fail", [])))
            if ev["policy"]["verdict"] not in X.VERDICT_LINE:      # UNSUPPORTED_INPUT: nothing to explain
                continue
            small = {"policy": {"verdict": ev["policy"]["verdict"]},
                     "signals": [{k: s.get(k) for k in ("id", "fact", "severity", "band") if s.get(k) is not None}
                                 for s in ev["signals"]]}
            f.write(json.dumps({"id": c["id"], "label": c["label"], "verdict": ev["policy"]["verdict"],
                                "input": c["input"], "ev": small, "user_prompt": X.user_prompt(small),
                                "chat_prompt": X.chat_prompt(small)}, ensure_ascii=False) + "\n")
            n += 1
    print(f"{n} bundles -> {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
