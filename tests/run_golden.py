import sys
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.analyze import analyze

cases = json.load(open(ROOT / "shared/golden/cases_v1.json", encoding="utf-8"))
failed = 0
for c in cases:
    ev = analyze(c["input"])
    got = ev["policy_evaluation"]["verdict"]
    ok = got in c["expected"]
    failed += not ok
    print(("PASS" if ok else "FAIL"), "|", got, "|", c["input"][:60].replace("\n", " "))
    if not ok:
        print("      expected:", c["expected"], "| reason:", ev["policy_evaluation"]["primary_reason"])
print(f"\n{len(cases) - failed}/{len(cases)} passed")