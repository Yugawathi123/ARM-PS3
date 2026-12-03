"""Golden suite v2: every case in shared/golden/golden_cases.jsonl must give one of its expected verdicts, and every
evidence object must validate against shared/schema/evidence_v2.json. Must pass 100%.

Cases with "known_issue" that fail are reported as XFAIL (with the reason) and listed in the summary; if one starts
passing it is reported as XPASS so the entry can be removed. Exit code 1 on any other failure, any schema error
or any benign HIGH_RISK.

Run: .venv/bin/python tests/run_golden_v2.py [-v]
"""
import json
import sys
from collections import Counter
from pathlib import Path

import jsonschema

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.engine import Engine        # noqa: E402

GOLDEN = ROOT / "shared" / "golden" / "golden_cases.jsonl"
SCHEMA = json.load(open(ROOT / "shared" / "schema" / "evidence_v2.json"))


def main():
    verbose = "-v" in sys.argv
    E = Engine()
    validator = jsonschema.Draft202012Validator(SCHEMA)
    cases = [json.loads(l) for l in open(GOLDEN, encoding="utf-8")]
    fails, xfail, xpass, by = [], [], [], Counter()
    for c in cases:
        ev = E.analyze(c["input"], source="test", fail=frozenset(c.get("fail", [])))
        v = ev["policy"]["verdict"]
        by[(c["label"], v)] += 1
        errs = [e.message for e in validator.iter_errors(ev)]
        if c.get("known_issue") and not errs:
            (xfail if v not in c["expect"] else xpass).append(f"{c['id']}: got {v} - {c['known_issue']}")
            continue
        if v not in c["expect"] or errs:
            sig = [s["id"] + (f"({s.get('band')})" if s.get("band") else "") for s in ev["signals"]]
            fails.append(f"{c['id']}: got {v} (row {ev['policy']['rule_row']}), want {c['expect']}; signals {sig}"
                         + (f"; schema: {errs[:2]}" if errs else "") + f"\n      {c['input'][:140]!r}")
        elif verbose:
            print(f"ok {c['id']} {v}")
    nb = sum(c["label"] == "benign" for c in cases)
    benign_high = by[("benign", "HIGH_RISK")]
    passed = len(cases) - len(fails) - len(xfail)
    print(f"{passed}/{len(cases)} golden cases passed, {len(xfail)} known issues (XFAIL), {len(fails)} failures "
          f"({nb} benign; benign HIGH_RISK: {benign_high})")
    for x in xfail:
        print("XFAIL", x)
    for x in xpass:
        print("XPASS", x, "-> remove it from KNOWN_ISSUES")
    print("verdicts:", {f"{k[0]}:{k[1]}": n for k, n in sorted(by.items())})
    for f in fails:
        print("FAIL", f)
    sys.exit(1 if fails or benign_high else 0)


if __name__ == "__main__":
    main()
