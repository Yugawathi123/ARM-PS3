"""Runs every positive and negative example stored in shared/rules/*.yaml, plus the Bug 1 regression probes.

A positive example must make its own rule fire; a negative example must not make it fire.
Run: .venv/bin/python tests/test_rules.py
"""
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from core.rule_engine import RuleEngine, SEVERITIES          # noqa: E402
from core.url import normalize as urlnorm                     # noqa: E402
from core.url.bloom import Bloom                              # noqa: E402

E = RuleEngine()
fails = []
n = 0

# every rule must have at least one positive and one negative example
for r in E.rules:
    if not r.tests.get("positive") or not r.tests.get("negative"):
        fails.append(f"{r.id}: needs positive and negative tests")
for c in E.url_checks.values():
    if not c.get("tests", {}).get("positive") or not c.get("tests", {}).get("negative"):
        fails.append(f"{c['id']}: needs positive and negative tests")

for r in E.rules:
    for kind in ("positive", "negative"):
        for text in r.tests.get(kind, []):
            n += 1
            fired = {s["id"] for s in E.message_signals(text)}
            if (r.id in fired) != (kind == "positive"):
                fails.append(f"{r.id} {kind}: {text!r} -> fired {sorted(fired)}")

# feed fixture: a tiny filter containing the positive example
feed = Bloom.for_capacity(10, 1e-9)
feed.add("h:" + urlnorm.parse("http://known-phish.example-bad.top/login").host_ascii)
for c in E.url_checks.values():
    for kind in ("positive", "negative"):
        for url in c["tests"].get(kind, []):
            n += 1
            fired = {s["id"] for s in E.url_signals(urlnorm.parse(url), feed=feed)}
            if (c["id"] in fired) != (kind == "positive"):
                fails.append(f"{c['id']} {kind}: {url!r} -> fired {sorted(fired)}")

# Bug 1 regression: none of the everyday benign probes may trigger a medium or critical rule
probes = [json.loads(l) for l in open(ROOT / "ml" / "eval" / "repro" / "cases.jsonl", encoding="utf-8")]
for p in probes:
    if p["kind"] == "message" and p["label"] == "benign":
        n += 1
        bad = [s["id"] for s in E.message_signals(p["text"]) if s["severity"] != "low"]
        if bad:
            fails.append(f"benign probe {p['id']}: {p['text']!r} -> {bad}")
    if p["kind"] == "url" and p["label"] == "benign":
        n += 1
        bad = [s["id"] for s in E.url_signals(urlnorm.parse(p["text"])) if s["severity"] != "low"]
        if bad:
            fails.append(f"benign probe {p['id']}: {p['text']!r} -> {bad}")

# no single generic word may trigger anything above low
for word in ["bank", "account", "OTP", "click", "today", "urgent", "blocked", "KYC", "PIN", "password", "link",
             "prize", "police", "loan", "parcel", "refund", "verify", "update"]:
    n += 1
    bad = [s["id"] for s in E.message_signals(word) if s["severity"] != "low"]
    if bad:
        fails.append(f"single word {word!r} -> {bad}")

print(f"{n - len(fails)}/{n} rule checks passed ({len(E.rules)} message rules, {len(E.url_checks)} URL checks)")
for f in fails:
    print("FAIL", f)
sys.exit(1 if fails else 0)
