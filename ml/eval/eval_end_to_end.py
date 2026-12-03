"""Phase 4 end-to-end evaluation: the full engine (link extraction, rules, ML, URL checks, feed, policy v2) on the
held-out test sets -> ml/eval/results/end_to_end_v2.json

Brief acceptance (Phase 4): 0 benign HIGH_RISK, benign FPR <= 2% (any non-safe verdict), scam recall >= 90%.
  benign "false positive" = any verdict other than SAFE_UNVERIFIED (SUSPICIOUS, HIGH_RISK, INCONCLUSIVE)
  scam "caught"          = HIGH_RISK or SUSPICIOUS

Sets:
  messages: the real test split (UCI + Mishra-Soni, n=816; 2011-era UK/Singapore SMS - NOT Indian)
  urls:     the time-split test set (reports after the 2026-10-01 cutoff). The feed used here is feed_eval.bloom,
            built only from reports BEFORE the cutoff, so it cannot know the test phishing.
  probes:   the Phase 0 hand-written probes (n=40) - specs, reported separately, not accuracy

Run: .venv/bin/python ml/eval/eval_end_to_end.py [--url-sample N]   (default: all 30,674 test URLs, ~minutes)
"""
import json
import random
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.paths import DATA_PROCESSED, MODELS     # noqa: E402
from core.engine import Engine                  # noqa: E402

RESULTS = ROOT / "ml" / "eval" / "results"
CAUGHT = {"HIGH_RISK", "SUSPICIOUS"}


def rate(n, d):
    return round(n / d, 5) if d else None


def summarise(by, pos, neg):
    p, n = by[pos], by[neg]
    np_, nn = sum(p.values()), sum(n.values())
    return {"n_" + pos: np_, "n_" + neg: nn,
            "recall_caught": rate(sum(p[v] for v in CAUGHT), np_),
            "recall_high_risk": rate(p["HIGH_RISK"], np_),
            "benign_fpr_any_non_safe": rate(nn - n["SAFE_UNVERIFIED"], nn),
            "benign_high_risk": n["HIGH_RISK"],
            "benign_high_risk_rate": rate(n["HIGH_RISK"], nn),
            "verdicts": {pos: dict(p), neg: dict(n)}}


def run(E, items):
    by, fp_examples, fn_examples, rows_by = defaultdict(Counter), [], [], Counter()
    for label, text, tag in items:
        ev = E.analyze(text, source="test")
        v = ev["policy"]["verdict"]
        by[label][v] += 1
        rows_by[(label, ev["policy"]["rule_row"], ev["policy"]["rule_id"])] += 1
        sig = [s["id"] + (f"({s['band']})" if s.get("band") else "") for s in ev["signals"]]
        if label in ("not_scam", "benign") and v != "SAFE_UNVERIFIED" and (len(fp_examples) < 40 or v == "HIGH_RISK"):
            fp_examples.append({"tag": tag, "verdict": v, "signals": sig, "text": text[:160]})
        if label in ("scam", "phishing") and v not in CAUGHT and len(fn_examples) < 40:
            fn_examples.append({"tag": tag, "verdict": v, "signals": sig, "text": text[:160]})
    return by, fp_examples, fn_examples, {f"{a}|row{b}|{c}": n for (a, b, c), n in sorted(rows_by.items())}


def main():
    sample = int(sys.argv[sys.argv.index("--url-sample") + 1]) if "--url-sample" in sys.argv else None
    out = {}

    E = Engine()   # production feed: not used for URLs below; message test has no feed-relevant links of note
    rows = [json.loads(l) for l in open(DATA_PROCESSED / "messages.jsonl", encoding="utf-8")]
    test = [(r["label"], r["text"], r["source"]) for r in rows if r["split"] == "test" and r["label"] != "excluded"]
    t = time.time()
    by, fp, fn, rws = run(E, test)
    out["messages_test"] = {**summarise(by, "scam", "not_scam"), "false_alarms": fp, "missed": fn, "by_row": rws,
                            "seconds": round(time.time() - t, 1)}
    exc = [("excluded", r["text"], r["source"]) for r in rows if r["split"] == "test" and r["label"] == "excluded"]
    by_exc, *_ = run(E, exc)
    out["messages_excluded_spam_slice"] = dict(by_exc["excluded"])

    # your real Indian messages, held-out topics only (ml/data/build_messages.py HOLDOUT_TOPICS). All benign so far,
    # so this measures false alarms only. Training-topic rows are NOT evaluated here (the model saw them).
    india = [(r["label"], r["text"], f"{r.get('topic')}|{r['lang']}") for r in rows if r["split"] == "test_india"]
    if india:
        by_i, fp_i, fn_i, _ = run(E, india)
        out["test_india_heldout"] = {**summarise(by_i, "scam", "not_scam"), "false_alarms": fp_i, "missed": fn_i,
                                     "note": "real RBI awareness broadcasts (en/hi/ta), held out by topic"}

    probes = [json.loads(l) for l in open(ROOT / "ml" / "eval" / "repro" / "cases.jsonl", encoding="utf-8")]
    items = [("scam" if p["label"] in ("scam", "phishing") else "not_scam", p["text"], p["id"]) for p in probes]
    by_p, fp_p, fn_p, _ = run(E, items)
    out["probes_phase0"] = {**summarise(by_p, "scam", "not_scam"), "false_alarms": fp_p, "missed": fn_p}

    Eu = Engine(feed_path=MODELS / "url_v2" / "feed_eval.bloom")
    urls = [json.loads(l) for l in open(DATA_PROCESSED / "urls.jsonl", encoding="utf-8")]
    urls = [(r["label"], r["url"], r["kind"]) for r in urls if r["split"] == "test_time"]
    if sample:
        urls = random.Random(0).sample(urls, sample)
    t = time.time()
    by_u, fp_u, fn_u, rws_u = defaultdict(Counter), [], [], {}
    by_kind = {}
    for kind in ("homepage", "deep"):
        b, fp, fn, rw = run(Eu, [u for u in urls if u[2] == kind])
        by_kind[kind] = summarise(b, "phishing", "benign")
        for lab, c in b.items():
            by_u[lab].update(c)
        fp_u += [x for x in fp if x["verdict"] == "HIGH_RISK"] + [x for x in fp if x["verdict"] != "HIGH_RISK"][:20]
        fn_u += fn[:10]
        rws_u.update({f"{kind}|{k}": v for k, v in rw.items()})
    out["urls_test_time"] = {**summarise(by_u, "phishing", "benign"), "by_kind": by_kind, "false_alarms": fp_u,
                             "missed": fn_u, "by_row": rws_u, "sampled": sample, "seconds": round(time.time() - t, 1)}

    out["acceptance"] = {
        "messages": {"benign_high_risk_is_0": out["messages_test"]["benign_high_risk"] == 0,
                     "benign_fpr_le_2pct": out["messages_test"]["benign_fpr_any_non_safe"] <= 0.02,
                     "scam_recall_ge_90pct": out["messages_test"]["recall_caught"] >= 0.90},
        "urls": {"benign_high_risk_is_0": out["urls_test_time"]["benign_high_risk"] == 0,
                 "benign_fpr_le_2pct": out["urls_test_time"]["benign_fpr_any_non_safe"] <= 0.02,
                 "phishing_recall_ge_90pct": out["urls_test_time"]["recall_caught"] >= 0.90}}
    RESULTS.mkdir(parents=True, exist_ok=True)
    json.dump(out, open(RESULTS / "end_to_end_v2.json", "w"), indent=1, ensure_ascii=False)
    for k in ("messages_test", "test_india_heldout", "probes_phase0", "urls_test_time"):
        if k not in out:
            continue
        print(k, json.dumps({x: out[k][x] for x in out[k] if x not in ("false_alarms", "missed", "by_row", "by_kind")}))
    for kind, v in out["urls_test_time"]["by_kind"].items():
        print("  urls", kind, json.dumps({x: v[x] for x in v if x != "verdicts"}))
    print("excluded spam slice:", out["messages_excluded_spam_slice"])
    print("acceptance:", json.dumps(out["acceptance"]))


if __name__ == "__main__":
    main()
