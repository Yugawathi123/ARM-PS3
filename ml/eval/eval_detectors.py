"""Phase 3 detector evaluation on the held-out test sets -> ml/eval/results/detectors_v2.json

Messages (real test split): how often each rule severity fires on scam / not_scam, and the "any detector"
union (ML flag OR a medium/critical rule). URLs (time-based test): every URL check, the feed filter built with
the 2026-10-01 cutoff, and the union. The union is NOT the verdict - the policy engine (Phase 4) decides that;
it shows how much each detector adds and what the false-alarm floor is before the policy.

Feed: by construction no test domain appears in training (Phase 2), so the filter cannot hit test phishing
through a domain it already knew. Its real-world value is measured separately on ALL feed reports after the
cutoff (before that de-duplication): "would a phone updated on 1 Oct have caught it?"

Run: .venv/bin/python ml/eval/eval_detectors.py
"""
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.paths import DATA_PROCESSED, MODELS                  # noqa: E402
from core.rule_engine import RuleEngine                      # noqa: E402
from core.url import normalize as urlnorm                    # noqa: E402
from core.url.bloom import Bloom, lookup                     # noqa: E402
from ml.common import fit                                    # noqa: E402

RESULTS = ROOT / "ml" / "eval" / "results"
CUTOFF = "2026-10-01"


def rate(n, d):
    return round(n / d, 5) if d else None


def messages(E):
    cal = json.load(open(MODELS / "message_v2" / "calibration.json"))
    L = np.load(MODELS / "message_v2" / "logits.npz")
    prob = dict(zip(L["test_id"], fit.sigmoid(L["test"] / cal["temperature"])))
    rows = [json.loads(l) for l in open(DATA_PROCESSED / "messages.jsonl", encoding="utf-8")]
    test = [r for r in rows if r["split"] == "test"]
    by = defaultdict(Counter)
    for r in test:
        sig = E.message_signals(r["text"])
        sev = {s["severity"] for s in sig}
        lab = r["label"]
        by[lab]["n"] += 1
        top = "critical" if "critical" in sev else "medium" if "medium" in sev else "low" if "low" in sev else "none"
        by[lab]["rule_" + top] += 1
        for s in sig:
            by[lab]["id:" + s["id"]] += 1
        if lab != "excluded":
            ml = prob[r["id"]] >= cal["thresholds"]["flag"]
            by[lab]["ml_flag"] += ml
            by[lab]["union"] += ml or top in ("medium", "critical")
    out = {lab: dict(c) for lab, c in by.items()}
    s, b = by["scam"], by["not_scam"]
    out["summary"] = {
        "rules_medium_or_critical": {"scam_recall": rate(s["rule_medium"] + s["rule_critical"], s["n"]),
                                     "benign_fpr": rate(b["rule_medium"] + b["rule_critical"], b["n"])},
        "rules_critical": {"scam_recall": rate(s["rule_critical"], s["n"]), "benign_fpr": rate(b["rule_critical"], b["n"])},
        "ml_flag": {"scam_recall": rate(s["ml_flag"], s["n"]), "benign_fpr": rate(b["ml_flag"], b["n"])},
        "union": {"scam_recall": rate(s["union"], s["n"]), "benign_fpr": rate(b["union"], b["n"])}}
    return out


def post_cutoff_feed_coverage(bloom):
    """Of phishing reported on/after the cutoff (all reports, not de-duplicated by domain), how many would the
    pre-cutoff filter have flagged?"""
    from ml.url_model.build_feed_bloom import feed_rows
    import pandas as pd
    cut = pd.Timestamp(CUTOFF, tz="UTC")
    n, hit = 0, Counter()
    for url, t in feed_rows():
        if t is not None and t >= cut:
            n += 1
            k = lookup(bloom, urlnorm.parse(str(url)))
            hit[k or "miss"] += 1
    return {"post_cutoff_reports": n, "hit_url": hit["url"], "hit_host": hit["host"],
            "hit_rate": rate(hit["url"] + hit["host"], n)}


def urls(E):
    cal = json.load(open(MODELS / "url_v2" / "calibration.json"))
    L = np.load(MODELS / "url_v2" / "logits.npz")
    prob = dict(zip(L["test_id"], fit.sigmoid(L["test"] / cal["temperature"])))
    bloom = Bloom.load(MODELS / "url_v2" / "feed_eval.bloom")
    by = defaultdict(Counter)
    for l in open(DATA_PROCESSED / "urls.jsonl", encoding="utf-8"):
        r = json.loads(l)
        if r["split"] != "test_time":
            continue
        cell = f"{r['label']}|{r['kind']}"
        info = urlnorm.parse(r["url"])
        sig = E.url_signals(info, feed=bloom)
        sev = {s["severity"] for s in sig}
        c = by[cell]
        c["n"] += 1
        for s in sig:
            c["id:" + s["id"]] += 1
        top = "critical" if "critical" in sev else "medium" if "medium" in sev else "low" if "low" in sev else "none"
        c["rule_" + top] += 1
        ml = prob[r["id"]] >= cal["thresholds"]["flag"]
        c["ml_flag"] += ml
        c["union"] += ml or top in ("medium", "critical")
    out = {k: dict(v) for k, v in by.items()}

    def agg(label, key):
        cells = [v for k, v in by.items() if k.startswith(label)]
        return rate(sum(c[key] for c in cells), sum(c["n"] for c in cells))
    summ = {}
    for name, keys in (("rules_critical", ["rule_critical"]), ("rules_medium_or_critical", ["rule_medium", "rule_critical"]),
                       ("ml_flag", ["ml_flag"]), ("union", ["union"])):
        summ[name] = {"phishing_recall": sum(agg("phishing", k) for k in keys),
                      "benign_fpr": sum(agg("benign", k) for k in keys),
                      "benign_deep_fpr": sum(rate(by["benign|deep"][k], by["benign|deep"]["n"]) for k in keys)}
    out["summary"] = summ
    out["feed_on_test_time"] = {"phishing_hits": sum(by[k]["id:url.feed_hit"] for k in by if k.startswith("phishing")),
                                "benign_hits": sum(by[k]["id:url.feed_hit"] for k in by if k.startswith("benign"))}
    out["feed_post_cutoff_coverage"] = post_cutoff_feed_coverage(bloom)
    out["feed_filter"] = json.load(open(MODELS / "url_v2" / "feed_eval.json"))
    return out


def main():
    E = RuleEngine()
    res = {"rules_version": E.version, "messages_test": messages(E), "urls_test_time": urls(E)}
    RESULTS.mkdir(parents=True, exist_ok=True)
    json.dump(res, open(RESULTS / "detectors_v2.json", "w"), indent=2, default=int)
    print(json.dumps(res["messages_test"]["summary"], indent=1))
    print(json.dumps(res["urls_test_time"]["summary"], indent=1))
    print(json.dumps({k: res["urls_test_time"][k] for k in ("feed_on_test_time", "feed_post_cutoff_coverage")}, indent=1))


if __name__ == "__main__":
    main()
