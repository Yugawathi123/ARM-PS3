"""Calibrate the URL lexical model v2 and choose its thresholds (same method as the message model).

Thresholds are chosen on VALIDATION benign URLs: the lowest threshold with FPR <= 2% (flag) / 0.5% (high) on all
benign AND on deep benign URLs (the audit's failure case). Reported on the time-based test set (phishing first
reported 2026-10-01 or later, on domains never seen in training), with deep and homepage FPR separately.

Writes ml/models/url_v2/calibration.json and ml/eval/results/url_v2.json
Run: .venv/bin/python ml/url_model/calibrate.py
"""
import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import torch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.paths import DATA_PROCESSED, MODELS                  # noqa: E402
from ml.common.charcnn import CharCNN, encode, load_spec     # noqa: E402
from ml.common import fit                                    # noqa: E402
from ml.url_model.train_cnn import canon                     # noqa: E402

DIR = MODELS / "url_v2"
RESULTS = ROOT / "ml" / "eval" / "results"
FLAG_FPR, HIGH_FPR = 0.02, 0.005
SITE_CAP = 5        # a benign site counts at most 5 URLs when choosing the threshold (same idea as training)


def load_model():
    ck = torch.load(DIR / "model.pt", map_location="cpu")
    cfg = dict(ck["cfg"])
    m = CharCNN(cfg.pop("vocab_size"), **cfg)
    m.load_state_dict(ck["state_dict"])
    return m.eval(), load_spec(DIR / "spec.json")


def main():
    model, spec = load_model()
    meta = {}
    for l in open(DATA_PROCESSED / "urls.jsonl", encoding="utf-8"):
        r = json.loads(l)
        if r["split"] != "train":
            meta[r["id"]] = (r["kind"], r["source"], r["group"])
    L = np.load(DIR / "logits.npz")
    T = fit.fit_temperature(L["val"], L["val_y"])
    pv, pt = fit.sigmoid(L["val"] / T), fit.sigmoid(L["test"] / T)
    vk = np.array([meta[i][0] for i in L["val_id"]])
    tk = np.array([meta[i][0] for i in L["test_id"]])
    ts = np.array([meta[i][1] for i in L["test_id"]])
    vb = L["val_y"] == 0
    vg = np.array([meta[i][2] for i in L["val_id"]])

    def site_weights(mask):
        n = Counter(vg[mask])
        return np.array([min(1.0, SITE_CAP / n[g]) for g in vg[mask]])
    vd = vb & (vk == "deep")
    thr = {name: max(fit.threshold_for_fpr(pv[vb], f, site_weights(vb)),
                     fit.threshold_for_fpr(pv[vd], f, site_weights(vd)))
           for name, f in (("flag", FLAG_FPR), ("high", HIGH_FPR))}
    y = L["test_y"]
    res = {"model": spec["name"], "version": spec["version"], "temperature": T, "thresholds": thr,
           "threshold_rule": f"lowest threshold with validation benign FPR <= {FLAG_FPR:.1%} (flag) / {HIGH_FPR:.1%} "
                             "(high), on all and on deep-only validation benign; each benign site counts at most "
                             f"{SITE_CAP} URLs",
           "val": {"ece_uncalibrated": fit.ece(fit.sigmoid(L["val"]), L["val_y"]), "ece": fit.ece(pv, L["val_y"])},
           "test_time": {"ece_uncalibrated": fit.ece(fit.sigmoid(L["test"]), y),
                         "flag": fit.metrics(pt, y, thr["flag"]), "high": fit.metrics(pt, y, thr["high"]),
                         "deep": fit.metrics(pt[tk == "deep"], y[tk == "deep"], thr["flag"]),
                         "homepage": fit.metrics(pt[tk == "homepage"], y[tk == "homepage"], thr["flag"]),
                         "by_source": {s: fit.metrics(pt[ts == s], y[ts == s], thr["flag"]) for s in sorted(set(ts))}}}
    probes = [json.loads(l) for l in open(ROOT / "ml" / "eval" / "repro" / "cases.jsonl", encoding="utf-8")]
    probes = [p for p in probes if p["kind"] == "url"]
    X = np.array([encode(canon(p["text"]), spec) for p in probes], dtype=np.int64)
    pp = fit.sigmoid(fit.logits(model, X) / T)
    res["probes"] = {"note": "hand-written Phase 0 probes, not real data",
                     "benign_flagged": [p["id"] for p, s in zip(probes, pp) if p["label"] == "benign" and s >= thr["flag"]],
                     "phish_missed": [p["id"] for p, s in zip(probes, pp) if p["label"] == "phishing" and s < thr["flag"]],
                     "scores": {p["id"]: round(float(s), 4) for p, s in zip(probes, pp)}}
    json.dump({"temperature": T, "thresholds": thr}, open(DIR / "calibration.json", "w"), indent=2)
    RESULTS.mkdir(parents=True, exist_ok=True)
    json.dump(res, open(RESULTS / "url_v2.json", "w"), indent=2)
    t = res["test_time"]
    print(f"T={T:.3f} thresholds={ {k: round(v, 4) for k, v in thr.items()} }  val ECE {res['val']['ece']:.4f}")
    for k in ("flag", "deep", "homepage"):
        m = t[k]
        print(f"TEST {k:8s} n={m['n']:6d} precision {m['precision']:.3f} recall {m['recall']:.3f} FPR {m['fpr']:.4f} "
              f"ECE {m.get('ece', 0):.4f} AUC {m.get('roc_auc', 0):.4f}  TP {m['tp']} FP {m['fp']} TN {m['tn']} FN {m['fn']}")
    print("by source recall/FPR:", {s: (m["recall"], m["fpr"]) for s, m in t["by_source"].items()})
    print("probes:", res["probes"]["benign_flagged"], res["probes"]["phish_missed"])


if __name__ == "__main__":
    main()
