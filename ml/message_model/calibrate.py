"""Calibrate the message classifier v2 and choose its thresholds.

1. Temperature T fitted on the validation logits (NLL).
2. Thresholds on calibrated probabilities, chosen on VALIDATION benign messages, never on test:
     flag  = the lowest threshold with benign FPR <= 2% on all validation benign AND on real validation benign
     high  = the same at FPR <= 0.5% (the policy's "high ML band")
3. Report on the held-out real test set: precision, recall, FPR, ECE, confusion matrix; plus slices
   (per source, the excluded generic-spam slice, and the Phase 0 everyday probes - hand-written, not real data).

Writes ml/models/message_v2/calibration.json and ml/eval/results/message_v2.json
Run: .venv/bin/python ml/message_model/calibrate.py
"""
import json
import sys
from pathlib import Path

import numpy as np
import torch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.paths import DATA_PROCESSED, MODELS                  # noqa: E402
from ml.common.charcnn import CharCNN, encode, load_spec     # noqa: E402
from ml.common import fit                                    # noqa: E402
from core.normalizer import normalize                        # noqa: E402

DIR = MODELS / "message_v2"
RESULTS = ROOT / "ml" / "eval" / "results"
FLAG_FPR, HIGH_FPR = 0.02, 0.005


def load_model():
    ck = torch.load(DIR / "model.pt", map_location="cpu")
    cfg = dict(ck["cfg"])
    m = CharCNN(cfg.pop("vocab_size"), **{k: v for k, v in cfg.items()})
    m.load_state_dict(ck["state_dict"])
    return m.eval(), load_spec(DIR / "spec.json")


def score(model, spec, texts):
    X = np.array([encode(normalize(t), spec) for t in texts], dtype=np.int64)
    return fit.logits(model, X)


def main():
    model, spec = load_model()
    rows = {json.loads(l)["id"]: json.loads(l) for l in open(DATA_PROCESSED / "messages.jsonl", encoding="utf-8")}
    L = np.load(DIR / "logits.npz")
    T = fit.fit_temperature(L["val"], L["val_y"])
    pv, pt = fit.sigmoid(L["val"] / T), fit.sigmoid(L["test"] / T)

    va_ben = L["val_y"] == 0
    va_real = np.array([rows[i]["origin"] == "real" for i in L["val_id"]])
    thr = {}
    for name, fpr in (("flag", FLAG_FPR), ("high", HIGH_FPR)):
        thr[name] = max(fit.threshold_for_fpr(pv[va_ben], fpr), fit.threshold_for_fpr(pv[va_ben & va_real], fpr))

    res = {"model": spec["name"], "version": spec["version"], "temperature": T, "thresholds": thr,
           "threshold_rule": f"lowest threshold with validation benign FPR <= {FLAG_FPR:.1%} (flag) / "
                             f"{HIGH_FPR:.1%} (high), on all and on real-only validation benign",
           "val": {"ece_uncalibrated": fit.ece(fit.sigmoid(L["val"]), L["val_y"]), "ece": fit.ece(pv, L["val_y"]),
                   "flag": fit.metrics(pv, L["val_y"], thr["flag"])},
           "test": {"ece_uncalibrated": fit.ece(fit.sigmoid(L["test"]), L["test_y"]),
                    "flag": fit.metrics(pt, L["test_y"], thr["flag"]),
                    "high": fit.metrics(pt, L["test_y"], thr["high"])}}

    # per-source slices of the real test set
    src = np.array([rows[i]["source"] for i in L["test_id"]])
    res["test"]["by_source"] = {s: fit.metrics(pt[src == s], L["test_y"][src == s], thr["flag"])
                                for s in sorted(set(src))}

    # excluded generic-spam slice (neither label): how much of it is flagged
    spam = [r for r in rows.values() if r["label"] == "excluded" and r["split"] == "test"]
    ps = fit.sigmoid(score(model, spec, [r["text"] for r in spam]) / T)
    res["test"]["excluded_spam_slice"] = {"n": len(spam), "flagged": int((ps >= thr["flag"]).sum()),
                                          "high": int((ps >= thr["high"]).sum())}

    # Phase 0 probes (hand-written to reproduce Bug 1; NOT real data, not an accuracy number)
    probes = [json.loads(l) for l in open(ROOT / "ml" / "eval" / "repro" / "cases.jsonl", encoding="utf-8")]
    probes = [p for p in probes if p["kind"] == "message"]
    pp = fit.sigmoid(score(model, spec, [p["text"] for p in probes]) / T)
    res["probes"] = {"note": "hand-written Phase 0 probes, not real data",
                     "benign_flagged": [p["id"] for p, s in zip(probes, pp) if p["label"] == "benign" and s >= thr["flag"]],
                     "scam_missed": [p["id"] for p, s in zip(probes, pp) if p["label"] == "scam" and s < thr["flag"]],
                     "scores": {p["id"]: round(float(s), 4) for p, s in zip(probes, pp)}}

    json.dump({"temperature": T, "thresholds": thr}, open(DIR / "calibration.json", "w"), indent=2)
    RESULTS.mkdir(parents=True, exist_ok=True)
    json.dump(res, open(RESULTS / "message_v2.json", "w"), indent=2)
    t = res["test"]["flag"]
    print(f"T={T:.3f}  thresholds={ {k: round(v, 4) for k, v in thr.items()} }")
    print(f"TEST (real, n={t['n']}): precision {t['precision']:.3f} recall {t['recall']:.3f} FPR {t['fpr']:.4f} "
          f"ECE {t['ece']:.4f}  ROC-AUC {t['roc_auc']:.4f}  TP {t['tp']} FP {t['fp']} TN {t['tn']} FN {t['fn']}")
    print("by source:", {s: (m["recall"], m["fpr"]) for s, m in res["test"]["by_source"].items()})
    print("excluded spam slice:", res["test"]["excluded_spam_slice"])
    print("probes benign flagged:", res["probes"]["benign_flagged"])
    print("probes scam missed:", res["probes"]["scam_missed"])


if __name__ == "__main__":
    main()
