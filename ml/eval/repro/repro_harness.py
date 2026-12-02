"""Phase 0 reproduction harness.

Runs the same inputs through
  (a) the Python pipeline (core/analyze.py with ml/models/*.joblib), and
  (b) the Android app's own compiled engine (threat.* classes from the MyApplication debug build),
      run on the desktop JVM with the app's shipped assets (app/src/main/assets),
and prints logits, probabilities, signals and verdict for both, plus where they disagree.

Run:
    .venv/bin/python ml/eval/repro/repro_harness.py                # uses ml/eval/repro/cases.jsonl
    .venv/bin/python ml/eval/repro/repro_harness.py --cases other.jsonl

YUGA_ANDROID selects the Android project whose last debug build is tested (default: android/ in this repo).

Nothing here changes the engine or the app. Outputs go to ml/eval/repro/out/.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from core.analyze import analyze                        # noqa: E402
from core.normalizer import normalize                   # noqa: E402
from core import detectors                              # noqa: E402
from core.rules import HARD_RULES                       # noqa: E402

ANDROID = Path(os.environ.get("YUGA_ANDROID", str(ROOT / "android")))
CLASSES = ANDROID / "app/build/intermediates/built_in_kotlinc/debug/compileDebugKotlin/classes"
APP_ASSETS = ANDROID / "app/src/main/assets"
GRADLE = Path(os.environ.get("YUGA_GRADLE_CACHE", "/mnt/c/Users/yuga/.gradle/caches/modules-2/files-2.1"))
OUT = Path(__file__).resolve().parent / "out"


def sha256(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()[:16]


def find_jar(group, name):
    jars = sorted(p for p in (GRADLE / group / name).rglob(f"{name}-*.jar")
                  if not p.name.endswith(("-sources.jar", "-javadoc.jar")))
    if not jars:
        raise FileNotFoundError(f"{group}:{name} jar not found under {GRADLE}")
    return jars[-1]


# ------------------------------------------------------------------ (a) Python pipeline, with internals
def sms_internals(text):
    """Per-fold LR logit, per-fold calibrated prob, final prob, and the n-grams that pushed it up most."""
    model = detectors._sms
    logits, probs, contrib = [], [], {}
    for cc in model.calibrated_classifiers_:
        pipe = cc.estimator
        x = pipe.named_steps["features"].transform([text])
        clf = pipe.named_steps["classifier"]
        logit = float(clf.decision_function(x)[0])
        logits.append(logit)
        probs.append(float(cc.calibrators[0].predict(np.array([logit]))[0]))
        names = pipe.named_steps["features"].get_feature_names_out()
        row = x.tocoo()
        for j, v in zip(row.col, row.data):
            contrib[names[j]] = contrib.get(names[j], 0.0) + float(v * clf.coef_[0][j]) / 3
    top = sorted(contrib.items(), key=lambda kv: -kv[1])[:6]
    return {"fold_logits": [round(v, 4) for v in logits],
            "fold_probs": [round(v, 4) for v in probs],
            "intercepts": [round(float(cc.estimator.named_steps["classifier"].intercept_[0]), 4)
                           for cc in model.calibrated_classifiers_],
            "top_ngrams": [(k, round(v, 3)) for k, v in top]}


def url_internals(url):
    X = pd.DataFrame([detectors.extract_features(url)])[detectors._cols]
    raw_logit = float(detectors._url.decision_function(X)[0])
    return {"raw_logit": round(raw_logit, 4), "uncalibrated_prob": round(1 / (1 + np.exp(-raw_logit)), 4),
            "calibrated_prob": round(detectors.url_probability(url), 4)}


def run_python(case):
    ev = analyze(case["text"])
    text = normalize(case["text"])
    signals = [s for d in ev.get("detector_results", []) for s in d["signals"]]
    sms = next((d for d in ev.get("detector_results", []) if d["detector_id"] == "sms-classifier"), None)
    out = {
        "verdict": ev["policy_evaluation"]["verdict"],
        "score": ev["policy_evaluation"]["aggregate_risk_score"],
        "reason": ev["policy_evaluation"]["primary_reason"],
        "input_type": ev.get("input_type"),
        "urls": ev.get("extracted_entities", {}).get("urls", []),
        "signals": signals,
        "hard_rules": [s for s in signals if s in HARD_RULES],
        "sms_prob": sms["raw_score"] if sms else None,
        "sms_prob_full": detectors.sms_probability(text) if ev.get("input_type") == "sms" else None,
        "sms_internals": sms_internals(text) if ev.get("input_type") == "sms" else None,
        "url": {},
    }
    for u in out["urls"]:
        try:
            out["url"][u] = url_internals(u)
        except ValueError as e:
            out["url"][u] = {"error": str(e)}
    return out


# ------------------------------------------------------------------ (b) the app's compiled Kotlin engine
def run_kotlin(cases):
    stdlib = find_jar("org.jetbrains.kotlin", "kotlin-stdlib")
    orgjson = find_jar("org.json", "json")
    with tempfile.TemporaryDirectory() as tmp:
        cp = os.pathsep.join(map(str, [CLASSES, stdlib, orgjson, tmp]))
        subprocess.run(["javac", "-nowarn", "-d", tmp, "-cp", cp, str(Path(__file__).parent / "KotlinRunner.java")],
                       check=True)
        inp = "\n".join(json.dumps({"id": c["id"], "text": c["text"]}, ensure_ascii=False) for c in cases)
        r = subprocess.run(["java", "-cp", cp, "KotlinRunner", str(APP_ASSETS)], input=inp.encode("utf-8"),
                           capture_output=True, check=True)
    rows = [json.loads(l) for l in r.stdout.decode("utf-8").splitlines() if l.strip()]
    return {row["id"]: row for row in rows}, [stdlib.name, orgjson.name]


# ------------------------------------------------------------------ report
RISKY = {"high_risk", "suspicious"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", default=str(Path(__file__).parent / "cases.jsonl"))
    args = ap.parse_args()
    cases = [json.loads(l) for l in open(args.cases, encoding="utf-8") if l.strip()]
    OUT.mkdir(exist_ok=True)

    # which model files are we actually comparing?
    provenance = {"python_models": {p: sha256(ROOT / p) for p in
                                    ["ml/models/sms/sms_classifier.joblib", "ml/models/url/url_classifier.joblib",
                                     "ml/models/url/url_calibrator.joblib"]},
                  "repo_android_assets": {}, "app_assets": {}}
    for name in ["sms_model.bin", "url_model.json", "whitelist_domains.txt", "public_suffixes.txt"]:
        provenance["repo_android_assets"][name] = sha256(ROOT / "artifacts/android" / name)
        provenance["app_assets"][name] = sha256(APP_ASSETS / name) if (APP_ASSETS / name).exists() else None
    provenance["kotlin_classes"] = str(CLASSES)

    kt, jars = run_kotlin(cases)
    provenance["jvm_jars"] = jars

    results, lines = [], []
    hdr = f"{'id':15} {'label':9} {'py_verdict':16} {'app_verdict':16} {'sms_p(py)':>9} {'sms_p(app)':>10} signals"
    lines.append(hdr)
    for c in cases:
        py = run_python(c)
        k = kt[c["id"]]
        diff = {}
        if py["verdict"] != k["verdict"]:
            diff["verdict"] = [py["verdict"], k["verdict"]]
        if abs(py["score"] - k["score"]) > 1e-4:
            diff["score"] = [py["score"], k["score"]]
        if py["signals"] != k["signals"]:
            diff["signals"] = [py["signals"], k["signals"]]
        if py["sms_prob_full"] is not None and abs(py["sms_prob_full"] - k["sms_prob_raw_text"]) > 1e-6 \
                and normalize(c["text"]) == c["text"]:
            diff["sms_prob"] = [py["sms_prob_full"], k["sms_prob_raw_text"]]
        for u, info in py["url"].items():
            kp = k["url_probs"].get(u)
            if isinstance(kp, float) and "calibrated_prob" in info and abs(kp - info["calibrated_prob"]) > 1e-4:
                diff.setdefault("url_prob", {})[u] = [info["calibrated_prob"], kp]
        expected_ok = (py["verdict"] not in RISKY) if c["label"] == "benign" else (py["verdict"] in RISKY)
        results.append({**c, "python": py, "app": k, "python_vs_app_diff": diff, "python_verdict_ok": expected_ok})
        sp = "" if py["sms_prob_full"] is None else f"{py['sms_prob_full']:.3f}"
        sk = "" if py["sms_prob_full"] is None else f"{k['sms_prob_raw_text']:.3f}"
        lines.append(f"{c['id']:15} {c['label']:9} {py['verdict']:16} {k['verdict']:16} {sp:>9} {sk:>10} "
                     f"{','.join(py['signals'])}" + ("   <-- PY/APP DIFFER" if diff else ""))

    # summary
    def count(pred, label):
        sel = [r for r in results if pred(r) and r["label"] == label]
        return sel
    benign_msgs = [r for r in results if r["kind"] == "message" and r["label"] == "benign"]
    scam_msgs = [r for r in results if r["kind"] == "message" and r["label"] == "scam"]
    urls_b = [r for r in results if r["kind"] == "url" and r["label"] == "benign"]
    urls_p = [r for r in results if r["kind"] == "url" and r["label"] == "phishing"]

    def flagged(rs, who):
        return sum(r[who]["verdict"] in RISKY for r in rs)

    summary = {
        "provenance": provenance,
        "sms_threshold": detectors.SMS_THRESHOLD, "url_threshold": detectors.URL_THRESHOLD,
        "benign_messages_flagged": {"python": flagged(benign_msgs, "python"), "app": flagged(benign_msgs, "app"),
                                    "of": len(benign_msgs)},
        "scam_messages_flagged": {"python": flagged(scam_msgs, "python"), "app": flagged(scam_msgs, "app"),
                                  "of": len(scam_msgs)},
        "benign_urls_flagged": {"python": flagged(urls_b, "python"), "app": flagged(urls_b, "app"), "of": len(urls_b)},
        "phishing_urls_flagged": {"python": flagged(urls_p, "python"), "app": flagged(urls_p, "app"),
                                  "of": len(urls_p)},
        "benign_flagged_by_sms_model_alone": sum(
            1 for r in benign_msgs if r["python"]["verdict"] in RISKY and r["python"]["signals"] == ["sms_model_flagged"]),
        "python_vs_app_mismatches": [r["id"] for r in results if r["python_vs_app_diff"]],
    }
    lines += ["", json.dumps(summary, indent=2)]
    with open(OUT / "results.jsonl", "w", encoding="utf-8") as f:
        for r in results:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    (OUT / "summary.txt").write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
