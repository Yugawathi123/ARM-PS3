"""Parity: Python reference vs the exported ExecuTorch program, on 200 samples per model (brief Phase 3).

Steps
 1. (.venv) pick 200 fixed samples per model, preprocess them with the Python spec, run PyTorch (CPU, fp32)
    -> artifacts/parity/<model>_goldens.json  (text, model input string, ids, logit, prob, attribution)
 2. (~/et-env) run the .pte through the ExecuTorch runtime (XNNPACK) on the same ids, compare
    -> pass if max |logit diff| <= 1e-3, max |prob diff| <= 1e-3 and max |attribution diff| <= 1e-3
 3. Kotlin preprocessing: the goldens are copied to android/android-assets/; the JVM unit test
    CharEncoderParityTest.kt must produce the same ids from the same text (run by Gradle).

Run: .venv/bin/python ml/eval/parity_test.py        (step 1 + 2; step 3 runs with the Android unit tests)
"""
import json
import random
import subprocess
import sys
from pathlib import Path

import numpy as np
import torch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.paths import DATA_PROCESSED                       # noqa: E402
from ml.common.charcnn import encode                      # noqa: E402
from core.normalizer import normalize                     # noqa: E402

OUT = ROOT / "artifacts" / "parity"
ET_PY = Path.home() / "et-env" / "bin" / "python"
N = 200
TOL = 1e-3


def message_samples():
    rows = [json.loads(l) for l in open(DATA_PROCESSED / "messages.jsonl", encoding="utf-8")]
    rng = random.Random(7)
    test = [r for r in rows if r["split"] == "test" and r["label"] != "excluded"]
    scam = [r for r in test if r["label"] == "scam"]
    ben = rng.sample([r for r in test if r["label"] == "not_scam"], 100)
    # non-Latin scripts and long texts stress the encoder (code points, truncation)
    other = rng.sample([r for r in rows if r["split"] == "val" and r["script"] != "latin"], 10)
    long_ = sorted([r for r in rows if r["split"] == "val"], key=lambda r: -len(r["text"]))[:10]
    out = (scam + ben + other + long_)[:N]
    return [(r["id"], r["text"], normalize(r["text"])) for r in out]


def url_samples():
    from ml.url_model.train_cnn import canon
    rows = [json.loads(l) for l in open(DATA_PROCESSED / "urls.jsonl", encoding="utf-8")
            if '"test_time"' in l]
    rng = random.Random(7)
    ph = rng.sample([r for r in rows if r["label"] == "phishing"], 90)
    bn = rng.sample([r for r in rows if r["label"] == "benign"], 90)
    odd = [r for r in rows if "xn--" in r["url"] or len(r["url"]) > 200][:20]
    out = (ph + bn + odd)[:N]
    return [(r["id"], r["url"], canon(r["url"])) for r in out]


def goldens(name, samples):
    if name == "message_v2":
        from ml.message_model.calibrate import load_model
    else:
        from ml.url_model.calibrate import load_model
    model, spec = load_model()
    T = json.load(open(ROOT / "ml" / "models" / name / "calibration.json"))["temperature"]
    out = []
    with torch.no_grad():
        for sid, raw, inp in samples:
            ids = encode(inp, spec)
            z, a = model.forward_with_attr(torch.tensor([ids]))
            out.append({"id": sid, "raw": raw, "input": inp, "ids": ids, "logit": float(z[0]),
                        "prob": float(torch.sigmoid(z[0] / T)), "attr": [float(x) for x in a[0]]})
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"{name}_goldens.json"
    json.dump({"model": name, "temperature": T, "max_len": spec["max_len"], "cases": out},
              open(path, "w", encoding="utf-8"), ensure_ascii=False)
    return path


ET_SCRIPT = r'''
import json, sys, numpy as np, torch
from pathlib import Path
from executorch.runtime import Runtime, Verification
g = json.load(open(sys.argv[1], encoding="utf-8")); pte = sys.argv[2]
method = Runtime.get().load_program(Path(pte), verification=Verification.Minimal).load_method("forward")
dl, dp, da = [], [], []
for c in g["cases"]:
    z, a = method.execute([torch.tensor([c["ids"]], dtype=torch.long)])
    z, a = float(z.reshape(-1)[0]), a.reshape(-1).numpy()
    dl.append(abs(z - c["logit"]))
    dp.append(abs(1 / (1 + np.exp(-z / g["temperature"])) - c["prob"]))
    da.append(float(np.max(np.abs(a - np.array(c["attr"])))))
print(json.dumps({"n": len(dl), "max_logit_diff": max(dl), "max_prob_diff": max(dp), "max_attr_diff": max(da),
                  "mean_logit_diff": float(np.mean(dl))}))
'''


def main():
    report = {}
    for name, sampler in (("message_v2", message_samples), ("url_v2", url_samples)):
        gpath = goldens(name, sampler())
        pte = ROOT / "artifacts" / "android" / f"{name}.pte"
        r = subprocess.run([str(ET_PY), "-c", ET_SCRIPT, str(gpath), str(pte)], capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stderr[-3000:])
            sys.exit(f"ExecuTorch run failed for {name}")
        res = json.loads(r.stdout.strip().splitlines()[-1])
        res["pass"] = all(res[k] <= TOL for k in ("max_logit_diff", "max_prob_diff", "max_attr_diff"))
        res["pte"] = pte.name
        report[name] = res
        print(f"{name}: {res}")
    report["runtime"] = "ExecuTorch 1.4.0 Python runtime, XNNPACK, x86-64 (WSL). Not yet on the phone (no adb device)."
    json.dump(report, open(ROOT / "ml" / "eval" / "results" / "parity.json", "w"), indent=2)
    sys.exit(0 if all(v["pass"] for k, v in report.items() if isinstance(v, dict)) else 1)


if __name__ == "__main__":
    main()
