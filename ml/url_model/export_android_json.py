"""Export the trained URL model for Android and verify the export.

Run:  python ml/url_model/export_android_json.py
Outputs go to artifacts/android/ (scripts/copy_assets_to_android.sh copies them into the app).
"""
import sys
import json
import random
import joblib
import numpy as np
import pandas as pd
import tldextract
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ml.paths import ARTIFACTS_ANDROID, URL_MODELS, DATA_PROCESSED  # noqa: E402
from ml.url_model.features import extract_features                   # noqa: E402

OUT = ARTIFACTS_ANDROID
OUT.mkdir(parents=True, exist_ok=True)
M = URL_MODELS

model = joblib.load(M / "url_classifier.joblib")
cal = joblib.load(M / "url_calibrator.joblib")
cols = joblib.load(M / "url_features.joblib")
threshold = json.load(open(M / "url_threshold.json"))["threshold"]


def export_hgb():
    trees = []
    for stage in model._predictors:
        n = stage[0].nodes                      # binary task: one tree per boosting round
        trees.append({
            "feature": [int(v) for v in n["feature_idx"]],
            "threshold": [float(v) for v in n["num_threshold"]],
            "left": [int(v) for v in n["left"]],
            "right": [int(v) for v in n["right"]],
            "value": [float(v) for v in n["value"]],
            "is_leaf": [int(v) for v in n["is_leaf"]],
            "missing_left": [int(v) for v in n["missing_go_to_left"]],
        })
    return {
        "features": list(cols),
        "baseline": float(np.ravel(model._baseline_prediction)[0]),
        "trees": trees,
        "calib_x": [float(v) for v in cal.X_thresholds_],
        "calib_y": [float(v) for v in cal.y_thresholds_],
        "threshold": float(threshold),
    }


def predict_from_spec(spec, x):
    """Reference evaluator, written exactly like the Kotlin code."""
    raw = spec["baseline"]
    for t in spec["trees"]:
        i = 0
        while not t["is_leaf"][i]:
            v = x[t["feature"][i]]
            if v != v:
                i = t["left"][i] if t["missing_left"][i] else t["right"][i]
            else:
                i = t["left"][i] if v <= t["threshold"][i] else t["right"][i]
        raw += t["value"][i]
    return float(np.interp(1.0 / (1.0 + np.exp(-raw)), spec["calib_x"], spec["calib_y"]))


def vec(url):
    f = extract_features(url)
    return f, np.array([[f[c] for c in cols]], dtype=float)


# ---- 1. export the model and check it against sklearn on real test rows ----
spec = export_hgb()
backup = DATA_PROCESSED / "url_backup" / "url_test.csv"
test = pd.read_csv(backup if backup.exists() else DATA_PROCESSED / "url" / "url_test.csv")
sample = test["URL"].sample(min(1500, len(test)), random_state=1).tolist()
worst = 0.0
for u in sample:
    _, x = vec(u)
    ref = float(cal.predict(model.predict_proba(x)[:, 1])[0])
    worst = max(worst, abs(ref - predict_from_spec(spec, x[0])))
print(f"model export check on {len(sample)} real URLs: max abs diff = {worst:.2e}")
assert worst < 1e-9, "exported trees do not reproduce sklearn, do not use this export"

json.dump(spec, open(OUT / "url_model.json", "w"))

# ---- 2. public suffix list (tldextract's bundled snapshot, so Kotlin splits hosts the same way) ----
tld = tldextract.TLDExtract(suffix_list_urls=())._get_tld_extractor()
(OUT / "public_suffixes.txt").write_text("\n".join(sorted(tld.tlds_excl_private)), encoding="utf-8")

# ---- 3. golden file: Kotlin must reproduce these features and probabilities ----
urls = [
    "https://fast.com/", "https://www.fast.com", "https://google.com/", "https://github.com/login",
    "http://secure-bank-verify.top/login", "http://192.168.4.5/verify/account.php",
    "paypa1-update.com/login", "bit.ly/3xYzAbC", "HTTPS://WWW.Example.COM/A/B?x=1&y=2#frag",
    "http://user:pw@evil.xyz:8080/a;b=1/c?d=e", "http://a.b.c.d.e.example.co.uk/path//x",
    "http://[2001:db8::1]:80/x", "http://example.com:99999/", "sbi.co.in", "http://x.kobe.jp/",
    "https://evil.github.io/paypal/login", "http://пример.рф/страница", "a",
]
urls += test["URL"].sample(min(300, len(test)), random_state=2).tolist()
rnd = random.Random(11)
S = ["http://", "https://", "HTTP://", "ftp://", "", "//"]
U = ["", "user@", "u:p@"]
H = ["example.com", "www.Example.COM", "a.b.example.co.uk", "evil-site.top", "xn--e1afmkfd.xn--p1ai",
     "пример.рф", "192.168.1.1", "[::1]", "localhost", "x.kobe.jp", "foo.ck", "bücher.de", "EXAMPLE.com."]
P = ["", ":80", ":8080", ":abc", ":"]
A = ["", "/", "/a/b", "//x", "/a;b/c", "/login?x=1", "/a%20b", "/a#frag"]
Q = ["", "?q=1", "?redirect=http://x.top/login"]
for _ in range(300):
    urls.append(rnd.choice(S) + rnd.choice(U) + rnd.choice(H) + rnd.choice(P) + rnd.choice(A) + rnd.choice(Q))

goldens = []
for u in dict.fromkeys(urls):
    try:
        f, x = vec(u)
    except Exception:
        continue
    goldens.append({"url": u, "features": f,
                    "prob": float(cal.predict(model.predict_proba(x)[:, 1])[0])})
json.dump(goldens, open(OUT / "url_goldens.json", "w"), ensure_ascii=False)

kb = (OUT / "url_model.json").stat().st_size // 1024
print(f"wrote url_model.json ({kb} KB), public_suffixes.txt, url_goldens.json ({len(goldens)} cases) to {OUT}")