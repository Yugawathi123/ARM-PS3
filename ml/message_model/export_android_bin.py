"""Export the trained SMS classifier for Android and verify the export.

The model is CalibratedClassifierCV(Pipeline[FeatureUnion(word TF-IDF, char TF-IDF), LogisticRegression]).
With cv=3 it holds three fitted pipelines (one per fold) and averages their calibrated outputs, so all
three are exported.

Run:  python ml/message_model/export_android_bin.py
Outputs go to artifacts/android/ (scripts/copy_assets_to_android.sh copies them into the app).
"""
import re
import sys
import json
import math
import random
import struct
import joblib
import numpy as np
from pathlib import Path
from collections import Counter

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ml.paths import ARTIFACTS_ANDROID, SMS_MODELS  # noqa: E402

OUT = ARTIFACTS_ANDROID
OUT.mkdir(parents=True, exist_ok=True)
M = SMS_MODELS

model = joblib.load(M / "sms_classifier.joblib")
threshold = json.load(open(M / "sms_threshold.json"))["spam_threshold"]


# ------------------------------------------------------------------ extract the fitted parts
def extract_fold(cc):
    pipe = cc.estimator
    fu = pipe.named_steps["features"]
    clf = pipe.named_steps["classifier"]
    cal = cc.calibrators[0]
    assert type(cal).__name__ == "_SigmoidCalibration", f"unsupported calibrator {type(cal).__name__}"
    assert fu.transformer_weights is None, "transformer_weights are not supported"
    assert clf.coef_.shape[0] == 1, "binary logistic regression expected"
    vecs, offset = [], 0
    for name, v in fu.transformer_list:
        assert v.analyzer in ("word", "char"), v.analyzer
        assert v.lowercase and v.norm == "l2" and v.use_idf and v.sublinear_tf and not v.binary
        assert v.strip_accents is None and v.stop_words is None and v.preprocessor is None
        assert v.tokenizer is None and v.analyzer in ("word", "char")
        if v.analyzer == "word":
            assert v.token_pattern == r"(?u)\b\w\w+\b", v.token_pattern
        n = len(v.vocabulary_)
        terms = [None] * n
        for t, i in v.vocabulary_.items():
            terms[i] = t
        vecs.append({
            "analyzer": v.analyzer, "ngram": tuple(v.ngram_range), "terms": terms,
            "idf": np.asarray(v.idf_, dtype=np.float64),
            "coef": np.asarray(clf.coef_[0][offset:offset + n], dtype=np.float64),
        })
        offset += n
    assert offset == clf.coef_.shape[1], "feature count mismatch"
    return {"a": float(cal.a_), "b": float(cal.b_), "intercept": float(clf.intercept_[0]), "vecs": vecs}


folds = [extract_fold(cc) for cc in model.calibrated_classifiers_]


# ------------------------------------------------------------------ independent reference scorer
# Written by hand (no sklearn transform) the same way the Kotlin code works. If it agrees with
# model.predict_proba, both the extraction above and the formula are right.
def py_isspace(ch):
    c = ord(ch)
    return (9 <= c <= 13 or 28 <= c <= 32 or c in (0x85, 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000)
            or 0x2000 <= c <= 0x200A)


def collapse_ws(text):
    out, i, n = [], 0, len(text)
    while i < n:
        if py_isspace(text[i]) and i + 1 < n and py_isspace(text[i + 1]):
            j = i
            while j < n and py_isspace(text[j]):
                j += 1
            out.append(" ")
            i = j
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def is_word_char(ch):
    return ch == "_" or ch.isalnum()


def grams(analyzer, ngram, text):
    text = text.lower()
    lo, hi = ngram
    if analyzer == "char":
        text = collapse_ws(text)
        n = len(text)
        return [text[i:i + k] for k in range(lo, min(hi, n) + 1) for i in range(n - k + 1)]
    toks, cur = [], []
    for ch in text:
        if is_word_char(ch):
            cur.append(ch)
        else:
            if len(cur) >= 2:
                toks.append("".join(cur))
            cur = []
    if len(cur) >= 2:
        toks.append("".join(cur))
    out = toks[:] if lo == 1 else []
    for k in range(max(lo, 2), min(hi, len(toks)) + 1):
        out += [" ".join(toks[i:i + k]) for i in range(len(toks) - k + 1)]
    return out


def ref_proba(text):
    total = 0.0
    for f in folds:
        dec = f["intercept"]
        for v in f["vecs"]:
            index = v.setdefault("_index", {t: i for i, t in enumerate(v["terms"])})
            counts = Counter(index[g] for g in grams(v["analyzer"], v["ngram"], text) if g in index)
            w = {j: (1.0 + math.log(c)) * v["idf"][j] for j, c in counts.items()}
            norm = math.sqrt(sum(x * x for x in w.values()))
            if norm > 0:
                dec += sum(v["coef"][j] * x / norm for j, x in w.items())
        total += 1.0 / (1.0 + math.exp(f["a"] * dec + f["b"]))     # expit(-(a*dec + b))
    return total / len(folds)


# ------------------------------------------------------------------ golden texts
texts = [
    "URGENT: Your bank account will be suspended today. Verify your account immediately to avoid blocking. Visit http://secure-bank-verify.top/login",
    "Your OTP for the transaction of Rs 500 is 482913. Do not share it with anyone.",
    "Hi, are we still meeting at 5 pm today?",
    "Congratulations! You won Rs 25,00,000 in KBC lottery. Pay processing fee to claim.",
    "This is CBI. A case has been registered against your Aadhaar. Join the video call now or face digital arrest.",
    "", " ", "a", "ok", "!!!???", "12345 67890", "FREE entry in 2 a weekly comp to win FA Cup final tkts",
    "Dear customer your electricity will be disconnected tonight 9.30 pm. Call 9876543210 immediately",
    "Your parcel is held at customs. Pay Rs 49 clearance fee: http://bit.ly/3xYzAbC",
    "Ok lar... Joking wif u oni...", "Meeting moved to 3pm, see you in the conference room",
    "ஹலோ, உங்கள் வங்கி கணக்கு முடக்கப்படும். உடனே சரிபார்க்கவும்", "आपका खाता बंद हो जाएगा, तुरंत KYC अपडेट करें",
    "Tabs\tand\nnewlines\r\nhere", "multiple     spaces   and\u00a0\u00a0nbsp\u3000\u3000ideographic",
    "single\u00a0nbsp and single\u3000ideo and\ttab", "Emoji 😀🎉 prize 🎁 winner!!! 😀😀",
    "İSTANBUL ΣΊΣΥΦΟΣ straße ǅ", "ÀÉÎÕÜ café naïve résumé", "under_score_word and a_b mixed-case ALLCAPS",
    "a" * 400, "word " * 150, "x\u200by zero\u200dwidth", "link www.paypa1-update.com now", "Reply STOP to unsubscribe",
]
rnd = random.Random(5)
frag = ["urgent", "verify", "account", "bank", "click", "http://evil.top/login", "OTP", "123456", "win", "prize",
        "free", "call now", "KYC", "update", "suspended", "hello", "meeting", "tomorrow", "thanks", "Rs 500",
        "ஹலோ", "खाता", "😀", "🎁", "\t", "\n", "  ", "\u00a0", "\u3000", "...", "!!", "UPPER", "MiXeD", "ß", "İ", "Σ",
        "a", "b", "x_y", "9876543210", "www.site.in", "@user", "#tag", "50%", "e-mail", "don't", "it's"]
for _ in range(400):
    texts.append(" ".join(rnd.choice(frag) for _ in range(rnd.randint(1, 30))))

goldens, worst = [], 0.0
for t in dict.fromkeys(texts):
    p = float(model.predict_proba([t])[0][1])
    worst = max(worst, abs(p - ref_proba(t)))
    goldens.append({"text": t, "prob": p})
print(f"reference scorer vs sklearn on {len(goldens)} texts: max abs diff = {worst:.2e}")
assert worst < 1e-9, "export logic does not reproduce sklearn, do not use this export"


# ------------------------------------------------------------------ write the binary model file
def w_int(f, v):
    f.write(struct.pack(">i", v))


def w_dbl(f, v):
    f.write(struct.pack(">d", v))


with open(OUT / "sms_model.bin", "wb") as f:
    f.write(b"SMS1")
    w_dbl(f, float(threshold))
    w_int(f, len(folds))
    for fold in folds:
        w_dbl(f, fold["a"])
        w_dbl(f, fold["b"])
        w_dbl(f, fold["intercept"])
        w_int(f, len(fold["vecs"]))
        for v in fold["vecs"]:
            w_int(f, 0 if v["analyzer"] == "word" else 1)
            w_int(f, v["ngram"][0])
            w_int(f, v["ngram"][1])
            w_int(f, len(v["terms"]))
            for t in v["terms"]:
                b = t.encode("utf-8")
                w_int(f, len(b))
                f.write(b)
            f.write(v["idf"].astype(">f8").tobytes())
            f.write(v["coef"].astype(">f8").tobytes())

json.dump(goldens, open(OUT / "sms_goldens.json", "w"), ensure_ascii=False)
mb = (OUT / "sms_model.bin").stat().st_size / 1e6
print(f"wrote sms_model.bin ({mb:.1f} MB, {len(folds)} folds) and sms_goldens.json ({len(goldens)} cases) to {OUT}")