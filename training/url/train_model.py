import math
import json
import ipaddress
import joblib
import numpy as np
import pandas as pd
import tldextract

from urllib.parse import urlparse
from collections import Counter
from pathlib import Path
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import classification_report, confusion_matrix, f1_score

BASE = Path("data/processed/url")
MODEL_DIR = Path("models/url")
MODEL_DIR.mkdir(parents=True, exist_ok=True)

# offline-safe: uses the bundled public-suffix snapshot, no network calls
_tld = tldextract.TLDExtract(suffix_list_urls=())

KEYWORDS = [
    "login", "verify", "update", "secure", "account",
    "bank", "signin", "confirm", "password", "wallet",
    "payment", "suspend", "recover", "validate"
]

SUSPICIOUS_TLDS = (".xyz", ".top", ".club", ".work", ".click", ".gq", ".tk", ".ml")


def extract_features(url):
    raw = str(url).strip()
    parsed = urlparse(raw if "://" in raw else "http://" + raw)

    host = (parsed.hostname or "").lower()
    if host.startswith("www."):          # remove the www shortcut
        host = host[4:]
    path = (parsed.path or "").rstrip("/")   # "/" and "" must look identical
    query = parsed.query or ""

    # canonical form: no scheme, no www
    canon = host + path + (("?" + query) if query else "")
    canon_l = canon.lower()

    try:
        ipaddress.ip_address(host)
        is_ip = 1
    except ValueError:
        is_ip = 0

    try:
        has_port = int(parsed.port is not None)
    except ValueError:
        has_port = 1

    ext = _tld(host)
    sub_labels = [s for s in ext.subdomain.split(".") if s]
    domain_label = ext.domain or host

    counts = Counter(domain_label)
    entropy = -sum(
        (c / len(domain_label)) * math.log2(c / len(domain_label))
        for c in counts.values()
    ) if domain_label else 0

    return {
        "url_length": len(canon),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "dot_count": host.count("."),
        "hyphen_count": canon.count("-"),
        "host_hyphen_count": host.count("-"),
        "at_count": canon.count("@"),
        "question_count": canon.count("?"),
        "equal_count": canon.count("="),
        "digit_count": sum(c.isdigit() for c in canon),
        "digit_ratio": sum(c.isdigit() for c in canon) / max(len(canon), 1),
        "special_count": sum(not c.isalnum() for c in canon),
        "subdomain_count": len(sub_labels),
        "ip_address": is_ip,
        "host_entropy": entropy,
        "has_punycode": int("xn--" in host),
        "has_non_ascii": int(any(ord(c) > 127 for c in host)),
        "has_double_slash_path": int("//" in path),
        "has_port": has_port,
        "suspicious_tld": int(host.endswith(SUSPICIOUS_TLDS)),
        **{f"keyword_{w}": int(w in canon_l) for w in KEYWORDS},
    }


def load_data(name):
    df = pd.read_csv(BASE / f"url_{name}.csv")
    X = pd.DataFrame([extract_features(u) for u in df["URL"]])
    # PhiUSIIL: 0 = phishing, 1 = legitimate  ->  our target: 1 = phishing
    y = (df["label"] == 0).astype(int)
    return X, y


if __name__ == "__main__":

    print("Loading URL datasets...")
    X_train, y_train = load_data("train")
    X_val, y_val = load_data("val")
    X_test, y_test = load_data("test")
    print("Training:", len(X_train), "| Validation:", len(X_val), "| Testing:", len(X_test))

    print("\nTraining URL classifier...")
    model = HistGradientBoostingClassifier(
        max_iter=150,
        learning_rate=0.1,
        max_leaf_nodes=31,
        l2_regularization=1.0,
        random_state=42,
    )
    model.fit(X_train, y_train)

    print("\nCalibrating on validation data...")
    raw_val = model.predict_proba(X_val)[:, 1]
    calibrator = IsotonicRegression(out_of_bounds="clip")
    calibrator.fit(raw_val, y_val)
    val_probs = calibrator.predict(raw_val)

    thresholds = np.arange(0.10, 0.91, 0.01)
    scores = [f1_score(y_val, (val_probs >= t).astype(int)) for t in thresholds]
    best_threshold = float(thresholds[int(np.argmax(scores))])
    print("Selected threshold:", round(best_threshold, 2))
    print("Validation F1:", round(max(scores), 4))

    print("\nEvaluating on untouched test set...")
    test_probs = calibrator.predict(model.predict_proba(X_test)[:, 1])
    predictions = (test_probs >= best_threshold).astype(int)

    print(classification_report(y_test, predictions,
                                target_names=["Legitimate", "Phishing"]))
    print("Confusion matrix:")
    print(confusion_matrix(y_test, predictions))

    joblib.dump(model, MODEL_DIR / "url_classifier.joblib")
    joblib.dump(calibrator, MODEL_DIR / "url_calibrator.joblib")
    joblib.dump(list(X_train.columns), MODEL_DIR / "url_features.joblib")
    with open(MODEL_DIR / "url_threshold.json", "w") as f:
        json.dump({"threshold": best_threshold}, f, indent=2)

    print("\nSanity check on hand-picked URLs:")
    cols = list(X_train.columns)
    for u in ["https://fast.com/", "https://www.fast.com/",
              "https://google.com/", "https://github.com/login",
              "https://wikipedia.org/",
              "http://secure-bank-verify.top/login",
              "http://192.168.4.5/verify/account.php"]:
        X = pd.DataFrame([extract_features(u)])[cols]
        p = calibrator.predict(model.predict_proba(X)[:, 1])[0]
        print(f"{u:45s} {p:.3f}")

    print("\nURL model training completed!")