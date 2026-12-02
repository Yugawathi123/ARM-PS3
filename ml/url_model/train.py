import sys
import json
import joblib
import numpy as np
import pandas as pd

from pathlib import Path
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import classification_report, confusion_matrix, f1_score

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ml.paths import DATA_PROCESSED, URL_MODELS             # noqa: E402
from ml.url_model.features import extract_features         # noqa: E402

BASE = DATA_PROCESSED / "url"
MODEL_DIR = URL_MODELS
MODEL_DIR.mkdir(parents=True, exist_ok=True)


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