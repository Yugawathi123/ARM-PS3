import sys
import json
import joblib
import pandas as pd

from pathlib import Path
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ml.paths import DATA_PROCESSED, SMS_MODELS  # noqa: E402

TRAIN_FILE = DATA_PROCESSED / "sms_train.csv"
VAL_FILE = DATA_PROCESSED / "sms_val.csv"
TEST_FILE = DATA_PROCESSED / "sms_test.csv"

MODEL_DIR = SMS_MODELS
MODEL_DIR.mkdir(parents=True, exist_ok=True)


def load_dataset(path):
    df = pd.read_csv(path)

    # Support both numeric labels and text labels.
    label_map = {
        "normal": 0,
        "ham": 0,
        "0": 0,
        "spam": 1,
        "1": 1,
    }

    df["label"] = (
        df["label"].astype(str).str.strip().str.lower().map(label_map)
    )

    if df["label"].isna().any():
        raise ValueError(f"Unknown labels found in {path}")

    df["message"] = df["message"].fillna("").astype(str)
    return df


print("Loading datasets...")
train = load_dataset(TRAIN_FILE)
val = load_dataset(VAL_FILE)
test = load_dataset(TEST_FILE)

print(f"Train: {len(train)} | Validation: {len(val)} | Test: {len(test)}")


# Word patterns + character patterns
features = FeatureUnion([
    (
        "word",
        TfidfVectorizer(
            analyzer="word",
            ngram_range=(1, 2),
            min_df=2,
            sublinear_tf=True,
            max_features=50000,
        ),
    ),
    (
        "char",
        TfidfVectorizer(
            analyzer="char",
            ngram_range=(3, 5),
            min_df=2,
            sublinear_tf=True,
            max_features=50000,
        ),
    ),
])

base_model = Pipeline([
    ("features", features),
    (
        "classifier",
        LogisticRegression(
            max_iter=1000,
            class_weight="balanced",
            random_state=42,
        ),
    ),
])

# Calibration is fitted using training data only.
print("\nTraining and calibrating SMS model...")
model = CalibratedClassifierCV(
    estimator=base_model,
    method="sigmoid",
    cv=3,
)

model.fit(train["message"], train["label"])

# Select a threshold using validation data only.
print("\nSelecting threshold using validation data...")
val_probabilities = model.predict_proba(val["message"])[:, 1]

best_threshold = 0.50
best_f1 = -1

for threshold_step in range(20, 81, 2):
    threshold = threshold_step / 100
    predictions = (val_probabilities >= threshold).astype(int)

    score = f1_score(
        val["label"],
        predictions,
        zero_division=0,
    )

    if score > best_f1:
        best_f1 = score
        best_threshold = threshold

print(f"Selected threshold: {best_threshold:.2f}")
print(f"Validation F1: {best_f1:.4f}")

# Final evaluation: test set is used only here.
print("\nEvaluating on untouched test set...")
test_probabilities = model.predict_proba(test["message"])[:, 1]
test_predictions = (test_probabilities >= best_threshold).astype(int)

print("\nClassification Report:")
print(
    classification_report(
        test["label"],
        test_predictions,
        target_names=["Normal", "Spam"],
        zero_division=0,
    )
)

print("Confusion Matrix:")
print(confusion_matrix(test["label"], test_predictions))

tn, fp, fn, tp = confusion_matrix(
    test["label"],
    test_predictions,
    labels=[0, 1],
).ravel()

false_positive_rate = fp / (fp + tn) if (fp + tn) else 0

print(f"\nSpam precision: {precision_score(test['label'], test_predictions, zero_division=0):.4f}")
print(f"Spam recall:    {recall_score(test['label'], test_predictions, zero_division=0):.4f}")
print(f"Spam F1-score:  {f1_score(test['label'], test_predictions, zero_division=0):.4f}")
print(f"False positive rate: {false_positive_rate:.4f}")

# Save model and threshold.
model_path = MODEL_DIR / "sms_classifier.joblib"
threshold_path = MODEL_DIR / "sms_threshold.json"

joblib.dump(model, model_path)

with open(threshold_path, "w") as f:
    json.dump(
        {
            "spam_threshold": best_threshold,
            "validation_f1": best_f1,
        },
        f,
        indent=4,
    )

print("\nSaved model:", model_path)
print("Saved threshold:", threshold_path)
print("\nSMS model training completed!")
