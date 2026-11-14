import sys
import json
import joblib
import pandas as pd
from pathlib import Path

# project root = ARM-Cybersecurity-Assistant/ (this file is in training/url/)
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "training" / "url"))

from train_model import extract_features   # importing does NOT retrain

# ---------- SMS model ----------
sms_model = joblib.load(ROOT / "models/sms/sms_classifier.joblib")
with open(ROOT / "models/sms/sms_threshold.json") as f:
    sms_threshold = json.load(f)["spam_threshold"]

# ---------- URL model ----------
url_model = joblib.load(ROOT / "models/url/url_classifier.joblib")
url_calibrator = joblib.load(ROOT / "models/url/url_calibrator.joblib")
url_cols = joblib.load(ROOT / "models/url/url_features.joblib")
with open(ROOT / "models/url/url_threshold.json") as f:
    url_threshold = json.load(f)["threshold"]


def check_sms(message):
    probability = sms_model.predict_proba([message])[0][1]
    return {
        "type": "SMS",
        "risk": "SPAM" if probability >= sms_threshold else "NORMAL",
        "probability": round(float(probability), 4),
    }


def check_url(url):
    X = pd.DataFrame([extract_features(url)])[url_cols]
    p = float(url_calibrator.predict(url_model.predict_proba(X)[:, 1])[0])
    return {
        "type": "URL",
        "risk": "PHISHING" if p >= url_threshold else "LEGITIMATE",
        "probability": round(p, 4),
    }


print("\nCYBERSECURITY DETECTOR TEST")
print("-" * 35)

while True:
    print("\n1. Test SMS")
    print("2. Test URL")
    print("3. Exit")

    choice = input("Choose: ").strip()

    if choice == "1":
        message = input("Enter SMS: ")
        print(check_sms(message))

    elif choice == "2":
        url = input("Enter URL: ")
        print(check_url(url))

    elif choice == "3":
        break

    else:
        print("Invalid choice")