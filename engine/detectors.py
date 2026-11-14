import sys
import json
import joblib
import pandas as pd
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "training" / "url"))
from train_model import extract_features   # importing does not retrain

_sms = joblib.load(ROOT / "models/sms/sms_classifier.joblib")
SMS_THRESHOLD = json.load(open(ROOT / "models/sms/sms_threshold.json"))["spam_threshold"]

_url = joblib.load(ROOT / "models/url/url_classifier.joblib")
_cal = joblib.load(ROOT / "models/url/url_calibrator.joblib")
_cols = joblib.load(ROOT / "models/url/url_features.joblib")
URL_THRESHOLD = json.load(open(ROOT / "models/url/url_threshold.json"))["threshold"]


def sms_probability(text):
    return float(_sms.predict_proba([text])[0][1])


def url_probability(url):
    X = pd.DataFrame([extract_features(url)])[_cols]
    return float(_cal.predict(_url.predict_proba(X)[:, 1])[0])