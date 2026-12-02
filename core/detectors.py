import sys
import json
import joblib
import pandas as pd
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ml.paths import SMS_MODELS, URL_MODELS   # noqa: E402
from ml.url_model.features import extract_features   # noqa: E402

_sms = joblib.load(SMS_MODELS / "sms_classifier.joblib")
SMS_THRESHOLD = json.load(open(SMS_MODELS / "sms_threshold.json"))["spam_threshold"]

_url = joblib.load(URL_MODELS / "url_classifier.joblib")
_cal = joblib.load(URL_MODELS / "url_calibrator.joblib")
_cols = joblib.load(URL_MODELS / "url_features.joblib")
URL_THRESHOLD = json.load(open(URL_MODELS / "url_threshold.json"))["threshold"]


def sms_probability(text):
    return float(_sms.predict_proba([text])[0][1])


def url_probability(url):
    X = pd.DataFrame([extract_features(url)])[_cols]
    return float(_cal.predict(_url.predict_proba(X)[:, 1])[0])