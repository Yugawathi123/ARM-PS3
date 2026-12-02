import json
import joblib
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix
from train_model import extract_features

model = joblib.load("models/url/url_classifier.joblib")
calibrator = joblib.load("models/url/url_calibrator.joblib")
cols = joblib.load("models/url/url_features.joblib")
threshold = json.load(open("models/url/url_threshold.json"))["threshold"]

df = pd.read_csv("data/processed/url_backup/url_test.csv")   # PhiUSIIL only
X = pd.DataFrame([extract_features(u) for u in df["URL"]])[cols]
y = (df["label"] == 0).astype(int)

p = calibrator.predict(model.predict_proba(X)[:, 1])
pred = (p >= threshold).astype(int)

print(classification_report(y, pred, target_names=["Legitimate", "Phishing"]))
print(confusion_matrix(y, pred))