import joblib
import pandas as pd
from train_model import extract_features

BASE = "data/processed/url/"
model = joblib.load("models/url/url_classifier.joblib")
cols = joblib.load("models/url/url_features.joblib")

df = pd.read_csv(BASE + "url_test.csv")
print("Columns:", df.columns.tolist())
print("\nLabel counts:\n", df["label"].value_counts())

print("\n--- 8 URLs with label 0 ---")
print(df[df.label == 0]["URL"].head(8).to_string())
print("\n--- 8 URLs with label 1 ---")
print(df[df.label == 1]["URL"].head(8).to_string())

# does the model work on real rows from the test file?
sample = pd.concat([df[df.label == 0].head(200), df[df.label == 1].head(200)]).copy()
X = pd.DataFrame([extract_features(u) for u in sample["URL"]])[cols]
sample["p"] = model.predict_proba(X)[:, 1]
print("\nModel output on real test rows, grouped by label:")
print(sample.groupby("label")["p"].describe()[["count", "mean", "min", "max"]])

# how different is google.com from the legit rows?
g = pd.DataFrame([extract_features("https://google.com/")])[cols].iloc[0]
legit_mean = X[sample["label"].values == 1].mean()
out = pd.DataFrame({"google.com": g, "legit_rows_mean": legit_mean})
print("\nFeatures (google.com vs average legit row):")
print(out.round(2).to_string())
for u in ["https://google.com", "https://www.google.com",
          "https://fast.com", "https://www.fast.com"]:
    X = pd.DataFrame([extract_features(u)])[cols]
    print(u, round(model.predict_proba(X)[0, 1], 3))