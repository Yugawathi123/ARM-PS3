
import pandas as pd
from pathlib import Path
from sklearn.model_selection import train_test_split

# Load datasets
uci = pd.read_csv("data/processed/sms_uci_clean.csv")
india = pd.read_csv("data/raw/india_sms_examples.csv")

# Standardize columns
uci = uci[["label", "message"]].copy()
uci["source"] = "uci"

india = india[["label", "message", "source"]].copy()

# Combine
df = pd.concat([uci, india], ignore_index=True)

# Normalize
df["message"] = df["message"].astype(str).str.strip().str.lower()
df["label"] = df["label"].astype(int)

# Remove empty messages
df = df[df["message"] != ""]

# Remove exact duplicates with the same label
df = df.drop_duplicates(subset=["label", "message"])

# Check conflicting labels
conflicts = df.groupby("message")["label"].nunique()
if (conflicts > 1).any():
    raise ValueError("Same message has conflicting labels. Resolve before splitting.")

# Split: 70% train, 15% validation, 15% test
train, temp = train_test_split(
    df, test_size=0.30, random_state=42, stratify=df["label"]
)

val, test = train_test_split(
    temp, test_size=0.50, random_state=42, stratify=temp["label"]
)

# Save
output = Path("data/processed")
output.mkdir(parents=True, exist_ok=True)

train.to_csv(output / "sms_train.csv", index=False)
val.to_csv(output / "sms_val.csv", index=False)
test.to_csv(output / "sms_test.csv", index=False)

print("========== FINAL DATASET ==========")
print("Total:", len(df))
print("Training:", len(train))
print("Validation:", len(val))
print("Testing:", len(test))

print("\nClass distribution:")
print(df["label"].value_counts().rename({0: "Normal", 1: "Spam"}))

print("\nSource distribution:")
print(df["source"].value_counts())

print("\nDataset preparation completed!")
