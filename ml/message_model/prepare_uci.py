
import sys
import pandas as pd
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ml.paths import DATA_RAW, DATA_PROCESSED  # noqa: E402

# Input and output paths
input_path = DATA_RAW / "sms_uci" / "SMSSpamCollection"
output_path = DATA_PROCESSED / "sms_uci_clean.csv"

# Load original dataset
df = pd.read_csv(
    input_path,
    sep="\t",
    names=["label_text", "message"],
    encoding="utf-8"
)

print("Original messages:", len(df))

# Remove missing and empty messages
df = df.dropna(subset=["label_text", "message"])
df["message"] = df["message"].astype(str).str.strip()
df = df[df["message"] != ""]

print("After removing empty messages:", len(df))

# Normalize text
df["message"] = df["message"].str.lower()
df["label_text"] = df["label_text"].str.strip().str.lower()

# Convert labels into numbers
label_mapping = {
    "ham": 0,
    "spam": 1
}

df["label"] = df["label_text"].map(label_mapping)

# Remove unexpected labels
df = df.dropna(subset=["label"])
df["label"] = df["label"].astype(int)

# Remove duplicate messages with the same label
before = len(df)

df = df.drop_duplicates(
    subset=["label", "message"]
).reset_index(drop=True)

duplicates_removed = before - len(df)

# Check messages appearing with conflicting labels
conflicts = df.groupby("message")["label"].nunique()
conflict_count = int((conflicts > 1).sum())

# Keep useful columns
df = df[["label", "label_text", "message"]]

# Save cleaned dataset
output_path.parent.mkdir(parents=True, exist_ok=True)
df.to_csv(output_path, index=False)

print("\n========== CLEANING RESULTS ==========")
print("Final messages:", len(df))
print("Duplicates removed:", duplicates_removed)
print("Conflicting-label messages:", conflict_count)

print("\nLabel distribution:")
print(df["label_text"].value_counts())

print("\nSaved to:", output_path)
print("\nPreprocessing completed successfully!")
