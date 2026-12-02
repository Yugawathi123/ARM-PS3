import sys
import pandas as pd
import tldextract
from sklearn.model_selection import GroupShuffleSplit
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ml.paths import DATA_RAW, DATA_PROCESSED  # noqa: E402

src = DATA_RAW / "phiusiil" / "PhiUSIIL_Phishing_URL_Dataset.csv"
out = DATA_PROCESSED / "url"
out.mkdir(parents=True, exist_ok=True)

df = pd.read_csv(src)[["URL", "label"]].dropna()
df["URL"] = df["URL"].astype(str).str.strip()
df = df[df["URL"] != ""].drop_duplicates("URL")

# 1 = legitimate, 0 = phishing
extract = tldextract.TLDExtract(suffix_list_urls=())
def get_domain(url):
    result = extract(url)
    return ".".join(x for x in [result.domain, result.suffix] if x)

df["domain"] = df["URL"].apply(get_domain)
df = df[df["domain"] != ""]

split1 = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=42)
train_idx, temp_idx = next(split1.split(df, groups=df["domain"]))

train = df.iloc[train_idx]
temp = df.iloc[temp_idx]

split2 = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=42)
val_idx, test_idx = next(split2.split(temp, groups=temp["domain"]))

val = temp.iloc[val_idx]
test = temp.iloc[test_idx]

for name, part in [("train", train), ("val", val), ("test", test)]:
    part[["URL", "label"]].to_csv(out / f"url_{name}.csv", index=False)
    print(name, len(part), part["label"].value_counts().to_dict())

print("Saved domain-separated datasets.")
