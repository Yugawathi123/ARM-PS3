import random
import pandas as pd
from pathlib import Path

SRC = Path("data/processed/url_backup")   # original PhiUSIIL splits (never modified)
DST = Path("data/processed/url")          # what train_model.py reads
N_DOMAINS = 30000
random.seed(42)

PATHS = [
    "about", "contact", "help", "products", "blog", "news", "pricing",
    "login", "signin", "account", "account/settings", "payment",
    "verify", "support/faq", "search?q=test", "docs/getting-started",
    "user/profile", "cart", "download", "careers",
]

tr = pd.read_csv("data/raw/tranco.csv", header=None, names=["rank", "domain"])
domains = tr["domain"].astype(str).head(N_DOMAINS).tolist()
random.shuffle(domains)

n = len(domains)
splits = {
    "train": domains[: int(n * 0.70)],
    "val":   domains[int(n * 0.70): int(n * 0.85)],
    "test":  domains[int(n * 0.85):],
}

for name, doms in splits.items():
    rows = []
    for d in doms:
        rows.append({"URL": f"https://www.{d}", "label": 1})
        rows.append({"URL": f"https://{d}/{random.choice(PATHS)}", "label": 1})
    df = pd.read_csv(SRC / f"url_{name}.csv")
    df = pd.concat([df, pd.DataFrame(rows)], ignore_index=True)
    df.to_csv(DST / f"url_{name}.csv", index=False)
    print(name, "->", len(df), "rows")