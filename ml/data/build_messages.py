"""Build the message dataset: scam vs not-scam, deduplicated, leakage-free, fixed splits.

Run:  .venv/bin/python ml/data/build_messages.py
Writes:
  ml/data/processed/messages.jsonl        every kept message with label, origin, group and split
  ml/data/splits/messages_splits.csv      id, sha256(text), split  (the committed split definition)
  ml/data/processed/messages_report.json  counts used by docs/EVALUATION_NOTES.md

Label policy (docs/EVALUATION_NOTES.md):
  scam      = smishing / fraud (Mishra-Soni "smishing", synthetic scam sets, your real scam seed)
  not_scam  = legitimate messages ("ham"), including OTPs, bank alerts and real-brand promotions
  excluded  = generic "spam" (UCI / Mishra-Soni "spam", carnageiron "spam"): marketing and scams are
              mixed in it, so it is neither class. Kept as a separate evaluation slice.
Origin:
  real       human-written messages with human labels -> may go to val/test
  synthetic  generated messages -> train/val only, never test
  mixed      real and synthetic rows that cannot be told apart -> train/val only, never test
"""
import csv
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.paths import DATA_RAW, DATA_PROCESSED, DATA, DATA_SEED   # noqa: E402
from ml.preprocessing.text import normalize, dedup_key, script_of  # noqa: E402
from ml.data.dedup import group_ids                                 # noqa: E402

SPLITS = DATA / "splits"


def rows_uci():
    df = pd.read_csv(DATA_RAW / "sms_uci" / "SMSSpamCollection", sep="\t", names=["l", "t"], quoting=csv.QUOTE_NONE)
    for l, t in df.values:
        yield {"text": t, "label_raw": l.strip().lower(), "source": "uci", "origin": "real", "lang": "en"}


def rows_mishra():
    df = pd.read_csv(DATA_RAW / "mishra_soni" / "Dataset_5971.csv")
    for l, t in df[["LABEL", "TEXT"]].values:
        yield {"text": t, "label_raw": str(l).strip().lower(), "source": "mishra_soni", "origin": "real", "lang": "en"}


def rows_indic14():
    df = pd.read_csv(DATA_RAW / "hf_scam_ham_india_14" / "scam_ham_india_14_languages.csv")
    for t, l, lang in df[["text", "label", "language"]].values:
        lab = {"scam": "smishing", "1": "smishing", "ham": "ham", "0": "ham"}[str(l).strip().lower()]
        yield {"text": t, "label_raw": lab, "source": "hf_scam_ham_india_14", "origin": "synthetic", "lang": str(lang).lower()}


def rows_scamshield_synthetic():
    for s in ("train", "val", "test"):
        for line in open(DATA_RAW / "hf_scamshield" / f"{s}.jsonl", encoding="utf-8"):
            r = json.loads(line)
            if r["source_dataset"] != "Synthetic_Tier_C":   # the aggregated "real" parts have machine labels: not used
                continue
            yield {"text": r["text"], "label_raw": "smishing" if int(r["is_scam"]) else "ham",
                   "source": "hf_scamshield_synthetic", "origin": "synthetic", "lang": r["language"].lower(),
                   "category": r["head2_scam_intent"]}


def rows_carnageiron():
    df = pd.read_csv(DATA_RAW / "hf_carnageiron" / "scam_hum_india.csv")
    for t, l in df[["text", "label"]].values:
        yield {"text": t, "label_raw": str(l).strip().lower(), "source": "hf_carnageiron", "origin": "mixed", "lang": "en"}


def rows_seed_synthetic():
    df = pd.read_csv(DATA_SEED / "india_sms_synthetic.csv")
    for l, t in df[["label", "message"]].values:
        yield {"text": t, "label_raw": "smishing" if int(l) else "ham", "source": "seed_india_synthetic",
               "origin": "synthetic", "lang": "en"}


def rows_aug_benign():
    """Synthetic Indian benign transactional messages (ml/data/augment_indian_benign.py): train/val only."""
    p = DATA_SEED / "indian_benign_augmented.jsonl"
    if not p.exists():
        return
    for line in open(p, encoding="utf-8"):
        r = json.loads(line)
        yield {"text": r["text"], "label_raw": "ham", "source": "aug_indian_benign", "origin": "synthetic",
               "lang": "en", "category": r.get("category")}


def rows_user_seed():
    for name, lab in (("indian_scam_seed.jsonl", "smishing"), ("indian_benign_seed.jsonl", "ham")):
        p = DATA / name
        if not p.exists():
            continue
        for line in open(p, encoding="utf-8"):
            if not line.strip():
                continue
            r = json.loads(line)
            if r.get("_template") or not r.get("text", "").strip():
                continue
            yield {"text": r["text"], "label_raw": lab, "source": "user_real_india",
                   "origin": "real" if r.get("real", True) else "synthetic", "lang": r.get("lang", "en"),
                   "category": r.get("category"), "topic": r.get("topic")}


# Real Indian messages are scarce, so most are used for training. Rows that carry a `topic` (the same message in
# several languages) are split BY TOPIC: a topic is all-train or all-test, so the test never holds a translation of
# a training message. Held-out topics were picked as the hardest ones (they mention arrest, money, accounts), which
# makes the test stricter, not easier. Rows without a topic stay held out (test_india), as before.
HOLDOUT_TOPICS = {"digital_arrest", "nomination", "money_mule"}


LABEL = {"ham": "not_scam", "smishing": "scam", "spam": "excluded"}


def main():
    raw = []
    for fn in (rows_uci, rows_mishra, rows_indic14, rows_scamshield_synthetic, rows_carnageiron,
               rows_seed_synthetic, rows_user_seed, rows_aug_benign):   # new sources go LAST: real splits stay fixed
        got = list(fn())
        print(f"{fn.__name__:28s} {len(got):6d}")
        raw += got

    report = {"loaded": Counter(r["source"] for r in raw)}
    for r in raw:
        r["text"] = normalize(r["text"])
        r["key"] = dedup_key(r["text"])
        r["label"] = LABEL[r["label_raw"]]
    raw = [r for r in raw if len(r["key"]) >= 2]

    # ---- 1. exact duplicates (same dedup key): keep one row, resolve labels -----------------
    by_key = {}
    conflicts = Counter()
    for r in raw:
        k = r["key"]
        if k not in by_key:
            r["sources"] = [r["source"]]
            by_key[k] = r
            continue
        keep = by_key[k]
        keep["sources"].append(r["source"])
        labels = {keep["label"], r["label"]}
        if labels == {"scam", "not_scam"}:
            keep["label"] = "conflict"
            conflicts[tuple(sorted({keep["source"], r["source"]}))] += 1
        elif "excluded" in labels and len(labels) == 2:
            # Mishra-Soni split UCI "spam" into spam / smishing: the specific label wins
            keep["label"] = (labels - {"excluded"}).pop()
            keep["label_raw"] = r["label_raw"] if keep["label"] == LABEL[r["label_raw"]] else keep["label_raw"]
        # a real copy makes the row real (it can then be tested; its synthetic twins are gone)
        if r["origin"] == "real" and keep["origin"] != "real":
            keep.update(origin="real", source=r["source"], text=r["text"], lang=r["lang"])
    rows = [r for r in by_key.values() if r["label"] != "conflict"]
    report["exact_duplicates_removed"] = len(raw) - len(by_key)
    report["label_conflicts_dropped"] = {" vs ".join(k): v for k, v in conflicts.items()}
    print("exact duplicates removed:", report["exact_duplicates_removed"], "| conflicts dropped:",
          sum(conflicts.values()))

    # ---- 2. near-duplicate groups --------------------------------------------------------------
    groups = group_ids([r["key"] for r in rows], threshold=0.8)
    for r, g in zip(rows, groups):
        r["group"] = g
    sizes = Counter(groups)
    report["near_duplicate_groups_with_2plus"] = sum(1 for v in sizes.values() if v > 1)
    report["rows_in_near_duplicate_groups"] = sum(v for v in sizes.values() if v > 1)
    print("near-duplicate groups (2+):", report["near_duplicate_groups_with_2plus"],
          "covering", report["rows_in_near_duplicate_groups"], "rows")

    # ---- 3. splits -----------------------------------------------------------------------------
    # real, non-user rows: 70/15/15 stratified by label, grouped by near-duplicate group
    real = [r for r in rows if r["origin"] == "real" and r["source"] != "user_real_india"]
    y = np.array([r["label_raw"] if r["label"] != "excluded" else "spam" for r in real])
    g = np.array([r["group"] for r in real])
    sgkf = StratifiedGroupKFold(n_splits=20, shuffle=True, random_state=42)
    fold = np.empty(len(real), dtype=int)
    for k, (_, idx) in enumerate(sgkf.split(np.zeros(len(real)), y, g)):
        fold[idx] = k
    for r, f in zip(real, fold):
        r["split"] = "train" if f < 14 else ("val" if f < 17 else "test")
    eval_groups = {r["group"]: r["split"] for r in real if r["split"] in ("val", "test")}

    # your real Indian examples: held out by topic (see HOLDOUT_TOPICS); the rest train the model
    for r in rows:
        if r["source"] == "user_real_india":
            if r.get("topic") and r["topic"] not in HOLDOUT_TOPICS:
                r["split"] = "train"
            else:
                r["split"] = "test_india"
                eval_groups[r["group"]] = "test_india"

    # synthetic / mixed: train or val only; drop any near-copy of a held-out real message (leakage)
    leak = Counter()
    for r in rows:
        if r["origin"] in ("synthetic", "mixed"):
            if r["group"] in eval_groups:
                r["split"] = "dropped_leakage"
                leak[r["source"]] += 1
            else:
                h = int(hashlib.sha256(str(r["group"]).encode()).hexdigest(), 16) % 100
                r["split"] = "train" if h < 85 else "val"
    report["synthetic_dropped_as_near_copy_of_heldout"] = dict(leak)

    # a group must sit in exactly one split (checked, not assumed)
    gs = {}
    for r in rows:
        if r["split"] == "dropped_leakage":
            continue
        gs.setdefault(r["group"], set()).add(r["split"])
    bad = [k for k, v in gs.items() if len(v) > 1]
    assert not bad, f"{len(bad)} groups span several splits"

    kept = [r for r in rows if r["split"] != "dropped_leakage"]

    # ---- 4. write --------------------------------------------------------------------------------
    DATA_PROCESSED.mkdir(parents=True, exist_ok=True)
    SPLITS.mkdir(parents=True, exist_ok=True)
    fields = ["id", "text", "label", "label_raw", "source", "sources", "origin", "lang", "script", "category",
              "topic", "group", "split"]
    with open(DATA_PROCESSED / "messages.jsonl", "w", encoding="utf-8") as f, \
            open(SPLITS / "messages_splits.csv", "w", newline="") as s:
        w = csv.writer(s)
        w.writerow(["id", "text_sha256", "split", "label", "origin"])
        for r in sorted(kept, key=lambda r: (r["split"], r["source"], r["key"])):
            sha = hashlib.sha256(r["text"].encode("utf-8")).hexdigest()
            r["id"] = "m_" + sha[:16]
            r["script"] = script_of(r["text"])
            r.setdefault("category", None)
            f.write(json.dumps({k: r.get(k) for k in fields}, ensure_ascii=False) + "\n")
            w.writerow([r["id"], sha, r["split"], r["label"], r["origin"]])

    df = pd.DataFrame(kept)
    report["final_rows"] = len(kept)
    report["by_split_label"] = df.groupby(["split", "label"]).size().unstack(fill_value=0).to_dict(orient="index")
    report["by_split_origin"] = df.groupby(["split", "origin"]).size().unstack(fill_value=0).to_dict(orient="index")
    report["by_source_label"] = df.groupby(["source", "label"]).size().unstack(fill_value=0).to_dict(orient="index")
    report["train_by_script_label"] = (df[df.split == "train"].groupby(["script", "label"]).size()
                                       .unstack(fill_value=0).to_dict(orient="index"))
    report["user_real_india_rows"] = int((df.source == "user_real_india").sum())
    report["loaded"] = dict(report["loaded"])
    json.dump(report, open(DATA_PROCESSED / "messages_report.json", "w"), indent=2, default=int)
    print(json.dumps({k: report[k] for k in ("final_rows", "by_split_label", "by_split_origin")}, indent=2,
                     default=int))


if __name__ == "__main__":
    main()
