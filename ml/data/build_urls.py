"""Build the URL dataset: phishing vs benign, deduplicated, split by domain, with a time-based test set.

Run (after fetch_cc_benign_urls.py):  .venv/bin/python ml/data/build_urls.py
Writes:
  ml/data/processed/urls.jsonl         url, label, source, origin, kind (homepage/deep), group, time, split
  ml/data/splits/urls_splits.csv.gz    id (sha256 prefix), split, label, source
  ml/data/processed/urls_report.json

Split policy
  test_time  phishing first reported on/after CUTOFF (PhishTank submissions + OpenPhish snapshots), plus the
             benign URLs of a held-out 15% of domain groups. Every other row of a test group is dropped, so
             no domain (registrable domain incl. private suffixes such as x.netlify.app) is in train and test.
  train/val  everything older, 85/15 by domain group.
"""
import bz2
import csv
import gzip
import io
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd
import tldextract

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.paths import DATA_RAW, DATA_PROCESSED, DATA   # noqa: E402

CUTOFF = pd.Timestamp("2026-10-01", tz="UTC")
TRANCO_TOP = 20000
SPLITS = DATA / "splits"
_ext = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)


def canon(url):
    """Comparable form for exact dedup: no scheme, no www., no trailing slash, lower-case host."""
    u = url.strip()
    p = urlsplit(u if "://" in u else "http://" + u)
    host = (p.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    path = p.path.rstrip("/")
    return host + path + ("?" + p.query if p.query else "")


def group_of(url):
    host = (urlsplit(url if "://" in url else "http://" + url).hostname or "").lower()
    e = _ext(host)
    return e.top_domain_under_public_suffix or host


def kind(url):
    p = urlsplit(url if "://" in url else "http://" + url)
    return "deep" if (p.path.strip("/") or p.query) else "homepage"


def load():
    rows = []
    ph = pd.read_csv(DATA_RAW / "phiusiil" / "PhiUSIIL_Phishing_URL_Dataset.csv", usecols=["URL", "label"])
    for u, l in ph.values:          # PhiUSIIL: 1 = legitimate, 0 = phishing
        rows.append({"url": u, "label": "benign" if l == 1 else "phishing", "source": "phiusiil",
                     "origin": "real", "time": None})
    for f in sorted((DATA_RAW / "phishtank").glob("verified_online_*.csv.bz2")):
        pt = pd.read_csv(bz2.open(f, "rt", encoding="utf-8", errors="replace"))
        for u, t in pt[["url", "submission_time"]].values:
            rows.append({"url": u, "label": "phishing", "source": "phishtank", "origin": "real",
                         "time": pd.Timestamp(t).tz_convert("UTC") if pd.notna(t) else None})
    for f in sorted((DATA_RAW / "openphish").glob("feed_*.txt")):
        t = pd.Timestamp(re.search(r"feed_(\d{8}T\d{4})", f.name).group(1), tz="UTC")
        for u in f.read_text(encoding="utf-8").split():
            rows.append({"url": u, "label": "phishing", "source": "openphish", "origin": "real", "time": t})
    with open(DATA_RAW / "tranco.csv", newline="") as fh:
        for i, row in zip(range(TRANCO_TOP), csv.reader(fh)):
            rows.append({"url": f"https://{row[1].strip().lower()}/", "label": "benign", "source": "tranco_home",
                         "origin": "constructed", "time": None})
    for src, pattern in (("commoncrawl", "commoncrawl/*_deep_urls.jsonl"), ("sitemap", "sitemaps/deep_urls*.jsonl")):
        for f in sorted(DATA_RAW.glob(pattern)):
            for line in open(f, encoding="utf-8"):
                r = json.loads(line)
                for u in r["urls"]:
                    rows.append({"url": u, "label": "benign", "source": src, "origin": "real", "time": None})
    return rows


def main():
    rows = load()
    report = {"loaded": dict(Counter(r["source"] for r in rows))}
    print("loaded", report["loaded"])

    # ---- exact dedup; same URL with both labels -> dropped (feeds sometimes list legit pages) ----
    by = {}
    conflicts = Counter()
    for r in rows:
        c = canon(r["url"])
        if not c or len(c) < 4:
            continue
        if c not in by:
            r["canon"], r["sources"] = c, [r["source"]]
            by[c] = r
            continue
        k = by[c]
        k["sources"].append(r["source"])
        if k["label"] != r["label"]:
            k["label"] = "conflict"
            conflicts[tuple(sorted({k["source"], r["source"]}))] += 1
        if r["time"] is not None and (k["time"] is None or r["time"] < k["time"]):
            k["time"] = r["time"]           # first time anyone reported it
    kept = [r for r in by.values() if r["label"] != "conflict"]
    report["exact_duplicates_removed"] = len(rows) - len(by)
    report["label_conflicts_dropped"] = {" vs ".join(k): v for k, v in conflicts.items()}

    for r in kept:
        r["group"] = group_of(r["url"])
        r["kind"] = kind(r["url"])

    # ---- split ---------------------------------------------------------------------------------------
    def h(g):
        return int(hashlib.sha256(g.encode()).hexdigest(), 16) % 100

    test_groups = {r["group"] for r in kept if r["label"] == "phishing" and r["time"] is not None
                   and r["time"] >= CUTOFF}
    benign_groups = {r["group"] for r in kept if r["label"] == "benign"}
    test_groups |= {g for g in benign_groups if h(g) < 15}
    dropped = Counter()
    for r in kept:
        if r["group"] in test_groups:
            new_phish = r["label"] == "phishing" and r["time"] is not None and r["time"] >= CUTOFF
            if r["label"] == "benign" or new_phish:
                r["split"] = "test_time"
            else:
                r["split"] = "dropped_leakage"       # older phishing on a test domain
                dropped[r["source"]] += 1
        else:
            r["split"] = "train" if h(r["group"] + "#tv") < 85 else "val"
    report["older_rows_dropped_on_test_domains"] = dict(dropped)
    out = [r for r in kept if r["split"] != "dropped_leakage"]

    gs = {}
    for r in out:
        gs.setdefault(r["group"], set()).add(r["split"])
    assert all(len(v) == 1 for v in gs.values()), "a domain group spans several splits"

    DATA_PROCESSED.mkdir(parents=True, exist_ok=True)
    SPLITS.mkdir(parents=True, exist_ok=True)
    with open(DATA_PROCESSED / "urls.jsonl", "w", encoding="utf-8") as f, \
            io.TextIOWrapper(gzip.GzipFile(SPLITS / "urls_splits.csv.gz", "wb", mtime=0),
                             encoding="utf-8", newline="") as s:  # mtime=0: byte-reproducible
        # committed split definition: id = "u_" + first 16 hex of sha256(url), enough to re-identify each row
        w = csv.writer(s)
        w.writerow(["id", "split", "label", "source"])
        for r in sorted(out, key=lambda r: (r["split"], r["canon"])):
            sha = hashlib.sha256(r["url"].encode("utf-8")).hexdigest()
            rid = "u_" + sha[:16]
            f.write(json.dumps({"id": rid, "url": r["url"], "label": r["label"], "source": r["source"],
                                "sources": sorted(set(r["sources"])), "origin": r["origin"], "kind": r["kind"],
                                "group": r["group"], "time": r["time"].isoformat() if r["time"] is not None else None,
                                "split": r["split"]}, ensure_ascii=False) + "\n")
            w.writerow([rid, r["split"], r["label"], r["source"]])

    df = pd.DataFrame(out)
    report["final_rows"] = len(out)
    report["by_split_label"] = df.groupby(["split", "label"]).size().unstack(fill_value=0).to_dict(orient="index")
    report["by_split_label_kind"] = {f"{a}|{b}|{c}": int(n) for (a, b, c), n in
                                     df.groupby(["split", "label", "kind"]).size().items()}
    report["by_split_source"] = {f"{a}|{b}": int(n) for (a, b), n in df.groupby(["split", "source"]).size().items()}
    ph = df[(df.label == "phishing") & df.time.notna()]
    report["phishing_time_range"] = {s: [str(x.time.min()), str(x.time.max())] for s, x in ph.groupby("split")}
    report["cutoff"] = str(CUTOFF)
    json.dump(report, open(DATA_PROCESSED / "urls_report.json", "w"), indent=2, default=str)
    print(json.dumps({k: report[k] for k in ("exact_duplicates_removed", "label_conflicts_dropped",
                                              "older_rows_dropped_on_test_domains", "by_split_label",
                                              "by_split_label_kind")}, indent=2, default=str))


if __name__ == "__main__":
    main()
