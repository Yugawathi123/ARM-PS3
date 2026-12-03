"""Collect real deep benign URLs from the public sitemaps of popular domains.

Why: the old URL model learned "has a path = phishing", because all its legitimate training URLs were
homepages (docs/AUDIT.md §3.1). Sites publish sitemaps precisely so crawlers can list their real pages.

Only robots.txt and sitemap files are downloaded (no page content). Nothing about the user is sent.
Resumable: domains already in the output file are skipped.

    .venv/bin/python ml/data/fetch_sitemap_benign_urls.py --top 3000 --workers 16
Output: ml/data/raw/sitemaps/deep_urls.jsonl  (one line per domain: {"domain", "sitemap", "urls", "fetched_at"})
"""
import argparse
import csv
import gzip
import json
import random
import re
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ml.paths import DATA_RAW  # noqa: E402
from ml.data.fetch_cc_benign_urls import EXTRA  # noqa: E402

UA = "yuga-dataset-builder/0.1 (academic research; reads robots.txt and sitemaps only)"
MAX_BYTES = 8 * 1024 * 1024
LOC = re.compile(rb"<loc>\s*(.*?)\s*</loc>", re.S | re.I)


def get(url, timeout=15):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept-Encoding": "gzip"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read(MAX_BYTES)
            if r.headers.get("Content-Encoding") == "gzip" or url.endswith(".gz") or data[:2] == b"\x1f\x8b":
                try:
                    data = gzip.decompress(data)
                except Exception:
                    pass
            return data
    except Exception:
        return None


def sitemaps_for(domain):
    for base in (f"https://www.{domain}", f"https://{domain}"):
        robots = get(base + "/robots.txt")
        if robots:
            found = re.findall(rb"(?im)^\s*sitemap:\s*(\S+)", robots)
            if found:
                return [f.decode("utf-8", "replace") for f in found][:5]
    return [f"https://www.{domain}/sitemap.xml", f"https://{domain}/sitemap.xml"]


def same_site(url, domain):
    h = (urlsplit(url).hostname or "").lower()
    return h == domain or h.endswith("." + domain)


def collect(domain, k, rnd):
    queue, seen, pages, used = sitemaps_for(domain), set(), [], None
    while queue and len(seen) < 6 and len(pages) < 200:
        sm = queue.pop(0)
        if sm in seen:
            continue
        seen.add(sm)
        data = get(sm)
        if not data:
            continue
        locs = [m.decode("utf-8", "replace").replace("&amp;", "&") for m in LOC.findall(data)]
        if b"<sitemapindex" in data[:2000].lower():
            rnd.shuffle(locs)
            queue = locs[:3] + queue            # a sitemap of sitemaps: sample a few children
            continue
        good = [u for u in locs if u.startswith("http") and same_site(u, domain) and urlsplit(u).path.strip("/")]
        if good:
            used = used or sm
            pages += good
    pages = list(dict.fromkeys(pages))
    rnd.shuffle(pages)
    return used, pages[:k]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--top", type=int, default=3000)
    ap.add_argument("--per-domain", type=int, default=6)
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--more", action="store_true",
                    help="second pass: only domains that had a sitemap, more URLs each -> deep_urls_more.jsonl")
    a = ap.parse_args()

    out = DATA_RAW / "sitemaps" / ("deep_urls_more.jsonl" if a.more else "deep_urls.jsonl")
    out.parent.mkdir(parents=True, exist_ok=True)
    done = {json.loads(l)["domain"] for l in open(out, encoding="utf-8")} if out.exists() else set()
    with open(DATA_RAW / "tranco.csv", newline="") as f:
        tranco = [row[1].strip().lower() for _, row in zip(range(a.top), csv.reader(f))]
    domains = [d for d in dict.fromkeys(EXTRA + tranco) if d not in done]
    if a.more:
        first = DATA_RAW / "sitemaps" / "deep_urls.jsonl"
        had = {r["domain"] for r in map(json.loads, open(first, encoding="utf-8")) if r["urls"]}
        domains = [d for d in domains if d in had]
    print(f"{len(done)} done, {len(domains)} to go", flush=True)

    lock, stats = threading.Lock(), {"with_urls": 0, "none": 0}

    def work(d):
        used, urls = collect(d, a.per_domain, random.Random(d))
        with lock:
            stats["with_urls" if urls else "none"] += 1
            with open(out, "a", encoding="utf-8") as f:
                f.write(json.dumps({"domain": d, "sitemap": used, "urls": urls,
                                    "fetched_at": time.strftime("%Y-%m-%d")}) + "\n")
            if sum(stats.values()) % 100 == 0:
                print(time.strftime("%H:%M:%S"), stats, flush=True)

    with ThreadPoolExecutor(a.workers) as ex:
        list(ex.map(work, domains))
    print("finished", stats, flush=True)


if __name__ == "__main__":
    main()
