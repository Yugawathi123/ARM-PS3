"""Collect real *deep* benign URLs (with paths) for popular domains from the Common Crawl URL index.

Why: the old URL model learned "has a path = phishing" because every legitimate training URL was a
homepage (docs/AUDIT.md §3.1). Common Crawl lists real pages that its crawler fetched with HTTP 200.

Only the public index is queried (no page is fetched, nothing about the user is sent).
Resumable: re-running skips domains already in the output file.

    .venv/bin/python ml/data/fetch_cc_benign_urls.py --top 1500 --workers 3
Output: ml/data/raw/commoncrawl/<index>_deep_urls.jsonl  (one line per domain)
"""
import argparse
import csv
import json
import random
import sys
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ml.paths import DATA_RAW  # noqa: E402

UA = "yuga-dataset-builder/0.1 (academic research)"
# Official Indian bank / payment / government domains: benign deep URLs users really receive.
EXTRA = ["sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com", "axisbank.com", "kotak.com",
         "pnbindia.in", "bankofbaroda.in", "canarabank.com", "unionbankofindia.co.in", "idfcfirstbank.com",
         "paytm.com", "phonepe.com", "npci.org.in", "irctc.co.in", "indiapost.gov.in", "incometax.gov.in",
         "uidai.gov.in", "parivahan.gov.in", "cybercrime.gov.in", "sancharsaathi.gov.in", "flipkart.com",
         "amazon.in", "myntra.com", "swiggy.com", "zomato.com", "airtel.in", "jio.com", "bsnl.co.in",
         "delhivery.com", "bluedart.com", "makemytrip.com", "nykaa.com", "meesho.com", "bigbasket.com"]


def query(index, host, limit=400, tries=4):
    params = urllib.parse.urlencode({"url": f"{host}/*", "output": "json", "limit": limit,
                                     "fl": "url,status,mime"})
    url = f"https://index.commoncrawl.org/{index}-index?{params}"
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=90) as r:
                return [json.loads(l) for l in r.read().decode("utf-8", "replace").splitlines() if l.strip()]
        except urllib.error.HTTPError as e:
            if e.code == 404:          # no captures for this host
                return []
            time.sleep(5 * (i + 1))
        except Exception:
            time.sleep(5 * (i + 1))
    return None                        # gave up: retried next run


def pick(rows, k, rnd):
    good = []
    for r in rows:
        u = r.get("url", "")
        if r.get("status") != "200" or "html" not in r.get("mime", ""):
            continue
        p = urllib.parse.urlsplit(u)
        if p.path.strip("/") == "" or "robots.txt" in p.path:
            continue
        good.append(u)
    good = list(dict.fromkeys(good))
    rnd.shuffle(good)
    return good[:k]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--index", default="CC-MAIN-2026-43")
    ap.add_argument("--top", type=int, default=1500)
    ap.add_argument("--per-domain", type=int, default=6)
    ap.add_argument("--workers", type=int, default=3)
    a = ap.parse_args()

    out = DATA_RAW / "commoncrawl" / f"{a.index}_deep_urls.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    done = set()
    if out.exists():
        done = {json.loads(l)["domain"] for l in open(out, encoding="utf-8") if l.strip()}

    with open(DATA_RAW / "tranco.csv", newline="") as f:
        tranco = [row[1].strip().lower() for _, row in zip(range(a.top), csv.reader(f))]
    domains = [d for d in dict.fromkeys(EXTRA + tranco) if d not in done]
    print(f"{len(done)} domains already done, {len(domains)} to go", flush=True)

    lock = threading.Lock()
    stats = {"ok": 0, "empty": 0, "fail": 0}

    def work(d):
        rnd = random.Random(d)
        urls, hosts_tried = [], []
        for host in (f"www.{d}", d):
            rows = query(a.index, host)
            hosts_tried.append(host)
            if rows is None:
                with lock:
                    stats["fail"] += 1
                return
            urls += pick(rows, a.per_domain, rnd)
            if len(urls) >= a.per_domain:
                break
        with lock:
            stats["ok" if urls else "empty"] += 1
            with open(out, "a", encoding="utf-8") as f:
                f.write(json.dumps({"domain": d, "index": a.index, "urls": urls[:a.per_domain]}) + "\n")
            n = sum(stats.values())
            if n % 50 == 0:
                print(time.strftime("%H:%M:%S"), stats, flush=True)

    with ThreadPoolExecutor(a.workers) as ex:
        list(ex.map(work, domains))
    print("finished", stats, "->", out, flush=True)


if __name__ == "__main__":
    main()
