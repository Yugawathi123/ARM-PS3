#!/usr/bin/env bash
# Downloads the public datasets into ml/data/raw/ (gitignored) and checks the fixed ones against
# ml/data/raw_manifest.json. Feeds (PhishTank, OpenPhish) and sitemaps change over time: each run adds a new
# dated snapshot instead of overwriting, and the snapshot dates are part of the data version.
# Only public files are fetched; nothing about the user or the project is sent.
set -euo pipefail
cd "$(dirname "$0")/.."
RAW=ml/data/raw; mkdir -p "$RAW"/{unicode,sms_uci,phiusiil,mishra_soni,hf_scamshield,hf_scam_ham_india_14,hf_carnageiron,phishtank,openphish}
get() { [[ -f "$1" ]] || curl -fL --retry 3 -A "yuga-dataset-builder/0.1" -o "$1" "$2"; }
HF=https://huggingface.co/datasets

# --- messages ---
get $RAW/sms_spam_collection.zip https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip
[[ -f $RAW/sms_uci/SMSSpamCollection ]] || unzip -o -q $RAW/sms_spam_collection.zip -d $RAW/sms_uci
get $RAW/mishra_soni/Dataset_5971.zip https://data.mendeley.com/public-files/datasets/f45bkkt8pr/files/edb361de-918d-469f-9106-e84823830665/file_downloaded
[[ -f $RAW/mishra_soni/Dataset_5971.csv ]] || unzip -o -q $RAW/mishra_soni/Dataset_5971.zip -d $RAW/mishra_soni
for s in train val test; do get $RAW/hf_scamshield/$s.jsonl $HF/sidzzz07/scamshield-dataset/resolve/main/$s.jsonl; done
get $RAW/hf_scam_ham_india_14/scam_ham_india_14_languages.csv $HF/anmolshrivastav/scam_ham_india_14_languages/resolve/main/scam_ham_india_14_languages.csv
get $RAW/hf_carnageiron/scam_hum_india.csv $HF/carnageiron/scam-ham-india/resolve/main/scam_hum_india.csv

# --- Unicode confusables (UTS #39) for the URL skeleton; shared/unicode/confusables_skeleton.tsv is derived from it ---
get $RAW/unicode/confusables.txt https://www.unicode.org/Public/security/latest/confusables.txt

# --- URLs ---
get $RAW/phiusiil.zip https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip
[[ -f $RAW/phiusiil/PhiUSIIL_Phishing_URL_Dataset.csv ]] || unzip -o -q $RAW/phiusiil.zip -d $RAW/phiusiil
get $RAW/tranco.zip https://tranco-list.eu/top-1m.csv.zip
[[ -f $RAW/tranco.csv ]] || { unzip -o -q $RAW/tranco.zip -d $RAW && mv $RAW/top-1m.csv $RAW/tranco.csv; }
if [[ "${REFRESH_FEEDS:-0}" == "1" ]]; then     # new dated snapshots (changes the time-based test set)
  get $RAW/phishtank/verified_online_$(date +%Y%m%d).csv.bz2 http://data.phishtank.com/data/online-valid.csv.bz2
  get $RAW/openphish/feed_$(date +%Y%m%dT%H%M).txt https://openphish.com/feed.txt
  .venv/bin/python ml/data/fetch_sitemap_benign_urls.py --top 3000 --workers 16
fi

python3 - <<'PY'
import hashlib, json
m = json.load(open("ml/data/raw_manifest.json"))["files"]
for name, info in m.items():
    try:
        h = hashlib.sha256(open(f"ml/data/raw/{name}", "rb").read()).hexdigest()
        print(("OK      " if h == info["sha256"] else "CHANGED ") + name)
    except FileNotFoundError:
        print("MISSING " + name)
PY
