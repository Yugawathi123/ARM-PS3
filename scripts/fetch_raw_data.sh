#!/usr/bin/env bash
# Downloads the public datasets into ml/data/raw/ (gitignored) and checks them against ml/data/raw_manifest.json.
# Fetches public dataset files only; sends nothing about the user or the project.
set -euo pipefail
cd "$(dirname "$0")/.."
RAW=ml/data/raw; mkdir -p "$RAW/sms_uci" "$RAW/phiusiil"
[[ -f $RAW/sms_spam_collection.zip ]] || curl -fL -o $RAW/sms_spam_collection.zip https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip
[[ -f $RAW/sms_uci/SMSSpamCollection ]] || unzip -o -q $RAW/sms_spam_collection.zip -d $RAW/sms_uci
[[ -f $RAW/phiusiil.zip ]] || curl -fL -o $RAW/phiusiil.zip https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip
[[ -f $RAW/phiusiil/PhiUSIIL_Phishing_URL_Dataset.csv ]] || unzip -o -q $RAW/phiusiil.zip -d $RAW/phiusiil
[[ -f $RAW/tranco.zip ]] || curl -fL -o $RAW/tranco.zip https://tranco-list.eu/top-1m.csv.zip
[[ -f $RAW/tranco.csv ]] || { unzip -o -q $RAW/tranco.zip -d $RAW && mv $RAW/top-1m.csv $RAW/tranco.csv; }
python3 - <<'PY'
import hashlib, json
m = json.load(open("ml/data/raw_manifest.json"))["files"]
for name, info in m.items():
    h = hashlib.sha256(open(f"ml/data/raw/{name}", "rb").read()).hexdigest()
    print(("OK      " if h == info["sha256"] else "CHANGED ") + name)
PY
