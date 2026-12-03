#!/usr/bin/env bash
# Copies the evaluated model/rule files from artifacts/android/ into the Android app, and writes
# ASSET_MANIFEST.json (sha256 of every shipped file) so the app can show exactly what it runs.
# The Llama .pte (0.8-1.7 GB) is not bundled: push it with  adb push <file> /sdcard/Android/data/<app id>/files/llama/
set -euo pipefail
cd "$(dirname "$0")/.."
SRC=artifacts/android
APP=android/app/src/main/assets
TESTDIR=android/android-assets            # read by EngineParityTest (app/../android-assets)
SHIP=(sms_model.bin url_model.json whitelist_domains.txt public_suffixes.txt llm_config.json)
GOLD=(engine_goldens.json sms_goldens.json url_goldens.json message_v2.json url_v2.json llm_fixtures.json)
PARITY=(artifacts/parity/message_v2_goldens.json artifacts/parity/url_v2_goldens.json)   # Phase 3 Kotlin encoder test
mkdir -p "$APP" "$TESTDIR"
for f in "${SHIP[@]}"; do [[ -f $SRC/$f ]] || { echo "missing $SRC/$f - run scripts/build_all.sh first"; exit 1; }; done
for f in "${SHIP[@]}"; do cp "$SRC/$f" "$APP/"; cp "$SRC/$f" "$TESTDIR/"; done
for f in "${GOLD[@]}"; do [[ -f $SRC/$f ]] && cp "$SRC/$f" "$TESTDIR/"; done
for f in "${PARITY[@]}"; do [[ -f $f ]] && cp "$f" "$TESTDIR/"; done
python3 - "$APP" "$TESTDIR" "${SHIP[@]}" <<'PY'
import hashlib, json, subprocess, sys, time
app, testdir, files = sys.argv[1], sys.argv[2], sys.argv[3:]
commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
dirty = bool(subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True).stdout.strip())
man = {"git_commit": commit + ("-dirty" if dirty else ""), "copied_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
       "files": {f: hashlib.sha256(open(f"{app}/{f}", "rb").read()).hexdigest() for f in files}}
for d in (app, testdir):
    json.dump(man, open(f"{d}/ASSET_MANIFEST.json", "w"), indent=2)
print(json.dumps(man, indent=2))
PY
