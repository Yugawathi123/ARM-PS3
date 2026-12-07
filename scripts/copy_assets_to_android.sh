#!/usr/bin/env bash
# Copies the evaluated model/rule files from artifacts/android/ into the Android app, and writes
# ASSET_MANIFEST.json (sha256 of every shipped file) so the app can show exactly what it runs.
# The Llama .pte (0.8 GB) and its tokenizer are not bundled: push them with scripts/push_llama.sh
# (to /sdcard/Android/data/in.yuga.threatassistant/files/llama/).
set -euo pipefail
cd "$(dirname "$0")/.."
SRC=artifacts/android
APP=android/app/src/main/assets
TESTDIR=android/android-assets            # read by EngineParityTest (app/../android-assets)
SHIP=(engine_v2.json psl_v2.txt allowlist_v2.txt confusables_v2.tsv scripts_v2.tsv feed.bloom
      message_v2.json message_v2.pte url_v2.json url_v2.pte llm_config.json)
GOLD=(url_parse_goldens.json engine_v2_goldens.json llm_fixtures.json)        # test only (JVM parity tests)
PARITY=(artifacts/parity/message_v2_goldens.json artifacts/parity/url_v2_goldens.json)   # Phase 3 Kotlin encoder test
mkdir -p "$APP" "$TESTDIR"
for f in "${SHIP[@]}"; do [[ -f $SRC/$f ]] || { echo "missing $SRC/$f - run scripts/build_all.sh first"; exit 1; }; done
# the app's asset folder is generated: it holds exactly SHIP (+ ASSET_MANIFEST.json), so stale files from an older
# engine (v1: sms_model.bin, url_model.json, ...) are not shipped by accident. Their sources stay in artifacts/.
for f in "$APP"/*; do
  b=$(basename "$f"); keep=0
  for s in "${SHIP[@]}" ASSET_MANIFEST.json learn.json; do [[ $b == "$s" ]] && keep=1; done
  [[ $keep == 1 ]] || { echo "removing stale app asset $b (source kept in $SRC)"; rm -f "$f"; }
done
for f in "${SHIP[@]}"; do cp "$SRC/$f" "$APP/"; cp "$SRC/$f" "$TESTDIR/"; done
cp shared/learn/learn.json "$APP/"          # Learn tab content (UI only; built by ml/ui/make_learn_assets.py)
for f in "${GOLD[@]}"; do [[ -f $SRC/$f ]] && cp "$SRC/$f" "$TESTDIR/"; done
for f in "${PARITY[@]}"; do [[ -f $f ]] && cp "$f" "$TESTDIR/"; done
# on-phone tests (app/src/androidTest: .pte vs Python, engine verdicts, Llama) read their fixtures from the test APK
DEVTEST=android/app/src/androidTest/assets
mkdir -p "$DEVTEST"
for f in "${PARITY[@]}" $SRC/engine_v2_goldens.json $SRC/llm_fixtures.json; do [[ -f $f ]] && cp "$f" "$DEVTEST/"; done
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
