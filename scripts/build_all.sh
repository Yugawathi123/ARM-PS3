#!/usr/bin/env bash
# One command: data prep -> train -> export -> golden files -> copy into the app -> Python tests.
#   scripts/build_all.sh            full rebuild
#   SKIP_TRAIN=1 scripts/build_all.sh   only export + copy + test (uses existing ml/models/)
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv/bin/python
[[ -f ml/data/raw/sms_uci/SMSSpamCollection && -f ml/data/raw/tranco.csv ]] || { echo "raw data missing: run scripts/fetch_raw_data.sh"; exit 1; }
$PY tests/test_preprocessing.py
$PY ml/data/build_messages.py          # Phase 2 dataset (scam vs not-scam), used by Phase 3 training
$PY ml/data/build_urls.py              # Phase 2 URL dataset with time-based test
if [[ "${V1:-0}" == "1" && "${SKIP_TRAIN:-0}" != "1" ]]; then
  # v1 models (old UCI/PhiUSIIL pipeline, archived app in archive/android/v1_app): only with V1=1
  $PY ml/message_model/prepare_uci.py
  $PY ml/message_model/build_dataset.py
  $PY ml/message_model/train.py
  $PY ml/url_model/prepare_dataset.py
  # prepare_dataset.py writes PhiUSIIL-only splits to processed/url; keep a copy as url_backup before adding Tranco
  mkdir -p ml/data/processed/url_backup && cp ml/data/processed/url/url_*.csv ml/data/processed/url_backup/
  $PY ml/url_model/add_tranco.py
  $PY ml/url_model/train.py
fi
scripts/build_detectors.sh             # v2 detectors (.pte, rules, feed), policy, golden suite, evaluation
$PY ml/eval/export_engine_v2_assets.py # engine config + Kotlin parity fixtures (Phase 6)
[[ -f artifacts/llm/bundles.jsonl ]] && $PY ml/llm/export_llm_assets.py   # Llama prompt/validator config + fixtures
scripts/copy_assets_to_android.sh
echo "Android: cd android && gradlew.bat :app:testDebugUnitTest :app:assembleDebug (see docs/HANDOFF.md)"
