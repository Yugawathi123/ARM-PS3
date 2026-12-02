#!/usr/bin/env bash
# One command: data prep -> train -> export -> golden files -> copy into the app -> Python tests.
#   scripts/build_all.sh            full rebuild
#   SKIP_TRAIN=1 scripts/build_all.sh   only export + copy + test (uses existing ml/models/)
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv/bin/python
[[ -f ml/data/raw/sms_uci/SMSSpamCollection && -f ml/data/raw/tranco.csv ]] || { echo "raw data missing: run scripts/fetch_raw_data.sh"; exit 1; }
if [[ "${SKIP_TRAIN:-0}" != "1" ]]; then
  $PY ml/message_model/prepare_uci.py
  $PY ml/message_model/build_dataset.py
  $PY ml/message_model/train.py
  $PY ml/url_model/prepare_dataset.py
  # prepare_dataset.py writes PhiUSIIL-only splits to processed/url; keep a copy as url_backup before adding Tranco
  mkdir -p ml/data/processed/url_backup && cp ml/data/processed/url/url_*.csv ml/data/processed/url_backup/
  $PY ml/url_model/add_tranco.py
  $PY ml/url_model/train.py
fi
$PY ml/message_model/export_android_bin.py
$PY ml/url_model/export_android_json.py
$PY ml/eval/export_engine_goldens.py
scripts/copy_assets_to_android.sh
$PY tests/run_golden.py
$PY tests/test_explain.py
