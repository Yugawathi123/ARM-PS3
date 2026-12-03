#!/usr/bin/env bash
# Phase 3: rules, URL lists, feed filter, message + URL char-CNNs -> calibrate -> .pte -> parity -> evaluation.
#   scripts/build_detectors.sh              full (trains both models, ~3 min on the RTX 3050)
#   SKIP_TRAIN=1 scripts/build_detectors.sh re-export, parity and evaluation from the existing ml/models/*_v2
# Needs: .venv (training) and ~/et-env (ExecuTorch export). Outputs: artifacts/android/{message_v2,url_v2}.{pte,json},
# artifacts/android/feed.bloom, ml/eval/results/*.json
set -euo pipefail
cd "$(dirname "$0")/.."
PY=.venv/bin/python
ET=${ET_PY:-$HOME/et-env/bin/python}
$PY ml/url_model/build_confusables.py
$PY ml/url_model/build_allowlist.py
$PY tests/test_url_normalize.py
$PY tests/test_rules.py
$PY ml/url_model/build_feed_bloom.py --cutoff 2026-10-01 --out ml/models/url_v2/feed_eval.bloom >/dev/null
$PY ml/url_model/build_feed_bloom.py --out artifacts/android/feed.bloom >/dev/null
if [[ "${SKIP_TRAIN:-0}" != "1" ]]; then
  $PY ml/message_model/train_cnn.py
  $PY ml/url_model/train_cnn.py
fi
$PY ml/message_model/calibrate.py
$PY ml/url_model/calibrate.py
$ET ml/common/export_pte.py --model message_v2 url_v2 2>&1 | grep -E '^(message|url)_v2:'
$PY ml/eval/parity_test.py
$PY ml/eval/eval_detectors.py >/dev/null
echo "Phase 3 detectors built. Results: ml/eval/results/"
