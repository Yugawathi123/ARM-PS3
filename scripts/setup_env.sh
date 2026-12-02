#!/usr/bin/env bash
# One command to set up the Python environment for training, evaluation and the reference engine.
#   scripts/setup_env.sh            -> .venv with requirements.txt (CUDA 12.8 torch)
#   CPU_ONLY=1 scripts/setup_env.sh -> same, CPU torch
# The ExecuTorch export env (~/et-env) is separate; see requirements-export.txt.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
if [[ "${CPU_ONLY:-0}" == "1" ]]; then IDX=https://download.pytorch.org/whl/cpu; else IDX=https://download.pytorch.org/whl/cu128; fi
.venv/bin/pip install --extra-index-url "$IDX" -r requirements.txt
.venv/bin/python -c "import sklearn, pandas, tldextract, yaml; print('environment ok')"
