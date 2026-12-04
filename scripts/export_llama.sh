#!/usr/bin/env bash
# Rebuilds the Llama 3.2 1B Instruct ExecuTorch program used by YUGA (Phase 5) in ~/et-env.
#
# Recorded build (the one evaluated in docs/EVALUATION_NOTES.md 6):
#   file    ~/executorch/llama3_2_1b_8da4w_emb.pte  (0.8 GB)
#   sha256  0a8410071301edb315835f6b947639ce89be200f04eadac424fb77b03ac1807e
#   tokenizer artifacts/android/tokenizer.model
#   sha256  82e9d31979e92ab929cd544440f129d9ecd797b69e327f80f17e1c50d5551b55
#   ExecuTorch 1.4.0, torch 2.13 (CPU); 8da4w linear (group 64), 4-bit embeddings (group 32), KV cache with
#   sdpa_with_kv_cache, XNNPACK, max_seq_len = max_context_len = 1024.
#
# The weights are gated by Meta's Llama 3.2 licence: accept it on Hugging Face and log in yourself
# (`huggingface-cli login`). This script never reads or stores a token.
#
# The original Meta checkpoint (consolidated.00.pth) used for the recorded build was deleted after export. Rebuilding
# from the Hugging Face safetensors needs a conversion step first (examples/models/llama/convert_weights.py in the
# ExecuTorch tree); a rebuilt file is NOT guaranteed to be byte-identical, so re-run ml/llm/eval_llama.py after it.
set -euo pipefail
ET=${ET:-$HOME/executorch}                 # ExecuTorch source tree (for examples.models.llama.export_llama)
CKPT=${CKPT:?set CKPT to a folder with consolidated.00.pth and params.json}
OUT=${OUT:-llama3_2_1b_8da4w_emb.pte}
cd "$ET"
python -m examples.models.llama.export_llama \
  --checkpoint "$CKPT/consolidated.00.pth" --params "$CKPT/params.json" \
  -kv --use_sdpa_with_kv_cache -X --xnnpack-extended-ops \
  -qmode 8da4w --group_size 64 -d fp32 \
  --embedding-quantize 4,32 \
  --max_seq_length 1024 --max_context_length 1024 \
  --metadata '{"get_bos_id":128000, "get_eos_ids":[128009, 128001, 128006, 128007]}' \
  --output_name "$OUT"
sha256sum "$OUT"
echo "Compare with the recorded sha256 above; if it differs, re-run: ~/et-env/bin/python ml/llm/eval_llama.py --part test"
