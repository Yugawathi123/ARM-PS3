#!/usr/bin/env bash
# Copies the Llama 3.2 1B program (.pte, 0.8 GB) and its tokenizer to the phone, into YUGA's own app folder.
# They are not in the APK (too large). Install and open YUGA once first, then (phone on USB debugging):
#     bash scripts/push_llama.sh [path/to/llama.pte]
# Uses `adb` from PATH, or set ADB=/mnt/c/Users/<you>/AppData/Local/Android/Sdk/platform-tools/adb.exe from WSL.
# The app also looks in /data/local/tmp/llama/ (the ExecuTorch demo location) if your phone refuses the first folder.
set -euo pipefail
cd "$(dirname "$0")/.."
ADB=${ADB:-adb}
PTE=${1:-$HOME/executorch/llama3_2_1b_8da4w_emb.pte}
TOK=artifacts/android/tokenizer.model
DEST=/sdcard/Android/data/in.yuga.threatassistant/files/llama
[[ -f $PTE && -f $TOK ]] || { echo "missing $PTE or $TOK (see scripts/export_llama.sh)"; exit 1; }
win() { if [[ $ADB == *.exe ]]; then wslpath -w "$1"; else echo "$1"; fi; }   # Windows adb needs Windows paths
"$ADB" devices
"$ADB" shell mkdir -p "$DEST"
"$ADB" push "$(win "$PTE")" "$DEST/$(basename "$PTE")"
"$ADB" push "$(win "$TOK")" "$DEST/tokenizer.model"
"$ADB" shell ls -l "$DEST"
echo "Done. Open YUGA > Settings > On-device AI model to see it."
