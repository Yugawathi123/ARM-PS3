#!/usr/bin/env bash
# Phase 7 phone benchmark: verdict latency, Llama load / first token / total time, prompt-reading speed, peak RAM.
# Needs: phone on USB debugging, the debug app + test APK built (gradlew :app:assembleDebug :app:assembleDebugAndroidTest),
# Llama pushed (scripts/push_llama.sh). From WSL: ADB=/mnt/c/Users/<you>/AppData/Local/Android/Sdk/platform-tools/adb.exe
#     bash scripts/phone_benchmark.sh [llamaCases] [llamaDeadlineMs]
# Installs with -r (keeps the pushed Llama; gradle's connectedAndroidTest would uninstall the app and delete it).
# Keeps the screen on while on USB: ColorOS freezes apps when the screen turns off (seen in Phase 6b).
set -euo pipefail
cd "$(dirname "$0")/.."
ADB=${ADB:-adb}
N=${1:-5}
DL=${2:-240000}
win() { if [[ $ADB == *.exe ]]; then wslpath -w "$1"; else echo "$1"; fi; }
APK=android/app/build/outputs/apk/debug/app-debug.apk
TAPK=$(ls android/app/build/outputs/apk/androidTest/debug/*.apk)
"$ADB" install -r -t "$(win "$APK")"
"$ADB" install -r -t "$(win "$TAPK")"
"$ADB" shell svc power stayon usb
"$ADB" shell input keyevent KEYCODE_WAKEUP
"$ADB" logcat -c
"$ADB" shell am instrument -w -r -e class yuga.app.BenchmarkTest -e llamaCases "$N" -e llamaDeadlineMs "$DL" \
    in.yuga.threatassistant.test/androidx.test.runner.AndroidJUnitRunner | tr -d '\r' | grep -E "STATUS_CODE|stack=|^OK|FAIL" || true
OUT=ml/eval/results/phone_benchmark.json
"$ADB" pull /sdcard/Android/data/in.yuga.threatassistant/files/benchmark/phone_benchmark.json "$(win "$OUT")"
"$ADB" logcat -d -s YUGA_BENCH:I | tr -d '\r' | tail -20
echo "Wrote $OUT. Render with: .venv/bin/python ml/eval/run_eval.py --reuse"
