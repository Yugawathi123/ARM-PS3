<p align="center"><img src="docs/brand/expose_logo_200.png" width="140" alt="Expose logo: a shield with a hat-wearing scammer and a magnifying glass"></p>

<h1 align="center">Expose</h1>
<p align="center"><b>On-device scam message and fake-link checker for Android</b><br>
Rules + char-CNNs + Llama 3.2 1B on ExecuTorch · no internet permission · project codename YUGA</p>

Expose is an Android app that tells you whether an SMS or a link looks like a scam, and shows **why**. All of it
runs on the phone:

- rules and two small character-level neural networks (char-CNNs) decide the verdict in about 16 ms;
- Llama 3.2 1B, run through [ExecuTorch](https://pytorch.org/executorch/), can then write a plainer headline. A
  validator checks that headline against the evidence before it is shown.

The app has **no internet permission**. Nothing you check leaves the phone.

Built for the Arm AI challenge (problem statement 3). Project codename: YUGA.

## Screenshots

<p align="center">
  <img src="docs/screenshots/home.png" width="200" alt="Home: shield, Check a message or link button, stats and today's tip">
  <img src="docs/screenshots/result.png" width="200" alt="Result: risk gauge pointing to High risk, and why">
  <img src="docs/screenshots/learn.png" width="200" alt="Learn: scam-type cards and the Spot the scam quiz">
  <img src="docs/screenshots/history.png" width="200" alt="History: checks grouped by day with verdict filters">
</p>
<p align="center"><sub>Home · Result (a fake SBI KYC message) · Learn · History. Taken on an OPPO CPH2553. The second
History entry is blurred because it is a real bank SMS.</sub></p>

## What it does

| | |
|---|---|
| **Verdicts** | Safe-looking · Suspicious · High risk · Inconclusive. Each is shown with an icon and a word, never by colour alone. |
| **Why** | The rule that matched is shaded in the message, the words the model reacted to are underlined, and tapping a marked part names the signal. |
| **Links** | A link is split into subdomain, name, ending and path. Swapped look-alike letters (`paypa1`) are circled. Links are never opened. |
| **What to do** | Action cards: don't click, block the sender, use the official site, call 1930, report on cybercrime.gov.in. |
| **Learn** | Cards on common Indian scams (UPI collect, KYC, parcel, digital arrest, fake job) and a swipe quiz, all offline. |
| **History** | Encrypted (SQLCipher), codes and numbers hidden, deleted after 30 days, can be turned off. |
| **How you check** | Paste the text, share it to Expose, or select it and choose "Check with Expose". The app never reads your SMS or notifications. |

## Results (measured: see [docs/EVALUATION.md](docs/EVALUATION.md))

| | |
|---|---|
| Held-out messages | scam recall **98.75%**, benign false-alarm rate **0.54%** |
| Golden suite (301 hand-written cases) | 298 pass, 3 known issues; **0** benign cases marked High risk |
| Disguised scams (look-alike letters, leetspeak) | 74/74 caught |
| Phone and PC agree | **4818/4818** verdicts (OPPO CPH2553, MediaTek MT6833, 2x Cortex-A76 + 6x Cortex-A55) |
| Phone speed | verdict median **16 ms** after warm-up (0.9 s on the first check); Llama load 4.6 s; first token ~31 s |
| Limit (not met) | links: phishing recall 67% on the time-split URL test set, 1 benign link marked High risk |
| Limit (Llama) | Llama explanations take 66–97 s on this phone; 1 of 5 passed the validator in the benchmark (the others fall back to fixed wording) |

## Repository layout

```
core/        Python reference engine: normaliser, rules, URL parser, policy, explanation validator
shared/      Data shared by Python and Android: rules (YAML), brands, allowlists, golden cases, Learn content
ml/          Datasets, training, calibration, export to ExecuTorch (.pte), evaluation and benchmark results
android/     The Kotlin app (Jetpack Compose); threat/v2 = engine port, yuga/app = app and UI
scripts/     One-command setup, build, asset copy, Llama push, phone benchmark
tests/       Python tests (rules, URL normaliser, policy, validator, golden suite)
docs/        Brief, architecture, evaluation report, progress log, handoff notes
archive/     Earlier code kept for reference (not built)
```

## Build and run

You need:
- Python 3.10;
- Android Studio (its JDK and Gradle);
- an Arm64 Android phone with USB debugging;
- on Windows, WSL for the shell scripts.

```bash
scripts/setup_env.sh                      # Python environment
SKIP_TRAIN=1 scripts/build_all.sh         # build data, export the current models, copy assets, run tests
scripts/copy_assets_to_android.sh         # (re)copy model, rule and Learn files into the app
cd android && ./gradlew :app:testDebugUnitTest :app:assembleDebug     # gradlew.bat on Windows
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

**Llama (optional).** The model is not in this repository. Llama 3.2 is under Meta's licence: download it from
Meta / Hugging Face yourself, export it with ExecuTorch, then push it to the phone with `scripts/push_llama.sh`.
Without it, Expose uses its fixed explanations.

**Tests:**
- Python: `python tests/run_golden_v2.py`, `tests/test_rules.py`, `tests/test_policy.py`, `tests/test_explain_v2.py`,
  `tests/test_url_normalize.py`.
- Phone: `adb shell am instrument -w -e class yuga.app.OnDeviceTest in.yuga.threatassistant.test/androidx.test.runner.AndroidJUnitRunner`.
- Speed benchmark: `scripts/phone_benchmark.sh`.

GitHub Actions runs the Python tests and the golden suite on every push.

## Privacy

- No internet, SMS, notification-listener or contacts permission (checked in the merged manifest).
- Checks run only on text you paste, share or select.
- Links are never opened to check them.
- History is encrypted, masked, kept 30 days and can be switched off.

## More

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how the engine, the policy and the Llama validator fit together.
- [docs/EVALUATION.md](docs/EVALUATION.md): every number, with how to reproduce it.
- [docs/PROGRESS.md](docs/PROGRESS.md): what was built in each phase and why.
