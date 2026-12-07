# YUGA: Handoff (read this first in a new session)

Last updated: 2026-12-05, after **Phase 7 (complete)**.

## Where things are
| What | Where |
|---|---|
| Repo (the only working copy) | `C:\Users\yuga\YUGA` = `/mnt/c/Users/yuga/YUGA` in WSL. Branch **`restructure-v2`** (pushed to GitHub, not merged) |
| Python env (training, tests) | `.venv` in the repo → symlink to `~/.venvs/yuga` in WSL (torch CUDA, sklearn) |
| ExecuTorch export env (Phase 3/5) | `~/et-env` in WSL (ExecuTorch 1.4.0, torch 2.13 CPU) |
| ExecuTorch checkout + Llama `.pte` | `~/executorch/llama3_2_1b_8da4w.pte` (1.7 GB), `..._emb.pte` (0.8 GB) |
| Meta Llama weights (HF cache) | `~/.cache/huggingface` (needs your HF licence to re-download; keep) |
| Android project | `C:\Users\yuga\YUGA\android`. Open this folder in Android Studio |
| Brief / architecture | `docs/BUILD_BRIEF.md`, `docs/ARCHITECTURE.md`; original Word doc in `Documents\` |
| Audit, data card, log | `docs/AUDIT.md`, `docs/EVALUATION.md` (generated), `docs/EVALUATION_NOTES.md`, `docs/PROGRESS.md` |
| Phone | OPPO A79 5G (CPH2553), **8 GB RAM**, ColorOS, MediaTek |

Stale copies, safe for you to delete once you're happy:
- `~/ARM-Cybersecurity-Assistant` (WSL)
- `C:\Users\yuga\AndroidStudioProjects\MyApplication`

## Phase status
| Phase | Status | Key result |
|---|---|---|
| 0 Audit | ✅ | **Bug 1** (over-flagging): Python and the app are identical, so there is no train/serve skew. Causes: a spam-trained model, a low threshold (0.28), a policy where one ML signal decides, rules that are too broad ("today", "PIN code"), and a URL model trained only on homepages. **Bug 2** ("risky app" popup): YUGA has no app-scan code; it is the OPPO/ColorOS (or Play Protect) install scanner, fixed in Phase 6 with a real app ID, name and signing |
| 1 Restructure | ✅ | `core/` (Python engine), `ml/`, `shared/`, `android/`, `scripts/`, `archive/`. No behaviour change (verified byte-identical) |
| — Move to C: | ✅ | Windows Gradle can't build from the WSL disk. Android builds and its parity test pass from `C:` |
| 2 Data | ✅ **CHECKPOINT 2** | Messages: scam vs not_scam, 13,657 rows, test = 80 scam / 736 real benign. URLs: time-based test (phishing reported 2026-10-01 → 12-03), 27k real deep benign URLs from sitemaps |
| 3 Train / calibrate / export detectors | ✅ **CHECKPOINT 3** | YAML rules (20 + 15 checks), message char-CNN (test recall 98.8%, FPR 1.09%), URL char-CNN (time-split recall 69%, FPR 0.17%), brand matcher, feed Bloom, `.pte` parity within 1e-5. `scripts/build_detectors.sh` |
| 4 Policy + 300 golden cases | ✅ **CHECKPOINT 4** | Policy v2 (7 rows, `policy.yaml`), engine + evidence v2, golden 299/301 (2 documented XFAIL, 0 benign HIGH_RISK). End-to-end: messages recall 98.8% / FPR 0.54%; URLs recall 67.2% / FPR 0.17% (URL recall target not met). Message model retrained with synthetic Indian benign |
| 5 Llama 3.2 1B (jobs A+B, validator) | ✅ **CHECKPOINT 5** | Guided JSON 100% valid; Llama reasons off (22% wrong); headline grounding check → 25/64 Llama headlines shown, rest template. PC latency 1.9 s (KV cache) / 6.7 s median (Android 1.4.0 two-call flow). Kotlin port + parity 296 prompts / 672 validator fixtures. No phone run yet |
| 6 Android app rewrite (+ Bug 2 fix) | ✅ **CHECKPOINT 6** (built, not yet on a phone) | Kotlin v2 engine = Python on 4208/4208 evidence objects and 5158/5158 URLs (JVM). Compose app: Check / Result / History (SQLCipher + Keystore, masked, 30 days) / Settings. No internet/SMS permissions. App id `in.yuga.threatassistant`, release signing script. Phone tests written (`OnDeviceTest`) |
| 6b On-phone run | ✅ 2026-12-05 (OPPO CPH2553, MT6833) | 4/4 OnDeviceTest pass; engine 4208/4208 verdicts = Python; History encrypted; Llama loads but every explanation times out (prefill ~11 tok/s, ~50 s per call), template shown. ColorOS popup and UI walk-through still to do with you watching |
| 7 Evaluation + benchmarks | ✅ **COMPLETE** (2026-12-07) | `docs/EVALUATION.md` (generated). Decisions applied: Llama after the verdict (120 s, 1/5 validated on the phone), disguised-text fix (74/74), Bug 2 confirmed. Phone crash after Llama load found and fixed. OnDeviceTest 5/5, engine 4818/4818 on the phone |

## CI (GitHub Actions)
`.github/workflows/tests.yml`: job `fast-tests` (rules, URL, policy; no models) and job `golden` (needs the 7 model
files: `ml/models/{message,url}_v2/{model.pt,spec.json,calibration.json}` and `artifacts/android/feed.bloom`,
~2.8 MB). They stay in .gitignore but are committed with `git add -f` (tracked files are not affected by
.gitignore); after retraining, re-add them the same way. Dry-run on a clean CPU-only checkout: all pass. No secrets needed.
User decisions (2026-12-04): commit the model files, repo `Yugawathi123/ARM-PS3` is public, push `restructure-v2`.

## Your to-dos
1. **Add real messages** (most important; the acceptance metrics can't be measured on Indian SMS without them).
   One JSON line per message, masked, in:
   - `ml/data/indian_scam_seed.jsonl`: real scams
   - `ml/data/indian_benign_seed.jsonl`: real everyday messages (OTPs, bank alerts, deliveries, chats)

   Then run `.venv/bin/python ml/data/build_messages.py`. Rows without a `topic` go to `test_india`; rows with a
   `topic` are split by topic (`HOLDOUT_TOPICS` in build_messages.py). 31 RBI broadcasts (en/hi/ta) are already in
   (from `SAMPLE_MESSAGES/`, via `ml/data/import_sample_messages.py`). Still missing and most useful: real
   **OTP / bank-alert / UPI SMS** and real **scam** SMS.
2. Optional, to free space on C:: compact the WSL disk (stops WSL). In PowerShell as Administrator:
   `wsl --shutdown`, then `diskpart` →
   `select vdisk file="C:\Users\yuga\AppData\Local\wsl\{ece583d2-7cb4-46ea-b53b-b79fc81d4086}\ext4.vhdx"` →
   `attach vdisk readonly` → `compact vdisk` → `detach vdisk` → `exit`.
3. **Don't delete WSL Ubuntu.** The Python env, ExecuTorch, the Llama files and Claude Code all live there.

## Resume in a new terminal
```bash
cd /mnt/c/Users/yuga/YUGA
git status && git log --oneline | head -5        # expect a clean tree on restructure-v2
claude
```
First message to Claude:
> Read docs/HANDOFF.md, docs/BUILD_BRIEF.md and docs/PROGRESS.md. All phases of the brief are complete.

## Useful commands
```bash
.venv/bin/python tests/run_golden.py             # current engine golden cases (13)
.venv/bin/python tests/test_preprocessing.py     # data/engine normalisation parity
.venv/bin/python ml/eval/repro/repro_harness.py  # Python vs last Android build, 70 probe messages/URLs
scripts/build_detectors.sh                       # Phase 3: rules tests, feed, train + calibrate + export .pte, parity, eval
.venv/bin/python tests/test_rules.py              # 193 rule checks
SKIP_TRAIN=1 scripts/build_all.sh                # rebuild datasets, export current models, copy into android/, test
scripts/fetch_raw_data.sh                        # re-download raw data (hash-checked); REFRESH_FEEDS=1 for new feed snapshots
# Android build + unit tests from WSL (or just use Android Studio on C:\Users\yuga\YUGA\android):
JAVA_HOME='C:\Program Files\Android\Android Studio\jbr' WSLENV=JAVA_HOME \
  cmd.exe /c 'cd /d C:\Users\yuga\YUGA\android && gradlew.bat :app:testDebugUnitTest :app:assembleDebug'
```

## Phase 6: on your phone (OPPO A79, USB debugging on)
From WSL, with `ADB=/mnt/c/Users/yuga/AppData/Local/Android/Sdk/platform-tools/adb.exe`:
```bash
.venv/bin/python ml/eval/export_engine_v2_assets.py && bash scripts/copy_assets_to_android.sh   # if rules/models changed
cd android && cmd.exe /c "set JAVA_HOME=C:\Program Files\Android\Android Studio\jbr&& gradlew.bat :app:testDebugUnitTest :app:assembleDebug"
$ADB uninstall com.example.myapplication            # the old app (different id, so both could coexist)
$ADB install -r app/build/outputs/apk/debug/app-debug.apk   # then open YUGA once
cd .. && ADB=$ADB bash scripts/push_llama.sh           # 0.8 GB Llama + tokenizer into the app's folder
cd android && cmd.exe /c "set JAVA_HOME=C:\Program Files\Android\Android Studio\jbr&& gradlew.bat :app:connectedDebugAndroidTest"
$ADB logcat -d -s YUGA_TEST                          # .pte diffs, engine verdicts, Llama times
```
Or in Android Studio: open `C:\Users\yuga\YUGA\android`, Run 'app', then right-click `OnDeviceTest` → Run.
Signed release build (for the ColorOS check): `bash scripts/make_release_key.sh` once (you choose the password; back
up `android/yuga-release.jks`), then `gradlew.bat :app:assembleRelease`.

## Phase 5 commands
```bash
.venv/bin/python tests/test_explain_v2.py                      # validator cases (no model)
.venv/bin/python ml/llm/make_bundles.py                        # engine -> what Llama sees (artifacts/llm/bundles.jsonl)
~/et-env/bin/python ml/llm/eval_llama.py --part test [--android-flow|--no-cache]   # needs the .pte
.venv/bin/python ml/llm/eval_llama.py --part test --revalidate # re-check stored outputs after a validator change
.venv/bin/python ml/llm/export_llm_assets.py && bash scripts/copy_assets_to_android.sh   # Kotlin config + fixtures
```

## Decisions already made (don't re-ask)
- Repo on `C:`. `.venv` symlinked to `~/.venvs/yuga`. `core.fileMode=false`. `.gitattributes` pins line endings.
- Raw data is untracked (hashes in `ml/data/raw_manifest.json`). `ml/data/processed/urls.jsonl` (72 MB) is gitignored.
- Generic "spam" is neither scam nor not-scam. Synthetic and mixed data is never used for testing.
- ScamShield's machine-labelled "real" rows are not used. Smishtank (404) and SMISH_DT (no licence) are not used.
- The app package will get a real ID and name in Phase 6, for example `in.yuga.threatassistant`.
- Phase 5 decision: keep the explainer as built (Llama headline when it passes the validator, template otherwise);
  re-judge on a phone in Phase 6. SpinQuant was not chosen.
- Phase 3 decisions (done):
  - capped per-domain weight in URL training, (kind × label) balanced, deep-URL FPR reported separately
  - thresholds by validation benign FPR ≤ 2% (flag) / 0.5% (high); URL thresholds count each site ≤ 5 URLs
  - digit runs capped at 4 in message encoding (long numbers had become a "scam" shortcut)
  - feed host keys only for dated reports < 12 months old, outside the Tranco top 1M
- Phase 4 decisions (done):
  - evidence from working detectors beats a detector failure (rows 2–5 before row 6)
  - ML flag band alone → SUSPICIOUS; ML high = one evidence unit; all ML signals are one independence group
  - input over 4096 UTF-8 bytes → UNSUPPORTED_INPUT; C1 bytes are repaired as Windows-1252 first
  - golden cases that the models still fail are marked `known_issue` (XFAIL), never edited to pass
  - synthetic Indian benign templates (`ml/data/augment_indian_benign.py`) go to train/val only
  - brand look-alike is critical only with corroboration, otherwise medium `url.brand_name_in_domain`
- Phase 3→4 notes: the policy must use the ML bands (flag/high), not raw scores, since URL ECE on the time-split test
  is 0.12 because the base rate differs. `url.brand_other_tld`, `url.suspicious_tld`, `url.shortener` and
  `url.user_content_host` are low severity and must not decide a verdict alone.
