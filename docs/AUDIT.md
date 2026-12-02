# YUGA — Phase 0 Audit (SMS + URL scope)

Date: 2026-12-03 · Scope: message text and links only · Status: **CHECKPOINT 0, waiting for approval**

Everything below was measured with the reproduction harness in `repro/` unless marked *(read from code)*.
Re-run it with:

```bash
.venv/bin/python repro/repro_harness.py      # writes repro/out/results.jsonl and repro/out/summary.txt
```

> **About the 70 test inputs.** `repro/cases.jsonl` holds 30 everyday benign messages, 20 scam messages and
> 20 URLs. **Claude wrote them by hand as test probes. They are not real data.** They show *that* a bug exists
> and *why*. They are not an accuracy number for the report. Real metrics come in Phase 2/3, from held-out data.

---

## 1. Summary in plain words

| | Finding |
|---|---|
| **Bug 1: over-flagging** | **Reproduced: 10 of 30 everyday messages are flagged.** One of them ("Get 20% cashback… Reply STOP to opt out") is HIGH_RISK. The phone is **not** at fault: the app's code gives exactly the same probabilities and verdicts as Python on all 70 inputs. The cause is upstream, in three layers that add up: (1) the SMS model learned *spam* style from the 2011 UCI corpus, so common words like "your", "to" and "for" push the score up; (2) the threshold was chosen by F1 on that same corpus and is low (0.28); (3) the policy turns **one** ML signal on its own into SUSPICIOUS, and into HIGH_RISK at ≥ 0.80. The URL model has a matching problem: in its training data, legitimate URLs never have a path. |
| **Bug 2: "Risky app found" popup** | **Not caused by YUGA's code.** The Android project has no app-scan component, no worker, no notification code and no permissions in its manifest. The popup almost certainly comes from the phone itself, either Google Play Protect or the phone maker's security app. These scan any newly sideloaded APK. Ours is debug-signed, named "My Application" / `com.example.myapplication`, installed by adb (no installer) and carries native libraries. **I need you to confirm this from the phone** (see §3.2). |
| Train/serve skew | **None found.** Python and the APK's compiled engine agree on all 70 inputs: same verdict, score and signals, and SMS probabilities within 1e-6. The assets in the app are byte-identical to `android-assets/` in the repo. |
| Biggest gaps vs. Architecture v2 | No ExecuTorch `.pte` for the detectors (they are sklearn models exported as a custom binary or JSON). Rules carry no severity. The policy does not follow the §4.3 precedence. The whitelist **bypasses** URL rules. A detector failure is silently ignored instead of giving INCONCLUSIVE. Llama writes free text, not the JSON with signal_ids that §4.4 asks for. There are only 13 golden cases, none of them an ordinary bank, OTP or delivery SMS. |

---

## 2. What exists today

### 2.1 Repository `~/ARM-Cybersecurity-Assistant` (1 commit, `f661a59`, plus uncommitted work)

| Path | What it is | Notes |
|---|---|---|
| `engine/` | Python reference engine: `normalizer`, `rules`, `whitelist`, `detectors`, `policy`, `analyze`, `explain`, `llm_standin` (HF transformers Llama for desktop), `demo` | `analyze.py` has an **uncommitted** change (bad-char check, malformed-URL `try/except`, reformatting) |
| `training/sms/` | `prepare_uci.py` → `build_dataset.py` → `train_model.py` | TF-IDF (word 1–2 + char 3–5) → LogisticRegression, wrapped in `CalibratedClassifierCV(sigmoid, cv=3)` |
| `training/url/` | `prepare_dataset.py` (PhiUSIIL, split grouped by domain) → `add_tranco.py` → `train_model.py`; plus `diagnose.py`, `eval_original.py`, `test_detectors.py` | HistGradientBoosting on 35 lexical features + isotonic calibration |
| `export/` | `export_sms_model.py` → `sms_model.bin`; `export_url_model.py` → `url_model.json`, `public_suffixes.txt`; `export_engine_goldens.py` (untracked) → `engine_goldens.json`, `whitelist_domains.txt` | Each export checks itself against sklearn (max diff < 1e-9). Good practice: keep it |
| `android-assets/` | Exported files for the app (partly untracked) + `tokenizer.model` (Llama) | Byte-identical to the app's `src/main/assets` (verified with SHA-256) |
| `models/sms`, `models/url` | joblib models + thresholds (gitignored) | `sms_threshold = 0.28`, `url_threshold = 0.37` |
| `data/raw/` | UCI SMS, PhiUSIIL (zip + csv), Tranco (zip + csv), `india_sms_examples.csv` (20 rows, all `synthetic`) | **Raw data is committed to git** (~47 MB). The brief wants `raw/` gitignored |
| `data/processed/` | SMS splits; URL splits (`url/` = PhiUSIIL + Tranco, `url_backup/` = PhiUSIIL only) | |
| `golden-tests/cases.json` | 13 cases | Passes 13/13, but it contains no everyday transactional SMS, which is why Bug 1 was never caught |
| `tests/` | `run_golden.py` (works), `test_explain.py` (works, 5/5), `test_detectors.py` (**broken**: `ModuleNotFoundError`; it is an interactive menu copied from training, not a test) | |
| `evidence-schema/evidence.json` | Schema v1 example | Has the v0.1 problems listed in arch §1 #13 (plain SHA-256 digest, `aggregate_risk_score`) |
| `test_gpu.py`, `app/`, `docs/`, `models/network/` | GPU check script; empty folders | `network` is out of scope |
| `.idea/`, `YUGA_CLAUDE_CODE_PROMPT.md:Zone.Identifier` | IDE folder, Windows download marker | Should be gitignored or deleted (I will ask) |

Other environments on this machine *(read from disk)*:
- `.venv` (7.2 GB): torch 2.7.1+cu128, sklearn 1.7.2, transformers 5.20.2. Used for training.
- `~/et-env`: ExecuTorch 1.4.0, torch 2.13 CPU, torchao 0.18. Used for `.pte` export.
- `~/executorch`: an ExecuTorch checkout with **`llama3_2_1b_8da4w.pte` (1.71 GB)** and **`llama3_2_1b_8da4w_emb.pte` (0.82 GB)** already exported.

### 2.2 Android project `/mnt/c/Users/yuga/AndroidStudioProjects/MyApplication` (not under git)

| Part | State |
|---|---|
| Package / name | `com.example.myapplication`, label "My Application", debug-signed |
| Manifest | Launcher + `ACTION_SEND` + `ACTION_PROCESS_TEXT` text intents. **No `<uses-permission>` at all**: no INTERNET, no SMS, no notification listener. The merged manifest only adds androidx's internal `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` and the ProfileInstaller receiver |
| `threat/*.kt` (19 files) | Line-by-line Kotlin port of the Python engine: normalizer, Python-compatible regex, rules, PSL, URL features + tree model, TF-IDF/LR SMS model, whitelist, policy, template explainer + validator, Llama via `org.pytorch.executorch.extension.llm.LlmModule` |
| `MainActivity.kt` | One Compose screen. Loads the engine, then **eagerly loads Llama at start-up** (never released). Llama `.pte` + tokenizer are read from `getExternalFilesDir/llama/` (pushed by adb, not bundled) |
| `app/build.gradle.kts` | Declares `executorch-android` **twice (0.4.0 and 1.4.0)**, `org.json` twice and coroutines twice; `app/libs/executorch.aar` is present but not referenced; `targetSdk 37`, `arm64-v8a` only |
| Tests | `EngineParityTest.kt` compares Kotlin with `engine_goldens.json`. The default `ExampleUnitTest` files are still there |
| Last build | `app-debug.apk` 2026-11-30 21:56 (24 MB, contains `libexecutorch.so`). The compiled classes are newer than every `.kt` source, so the harness tests exactly what the last build contains |

I only read this folder. Nothing in it was changed.

---

## 3. Root causes with evidence

### 3.1 Bug 1: ordinary messages shown as risky

**Reproduction** (Python verdict = app verdict for every row):

| Input (benign) | SMS prob | Verdict | Top n-grams pushing the score up |
|---|---|---|---|
| Your order has been delivered. | 0.599 | SUSPICIOUS | `your` +0.43, `order` +0.29, `been` +0.14, `your order` +0.14 |
| Your OTP for login is 384920 … Do not share it with anyone. -HDFC Bank | 0.310 | SUSPICIOUS | `for` +0.30, `your` +0.27, `with` +0.17, `bank` +0.15 |
| Rs 1,250.00 debited from A/c XX4521 … via UPI to SWIGGY | 0.356 | SUSPICIOUS | `from` +0.25, `to` +0.19, `00` +0.11 |
| Rs 25,000.00 credited to your A/c … Salary for Nov. | 0.688 | SUSPICIOUS | `your` +0.29, `to` +0.21, `for` +0.19 |
| Your Swiggy order is out for delivery. Track it in the app. | 0.293 | SUSPICIOUS | `your`, `order`, `for`, `delivery` |
| Your parcel will be delivered tomorrow between 10am and 2pm. | 0.347 | SUSPICIOUS | `your` +0.36, `will be` +0.25 |
| Your Flipkart refund of Rs 499 has been processed … | 0.567 | SUSPICIOUS | `your` +0.52, `to` +0.23 |
| Your Jio plan expires on 10 Dec. Recharge to continue … | 0.790 | SUSPICIOUS | `your` +0.42, `to` +0.31, `services`, `expires` |
| Win big this Diwali! Visit our store for exciting offers. | 0.532 | SUSPICIOUS | `win` +0.39, `for`, `our` |
| Get 20% cashback on recharges above Rs 299 … Reply STOP to opt out. | **0.980** | **HIGH_RISK** | `reply` +0.34, `stop` +0.30, `stop to` +0.20 |

Totals on the 70 probes (Python = app): benign messages flagged **10/30**, scam messages flagged 18/20,
benign URLs flagged **2/10**, phishing URLs flagged 10/10. All 10 benign messages were flagged by the
`sms_model_flagged` signal **alone**: no rule fired on any of them.

Each candidate cause from the brief, checked:

| # | Hypothesis | Verdict | Evidence |
|---|---|---|---|
| a | Labels 0/1 swapped, or softmax/sigmoid applied twice | **Ruled out** | `ham→0, spam→1` in `prepare_uci.py`. Chat like "Hi, are we meeting at 5?" scores 0.002 and scams score 0.9+. The Kotlin `1/(1+exp(a·dec+b))` matches sklearn's `_SigmoidCalibration` (`expit(-(a·dec+b))`). PhiUSIIL's inverted label (0 = phishing) is handled correctly by `y = (label == 0)` |
| b | Train/serve skew (lower-casing, tokenizer, whitespace, Unicode) | **Ruled out** | Harness: 0 mismatches between Python and the APK's compiled classes on 70 inputs. The export scripts also assert < 1e-9 against sklearn on ~430 SMS and ~1,500 URL samples |
| c | Stale model on the phone | **Ruled out for the last build** | `sms_model.bin`, `url_model.json`, `whitelist_domains.txt`, `public_suffixes.txt`: SHA-256 equal in repo and app assets, and the app reproduces the joblib model's probabilities. (I can't see what is *installed* on the phone without adb; no device was connected.) |
| d | **Model trained on spam, not scam** | **Confirmed: main cause** | In UCI, `your` appears in 31.5% of spam but only 7.4% of ham. `reply` 13.2% vs 0.8%, `stop` 14.2% vs 0.7%, `deliver*` 3.7% vs 0.1%. `debited/credited`, `OTP`, `UPI`, `KYC` and `Aadhaar` appear in less than 0.1% of ham. UCI ham is mostly casual chat from 2011 Singapore/UK, so the model learned **"formal or transactional wording = spam"**. Indian bank, OTP and delivery SMS are formal and transactional, so they score high. The Indian data is 20 synthetic rows (14 train, 3 val, 3 test), far too few to counter this |
| e | **Threshold too low or uncalibrated** | **Confirmed: amplifier** | `0.28` was chosen by best F1 on the UCI validation set. F1 weighs recall and precision on *spam*, not the false-alarm rate on *real benign SMS*. On UCI test it gives FPR 1.18% (8/679) and recall 97.96%, which looks fine. But the probes show that UCI ham is not representative: the same model flags 10/30 everyday Indian messages. **The low UCI FPR does not carry over to Indian SMS.** ECE was never measured. |
| f | Rule keywords too broad | **Confirmed, secondary** (not the cause of the 10 cases above, but causes others) | `URGENT` matches the single word `today`, and `SUSPEND` matches `closed` / `expire`. So "The shop is closed today, come tomorrow." → SUSPICIOUS and "Your subscription will expire today. Renew in the app." → HIGH_RISK. `CRED_REQUEST` treats "**PIN code**" (the Indian postal code) as a bank PIN, so "Please confirm your PIN code for delivery." → HIGH_RISK |
| g | **Policy treats one weak signal as risk** | **Confirmed: amplifier** | `engine/policy.py` and `Policy.kt`: any `sms_model_flagged` → SUSPICIOUS; score ≥ 0.80 **or** any soft rule → HIGH_RISK. Arch §4.3 says one ML band → SUSPICIOUS at most, and HIGH_RISK needs a critical rule, a feed hit or two independent medium signals. The same applies to URLs: `url_model_flagged` alone at ≥ 0.80 → HIGH_RISK |
| h | Detector failure becomes risk | **Opposite problem** | A failing detector is not turned into risk. It is **silently dropped**: a malformed URL that raises `ValueError` contributes nothing, so the input can end up SAFE_UNVERIFIED. Arch §4.3 says a detector error must give INCONCLUSIVE. Empty input → UNSUPPORTED (correct) |

**URL side of Bug 1.** `https://en.wikipedia.org/wiki/Phishing` and `https://docs.python.org/3/library/re.html`
→ HIGH_RISK, with calibrated probability 1.00 for both.
- **Why the model does this:** in PhiUSIIL's training split, **0.0% of the 94,531 legitimate URLs have a path**
  (they are all homepages), while 26.9% of phishing URLs do. `add_tranco.py` then adds only homepages and one
  of 20 fixed one-word paths. So the model learned **"has a real path = phishing"**. This is the
  "benign set biased to homepages" warning in arch §6.
- **Why the whitelist doesn't save it:** the whitelist matches the **exact host**. `wikipedia.org` is listed,
  `en.wikipedia.org` is not. The same goes for `docs.python.org`, `docs.google.com` and `drive.google.com`.
- **The reverse problem:** when a host *is* listed, the URL skips **all** URL rules and the URL model
  (`open_urls` excludes it). Shorteners and free hosts are on the list: `forms.gle` (a shortener for Google
  Forms), `web.app`, `firebaseapp.com`, `github.io` and `blogspot.com`. So anything at exactly `forms.gle/...`
  is never checked. Arch §4.3 row 4 says the allowlist may only lower ML signals by one band, never bypass rules.

**Missed scams** (the other direction): "Part-time job: earn Rs 3000/day by liking YouTube videos…" (0.110)
and "Hi mum, I lost my phone… send Rs 20,000 urgently" (0.065) → SAFE_UNVERIFIED. "Install AnyDesk and tell me
the 9 digit code" → SAFE_UNVERIFIED: there is no remote-access rule. The Hinglish electricity-disconnection
scam is only SUSPICIOUS, because no rule covers Hinglish.

### 3.2 Bug 2: "Risky app found" popup after install

**Finding: YUGA contains no app-risk code, so there is nothing in it to remove.**

Evidence:
- `grep` over all of `app/src` (Kotlin + XML) for `getInstalled`, `PackageManager`, `installer`,
  `notification`, `WorkManager`, `Service`, `risky`, `sideload`, `permission`: **no hits** apart from an
  unrelated regex name in `Explainer.kt`.
- The source manifest has no `<uses-permission>`. The merged manifest adds only androidx's internal
  `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` and the ProfileInstaller receiver (guarded by `DUMP`).
- There is no service, worker or receiver of our own, and the project has only one module (`:app`).
- The Python repo has no app-scan code either. The brief's guess ("an app-scan component flags YUGA itself")
  does not match this code.

**Most likely cause** (inferred, needs your confirmation): the phone's own scanner checks every newly installed
APK. That is Google Play Protect ("Play Protect" / "Unsafe app blocked" / "Scan app?") or the phone maker's
security app; several Android skins show exactly "Risky app found". Our APK looks like a typical unknown
sideload:
- debug-signed
- package `com.example.myapplication`, label "My Application" (a default template name that is common
  in throwaway and malicious APKs)
- installed by adb, so it has no installer package
- not seen by Google before
- bundles native `.so` libraries

**Update 2026-12-03:** the phone is an OPPO A79 5G (CPH2553, ColorOS). The user describes the popup as a phone security message, not a YUGA screen, and has no screenshot. This fits the phone's own scanner, which checks apps installed from outside an app store. Treated as resolved-by-explanation; the Phase 6 fix below still applies.

**What I need from you:**
1. A screenshot of the popup, or its exact text, and your phone model and Android version.
2. With the phone connected: `! /mnt/c/Users/yuga/AppData/Local/Android/Sdk/platform-tools/adb.exe shell dumpsys package com.example.myapplication | grep -iE "installer|versionName|firstInstall"`
3. Play Store → profile → Play Protect: does the warning appear there?

**Proposed fix (Phase 6):**
- a real `applicationId`, for example `in.yuga.threatassistant`, and the label "YUGA"
- a release build signed with your own key
- keep zero dangerous permissions, as now
- a short note in the README and report explaining Play Protect's "unknown app" warning for sideloaded
  builds, and that the Play Protect **"Send app for scanning"** option clears it

If the popup comes from another app on the phone, the screenshot will tell us. Nothing in YUGA can or should
switch off the phone's scanner.

### 3.3 Other problems found (not the two bugs, but they block "done")

| Area | Problem | Arch ref |
|---|---|---|
| Detectors format | The message and URL models are sklearn models exported to a custom binary and JSON and re-implemented by hand in Kotlin, not ExecuTorch `.pte`. Parity is good today, but each new model needs a new hand-written port | §4.2 |
| SMS model size | The 3 CV folds × (word + char) vocabularies make a 3.7 MB binary that is loaded into Java `HashMap`s at start-up. That is slow and uses memory | §7 |
| Rules | No severity levels. "Hard" vs "soft" rules are hard-coded in Python and Kotlin separately. No unit tests per rule. Missing: remote-access apps, UPI collect, Hinglish, OTP-share-only. `rule_score` is reported as `calibrated_score: 1.0`, which goes against principle 3 | §4.2, §4.3, §1 #12 |
| Normalizer | No confusable skeleton (TS #39), no redirect unwrapping (`?url=`), no UPI/amount extraction. Cap is 2,000 chars, not 4 KB. `hxxp` and split URLs are not handled | §4.1 |
| Whitelist | Exact host instead of eTLD+1; bypasses rules; contains shortener and free-hosting domains (see 3.1) | §4.3 row 4 |
| Policy | Not table-driven. Precedence differs from §4.3. No INCONCLUSIVE on detector error. `aggregate_risk_score` mixes rule "scores" with probabilities | §4.3 |
| Llama | Free-text 2-sentence output, not `{headline, reasons[{signal_id}], action_ids}` JSON. No Action Catalog. Loaded eagerly at app start and never released (`onTrimMemory`). `DEADLINE_MS = 12 s` vs the 8 s soft target. The existing `.pte` is the plain `8da4w` export, not SpinQuant/QLoRA, and it is pushed by adb, not bundled. Good: the prompt already contains only signal phrases, never the raw message | §4.4, §4.5 |
| Schema | v1: plain SHA-256 digest (brute-forceable for OTP SMS), no `rule_row`, no bundle versions or latency | §5 |
| Data | Only 20 Indian samples, all synthetic, and some of them are in val/test. No smishing dataset. No near-duplicate removal. UCI is 99.6% of the SMS data, against "keep it a minority". The URL test set is not time-based, and its benign side is homepages only | §6 |
| Evaluation | Threshold chosen by F1, not by "FPR ≤ 2%". No ECE, no cross-dataset test, no adversarial set. 13 golden cases vs ≥ 300 | §6 |
| Storage / UI | No history, no SQLCipher, no Settings, no action buttons, no evidence highlighting | §4.6 |
| Build hygiene | Duplicate Gradle dependencies (ExecuTorch 0.4.0 and 1.4.0). An unused `executorch.aar`. The Android project is not in git, and it is a separate copy of `android-assets/`, so it can drift. Raw datasets are committed. `.idea/` and `Zone.Identifier` are untracked noise | brief §2 Phase 1 |

---

## 4. Keep / rewrite

| Keep (works, verified) | Rewrite or replace |
|---|---|
| **Architecture idea**: deterministic verdict, Llama only explains, validator before showing | **SMS classifier**: retrain as scam-vs-not-scam on a mixed corpus with a rich benign set; small char-CNN → `.pte`; temperature calibration; threshold set by FPR ≤ 2% |
| **Export self-checks** (assert < 1e-9 against sklearn) and **golden-file parity** idea: extend to `.pte` parity at 1e-3 | **URL lexical model**: retrain with deep benign URLs; add brand look-alike matcher (skeleton + edit distance on eTLD+1), offline feed Bloom filter, redirect unwrapping |
| **Kotlin text utilities** `PyRegex`, `PyText`, `PublicSuffix`, `UrlSplit`, `IpUtil`: careful Python-compatible ports, parity proven | **Rules** → `shared/rules/*.yaml` with severity low/medium/critical and positive/negative tests per rule. Fix `today`, `closed`, `PIN code` |
| **Negation handling** ("do not share your OTP") and the rule *ideas* (authority + arrest, prize + fee, credential + link) | **Policy** → `shared/policy/policy.yaml` with the §4.3 precedence; detector error → INCONCLUSIVE; one ML signal → at most SUSPICIOUS |
| **Ingestion tier 0** in the manifest (SEND, PROCESS_TEXT) and **zero permissions** | **Whitelist** → exact eTLD+1 allowlist with no shorteners or free hosts, never above critical rules |
| `LlmEngine.kt` streaming, watchdog and timeout logic; the existing `llama3_2_1b_8da4w*.pte` as a starting point | **Explainer** → JSON jobs A+B, Action Catalog, validator per §4.5; lazy load and release on `onTrimMemory` |
| `export_engine_goldens.py` approach (Python is the reference, Kotlin must match) | **Evidence schema** → v2 (`shared/schema/evidence_v2.json`) |
| Domain-grouped URL split (`GroupShuffleSplit` by domain), which avoids domain leakage | **Data pipeline**: dedup, leakage checks, fixed committed split IDs, time-based URL test, data card |
| `repro/` harness (new) → becomes `ml/eval/parity_test.py` | **UI**: Check / Result / History / Settings screens, MVVM, SQLCipher |

Archive, never delete without asking: `test_gpu.py`, `tests/test_detectors.py` (broken),
`training/url/diagnose.py`, `training/url/eval_original.py`, `engine/llm_standin.py` (desktop-only stand-in),
`app/`, `models/network/`.

---

## 5. Proposed folder structure (Phase 1)

This is the brief's layout with four changes, marked ★.

```
ARM-Cybersecurity-Assistant/
  docs/              AUDIT.md, ARCHITECTURE.md (SMS+URL subset), EVALUATION.md, PROGRESS.md
  shared/            rules/*.yaml, policy/policy.yaml, actions/action_catalog.json,
                     schema/evidence_v2.json, brands/brand_list.csv, allowlist/etld1_allowlist.txt ★,
                     golden/golden_cases.jsonl
  core/ ★            Python reference engine (today's engine/), reading shared/*.yaml:
                     normalize/ rules/ url/ policy/ explain/ validator/
                     → the single source of truth that Kotlin parity is tested against
  ml/
    data/            raw/ (gitignored, fetched by script), processed/, splits/ (committed IDs + hashes),
                     indian_scam_seed.jsonl (template, for your real examples)
    preprocessing/   text + URL normalisation spec (Python + a written spec for Kotlin)
    message_model/   train.py, calibrate.py, export_pte.py
    url_model/       features.py, train.py, calibrate.py, export_pte.py
    llm/             export_llama.py (XNNPACK, 4-bit), prompts/, eval_explanations.py
    eval/            run_eval.py, adversarial_set.jsonl, parity_test.py,
                     repro/ ★ (today's harness + KotlinRunner.java, kept as a regression check)
  android/           the MyApplication project, moved in and restructured:
                     ingest/ normalize/ detect/rules detect/message detect/url policy/
                     explain/llm explain/template explain/validator actions/ data/ ui/
  scripts/           setup_env.sh, build_all.sh, copy_assets_to_android.sh
  archive/           unused files moved here, not deleted
  requirements.txt ★ pinned, plus requirements-export.txt for the ExecuTorch env
```

Why the ★ changes:
- **`core/`**: the Python engine is what the golden suite and the parity test run against. Without it, the
  rules and policy would have only a Kotlin implementation, which cannot be tested in CI.
- **`shared/allowlist/`**: generated from Tranco by script, with shorteners and free hosts removed. It is
  versioned like the rules.
- **`ml/eval/repro/`**: today's harness stays as a regression check for both bugs.
- **Two requirement files**: training (`.venv`, torch 2.7) and ExecuTorch export (`et-env`, torch 2.13) need
  different torch versions. One pinned file cannot serve both.

---

## 6. Decisions I need from you at this checkpoint

1. **Android project location.** The brief puts it in `android/` inside this repo, which lives on the WSL
   filesystem. Android Studio on Windows can open `\\wsl.localhost\Ubuntu-22.04\home\yuga\ARM-Cybersecurity-Assistant\android`,
   but Gradle over that path is often slow and sometimes fails on file-watching.
   **My recommendation:** move it into `android/` anyway, so the app and the evaluated models live in one
   repo and cannot drift. If builds are too slow, we fall back to keeping the project on `C:` and having
   `scripts/copy_assets_to_android.sh` copy assets *and* verify their hashes.
2. **Package name** for the fix in §3.2, for example `in.yuga.threatassistant`. Changing it means the phone
   treats it as a new app; the old "My Application" must be uninstalled.
3. **The popup**: screenshot or exact text + phone model (see §3.2).
4. **Raw data in git**: the brief says `ml/data/raw/` is gitignored, but ~47 MB of raw zips/CSVs are already
   committed. Untracking stops future growth but does not shrink history. OK to untrack them and re-fetch by script?
5. **Uncommitted change** in `engine/analyze.py` (malformed-URL handling + reformatting): commit it as-is on
   `restructure-v2` before moving files? It is your work, so I won't fold it into another commit without asking.
6. **Llama weights**: the existing `.pte` files came from Meta weights you already downloaded. For a SpinQuant
   variant I would need the `meta-llama/Llama-3.2-1B-Instruct-SpinQuant_INT4_EO8` checkpoint, which needs your
   Hugging Face licence acceptance. Phase 5 decision; flagged early.

## 7. Phase 0 deliverables

- `repro/cases.jsonl`: 70 hand-written probes (labelled, not real data)
- `repro/repro_harness.py`: Python pipeline vs. the APK's compiled Kotlin engine, with logits, per-fold
  probabilities, top n-grams, URL raw logits, signals and verdicts
- `repro/KotlinRunner.java`: JVM driver for the app's `threat.*` classes (reads `app/build/.../classes`,
  kotlin-stdlib and org.json from the Gradle cache; changes nothing in the Android project)
- `repro/out/`: results of the run above
- `docs/AUDIT.md`: this file

No existing file was changed in Phase 0.
