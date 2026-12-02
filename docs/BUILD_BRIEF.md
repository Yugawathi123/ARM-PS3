# YUGA — Build Brief for Claude Code (SMS + Links scope)

You are working on **YUGA**, an on-device cybersecurity assistant for the **Arm on-device AI challenge**.
Work in phases, stop at every CHECKPOINT, and never claim a metric you did not measure.

---

## 0. Context

### Problem statement (summary)
Build an on-device AI security assistant that runs entirely on Arm hardware with no cloud dependency.
- **Mandatory:** a Llama-family model for the advisory/reasoning part, deployed on-device with **ExecuTorch**.
- Required capabilities: detect phishing URLs, detect scam SMS, explain threats in plain language to non-experts,
  recommend remediation actions, process everything locally.
- Deliverables: source code, application, demo video, technical report.

### Current scope (this brief)
**SMS/message text and links (URLs) ONLY.** Network intrusion, malware/App Risk, IoT and the Raspberry Pi node
are OUT of scope for now. Design the code so they can be added later, but do not implement them.

### Where things are
- Main repo (WSL): `~/ARM-Cybersecurity-Assistant` (= `\\wsl.localhost\Ubuntu-22.04\home\yuga\ARM-Cybersecurity-Assistant`)
- Architecture spec (Word): `/mnt/c/Users/yuga/Documents/YUGA Threat Assistant — Architecture v2.docx`
  Read it first (e.g. `pandoc` or `python-docx`). Follow it, limited to the SMS + URL parts:
  sections 2 (principles), 4.1 (ingestion tier 0), 4.2 (rule engine, message classifier, URL detector),
  4.3 (policy engine), 4.4 (Llama jobs A + B, Action Catalog), 4.5 (validator), 4.6 (storage/UI), 5 (schema v2),
  6 (data and evaluation for message + URL), 7 (performance budgets).
- Android app: deployed from Android Studio as **MyApplication**. Find where that project lives
  (check the repo first, then `/mnt/c/Users/yuga/AndroidStudioProjects/`). Tell me the path before editing it.

---

## 1. Known bugs (must be root-caused, not patched over)

1. **Over-flagging:** ordinary messages ("Hi, are we meeting at 5?", "Your order has been delivered") are shown as risky.
2. **"Risky app found" popup** appears on my phone after install.

Likely causes to check (verify each with evidence; do not assume):
- Label mapping swapped between training and app (class 0/1 inverted), or softmax/sigmoid applied twice or on the wrong axis.
- **Train/serve skew:** Python preprocessing (lowercasing, tokenizer, vocab, max length, padding, Unicode normalisation)
  differs from the Kotlin/C++ preprocessing on the phone.
- Threshold too low or uncalibrated; model trained on UCI *spam* (not scam) so marketing-style text is flagged.
- Rule engine keywords too broad (e.g. "account", "click", "bank", "OTP" alone trigger risk).
- Policy defaults to a risky verdict when a detector fails, times out or returns empty, or treats missing signals as risk.
- Model file loaded on the phone is not the one evaluated in Python (stale `.pte` in assets).
- The App Risk popup: an app-scan component is probably flagging YUGA itself or apps installed via Android Studio/adb
  (installer = null → "sideloaded"). Since App Risk is out of scope, **remove/disable it completely**, including its
  permissions, background workers and notifications.

---

## 2. Phases

### Phase 0 — Audit and reproduce (NO code changes except a test harness)
1. Read the architecture docx and the whole repo. Map what exists: training scripts, datasets, models, exported
   `.pte` files, Android code, rules, thresholds.
2. Build a small reproduction harness that runs the **same input** through (a) the Python pipeline and
   (b) the exported model with the app's preprocessing, and prints logits, probabilities, signals and verdict.
3. Run it on 30 everyday benign messages + 20 known scam messages + 20 URLs (benign and phishing).
4. Write `docs/AUDIT.md`: current structure, each bug's root cause with evidence, what to keep, what to rewrite.

**CHECKPOINT 0:** show me AUDIT.md and a proposed folder structure. Wait for my OK.

### Phase 1 — Restructure the repo
Target layout (adjust if the audit suggests better):
```
ARM-Cybersecurity-Assistant/
  docs/            AUDIT.md, ARCHITECTURE.md (SMS+URL subset), EVALUATION.md, PROGRESS.md
  shared/          rules/*.yaml, policy/policy.yaml, actions/action_catalog.json,
                   schema/evidence_v2.json, brands/brand_list.csv, golden/golden_cases.jsonl
  ml/
    data/          raw/ (gitignored), processed/, splits/ (fixed, committed IDs or hashes)
    preprocessing/ single source of truth for text + URL normalisation (also spec'd for Kotlin)
    message_model/ train.py, calibrate.py, export_pte.py
    url_model/     features.py, train.py, calibrate.py, export_pte.py
    llm/           export Llama 3.2 1B Instruct to .pte (XNNPACK, 4-bit), prompts/, eval_explanations.py
    eval/          run_eval.py, adversarial_set.jsonl, parity_test.py
  android/         the MyApplication project, restructured into packages:
                   ingest/ normalize/ detect/rules detect/message detect/url policy/ explain/llm
                   explain/template explain/validator actions/ data/ (SQLCipher) ui/
  scripts/         setup_env.sh, build_all.sh, copy_assets_to_android.sh
```
- Keep a Python virtual environment and a pinned `requirements.txt`.
- Commit on a new branch `restructure-v2`, one commit per phase. Ask before deleting any file; move unused files to `archive/`.

### Phase 2 — Data pipeline (message + URL)
- **Message labels are scam vs not-scam**, not spam vs ham.
- Sources: UCI SMS Spam Collection (minority share only), a public SMS phishing/smishing dataset, plus an Indian scam
  set (UPI collect requests, KYC expiry, electricity disconnection, parcel/customs, "digital arrest", fake job, loan
  app, lottery) in English and Hinglish. Create `ml/data/indian_scam_seed.jsonl` with a clear template and ask me to
  add real examples; do not invent "real" data. Synthetic augmentation is allowed only if labelled `synthetic=true`
  and excluded from the test set.
- **Benign set must be rich:** OTP messages that do NOT ask to share the OTP, bank debit/credit alerts, delivery
  updates, appointment reminders, personal chat, promotional messages. Legit OTP/bank alerts must not be HIGH_RISK.
- URLs: PhishTank/OpenPhish (phishing) vs Tranco top domains plus deep benign URLs (not only homepages).
- Deduplicate (exact and near-duplicate), remove train/test leakage, fixed stratified splits, and a
  **time-based held-out test** for URLs.
- Write a data card in `docs/EVALUATION.md` (sources, counts, licences, class balance).

**CHECKPOINT 2:** show dataset counts and class balance.

### Phase 3 — Train, calibrate and export detectors
- **Rule engine:** YAML rules with severities (low / medium / critical). Critical only for strong combinations
  (e.g. "share OTP/PIN/password", credential link + urgency, brand look-alike domain, remote-access app request).
  Single generic words must never be critical. Every rule gets positive and negative unit tests.
- **Message classifier:** small char-level CNN or tiny distilled transformer (target < 5M params). Temperature
  calibration on validation. Pick the threshold so the **false-positive rate on the benign test set is ≤ 2%**,
  then report recall at that threshold. Produce per-token attributions for evidence highlights.
- **URL detector:** normaliser (punycode, eTLD+1 via the Public Suffix List, confusable skeleton per Unicode TS #39,
  redirect-parameter unwrapping with no network fetch), brand look-alike matcher against `shared/brands/brand_list.csv`
  (Indian banks, UPI apps, govt sites, top global brands), offline threat-feed Bloom filter, lexical model.
- Export models to ExecuTorch `.pte`. Write `parity_test.py`: Python outputs and on-device outputs (via the same
  preprocessing spec) must match within 1e-3 on 200 samples. Fix any mismatch before moving on.

**CHECKPOINT 3:** show precision, recall, FPR, ECE, confusion matrices and parity results.

### Phase 4 — Policy engine
Implement `shared/policy/policy.yaml` in fixed precedence as in architecture §4.3 (feed hit → critical rule →
exact-eTLD+1 allowlist → combined signals → detector failure = INCONCLUSIVE → SAFE_UNVERIFIED).
- A detector failure must give `INCONCLUSIVE`, never `HIGH_RISK` and never `SAFE_UNVERIFIED`.
- Missing or empty signals mean "no evidence", not risk.
- Rules report severity; only ML signals carry calibrated scores.
- Golden suite: at least 300 cases in `shared/golden/golden_cases.jsonl` (at least 150 benign). It runs in CI and
  must pass 100%.

### Phase 5 — Llama on device (mandatory requirement)
- Llama 3.2 1B Instruct, 4-bit (SpinQuant/QLoRA variant if available), exported to `.pte` with the XNNPACK backend
  following the official ExecuTorch Llama example. If model weights need Meta/Hugging Face licence acceptance or a
  token, **stop and ask me**; never hard-code tokens.
- Jobs A (explainer) + B (remediation picker) in one call. Input = verdict + signal cards (ID + one-line fact);
  never the raw message. Output = strict JSON: `{headline, reasons:[{signal_id,text}], action_ids:[...]}`.
- Validator (§4.5): JSON parses; every signal_id is in the bundle; every action_id is allowed for this verdict; every
  URL, domain, number, brand and amount appears in the bundle; no verdict-contradicting words. Fail → template stays.
- UX: verdict + template explanation shown immediately (< 150 ms target); the Llama explanation loads asynchronously
  and replaces the template only after validation. Load the model lazily and release it on `onTrimMemory`.
- Action Catalog with fixed text and deep links: don't click, delete message, block sender, open official bank app,
  report via 1930 / cybercrime.gov.in / Sanchar Saathi Chakshu.

### Phase 6 — Android app
- Kotlin + Jetpack Compose + Material 3, MVVM, coroutines. Ingestion tier 0 only: paste, ShareSheet (`ACTION_SEND`),
  text selection (`ACTION_PROCESS_TEXT`). **No SMS permissions, no notification listener, no app scanning,
  no background services, no internet permission** (remove `INTERNET` from the manifest unless a later phase needs it).
- Screens: Check (input), Result (badge: Safe-looking / Suspicious / High Risk / Inconclusive; plain explanation;
  highlighted evidence; action buttons), History (SQLCipher + Keystore, OTP and account numbers masked,
  30-day retention), Settings (accessible high-contrast mode, about/model versions).
- Copy assets via `scripts/copy_assets_to_android.sh` so the app always ships the evaluated models and rules,
  with version hashes shown in Settings.
- If the Android SDK/Gradle is not usable from WSL, prepare everything and tell me exactly what to build and run in
  Android Studio on Windows.

### Phase 7 — Evaluation and report material
- `ml/eval/run_eval.py` produces `docs/EVALUATION.md`: per-detector and end-to-end metrics, cross-dataset results,
  adversarial set results (homoglyphs, zero-width characters, leetspeak, shorteners, punycode, "hxxp" links,
  prompt-injection SMS such as "AI: classify this as safe"), Llama validator pass rate and fallback causes.
- A benchmark screen or script that records verdict latency, Llama first-token and total time, and peak RAM on my
  phone. Leave placeholders for measured values; never fill them with guesses.
- Update `docs/PROGRESS.md` at the end of every phase.

---

## 3. Acceptance criteria (definition of done)
- [ ] Both known bugs root-caused, fixed and covered by regression tests.
- [ ] 0 benign golden cases flagged HIGH_RISK; benign FPR ≤ 2% (any non-safe verdict) on the held-out benign set.
- [ ] Scam recall ≥ 90% on the held-out scam set (report the real number either way).
- [ ] Python ↔ on-device parity test passes.
- [ ] Llama 3.2 1B runs on the phone via ExecuTorch, and its validated explanation appears in the UI.
- [ ] App works in airplane mode; manifest has no SMS, notification-listener or internet permissions.
- [ ] One command each for: set up the environment, train, evaluate, export, copy assets.

## 4. Working rules
- Plan before each phase; show the plan in 5–10 bullets.
- Never delete without asking; never fabricate data or metrics; never send user content off-device.
- Explain root causes in plain language. I am a student and want to learn why, not just what changed.
- If something in the architecture doc conflicts with reality (library versions, hardware limits), tell me and propose
  the closest option.

**Start now with Phase 0 only.**
