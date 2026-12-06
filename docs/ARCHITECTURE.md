# YUGA: Architecture (SMS + URL subset)

Source: *YUGA Threat Assistant — Architecture v2* (Word, 2026-12-02). This file keeps only what the current
scope needs: message text and links on Android. Network, App Risk, IoT and the Pi node are out of scope, and
the code leaves room for them.

The status column shows the state on branch `restructure-v2` after Phase 3. Evidence is in `docs/AUDIT.md`.

## Principles (arch §2)

1. **The verdict is deterministic.** Rules and calibrated detectors decide it. Llama may only explain it, and can never lower it.
2. **Instant answer first, a better one later.** The verdict and a template explanation appear in under 150 ms. The Llama text replaces the template only after it passes validation.
3. **Honest labels.** "No threats found (not verified safe)". Rules report severity. Only ML signals carry a calibrated score, with its measured ECE.
4. **Least privilege.** Tier 0 only: paste, share and text selection. No SMS, notification, internet or app-scan permissions.
5. **Zero exfiltration.** No user content leaves the phone. Suspicious URLs are never opened.
6. **Measured, not claimed.** Every number comes from a scripted benchmark.

## Pipeline

```
input (paste / ACTION_SEND / ACTION_PROCESS_TEXT)
  → normalizer  (NFKC, zero-width strip, confusable skeleton, punycode, eTLD+1 via PSL,
                 ?url= unwrapping without fetching, entities: URLs, phones, UPI IDs, amounts; 4 KB cap)
  → detectors   (each returns signals {id, severity | calibrated_score, span, fact}; none sets the verdict)
       rule engine        YAML rules, severity low / medium / critical
       message classifier char-CNN or tiny transformer (< 5M params), temperature-calibrated, .pte
       URL detector       feed Bloom filter, brand look-alike (skeleton + edit distance on eTLD+1),
                          lexical model (.pte), shortener flag
  → policy      (sole authority, fixed precedence, see below)
  → template explanation shown at once
  → Llama jobs A+B (async) → validator → replaces the template only if every check passes
  → storage (SQLCipher, masked OTP and account numbers, 30-day retention) + UI
```

## Policy precedence (arch §4.3). The first matching row decides.

| Row | Condition | Verdict |
|---|---|---|
| 1 | Malformed or binary input | UNSUPPORTED_INPUT |
| 2 | Threat-feed hit | HIGH_RISK |
| 3 | Critical rule (asks for OTP/PIN/password, remote-access app, brand look-alike domain). No allowlist overrides this | HIGH_RISK |
| 4 | Exact allowlisted eTLD+1 and no critical rule | ML-only signals drop one band (sender names are never allowlisted) |
| 5 | Two independent medium signals → HIGH_RISK; one medium signal or one high ML band → SUSPICIOUS | |
| 6 | Detector error, timeout or conflicting strong signals | INCONCLUSIVE (never SAFE_UNVERIFIED, never HIGH_RISK) |
| 7 | Nothing found | SAFE_UNVERIFIED |

Missing or empty signals mean "no evidence", not risk. Same input + same bundle versions = same verdict.
The golden suite needs ≥ 300 cases, ≥ 150 of them benign, and runs on every change.

## Llama layer (arch §4.4–4.5): jobs A + B (Phase 5)

- Model: Llama 3.2 1B Instruct, 8da4w (4-bit weights, group 64) + 4-bit embeddings, ExecuTorch `.pte` (0.8 GB),
  XNNPACK, context 1024 (`scripts/export_llama.sh`). SpinQuant not used (gated download; needs the user's OK).
- Runs only for HIGH_RISK and SUSPICIOUS. SAFE_UNVERIFIED / INCONCLUSIVE show the template (Llama added nothing there).
- Input: verdict + signal cards (ID + one-line fact) + the offered actions. **Never the raw message.**
  Text from the message (domains, brands inside facts) is sanitised so it can't form `<|...|>` chat markers.
- **Guided JSON generation**: the runner writes the JSON structure, the model writes only the values.
  Prompt-only JSON failed on the 1B model (dev split: 63% then 6% validated), guided generation gives 100% valid JSON.
- **Job A** = headline (Llama). **Job B** = action picks from the verdict's offer list (Llama). **Reasons** = the fixed,
  human-written facts. Llama-written reasons exist behind `LLM_REASONS` but are off: 22% of them were wrong or
  misleading in the hand review (docs/EVALUATION_NOTES.md §6).
- Validator (`core/explain_v2.py`, Kotlin `threat/v2/llm/ExplainV2.kt`, same decisions on every parity fixture):
  strict JSON (Python `json.loads` rules), exact keys and types, lengths, signal/action ids allowed for this
  verdict, every number/domain/brand must appear in the prompt, topic words (OTP, KYC, loan…) must appear in the
  signal facts (grounding), no verdict-contradicting wording, 120 s budget (was 8 s; changed at CHECKPOINT 7 after the phone measured 54–77 s).
- The headline's start is forced by verdict ("This is very likely a scam" / "This could be a scam"), so it can't
  soften or contradict the verdict; Llama finishes the sentence.
  Any failure → the template stays.
- Android (`LlmEngineV2.kt`): lazy load on first use, released on `onTrimMemory(≥ RUNNING_LOW)` / `onLowMemory`,
  120 s budget via `stop()`, running after the verdict is shown. ExecuTorch 1.4.0's `LlmModule` has generate/stop/resetContext only, so guided generation
  is two calls on the full prompt (measured on PC with `eval_llama.py --android-flow`). KV-cache reuse between calls:
  Phase 6, after checking on a phone.
- Action Catalog (`shared/llm/action_catalog.yaml`, fixed text + links): don't click, never share OTP, delete,
  block sender, open the official app, call 1930, cybercrime.gov.in, Sanchar Saathi Chakshu, check with the sender,
  try again.

## Evidence schema v2 (arch §5)

`schema_version`, UUID v4 `event_id`, `source.type` enum, a keyed `input_hmac_sha256` (per-install Keystore key),
`entities`, `signals[]` (rules: `severity`; ML: `calibrated_score` + `calibration_ece`), `policy.rule_row`,
`explanation.status` ∈ {validated, rejected_ids, rejected_entities, rejected_wording, timeout, oom, not_run,
template}, `latency_ms`, and bundle versions. No `aggregate_risk_score`.

## Performance budgets (arch §7). Targets, not results.

| Phone tier | Verdict p95 | Llama explanation | Peak RAM |
|---|---|---|---|
| High (8 GB+) | < 100 ms | < 4 s | < 1.8 GB |
| Mid (6 GB) | < 150 ms | < 8 s | < 1.6 GB |
| Low (4 GB) | < 250 ms | on demand | < 1.4 GB |

Measured (Phase 7, OPPO CPH2553, MT6833, 8 GB): verdict p95 24 ms; Llama explanation 54–77 s (target not met, so
Llama now runs after the verdict with a 120 s budget); peak RAM 1.17 GB with Llama. See docs/EVALUATION.md §6.

## Where each part lives, and its status

| Component | Location | Status |
|---|---|---|
| Normalizer | text: `core/normalizer.py`; URL: `core/url/normalize.py`; Kotlin `threat/v2/{Py,Url,Rules}.kt` | Python + **Kotlin done** (defang, `?url=` unwrapping, punycode, eTLD+1 with private PSL, TS #39 skeleton); Kotlin = Python on 5158 URLs (`EngineV2ParityTest`). UPI/amount entities and the 4 KB cap: done in Phase 4 (`core/entities.py`, `core/engine.py`) |
| Rule engine | `shared/rules/{message,url}_rules.yaml`, `core/rule_engine.py` | **v2 done (Phase 3)**: 20 message rules + 15 URL checks, severity low/medium/critical, negation blanking, positive + negative tests per rule (`tests/test_rules.py`). **Kotlin port done (Phase 6)**, same expanded regexes from `engine_v2.json` |
| Message classifier | `ml/message_model/{train_cnn,calibrate}.py`, `ml/common/` | **v2 done**: char-CNN (307k params), scam vs not_scam, temperature-calibrated, threshold by benign FPR ≤ 2%, exact per-character attribution, `message_v2.pte` (XNNPACK) |
| URL detector | `ml/url_model/`, `core/url/` | **v2 done**: char-CNN lexical model (271k params, `url_v2.pte`), brand look-alike matcher (`shared/brands/brand_list.csv`), offline feed Bloom filter, shortener / user-content / TLD checks |
| Allowlist | `shared/allowlist/etld1_allowlist.txt` (generated), `core/url/lists.py` | **v2**: exact eTLD+1, Tranco top 10k + official brand domains, without shorteners and user-content platforms. Skips look-alike checks; in policy v2 it lowers only the ML bands of allowlisted links (row 4) |
| Policy | `shared/policy/policy.yaml`, `core/policy_v2.py`; Kotlin `threat/v2/Rules.kt` `PolicyV2` | **v2** (Phase 4): table-driven 7 rows, ML alone never HIGH_RISK, failure → INCONCLUSIVE. Kotlin port done (Phase 6) |
| Engine | `core/engine.py` (v2), `core/entities.py`, `core/ml_detectors.py`; v1 `core/analyze.py` kept | v2 writes evidence v2 (`shared/schema/evidence_v2.json`); golden suite `tests/run_golden_v2.py`. Kotlin `EngineV2` (Phase 6): same evidence on 4208/4208 cases |
| Llama A+B, validator | `core/explain_v2.py`, `shared/llm/`, `ml/llm/`; Kotlin `threat/v2/llm/` | **v2 done (Phase 5)**: guided JSON, headline + action picks, validator; Kotlin port with parity fixtures; wired into the app (Phase 6) |
| Schema | `shared/schema/evidence_v1.json` → `evidence_v2.json` | v1 |
| Golden suite | `shared/golden/cases_v1.json`, `tests/run_golden.py` | 13 cases |
| Parity / regression | `ml/eval/parity_test.py`, `CharEncoderParityTest.kt`; v1: `ml/eval/repro/`, `EngineParityTest.kt` | v2: PyTorch = ExecuTorch runtime within 1e-5 on 200 samples per model; Kotlin encoder = Python ids; Kotlin engine = Python (JVM, models replayed). On-phone `.pte` + engine + Llama test written (`androidTest/.../OnDeviceTest.kt`), not run yet (no adb device). v1 parity archived |

## Android app (Phase 6)
- `yuga.app` (namespace) / application id `in.yuga.threatassistant`. Compose + Material 3, one `MainViewModel`.
- Ingestion tier 0 only: paste, `ACTION_SEND` text/plain, `ACTION_PROCESS_TEXT`. No SMS, notification-listener,
  app-scan, background-service or internet permission (merged manifest checked).
- Startup loads nothing heavy; the engine assets load in the background, the two `.pte` models on first check
  (copied out of the APK once, named by hash), Llama on the first warning that needs an explanation.
- Evidence → template explanation at once → (HIGH_RISK/SUSPICIOUS, Llama on) `LlmEngineV2.explain` → validator →
  the UI swaps in Llama's headline/actions only when status = validated.
- History: SQLCipher DB, random 32-byte passphrase encrypted with an AES-GCM Android Keystore key; stores verdict,
  shown headline, signal facts, action ids and the **masked** text (`Masker`: 4-8 digit codes fully hidden, 9+ digit
  numbers keep the last 4, extracted phones/amounts kept); rows older than 30 days are deleted on every open/save.
- `input_hmac_sha256` uses a per-install Keystore HMAC key (Python uses a fixed test key).
