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

## Llama layer (arch §4.4–4.5): jobs A + B in one call

- Model: Llama 3.2 1B Instruct, 4-bit (SpinQuant/QLoRA if available), ExecuTorch `.pte`, XNNPACK backend.
  It is loaded lazily and released on `onTrimMemory`.
- Input: verdict + signal cards (ID + one-line fact). **Never the raw message.**
- Output: `{"headline": str, "reasons": [{"signal_id", "text"}], "action_ids": [..]}`.
- Validator. All of these must pass, or the template stays:
  - the JSON parses
  - every signal_id is in the bundle, and every action_id is allowed for this verdict
  - every URL, domain, number, brand and amount appears in the bundle
  - no verdict-contradicting words
  - the length is within limits and the answer arrives within the 8 s soft deadline
- Action Catalog, with fixed text and deep links:
  - don't click
  - delete message
  - block sender
  - open the official bank app
  - report via 1930, cybercrime.gov.in or Sanchar Saathi Chakshu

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

## Where each part lives, and its status

| Component | Location | Status |
|---|---|---|
| Normalizer | text: `core/normalizer.py` + `Normalizer.kt`; URL: `core/url/normalize.py` | URL part done in Python (defang, `?url=` unwrapping, punycode, eTLD+1 with private PSL, TS #39 skeleton); Kotlin URL port in Phase 6. UPI/amount entities and the 4 KB cap: done in Phase 4 (`core/entities.py`, `core/engine.py`) |
| Rule engine | `shared/rules/{message,url}_rules.yaml`, `core/rule_engine.py` | **v2 done (Phase 3)**: 20 message rules + 15 URL checks, severity low/medium/critical, negation blanking, positive + negative tests per rule (`tests/test_rules.py`). Kotlin port: Phase 6 |
| Message classifier | `ml/message_model/{train_cnn,calibrate}.py`, `ml/common/` | **v2 done**: char-CNN (307k params), scam vs not_scam, temperature-calibrated, threshold by benign FPR ≤ 2%, exact per-character attribution, `message_v2.pte` (XNNPACK) |
| URL detector | `ml/url_model/`, `core/url/` | **v2 done**: char-CNN lexical model (271k params, `url_v2.pte`), brand look-alike matcher (`shared/brands/brand_list.csv`), offline feed Bloom filter, shortener / user-content / TLD checks |
| Allowlist | `shared/allowlist/etld1_allowlist.txt` (generated), `core/url/lists.py` | **v2**: exact eTLD+1, Tranco top 10k + official brand domains, without shorteners and user-content platforms. Skips look-alike checks; in policy v2 it lowers only the ML bands of allowlisted links (row 4) |
| Policy | `shared/policy/policy.yaml`, `core/policy_v2.py`; Kotlin `Policy.kt` still v1 | **v2 in Python** (Phase 4): table-driven 7 rows, ML alone never HIGH_RISK, failure → INCONCLUSIVE. Kotlin port in Phase 6 |
| Engine | `core/engine.py` (v2), `core/entities.py`, `core/ml_detectors.py`; v1 `core/analyze.py` kept | v2 writes evidence v2 (`shared/schema/evidence_v2.json`); golden suite `tests/run_golden_v2.py` |
| Llama A+B, validator | `ml/llm/`, `LlmEngine.kt`, `Explainer.kt` | Free text, not JSON; loaded eagerly. `.pte` exists in `~/executorch` |
| Schema | `shared/schema/evidence_v1.json` → `evidence_v2.json` | v1 |
| Golden suite | `shared/golden/cases_v1.json`, `tests/run_golden.py` | 13 cases |
| Parity / regression | `ml/eval/parity_test.py`, `CharEncoderParityTest.kt`; v1: `ml/eval/repro/`, `EngineParityTest.kt` | v2: PyTorch = ExecuTorch runtime within 1e-5 on 200 samples per model; Kotlin encoder = Python ids. On-phone run pending (no adb device) |
