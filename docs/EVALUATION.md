# YUGA: Evaluation (data card, then Phase 3 detector metrics)

All numbers on this page are produced by scripts:
- Messages: `ml/data/build_messages.py` → `ml/data/processed/messages_report.json`
- URLs: `ml/data/build_urls.py` → `ml/data/processed/urls_report.json`

The committed split definitions are `ml/data/splits/messages_splits.csv` and `ml/data/splits/urls_splits.csv`
(id, SHA-256 of the text, split). Raw-file hashes and licences are in `ml/data/raw_manifest.json`.

## 1. Message dataset (scam vs not-scam)

### Label policy
| Label | Meaning | Taken from |
|---|---|---|
| `scam` | fraud / smishing: wants money, credentials, an install or a call under false pretences | Mishra–Soni `smishing`, scam rows of the synthetic sets, your real scam seed |
| `not_scam` | legitimate messages: chat, OTPs, bank alerts, deliveries, real-brand promotions | `ham` of every source, your real benign seed |
| `excluded` | generic `spam` | UCI / Mishra–Soni / carnageiron `spam`. Marketing and scams are mixed in this class, so it is neither label. It is kept only as a separate slice for reporting |

**Spam is not scam.** The old model learned "spam" from UCI, and that is the main cause of Bug 1 (`docs/AUDIT.md`).
Mishra–Soni re-labelled many UCI spam messages as `smishing` vs `spam`. Where both datasets hold the same
message, the more specific Mishra–Soni label wins.

### Sources
| Source | Rows loaded | Origin | Used for | Licence |
|---|---|---|---|---|
| UCI SMS Spam Collection (2011) | 5,574 | real | train / val / test | CC BY 4.0 |
| Mishra & Soni, *SMS Phishing Dataset* (2022), doi:10.17632/f45bkkt8pr.1 | 5,971 | real (largely overlaps UCI) | train / val / test | CC BY 4.0 |
| `anmolshrivastav/scam_ham_india_14_languages` | 14,000 (only 5,280 unique) | **synthetic** | train / val only | MIT |
| `sidzzz07/scamshield-dataset`, only its `Synthetic_Tier_C` rows | 3,720 (only 380 unique) | **synthetic** | train / val only | MIT |
| `carnageiron/scam-ham-india` | 2,272 | **mixed** (real and synthetic, not flagged per row) | train / val only | Apache-2.0 |
| `ml/data/seed/india_sms_synthetic.csv` (project-made) | 20 | **synthetic** | train / val only | project |
| **Your real Indian messages** (`ml/data/indian_scam_seed.jsonl`, `indian_benign_seed.jsonl`) | **0 so far** | real | `test_india` (held out) | yours |

**Not used, and why:**
- **ScamShield's aggregated "real" parts (≈82k rows).** The labels are machine-assigned and visibly wrong in a
  spot check. A real Airtel cashback promo from the official `i.airtel.in` is labelled "UPI Fraud". A "Crime
  Branch… FIR" threat is labelled "General Spam". Part of it is machine-translated UCI chat. Training on wrong
  labels would add new errors.
- **Smishtank (2024).** The download page returns 404.
- **SMISH_DT hub.** No licence.

### Cleaning
1. **Normalisation:** `ml/preprocessing/text.py` normalises text exactly like the engine (NFKC, zero-width
   characters removed, whitespace collapsed). `tests/test_preprocessing.py` checks this on 510 strings.
2. **Exact duplicates:** lower-case, digits → 0, links → `url`, punctuation removed. **17,878 duplicates
   removed**, mostly template repeats in the synthetic sets. No scam/not-scam label conflicts were found.
3. **Near duplicates:** MinHash over character 5-grams, Jaccard ≥ 0.8. **1,037 groups with ≥ 2 members (4,309
   rows).** A group never spans two splits; the script asserts this.
4. **Leakage:** any synthetic or mixed row that is a near-copy of a held-out real message is dropped (0 found).

### Splits (fixed, seed 42, stratified, grouped by near-duplicate group)
| Split | scam | not_scam | excluded (spam slice) | real | synthetic | mixed |
|---|---|---|---|---|---|---|
| train | 2,325 | 7,391 | 942 | 4,107 | 4,830 | 1,721 |
| val | 418 | 1,452 | 236 | 878 | 850 | 378 |
| **test** (real only) | **80** | **736** | 77 | 893 | 0 | 0 |
| test_india (your real data) | 0 | 0 | – | 0 | – | – |

UCI is a minority of training data as required: 4,107 real rows (UCI and Mishra–Soni together) out of 10,658.

### Known gaps (honest limits)
- **The real test set is 2011–2012 UK/Singapore SMS.** It contains **0 OTP messages, 1 bank alert and 2 delivery
  updates** among 736 benign messages, and its 80 scams are mostly UK premium-rate prize scams. So it **cannot**
  measure Bug 1 (Indian OTP, bank and delivery SMS flagged as risky) or Indian scam recall.
- **No real Indian message exists in the data yet.** All Indian scams and Indian transactional benign messages
  are synthetic, so they are training data only. Measuring the acceptance criteria (benign FPR ≤ 2% and scam
  recall ≥ 90% on Indian messages) needs your real examples in the two seed files. The architecture targets 500
  redacted benign messages from team phones.
- Synthetic messages are cleaner than real ones (fewer typos, less code-mixing). A model can learn "synthetic
  style = scam". Phase 3 reports results on real data only.
- Mishra–Soni contains `�` mojibake and carnageiron contains broken UTF-8 (`IÃ¢Â€Â™ve`). They are kept as is
  for now, because real SMS also arrive garbled sometimes.
- Language: train scripts are Latin 7,171 / Devanagari 1,206 / other Indic ≈ 2,300. The Tamil, Telugu, Kannada,
  Malayalam, Odia and Assamese parts have only ~40 unique messages each, which is too few to claim support.

## 2. URL dataset (phishing vs benign)

### Sources
| Source | Rows loaded | Label | Origin | Licence |
|---|---|---|---|---|
| PhiUSIIL (UCI 2024) | 235,795 | both | real; benign side is homepages only | CC BY 4.0 |
| PhishTank `verified_online` (snapshot 2026-12-03, submissions 2013 → 2026-12-02) | 42,117 | phishing | real, **timestamped** | PhishTank terms (free with attribution) |
| OpenPhish community feed (snapshot 2026-12-03 01:12 UTC) | 300 | phishing | real | OpenPhish community terms (non-commercial / academic) |
| Tranco top 20,000 | 20,000 | benign | homepage URLs built from domain names | Tranco terms |
| **Public sitemaps** of Tranco top 3,000 + 35 Indian official domains (collected 2026-12-03) | 32,147 | benign | real **deep** URLs from 933 sites | URLs only |
| Common Crawl index CC-MAIN-2026-43 | 30 | benign | real deep URLs | abandoned: the index returned HTTP 503 |

Why sitemaps: the old model learned "has a path = phishing", because 0% of PhiUSIIL's legitimate URLs have a path
(`docs/AUDIT.md` §3.1). Only `robots.txt` and sitemap files were downloaded, never page content. Indian official
sites with usable sitemaps: airtel.in, flipkart.com, jio.com, phonepe.com, swiggy.com. Many bank sites publish
none. Not used: Phishing.Database (not updated since 2026-10-02; its "new today" list contained a legitimate shop).

### Cleaning and splits
- **Exact duplicates:** scheme, `www.` and trailing `/` are ignored. **14,631 removed.** URLs listed as both
  phishing and benign: **148 dropped** (mostly PhiUSIIL phishing on domains that are also in Tranco, i.e.
  compromised popular sites).
- **Grouping:** by registrable domain, including PSL private suffixes, so `a.netlify.app` and `b.netlify.app`
  are different groups. A group never spans two splits; the script asserts this.
- **Time-based test (`test_time`):** phishing first reported **on or after 2026-10-01**: 3,370 PhishTank +
  297 OpenPhish URLs, from **2,733 distinct domains** (the largest, `eu.cc`, is 4.3%). Benign test = all benign
  URLs of a held-out 15% of domain groups. Older phishing on a test domain is **dropped** (13,484 PhishTank +
  7,852 PhiUSIIL), so no domain is in both train and test. Most drops are shared platforms such as `weebly.com`
  and `google.com`.
- **train / val:** everything older, split 85/15 by domain group.

| Split | phishing | benign | benign **deep** | benign homepage | phishing deep | phishing homepage | phishing reported |
|---|---|---|---|---|---|---|---|
| train | 95,686 | 129,517 | 19,553 | 109,964 | 35,478 | 60,208 | 2013-05 → 2026-09-30 |
| val | 15,769 | 22,637 | 3,583 | 19,054 | 5,681 | 10,088 | 2016-10 → 2026-09-30 |
| **test_time** | **3,667** | **27,007** | **3,968** | 23,039 | 1,597 | 2,070 | **2026-10-01 → 2026-12-03** |

### Known gaps
- Benign deep URLs are still outnumbered by phishing deep URLs in train (19.5k vs 35.5k). Phase 3 must report
  the false-positive rate on **deep benign URLs separately**, because that is exactly where the old model failed.
- Training phishing is concentrated on a few QR-code and shortener hosts: `q-r.to` 3,510, `ead.me` 3,290,
  `bit.ly` 1,703. Phase 3 caps the weight of each group, so the lexical model doesn't learn "shortener =
  phishing". Shorteners get their own "destination unknown" signal (arch §4.2).
- Sitemap URLs are pages that sites choose to list. Real SMS links (tracking links, OTP-login links, UPI deep
  links) look different. Your real benign SMS will include such links and are the better test.
- The time-based test covers 2 months of one PhishTank snapshot. `REFRESH_FEEDS=1 scripts/fetch_raw_data.sh`
  adds newer dated snapshots.

## 3. How to rebuild
```bash
scripts/fetch_raw_data.sh                      # fixed datasets, hash-checked against ml/data/raw_manifest.json
.venv/bin/python ml/data/build_messages.py     # -> ml/data/processed/messages.jsonl + splits/messages_splits.csv
.venv/bin/python ml/data/build_urls.py         # -> ml/data/processed/urls.jsonl (gitignored, 72 MB) + splits/urls_splits.csv.gz
```

## 4. Phase 3: detector results (CHECKPOINT 3)

Every number below comes from `scripts/build_detectors.sh` (deterministic: same seed → same model, checked by
training twice). Raw results: `ml/eval/results/{message_v2,url_v2,detectors_v2,parity}.json`.
Thresholds and the temperature are chosen on **validation** only; test sets were not used for any choice.
These are **detector** results. The verdict comes from the policy engine (Phase 4), so they are not end-to-end
numbers yet.

### 4.1 Message classifier v2 (char-CNN, 307,425 parameters, `message_v2.pte` 1.25 MB)

- Temperature T = 1.295 (fitted on validation). ECE on validation goes from 0.0088 (raw) to 0.0070.
- Thresholds on the calibrated score:
  - **flag = 0.157**: validation benign FPR ≤ 2%, on all and on real-only benign
  - **high = 0.815**: FPR ≤ 0.5%

**Held-out real test set** (80 scam, 736 not-scam; 2011–2022 UK/Singapore/Mishra–Soni SMS):

| Threshold | Precision | Recall | FPR | ECE | ROC-AUC | PR-AUC |
|---|---|---|---|---|---|---|
| flag 0.157 | 0.908 | **0.988** | **1.09%** | 0.0066 | 0.9995 | 0.9955 |
| high 0.815 | 0.975 | 0.963 | 0.27% | | | |

Confusion matrix at **flag**:

| | predicted scam | predicted not-scam |
|---|---|---|
| **scam** | TP 79 | FN 1 |
| **not-scam** | FP 8 | TN 728 |

At **high**: TP 77, FN 3, FP 2, TN 734.

By source (flag): UCI recall 1.00, FPR 0.89%; Mishra–Soni recall 0.96, FPR 3.3% (61 benign, 2 flagged).

The generic-spam slice (excluded from both labels, 77 messages): 66 flagged, 53 in the high band. This is
expected, because most of it is premium-rate prize spam that looks like scam.

**Bug 1 regression** (the 30 hand-written everyday probes from Phase 0; they are not real data):
- old model: 10/30 flagged
- **v2: 1/30 flagged**: "Your Amazon order #402-1234567 has been shipped…" (score 0.97). The attribution puts it on
  the `000-0000` order-number shape. The test set has 0 OTP and 2 delivery messages, so this kind of SMS is
  under-represented. Real Indian benign SMS in `indian_benign_seed.jsonl` is the fix, not tuning on a probe.
- the policy lets an ML signal alone reach SUSPICIOUS at most, never HIGH_RISK

What changed against the old model, and why:
1. labels are scam vs not-scam (Phase 2)
2. the threshold is set by benign FPR, not by F1
3. digit runs are capped at 4 in the encoding. The first v2 model scored a PNR at 0.43 and the order id at 0.94
   because UK premium-rate numbers taught it "long number = scam". With the cap, the PNR dropped to 0.002.
4. synthetic and mixed rows have weight 0.5

### 4.2 URL lexical model v2 (char-CNN, 271,297 parameters, `url_v2.pte` 1.11 MB)

Training weights:
- each registrable domain counts at most 20 rows
- the four cells homepage/deep × phishing/benign get equal total weight, so "has a path" carries no label

Calibration and thresholds:
- T = 0.909; validation ECE 0.022 (raw) → 0.017
- Thresholds are chosen on validation benign, on all URLs and on deep URLs, with each site counting at most 5
  URLs. Before this cap, 4 sites with many listed pages (arcgis.com, ultimate-guitar.com, superhosting.bg,
  az24.vn) decided the threshold.
- flag = 0.910, high = 0.969

**Time-based test** (phishing first reported 2026-10-01 → 12-03, on domains never seen in training; 3,667
phishing, 27,007 benign):

| Slice | n | Precision | Recall | FPR | ECE | ROC-AUC |
|---|---|---|---|---|---|---|
| all (flag) | 30,674 | 0.982 | **0.690** | **0.17%** | 0.122 | 0.971 |
| **deep URLs** | 5,565 | 0.985 | 0.677 | **0.40%** | 0.009 | 0.986 |
| homepages | 25,109 | 0.980 | 0.701 | 0.13% | 0.148 | 0.971 |
| all (high) | 30,674 | 0.990 | 0.484 | 0.07% | | |

Confusion matrix (all, flag):

| | predicted phishing | predicted benign |
|---|---|---|
| **phishing** | TP 2,532 | FN 1,135 |
| **benign** | FP 46 | TN 26,961 |

- **Recall by feed:** OpenPhish 0.77, PhishTank 0.68.
- **Benign FPR by source:** PhiUSIIL homepages 0.09%, sitemap deep URLs 0.40%, Tranco homepages 0.46%.
- **Bug 1, URL side:** `en.wikipedia.org/wiki/Phishing` and `docs.python.org/3/library/re.html` were HIGH_RISK at
  1.00 before; v2 flags none of the 10 benign probes and catches all 10 phishing probes.
- **Honest limits:**
  - Recall is 69% on brand-new phishing domains. A lexical model only sees the text of the URL; many new
    phishing URLs look like ordinary sites.
  - The test ECE (0.12) is much higher than validation (0.017). Phishing is 12% of the test set and 41% of
    validation, and calibration is tied to that base rate. On deep URLs, where the mix is similar, ECE is 0.009.
    The policy should use the bands, not read the score as "the chance this link is phishing".

### 4.3 Rules, brand matcher and feed filter

The rules are `shared/rules/message_rules.yaml` (20 rules) and `url_rules.yaml` (15 checks).
`tests/test_rules.py` runs 193 checks, all passing:
- every rule has positive and negative examples
- Bug 1 regressions: none of the 30 benign probes and 10 benign URLs triggers a medium or critical rule
- none of 18 single generic words ("bank", "OTP", "click", "today", …) triggers anything above low

| Detector, held-out test | Scam / phishing recall | Benign FPR |
|---|---|---|
| Message rules, medium or critical | 2.5% | **0.0%** (0 / 736) |
| Message rules, critical | 0.0% | 0.0% |
| Message ML (flag) | 98.8% | 1.09% |
| URL checks, critical (look-alike, subdomain brand, mixed script, feed) | 2.2% | 0.022% (6 / 27,007) |
| URL checks, medium or critical | 4.0% | 0.048%; deep 0.05% |
| URL ML (flag) | 69.0% | 0.17%; deep 0.40% |
| URL union (ML or medium/critical check) | **70.2%** | 0.22%; deep 0.45% |

How to read this:
- **Message rules barely fire on the test set.** Its scams are 2011 UK prize SMS. The rules target Indian scam
  patterns (OTP or PIN sharing, KYC + unofficial link, digital arrest, remote-access apps, electricity, task jobs),
  and all 4 probe scams the ML misses are caught by rules: 2 critical (OTP share, digital arrest) and 2 medium (customs/narcotics threat, SIM block within 2 hours). Their recall
  on Indian scams cannot be measured until real Indian messages exist.
- **Brand matcher**, on train/val benign: 33 critical look-alike hits in 152k URLs (0.02%). These are mostly
  brand fan or plugin sites, for example `whats-on-netflix.com` and `wp-amazon-plugin.com`.
- **Feed filter**:
  - The evaluation copy holds only reports from before 2026-10-01: 131k keys, 0.55 MB, expected false-positive
    rate 1e-7.
  - Of the 3,779 reports after the cutoff, it already knew 0.85% (23 URL + 9 host matches). Phishing URLs are
    almost always new, which is why the lexical model is needed.
  - On the test set: 13 phishing hits, 1 benign hit (`roberthood.net`, which PhishTank reported within the last
    year).
  - Tuning removed 10 benign hits: host-level keys are only for dated reports from the last 12 months on domains
    outside the Tranco top 1M, and homepage keys of known-good domains are dropped.

### 4.4 Parity (Python ↔ ExecuTorch ↔ Kotlin preprocessing)

| Model | Samples | max abs logit diff | max abs prob diff | max abs attribution diff | Kotlin ids = Python ids |
|---|---|---|---|---|---|
| message_v2 | 200 | 7.6e-6 | 3.1e-7 | 1.9e-6 | 200 / 200 (from raw text, through the Kotlin normaliser) |
| url_v2 | 200 | 5.7e-6 | 3.1e-7 | 7.2e-7 | 200 / 200 (from the canonical URL) |

All are within the 1e-3 tolerance.

- **Python** = PyTorch fp32 on CPU. **ExecuTorch** = the exported `.pte` (XNNPACK) run by the ExecuTorch 1.4.0
  runtime on x86-64. **Kotlin** = `threat.v2.CharEncoder` in the JVM unit test `CharEncoderParityTest`.
- **Not done yet:** the same `.pte` run *on the phone*. No device was connected over adb. It is planned as an
  instrumented test in Phase 6. The Kotlin URL normaliser is also a Phase 6 port; its reference cases are
  `tests/test_url_normalize.py`.
- **One fix was needed:** attributions first differed by up to 0.45, because two positions tied for the maximum
  and the two backends round differently. Positions within 1e-4 of the maximum now share the contribution.
