# YUGA: Evaluation (data card first; metrics are added from Phase 3)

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
