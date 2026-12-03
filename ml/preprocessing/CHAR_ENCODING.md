# Preprocessing spec for the v2 detectors (Python = reference, Kotlin must match)

Every number the phone shows must equal the number Python evaluated. That holds only if the app feeds the model
exactly the same ids. This page is the contract. `ml/eval/parity_test.py` and `CharEncoderParityTest.kt` check it.

## 1. Message classifier (`message_v2.pte`)

1. **Normalise** the raw text (`core/normalizer.normalize`, Kotlin `threat.Normalizer.normalize`):
   NFKC → remove U+200B U+200C U+200D U+2060 U+FEFF U+00AD → collapse every Unicode whitespace run to one
   space → trim.
2. **Encode** (`ml/common/charcnn.encode`, Kotlin `threat.v2.CharEncoder`), with values from `message_v2.json`:
   - walk the text by **Unicode code point** (not UTF-16 unit: an emoji is one step)
   - ASCII digit `0`–`9`: if `map_digits`, use `0`; a run of ASCII digits keeps only its first
     `digit_run_cap` (4) digits, the rest are skipped
   - id = 2 + position of the code point in `vocab`, or 1 (UNK) if absent
   - stop after `max_len` (320) ids; pad with 0
3. **Run** the `.pte`: input int64 `[1, max_len]` → `logit [1]`, `attribution [1, max_len]`.
4. **Score** = `sigmoid(logit / temperature)`. Bands: `score ≥ thresholds.flag` → flagged,
   `≥ thresholds.high` → high band (both in `message_v2.json`).
5. **Evidence highlight**: `attribution[i]` belongs to the i-th *encoded* character (skipped digits have none),
   and it stands for a window of ±`receptive_radius` characters around it. Sum per word; the words with the
   largest positive sums are the highlights. `sum(attribution) + bias = logit` exactly.

## 2. URL lexical model (`url_v2.pte`)

1. **Canonical form** (`core/url/normalize.parse(url).canon`): defang (`hxxp`, `[.]`, `(.)`, `{.}`, `[dot]`, `[:]`)
   → unwrap redirect parameters (`url u q target dest redirect next continue …`, up to 3 levels, no network)
   → lower-case host, drop `www.`, punycode-encode non-ASCII labels → `host_ascii + path (without trailing /)
   + ("?" + query if any)`. No scheme. Reference cases: `tests/test_url_normalize.py`.
2. **Encode** exactly as above with `url_v2.json` (`max_len` 192, `digit_run_cap` 6).
3. Score and bands as above.

## 3. Feed filter (`feed.bloom`)

Keys `u:<canon>`, `u:<host_ascii+path>` (when there is a query), `h:<host_ascii>`. Hash: SHA-256 of the UTF-8 key;
`h1` = big-endian uint64 of bytes 0–7, `h2` = big-endian uint64 of bytes 8–15 OR 1;
bit i = ((h1 + i·h2) mod 2^64) mod m. File layout in `core/url/bloom.py`.
Test vector: `h:evil.top` → h1 `0xC63B0D854F686888`, h2 `0x1F039BA209EF04A5`.

## 4. Confusable skeleton (brand look-alikes)

`shared/unicode/confusables_skeleton.tsv` (derived from Unicode `confusables.txt`): NFD → map each code point →
NFD → lower-case. So `paypa1`, `PAYPAL` and `pаypal` (Cyrillic а) all become `paypal`.
