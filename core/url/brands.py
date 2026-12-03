"""Brand look-alike matcher (arch 4.2). Compares the confusable skeleton of a URL's host with the brand
tokens of shared/brands/brand_list.csv. Offline and deterministic.

Findings (check ids, severities live in shared/rules/url_rules.yaml):
  brand_lookalike_domain   the registrable label imitates a brand: same skeleton (paypa1, аpple via Cyrillic),
                           a typo (paypall), or the brand plus extra words (sbi-kyc-update, hdfcbankverify)
  brand_in_subdomain       a brand token is a subdomain label of an unrelated domain (hdfcbank.secure-login.click,
                           paypal.com.verify-session.info)
  brand_other_tld          the plain brand name under a suffix the brand doesn't list (google.as, amazon.cn)
  brand_in_path            a brand token appears only in the path of an unrelated domain (evil.top/paypal/login)

Nothing is reported when the eTLD+1 is one of the brand's official domains, or is on the allowlist
(well-established domains are not look-alikes, even if their name resembles a brand).
"""
import csv
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .normalize import skeleton, osa_distance, _label_to_unicode
from . import lists

ROOT = Path(__file__).resolve().parents[2]
BRANDS = ROOT / "shared" / "brands" / "brand_list.csv"
SUBSTRING_MIN = 6     # tokens this long may also match inside a longer word (hdfcbankverify)
TYPO1_MIN = 6         # edit distance 1 allowed from this length (paypall, flipkrat)


@dataclass(frozen=True)
class Brand:
    brand_id: str
    name: str
    category: str
    official: tuple
    tokens: tuple           # (skeleton, raw length, exact_only, raw) per token


@lru_cache(maxsize=1)
def load_brands():
    rows = [l for l in BRANDS.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
    out = []
    for r in csv.DictReader(rows):
        out.append(Brand(r["brand_id"], r["name"], r["category"], tuple(r["official"].split()),
                         tuple((skeleton(t.lstrip("=")), len(t.lstrip("=")), t.startswith("="), t.lstrip("="))
                               for t in r["tokens"].split())))
    return tuple(out)


def is_official(brand, etld1):
    return any(etld1 == d or (d.startswith(".") and etld1.endswith(d)) for d in brand.official)


def _parts(s):
    """Split a skeleton label on hyphens, dots and digits that are not confusable letters."""
    return [p for p in re.split(r"[-_.]+", s) if p]


def _label_hit(label_skel, tok):
    """Does a registrable label imitate this token?  tok = (skeleton, raw length, exact_only)"""
    token, n, exact, _ = tok
    if label_skel == token:
        return "same_name"
    parts = _parts(label_skel)
    if token in parts:
        return "brand_plus_words"
    if exact:
        return None
    if n >= SUBSTRING_MIN and token in label_skel:
        return "brand_plus_words"
    if n >= TYPO1_MIN:
        for p in parts + ([label_skel] if len(parts) > 1 else []):
            if abs(len(p) - len(token)) <= 1 and osa_distance(p, token, cap=1) == 1:
                return "typo"
    return None


def _sub_hit(sub_skel, tok):
    token, n, exact, _ = tok
    return sub_skel == token or token in _parts(sub_skel) or (not exact and n >= SUBSTRING_MIN and token in sub_skel)


def match(info):
    """Return a list of findings: dicts {check, brand_id, brand, how, part}."""
    if not info.valid or info.is_ip:
        return []
    if lists.is_allowlisted(info):
        return []
    found = []
    label_skel = skeleton(_label_to_unicode(info.label)) if info.label else ""
    sub_labels = [skeleton(_label_to_unicode(l)) for l in info.subdomain.split(".") if l]
    path_words = {skeleton(w) for w in re.split(r"[^a-z0-9]+", (info.path + " " + info.query).lower()) if w}
    for b in load_brands():
        if is_official(b, info.etld1):
            continue
        for tok in b.tokens:
            how = _label_hit(label_skel, tok) if label_skel else None
            if how == "same_name" and info.label == tok[3] and not info.punycode:
                # plain brand name under another suffix (google.as, amazon.cn): often the brand's own
                # country site, sometimes a squat. Not proof of a look-alike, so a weaker check.
                found.append({"check": "brand_other_tld", "brand_id": b.brand_id, "brand": b.name,
                              "how": how, "part": info.etld1})
                break
            if how:
                found.append({"check": "brand_lookalike_domain", "brand_id": b.brand_id, "brand": b.name,
                              "how": how, "part": info.etld1})
                break
            if any(_sub_hit(s, tok) for s in sub_labels):
                found.append({"check": "brand_in_subdomain", "brand_id": b.brand_id, "brand": b.name,
                              "how": "subdomain", "part": info.subdomain})
                break
            if tok[1] >= 4 and tok[0] in path_words:
                found.append({"check": "brand_in_path", "brand_id": b.brand_id, "brand": b.name,
                              "how": "path", "part": tok[0]})
                break
    # the strongest finding first; one finding per brand
    order = {"brand_lookalike_domain": 0, "brand_in_subdomain": 1, "brand_other_tld": 2, "brand_in_path": 3}
    return sorted(found, key=lambda f: order[f["check"]])
