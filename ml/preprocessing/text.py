"""Text normalisation shared by the data pipeline (and, from Phase 3, by training and core/).

normalize()   = what the detector sees. Kept identical to core/normalizer.normalize so data
                and serving agree (checked by tests/test_preprocessing.py).
dedup_key()   = a coarser form used only to find duplicates: case, digits, URLs and punctuation
                are folded so "Your OTP is 123456" and "Your OTP is 998877" count as the same message.
"""
import re
import unicodedata

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
_URL = re.compile(r"(?i)\b(?:https?://|www\.)\S+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}(?:/\S*)?")
_DIGITS = re.compile(r"\d+")
_NON_WORD = re.compile(r"[^\w ]+")
_WS = re.compile(r"\s+")


def normalize(raw):
    text = unicodedata.normalize("NFKC", str(raw)).translate(ZERO_WIDTH)
    return _WS.sub(" ", text).strip()


def dedup_key(raw):
    t = normalize(raw).lower()
    t = _URL.sub(" url ", t)
    t = _DIGITS.sub("0", t)
    t = _NON_WORD.sub(" ", t)
    return _WS.sub(" ", t).strip()


SCRIPTS = [("hi", 0x0900, 0x097F), ("bn", 0x0980, 0x09FF), ("pa", 0x0A00, 0x0A7F), ("gu", 0x0A80, 0x0AFF),
           ("or", 0x0B00, 0x0B7F), ("ta", 0x0B80, 0x0BFF), ("te", 0x0C00, 0x0C7F), ("kn", 0x0C80, 0x0CFF),
           ("ml", 0x0D00, 0x0D7F), ("arabic", 0x0600, 0x06FF)]


def script_of(text):
    """Dominant non-Latin Indic script code, or 'latin'. (Devanagari is reported as 'hi'; Marathi shares it.)"""
    counts = {}
    for ch in text:
        c = ord(ch)
        for code, lo, hi in SCRIPTS:
            if lo <= c <= hi:
                counts[code] = counts.get(code, 0) + 1
                break
    if not counts:
        return "latin"
    code, n = max(counts.items(), key=lambda kv: kv[1])
    return code if n >= 3 else "latin"
