"""Undo the two disguises the Phase 7 adversarial set found effective against the message checks:
look-alike letters from another alphabet ("Сongrаts" with Cyrillic С and а) and leetspeak ("3nt3r y0ur P1N").

deobfuscate(text) -> Deob(clean, homoglyph_words, leet_words, span)
  clean            same length in code points as `text` (every change is one character for one), so spans found
                   in `clean` point at the same characters of the original text
  homoglyph_words  words that mixed Latin letters with Cyrillic/Greek look-alikes (now mapped to Latin)
  leet_words       words whose digits were read as letters (0 counted unless at least 2 such words)
  span             [start, end) of the first changed word, code points, or None

Rules (mirrored exactly in Kotlin threat.v2.Deob; the JVM parity test checks it):
  - A "word" is a maximal run of ASCII letters, ASCII digits and code points U+0370-U+04FF (Greek, Cyrillic).
    Fixed ranges, not Unicode categories, so both languages split identically.
  - Look-alikes: in a word with at least 2 ASCII letters, every code point in U+0370-U+04FF whose Unicode
    confusable skeleton is one ASCII letter becomes that letter. A whole word in Cyrillic or Greek is real text
    in that language and is left alone.
  - Leetspeak: a word qualifies when it has at least 2 ASCII letters, no run of 3+ digits (amounts, codes), and a
    digit from LEET that is not the first or last character, with an ASCII letter on at least one side and a
    letter or LEET digit on both sides. Only when 2+ words in the message qualify are their LEET digits replaced
    (upper case if all the word's letters are upper case). One "Rs50" or "10am" alone is never touched.
"""
from dataclasses import dataclass
from functools import lru_cache

from core.url.normalize import _confusables

LEET = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t"}
LO, HI = 0x370, 0x4FF


@dataclass
class Deob:
    clean: str
    homoglyph_words: int
    leet_words: int
    span: list | None


@lru_cache(maxsize=1)
def homoglyphs():
    out = {}
    for cp, tgt in _confusables().items():
        if LO <= cp <= HI and len(tgt) == 1 and tgt.isascii() and tgt.isalpha():
            out[cp] = tgt
    return out


def _ascii_letter(c):
    return ("a" <= c <= "z") or ("A" <= c <= "Z")


def _word_char(c):
    return _ascii_letter(c) or ("0" <= c <= "9") or LO <= ord(c) <= HI


def _words(chars):
    i, n = 0, len(chars)
    while i < n:
        if _word_char(chars[i]):
            j = i
            while j < n and _word_char(chars[j]):
                j += 1
            yield i, j
            i = j
        else:
            i += 1


def _leet_candidate(w):
    if sum(_ascii_letter(c) for c in w) < 2:
        return False
    run = 0
    for c in w:
        run = run + 1 if "0" <= c <= "9" else 0
        if run >= 3:
            return False
    ok = lambda c: _ascii_letter(c) or c in LEET
    return any(w[i] in LEET and ok(w[i - 1]) and ok(w[i + 1]) and (_ascii_letter(w[i - 1]) or _ascii_letter(w[i + 1]))
               for i in range(1, len(w) - 1))


def deobfuscate(text):
    hg = homoglyphs()
    chars = list(text)                 # Python str: one item per code point
    n_hg, first, leet = 0, None, []
    for s, e in _words(chars):
        w = chars[s:e]
        if sum(_ascii_letter(c) for c in w) >= 2 and any(ord(c) in hg for c in w):
            for k in range(s, e):
                chars[k] = hg.get(ord(chars[k]), chars[k])
            n_hg += 1
            first = first or [s, e]
        if _leet_candidate(chars[s:e]):
            leet.append((s, e))
    if len(leet) < 2:
        leet = []
    for s, e in leet:
        upper = all(c.isupper() for c in chars[s:e] if _ascii_letter(c))
        for k in range(s, e):
            if chars[k] in LEET:
                chars[k] = LEET[chars[k]].upper() if upper else LEET[chars[k]]
    if first is None and leet:
        first = list(leet[0])
    return Deob("".join(chars), n_hg, len(leet), first)
