"""URL normaliser (arch §4.1 / §4.2). Pure, offline: never resolves DNS, never fetches a page.

parse(url) returns a UrlInfo with everything the URL detectors need:
  - defanged links repaired: hxxp://, [.], (.), {.}, [dot], [:]
  - redirect wrappers unwrapped from the query string (?url=, ?u=, ?q=, ?redirect=...) up to 3 levels,
    WITHOUT following any network redirect (shorteners stay unknown; they get their own signal)
  - host lower-cased, both forms kept: Unicode (punycode decoded) and ASCII (punycode encoded)
  - eTLD+1 via the Public Suffix List, private suffixes included (x.github.io is its own site)
  - confusable skeleton (Unicode TS #39) of the host, for look-alike matching
  - canon: the form used by the lexical model and the feed filter (no scheme, no www., no trailing /)

The Kotlin port must give identical results; tests/test_url_normalize.py holds the reference cases.
"""
import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit, parse_qsl, unquote

import tldextract

ROOT = Path(__file__).resolve().parents[2]
CONFUSABLES = ROOT / "shared" / "unicode" / "confusables_skeleton.tsv"

_psl = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)

_DEFANG = [
    (re.compile(r"(?i)\bh(?:xx|\*\*|tt)p(s?)(?:\[:\]|:)//"), r"http\1://"),
    (re.compile(r"(?i)\bhxxp(s?)\b"), r"http\1"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.I), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[/\]"), "/"),
]
REDIRECT_KEYS = ("url", "u", "q", "target", "dest", "destination", "redirect", "redirect_uri", "redirect_url",
                 "redir", "next", "continue", "return", "returnurl", "link", "goto", "to", "out", "r")
MAX_UNWRAP = 3


@dataclass
class UrlInfo:
    raw: str                      # as found in the message
    url: str                      # after defanging and unwrapping
    scheme: str = ""
    host: str = ""                # Unicode form, lower-case, no trailing dot, no "www."
    host_ascii: str = ""          # punycode form
    port: int | None = None
    bad_port: bool = False
    userinfo: str = ""
    path: str = ""
    query: str = ""
    etld1: str = ""               # registrable domain (ASCII form), e.g. sbi.co.in, x.github.io
    suffix: str = ""              # public suffix (ASCII), e.g. co.in
    label: str = ""               # etld1 without the suffix, e.g. "sbi" (ASCII)
    subdomain: str = ""           # e.g. "secure.login" (ASCII)
    is_ip: bool = False
    punycode: bool = False        # host had an xn-- label or non-ASCII characters
    mixed_script: bool = False    # a host label mixes scripts (Latin + Cyrillic, ...)
    defanged: bool = False
    unwrapped_from: list = field(default_factory=list)   # wrapper URLs that were peeled off
    canon: str = ""               # host_ascii + path + ?query   (lexical model + feed key)
    valid: bool = True


def defang(s):
    out = s
    for rx, rep in _DEFANG:
        out = rx.sub(rep, out)
    return out


@lru_cache(maxsize=1)
def _confusables():
    table = {}
    for line in CONFUSABLES.read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        src, tgt = line.split("\t")
        table[int(src, 16)] = "".join(chr(int(x, 16)) for x in tgt.split())
    return table


def skeleton(s):
    """UTS #39 skeleton (NFD, map confusables, NFD), then lower-cased so 0->O->o and I->l compare equal."""
    t = _confusables()
    s = unicodedata.normalize("NFD", s)
    s = "".join(t.get(ord(c), c) for c in s)
    return unicodedata.normalize("NFD", s).lower()


def _label_to_unicode(label):
    if label.startswith("xn--"):
        try:
            return label[4:].encode("ascii").decode("punycode")
        except (UnicodeError, ValueError):
            return label
    return label


def _label_to_ascii(label):
    if all(ord(c) < 128 for c in label):
        return label
    try:
        return "xn--" + label.encode("punycode").decode("ascii")
    except UnicodeError:
        return label


def _script(c):
    name = unicodedata.name(c, "")
    return name.split(" ")[0] if name else ""


def _mixed(label):
    scripts = {_script(c) for c in label if c.isalpha()}
    return len(scripts) > 1


def _split(u):
    """urlsplit with a default scheme; returns None when the URL cannot be parsed."""
    u = u.strip()
    has_scheme = re.match(r"(?i)^[a-z][a-z0-9+.-]*://", u) is not None
    try:
        p = urlsplit(u if has_scheme else "http://" + u)
        _ = p.port          # raises ValueError on a non-numeric / out-of-range port
        return p, False
    except ValueError:
        try:
            return urlsplit(u if has_scheme else "http://" + u), True
        except ValueError:
            return None, True


def _unwrap_target(query):
    for k, v in parse_qsl(query, keep_blank_values=False):
        if k.lower() in REDIRECT_KEYS:
            v = unquote(v).strip()
            if re.match(r"(?i)^(?:https?://|www\.)\S+", v):
                return v
    return None


def parse(raw):
    url = defang(raw.strip())
    info = UrlInfo(raw=raw, url=url, defanged=(url != raw.strip()))
    for _ in range(MAX_UNWRAP + 1):
        p, bad_port = _split(url)
        if p is None:
            info.valid = False
            return info
        target = _unwrap_target(p.query) if len(info.unwrapped_from) < MAX_UNWRAP else None
        if not target:
            break
        info.unwrapped_from.append(url)
        url = target
    info.url = url
    info.scheme = p.scheme.lower()
    info.bad_port = bad_port
    info.port = None if bad_port else p.port
    netloc = p.netloc
    info.userinfo = netloc.rsplit("@", 1)[0] if "@" in netloc else ""
    try:
        host = (p.hostname or "").lower().rstrip(".")
    except ValueError:
        host = ""
    if not host:
        info.valid = False
        return info
    if host.startswith("www."):
        host = host[4:]
    labels = host.split(".")
    uni = [_label_to_unicode(l) for l in labels]
    asc = [_label_to_ascii(l) for l in labels]
    info.host = ".".join(uni)
    info.host_ascii = ".".join(asc)
    info.punycode = any(l.startswith("xn--") for l in asc)
    info.mixed_script = any(_mixed(l) for l in uni)
    try:
        ipaddress.ip_address(host.strip("[]"))
        info.is_ip = True
    except ValueError:
        info.is_ip = _looks_like_int_ip(host)
    if not info.is_ip:
        e = _psl(info.host_ascii)
        info.suffix = e.suffix
        info.etld1 = e.top_domain_under_public_suffix or info.host_ascii
        info.label = e.domain if e.suffix else info.host_ascii
        info.subdomain = e.subdomain
    else:
        info.etld1 = info.host_ascii
    info.path = p.path.rstrip("/")
    info.query = p.query
    info.canon = info.host_ascii + info.path + ("?" + info.query if info.query else "")
    return info


def _looks_like_int_ip(host):
    # http://3232235777/ or http://0xC0A80001/ are IPs too
    return re.fullmatch(r"(?:0x[0-9a-f]+|\d{8,10})", host) is not None


def osa_distance(a, b, cap=3):
    """Optimal-string-alignment (Damerau) distance, stops early above cap."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > cap:
            return cap + 1
        prev2, prev = prev, cur
    return prev[-1]
