"""Rule engine v2 (arch 4.2): severity-based rules from shared/rules/*.yaml.

Signals are dicts:
  {"id", "detector": "rules", "severity": "low|medium|critical", "fact", "span": [start, end] | None, "url": str | None}
A rule never returns a probability (arch principle 3). The policy (Phase 4) decides the verdict.
"""
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

from core.deobfuscate import deobfuscate
from core.normalizer import normalize, extract_urls
from core.url import normalize as urlnorm, lists, brands
from core.url.bloom import lookup as bloom_lookup

ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = ROOT / "shared" / "rules"
_FRAG = re.compile(r"\{([A-Z_]+)\}")
SEVERITIES = ("low", "medium", "critical")
STANDARD_PORTS = {80, 443}


@dataclass
class Link:
    raw: str
    info: urlnorm.UrlInfo
    official: bool          # allowlisted eTLD+1, or an official domain of a listed brand


@dataclass
class MessageRule:
    id: str
    severity: str
    fact: str
    all: list = field(default_factory=list)
    any: list = field(default_factory=list)
    none: list = field(default_factory=list)
    link: str | None = None
    tests: dict = field(default_factory=dict)
    computed: str | None = None     # "disguised_text": decided by core/deobfuscate.py, not by a regex


def _expand(pattern, frags, depth=0):
    if depth > 5:
        raise ValueError("fragment nesting too deep: " + pattern)
    out = _FRAG.sub(lambda m: frags[m.group(1)] if m.group(1) in frags else m.group(0), pattern)
    return _expand(out, frags, depth + 1) if _FRAG.search(out) and out != pattern else out


def _compile(pattern, frags):
    return re.compile(_expand(pattern, frags), re.IGNORECASE)


def is_official(info):
    if not info.valid or info.is_ip:
        return False
    return lists.is_allowlisted(info) or any(brands.is_official(b, info.etld1) for b in brands.load_brands())


def extract_links(text):
    """Links in a message, defanged first (hxxp, [.]) so obfuscated links are still found."""
    out = []
    for raw in extract_urls(urlnorm.defang(text))[:10]:
        info = urlnorm.parse(raw)
        out.append(Link(raw, info, is_official(info)))
    return out


class RuleEngine:
    def __init__(self, rules_dir=RULES_DIR):
        m = yaml.safe_load(open(Path(rules_dir) / "message_rules.yaml", encoding="utf-8"))
        u = yaml.safe_load(open(Path(rules_dir) / "url_rules.yaml", encoding="utf-8"))
        self.version = {"message_rules": m["version"], "url_rules": u["version"]}
        frags = m["fragments"]
        self.negations = [_compile(p, frags) for p in m["negations"]]
        self.rules = []
        for r in m["rules"]:
            assert r["severity"] in SEVERITIES, r["id"]
            self.rules.append(MessageRule(
                id=r["id"], severity=r["severity"], fact=r["fact"],
                all=[_compile(p, frags) for p in r.get("all", [])],
                any=[_compile(p, frags) for p in r.get("any", [])],
                none=[_compile(p, frags) for p in r.get("none", [])],
                link=r.get("link"), tests=r.get("tests", {}), computed=r.get("computed")))
            assert r.get("computed") in (None, "disguised_text"), r["id"]
        self.url_checks = {c["id"]: c for c in u["checks"]}
        for c in u["checks"]:
            assert c["severity"] in SEVERITIES, c["id"]
        self.suspicious_tlds = set(u["suspicious_tlds"])
        self.url_keywords = u["url_keywords"]

    # ---------------- messages ----------------
    def blank_negations(self, text):
        chars = list(text)
        for rx in self.negations:
            for m in rx.finditer(text):
                for i in range(m.start(), m.end()):
                    chars[i] = " "
        return "".join(chars)

    def message_signals(self, text, links=None):
        text = normalize(text)
        links = extract_links(text) if links is None else links
        d = deobfuscate(text)             # same length: spans in d.clean are spans in text
        t = self.blank_negations(d.clean)
        has_link = bool(links)
        has_unofficial = any(not l.official for l in links)
        out = []
        for r in self.rules:
            if r.link == "any" and not has_link:
                continue
            if r.link == "unofficial" and not has_unofficial:
                continue
            if r.computed == "disguised_text":
                if d.homoglyph_words >= 1 or d.leet_words >= 3:
                    out.append({"id": r.id, "detector": "rules", "severity": r.severity, "fact": r.fact,
                                "span": d.span, "url": None})
                continue
            spans = []
            ok = True
            for rx in r.all:
                m = rx.search(t)
                if not m:
                    ok = False
                    break
                spans.append(m.span())
            if not ok:
                continue
            if r.any:
                hit = next((m for m in (rx.search(t) for rx in r.any) if m), None)
                if not hit:
                    continue
                spans.append(hit.span())
            if any(rx.search(t) for rx in r.none):
                continue
            span = [min(s for s, _ in spans), max(e for _, e in spans)] if spans else None
            out.append({"id": r.id, "detector": "rules", "severity": r.severity, "fact": r.fact,
                        "span": span, "url": None})
        return out

    # ---------------- URLs ----------------
    def _url_signal(self, cid, info, **kw):
        c = self.url_checks[cid]
        fact = c["fact"].format(etld1=info.etld1, host=info.host, brand=kw.get("brand", ""))
        return {"id": cid, "detector": "rules", "severity": c["severity"], "fact": fact, "span": None,
                "url": info.raw, **({"brand_id": kw["brand_id"]} if "brand_id" in kw else {})}

    def _lookalike_corroborated(self, info, f):
        """A domain built on a brand name is CRITICAL only with corroboration: the brand is spelled with look-alike
        characters (c0inbase, amaz0n, Cyrillic letters), or the rest of the host has a credential/action word
        (login, verify, kyc ...), or the domain ends in a suspicious TLD. Without it (apple-studies.com,
        9to5google.com, microsort.com) it is MEDIUM: measured on all 294k labelled URLs, critical 253 phishing vs
        3 benign, medium 836 vs 35 (docs/EVALUATION_NOTES.md 5.5)."""
        tld = info.host_ascii.rsplit(".", 1)[-1] if "." in info.host_ascii else ""
        if tld in self.suspicious_tlds or info.punycode or info.mixed_script:
            return True
        raws = [t[3] for b in brands.load_brands() if b.brand_id == f["brand_id"] for t in b.tokens]
        if f["how"] == "brand_plus_words" and not any(r and r in info.label for r in raws):
            return True     # matched only through the confusable skeleton: deliberately disguised spelling
        rest = info.label
        for r in raws:
            if r:
                rest = rest.replace(r, "-")
        rest += "." + info.subdomain
        return any(k in rest for k in self.url_keywords)

    def url_signals(self, info, feed=None):
        if not info.valid:
            return []
        out = []
        if feed is not None and bloom_lookup(feed, info):
            out.append(self._url_signal("url.feed_hit", info))
        for f in brands.match(info)[:1]:
            cid = "url." + f["check"]
            if cid == "url.brand_lookalike_domain" and not self._lookalike_corroborated(info, f):
                cid = "url.brand_name_in_domain"
            out.append(self._url_signal(cid, info, brand=f["brand"], brand_id=f["brand_id"]))
        if info.mixed_script:
            out.append(self._url_signal("url.mixed_script_host", info))
        if info.is_ip:
            out.append(self._url_signal("url.ip_host", info))
        if info.userinfo:
            out.append(self._url_signal("url.userinfo", info))
        tld = info.host_ascii.rsplit(".", 1)[-1] if "." in info.host_ascii else ""
        if tld in self.suspicious_tlds and not is_official(info):
            low = (info.host + info.path + "?" + info.query).lower()
            if any(k in low for k in self.url_keywords):
                out.append(self._url_signal("url.suspicious_tld_keyword", info))
            else:
                out.append(self._url_signal("url.suspicious_tld", info))
        if lists.is_shortener(info):
            out.append(self._url_signal("url.shortener", info))
        if lists.is_user_content(info):
            out.append(self._url_signal("url.user_content_host", info))
        if info.punycode and not info.mixed_script and not any(s["id"] == "url.brand_lookalike_domain" for s in out):
            out.append(self._url_signal("url.punycode_host", info))
        if info.unwrapped_from:
            out.append(self._url_signal("url.redirect_wrapper", info))
        if info.bad_port or (info.port is not None and info.port not in STANDARD_PORTS):
            out.append(self._url_signal("url.nonstandard_port", info))
        return out


@lru_cache(maxsize=1)
def default_engine():
    return RuleEngine()
