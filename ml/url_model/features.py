"""Lexical URL features. Shared by training, export and the Python engine (core/detectors.py).
The Kotlin port is android/.../UrlFeatures.kt; parity is checked by the export script."""
import math
import ipaddress
from collections import Counter
from urllib.parse import urlparse

import tldextract

# offline-safe: uses the bundled public-suffix snapshot, no network calls
_tld = tldextract.TLDExtract(suffix_list_urls=())

KEYWORDS = [
    "login", "verify", "update", "secure", "account",
    "bank", "signin", "confirm", "password", "wallet",
    "payment", "suspend", "recover", "validate"
]

SUSPICIOUS_TLDS = (".xyz", ".top", ".club", ".work", ".click", ".gq", ".tk", ".ml")


def extract_features(url):
    raw = str(url).strip()
    parsed = urlparse(raw if "://" in raw else "http://" + raw)

    host = (parsed.hostname or "").lower()
    if host.startswith("www."):          # remove the www shortcut
        host = host[4:]
    path = (parsed.path or "").rstrip("/")   # "/" and "" must look identical
    query = parsed.query or ""

    # canonical form: no scheme, no www
    canon = host + path + (("?" + query) if query else "")
    canon_l = canon.lower()

    try:
        ipaddress.ip_address(host)
        is_ip = 1
    except ValueError:
        is_ip = 0

    try:
        has_port = int(parsed.port is not None)
    except ValueError:
        has_port = 1

    ext = _tld(host)
    sub_labels = [s for s in ext.subdomain.split(".") if s]
    domain_label = ext.domain or host

    counts = Counter(domain_label)
    entropy = -sum(
        (c / len(domain_label)) * math.log2(c / len(domain_label))
        for c in counts.values()
    ) if domain_label else 0

    return {
        "url_length": len(canon),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "dot_count": host.count("."),
        "hyphen_count": canon.count("-"),
        "host_hyphen_count": host.count("-"),
        "at_count": canon.count("@"),
        "question_count": canon.count("?"),
        "equal_count": canon.count("="),
        "digit_count": sum(c.isdigit() for c in canon),
        "digit_ratio": sum(c.isdigit() for c in canon) / max(len(canon), 1),
        "special_count": sum(not c.isalnum() for c in canon),
        "subdomain_count": len(sub_labels),
        "ip_address": is_ip,
        "host_entropy": entropy,
        "has_punycode": int("xn--" in host),
        "has_non_ascii": int(any(ord(c) > 127 for c in host)),
        "has_double_slash_path": int("//" in path),
        "has_port": has_port,
        "suspicious_tld": int(host.endswith(SUSPICIOUS_TLDS)),
        **{f"keyword_{w}": int(w in canon_l) for w in KEYWORDS},
    }
