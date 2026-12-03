"""Versioned domain lists from shared/: shorteners, user-content platforms, and the eTLD+1 allowlist."""
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LISTS = ROOT / "shared" / "lists"
ALLOWLIST = ROOT / "shared" / "allowlist" / "etld1_allowlist.txt"


def _read(path):
    if not Path(path).exists():
        return frozenset()
    return frozenset(l.strip().lower() for l in Path(path).read_text(encoding="utf-8").splitlines()
                     if l.strip() and not l.startswith("#"))


@lru_cache(maxsize=None)
def shorteners():
    return _read(LISTS / "shorteners.txt")


@lru_cache(maxsize=None)
def user_content_hosts():
    return _read(LISTS / "user_content_hosts.txt")


@lru_cache(maxsize=None)
def allowlist():
    return _read(ALLOWLIST)


def _host_matches(host, entries):
    return any(host == e or host.endswith("." + e) for e in entries)


def is_shortener(info):
    return info.etld1 in shorteners() or info.host_ascii in shorteners()


def is_user_content(info):
    return _host_matches(info.host_ascii, user_content_hosts())


def is_allowlisted(info):
    """Exact eTLD+1 match (arch 4.3 row 4). Never true for shorteners, user-content platforms or IPs."""
    if not info.valid or info.is_ip or is_shortener(info) or is_user_content(info):
        return False
    return info.etld1 in allowlist()
