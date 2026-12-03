"""Offline threat-feed Bloom filter (arch 4.2). Lookup never touches the network.

Keys (built by ml/url_model/build_feed_bloom.py):
  "u:" + canon            the exact phishing URL (host_ascii + path + ?query, no scheme, no www., no trailing /)
  "u:" + canon w/o query  the same URL without its query string (not for a bare homepage of a known-good domain)
  "h:" + host_ascii       the whole host, ONLY when the host belongs to the phisher (never a shared platform,
                          shortener or a domain that also hosts benign pages)

Hashing (Kotlin must match): d = SHA-256(key, UTF-8); h1 = big-endian uint64 of d[0:8];
h2 = big-endian uint64 of d[8:16] | 1; bit i = ((h1 + i*h2) mod 2^64) mod m, for i in 0..k-1.
File: b"YBF1", k (uint32 BE), m bits (uint64 BE), n keys (uint64 BE), then ceil(m/8) bytes, bit j = byte j>>3,
mask 1 << (j & 7).
"""
import hashlib
import math
import struct

MAGIC = b"YBF1"
MASK64 = (1 << 64) - 1


def _hashes(key):
    d = hashlib.sha256(key.encode("utf-8")).digest()
    return int.from_bytes(d[0:8], "big"), int.from_bytes(d[8:16], "big") | 1


class Bloom:
    def __init__(self, m, k, bits=None, n=0):
        self.m, self.k, self.n = m, k, n
        self.bits = bytearray(bits) if bits is not None else bytearray((m + 7) // 8)

    @classmethod
    def for_capacity(cls, n, fp_rate):
        m = max(64, math.ceil(-n * math.log(fp_rate) / (math.log(2) ** 2)))
        k = max(1, round(m / max(n, 1) * math.log(2)))
        return cls(m, k)

    def _idx(self, key):
        h1, h2 = _hashes(key)
        return [((h1 + i * h2) & MASK64) % self.m for i in range(self.k)]

    def add(self, key):
        for j in self._idx(key):
            self.bits[j >> 3] |= 1 << (j & 7)
        self.n += 1

    def __contains__(self, key):
        return all(self.bits[j >> 3] >> (j & 7) & 1 for j in self._idx(key))

    def expected_fp_rate(self):
        return (1 - math.exp(-self.k * self.n / self.m)) ** self.k

    def save(self, path):
        with open(path, "wb") as f:
            f.write(MAGIC + struct.pack(">IQQ", self.k, self.m, self.n) + bytes(self.bits))

    @classmethod
    def load(cls, path):
        data = open(path, "rb").read()
        assert data[:4] == MAGIC, "not a YUGA bloom file"
        k, m, n = struct.unpack(">IQQ", data[4:24])
        return cls(m, k, data[24:], n)


def url_keys(info):
    """Lookup keys for a parsed URL (core.url.normalize.UrlInfo)."""
    if not info.valid:
        return []
    base = info.host_ascii + info.path
    keys = ["u:" + info.canon]
    if info.query:
        keys.append("u:" + base)
    keys.append("h:" + info.host_ascii)
    return keys


def lookup(bloom, info):
    """Return the first matching key kind ('url' or 'host'), or None."""
    for key in url_keys(info):
        if key in bloom:
            return "host" if key.startswith("h:") else "url"
    return None
