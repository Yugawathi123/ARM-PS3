"""Exact and near-duplicate grouping.

Every item gets a group id. Items in the same group are copies or near-copies (same template with
different numbers, links or a few words changed), so a group must never be split across train / val /
test, otherwise the test score measures memory, not generalisation.

Near-duplicates: MinHash over character 5-gram shingles of the dedup key, banded LSH to find candidate
pairs, then the exact Jaccard similarity confirms a pair at >= threshold. Groups = connected components.
"""
import hashlib

import numpy as np

_P = (1 << 61) - 1


class UnionFind:
    def __init__(self, n):
        self.p = list(range(n))

    def find(self, x):
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[max(ra, rb)] = min(ra, rb)


def shingles(s, k=5):
    s = f" {s} "
    if len(s) <= k:
        return {s}
    return {s[i:i + k] for i in range(len(s) - k + 1)}


def _h64(x):
    return int.from_bytes(hashlib.blake2b(x.encode("utf-8"), digest_size=8).digest(), "little") % _P


def group_ids(keys, threshold=0.8, num_perm=64, bands=16, seed=7):
    """keys: list of dedup keys. Returns a list of group ids (int, = smallest member index)."""
    n = len(keys)
    uf = UnionFind(n)

    # 1. exact duplicates of the key
    first = {}
    for i, k in enumerate(keys):
        if k in first:
            uf.union(first[k], i)
        else:
            first[k] = i

    # 2. near duplicates among the unique keys
    uniq = list(first.items())
    rng = np.random.default_rng(seed)
    # (a*h + b) mod 2^64 with odd a: numpy uint64 arithmetic wraps, which is a valid hash family here
    a = (rng.integers(1, 2**62, num_perm, dtype=np.uint64) * np.uint64(2) + np.uint64(1))[:, None]
    b = rng.integers(0, 2**62, num_perm, dtype=np.uint64)[:, None]
    sh = [shingles(k) for k, _ in uniq]
    sig = np.empty((len(uniq), num_perm), dtype=np.uint64)
    with np.errstate(over="ignore"):
        for r, s in enumerate(sh):
            hv = np.fromiter((_h64(x) for x in s), dtype=np.uint64, count=len(s))[None, :]
            sig[r] = (a * hv + b).min(axis=1)
    rows = num_perm // bands
    buckets = {}
    for r in range(len(uniq)):
        for band in range(bands):
            key = (band, sig[r, band * rows:(band + 1) * rows].tobytes())
            buckets.setdefault(key, []).append(r)
    checked = set()
    for members in buckets.values():
        if len(members) < 2 or len(members) > 500:
            continue
        for i in range(len(members)):
            for j in range(i + 1, len(members)):
                x, y = members[i], members[j]
                if (x, y) in checked:
                    continue
                checked.add((x, y))
                inter = len(sh[x] & sh[y])
                if inter / (len(sh[x]) + len(sh[y]) - inter) >= threshold:
                    uf.union(uniq[x][1], uniq[y][1])
    return [uf.find(i) for i in range(n)]
