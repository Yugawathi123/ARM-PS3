"""Derive shared/unicode/confusables_skeleton.tsv from Unicode's confusables.txt (UTS #39).

The derived table is what Python (core/url/normalize.py) and Kotlin both load, so the skeleton is
computed from one file. Each line: source code point (hex) TAB target code points (hex, space-separated).
The mapping is closed (applied until it no longer changes), so a single lookup per character is enough.

Run: .venv/bin/python ml/url_model/build_confusables.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "ml" / "data" / "raw" / "unicode" / "confusables.txt"
OUT = ROOT / "shared" / "unicode" / "confusables_skeleton.tsv"


def main():
    raw = SRC.read_text(encoding="utf-8-sig")
    version = next(l for l in raw.splitlines() if l.startswith("# Date:")).split(":", 1)[1].strip()
    table = {}
    for line in raw.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        src, tgt = [p.strip() for p in line.split(";")[:2]]
        table[int(src, 16)] = [int(x, 16) for x in tgt.split()]

    def close(seq, depth=0):
        out = []
        for cp in seq:
            if cp in table and table[cp] != [cp] and depth < 8:
                out += close(table[cp], depth + 1)
            else:
                out.append(cp)
        return out

    closed = {k: close(v) for k, v in table.items()}
    changed = sum(closed[k] != table[k] for k in table)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(f"# Derived from Unicode confusables.txt ({version}) by ml/url_model/build_confusables.py\n")
        f.write("# Unicode terms of use: https://www.unicode.org/terms_of_use.html\n")
        for k in sorted(closed):
            f.write(f"{k:04X}\t{' '.join(f'{c:04X}' for c in closed[k])}\n")
    print(f"{len(closed)} mappings ({changed} changed by closure) -> {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    sys.exit(main())
