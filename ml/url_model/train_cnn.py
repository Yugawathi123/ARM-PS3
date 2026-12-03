"""Train the URL lexical model v2: phishing vs benign, char-CNN on the canonical URL.

Input string = core.url.normalize.parse(url).canon  (punycode host, no scheme, no www., no trailing /,
redirect wrappers unwrapped). Data: ml/data/processed/urls.jsonl (Phase 2, domain-grouped, time-split test).

Sample weights (the two biases found in the audit):
  - per-domain cap: a registrable domain contributes at most DOMAIN_CAP rows' worth of weight, so q-r.to,
    ead.me and bit.ly (thousands of phishing rows each) cannot teach "shortener = phishing"
  - (kind x label) balance: homepage/deep x phishing/benign cells get equal total weight, so "has a path"
    carries no label information by itself (the old model learned exactly that)
Writes ml/models/url_v2/{model.pt, spec.json, logits.npz, train_log.txt}
Run: .venv/bin/python ml/url_model/train_cnn.py
"""
import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import torch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.paths import DATA_PROCESSED, MODELS                      # noqa: E402
from ml.common.charcnn import encode, build_vocab, save_spec    # noqa: E402
from ml.common import fit                                       # noqa: E402
from core.url.normalize import parse                            # noqa: E402

OUT = MODELS / "url_v2"
SPEC = {"name": "yuga-url-charcnn", "version": "2.0.0", "max_len": 192, "map_digits": True, "digit_run_cap": 6,
        "input": "core.url.normalize.parse(url).canon", "pad_id": 0, "unk_id": 1, "vocab_min_count": 5}
MODEL_KW = dict(emb=32, c1=128, k1=5, branches=(3, 5, 7), c2=128, dropout=0.3)
DOMAIN_CAP = 20


def canon(url):
    i = parse(url)
    return i.canon if i.valid else url.strip().lower()


def weights(rows):
    per_group = Counter(r["group"] for r in rows)
    w = np.array([min(1.0, DOMAIN_CAP / per_group[r["group"]]) for r in rows])
    cells = [(r["kind"], r["label"]) for r in rows]
    tot = Counter()
    for c, x in zip(cells, w):
        tot[c] += x
    target = sum(tot.values()) / len(tot)
    return (w * np.array([target / tot[c] for c in cells])).astype(np.float32), \
        {f"{k[0]}|{k[1]}": round(v, 1) for k, v in tot.items()}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    logf = open(OUT / "train_log.txt", "w")

    def log(s):
        print(s)
        logf.write(s + "\n")
        logf.flush()

    rows = [json.loads(l) for l in open(DATA_PROCESSED / "urls.jsonl", encoding="utf-8")]
    for r in rows:
        r["canon"] = canon(r["url"])
    tr = [r for r in rows if r["split"] == "train"]
    spec = dict(SPEC)
    spec["vocab"] = build_vocab([r["canon"] for r in tr], SPEC["vocab_min_count"], SPEC["map_digits"])
    log(f"vocab: {len(spec['vocab'])} code points")

    def arrays(split):
        sub = [r for r in rows if r["split"] == split]
        X = np.array([encode(r["canon"], spec) for r in sub], dtype=np.int64)
        y = np.array([1 if r["label"] == "phishing" else 0 for r in sub], dtype=np.float32)
        return sub, X, y

    tr, Xtr, ytr = arrays("train")
    va, Xva, yva = arrays("val")
    te, Xte, yte = arrays("test_time")
    w, cell_before = weights(tr)
    log(f"train {len(tr)}  val {len(va)}  test_time {len(te)}; capped weight per cell before balancing {cell_before}")

    model, best = fit.train(Xtr, ytr, w, Xva, yva, len(spec["vocab"]), MODEL_KW, epochs=12, bs=512, lr=2e-3,
                            patience=3, log=log)
    torch.save({"state_dict": model.state_dict(), "cfg": model.cfg}, OUT / "model.pt")
    save_spec(spec, OUT / "spec.json")
    np.savez(OUT / "logits.npz",
             val=fit.logits(model, Xva), val_y=yva, val_id=np.array([r["id"] for r in va]),
             test=fit.logits(model, Xte), test_y=yte, test_id=np.array([r["id"] for r in te]))
    log(f"best val loss {best:.4f}; saved to {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
