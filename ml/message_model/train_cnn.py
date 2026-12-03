"""Train the message classifier v2: scam vs not_scam, char-CNN (< 5M params).

Input: ml/data/processed/messages.jsonl (Phase 2). Rows labelled `excluded` (generic spam) are not used.
Text = core.normalizer.normalize(text), encoded per ml/common/charcnn.encode.
Writes ml/models/message_v2/{model.pt, spec.json, logits.npz, train_log.txt}

Run: .venv/bin/python ml/message_model/train_cnn.py
Then: ml/message_model/calibrate.py
"""
import json
import os
import sys
from pathlib import Path

import numpy as np
import torch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.paths import DATA_PROCESSED, MODELS                      # noqa: E402
from ml.common.charcnn import encode, build_vocab, save_spec    # noqa: E402
from ml.common import fit                                       # noqa: E402
from core.normalizer import normalize                           # noqa: E402

OUT = MODELS / "message_v2"
SPEC = {"name": "yuga-message-charcnn", "version": "2.0.0", "max_len": 320, "map_digits": True, "digit_run_cap": 4,
        "input": "core.normalizer.normalize(text)", "pad_id": 0, "unk_id": 1, "vocab_min_count": 3}
MODEL_KW = dict(emb=48, c1=128, k1=5, branches=(3, 5, 7), c2=128, dropout=0.3)
SEED = int(os.environ.get("YUGA_SEED", "42"))   # training seed (default 42); other seeds only to measure variance
SYNTH_WEIGHT = 0.5      # synthetic/mixed rows count half: they are cleaner than real SMS (data card, known gaps)


def load():
    rows = [json.loads(l) for l in open(DATA_PROCESSED / "messages.jsonl", encoding="utf-8")]
    return [r for r in rows if r["label"] in ("scam", "not_scam")]


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    logf = open(OUT / "train_log.txt", "w")

    def log(s):
        print(s)
        logf.write(s + "\n")
        logf.flush()

    rows = load()
    for r in rows:
        r["norm"] = normalize(r["text"])
    tr = [r for r in rows if r["split"] == "train"]
    spec = dict(SPEC)
    spec["vocab"] = build_vocab([r["norm"] for r in tr], SPEC["vocab_min_count"], SPEC["map_digits"])
    log(f"vocab: {len(spec['vocab'])} code points")

    def arrays(split):
        sub = [r for r in rows if r["split"] == split]
        X = np.array([encode(r["norm"], spec) for r in sub], dtype=np.int64)
        y = np.array([1 if r["label"] == "scam" else 0 for r in sub], dtype=np.float32)
        return sub, X, y

    tr, Xtr, ytr = arrays("train")
    va, Xva, yva = arrays("val")
    te, Xte, yte = arrays("test")
    w = np.array([1.0 if r["origin"] == "real" else SYNTH_WEIGHT for r in tr], dtype=np.float32)
    log(f"train {len(tr)} (scam {int(ytr.sum())})  val {len(va)} (scam {int(yva.sum())})  "
        f"test {len(te)} (scam {int(yte.sum())})")

    model, best = fit.train(Xtr, ytr, w, Xva, yva, len(spec["vocab"]), MODEL_KW, epochs=20, bs=128, lr=2e-3,
                            patience=4, log=log, seed=SEED)
    torch.save({"state_dict": model.state_dict(), "cfg": model.cfg}, OUT / "model.pt")
    save_spec(spec, OUT / "spec.json")
    np.savez(OUT / "logits.npz",
             val=fit.logits(model, Xva), val_y=yva, val_id=np.array([r["id"] for r in va]),
             test=fit.logits(model, Xte), test_y=yte, test_id=np.array([r["id"] for r in te]))
    log(f"best val loss {best:.4f}; saved to {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
