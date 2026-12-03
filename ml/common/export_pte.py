"""Export a trained char-CNN (message or URL) to an ExecuTorch .pte with the XNNPACK backend.

Runs in the ExecuTorch env (torch 2.13):  ~/et-env/bin/python ml/common/export_pte.py --model message_v2
Input  ml/models/<model>/{model.pt, spec.json, calibration.json}
Output artifacts/android/<model>.pte and artifacts/android/<model>.json (preprocessing spec + calibration +
thresholds + sha256 of the .pte: everything the app needs to reproduce the Python score)

The exported program: ids int64 (1, max_len) -> (logit float32 (1,), attribution float32 (1, max_len)).
fp32, no quantisation: the models are ~0.3M parameters (~1 MB), so int8 would save little and cost parity.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

import torch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ml.common.charcnn import CharCNN, ExportWrapper, n_params     # noqa: E402

MODELS = ROOT / "ml" / "models"
OUT = ROOT / "artifacts" / "android"


def load(name):
    ck = torch.load(MODELS / name / "model.pt", map_location="cpu", weights_only=True)
    cfg = dict(ck["cfg"])
    m = CharCNN(cfg.pop("vocab_size"), **cfg)
    m.load_state_dict(ck["state_dict"])
    return m.eval()


def export(name):
    from executorch.backends.xnnpack.partition.xnnpack_partitioner import XnnpackPartitioner
    from executorch.exir import to_edge_transform_and_lower

    spec = json.load(open(MODELS / name / "spec.json", encoding="utf-8"))
    cal = json.load(open(MODELS / name / "calibration.json"))
    model = ExportWrapper(load(name)).eval()
    example = (torch.ones(1, spec["max_len"], dtype=torch.long),)
    ep = torch.export.export(model, example, strict=True)
    prog = to_edge_transform_and_lower(ep, partitioner=[XnnpackPartitioner()]).to_executorch()
    OUT.mkdir(parents=True, exist_ok=True)
    pte = OUT / f"{name}.pte"
    pte.write_bytes(prog.buffer)
    sha = hashlib.sha256(prog.buffer).hexdigest()
    meta = {k: v for k, v in spec.items()}
    meta.update({"temperature": cal["temperature"], "thresholds": cal["thresholds"],
                 "score": "sigmoid(logit / temperature)", "params": n_params(model.model),
                 "bias": float(model.model.head.bias.item()),
                 "receptive_radius": [k // 2 + model.model.cfg["k1"] // 2 for k in model.model.cfg["branches"]],
                 "pte": pte.name, "pte_sha256": sha, "backend": "XNNPACK fp32",
                 "outputs": ["logit (1,)", "attribution (1,max_len): per-position share of logit - bias"]})
    json.dump(meta, open(OUT / f"{name}.json", "w", encoding="utf-8"), indent=1)
    print(f"{name}: {pte.relative_to(ROOT)} {len(prog.buffer) / 1e6:.2f} MB sha256 {sha[:16]}  params {meta['params']:,}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True, nargs="+")
    for n in ap.parse_args().model:
        export(n)
