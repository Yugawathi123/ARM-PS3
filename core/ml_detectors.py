"""The two char-CNN detectors for the Python reference engine. Same model, preprocessing, temperature and
thresholds as the exported .pte (parity: ml/eval/parity_test.py). Loaded lazily, once.

Each returns {"score": calibrated probability, "band": none|flag|high, "attribution": [...], "logit"} or raises.
"""
import json
from functools import lru_cache
from pathlib import Path

import torch

from ml.common.charcnn import CharCNN, encode, load_spec

ROOT = Path(__file__).resolve().parents[1]
MODELS = ROOT / "ml" / "models"
RESULTS = ROOT / "ml" / "eval" / "results"


class CharModel:
    def __init__(self, name, ece_path):
        ck = torch.load(MODELS / name / "model.pt", map_location="cpu", weights_only=True)
        cfg = dict(ck["cfg"])
        self.model = CharCNN(cfg.pop("vocab_size"), **cfg)
        self.model.load_state_dict(ck["state_dict"])
        self.model.eval()
        self.spec = load_spec(MODELS / name / "spec.json")
        cal = json.load(open(MODELS / name / "calibration.json"))
        self.T, self.thr = cal["temperature"], cal["thresholds"]
        self.name, self.version = self.spec["name"], self.spec["version"]
        res = json.load(open(RESULTS / f"{name}.json")) if (RESULTS / f"{name}.json").exists() else {}
        self.ece = ece_path(res)

    @torch.no_grad()
    def score(self, text):
        ids = torch.tensor([encode(text, self.spec)])
        z, a = self.model.forward_with_attr(ids)
        p = float(torch.sigmoid(z[0] / self.T))
        band = "high" if p >= self.thr["high"] else "flag" if p >= self.thr["flag"] else "none"
        n = sum(1 for i in ids[0] if i != 0)
        return {"score": p, "band": band, "logit": float(z[0]), "attribution": [float(x) for x in a[0][:n]]}


@lru_cache(maxsize=1)
def message_model():
    return CharModel("message_v2", lambda r: r.get("test", {}).get("flag", {}).get("ece"))


@lru_cache(maxsize=1)
def url_model():
    return CharModel("url_v2", lambda r: r.get("test_time", {}).get("flag", {}).get("ece"))
