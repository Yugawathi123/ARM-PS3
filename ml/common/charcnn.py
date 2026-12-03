"""Character-level CNN shared by the message classifier and the URL lexical model.

Only depends on torch, so it imports in both the training env (.venv, torch 2.7) and the ExecuTorch export env
(~/et-env, torch 2.13).

Encoding (the preprocessing spec; Kotlin implements the same, see ml/preprocessing/CHAR_ENCODING.md):
  input string -> for each Unicode code point c:
     if c is an ASCII digit and map_digits: c = '0'
     if digit_run_cap > 0: a run of ASCII digits keeps only its first digit_run_cap digits
         (the model may know THAT there is a long number, not how long: UK premium-rate numbers in the
          training data taught the first model "long number = scam", but Indian PNRs, order ids and
          account numbers are long too)
     id = 2 + vocab.index(c) if c in vocab else 1 (UNK)
  keep the first max_len ids, then pad with 0 to max_len.

Architecture (logit = exact sum of per-character attributions + bias):
  embedding -> conv(k1) + ReLU -> {conv(k) + ReLU for k in branches} -> masked global max-pool -> linear -> logit
Because the head is linear on max-pooled features, each filter's contribution w_f * max_t h_f(t) belongs to the
position where the max was reached. Positions close to the max share it through a linear ramp: weight 1 at the max,
falling to 0 at TIE_EPS below it. (A hard cut-off made parity fragile: a position sitting right at the cut-off was
counted by PyTorch but not by XNNPACK after ~1e-6 rounding; with a 1e-2 ramp that rounding moves a share by ~0.01%.) That gives a per-character attribution whose
sum is exactly logit - bias. Each position stands for the window of characters around it (receptive field
radius k//2 + k1//2), so the app sums attributions per word to highlight evidence.
"""
import json

import torch
import torch.nn as nn
import torch.nn.functional as F

PAD, UNK = 0, 1
NEG = 1e4
TIE_EPS = 1e-2   # ramp width: positions within this of the max share the contribution (robust to kernel rounding)


def encode(text, spec):
    vocab = spec["_index"] if "_index" in spec else {c: i for i, c in enumerate(spec["vocab"])}
    spec["_index"] = vocab
    ids, run, cap = [], 0, spec.get("digit_run_cap", 0)
    for ch in text:                               # Python str iterates by code point
        if "0" <= ch <= "9":
            run += 1
            if cap and run > cap:
                continue
            if spec.get("map_digits"):
                ch = "0"
        else:
            run = 0
        ids.append(2 + vocab[ord(ch)] if ord(ch) in vocab else UNK)
        if len(ids) == spec["max_len"]:
            break
    return ids + [PAD] * (spec["max_len"] - len(ids))


def build_vocab(texts, min_count, map_digits):
    from collections import Counter
    c = Counter()
    for t in texts:
        for ch in t:
            if map_digits and "0" <= ch <= "9":
                ch = "0"
            c[ord(ch)] += 1
    return sorted(cp for cp, n in c.items() if n >= min_count)


def save_spec(spec, path):
    clean = {k: v for k, v in spec.items() if not k.startswith("_")}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(clean, f, indent=1)


def load_spec(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


class CharCNN(nn.Module):
    def __init__(self, vocab_size, emb=48, c1=128, k1=5, branches=(3, 5, 7), c2=128, dropout=0.3):
        super().__init__()
        self.cfg = dict(vocab_size=vocab_size, emb=emb, c1=c1, k1=k1, branches=list(branches), c2=c2,
                        dropout=dropout)
        self.emb = nn.Embedding(vocab_size + 2, emb, padding_idx=PAD)
        self.conv1 = nn.Conv1d(emb, c1, k1, padding=k1 // 2)
        self.convs = nn.ModuleList([nn.Conv1d(c1, c2, k, padding=k // 2) for k in branches])
        self.drop = nn.Dropout(dropout)
        self.head = nn.Linear(c2 * len(branches), 1)

    def _features(self, ids):
        m = (ids > 0).to(torch.float32).unsqueeze(1)               # (B,1,L)
        x = self.emb(ids).transpose(1, 2)                           # (B,E,L)
        h1 = F.relu(self.conv1(x)) * m
        hs = []
        for conv in self.convs:
            h = F.relu(conv(h1))
            hs.append(h * m - (1.0 - m) * NEG)                      # padding can never be the max
        return hs

    def forward(self, ids):
        pooled = torch.cat([h.amax(dim=-1) for h in self._features(ids)], dim=1)
        return self.head(self.drop(pooled)).squeeze(-1)             # (B,) logits

    def forward_with_attr(self, ids):
        """(logit (B,), attribution (B,L)) - eval mode only. This is what gets exported to .pte."""
        hs = self._features(ids)
        m = (ids > 0).to(torch.float32)
        w = self.head.weight[0]
        c2 = self.cfg["c2"]
        pooled, attr = [], torch.zeros_like(m)
        for i, h in enumerate(hs):
            hm = h.amax(dim=-1)                                      # (B,C)
            pooled.append(hm)
            contrib = hm * w[i * c2:(i + 1) * c2]                    # (B,C)
            at = torch.clamp(1.0 - (hm.unsqueeze(-1) - h) / TIE_EPS, min=0.0)  # 1 at the max, 0 at TIE_EPS below
            at = at / at.sum(dim=-1, keepdim=True)
            attr = attr + (at * contrib.unsqueeze(-1)).sum(dim=1)    # (B,L)
        logit = self.head(torch.cat(pooled, dim=1)).squeeze(-1)
        return logit, attr


class ExportWrapper(nn.Module):
    """Single-output-pair module for torch.export: ids (1,L) int64 -> (logit (1,), attr (1,L))."""

    def __init__(self, model):
        super().__init__()
        self.model = model

    def forward(self, ids):
        return self.model.forward_with_attr(ids)


def n_params(model):
    return sum(p.numel() for p in model.parameters())
