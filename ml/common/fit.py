"""Training loop, temperature calibration, threshold choice and metrics shared by both char-CNN detectors."""
import math
import time

import numpy as np
import torch
import torch.nn.functional as F

from ml.common.charcnn import CharCNN, n_params


def set_seed(seed):
    import random
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    torch.cuda.manual_seed_all(seed)
    # same seed -> same model: cuDNN otherwise picks non-deterministic convolution algorithms
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False


def train(X_tr, y_tr, w_tr, X_va, y_va, vocab_size, model_kw, epochs=12, bs=256, lr=2e-3, wd=1e-4, seed=42,
          patience=3, log=print):
    """Weighted BCE, AdamW, cosine LR; keeps the epoch with the lowest validation loss."""
    set_seed(seed)
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    model = CharCNN(vocab_size, **model_kw).to(dev)
    log(f"params: {n_params(model):,}  device: {dev}")
    Xt, yt, wt = (torch.as_tensor(a) for a in (X_tr, y_tr, w_tr))
    Xv, yv = torch.as_tensor(X_va), torch.as_tensor(y_va, dtype=torch.float32)
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=wd)
    steps = epochs * math.ceil(len(Xt) / bs)
    sched = torch.optim.lr_scheduler.OneCycleLR(opt, max_lr=lr, total_steps=steps, pct_start=0.1)
    g = torch.Generator().manual_seed(seed)
    best, best_state, bad = float("inf"), None, 0
    for ep in range(epochs):
        model.train()
        t0, tot = time.time(), 0.0
        perm = torch.randperm(len(Xt), generator=g)
        for i in range(0, len(Xt), bs):
            idx = perm[i:i + bs]
            xb, yb, wb = Xt[idx].to(dev), yt[idx].to(dev, torch.float32), wt[idx].to(dev, torch.float32)
            loss = (F.binary_cross_entropy_with_logits(model(xb), yb, reduction="none") * wb).sum() / wb.sum()
            opt.zero_grad()
            loss.backward()
            opt.step()
            sched.step()
            tot += loss.item() * len(idx)
        vl = logits(model, Xv)
        vloss = F.binary_cross_entropy_with_logits(torch.as_tensor(vl), yv).item()
        log(f"epoch {ep + 1:2d}  train {tot / len(Xt):.4f}  val {vloss:.4f}  ({time.time() - t0:.0f}s)")
        if vloss < best - 1e-4:
            best, bad = vloss, 0
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
        else:
            bad += 1
            if bad >= patience:
                log("early stop")
                break
    model.load_state_dict(best_state)
    return model.cpu().eval(), best


@torch.no_grad()
def logits(model, X, bs=1024):
    model.eval()
    dev = next(model.parameters()).device
    X = torch.as_tensor(X)
    return np.concatenate([model(X[i:i + bs].to(dev)).float().cpu().numpy() for i in range(0, len(X), bs)])


def fit_temperature(z, y):
    """Single temperature T minimising NLL of sigmoid(z / T) (Guo et al. 2017)."""
    z, y = torch.as_tensor(z, dtype=torch.float64), torch.as_tensor(y, dtype=torch.float64)
    logT = torch.zeros(1, dtype=torch.float64, requires_grad=True)
    opt = torch.optim.LBFGS([logT], lr=0.1, max_iter=200)

    def closure():
        opt.zero_grad()
        loss = F.binary_cross_entropy_with_logits(z / logT.exp(), y)
        loss.backward()
        return loss
    opt.step(closure)
    return float(logT.exp())


def sigmoid(x):
    return 1.0 / (1.0 + np.exp(-x))


def ece(p, y, bins=15):
    """Expected calibration error, equal-width bins on the predicted probability of the positive class."""
    p, y = np.asarray(p), np.asarray(y)
    edges = np.linspace(0, 1, bins + 1)
    e = 0.0
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (p > lo) & (p <= hi) if lo > 0 else (p >= lo) & (p <= hi)
        if m.any():
            e += m.mean() * abs(p[m].mean() - y[m].mean())
    return float(e)


def threshold_for_fpr(p_benign, max_fpr, weights=None):
    """Smallest threshold t such that the (weighted) share of benign scores >= t is at most max_fpr.
    weights: optional per-row weights, e.g. a per-domain cap so one site with many URLs cannot dominate."""
    p = np.asarray(p_benign, dtype=np.float64)
    w = np.ones_like(p) if weights is None else np.asarray(weights, dtype=np.float64)
    order = np.argsort(-p, kind="stable")
    s, cw = p[order], np.cumsum(w[order]) / w.sum()
    # flagged share if the threshold sits just above s[i]: everything strictly above it
    for i in range(len(s)):
        share_including_i = cw[i]
        if share_including_i > max_fpr + 1e-12:
            return min(float(np.nextafter(s[i], 1.0)), 1.0)
    return 0.0


def metrics(p, y, t):
    p, y = np.asarray(p), np.asarray(y).astype(int)
    pred = (p >= t).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    out = {"n": int(len(y)), "positives": int(y.sum()), "negatives": int((1 - y).sum()),
           "tp": tp, "fp": fp, "tn": tn, "fn": fn,
           "precision": tp / (tp + fp) if tp + fp else None,
           "recall": tp / (tp + fn) if tp + fn else None,
           "fpr": fp / (fp + tn) if fp + tn else None}
    if 0 < y.sum() < len(y):
        from sklearn.metrics import roc_auc_score, average_precision_score
        out["roc_auc"] = float(roc_auc_score(y, p))
        out["pr_auc"] = float(average_precision_score(y, p))
        out["ece"] = ece(p, y)
    return out
