"""Étape 3 : CNN 1D (3 graines) contre baseline, mêmes données, même règle de seuil."""
import json
import pickle
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, f1_score
from sklearn.pipeline import make_pipeline

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from wafml.model import CLASSES, MAX_LEN, CharCNN, encode

P, MODELS = ROOT / "data/processed", ROOT / "models"
MODELS.mkdir(exist_ok=True)
DEV = "cuda" if torch.cuda.is_available() else "cpu"
FPR, EPOCHS, BATCH = .005, 8, 256
b = pd.read_json(P / "dataset_b.jsonl", lines=True)
ext = pd.read_json(P / "external_test.jsonl", lines=True)
b["y"] = (b.label != "benign").astype(int)
tr, va, te = (b[b.split == s].reset_index(drop=True) for s in ("train", "val", "test"))


def threshold(s):
    """Seuil respectant 0,5 % de faux positifs sur CHAQUE source bénigne de validation."""
    ths = []
    for _, i in va[va.y == 0].groupby("source").groups.items():
        v = np.sort(s[i])
        ths.append(np.nextafter(v[int(np.ceil((1 - FPR) * len(v))) - 1], 2))
    return float(max(ths))


def evaluate(score, th):
    s = score(te.text)
    h = s >= th
    r = dict(threshold=th, f1=f1_score(te.y, h), recall=h[te.y == 1].mean(), fpr=h[te.y == 0].mean(),
             pr_auc=average_precision_score(te.y, s))
    for (src, lab), i in te.groupby(["source", "label"]).groups.items():
        r[f"{src}/{lab}"] = h[i].mean()
    he = score(ext.text) >= th
    for lab, i in ext.groupby("label").groups.items():
        r[f"external/{lab}"] = he[i].mean()
    return {k: round(float(v), 4) for k, v in r.items()}


out = {}
# ---------- Baseline
m = make_pipeline(TfidfVectorizer(analyzer="char", ngram_range=(1, 4), min_df=3, max_features=150_000,
                                  sublinear_tf=True, lowercase=True, dtype=np.float32),
                  LogisticRegression(C=10, max_iter=2000, class_weight="balanced", solver="liblinear"))
m.fit(tr.text, tr.y)


def lr_score(x):
    return m.predict_proba(x)[:, 1]


out["tfidf_lr"] = evaluate(lr_score, threshold(lr_score(va.text)))
with open(MODELS / "baseline.pkl", "wb") as f:
    pickle.dump(m, f)


# ---------- CNN
def tensor(texts):
    return torch.tensor(np.array([encode(t) for t in texts], dtype=np.int16))


Xtr, Xva = tensor(tr.text), tensor(va.text)
Ytr = torch.tensor(tr.label.map(CLASSES.index).to_numpy()).long()
weights = torch.tensor([1., 2., 2.], device=DEV)


@torch.no_grad()
def scores(net, X):
    net.eval()
    return np.concatenate([1 - torch.softmax(net(x.to(DEV).long()), 1)[:, 0].cpu().numpy() for x in X.split(512)])


best_all = -1
for seed in (0, 1, 2):
    torch.manual_seed(seed)
    net = CharCNN().to(DEV)
    opt = torch.optim.AdamW(net.parameters(), lr=2e-3, weight_decay=1e-2)
    steps = EPOCHS * int(np.ceil(len(Xtr) / BATCH))
    sch = torch.optim.lr_scheduler.OneCycleLR(opt, 2e-3, total_steps=steps)
    best, t0 = -1, time.time()
    for ep in range(EPOCHS):
        net.train()
        tot = 0.
        for idx in torch.randperm(len(Xtr)).split(BATCH):
            loss = torch.nn.functional.cross_entropy(net(Xtr[idx].to(DEV).long()), Ytr[idx].to(DEV), weight=weights)
            opt.zero_grad()
            loss.backward()
            opt.step()
            sch.step()
            tot += loss.item() * len(idx)
        s = scores(net, Xva)
        th = threshold(s)
        rec = float((s[va.y == 1] >= th).mean())
        print(f"graine {seed} époque {ep + 1} loss={tot / len(Xtr):.4f} rappel_val@seuil={rec:.4f} seuil={th:.3f}", flush=True)
        if rec > best:
            best, best_th = rec, th
            state = {k: v.detach().cpu().clone() for k, v in net.state_dict().items()}
    net.load_state_dict(state)
    out[f"cnn_seed{seed}"] = evaluate(lambda x: scores(net, tensor(x)), best_th)
    out[f"cnn_seed{seed}"]["val_recall"] = best
    out[f"cnn_seed{seed}"]["train_s"] = round(time.time() - t0)
    if best > best_all:  # modèle retenu sur la VALIDATION, jamais sur le test
        best_all = best
        torch.save(dict(state=state, threshold=best_th, seed=seed, max_len=MAX_LEN, classes=CLASSES), MODELS / "cnn.pt")

ck = torch.load(MODELS / "cnn.pt")
net = CharCNN()
net.load_state_dict(ck["state"])
net.eval()
torch.set_num_threads(4)
with torch.no_grad():
    lat = []
    for t in te.text[:300]:
        t0 = time.perf_counter()
        net(torch.tensor([encode(t)]))
        lat.append((time.perf_counter() - t0) * 1000)
out["cnn_cpu_latency_ms"] = dict(median=float(np.median(lat)), p95=float(np.percentile(lat, 95)))
out["cnn_params"] = sum(p.numel() for p in net.parameters())
out["selected_seed"] = ck["seed"]
res = pd.DataFrame({k: v for k, v in out.items() if k.startswith(("tfidf", "cnn_seed"))})
res["cnn_mean"] = res[[c for c in res if c.startswith("cnn_seed")]].mean(axis=1)
print(res.round(4).to_string())
print(out["cnn_cpu_latency_ms"], "params", out["cnn_params"], "retenu", out["selected_seed"])
print("effectifs test", te.groupby(["source", "label"]).size().to_dict())
(ROOT / "reports/03_cnn.json").write_text(json.dumps(out, indent=2), encoding="utf-8")

sel = torch.load(MODELS / "cnn.pt")
s = scores(net.to(DEV), tensor(te.text))
h = s >= sel["threshold"]
print("FP :", *[repr(x[:150]) for x in te.text[(te.y == 0) & h & te.source.isin(["natural", "synthetic"])].sample(
    frac=1, random_state=0).head(12)], sep="\n  ")
