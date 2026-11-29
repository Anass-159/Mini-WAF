"""Étape 3b : ensemble de 3 CNN + baseline sur dataset_c. N'ouvre JAMAIS locked_test.jsonl."""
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
from wafml.detector import Detector
from wafml.model import CLASSES, CharCNN, encode

P, MODELS = ROOT / "data/processed", ROOT / "models"
DEV = "cuda" if torch.cuda.is_available() else "cpu"
FPR, EPOCHS, BATCH = .005, 6, 256
c = pd.read_json(P / "dataset_c.jsonl", lines=True)
ext = pd.read_json(P / "external_test.jsonl", lines=True)
c["y"] = (c.label != "benign").astype(int)
tr, va, te = (c[c.split == s].reset_index(drop=True) for s in ("train", "val", "test"))


def threshold(s):
    """0,5 % de faux positifs au plus sur CHAQUE source bénigne de validation."""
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
m = make_pipeline(TfidfVectorizer(analyzer="char", ngram_range=(1, 4), min_df=3, max_features=150_000,
                                  sublinear_tf=True, lowercase=True, dtype=np.float32),
                  LogisticRegression(C=10, max_iter=2000, class_weight="balanced", solver="liblinear"))
m.fit(tr.text, tr.y)


def lr(x):
    return m.predict_proba(x)[:, 1]


s = lr(va.text)
th = threshold(s)
out["tfidf_lr"] = evaluate(lr, th)
out["tfidf_lr"]["val_recall"] = float((s[va.y == 1] >= th).mean())
with open(MODELS / "baseline_v2.pkl", "wb") as f:
    pickle.dump(dict(model=m, threshold=th), f)

Xtr = torch.tensor(np.array([encode(t) for t in tr.text], dtype=np.int16))
Ytr = torch.tensor(tr.label.map(CLASSES.index).to_numpy()).long()
lens = torch.tensor(tr.text.str.lower().str.len().clip(upper=768).to_numpy())
w = torch.tensor([1., 2., 2.], device=DEV)
nets = []
for seed in (0, 1, 2):
    torch.manual_seed(seed)
    net = CharCNN().to(DEV)
    opt = torch.optim.AdamW(net.parameters(), lr=2e-3, weight_decay=1e-2)
    sch = torch.optim.lr_scheduler.OneCycleLR(opt, 2e-3, total_steps=EPOCHS * int(np.ceil(len(Xtr) / BATCH)))
    best, t0 = -1., time.time()
    for ep in range(EPOCHS):
        net.train()
        tot = 0.
        for idx in torch.randperm(len(Xtr)).split(BATCH):
            x = Xtr[idx][:, :int(lens[idx].max())].to(DEV).long()
            loss = torch.nn.functional.cross_entropy(net(x), Ytr[idx].to(DEV), weight=w)
            opt.zero_grad()
            loss.backward()
            opt.step()
            sch.step()
            tot += loss.item() * len(idx)
        s = Detector([net], device=DEV).score(va.text)
        ap = float(average_precision_score(va.y, s))  # indépendant du seuil, plus stable pour choisir l'époque
        print(f"graine {seed} époque {ep + 1} loss={tot / len(Xtr):.4f} AP_val={ap:.5f}", flush=True)
        if ap > best:
            best, state = ap, {k: v.detach().cpu().clone() for k, v in net.state_dict().items()}
    net.load_state_dict(state)
    nets.append(net)
    d = Detector([net], device=DEV)
    s = d.score(va.text)
    th = threshold(s)
    out[f"cnn_{seed}"] = evaluate(d.score, th)
    out[f"cnn_{seed}"]["val_recall"] = float((s[va.y == 1] >= th).mean())
    print(f"  {time.time() - t0:.0f}s", flush=True)

ens = Detector(nets, device=DEV)
s = ens.score(va.text)
th = threshold(s)
out["ensemble"] = evaluate(ens.score, th)
out["ensemble"]["val_recall"] = float((s[va.y == 1] >= th).mean())
torch.save(dict(states=[{k: v.cpu() for k, v in n.state_dict().items()} for n in nets], threshold=th),
           MODELS / "ensemble.pt")
print(pd.DataFrame(out).round(4).to_string())

# Longues requêtes : 200 attaques de test placées après 3 000 caractères bénins
att = te[(te.y == 1) & (te.source == "payload")].sample(200, random_state=0).text
filler = "lorem ipsum dolor sit amet " * 112
long = ["POST\n/search\n\na=" + filler + "&b=" + t.split("\n", 2)[2].strip() for t in att]
out["long_recall"] = float((ens.score(long) >= th).mean())
out["long_truncated_recall"] = float((ens.score([t[:768] for t in long]) >= th).mean())
out["long_benign_fp"] = float((ens.score(["POST\n/search\n\na=" + filler]) >= th).mean())
out["short_same_recall"] = float((ens.score(att) >= th).mean())

torch.set_num_threads(4)
cpu = Detector.load(MODELS / "ensemble.pt")
gap = float(np.abs(cpu.score(te.text[:300]) - ens.score(te.text[:300])).max())
lat = []
for t in te.text.sample(300, random_state=0):
    t0 = time.perf_counter()
    cpu.score([t])
    lat.append((time.perf_counter() - t0) * 1000)
out["latency_ms"] = dict(median=float(np.median(lat)), p95=float(np.percentile(lat, 95)))
out["cpu_gpu_gap"] = gap
print({k: out[k] for k in ("long_recall", "long_truncated_recall", "long_benign_fp", "short_same_recall",
                           "latency_ms", "cpu_gpu_gap")})
(ROOT / "reports/04_ensemble.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
