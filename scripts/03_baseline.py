"""Étape 2b : baseline TF-IDF caractères + régression logistique. A = anomalies CSIC, B = dataset enrichi."""
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, f1_score
from sklearn.pipeline import make_pipeline

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "data/processed"
FPR = .005  # budget de faux positifs, fixé sur la VALIDATION
a, b, ext = (pd.read_json(P / f, lines=True) for f in ("csic2010.jsonl", "dataset_b.jsonl", "external_test.jsonl"))
a["y"], b["y"] = a.label, (b.label != "benign").astype(int)


def fit(d):
    m = make_pipeline(
        TfidfVectorizer(analyzer="char", ngram_range=(1, 4), min_df=3, max_features=150_000,
                        sublinear_tf=True, lowercase=True, dtype=np.float32),
        LogisticRegression(C=10, max_iter=2000, class_weight="balanced", solver="liblinear"))
    tr, va = d[d.split == "train"], d[d.split == "val"]
    t = time.time()
    m.fit(tr.text, tr.y)
    s = np.sort(m.predict_proba(va.text[va.y == 0])[:, 1])
    th = float(np.nextafter(s[int(np.ceil((1 - FPR) * len(s))) - 1], 1))
    print(f"entraîné en {time.time() - t:.0f}s, seuil={th:.3f}")
    return m, th


out = {}
for name, data in (("A", a), ("B", b)):
    print(f"\n=== Baseline {name}")
    m, th = fit(data)

    def proba(x):
        return m.predict_proba(x)[:, 1]

    res = {"threshold": th}
    te = data[data.split == "test"]
    s = proba(te.text)
    h = s >= th
    res["own_test"] = dict(f1=f1_score(te.y, h), recall=h[te.y == 1].mean(), fpr=h[te.y == 0].mean(),
                           pr_auc=average_precision_score(te.y, s))
    bt = b[b.split == "test"]
    hb = pd.Series(proba(bt.text) >= th, index=bt.index)
    # [taux de blocage, effectif] : rappel pour une attaque, faux positifs pour « benign »
    res["B_test_rate"] = {f"{k[0]}/{k[1]}": [round(float(hb[i].mean()), 4), len(i)]
                          for k, i in bt.groupby(["source", "label"]).groups.items()}
    he = pd.Series(proba(ext.text) >= th, index=ext.index)
    res["external_rate"] = {k: [round(float(he[i].mean()), 4), len(i)] for k, i in ext.groupby("label").groups.items()}
    c = a[(a.split == "test") & (a.label == 1) & (a.family == "unclear")]
    res["csic_unclear_blocked"] = [round(float((proba(c.text) >= th).mean()), 4), len(c)]
    one = [te.text.iloc[0]]
    t = time.time()
    for _ in range(200):
        proba(one)
    res["latency_ms"] = (time.time() - t) / 200 * 1000
    out[name] = res
    print(json.dumps(res, indent=1, default=float, ensure_ascii=False))
    if name == "B":
        print("Faux positifs :", *[repr(x[:130]) for x in bt.text[(bt.y == 0) & hb].head(8)], sep="\n  ")
        print("Attaques ratées :", *[repr(x[:160]) for x in bt.text[(bt.y == 1) & ~hb].head(8)], sep="\n  ")
        print("Externes ratées :", *[f"{r.source} {r.text[14:120]!r}" for r in
                                     ext[(ext.label != "benign") & ~he].sample(10, random_state=1).itertuples()], sep="\n  ")
(ROOT / "reports/02_baseline.json").write_text(json.dumps(out, indent=2, default=float, ensure_ascii=False),
                                               encoding="utf-8")
