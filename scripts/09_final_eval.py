"""Étape 4c : évaluation FINALE sur le test verrouillé, une seule fois.

Résultat principal, déclaré à l'avance : « ensemble+canon ». Les autres lignes servent de comparaison.
Les seuils viennent de reports/05_robustness.json (validation) et ne sont pas recalculés ici.
"""
import json
import pickle
import sys
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
import torch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from wafml.detector import Detector
from wafml.normalize import views

OUT = ROOT / "reports/06_final.json"
if OUT.exists():
    sys.exit("Déjà exécuté : le test verrouillé ne sert qu'une fois (voir reports/06_final.json).")
ths = json.loads((ROOT / "reports/05_robustness.json").read_text(encoding="utf-8"))["thresholds"]
L = pd.read_json(ROOT / "data/processed/locked_test_v2.jsonl", lines=True)
det = Detector.load(ROOT / "models/ensemble.pt", "cuda" if torch.cuda.is_available() else "cpu")
with open(ROOT / "models/baseline_v2.pkl", "rb") as f:
    bl = pickle.load(f)["model"]


def grouped(scorer, lists):
    """Score d'une requête = max sur ses vues (requête, en-têtes, formes canoniques)."""
    own = [i for i, v in enumerate(lists) for _ in v]
    s = np.zeros(len(lists))
    np.maximum.at(s, own, scorer([x for v in lists for x in v]))
    return s


def wilson(k, n, z=1.96):
    p, d = k / n, 1 + z * z / n
    m, r = p + z * z / (2 * n), z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [round((m - r) / d, 4), round((m + r) / d, 4)]


raw = L.views.tolist()
canon = [[w for x in v for w in views(x)] for v in raw]
S = {"tfidf": grouped(lambda x: bl.predict_proba(x)[:, 1], raw),
     "ensemble": grouped(det.score, raw),
     "ensemble+canon": grouped(det.score, canon)}
out = {"date": datetime.now().isoformat(timespec="seconds"), "primary": "ensemble+canon", "thresholds": ths}
for k, s in S.items():
    h = s >= ths[k]
    r = {}
    for nm, g in [("benign", L.label == "benign"), ("attack", L.label != "benign"), ("sqli", L.label == "sqli"),
                  ("xss", L.label == "xss")] + [(x, L.source == x) for x in sorted(L.source.unique()) if x != "lock_crs"]:
        n, hit = int(g.sum()), int(h[g.to_numpy()].sum())
        r[nm] = dict(blocked=hit, n=n, rate=round(hit / n, 4), ci95=wilson(hit, n))
    out[k] = r
OUT.write_text(json.dumps(out, indent=2), encoding="utf-8")
for k in S:
    print(k, {a: (v["rate"], v["ci95"]) for a, v in out[k].items()})
h = S["ensemble+canon"] >= ths["ensemble+canon"]
miss = L[(L.label != "benign") & ~h]
print("Ratées :", *[repr(v[0][:130]) for v in miss.views.sample(min(12, len(miss)), random_state=0)], sep="\n  ")
fp = L[(L.label == "benign") & h]
print("Faux positifs :", *[repr(v[0][:130]) for v in fp.views.sample(min(10, len(fp)), random_state=0)], sep="\n  ")
