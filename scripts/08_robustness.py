"""Étape 4b : robustesse à l'obfuscation. Réglages sur val, rapport sur test. N'ouvre pas le test verrouillé."""
import html
import json
import pickle
import random
import re
import sys
from pathlib import Path
from urllib.parse import quote

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from wafml.detector import Detector
from wafml.http_parser import decode
from wafml.normalize import views

P, MODELS = ROOT / "data/processed", ROOT / "models"
rng = random.Random(3)
import torch
det = Detector.load(MODELS / "ensemble.pt", "cuda" if torch.cuda.is_available() else "cpu")
with open(MODELS / "baseline_v2.pkl", "rb") as f:
    bl = pickle.load(f)
c = pd.read_json(P / "dataset_c.jsonl", lines=True)
KW = r"\b(select|union|insert|update|delete|drop|from|where|and|or|sleep|waitfor|exec|table)\b"


def enc(n):
    def f(t):
        for _ in range(n):
            t = quote(t, safe="", encoding="latin-1", errors="replace")
        return t
    return f


# (familles concernées, transformation de la charge brute). Le résultat passe ensuite par decode(), comme en production.
MUT = {
    "identité": ("both", enc(1)),
    "casse_aléatoire": ("both", lambda t: enc(1)("".join(rng.choice((x.lower(), x.upper())) for x in t))),
    "double_encodage": ("both", enc(2)),
    "quintuple_encodage": ("both", enc(5)),
    "espaces_multiples": ("both", lambda t: enc(1)(re.sub(" ", "  \t ", t))),
    "octets_nuls": ("both", lambda t: enc(1)(re.sub(r"(?<=\w)(?=\w)", lambda m: "\0" if rng.random() < .3 else "", t))),
    "percent_u": ("both", lambda t: "".join(f"%u{ord(x):04x}" if not x.isalnum() and ord(x) < 65536 else x for x in t)),
    "echappement_json": ("both", lambda t: enc(1)("".join(f"\\u{ord(x):04x}" if x in "'\"<>=()" else x for x in t))),
    "pleine_chasse": ("both", lambda t: "".join(chr(ord(x) + 0xFEE0) if x in "'\"<>=();" else x for x in t)),
    "commentaires_sql": ("sqli", lambda t: enc(1)(re.sub(" ", "/**/", t))),
    "mysql_executable": ("sqli", lambda t: enc(1)(re.sub(KW, r"/*!50000\1*/", t, flags=re.I))),
    "sauts_de_ligne_sql": ("sqli", lambda t: enc(1)(re.sub(" ", "\n", t))),
    "entites_html": ("xss", lambda t: enc(1)("".join(f"&#{ord(x)};" if x in "<>\"'()" else x for x in t))),
    "entites_html_hex": ("xss", lambda t: enc(1)("".join(f"&#x{ord(x):x};" if x in "<>\"'()" else x for x in t))),
    "remplissage_2000": ("both", lambda t: enc(1)(t) + "&z=" + "quick brown fox " * 125),
}


def mutate(text, f):
    m, p, tail = text.split("\n", 2)
    # Seul le contenu (paramètres, corps, valeur d'en-tête) est transformé ; & et = restent des séparateurs.
    parts = re.split(r"([&=\n])", tail)
    return "\n".join([m, p, "".join(x if x in "&=\n" else decode(f(x)) for x in parts)])


def base(x):
    return det.score(list(x))


def canon(x):
    flat, own = [], []
    for i, t in enumerate(x):
        for v in views(t):
            flat.append(v)
            own.append(i)
    out = np.zeros(len(list(x)))
    np.maximum.at(out, own, det.score(flat))
    return out


def tfidf(x):
    return bl["model"].predict_proba(list(x))[:, 1]


def threshold(s, va):
    b = (va.label == "benign").to_numpy()
    ths = []
    for src in va.source[b].unique():
        v = np.sort(s[b & (va.source == src).to_numpy()])
        ths.append(np.nextafter(v[int(np.ceil(.995 * len(v))) - 1], 2))
    return float(max(ths))


va, te = (c[c.split == s].reset_index(drop=True) for s in ("val", "test"))
MODE = {"tfidf": (tfidf, bl["threshold"]), "ensemble": (base, det.threshold)}
MODE["ensemble+canon"] = (canon, threshold(canon(va.text.tolist()), va))
out = {"thresholds": {k: v[1] for k, v in MODE.items()}, "benign_fp": {}, "benign_fp_by_source": {}, "recall": {}}
for k, (f, th) in MODE.items():
    for nm, d in (("val", va), ("test", te)):
        b = d[d.label == "benign"]
        h = f(b.text.tolist()) >= th
        out["benign_fp"][f"{k}/{nm}"] = float(h.mean())
        out["benign_fp_by_source"][f"{k}/{nm}"] = pd.Series(h, index=b.index).groupby(b.source).mean().round(4).to_dict()
for nm, d in (("val", va), ("test", te)):
    d = d[(d.label != "benign") & d.source.isin(["payload", "ecml"])]
    tab = {}
    for mname, (fam, fn) in MUT.items():
        s = d if fam == "both" else d[d.label == fam]
        s = s.sample(min(1200, len(s)), random_state=0)
        x = [mutate(t, fn) for t in s.text]
        tab[mname] = {k: round(float((f(x) >= th).mean()), 4) for k, (f, th) in MODE.items()} | {"n": len(x)}
        print(nm, mname, tab[mname], flush=True)
    out["recall"][nm] = tab
    print("\n", nm)
    print(pd.DataFrame(tab).T.to_string())
print(json.dumps({k: out[k] for k in ("thresholds", "benign_fp", "benign_fp_by_source")}, indent=1))
out["model"] = "ensemble.pt"
(ROOT / "reports/05_robustness.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
