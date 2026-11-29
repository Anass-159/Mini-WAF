"""Étape 1 : parse, audite, dédoublonne et découpe CSIC 2010."""
import json
import re
import sys
from pathlib import Path

import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from wafml.http_parser import iter_file, model_text

RAW, OUT = ROOT / "data/raw/csic2010", ROOT / "data/processed"
FILES = {"normalTrafficTraining": 0, "normalTrafficTest": 0, "anomalousTrafficTest": 1}

# Heuristiques d'AUDIT uniquement : elles ne servent jamais de labels d'entraînement.
SQLI = re.compile(r"'\s*(or|and)\b|\bunion\b.+\bselect\b|\bselect\b.+\bfrom\b|drop\s+table|"
                  r"\b(or|and)\s+\d+\s*=\s*\d+|;\s*(drop|delete|insert|update)\b|waitfor\s+delay|"
                  r"'\s*(--|#|;)|\b(or|and)\b\s*'[^']*'\s*=\s*'", re.I | re.S)
XSS = re.compile(r"<\s*script|javascript:|<\s*(img|svg|iframe|body|meta)\b|\bon(error|load|click|mouseover)\s*=|"
                 r"alert\s*\(|document\.cookie", re.I)
OTHER = re.compile(r"\.\./|/etc/passwd|[\r\n]\s*set-cookie:|<!--\s*#|\.(bak|old|inc|conf|log|exe|dll|asa)\b", re.I)


def family(t):
    rest = t.split("\n", 1)[1]
    return "sqli" if SQLI.search(rest) else "xss" if XSS.search(rest) else \
        "other_attack" if OTHER.search(rest) else "unclear"


rows = [dict(source=n, label=y, method=r.method, path=r.path, text=model_text(r), headers=r.headers)
        for n, y in FILES.items() for r in iter_file(RAW / f"{n}.txt")]
df = pd.DataFrame(rows)
rep = {"raw": df.source.value_counts().to_dict()}

# Audit des en-têtes : ont-ils une valeur propre à une seule classe ? (risque de raccourci)
hd = {}
for h in sorted({k for d in df.headers for k in d}):
    v = df.headers.map(lambda d: d.get(h))
    a, b = set(v[df.label == 0].dropna()), set(v[df.label == 1].dropna())
    hd[h] = dict(n_normal=len(a), n_anomalous=len(b), shared=len(a & b),
                 examples=sorted(b - a)[:2] if h != "cookie" else [])
rep["headers"] = hd
rep["method_by_label"] = pd.crosstab(df.method, df.label).to_dict()
rep["paths_only_anomalous"] = len(set(df.path[df.label == 1]) - set(df.path[df.label == 0]))
rep["pct_anomalous_on_unseen_path"] = float((~df.path[df.label == 1].isin(set(df.path[df.label == 0]))).mean())

# Même texte avec deux labels : contradictions impossibles à apprendre -> retirées
amb = df.groupby("text").label.transform("nunique") > 1
rep["conflicting_rows"] = int(amb.sum())
d = df[~amb].drop_duplicates("text").reset_index(drop=True)
rep["dedup"] = d.label.value_counts().to_dict()
rep["duplicate_rate"] = {str(k): float(1 - len(d[d.label == k]) / len(df[df.label == k])) for k in (0, 1)}
d["family"] = d.text.map(family)
rep["family_by_label"] = pd.crosstab(d.family, d.label).to_dict()
rep["length"] = d.text.str.len().describe(percentiles=[.5, .9, .95, .99]).round(0).to_dict()

# Les textes identiques aux chiffres près restent dans la même partie (sinon fuite)
# et on ignore la méthode : le même formulaire existe en GET et en POST.
d["group"] = (d.text.map(lambda t: "|".join(x for x in t.split("\n")[1:] if x))
              .str.replace(r"\d+", "0", regex=True))
rest, test = next(GroupShuffleSplit(1, test_size=.2, random_state=42).split(d, groups=d.group))
tr, va = next(GroupShuffleSplit(1, test_size=.125, random_state=42).split(d.loc[rest], groups=d.group[rest]))
d["split"] = "train"
d.loc[test, "split"] = "test"
d.loc[rest[va], "split"] = "val"
assert (d.groupby("group").split.nunique() == 1).all()
rep["split"] = pd.crosstab(d.split, d.label).to_dict()

OUT.mkdir(exist_ok=True)
d[["split", "label", "family", "method", "path", "text"]].to_json(
    OUT / "csic2010.jsonl", orient="records", lines=True, force_ascii=False)
(ROOT / "reports/01_audit.json").write_text(json.dumps(rep, indent=2, default=str, ensure_ascii=False), encoding="utf-8")
print(json.dumps(rep, indent=1, default=str, ensure_ascii=False))
for f in ("unclear", "sqli", "xss"):
    print("\n##", f, "(label=1)")
    for t in d[(d.label == 1) & (d.family == f)].text.sample(5, random_state=1):
        print("  ", repr(t[:230]))
print("\n## normal avec motif suspect")
for t in d[(d.label == 0) & (d.family != "unclear")].text.head(5):
    print("  ", repr(t[:230]))
