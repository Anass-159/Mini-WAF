"""Étape 4a : assainit le test verrouillé (recouvrement au niveau des VALEURS). Ne calcule aucun score."""
import io
import json
import random
import re
import sys
import tarfile
from pathlib import Path
from urllib.request import urlopen

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
P, RAW = ROOT / "data/processed", ROOT / "data/raw"
rng = random.Random(11)


def skel(s):
    return re.sub(r"\s+|\d+", "", s.lower())


def values(text):
    tail = "\n".join(text.split("\n")[2:])
    v = [x.split("=", 1)[-1] for x in re.split(r"&", tail)] + text.split("\n")[1:2]
    return [skel(x) for x in v if len(skel(x)) >= 6]


c = pd.read_json(P / "dataset_c.jsonl", lines=True)
ext = pd.read_json(P / "external_test.jsonl", lines=True)
att = [skel(x) for x in c.text[c.label != "benign"]] + [skel(x) for x in ext.text]
hay = "\x00".join(att)
# Payloads bruts : ceux de 8 caractères ou plus servent aussi au sens inverse
raw = {skel(x) for d in ("payloads_train", "external_libinjection") for f in (RAW / d).rglob("*.txt")
       for x in f.read_text(encoding="utf-8", errors="replace").splitlines()}
raw = {x for x in raw if len(x) >= 12}
L = pd.read_json(P / "locked_test.jsonl", lines=True)


def overlaps(vs):
    for v in {y for x in vs for y in values(x)}:
        if v in hay or any(r in v for r in raw):
            return True
    return False


crs = L[L.source == "lock_crs"]
dup = crs.views.map(overlaps)
print("CRS avant", crs.label.value_counts().to_dict(), "retirés", crs.label[dup].value_counts().to_dict())
crs = crs[~dup]
# Même payload dans deux règles : compté une fois
crs = crs.assign(k=crs.views.map(lambda v: skel("|".join(x.split("\n", 2)[2] for x in v)))).drop_duplicates("k").drop(columns="k")

# Bénin : sources d'une nature nouvelle à la place de Tatoeba ES/DE
keep = L[L.source == "lock_docs"].copy()
HARD = re.compile(r"['\"<>;#|]|--|\b(select|union|insert|update|delete|drop|from|where|script|alert)\b", re.I)
KEYS, PATHS = ["q", "text", "title", "body", "note"], ["/search", "/feedback", "/support"]
known = {skel(x) for x in c.text}
extra = []
for repo in ("python/peps", "django/django"):
    f = RAW / "docs" / (repo.replace("/", "_") + ".tar.gz")
    if not f.exists():
        f.write_bytes(urlopen(f"https://codeload.github.com/{repo}/tar.gz/HEAD", timeout=300).read())
    got = {}
    with tarfile.open(fileobj=io.BytesIO(f.read_bytes())) as t:
        for m in t:
            if m.isfile() and re.search(r"(/docs/.*\.txt|\.rst)$", m.name):
                for x in t.extractfile(m).read().decode("utf-8", "replace").splitlines():
                    # lignes indentées = souvent du code : écartées
                    if x[:1].strip() and 8 <= len(x) <= 300 and not re.search(r"<\s*script|javascript:", x, re.I):
                        got.setdefault(skel(x), x.strip())
    pool = [x for k, x in sorted(got.items()) if k not in known]
    hard = [x for x in pool if HARD.search(x)]
    for x in rng.sample(hard, min(900, len(hard))) + rng.sample(pool, 300):
        k, p = rng.choice(KEYS), rng.choice(PATHS)
        text = rng.choice([f"GET\n{p}\n{k}={x}\n", f"POST\n{p}\n\n{k}={x}", f"POST\n{p}\n\n" + json.dumps({k: x})])
        extra.append(dict(label="benign", source="lock_" + repo.split("/")[1], views=[text]))
F = pd.concat([crs, keep, pd.DataFrame(extra)], ignore_index=True)
F = F[~F.views.map(lambda v: "|".join(v)).duplicated()]
F.to_json(P / "locked_test_v2.jsonl", orient="records", lines=True, force_ascii=False)
print(F.groupby(["source", "label"]).size().to_dict())
