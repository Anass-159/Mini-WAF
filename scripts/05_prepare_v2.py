"""Étape 3b : bénin « documentation » (train/val) et test VERROUILLÉ issu de sources inédites.

Train : docs FastAPI et Flask. Val : Svelte et Requests. Verrouillé : docs Express, Tatoeba ES/DE, tests OWASP CRS.
"""
import bz2
import io
import json
import random
import re
import sys
import tarfile
from pathlib import Path
from urllib.request import urlopen

import pandas as pd
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from wafml.http_parser import decode

RAW, P = ROOT / "data/raw", ROOT / "data/processed"
rng = random.Random(7)
HARD = re.compile(r"['\"<>;#|]|--|\b(select|union|insert|update|delete|drop|from|where|script|alert|or|and)\b", re.I)
PATHS = ["/search", "/api/notes", "/feedback", "/blog/comment", "/support", "/profile/update"]
KEYS = ["q", "text", "title", "body", "subject", "note", "bio"]


def skel(s):
    return re.sub(r"\s+|\d+", "", s.lower())


def wrap(v):
    k, p, x = rng.choice(KEYS), rng.choice(PATHS), rng.random()
    if x < .15:
        return f"HEADER\n{rng.choice(['user-agent', 'referer', 'cookie'])}\n{v}\n"
    if x < .45:
        return f"GET\n{p}\n{k}={v}\n"
    if x < .7:
        return f"POST\n{p}\n\n{k}={v}"
    return f"POST\n{p}\n\n" + json.dumps({k: v, "page": rng.randint(1, 99)}, ensure_ascii=False)


def tar(repo):
    f = RAW / "docs" / (repo.replace("/", "_") + ".tar.gz")
    if not f.exists():
        f.write_bytes(urlopen(f"https://codeload.github.com/{repo}/tar.gz/HEAD", timeout=300).read())
    return tarfile.open(fileobj=io.BytesIO(f.read_bytes()))  # lu en mémoire, jamais extrait sur disque


def doc_lines(repo, n):
    """Lignes de prose : les blocs de code sont écartés (ils peuvent contenir de vraies attaques d'exemple)."""
    got = {}
    with tar(repo) as t:
        for m in t:
            if not (m.isfile() and m.name.endswith((".md", ".mdx", ".rst"))):
                continue
            fence = False
            for x in t.extractfile(m).read().decode("utf-8", "replace").splitlines():
                if x.strip().startswith("```"):
                    fence = not fence
                    continue
                x = x.strip()
                if not fence and 8 <= len(x) <= 300 and not re.search(r"<\s*script|javascript:|on(error|load|click)\s*=", x, re.I):
                    got.setdefault(skel(x), x)
    lines = sorted(got.values())
    hard = [x for x in lines if HARD.search(x)]
    easy = [x for x in lines if not HARD.search(x)]
    a = rng.sample(hard, min(len(hard), int(n * .7)))
    return a + rng.sample(easy, min(len(easy), n - len(a)))


b = pd.read_json(P / "dataset_b.jsonl", lines=True)
rows = []
for sp, repos in {"train": ["fastapi/fastapi", "pallets/flask"], "val": ["sveltejs/svelte", "psf/requests"]}.items():
    for r in repos:
        rows += [dict(split=sp, label="benign", source="docs", text=wrap(x)) for x in doc_lines(r, 5000)]
extra = pd.DataFrame(rows)
known = set(b.text.map(skel))
extra["k"] = extra.text.map(skel)
extra = extra[~extra.k.isin(known)].sort_values("split", ascending=False, kind="stable").drop_duplicates("k")
c = pd.concat([b, extra.drop(columns="k")], ignore_index=True)

# Une attaque longue serait tronquée à l'entraînement : label potentiellement faux
long = (c.split == "train") & (c.label != "benign") & (c.text.str.len() > 768)
print("attaques train > 768 retirées :", int(long.sum()))
c = c[~long]
c.to_json(P / "dataset_c.jsonl", orient="records", lines=True, force_ascii=False)
print(c[c.source == "docs"].groupby("split").size().to_dict())

# ---------- Test verrouillé. Chaque ligne a une liste de « vues » (requête + en-têtes), score = max.
known = set(c.text.map(skel))
lock = []
for x in doc_lines("expressjs/expressjs.com", 2500):
    lock.append(dict(label="benign", source="lock_docs", views=[wrap(x)]))
for lang in ("spa", "deu"):
    with bz2.open(RAW / f"locked/{lang}.tsv.bz2", "rt", encoding="utf-8") as f:
        ph = [x.strip().split(chr(9))[2] for x in f]
    lock += [dict(label="benign", source="lock_" + lang, views=[wrap(x)]) for x in rng.sample(ph, 1250)]
skipped = 0
with tar("coreruleset/coreruleset") as t:
    for m in t:
        g = re.search(r"tests/regression/tests/REQUEST-(94[12])[^/]*/(\d+)\.ya?ml$", m.name)
        if not g:
            continue
        fam = "xss" if g[1] == "941" else "sqli"
        for case in yaml.safe_load(t.extractfile(m).read())["tests"]:
            for st in case["stages"]:
                # Seuls les cas où la règle DOIT se déclencher sont des attaques sûres.
                i, o = st["input"], st.get("output") or {}
                if int(g[2]) not in (((o.get("log") or {}).get("expect_ids")) or []):
                    skipped += 1
                    continue
                path, _, q = str(i.get("uri", "/")).partition("?")
                views = ["\n".join([str(i.get("method", "GET")), decode(path), decode(q), decode(str(i.get("data") or ""))])]
                for k, v in (i.get("headers") or {}).items():
                    if k.lower() in ("user-agent", "referer", "cookie") and "CRS test agent" not in str(v):
                        views.append(f"HEADER\n{k.lower()}\n{decode(str(v))}\n")
                lock.append(dict(label=fam, source="lock_crs", views=views))
L = pd.DataFrame(lock)
L["k"] = L.views.map(lambda v: skel("|".join(v)))
L = L[~L.views.map(lambda v: any(skel(x) in known for x in v))].drop_duplicates("k").drop(columns="k")
L.to_json(P / "locked_test.jsonl", orient="records", lines=True, force_ascii=False)
print("verrouillé", L.groupby(["source", "label"]).size().to_dict(), "| cas CRS écartés :", skipped)
