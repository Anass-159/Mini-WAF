"""Étape 2a : dataset B = {bénin, sqli, xss} depuis CSIC, ECML, listes de payloads et trafic bénin synthétique.

Règles anti-fuite : chaque source est découpée par GROUPE (squelette sans chiffres, espaces ni casse) ;
un payload de test n'est injecté que dans une requête hôte de test ; libinjection n'est jamais vu en train.
"""
import bz2
import hashlib
import json
import os
import random
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from wafml.http_parser import decode

RAW, OUT = ROOT / "data/raw", ROOT / "data/processed"
rng = random.Random(42)
rows, stats = [], Counter()


def skel(s):
    return re.sub(r"\s+|\d+", "", s.lower())


def split_of(key):
    h = int(hashlib.sha256(key.encode("utf-8", "replace")).hexdigest(), 16) % 100
    return "train" if h < 70 else "val" if h < 80 else "test"


def add(source, label, split, text):
    rows.append(dict(source=source, label=label, split=split, text=text))


# ---------- 1. CSIC : normales + attaques reconnues. Le reste (typos...) est mis de côté.
csic = pd.read_json(OUT / "csic2010.jsonl", lines=True)
for r in csic.itertuples():
    if r.label == 0:
        add("csic", "benign", r.split, r.text)
    elif r.family in ("sqli", "xss"):
        add("csic", r.family, r.split, r.text)

# ---------- 2. ECML : vrais labels. Les motifs servent seulement à LOCALISER l'attaque.
LOC = {
    "SqlInjection": re.compile(
        r"\bunion\s+(all\s+)?select\b|\bselect\b.+\bfrom\b|'\s*(or|and)\b|\bdrop\s+table|"
        r"\binsert\s+into|\bdelete\s+from|\bexec\b.+xp_|bulk\s+insert|';", re.I | re.S),
    "XSS": re.compile(
        r"<\s*\w+[^>]*(script|style|src|on\w+)|javascript\s*:|vbscript\s*:|document\.", re.I | re.S),
}
N = "{http://www.example.org/ECMLPKDD}"
seen, header_benign = set(), []
for _, e in ET.iterparse(RAW / "ecml/learning_dataset.xml"):
    if e.tag != N + "sample":
        continue
    types = {t.text for t in e.iter(N + "type")}
    req = e.find(N + "request")
    uri, query, body, headers, method = (
        (req.findtext(N + k) or "").strip() for k in ("uri", "query", "body", "headers", "method"))
    text = "\n".join([method, decode(uri), decode(query), decode(body)])
    key = skel(text)
    e.clear()
    if len(types) != 1:
        stats["ecml_multilabel_exclus"] += 1
        continue
    t = types.pop()
    if t not in ("Valid", "SqlInjection", "XSS"):
        stats["ecml_autre_attaque_exclue"] += 1
        continue
    if key in seen:
        stats["ecml_doublon"] += 1
        continue
    seen.add(key)
    sp = split_of(key)
    if t == "Valid":
        add("ecml", "benign", sp, text)
        if rng.random() < .15:
            for line in headers.split("\n"):
                k, s, v = line.partition(":")
                if s and k.strip().lower() in ("user-agent", "referer", "cookie", "accept-language"):
                    header_benign.append((sp, f"HEADER\n{k.strip().lower()}\n{decode(v.strip())}\n"))
    elif LOC[t].search(decode(headers)) and not LOC[t].search(text):
        stats["ecml_attaque_dans_entetes_exclue"] += 1
    else:
        add("ecml", "sqli" if t == "SqlInjection" else "xss", sp, text)
for sp, t in header_benign:
    add("header", "benign", sp, t)


# ---------- 3. Payloads injectés dans des requêtes hôtes bénignes
def read_lines(f):
    return [x.strip() for x in f.read_text(encoding="utf-8", errors="replace").splitlines() if x.strip()]


def usable(p, fam):
    if not 5 <= len(p) <= 600 or p.startswith("#"):
        return False
    if fam == "sqli":
        return bool(re.search(r"['\"=();#*|]|--", p))
    return bool(re.search(r"[<>]|javascript|on\w+\s*=|alert|%3c|\\x3c", p, re.I))


SKIP = re.compile(r"jsonp_endpoint|swf_fuzz|With-Context|NoSQL|Generic_Fuzz")
payloads = {}
for f in sorted((RAW / "payloads_train").rglob("*.txt")):
    if SKIP.search(f.name):
        continue
    fam = "xss" if "XSS" in f.name.upper() else "sqli"
    for p in read_lines(f):
        p = decode(p)
        if usable(p, fam):
            payloads.setdefault(skel(p), (p, fam))
for fam in ("sqli", "xss"):
    stats["payloads_uniques_" + fam] = sum(f == fam for _, f in payloads.values())

# Trafic bénin synthétique, avec des cas pièges (apostrophes, mots SQL, code, maths)
NAMES = ["O'Brien", "D'Angelo", "Zoé", "Jean-Marc", "L'Hôpital", "Fatima", "McDonald's", "Anaïs",
         "N'Golo", "Chloé", "Youssef", "Sinéad O'Connor"]
NOUNS = ["report", "table", "seat", "hotel", "order", "group", "union", "drop", "update", "script", "image",
         "cursor", "index", "value", "alert", "course", "music", "cookie"]
TPL = ["{n}", "select a {w} from the {w2} menu", "{w} and {w2} = good", "Tom & Jerry's {w}",
       "if a < {d} and b > {d2}", "union of {w} workers", "please drop the {w} at {d} Main St",
       "how to update my {w}?", "{n} or {n2}, {d}% off", "C'est l'{w} de {n}", "#{w} #{w2}",
       '{{"{w}": {d}, "name": "{n}"}}', "I <3 {w}", "script for the {w} play", "what is an SQL {w}? -- {n}",
       "price=={d} && qty!={d2}", "order by phone; call {n}", "{w}@{w2}.com", "https://{w}.com/{w2}?id={d}&p={d2}",
       "insert the {w} into slot {d}", 'she said "{w}" (twice)', "{w}->{w2}; done", "delete {w} from my {w2}",
       "<{n}> wrote: {w}", "image onload {w} event", "javascript {w} tutorial {d}", "where {w} is not {w2}",
       "* {w}\n* {w2}", "alert: {w} at {d}:{d2}", "rock'n'roll {w} '{d}", "{d}/{d2} - {w}", "{w}+{w2}={d}"]
# Découpage par GABARIT : les formes bénignes du test sont inédites.
tpl_split = {t: ("test" if i % 4 == 1 else "val" if i % 8 == 7 else "train") for i, t in enumerate(TPL)}


def benign_value(sp):
    t = rng.choice([x for x in TPL if tpl_split[x] == sp])
    return t.format(n=rng.choice(NAMES), n2=rng.choice(NAMES), w=rng.choice(NOUNS), w2=rng.choice(NOUNS),
                    d=rng.randint(1, 999), d2=rng.randint(1, 99))


hosts = {s: [r["text"] for r in rows if r["label"] == "benign" and r["source"] in ("csic", "ecml")
             and r["split"] == s and "=" in r["text"]] for s in ("train", "val", "test")}
PATHS = ["/search", "/api/v1/users", "/login", "/comments", "/products", "/api/items", "/contact", "/profile"]
KEYS = ["q", "id", "name", "comment", "email", "search", "user", "message", "page", "filter"]


def inject(value, sp):
    """Même mécanisme pour l'attaque et le bénin : le contexte ne doit pas trahir la classe."""
    kind = rng.random()
    if kind < .15:
        return f"HEADER\n{rng.choice(['user-agent', 'referer', 'cookie'])}\n{value}\n"
    k, p = rng.choice(KEYS), rng.choice(PATHS)
    if kind < .35:
        return f"GET\n{p}\n{k}={value}\n"
    if kind < .50:
        return f"POST\n{p}\n\n{k}={value}"
    if kind < .65:
        return f"POST\n{p}\n\n" + json.dumps({k: value, "id": rng.randint(1, 999)}, ensure_ascii=False)
    method, path, q, b = (rng.choice(hosts[sp]).split("\n", 3) + ["", "", ""])[:4]
    in_query = "=" in q
    ps = (q if in_query else b).split("&")
    i = rng.randrange(len(ps))
    ps[i] = ps[i].split("=")[0] + "=" + value
    part = "&".join(ps)
    return "\n".join([method, path, part, b] if in_query else [method, path, q, part])


for key, (p, fam) in payloads.items():
    sp = split_of("pl" + key)
    for _ in range(3 if fam == "sqli" else 1):
        pre = rng.choice(["", "", "1", "abc ", "42"] if fam == "sqli" else ["", "", "hello "])
        add("payload", fam, sp, inject(pre + p, sp))
for sp, n in (("train", 9000), ("val", 1300), ("test", 2600)):
    for _ in range(n):
        add("synthetic", "benign", sp, inject(benign_value(sp), sp))

# ---------- 3b. Trafic bénin naturel : phrases EN/FR (Tatoeba, CC BY) et code/prose de la lib standard Python.
# Découpage par phrase (Tatoeba) ou par fichier (code). L'état du générateur est restauré pour ne pas modifier les autres échantillons.
saved = rng.getstate()
CODE_ATTACK = re.compile(r"<\s*script|javascript:|union\s+select|onerror\s*=|alert\(", re.I)
natural = {"train": [], "val": [], "test": []}
for lang in ("eng", "fra"):
    with bz2.open(RAW / f"tatoeba/{lang}.tsv.bz2", "rt", encoding="utf-8") as f:
        phrases = [x.strip().split(chr(9))[2] for x in f]
    for x in rng.sample(phrases, 12000):
        w = x.split()
        whole = rng.random() < .5
        i = 0 if whole else rng.randrange(len(w))
        v = " ".join(w if whole else w[i:i + rng.randint(1, 8)])
        natural[split_of("tato" + skel(x))].append(v)
LIB = Path(os.__file__).parent
for f in sorted(LIB.glob("*.py")) + sorted((LIB / "asyncio").glob("*.py")) + sorted((LIB / "email").glob("*.py")):
    lines = [x for x in read_lines(f) if 4 <= len(x) <= 160 and not CODE_ATTACK.search(x)]
    natural[split_of("lib" + f.name)] += rng.sample(lines, min(80, len(lines)))
for sp, vals in natural.items():
    for v in vals:
        case = rng.random()
        add("natural", "benign", sp, inject(v.upper() if case < .1 else v, sp))
stats.update({"naturel_" + k: len(v) for k, v in natural.items()})
rng.setstate(saved)

# Dédoublonnage ; un texte présent dans plusieurs parties reste seulement dans le test (puis val)
d = pd.DataFrame(rows)
d["k"] = d.text.map(skel)
d["o"] = d.split.map({"test": 0, "val": 1, "train": 2})
conf = d.groupby("k").label.transform("nunique") > 1
stats["textes_contradictoires_retires"] = int(conf.sum())
d = d[~conf].sort_values("o", kind="stable").drop_duplicates("k")
assert d.groupby("k").split.nunique().max() == 1

# ---------- 4. Test externe : libinjection (sous-échantillonné par fichier), hors payloads connus
ext, known = [], set(payloads)
for f in sorted((RAW / "external_libinjection").glob("data_*.txt")):
    fam = "benign" if "false_positives" in f.name else "xss" if "xss-" in f.name else "sqli"
    got = {}
    for p in read_lines(f):
        if p.startswith("#"):
            continue
        if "shazzer" in f.name:
            p = p.split("|", 5)[-1]
        p = decode(p)
        if 2 <= len(p) <= 600:
            got.setdefault(skel(p), p)
    new = [p for k, p in got.items() if k not in known]
    stats["externe_deja_vus_retires"] += len(got) - len(new)
    rng.shuffle(new)
    ext += [dict(source=f.stem[5:], label=fam, text=f"GET\n/search\nq={p}\n") for p in new[:500]]
e = pd.DataFrame(ext)
e.to_json(OUT / "external_test.jsonl", orient="records", lines=True, force_ascii=False)
d[["split", "label", "source", "text"]].to_json(OUT / "dataset_b.jsonl", orient="records", lines=True,
                                                force_ascii=False)
print(dict(stats))
print(pd.crosstab([d.split, d.source], d.label, margins=True))
print(d.text.str.len().describe(percentiles=[.5, .9, .95, .99]).round(0).to_dict())
print("externe", e.label.value_counts().to_dict())
