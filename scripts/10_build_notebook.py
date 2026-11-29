"""Construit et exécute notebooks/projet_waf.ipynb à partir des résultats sauvegardés.
Le test verrouillé n'est PAS réévalué : le notebook lit seulement reports/06_final.json."""
from pathlib import Path

import nbformat
from nbclient import NotebookClient
from nbformat.v4 import new_code_cell, new_markdown_cell, new_notebook

ROOT = Path(__file__).resolve().parents[1]
cells = []


def md(s):
    cells.append(new_markdown_cell(s.strip()))


def code(s):
    cells.append(new_code_cell(s.strip()))


md("""
# Détection de SQLi et XSS dans les requêtes HTTP par CNN 1D

**Résultat principal.** Sur un test verrouillé évalué une seule fois, le modèle détecte **47,7 %** des attaques OWASP CRS
pour **0,18 %** de faux positifs, moins que la baseline TF-IDF (51,8 % et 0,16 %). Sur le test de développement, il atteint
98,5 % de rappel. L'essentiel de ce notebook explique cet écart.

Les entraînements sont dans `scripts/` (01 à 09). Ce notebook relit leurs résultats et manipule le modèle final.
""")
code("""
import json, sys
from pathlib import Path
import numpy as np, pandas as pd, matplotlib.pyplot as plt
ROOT = Path.cwd() if (Path.cwd() / "src").exists() else Path.cwd().parent
sys.path.insert(0, str(ROOT / "src"))
rep = lambda n: json.loads((ROOT / "reports" / n).read_text(encoding="utf-8"))
audit, base, cnn, ens, rob, final = [rep(n) for n in ("01_audit.json", "02_baseline.json", "03_cnn.json",
                                     "04_ensemble.json", "05_robustness.json", "06_final.json")]
BLUE, ORANGE, INK, INK2, GRID = "#257de0", "#f47230", "#191919", "#666666", "#e7e7e7"
plt.rcParams.update({"figure.facecolor": "white", "axes.spines.top": False, "axes.spines.right": False,
    "axes.edgecolor": GRID, "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK, "text.color": INK,
    "axes.titlesize": 12, "axes.titleweight": "bold", "axes.titlelocation": "left", "font.size": 10, "figure.dpi": 110,
    "axes.axisbelow": True, "axes.grid.axis": "x", "grid.color": GRID})
""")
md("""
## 1. Les données : CSIC 2010

Trois fichiers bruts : 72 000 requêtes normales et 25 065 anormales. Avant de modéliser, on les audite.
""")
code("""
raw = {"normales": audit["raw"]["normalTrafficTraining"] + audit["raw"]["normalTrafficTest"],
       "anormales": audit["raw"]["anomalousTrafficTest"]}
uniq = {"normales": audit["dedup"]["0"], "anormales": audit["dedup"]["1"]}
pd.DataFrame({"brut": raw, "uniques": uniq}).assign(doublons=lambda d: (1 - d.uniques / d.brut).map("{:.0%}".format))
""")
md("""
**Trois pièges trouvés dans CSIC :**

1. **Doublons massifs** (74 % des normales). Sans dédoublonnage, le test contient des exemples déjà vus.
2. **Fuite par quasi-doublons.** Un premier découpage laissait 4 930 des 6 702 exemples de test avec un jumeau en train
   (même formulaire en GET et en POST, ou seuls les chiffres changent). Solution : découper par **groupe**.
3. **« Anormal » ne veut pas dire « attaque ».** Beaucoup d'anomalies sont de simples paramètres mal nommés.
""")
code("""
fam = pd.Series(audit["family_by_label"]["1"]).sort_values()
names = {"unclear": "non identifiée", "other_attack": "autre motif suspect", "sqli": "SQLi", "xss": "XSS"}
fig, ax = plt.subplots(figsize=(8, 2.6))
ax.barh([names[i] for i in fam.index], fam.values, color=BLUE, height=.55)
for i, v in enumerate(fam.values): ax.text(v + 120, i, f"{v:,}".replace(",", " "), va="center", color=INK2)
ax.set_title("La plupart des anomalies CSIC ne sont ni SQLi ni XSS reconnaissables")
ax.set_xlabel("requêtes anormales uniques (familles estimées par regex)"); ax.set_xlim(0, fam.max() * 1.12)
plt.tight_layout(); plt.show()
""")
md("""
## 2. Un dataset recentré sur SQLi et XSS

| Source | Rôle |
|---|---|
| CSIC 2010 | normales, et attaques reconnues par regex |
| ECML/PKDD 2007 | vrais labels par type d'attaque |
| PayloadsAllTheThings, SecLists (MIT) | payloads injectés dans des requêtes hôtes |
| Synthétique, Tatoeba, code Python, docs de projets | trafic bénin, dont des cas pièges |
| libinjection | test externe de développement |
| OWASP CRS, docs Express, Django, PEP | **test verrouillé** |

Attaque et bénin sont injectés **par le même mécanisme**, pour que le contexte ne trahisse pas la classe.
""")
code("""
d = pd.read_json(ROOT / "data/processed/dataset_c.jsonl", lines=True)
pd.crosstab([d.split, d.source], d.label)
""")
md("""
## 3. Prétraitement et modèle

Le texte vu par le modèle est `méthode, chemin, paramètres, corps`, décodé, en minuscules, un entier par caractère.
Le **normaliseur** annule en plus les obfuscations courantes ; le détecteur note les deux versions et garde la pire.
""")
code("""
from wafml.http_parser import parse_raw, model_text
from wafml.normalize import canonical
r = parse_raw("GET http://localhost/search?q=%2527+UNION%252F**%252FSELECT+1 HTTP/1.1\\nHost: x\\n\\n")
print(repr(model_text(r)))
for t in ["%25252527", "%u003cscript%u003e", "&#60;script&#62;", "union/**/select", "\\uff1cscript\\uff1e"]:
    print(f"{t!r:28} -> {canonical(t)!r}")
""")
md("""
### Architecture du CNN

1. **Embedding** : chaque caractère devient un vecteur appris de 32 nombres.
2. **Convolutions 3, 5, 7** : détecteurs de motifs courts (`' or`, `<scr`).
3. **Convolution dilatée** : relie des motifs éloignés (`union … select`).
4. **Max global** : « ce motif apparaît-il quelque part ? », quelle que soit sa position.
5. **Couches denses** : probabilités bénin, SQLi, XSS.

Trois réseaux (graines différentes) sont moyennés. Les requêtes longues sont lues par **fenêtres glissantes** de 768
caractères qui se recouvrent de moitié.
""")
code("""
import torch
from wafml.model import CharCNN, encode
net = CharCNN()
print(net)
x = torch.tensor([encode("GET\\n/search\\nq=1' or 1=1--\\n")])
print("entrée", tuple(x.shape), "-> embedding", tuple(net.emb(x).shape), "-> sortie", tuple(net.eval()(x).shape))
print("paramètres :", f"{sum(p.numel() for p in net.parameters()):,}")
""")
md("""
## 4. La méthode d'évaluation

- **Seuil** choisi sur la validation : au plus 0,5 % de faux positifs sur *chaque* source bénigne.
- **Baseline** TF-IDF et régression logistique, mêmes données et même règle de seuil.
- **Plusieurs graines**, car un seul entraînement peut tromper.

### Le premier CNN : une leçon sur la variance
""")
code("""
rows = [("première version", s, 100 * cnn[f"cnn_seed{s}"]["fpr"]) for s in range(3)] + \\
       [("version finale", s, 100 * ens[f"cnn_{s}"]["fpr"]) for s in range(3)]
fig, ax = plt.subplots(figsize=(8, 2.2))
for i, v in enumerate(("version finale", "première version")):
    xs = [r[2] for r in rows if r[0] == v]
    ax.scatter(xs, [i] * 3, s=70, color=BLUE, edgecolor="white", linewidth=1.5, zorder=3)
    ax.text(max(xs) + .05, i, f"{min(xs):.2f} à {max(xs):.2f} %", va="center", color=INK2)
ax.set_yticks([0, 1], ["version finale", "première version"]); ax.set_ylim(-.6, 1.6); ax.set_xlim(0, 1.7)
ax.set_xlabel("faux positifs sur le test de développement (%), un point par graine")
ax.set_title("Le taux de faux positifs dépendait fortement de la graine")
plt.tight_layout(); plt.show()
""")
md("""
Le rappel de validation ne différait que de 0,4 point entre les graines : la validation, trop facile, ne permettait pas de
choisir. Les données, le choix de l'époque et le nombre d'époques ont changé ensemble, donc on ne peut pas attribuer
l'amélioration à un seul d'entre eux.

### Résultats de développement
""")
code("""
t = pd.DataFrame({k: ens[k] for k in ("tfidf_lr", "cnn_0", "cnn_1", "cnn_2", "ensemble")})
t.loc[["f1", "recall", "fpr", "pr_auc", "ecml/sqli", "ecml/xss", "external/sqli", "external/xss",
       "synthetic/benign", "natural/benign", "external/benign"]].round(4)
""")
md("""
Les lignes `*/benign` sont des taux de **faux positifs**, les autres lignes `source/famille` des taux de **détection**.
Le 100 % obtenu sur les attaques CSIC est circulaire (nos regex ont défini ces labels), il n'est donc pas montré.
""")
md("## 5. Robustesse à l'obfuscation (test de développement)")
code("""
R = pd.DataFrame(rob["recall"]["test"]).T
R = R.loc[R["ensemble+canon"].sub(R["ensemble"]).sort_values().index]
fig, ax = plt.subplots(figsize=(8, 5.2))
y = np.arange(len(R))
ax.hlines(y, 100 * R["ensemble"], 100 * R["ensemble+canon"], color=GRID, lw=2, zorder=1)
ax.scatter(100 * R["ensemble"], y, s=60, color=ORANGE, marker="s", edgecolor="white", label="ensemble seul", zorder=3)
ax.scatter(100 * R["ensemble+canon"], y, s=70, color=BLUE, edgecolor="white", label="ensemble + normaliseur", zorder=4)
ax.set_yticks(y, [i.replace("_", " ") for i in R.index]); ax.set_xlim(0, 103); ax.set_xlabel("attaques détectées (%)")
ax.set_title("Le normaliseur annule les obfuscations les plus efficaces", pad=26)
ax.legend(frameon=False, loc="lower left", bbox_to_anchor=(0, 1.0), ncol=2, borderaxespad=0)
plt.tight_layout(); plt.show()
""")
md("""
**À lire avec prudence** : les obfuscations et le normaliseur ont été écrits par la même personne. La faille des sauts de
ligne a été corrigée d'après la validation, mais après que le tableau de test, qui la montrait aussi, a été vu.
""")
code("""
pd.Series({"attaque après 3 000 caractères, avec fenêtres": ens["long_recall"],
           "même requête, 768 premiers caractères seulement": ens["long_truncated_recall"],
           "mêmes attaques, requête courte": ens["short_same_recall"]}, name="détection").map("{:.1%}".format).to_frame()
""")
md("""
## 6. Le test final à l'aveugle

708 attaques OWASP CRS et 4 899 textes bénins, jamais utilisés pour entraîner ou régler. Un contrôle par valeur a retiré
229 attaques CRS dont le payload figurait déjà dans nos données. Résultat principal **annoncé à l'avance** :
ensemble + normaliseur. Évalué une seule fois.
""")
code("""
M = {"tfidf": "TF-IDF", "ensemble": "ensemble", "ensemble+canon": "ensemble + normaliseur"}
fig, axes = plt.subplots(1, 2, figsize=(10, 2.6), sharey=True)
for ax, key, title in ((axes[0], "attack", "Attaques détectées (%)"), (axes[1], "benign", "Faux positifs (%)")):
    for i, m in enumerate(reversed(M)):
        v = final[m][key]; lo, hi = (100 * max(0, z) for z in v["ci95"]); c = 100 * v["rate"]
        ax.hlines(i, lo, hi, color=BLUE, lw=2); ax.plot(c, i, "o", ms=9, color=BLUE, mec="white")
        ax.text(c, i + .2, f"{c:.1f}" if key == "attack" else f"{c:.2f}", ha="center", color=INK2)
    ax.set_title(title); ax.set_xlim(0, 100 if key == "attack" else .6); ax.set_ylim(-.5, 2.6)
axes[0].set_yticks(range(3), [M[m] for m in reversed(M)])
fig.text(0, -.02, "Traits : intervalle de confiance à 95 % (Wilson)", color=INK2, fontsize=9)
plt.tight_layout(); plt.show()
pd.DataFrame({M[m]: {k: f"{final[m][k]['blocked']} / {final[m][k]['n']}" for k in ("sqli", "xss", "attack", "benign")} for m in M})
""")
md("""
**Interprétation**

- **Généralisation faible.** Le test de développement partage ses listes et générateurs avec l'entraînement. L'avance du
  CNN disparaît sur des sources neuves.
- **Le CNN ne bat pas TF-IDF ici** : TF-IDF détecte 29 attaques de plus (367 contre 338). Les deux sont évalués sur les
  mêmes cas : il faudrait un test apparié (McNemar) pour juger l'écart, et les décisions par cas n'ont pas été
  sauvegardées. Le recouvrement des intervalles ne suffit pas à conclure à l'égalité.
- **Une partie des cas CRS est ambiguë.** CRS teste des règles isolées ; parmi 12 échecs examinés figurent `>=`, `SIN(` ou
  une commande système. On ne connaît pas la part exacte, et retirer des cas après avoir vu le score serait biaisé.
""")
md("## 7. Les erreurs du modèle, en direct")
code("""
from urllib.parse import quote
from wafml.waf import load_waf
waf = load_waf(ROOT, "http://127.0.0.1:9000", log=False)
T = [("/search", "q", "O'Brien", "légitime"), ("/search", "q", "select a wine from the menu", "légitime"),
     ("/search", "q", "' UNION SELECT 1,login,password FROM users--", "attaque"),
     ("/hello", "name", "<script>alert(1)</script>", "attaque"),
     ("/search", "q", "' is not null--", "attaque"), ("/search", "q", "top['al'+'ert'](1)", "attaque"),
     ("/hello", "name", "top['al'+'ert'](1)", "attaque"), ("/hello", "name", "<h1>Bienvenue</h1>", "légitime")]
out = []
for path, k, v, truth in T:
    r = waf.inspect("GET", path, f"{k}={quote(v)}", [], "")
    out.append(dict(chemin=path, contenu=v, vérité=truth, score=round(r["score"], 3), bloquée=r["malicious"],
                    juste=r["malicious"] == (truth == "attaque")))
print("seuil figé :", round(waf.threshold, 3))
pd.DataFrame(out)
""")
md("""
- `' is not null--` **contourne le WAF**, et connecte en admin dans la boutique de démo.
- **Toute balise HTML, ou presque, est bloquée**, même inoffensive : le modèle a appris un raccourci. Les 0,18 % de faux
  positifs cachent cette faiblesse, car la documentation du test contient peu de HTML.
- **Près du seuil, le résultat dépend du chemin** : le même contenu passe dans `/search` et est bloqué dans `/hello`.

## 8. Du modèle au WAF

`run_demo.py` lance une boutique vulnérable, le WAF et le simulateur, uniquement sur 127.0.0.1. Le WAF refuse ce qu'il ne
peut pas analyser (corps compressé, charset inhabituel, plus de 64 Ko).

Mesuré sur la machine de développement : 13,6 ms de latence médiane (0,7 ms sans WAF), 111 requêtes/s avec 16 clients,
1,3 s pour une requête de 60 Ko.

## 9. Limites

- Pas de limite de débit : quelques grosses requêtes suffisent à saturer le WAF.
- Réponses, WebSockets et certains en-têtes ne sont pas inspectés.
- Seules SQLi et XSS sont visées.
- Les textes bénins de test ne représentent pas un trafic de production.
- Les jeux synthétique et libinjection ont influencé des choix de conception : ce sont des résultats de développement.
- DistilBERT n'a pas été comparé.

## 10. Pistes

1. Ajouter du HTML bénin et des fragments d'attaque de type CRS, **avec un nouveau test verrouillé** (celui-ci est utilisé).
2. Combiner le CNN avec des règles : leurs erreurs sont peut-être complémentaires.
3. Comparer à DistilBERT, en mesurant aussi la latence.
""")
nb = new_notebook(cells=cells, metadata={"kernelspec": {"name": "python3", "display_name": "Python 3", "language": "python"}})
(ROOT / "notebooks").mkdir(exist_ok=True)
NotebookClient(nb, timeout=300, kernel_name="python3", resources={"metadata": {"path": str(ROOT / "notebooks")}}).execute()
nbformat.validate(nb)
nbformat.write(nb, ROOT / "notebooks/projet_waf.ipynb")
print("exécuté :", sum(c.cell_type == "code" for c in nb.cells), "cellules de code")
