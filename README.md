# Mini-WAF : détection de SQLi et XSS par CNN 1D

Projet académique : un modèle qui classe les requêtes HTTP, un proxy WAF qui l'utilise en direct, et un simulateur d'attaques.

## Résultat

| | Test de développement | **Test final à l'aveugle** |
|---|---|---|
| Attaques détectées | 98,5 % | **47,7 %** [44,1 à 51,4] (708 attaques OWASP CRS) |
| Faux positifs | 0,22 % | **0,18 %** [0,10 à 0,35] (4 899 textes) |

Au test final, l'ensemble de CNN **ne bat pas** la baseline TF-IDF (51,8 %, soit 29 attaques de plus ; écart non testé statistiquement). Le modèle connaît
bien les attaques proches de ses données et généralise mal aux autres. Les faux positifs sont sous-estimés pour les sites
qui acceptent du HTML : le modèle bloque presque toutes les balises. Analyse complète : `notebooks/projet_waf.ipynb`.

## Installation

Python 3.14, GPU CUDA facultatif (utile seulement pour l'entraînement).

```powershell
py -3.14 -m venv C:\chemin\venv
C:\chemin\venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Lancer la démo

```powershell
C:\chemin\venv\Scripts\python.exe run_demo.py
```

Console : http://127.0.0.1:8001. Boutique protégée : http://127.0.0.1:8000. Sans protection : http://127.0.0.1:9000. La démo n'a besoin que de `models/ensemble.pt` et `reports/05_robustness.json`.

**La boutique (port 9000) est volontairement vulnérable.** Tout écoute sur 127.0.0.1 : ne l'exposez pas sur un réseau.
Les URL reçues sont journalisées dans `reports/waf_events.jsonl`.

## Organisation

| Chemin | Contenu |
|---|---|
| `src/wafml/` | parseur, normaliseur, CNN, détecteur, WAF, boutique, simulateur |
| `scripts/01_prepare.py` | audit et découpage de CSIC 2010 |
| `scripts/02_enrich.py`, `03_baseline.py` | dataset B, baselines A et B |
| `scripts/04_train_cnn.py` | premier CNN (3 graines) |
| `scripts/05_prepare_v2.py`, `06_train_ensemble.py` | données finales, ensemble de 3 CNN |
| `scripts/07_fix_locked.py`, `08_robustness.py` | assainissement du test verrouillé, obfuscation |
| `scripts/09_final_eval.py` | test final, **une seule exécution** |
| `scripts/10_build_notebook.py` | génère le notebook |
| `reports/` | résultats chiffrés de chaque étape |
| `tests/` | tests unitaires (`pytest tests`) et de bout en bout (`e2e_waf.py`, `e2e_sim.py dossier`, `e2e_ui.py dossier`) |

## Reproduire

Les scripts s'exécutent dans l'ordre de leur numéro. Les données brutes sont à placer ainsi :

| Dossier `data/raw/` | Source |
|---|---|
| `csic2010/`, `ecml/` | https://gitlab.fing.edu.uy/gsi/web-application-attacks-datasets |
| `payloads_train/patt`, `payloads_train/seclists` | swisskyrepo/PayloadsAllTheThings, danielmiessler/SecLists (GitHub) |
| `external_libinjection/` | client9/libinjection (GitHub), fichiers préfixés `data_` |
| `tatoeba/`, `locked/` | https://downloads.tatoeba.org (eng, fra ; spa, deu), licence CC BY |
| `docs/` | téléchargé par les scripts 05 et 07 |

Les sources externes n'ont pas été figées à une version : un nouveau téléchargement, ou une autre version de Python (dont le
code sert de texte bénin), peut changer légèrement les données. `09_final_eval.py` refuse de s'exécuter si
`reports/06_final.json` existe. Vérifiez les licences avant de redistribuer `data/raw`.

## Limites

Pas de limite de débit, réponses et WebSockets non inspectés, SQLi et XSS seulement, API d'administration locale sans mot de
passe, pas de comparaison avec DistilBERT. Ce projet est une démonstration, pas une protection de production.
