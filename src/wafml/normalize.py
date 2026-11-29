"""Forme canonique : annule les obfuscations courantes. Le détecteur note le texte d'origine ET cette forme."""
import html
import re
import unicodedata
from urllib.parse import unquote


def canonical(t: str, rounds: int = 6) -> str:
    for _ in range(rounds):  # jusqu'au point fixe : encodages empilés
        old = t
        t = re.sub(r"%u([0-9a-fA-F]{4})|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})",
                   lambda m: chr(int(m[1] or m[2] or m[3], 16)), t)
        t = html.unescape(unquote(t, encoding="latin-1"))
        if t == old:
            break
    t = unicodedata.normalize("NFKC", t)  # ＜ pleine chasse -> <
    t = re.sub(r"[\x00-\x08\x0e-\x1f​-‏﻿]", "", t)
    t = re.sub(r"/\*!\d*(.*?)\*/", r" \1 ", t, flags=re.S)  # commentaires exécutables MySQL
    t = re.sub(r"(?<=\w)/\*.*?\*/(?=\w)", " ", t, flags=re.S)  # union/**/select
    t = re.sub(r"[ \t\r\f\v\xa0]+", " ", t)
    # « union<saut de ligne>select » : seuls les sauts de ligne structurels (méthode, chemin, bords) sont gardés
    p = t.split("\n", 2)
    if len(p) == 3:
        m = re.fullmatch(r"(\n?)(.*?)(\n?)", p[2], re.S)
        p[2] = m[1] + re.sub(r"\s*\n\s*", " ", m[2]) + m[3]
        t = "\n".join(p)
    return t


def views(t: str) -> list[str]:
    c = canonical(t)
    return [t] if c == t else [t, c]
