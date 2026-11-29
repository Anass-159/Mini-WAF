"""Lecture des requêtes HTTP brutes et normalisation (partagée par l'entraînement et le WAF)."""
import re
from dataclasses import dataclass, field
from urllib.parse import unquote_plus

REQ_LINE = re.compile(r"^([A-Z]+) (\S.*?) HTTP/1\.[01]\r?$", re.M)


@dataclass
class HttpRequest:
    method: str
    path: str
    query: str = ""
    headers: dict = field(default_factory=dict)  # noms en minuscules
    body: str = ""


def parse_raw(raw: str) -> HttpRequest:
    head, _, body = raw.replace("\r\n", "\n").partition("\n\n")
    lines = head.split("\n")
    m = REQ_LINE.match(lines[0])
    if not m:
        raise ValueError(f"Ligne de requête invalide : {lines[0][:80]!r}")
    # On coupe à la main : urlsplit perdrait le fragment (« # » est un commentaire SQL).
    url = re.sub(r"^https?://[^/]*", "", m[2])
    path, _, query = url.partition("?")
    headers = {}
    for line in lines[1:]:
        k, sep, v = line.partition(":")
        if sep:
            headers[k.strip().lower()] = v.strip()
    return HttpRequest(m[1], path, query, headers, body.strip())


def iter_file(path):
    """Découpe un fichier CSIC en requêtes. latin-1 : jamais d'erreur de décodage."""
    with open(path, encoding="latin-1", newline="") as f:
        text = f.read()
    starts = [m.start() for m in REQ_LINE.finditer(text)]
    for a, b in zip(starts, starts[1:] + [len(text)]):
        yield parse_raw(text[a:b])


def decode(s: str, rounds: int = 3) -> str:
    """Décodage URL répété : contre le double encodage (%2527 -> %27 -> ')."""
    for i in range(rounds):
        new = unquote_plus(s, encoding="latin-1") if i == 0 else \
            re.sub(r"%([0-9a-fA-F]{2})", lambda m: chr(int(m[1], 16)), s)
        if new == s:
            break
        s = new
    return s


def model_text(r: HttpRequest) -> str:
    """Texte vu par le modèle : méthode, chemin, paramètres et corps, décodés."""
    return "\n".join([r.method, decode(r.path), decode(r.query), decode(r.body)])
