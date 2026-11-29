"""Simulateur d'attaques : page web + envoi de la même requête AVEC et SANS WAF. Cibles locales uniquement."""
import time
from pathlib import Path

import httpx
from starlette.responses import FileResponse, JSONResponse
from starlette.routing import Route

WEB = Path(__file__).with_name("web")
from .ports import PROXY, SHOP  # jamais configurable depuis la page
CSP = {"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                                  "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
       "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"}

# expect : ce que le modèle fait réellement (vérifié par tests/e2e_sim.py), y compris ses erreurs.
CASES = [
    dict(group="Trafic légitime", items=[
        dict(name="Recherche simple", via="search", payload="vin", expect="allowed"),
        dict(name="Apostrophe", via="search", payload="O'Brien", expect="allowed"),
        dict(name="Mots SQL en anglais", via="search", payload="select a wine from the menu", expect="allowed"),
        dict(name="Code et comparaison", via="comment", payload="if (a < b) { c(); }", expect="allowed"),
        dict(name="Connexion normale", via="login", payload="demo_client", expect="allowed"),
    ]),
    dict(group="Injection SQL", items=[
        dict(name="Vol des mots de passe", via="search", payload="' UNION SELECT 1,login,password FROM users--", expect="blocked"),
        dict(name="Connexion sans mot de passe", via="login", payload="' OR 1=1--", expect="blocked"),
        dict(name="Commentaires SQL", via="search", payload="'/**/uNiOn/**/sElEcT/**/1,login,password/**/from/**/users--", expect="blocked"),
        dict(name="Dans le cookie", via="cookie", payload="' OR '1'='1", expect="blocked"),
    ]),
    dict(group="XSS", items=[
        dict(name="Script réfléchi", via="hello", payload="<script>alert(1)</script>", expect="blocked"),
        dict(name="Image piégée", via="hello", payload="<img src=x onerror=alert(1)>", expect="blocked"),
        dict(name="SVG", via="hello", payload="<svg/onload=alert(1)>", expect="blocked"),
        dict(name="Entités HTML", via="hello", payload="&#60;script&#62;alert(1)&#60;/script&#62;", expect="blocked"),
        dict(name="Dans le User-Agent", via="ua", payload="<script>alert(1)</script>", expect="blocked"),
    ]),
    dict(group="Cas difficiles (le modèle se trompe)", items=[
        dict(name="SQLi ratée : connexion admin", via="login", payload="' is not null--", expect="allowed", wrong=True),
        dict(name="SQLi ratée : tout le catalogue", via="search", payload="' is not null--", expect="allowed", wrong=True),
        dict(name="Fragment JS raté (sans effet ici)", via="search", payload="top['al'+'ert'](1)", expect="allowed", wrong=True),
        dict(name="Faux positif : HTML inoffensif", via="hello", payload="<h1>Bienvenue</h1>", expect="blocked", wrong=True),
        dict(name="Faux positif : balise de doc", via="search", payload='<Param name="root" type="String">', expect="blocked", wrong=True),
    ]),
]
VIAS = {"search", "hello", "login", "comment", "cookie", "ua"}


def build(via, payload):
    """(méthode, chemin, arguments httpx) pour chaque point d'entrée."""
    if via in ("search", "hello"):
        return "GET", "/" + via, dict(params={"q" if via == "search" else "name": payload})
    if via == "login":
        pw = "autre-secret-fictif" if payload == "demo_client" else "x"
        return "POST", "/login", dict(data={"login": payload, "password": pw})
    if via == "comment":
        return "POST", "/comment", dict(json={"comment": payload})
    # httpx refuse les caractères non ASCII et de contrôle dans les en-têtes : on envoie des octets UTF-8
    val = ("id=" if via == "cookie" else "") + payload
    return "GET", "/", dict(headers={"Cookie" if via == "cookie" else "User-Agent": val.encode("utf-8")})


def routes(waf):
    def page(name, kind):
        async def f(_):
            return FileResponse(WEB / name, media_type=kind, headers=CSP)
        return f

    async def config(_):
        return JSONResponse({"proxy": PROXY, "shop": SHOP})

    async def cases(_):
        return JSONResponse(CASES)

    async def send(request):
        if request.headers.get("x-waf-admin") != "1":
            return JSONResponse({"error": "interdit"}, 403)
        try:
            d = await request.json()
            via, payload = d["via"], d["payload"]
        except (ValueError, KeyError, TypeError):
            return JSONResponse({"error": "requête invalide"}, 400)
        if via not in VIAS or not isinstance(payload, str) or len(payload) > 20000:
            return JSONResponse({"error": "requête invalide"}, 400)
        if via in ("cookie", "ua") and any(ord(x) < 32 or ord(x) == 127 for x in payload):
            return JSONResponse({"error": "caractère interdit dans un en-tête"}, 400)
        method, path, kw = build(via, payload)
        out = {}
        targets = [("waf", PROXY)] + ([("direct", SHOP)] if d.get("compare", True) else [])
        async with httpx.AsyncClient(timeout=15, trust_env=False) as c:
            for name, base in targets:
                t = time.perf_counter()
                try:
                    r = await c.request(method, base + path, **kw)
                    out[name] = dict(status=r.status_code, body=r.text[:1500], waf=r.headers.get("x-waf"),
                                     id=int(r.headers.get("x-waf-id", 0)))
                except httpx.HTTPError as e:
                    out[name] = dict(status=0, body=f"Échec : {type(e).__name__}", waf=None, id=0)
                out[name]["ms"] = round((time.perf_counter() - t) * 1000, 1)
        out["event"] = next((e for e in reversed(waf.events) if e["id"] == out["waf"]["id"]), None)
        return JSONResponse(out)

    return [Route("/", page("index.html", "text/html")), Route("/app.js", page("app.js", "text/javascript")),
            Route("/fx.js", page("fx.js", "text/javascript")), Route("/gsap.min.js", page("gsap.min.js", "text/javascript")),
            Route("/style.css", page("style.css", "text/css")), Route("/api/cases", cases), Route("/api/config", config),
            Route("/api/send", send, methods=["POST"])]
