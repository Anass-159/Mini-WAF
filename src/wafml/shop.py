"""Boutique de démo VOLONTAIREMENT VULNÉRABLE (SQLi et XSS réfléchi). Marque et données fictives, en mémoire, 127.0.0.1.

Un navigateur (Accept: text/html) reçoit des pages ; les autres clients reçoivent du JSON, utilisé par le simulateur.
"""
import html
import sqlite3
from pathlib import Path

from starlette.applications import Starlette
from starlette.responses import FileResponse, HTMLResponse, JSONResponse
from starlette.routing import Route

WEB = Path(__file__).with_name("web")
esc = html.escape

# id, nom, prix, catégorie, format, description, illustration, teinte de fond
PRODUCTS = [
    (1, "Jambon ibérique", 85, "Charcuterie", "Pièce, 4,5 kg", "Affiné vingt-quatre mois, au goût de noisette.", "ham", "#ffc2cf"),
    (2, "Vin Rioja", 12, "Cave", "Bouteille, 75 cl", "Un tempranillo souple, aux notes de cerise et de vanille.", "wine", "#ffb27a"),
    (3, "Fromage Manchego", 20, "Crèmerie", "Demi-meule, 750 g", "Lait de brebis, douze mois d’affinage.", "cheese", "#8cc8ff"),
    (4, "Huile d'olive", 9, "Épicerie", "Bouteille, 50 cl", "Première pression à froid, fruité vert.", "oil", "#ffd24a"),
    (5, "Olives Manzanilla", 6, "Épicerie", "Bocal, 350 g", "Charnues et croquantes, en saumure douce.", "jar-olive", "#ffa8bd"),
    (6, "Safran en filaments", 14, "Épices", "Boîte, 2 g", "Récolté et émondé à la main.", "tin", "#b9e3c6"),
    (7, "Amandes Marcona", 11, "Épicerie", "Sachet, 250 g", "Grillées, puis relevées de fleur de sel.", "almond", "#b7b5ff"),
    (8, "Miel de romarin", 8, "Épicerie", "Pot, 400 g", "Clair et parfumé, récolté au printemps.", "jar-honey", "#7fd6c2"),
    (9, "Chorizo doux", 13, "Charcuterie", "Pièce, 400 g", "Paprika fumé et séchage lent.", "chorizo", "#ffd98a"),
]
BY_NAME = {p[1]: p for p in PRODUCTS}
CATS = ["Charcuterie", "Cave", "Crèmerie", "Épicerie", "Épices"]

db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript("create table products(id integer, name text, price real);"
                 "create table users(login text, password text);"
                 "insert into users values ('demo_admin','mot-de-passe-fictif'),('demo_client','autre-secret-fictif');")
db.executemany("insert into products values (?,?,?)", [p[:3] for p in PRODUCTS])

JAR = ('<rect x="62" y="38" width="76" height="22" rx="5" fill="#8a5a34"/><path d="M58 66q0-8 8-8h68q8 0 8 8v84q0 14-14 14H72'
       'q-14 0-14-14Z" fill="{0}"/>{1}<rect x="58" y="98" width="84" height="40" fill="#fbf7ee"/>'
       '<path d="M76 112h48M84 124h32" stroke="#8a5a34" stroke-width="3" stroke-linecap="round"/>')
BOTTLE = ('<rect x="88" y="14" width="24" height="18" rx="3" fill="{2}"/><path d="M90 32h20v30q0 10 10 18t10 20v72q0 10-10 10H80'
          'q-10 0-10-10v-72q0-12 10-20t10-18Z" fill="{0}"/><rect x="70" y="106" width="60" height="48" fill="#fbf7ee"/>'
          '<path d="M84 120h32M90 132h20M86 143h28" stroke="{1}" stroke-width="3" stroke-linecap="round"/>')
ART = {
    "ham": '<path d="M150 34q12-10 18 0t-6 16l-14 16-16-16Z" fill="#f3e6d3"/><path d="M134 52q22 18 14 52t-48 58q-40 18-60-10'
           't6-62 46-42 42 4Z" fill="#9c3f2f"/><path d="M118 74q14 10 8 34t-34 38q-24 10-36-6t6-38 30-28 26 0Z" fill="#c4614b"/>'
           '<path d="M70 122q16-22 40-30M76 140q22-8 38-28" stroke="#f0c9b8" stroke-width="5" fill="none" stroke-linecap="round"/>',
    "wine": BOTTLE.format("#4a1d2e", "#4a1d2e", "#7c2b3f"),
    "oil": BOTTLE.format("#77822f", "#4f5a20", "#2f3a1a"),
    "cheese": '<path d="M28 118 150 62q24 16 24 56Z" fill="#f3c95b"/><path d="M28 118h146v34q0 6-6 6H34q-6 0-6-6Z" fill="#e0ad38"/>'
              '<path d="M150 62q24 16 24 56v34" fill="none" stroke="#8a5a34" stroke-width="7"/>'
              '<circle cx="66" cy="138" r="8" fill="#c48f22"/><circle cx="112" cy="134" r="6" fill="#c48f22"/>'
              '<circle cx="142" cy="144" r="5" fill="#c48f22"/><circle cx="128" cy="98" r="7" fill="#dcaa36"/>',
    "jar-olive": JAR.format("#c3cf9a", "".join(f'<ellipse cx="{x}" cy="{y}" rx="12" ry="10" fill="#6f7d2c"/><circle cx="{x+4}" cy="{y}" '
                                               f'r="3" fill="#b5532d"/>' for x, y in ((76, 82), (100, 78), (124, 84), (78, 151), (102, 152), (125, 150)))),
    "jar-honey": JAR.format("#e0a02c", '<path d="M66 72q34-10 68 0" stroke="#f6cf74" stroke-width="6" fill="none" stroke-linecap="round"/>'),
    "tin": '<rect x="48" y="62" width="104" height="96" rx="10" fill="#b5532d"/><rect x="44" y="50" width="112" height="24" rx="8" '
           'fill="#8f3d1f"/><rect x="62" y="90" width="76" height="50" rx="4" fill="#fbf7ee"/><path d="M100 98q-16 12 0 34 16-22 0-34Z'
           'M100 132q-22-2-24-20 18 0 24 20Zm0 0q22-2 24-20-18 0-24 20Z" fill="#7d4a86"/>',
    "almond": "".join(f'<g transform="translate({x} {y}) rotate({r})"><path d="M0-34q30 22 0 64-30-42 0-64Z" fill="{c}"/><path '
                      f'd="M0-20q8 18 0 38" stroke="#8a5a34" stroke-width="2.500" fill="none"/></g>' for x, y, r, c in
                      ((66, 96, -28, "#c68c55"), (130, 88, 24, "#b97d46"), (100, 138, 80, "#d39d68"), (102, 64, 4, "#cf9960"))),
    "chorizo": '<path d="M48 62q-8 88 66 98 46 4 46-26" fill="none" stroke="#a3321f" stroke-width="36" stroke-linecap="round"/>'
               '<path d="M42 78q4 60 60 78" fill="none" stroke="#cc5a3e" stroke-width="6" stroke-linecap="round"/>'
               '<path d="M48 42V26m112 88V98" stroke="#f3e6d3" stroke-width="5" stroke-linecap="round"/>',
}


def art(kind):
    return f'<svg viewBox="0 0 200 200" aria-hidden="true">{ART[kind]}</svg>'


def euros(v):
    return f"{v:.2f} €".replace(".", ",") if isinstance(v, (int, float)) else str(v)


def wants_html(request):
    return "text/html" in request.headers.get("accept", "")


def page(title, body, status=200, lead=""):
    nav = "".join(f'<a href="/search?q=&amp;cat={i}">{c}</a>' for i, c in enumerate(CATS))
    return HTMLResponse(f"""<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>{esc(title)} | Casa Almendro</title>
<link rel="icon" href="data:,"><link rel="stylesheet" href="/static/shop.css"></head><body>
<a class="skip" href="#contenu">Aller au contenu</a>
<header class="top"><div class="wrap bar"><a class="brand" href="/">Casa Almendro<small>Épicerie fine espagnole</small></a>
<form class="find" action="/search" role="search"><label class="sr" for="q">Rechercher un produit</label>
<input id="q" name="q" placeholder="Rechercher un produit" autocomplete="off"><button>Rechercher</button></form>
<nav class="links" aria-label="Compte"><a href="/login">Mon compte</a><a href="/panier">Panier <b id="count">0</b></a></nav></div>
<nav class="cats wrap" aria-label="Rayons"><a href="/search?q=">Tous les produits</a>{nav}</nav></header>
<main id="contenu">{lead}<div class="wrap">{body}</div></main>
<footer class="foot"><div class="wrap"><p><b>Casa Almendro</b><br>Boutique et données fictives, créées pour un projet académique.</p>
<p>Site volontairement vulnérable : démonstration locale, aucune commande n’est réelle.</p></div></footer>
<script src="/static/gsap.min.js" defer></script><script src="/static/shop.js" defer></script></body></html>""", status)


def card(name, price):
    p = BY_NAME.get(name)
    if p is None:  # ligne qui n'est pas un produit : c'est ce qu'une injection SQL fait apparaître
        return f'<article class="card odd"><div class="pic">?</div><div class="info"><h3>{esc(str(name))}</h3><p class="price">{esc(euros(price))}</p></div></article>'
    return (f'<article class="card"><a href="/produit/{p[0]}"><div class="pic" style="--tint:{p[7]}">{art(p[6])}</div>'
            f'<div class="info"><p class="cat">{p[3]}</p><h3>{esc(p[1])}</h3><p class="fmt">{p[4]}</p></div></a>'
            f'<div class="buy"><p class="price">{euros(price)}</p>'
            f'<button type="button" data-add="{p[0]}" aria-label="Ajouter {esc(p[1])} au panier">Ajouter</button></div></article>')


def grid(rows):
    return '<div class="grid">' + "".join(card(n, p) for _, n, p in rows) + "</div>"


def sql_error(request, e):
    if not wants_html(request):
        return JSONResponse({"sql_error": str(e)}, 500)
    return page("Erreur", f'<section class="note"><h1>Une erreur est survenue</h1><p>La base de données a renvoyé :</p>'
                          f'<pre>{esc(str(e))}</pre><a class="btn" href="/">Retour à l’accueil</a></section>', 500)


async def index(request):
    if not wants_html(request):
        return HTMLResponse("<h1>Boutique de démo</h1><form action=/search><input name=q><button>Chercher</button></form>")
    floats = "".join(f'<div class="float" style="--s:{s};--l:{left};--t:{t}">{art(k)}</div>' for k, s, left, t in
                     (("ham", 46, 6, 8), ("wine", 44, 46, 4), ("cheese", 42, 8, 50), ("oil", 34, 64, 40), ("jar-olive", 33, 40, 56)))
    aisles = "".join(f'<a class="aisle" href="/search?q=&amp;cat={i}" style="--tint:{p[7]}">{c}{art(p[6])}</a>'
                     for i, c in enumerate(CATS) for p in [next(x for x in PRODUCTS if x[3] == c)])
    hero = f"""<section class="hero"><div class="sun" aria-hidden="true">{floats}</div><div class="wrap"><div class="say">
<h1><i><span>Le goût</span></i> <i><span>de l’Espagne</span></i> <i><span>en grand.</span></i></h1>
<p>Jambons affinés, huiles de première pression et fromages de brebis, réunis dans une petite sélection de saison.</p>
<a class="btn" href="/search?q=">Découvrir la sélection</a></div></div></section>"""
    return page("Accueil", f"""<h2>Par rayon</h2><div class="aisles">{aisles}</div>
<h2>Les incontournables</h2>{grid([p[:3] for p in PRODUCTS[:8]])}
<section class="greet"><div><h2>Une attention personnalisée</h2><p>Indiquez votre prénom pour ouvrir votre carte de bienvenue.</p></div>
<form action="/hello"><label class="sr" for="name">Votre prénom</label><input id="name" name="name" placeholder="Votre prénom" autocomplete="off">
<button>Ouvrir ma carte</button></form></section>""", lead=hero)


async def search(request):
    q = request.query_params.get("q", "")
    try:
        # FAILLE VOLONTAIRE : concaténation SQL
        rows = db.execute(f"select id, name, price from products where name like '%{q}%'").fetchall()
    except sqlite3.Error as e:
        return sql_error(request, e)
    if not wants_html(request):
        return JSONResponse({"results": rows}, headers={"x-demo": "shop"})
    title = f"Résultats pour « {q} »" if q else "Tous les produits"
    cat = request.query_params.get("cat", "")
    if cat.isascii() and cat.isdigit() and int(cat) < len(CATS):
        title = CATS[int(cat)]
        rows = [r for r in rows if r[1] in BY_NAME and BY_NAME[r[1]][3] == title]
    n = len(rows)
    body = f'<div class="head"><h1>{esc(title)}</h1><p>{n} article{"s" if n > 1 else ""}</p></div>'
    body += grid(rows) if rows else ('<section class="note"><p>Aucun produit ne correspond à cette recherche.</p>'
                                     '<a class="btn" href="/search?q=">Voir tous les produits</a></section>')
    return page(title, body)


async def product(request):
    p = next((x for x in PRODUCTS if x[0] == request.path_params["pid"]), None)
    if p is None:
        return page("Introuvable", '<section class="note"><h1>Produit introuvable</h1><a class="btn" href="/search?q=">Voir tous les produits</a></section>', 404)
    also = [x[:3] for x in PRODUCTS if x[0] != p[0]][:4]
    return page(p[1], f"""<section class="detail"><div class="pic" style="--tint:{p[7]}">{art(p[6])}</div><div>
<p class="cat">{p[3]}</p><h1>{esc(p[1])}</h1><p class="lead">{p[5]}</p><p class="fmt">{p[4]}</p><p class="price big">{euros(p[2])}</p>
<button type="button" class="btn" data-add="{p[0]}">Ajouter au panier</button>
<form id="review"><h2>Laisser un avis</h2><label for="rv">Votre avis</label><textarea id="rv" rows="3" maxlength="2000" required></textarea>
<button class="btn ghost">Publier</button><p id="rvmsg" role="status"></p></form></div></section>
<h2>À découvrir aussi</h2>{grid(also)}""")


def login_form(error=""):
    return f"""<section class="auth"><h1>Connexion</h1>{f'<p class="err" role="alert">{error}</p>' if error else ''}
<form method="post" action="/login"><label for="l">Identifiant</label><input id="l" name="login" autocomplete="off" required>
<label for="p">Mot de passe</label><input id="p" name="password" type="password" autocomplete="off">
<button class="btn">Se connecter</button></form>
<p class="fmt">Compte de démonstration : demo_client / autre-secret-fictif</p></section>"""


async def login_page(_):
    return page("Connexion", login_form())


async def login(request):
    f = await request.form()
    try:
        # FAILLE VOLONTAIRE
        r = db.execute(f"select login from users where login='{f.get('login', '')}' "
                       f"and password='{f.get('password', '')}'").fetchone()
    except sqlite3.Error as e:
        return sql_error(request, e)
    if not wants_html(request):
        return JSONResponse({"logged_in": r[0] if r else None}, 200 if r else 401)
    if not r:
        return page("Connexion", login_form("Identifiant ou mot de passe incorrect."), 401)
    admin = r[0] == "demo_admin"
    return page("Mon compte", f"""<section class="auth wide"><p class="cat">{"Administration" if admin else "Espace client"}</p>
<h1>Connecté : {esc(str(r[0]))}</h1><p class="lead">{"Accès complet aux commandes et aux comptes clients." if admin else "Retrouvez vos commandes et vos adresses."}</p>
<a class="btn" href="/search?q=">Continuer vers la boutique</a></section>""")


async def hello(request):
    name = request.query_params.get("name", "")
    # FAILLE VOLONTAIRE : XSS réfléchi
    if not wants_html(request):
        return HTMLResponse(f"<h1>Bonjour {name}</h1>")
    return page("Bienvenue", f'<section class="welcome"><p class="cat">Carte de bienvenue</p><h1>Bonjour {name}</h1>'
                             f'<p class="lead">Merci de votre visite. Voici notre sélection du moment.</p></section>{grid([x[:3] for x in PRODUCTS[:3]])}')


async def basket(_):
    return page("Panier", '<div class="head"><h1>Votre panier</h1></div><div id="basket" aria-live="polite"></div>')


async def catalog(_):
    return JSONResponse({str(p[0]): dict(name=p[1], price=p[2]) for p in PRODUCTS})


async def comment(request):
    try:
        text = str((await request.json()).get("comment", ""))
    except (ValueError, AttributeError):
        return JSONResponse({"error": "JSON invalide"}, 400)
    return JSONResponse({"saved": esc(text)}, 201)


def static(name, kind):
    async def f(_):
        return FileResponse(WEB / name, media_type=kind, headers={"Cache-Control": "no-cache"})
    return f


app = Starlette(routes=[
    Route("/", index), Route("/search", search), Route("/produit/{pid:int}", product), Route("/login", login_page),
    Route("/login", login, methods=["POST"]), Route("/hello", hello), Route("/panier", basket),
    Route("/catalogue.json", catalog), Route("/comment", comment, methods=["POST"]),
    Route("/static/shop.css", static("shop.css", "text/css")), Route("/static/shop.js", static("shop.js", "text/javascript")),
    Route("/static/gsap.min.js", static("gsap.min.js", "text/javascript"))])
