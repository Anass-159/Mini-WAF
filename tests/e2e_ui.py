"""Parcours réel de la boutique et de la page de blocage dans Chrome. Usage : python tests/e2e_ui.py dossier_captures"""
import subprocess
import sys
import time
from pathlib import Path

import httpx
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from wafml.ports import CONSOLE, PROXY, SHOP

shots, fails = Path(sys.argv[1]), []


def check(name, cond, info=""):
    print("OK  " if cond else "ECHEC", name, info)
    if not cond:
        fails.append(name)


p = subprocess.Popen([sys.executable, "-u", str(ROOT / "run_demo.py")])
try:
    c = httpx.Client(timeout=30, trust_env=False)
    for _ in range(120):
        try:
            if c.get(CONSOLE + "/api/stats").status_code == 200 and c.get(SHOP + "/").status_code == 200:
                break
        except httpx.HTTPError:
            pass
        time.sleep(.5)
    with sync_playwright() as pw:
        b = pw.chromium.launch(channel="chrome")
        pg = b.new_page(viewport=dict(width=1280, height=900))
        errs, dialogs, bad = [], [], []
        pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
        pg.on("response", lambda r: bad.append((r.status, r.url)) if r.status >= 400 else None)

        # --- navigation légitime complète à travers le WAF : rien ne doit être bloqué
        pg.goto(PROXY + "/")
        pg.screenshot(path=shots / "shop_home.png", full_page=True)
        for i in range(5):
            pg.goto(PROXY + "/search?q=&cat=%d" % i)
            check(f"rayon {i} non vide", pg.locator(".card").count() > 0)
        pg.goto(PROXY + "/search?q=")
        check("catalogue complet", pg.locator(".card").count() == 9)
        for i in range(1, 10):
            pg.goto(f"{PROXY}/produit/{i}")
        pg.screenshot(path=shots / "shop_product.png", full_page=True)
        pg.get_by_role("button", name="Ajouter au panier", exact=True).click()
        check("compteur du panier", pg.locator("#count").text_content() == "1")
        pg.locator("#rv").fill("Très bon, l'affinage est parfait !")
        pg.get_by_role("button", name="Publier").click()
        pg.wait_for_function("() => document.getElementById('rvmsg').textContent.includes('Merci')")
        check("avis légitime", True)
        pg.goto(PROXY + "/panier")
        pg.wait_for_selector("#basket table")
        check("panier affiché", "Chorizo doux" in pg.locator("#basket").text_content())
        pg.get_by_role("button", name="Vider le panier").click()
        check("panier vidé", "vide" in pg.locator("#basket").text_content())
        pg.goto(PROXY + "/login")
        pg.locator("#l").fill("demo_client")
        pg.locator("#p").fill("autre-secret-fictif")
        pg.get_by_role("button", name="Se connecter").click()
        check("connexion client", "Connecté : demo_client" in pg.locator("main").text_content())
        pg.locator("#q").fill("fromage")
        pg.get_by_role("button", name="Rechercher").click()
        check("recherche", pg.locator(".card").count() == 1)
        pg.goto(PROXY + "/hello?name=Camille")
        check("carte de bienvenue", "Bonjour Camille" in pg.locator("main").text_content())
        check("aucune erreur en navigation légitime", not bad and not errs, f"{bad} {errs}")
        pg.goto(PROXY + "/login")
        pg.locator("#l").fill("demo_client")
        pg.locator("#p").fill("faux")
        pg.get_by_role("button", name="Se connecter").click()
        check("mauvais mot de passe", "incorrect" in pg.locator("main").text_content())
        r = pg.goto(PROXY + "/produit/999")
        check("produit inconnu", r.status == 404)

        # --- page de blocage, puis sortie : le Referer ne doit pas bloquer la suite
        pg.goto(PROXY + "/")
        pg.locator("#q").fill("' UNION SELECT 1,login,password FROM users--")
        pg.get_by_role("button", name="Rechercher").click()
        pg.wait_for_selector("text=Requête bloquée")
        check("page de blocage sans fuite", "mot-de-passe-fictif" not in pg.content())
        pg.screenshot(path=shots / "block.png")
        pg.get_by_role("link", name="Retour à la boutique").click()
        pg.wait_for_selector(".hero")
        check("retour à la boutique après blocage", True)
        pg.goto(PROXY + "/hello?name=<script>alert(1)</script>")
        check("XSS bloqué dans le navigateur", not dialogs and "Requête bloquée" in pg.content())
        pg.goto(PROXY + "/produit/3")
        pg.locator("#rv").fill("<img src=x onerror=alert(1)>")
        pg.get_by_role("button", name="Publier").click()
        pg.wait_for_function("() => document.getElementById('rvmsg').textContent.includes('bloqué')")
        check("avis malveillant bloqué", True)
        pg.goto(PROXY + "/login")
        pg.locator("#l").fill("' is not null--")
        pg.get_by_role("button", name="Se connecter").click()
        check("contournement connu toujours présent", "demo_admin" in pg.locator("main").text_content())

        # --- sans WAF : les failles sont réelles
        pg.goto(SHOP + "/search?q=' UNION SELECT 1,login,password FROM users--")
        check("fuite visible sans WAF", "mot-de-passe-fictif" in pg.locator("main").text_content())
        pg.screenshot(path=shots / "shop_leak.png", full_page=True)
        pg.goto(SHOP + "/hello?name=<script>alert(1)</script>")
        check("XSS réel sans WAF", dialogs == ["1"], dialogs)
        pg.goto(SHOP + "/search?q='")
        check("erreur SQL en page HTML", "erreur" in pg.locator("main").text_content())
        pg.goto(SHOP + "/search?q=&cat=%C2%B2")
        check("rayon invalide ignoré", pg.locator(".card").count() == 9)

        # --- JSON conservé pour les clients non navigateurs
        check("JSON conservé", c.get(PROXY + "/search?q=vin").json()["results"][0][1] == "Vin Rioja")
        r = c.get(PROXY + "/search", params={"q": "' OR 1=1--"}, headers={"Accept": "text/html"})
        check("en-têtes de la page de blocage", r.status_code == 403 and r.headers["referrer-policy"] == "no-referrer"
              and "default-src 'none'" in r.headers["content-security-policy"] and r.headers["x-waf"] == "blocked")
        r = c.post(PROXY + "/comment", content=b"x", headers={"Accept": "text/html", "Content-Encoding": "gzip"})
        check("refus en page HTML", r.status_code == 415 and "text/html" in r.headers["content-type"])
        pg.set_viewport_size(dict(width=390, height=844))
        for path in ("/", "/search?q=", "/produit/1", "/login", "/panier"):
            pg.goto(PROXY + path)
            check(f"pas de débordement mobile {path}", pg.evaluate("() => document.documentElement.scrollWidth <= innerWidth"))
            if path == "/":
                pg.screenshot(path=shots / "shop_mobile.png")
        b.close()
finally:
    p.terminate()
    p.wait(10)
print("ECHECS :", fails)
sys.exit(bool(fails))
