"""Test du simulateur dans un vrai navigateur (Chrome). Usage : python tests/e2e_sim.py dossier_captures"""
import subprocess
import sys
import time
from pathlib import Path

import httpx
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
shots = Path(sys.argv[1])
sys.path.insert(0, str(ROOT / "src"))
from wafml.ports import CONSOLE as A
H = {"X-WAF-Admin": "1"}
fails = []


def check(name, cond, info=""):
    print("OK  " if cond else "ECHEC", name, info)
    if not cond:
        fails.append(name)


p = subprocess.Popen([sys.executable, "-u", str(ROOT / "run_demo.py")])
try:
    c = httpx.Client(timeout=30, trust_env=False)
    for _ in range(120):
        try:
            if c.get(A + "/api/stats").status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(.5)
    time.sleep(1)
    cases = c.get(A + "/api/cases").json()
    for g in cases:
        for it in g["items"]:
            r = c.post(A + "/api/send", json=dict(via=it["via"], payload=it["payload"]), headers=H).json()
            e = r["event"]
            check(f"{g['group'][:14]} / {it['name']}", e and e["action"] == it["expect"],
                  f"{e and e['action']} {e and round(e['score'], 3)} direct={r['direct']['status']} {r['direct']['body'][:70]!r}")
    check("send sans en-tête admin refusé", c.post(A + "/api/send", json=dict(via="search", payload="x")).status_code == 403)
    check("cible inconnue refusée", c.post(A + "/api/send", json=dict(via="http://x", payload="x"), headers=H).status_code == 400)
    check("CRLF en-tête refusé", c.post(A + "/api/send", json=dict(via="ua", payload="a\r\nX: 1"), headers=H).status_code == 400)
    check("accents dans un cookie", c.post(A + "/api/send", json=dict(via="cookie", payload="é"), headers=H).json()["waf"]["status"] == 200)
    check("CSP présente", "script-src 'self'" in c.get(A + "/").headers.get("content-security-policy", ""))
    with sync_playwright() as pw:
        b = pw.chromium.launch(channel="chrome")
        pg = b.new_page(viewport=dict(width=1280, height=1000))
        errs, dialogs = [], []
        pg.on("console", lambda m: errs.append(m.text) if m.type == "error" else None)
        pg.on("pageerror", lambda e: errs.append(str(e)))
        pg.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
        pg.goto(A + "/")
        pg.wait_for_selector("#cases button")
        n = sum(len(g["items"]) for g in cases)
        check("tous les boutons présents", pg.locator("#cases button").count() == n)
        for name, want in (("Vol des mots de passe", "Bloquée"), ("Apostrophe", "Autorisée"), ("SQLi ratée : connexion admin", "ratée"),
                           ("Script réfléchi", "Bloquée")):
            pg.get_by_role("button", name=name, exact=True).click()
            pg.wait_for_function("t => document.getElementById('verdict').textContent.includes(t)", arg=want)
            check("clic " + name, True)
        pg.get_by_role("button", name="Vol des mots de passe", exact=True).click()
        pg.wait_for_function("() => document.getElementById('d-body').textContent.includes('mot-de-passe-fictif')")
        check("fuite visible sans WAF, absente avec", "mot-de-passe-fictif" not in pg.locator("#w-body").text_content())
        pg.screenshot(path=shots / "sim_light.png", full_page=True)
        pg.get_by_label("Observer").check()
        pg.wait_for_timeout(800)
        pg.get_by_role("button", name="Script réfléchi", exact=True).click()
        pg.wait_for_function("() => document.getElementById('verdict').textContent.includes('Signalée')")
        check("mode observer", True)
        pg.get_by_label("Bloquer", exact=True).check()
        pg.wait_for_timeout(800)
        pg.locator("#payload").fill("<img src=x onerror=alert(document.domain)>")
        pg.get_by_role("button", name="Envoyer", exact=True).click()
        pg.wait_for_timeout(1000)
        check("aucun XSS exécuté dans le tableau de bord", not dialogs and pg.locator("#feed img, #feed script, pre img").count() == 0)
        pg.get_by_role("button", name="Rafale de 20 requêtes").click()
        pg.wait_for_function("() => !document.getElementById('burst').disabled", timeout=30000)
        check("rafale", pg.locator("#feed tr").count() > 20)
        check("aucune erreur console", not errs, errs)
        for w, scheme in ((390, "light"), (1280, "dark")):
            pg.set_viewport_size(dict(width=w, height=900))
            pg.emulate_media(color_scheme=scheme)
            check(f"pas de débordement horizontal {w}", pg.evaluate("() => document.documentElement.scrollWidth <= innerWidth"))
            pg.screenshot(path=shots / f"sim_{w}_{scheme}.png", full_page=True)
        b.close()
finally:
    p.terminate()
    p.wait(10)
print("ECHECS :", fails)
sys.exit(bool(fails))
