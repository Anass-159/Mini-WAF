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
        pg.goto(A + "/#simulateur")
        pg.wait_for_selector("#cases button")
        n = sum(len(g["items"]) for g in cases)
        check("tous les boutons présents", pg.locator("#cases button").count() == n)
        check("GSAP chargé", pg.evaluate("() => typeof gsap === 'object' && typeof FX === 'object'"))
        for name, want in (("Vol des mots de passe", "Bloquée"), ("Apostrophe", "Autorisée"), ("SQLi ratée : connexion admin", "ratée"),
                           ("Script réfléchi", "Bloquée")):
            pg.get_by_role("button", name=name, exact=True).click()
            pg.wait_for_function("t => document.getElementById('verdict').textContent.includes(t)", arg=want)
            check("clic " + name, True)
        pg.get_by_role("button", name="Vol des mots de passe", exact=True).click()
        pg.wait_for_function("() => document.getElementById('d-body').textContent.includes('mot-de-passe-fictif')")
        pg.wait_for_timeout(1800)
        check("verdict révélé après l'animation", pg.evaluate("() => getComputedStyle(document.getElementById('verdict')).opacity") == "1")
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
        # --- autres vues, puis détail d'un événement et recherche
        for view in ("tableau", "journal", "simulateur"):
            pg.goto(A + "/#" + view)
            check(f"vue {view} seule visible", pg.locator("[data-page]:visible").count() == 1
                  and pg.locator(f"[data-page={view}]").is_visible())
            for w in (390, 768, 1280):
                for scheme in ("light", "dark"):
                    pg.set_viewport_size(dict(width=w, height=900))
                    pg.evaluate("t => { document.documentElement.dataset.theme = t; }", scheme)
                    pg.wait_for_timeout(1300)
                    check(f"pas de débordement {view} {w} {scheme}",
                          pg.evaluate("() => document.documentElement.scrollWidth <= innerWidth"))
                    pg.screenshot(path=shots / f"{view}_{w}_{scheme}.png", full_page=True)
        pg.goto(A + "/#tableau")
        pg.locator("input[name=range][value='5']").check()
        pg.locator("#plot").hover()
        check("infobulle du graphique", pg.locator("#tip").is_visible())
        check("barres du graphique", pg.locator("#chart .bar").count() > 0)
        before = pg.evaluate("() => getComputedStyle(document.body).backgroundColor")
        pg.get_by_role("button", name="Changer de thème").click()
        check("bascule de thème", pg.evaluate("() => getComputedStyle(document.body).backgroundColor") != before)
        pg.goto(A + "/#journal")
        pg.locator("#query").fill("union")
        rows = pg.locator("#feed tr:visible")
        pg.wait_for_timeout(300)
        check("recherche du journal", 0 < rows.count() < pg.locator("#feed tr").count()
              and all("union" in x.lower() for x in rows.all_text_contents()))
        rows.first.click()
        check("détail d'un événement", pg.locator("#drawer").is_visible() and "union" in pg.locator("#dr-req").text_content().lower())
        pg.wait_for_timeout(700)
        pg.screenshot(path=shots / "drawer.png")
        pg.keyboard.press("Escape")
        check("détail fermé", not pg.locator("#drawer").is_visible())
        check("aucune erreur console après navigation", not errs and not dialogs, errs)
        pg.goto(A + "/#simulateur")
        for w, scheme in ((390, "light"), (1280, "dark")):
            pg.set_viewport_size(dict(width=w, height=900))
            pg.emulate_media(color_scheme=scheme)
            check(f"pas de débordement horizontal {w}", pg.evaluate("() => document.documentElement.scrollWidth <= innerWidth"))
            pg.screenshot(path=shots / f"sim_{w}_{scheme}.png", full_page=True)
        # --- animations réduites : tout doit être lisible immédiatement ; la scène en direct est aussi capturée
        pg.set_viewport_size(dict(width=1440, height=900))
        pg.emulate_media(reduced_motion="no-preference")
        pg.evaluate("() => { document.documentElement.dataset.theme = 'dark'; localStorage.setItem('theme', 'dark'); }")
        pg.goto(A + "/#simulateur")
        pg.get_by_role("button", name="Script réfléchi", exact=True).click()
        pg.wait_for_timeout(650)
        pg.screenshot(path=shots / "live_sim.png")
        pg.goto(A + "/#tableau")
        pg.wait_for_timeout(1500)
        for g in cases:
            for it in g["items"]:
                c.post(A + "/api/send", json=dict(via=it["via"], payload=it["payload"], compare=False), headers=H)
        pg.wait_for_timeout(1150)
        pg.screenshot(path=shots / "live_dash.png")
        fps = pg.evaluate("() => new Promise(r => { let n = 0; const t = performance.now(); (function f() { n++; performance.now() - t < 2000 ? requestAnimationFrame(f) : r(Math.round(n / 2)); })(); })")
        # côté droit du bouclier : ni requête ni cœur, seuls ses points peuvent y être clairs
        lit = pg.evaluate("""() => { const c = document.getElementById('stage'), k = c.width / c.clientWidth, w = c.clientWidth, h = c.clientHeight;
            const d = c.getContext('2d').getImageData((w * .74 + 130) * k, 0, (w * .26 - 130) * k, h * k).data;
            let n = 0; for (let i = 0; i < d.length; i += 4) n += d[i + 3] > 45 && d[i + 1] > d[i + 2] * 1.4; return n; }""")
        check("bouclier dessiné", lit > 100, lit)
        print("images par seconde (Chrome sans interface) :", fps)
        pg.emulate_media(reduced_motion="reduce")
        pg.goto(A + "/#simulateur")
        pg.reload()
        pg.get_by_role("button", name="Vol des mots de passe", exact=True).click()
        pg.wait_for_function("() => document.getElementById('verdict').textContent.includes('Bloquée')")
        check("animations réduites", pg.evaluate("() => getComputedStyle(document.getElementById('verdict')).opacity === '1'"
                                                 " && getComputedStyle(document.getElementById('chip')).opacity === '0'"))
        check("aucune erreur console à la fin", not errs and not dialogs, errs)
        b.close()
finally:
    p.terminate()
    p.wait(10)
print("ECHECS :", fails)
sys.exit(bool(fails))
