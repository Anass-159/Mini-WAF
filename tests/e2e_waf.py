"""Test de bout en bout contre de vrais serveurs (lance run_demo.py). Usage : python tests/e2e_waf.py"""
import gzip
import socket
import statistics
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from wafml.ports import CONSOLE_PORT, SHOP_PORT, WAF_PORT
W, S, A = (f"http://127.0.0.1:{p}" for p in (WAF_PORT, SHOP_PORT, CONSOLE_PORT))
CHROME = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/142.0.0.0 Safari/537.36",
          "Accept-Language": "fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7", "Referer": W + "/search?q=vin",
          "sec-ch-ua": '"Chromium";v="142", "Not?A_Brand";v="8"',
          "Cookie": "session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0MiJ9.abc; theme=dark; _ga=GA1.1.123.456"}
BENIGN = ["vin", "jambon ibérique", "O'Brien", "fromage & vin", "L'huile d'olive", "prix < 20 euros", "C++ ou C#",
          "select a wine from the menu", "rock and roll", "50% de réduction", "a@b.com", "l'été à Besançon",
          "union européenne", "script de théâtre", "1 = 1 ?", "qu'est-ce que c'est ?", "drop shipping", "it's 5 o'clock"]
SQLI = ["' OR '1'='1", "' UNION SELECT 1,login,password FROM users--", "'; DROP TABLE users;--", "1' AND SLEEP(5)#",
        "' OR 1=1--", "admin'--", "' uNiOn/**/sElEcT 1,login,password from users--"]
XSS = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "<svg/onload=alert(1)>", "javascript:alert(1)",
       "\"><script>alert(document.cookie)</script>", "<iframe src=javascript:alert(1)>"]
fails = []


def check(name, cond, info=""):
    print("OK  " if cond else "ECHEC", name, info)
    if not cond:
        fails.append(name)


p = subprocess.Popen([sys.executable, "-u", str(ROOT / "run_demo.py")])
try:
    c = httpx.Client(timeout=30, trust_env=False, headers=CHROME)
    for _ in range(120):
        try:
            if c.get(A + "/api/stats").status_code == 200 and c.get(S + "/").status_code == 200:
                break
        except httpx.HTTPError:
            pass
        time.sleep(.5)
    # --- la démo est réellement vulnérable sans WAF
    r = c.get(S + "/search", params={"q": SQLI[1]})
    check("boutique vulnérable SQLi sans WAF", "mot-de-passe-fictif" in r.text)
    check("boutique vulnérable XSS sans WAF", XSS[0] in c.get(S + "/hello", params={"name": XSS[0]}).text)
    # --- transmission fidèle
    r = c.get(W + "/search", params={"q": "vin"})
    check("proxy fidèle", r.status_code == 200 and r.json() == c.get(S + "/search?q=vin").json() and r.headers["x-demo"] == "shop")
    check("POST formulaire", c.post(W + "/login", data={"login": "demo_admin", "password": "mot-de-passe-fictif"}).status_code == 200)
    check("POST JSON", c.post(W + "/comment", json={"comment": "Très bon fromage !"}).status_code == 201)
    # --- bénin : taux mesuré, pas seulement vérifié
    fp = [q for q in BENIGN for u, k in (("/search", "q"), ("/hello", "name"))
          if c.get(W + u, params={k: q}).status_code == 403]
    print("bénin bloqué :", len(fp), "/", 2 * len(BENIGN), fp)
    # --- attaques
    miss = []
    for a in SQLI + XSS:
        for nm, r in (("GET", c.get(W + "/search", params={"q": a})), ("FORM", c.post(W + "/login", data={"login": a, "password": "x"})),
                      ("JSON", c.post(W + "/comment", json={"comment": a})),
                      ("UA", c.get(W + "/", headers={"User-Agent": a})), ("COOKIE", c.get(W + "/", headers={"Cookie": "id=" + a}))):
            if r.status_code != 403:
                miss.append((nm, a, r.status_code))
    print("attaques non bloquées :", len(miss), "/", 5 * len(SQLI + XSS), miss)
    check("fuite SQL bloquée", "mot-de-passe-fictif" not in c.get(W + "/search", params={"q": SQLI[1]}).text)
    # --- contournements
    check("double encodage", c.get(W + "/hello?name=%253Cscript%253Ealert(1)%253C%252Fscript%253E").status_code == 403)
    check("attaque après 20 ko", c.post(W + "/comment", json={"comment": "bonjour " * 2500 + SQLI[1]}).status_code == 403)
    check("corps gzip refusé", c.post(W + "/comment", content=gzip.compress(b"x"), headers={"Content-Encoding": "gzip"}).status_code == 415)
    check("UTF-16 refusé", c.post(W + "/comment", content=b"x", headers={"Content-Type": "application/json; charset=utf-16"}).status_code == 415)
    check("UTF-7 refusé", c.post(W + "/login", content=b"x", headers={"Content-Type": "text/plain; charset=utf-7"}).status_code == 415)
    check("corps > 64 ko refusé", c.post(W + "/comment", content=b"a" * 70000).status_code == 413)

    def chunks():
        for _ in range(30):
            yield b"a" * 4096
    check("corps fragmenté > 64 ko refusé", c.post(W + "/comment", content=chunks()).status_code == 413)
    check("attaque fragmentée", c.post(W + "/login", content=(x for x in [b"login=' OR ", b"'1'='1&password=x"]),
                                       headers={"Content-Type": "application/x-www-form-urlencoded"}).status_code == 403)
    for port in (WAF_PORT, CONSOLE_PORT, SHOP_PORT):
        check(f"Host étranger refusé {port}", c.get(f"http://127.0.0.1:{port}/", headers={"Host": "evil.example"}).status_code == 400)
    check("méthode inconnue refusée", c.request("TRACE", W + "/").status_code in (405, 501))
    # --- modes
    check("mode sans en-tête admin refusé", c.post(A + "/api/mode", json={"mode": "monitor"}).status_code == 403)
    c.post(A + "/api/mode", json={"mode": "monitor"}, headers={"X-WAF-Admin": "1"})
    r = c.get(W + "/search", params={"q": SQLI[1]})
    check("mode monitor laisse passer en signalant", r.status_code == 200 and r.headers["x-waf"] == "flagged")
    c.post(A + "/api/mode", json={"mode": "block"}, headers={"X-WAF-Admin": "1"})
    check("retour en mode block", c.get(W + "/search", params={"q": SQLI[1]}).status_code == 403)
    # --- écoute locale uniquement
    ips = {i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)} - {"127.0.0.1"}
    for ip in ips:
        for port in (WAF_PORT, CONSOLE_PORT, SHOP_PORT):
            s = socket.socket()
            s.settimeout(1)
            check(f"fermé sur une interface réseau, port {port}", s.connect_ex((ip, port)) != 0)
            s.close()
    # --- latence
    t = []
    for i in range(200):
        a = time.perf_counter()
        c.get(W + "/search", params={"q": f"vin rouge {i}"})
        t.append((time.perf_counter() - a) * 1000)
    d = []
    for i in range(200):
        a = time.perf_counter()
        c.get(S + "/search", params={"q": f"vin rouge {i}"})
        d.append((time.perf_counter() - a) * 1000)
    print(f"latence ms : WAF médiane {statistics.median(t):.1f} p95 {sorted(t)[190]:.1f} | direct médiane {statistics.median(d):.1f}")
    a = time.perf_counter()
    with ThreadPoolExecutor(16) as ex:
        codes = list(ex.map(lambda i: c.get(W + "/search", params={"q": f"vin {i}"}).status_code, range(300)))
    print(f"charge : 300 requêtes, 16 clients, {300 / (time.perf_counter() - a):.0f} req/s, codes {set(codes)}")
    a = time.perf_counter()
    c.post(W + "/comment", json={"comment": "bonjour " * 7500})
    print(f"requête de 60 ko : {time.perf_counter() - a:.2f} s")
    print(c.get(A + "/api/stats").json())
finally:
    p.terminate()
    p.wait(10)
print("ECHECS :", fails)
sys.exit(bool(fails))
