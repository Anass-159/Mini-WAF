"""Mini-WAF : proxy inverse qui note chaque requête avec l'ensemble de CNN avant de la transmettre.

Choix de sécurité : en cas de doute technique on refuse (503/413/415), on ne laisse jamais passer sans analyse.
"""
import asyncio
import json
import time
from collections import Counter, deque
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import numpy as np
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from .blockpage import deny
from .detector import Detector
from .http_parser import decode
from .model import CLASSES
from .normalize import views

MAX_BODY = 64 * 1024  # borne aussi le coût CPU par requête
MAX_URL = 8 * 1024
MAX_HEADER = 8 * 1024
METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
# En-têtes structurés par le navigateur ou le protocole : sans intérêt pour SQLi/XSS
SKIP = {"host", "content-length", "connection", "accept-encoding", "transfer-encoding", "content-type", "accept",
        "cache-control", "pragma", "upgrade-insecure-requests", "dnt", "priority", "origin", "if-none-match",
        "if-modified-since", "range"}
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
       "transfer-encoding", "upgrade", "host", "content-length"}


def fix_utf8(s: str) -> str:
    """decode() produit du latin-1 ; les navigateurs actuels envoient de l'UTF-8."""
    try:
        return s.encode("latin-1").decode("utf-8")
    except UnicodeError:
        return s


def request_views(method, path, query, headers, body) -> list[tuple[str, str]]:
    """(emplacement, texte) pour la requête et chaque en-tête utile, plus leurs formes canoniques."""
    d = [fix_utf8(decode(x)) for x in (path, query, body)]
    raw = [("requête", "\n".join([method, *d]))]
    for k, v in headers:
        k = k.lower()
        if k not in SKIP and not k.startswith("sec-") and v:
            raw.append((f"en-tête {k}", f"HEADER\n{k}\n{fix_utf8(decode(v))}\n"))
    return [(w, x) for w, t in raw for x in views(t)]


class Waf:
    def __init__(self, detector, threshold, upstream, log_path=None):
        self.det, self.threshold, self.upstream = detector, threshold, upstream.rstrip("/")
        self.mode, self.log_path = "block", log_path
        self.events, self.counts = deque(maxlen=500), Counter()
        self.seq, self.sem = 0, asyncio.Semaphore(2)
        self.client = None

    def inspect(self, method, path, query, headers, body):
        v = request_views(method, path, query, headers, body)
        p = self.det.probs([t for _, t in v])
        i = int(np.argmax(1 - p[:, 0]))
        score = float(1 - p[i, 0])
        return dict(score=score, malicious=score >= self.threshold, where=v[i][0],
                    family=CLASSES[1 + int(np.argmax(p[i, 1:]))])

    def record(self, method, target, action, res=None, ms=0.):
        self.seq += 1
        self.counts[action] += 1
        e = dict(id=self.seq, time=time.strftime("%H:%M:%S"), method=method, target=target[:300], action=action,
                 ms=round(ms, 1), **(res or {}))
        self.events.append(e)
        if self.log_path:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(e, ensure_ascii=False) + "\n")

    async def handle(self, request: Request):
        path = request.scope["raw_path"].decode("latin-1")
        query = request.scope["query_string"].decode("latin-1")
        target = path + ("?" + query if query else "")

        def refuse(code, why):
            self.record(request.method, target, "refused", dict(reason=why))
            return deny(request, code, {"error": why}, "Requête refusée",
                        "Le pare-feu ne peut pas analyser cette requête, elle n’a donc pas été transmise.",
                        [("Motif", why), ("Code", code), ("Incident", f"n° {self.seq}")], {"X-WAF-Id": str(self.seq)})

        if len(target) > MAX_URL or any(len(v) > MAX_HEADER for _, v in request.headers.items()):
            return refuse(414, "URL ou en-tête trop long")
        if request.headers.get("content-encoding", "identity").lower() != "identity":
            return refuse(415, "Corps compressé refusé : il échapperait à l'analyse")
        ctype = request.headers.get("content-type", "").lower()
        if "charset=" in ctype and not any(x in ctype for x in ("utf-8", "iso-8859-1", "us-ascii")):
            return refuse(415, "Jeu de caractères refusé")
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY:
                return refuse(413, "Corps trop volumineux")
        t0 = time.perf_counter()
        try:
            async with self.sem:
                res = await asyncio.to_thread(self.inspect, request.method, path, query,
                                              list(request.headers.items()), body.decode("latin-1"))
        except Exception as e:  # échec fermé
            return refuse(503, f"Analyse impossible ({type(e).__name__})")
        ms = (time.perf_counter() - t0) * 1000
        blocked = res["malicious"] and self.mode == "block"
        eid = self.seq + 1  # record() est synchrone : aucun autre événement ne peut s'intercaler
        self.record(request.method, target, "blocked" if blocked else "flagged" if res["malicious"] else "allowed",
                    res, ms)
        if blocked:
            family = {"sqli": "Injection SQL", "xss": "Cross-site scripting (XSS)"}[res["family"]]
            return deny(request, 403, {"blocked": True, "score": round(res["score"], 4), "family": res["family"]},
                        "Requête bloquée", "Le pare-feu a détecté un contenu qui ressemble à une attaque. "
                        "S’il s’agit d’une erreur, reformulez votre saisie.",
                        [("Type suspecté", family), ("Incident", f"n° {eid}"), ("Heure", time.strftime("%H:%M:%S"))],
                        {"X-WAF": "blocked", "X-WAF-Id": str(eid)})
        # octets bruts : un en-tête non ASCII (cookie accentué) doit passer tel quel
        headers = [(k, v) for k, v in request.headers.raw if k.decode("latin-1").lower() not in HOP]
        try:
            r = await self.client.request(request.method, self.upstream + target, headers=headers, content=body)
        except httpx.HTTPError:
            return JSONResponse({"error": "Application injoignable"}, 502)
        out = Response(r.content, r.status_code)
        drop = HOP | {"content-encoding"}
        out.raw_headers = [(k, v) for k, v in r.headers.raw if k.decode("latin-1").lower() not in drop]
        out.raw_headers += [(b"content-length", str(len(r.content)).encode()),
                            (b"x-waf", b"flagged" if res["malicious"] else b"allowed"),
                            (b"x-waf-id", str(eid).encode())]
        return out


def local_only(app, allowed):
    """Refuse tout Host inattendu (protection contre le DNS rebinding)."""
    async def wrapped(scope, receive, send):
        if scope["type"] == "http":
            host = dict(scope["headers"]).get(b"host", b"").decode("latin-1").split(":")[0]
            if host not in allowed:
                return await JSONResponse({"error": "Host refusé"}, 400)(scope, receive, send)
        await app(scope, receive, send)
    return wrapped


HOSTS = {"127.0.0.1", "localhost"}


def make_apps(waf: Waf):
    @asynccontextmanager
    async def life(_):
        async with httpx.AsyncClient(timeout=10, trust_env=False, follow_redirects=False) as c:
            waf.client = c
            yield

    proxy = Starlette(routes=[Route("/{p:path}", waf.handle, methods=METHODS)], lifespan=life)

    async def stats(_):
        return JSONResponse(dict(mode=waf.mode, threshold=waf.threshold, counts=dict(waf.counts)))

    async def events(request):
        try:
            after = int(request.query_params.get("after", 0))
        except ValueError:
            after = 0
        return JSONResponse([e for e in list(waf.events) if e["id"] > after])

    async def mode(request):
        # En-tête personnalisé : une page tierce ne peut pas l'envoyer sans CORS (anti-CSRF)
        if request.headers.get("x-waf-admin") != "1":
            return JSONResponse({"error": "interdit"}, 403)
        m = (await request.json()).get("mode")
        if m not in ("block", "monitor"):
            return JSONResponse({"error": "mode inconnu"}, 400)
        waf.mode = m
        return JSONResponse({"mode": m})

    from .simulator import routes as sim_routes
    admin = Starlette(routes=sim_routes(waf) + [Route("/api/stats", stats), Route("/api/events", events),
                              Route("/api/mode", mode, methods=["POST"])])
    return local_only(proxy, HOSTS), local_only(admin, HOSTS), admin


def load_waf(root: Path, upstream: str, log=True):
    th = json.loads((root / "reports/05_robustness.json").read_text(encoding="utf-8"))["thresholds"]["ensemble+canon"]
    det = Detector.load(root / "models/ensemble.pt")
    det.probs(["GET\n/\n\n"])  # préchauffage
    return Waf(det, th, upstream, root / "reports/waf_events.jsonl" if log else None)
