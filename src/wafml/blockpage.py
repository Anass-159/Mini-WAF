"""Page affichée au visiteur quand le WAF arrête sa requête (JSON pour les clients qui ne demandent pas de HTML)."""
import html
import math

from starlette.responses import HTMLResponse, JSONResponse

CSS = """*{box-sizing:border-box;margin:0}body{min-height:100vh;display:grid;grid-template-columns:1fr 1fr;align-items:center;
background:#07090c;color:#f1f4ee;font:17px/1.6 "Segoe UI Variable Text","Segoe UI",system-ui,sans-serif;overflow-x:clip}
main{padding:48px clamp(24px,6vw,110px);min-width:0}svg{display:block;width:100%;max-width:760px;overflow:visible}
h1{font:700 clamp(56px,8vw,128px)/.92 Bahnschrift,"Arial Narrow",sans-serif;font-stretch:condensed;letter-spacing:-.02em;
margin-bottom:24px;color:#ff5a70}p{color:#b4beae;max-width:46ch}
dl{display:grid;grid-template-columns:auto 1fr;gap:12px 28px;margin:32px 0 36px;padding:24px 0;border:solid #28312b;
border-width:1px 0}dt{color:#9aa698}dd{margin:0;text-align:right;font-weight:600;overflow-wrap:anywhere}
a{display:inline-block;background:#c6ff5e;color:#0c1204;text-decoration:none;padding:16px 30px;border-radius:99px;font-weight:700;
transition:transform .2s}a:hover{transform:translateY(-3px)}a:focus-visible{outline:3px solid #fff;outline-offset:4px}
.d{fill:#c6ff5e}.h{fill:#ff5a70}.w{fill:none;stroke:#ff5a70;stroke-width:2;transform-origin:58px 200px;opacity:0;
animation:w 2.4s cubic-bezier(.16,1,.3,1) infinite}.w+.w{animation-delay:.5s}
.b{stroke:#ff5a70;stroke-width:3;stroke-linecap:round;stroke-dasharray:60 400;animation:b 2.4s ease-in infinite}
.s{animation:s 7s ease-in-out infinite;transform-origin:200px 200px}
@keyframes w{0%{transform:scale(.1);opacity:.9}80%,100%{transform:scale(1);opacity:0}}
@keyframes b{0%{stroke-dashoffset:60}35%,100%{stroke-dashoffset:-260}}@keyframes s{50%{transform:rotate(5deg) scale(1.02)}}
@media(max-width:820px){body{grid-template-columns:minmax(0,1fr);align-content:center}svg{max-width:290px;margin:0 auto}main{order:2;padding-top:0}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}.w{opacity:.35}}"""


def _shield():
    """Sphère de points (Fibonacci), les points proches de l'impact en rouge."""
    out, n = [], 420
    for i in range(n):
        y = 1 - 2 * (i + .5) / n
        r, t = math.sqrt(1 - y * y), i * math.pi * (3 - math.sqrt(5))
        x, z = math.cos(t) * r, math.sin(t) * r
        px, py, depth = 200 + x * 142, 200 + y * 142, (z + 1) / 2
        hit = math.hypot(px - 58, py - 200) < 74
        out.append(f'<circle class="{"h" if hit else "d"}" cx="{px:.1f}" cy="{py:.1f}" r="{.8 + depth * (2 if hit else 1.3):.1f}" '
                   f'opacity="{.2 + depth * .65:.2f}"/>')
    return ('<svg viewBox="0 0 400 400" aria-hidden="true"><g class="s">' + "".join(out) + '</g><circle class="d" cx="200" cy="200" r="10"/>'
            '<circle class="w" cx="58" cy="200" r="90"/><circle class="w" cx="58" cy="200" r="90"/>'
            '<path class="b" d="M-200 150 58 200"/></svg>')


SHIELD = _shield()
HEADERS = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; "
                                      "form-action 'none'; frame-ancestors 'none'",
           # Sans cela, l'URL de l'attaque partirait dans le Referer du clic suivant, qui serait bloqué à son tour.
           "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"}


def wants_html(request):
    return "text/html" in request.headers.get("accept", "")


def deny(request, code, data, title, text, rows, headers):
    if not wants_html(request):
        return JSONResponse(data, code, headers=headers)
    dl = "".join(f"<dt>{html.escape(k)}</dt><dd>{html.escape(str(v))}</dd>" for k, v in rows)
    page = (f'<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,'
            f'initial-scale=1"><title>{html.escape(title)}</title><link rel="icon" href="data:,"><style>{CSS}</style></head>'
            f'<body>{SHIELD}<main><h1>{html.escape(title)}</h1><p>{html.escape(text)}</p><dl>{dl}</dl>'
            f'<a href="/">Retour à la boutique</a></main></body></html>')
    return HTMLResponse(page, code, headers={**HEADERS, **headers})
