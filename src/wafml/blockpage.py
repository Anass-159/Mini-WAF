"""Page affichée au visiteur quand le WAF arrête sa requête (JSON pour les clients qui ne demandent pas de HTML)."""
import html

from starlette.responses import HTMLResponse, JSONResponse

CSS = """*{box-sizing:border-box;margin:0}body{min-height:100vh;display:grid;place-items:center;padding:24px;
background:#f4f1ea;color:#1e2a23;font:16px/1.6 "Segoe UI",system-ui,sans-serif}
main{width:100%;max-width:560px;background:#fff;border:1px solid #e2dccf;border-radius:14px;padding:44px 40px;
box-shadow:0 18px 50px #1e2a2314}svg{display:block;margin-bottom:24px}
h1{font:600 30px/1.2 Georgia,serif;margin-bottom:12px}p{color:#56635b}
dl{display:grid;grid-template-columns:auto 1fr;gap:8px 24px;margin:28px 0;padding:20px 0;border:solid #e2dccf;
border-width:1px 0;font-size:14px}dt{color:#56635b}dd{margin:0;text-align:right;font-weight:600}
a{display:inline-block;background:#2f4a3a;color:#fff;text-decoration:none;padding:12px 22px;border-radius:8px;font-weight:600}
a:focus-visible{outline:3px solid #b5532d;outline-offset:3px}"""
SHIELD = ('<svg width="56" height="56" viewBox="0 0 56 56" aria-hidden="true"><path d="M28 4 48 11v16c0 13-8.500 '
          '20.500-20 25C16.500 47.500 8 40 8 27V11Z" fill="#f7e6de" stroke="#b5532d" stroke-width="2.500" '
          'stroke-linejoin="round"/><path d="m21 21 14 14m0-14-14 14" stroke="#b5532d" stroke-width="3.500" '
          'stroke-linecap="round"/></svg>')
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
            f'<body><main>{SHIELD}<h1>{html.escape(title)}</h1><p>{html.escape(text)}</p><dl>{dl}</dl>'
            f'<a href="/">Retour à la boutique</a></main></body></html>')
    return HTMLResponse(page, code, headers={**HEADERS, **headers})
