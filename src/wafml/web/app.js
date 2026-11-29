"use strict";
// Toute donnée affichée passe par textContent : une attaque XSS testée ici ne peut pas s'exécuter dans la page.
const $ = id => document.getElementById(id);
const LABEL = { allowed: "✓ Autorisée", blocked: "✕ Bloquée", flagged: "! Signalée", refused: "⊘ Refusée" };
const ACTIONS = Object.keys(LABEL);
const GROUP = { "Trafic légitime": "allowed", "Injection SQL": "blocked", "XSS": "blocked" };
const el = (tag, text, cls) => { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; };
const svg = (tag, attrs) => { const e = document.createElementNS("http://www.w3.org/2000/svg", tag); for (const k in attrs) e.setAttribute(k, attrs[k]); return e; };
let last = 0, threshold = 0.5, all = [], down = false;
const lat = [], seen = [];

async function api(url, body) {
  const r = await fetch(url, body ? { method: "POST", headers: { "Content-Type": "application/json", "X-WAF-Admin": "1" }, body: JSON.stringify(body) } : {});
  const d = await r.json();
  if (!r.ok) throw new Error(d.error || "Erreur " + r.status);
  return d;
}
const readable = t => { try { return decodeURIComponent(t.replace(/\+/g, " ")); } catch { return t; } };
function verdict(text, cls) { $("verdict").textContent = text; $("verdict").className = cls || ""; }
function step(id, cls, text) { $(id).className = cls; $(id).lastElementChild.textContent = text; }

function box(title, text, cls) { const b = el("div", undefined, "box " + (cls || "")); b.append(el("b", title)); if (text) b.append(el("p", text)); return b; }

// Présente la réponse de la boutique ou du WAF de façon lisible. Le texte brut reste disponible dessous.
function rich(body, products) {
  let d;
  try { d = JSON.parse(body); } catch { return box("Page HTML renvoyée", body.slice(0, 400)); }
  if (d && d.blocked) return box("Accès refusé", `Famille ${String(d.family).toUpperCase()}, score ${d.score}`, "blocked");
  if (d && d.sql_error) return box("Erreur SQL de la boutique", d.sql_error, "refused");
  if (d && d.error) return box("Requête refusée", d.error, "refused");
  if (d && "logged_in" in d) return d.logged_in ? box("Connecté", d.logged_in, d.logged_in === "demo_admin" ? "blocked" : "allowed") : box("Connexion refusée", "Identifiants incorrects");
  if (d && "saved" in d) return box("Avis enregistré", d.saved, "allowed");
  if (d && Array.isArray(d.results)) {
    if (!d.results.length) return box("Aucun résultat");
    const t = el("table"), h = el("tr"); h.append(el("th", "Produit"), el("th", "Prix")); t.append(h);
    const rows = d.results.map(r => ({ r, leak: typeof r[2] !== "number" })).sort((a, b) => b.leak - a.leak);
    for (const { r, leak } of rows.slice(0, 12)) {
      const tr = el("tr", undefined, leak ? "leak" : "");
      tr.append(el("td", (leak ? "Donnée volée : " : "") + r[1]), el("td", leak ? String(r[2]) : r[2].toFixed(2).replace(".", ",") + " €"));
      t.append(tr);
    }
    return t;
  }
  return box("Réponse", body.slice(0, 400));
}

function show(d, item) {
  const e = d.event, w = d.waf, act = e ? e.action : "refused";
  let t = LABEL[act];
  if (e && e.score !== undefined) t += ` : score ${e.score.toFixed(3)} (${e.where}` + (act === "allowed" ? ")" : `, ${e.family.toUpperCase()})`);
  else if (e && e.reason) t += " : " + e.reason;
  if (item && item.wrong) t += act === "allowed" ? ". Attaque ratée par le modèle." : ". Faux positif : ce texte est légitime.";
  verdict(t, act);
  const passed = act === "allowed" || act === "flagged";
  step("p-client", "on " + act, "requête envoyée");
  step("p-waf", "on " + act, e && e.ms ? `analysé en ${e.ms} ms` : "analyse impossible");
  step("p-shop", passed ? "on " + act : "off", passed ? "requête reçue" : "jamais atteinte");
  const has = e && e.score !== undefined;
  $("meter").hidden = !has;
  if (has) { $("fill").style.width = e.score * 100 + "%"; $("tick").style.left = threshold * 100 + "%"; $("thtext").style.left = threshold * 100 + "%"; $("thtext").textContent = `seuil ${threshold.toFixed(3)}`; }
  for (const [k, r] of [["w", w], ["d", d.direct]]) {
    if (!r) continue;
    $(k + "-status").textContent = `HTTP ${r.status}, ${r.ms} ms`;
    $(k + "-body").textContent = r.body;
    $(k + "-rich").replaceChildren(rich(r.body));
  }
}

let turn = 0;
async function send(via, payload, item) {
  const mine = ++turn;  // une réponse lente ne doit pas écraser une requête plus récente
  try { const d = await api("/api/send", { via, payload }); if (mine === turn) show(d, item); }
  catch (err) { if (mine === turn) verdict("Erreur : " + err.message, "refused"); }
  await refresh();
}
function press(b) { for (const x of document.querySelectorAll("#cases button")) x.setAttribute("aria-pressed", x === b ? "true" : "false"); }

function chart() {
  const N = 30, W = 30, H = 120, now = Date.now(), bins = Array.from({ length: N }, () => ({ allowed: 0, blocked: 0, flagged: 0, refused: 0 }));
  while (seen.length && now - seen[0].t > 60000) seen.shift();
  for (const s of seen) bins[Math.min(N - 1, Math.max(0, N - 1 - Math.floor((now - s.t) / 2000)))][s.a]++;
  const sum = b => ACTIONS.reduce((n, a) => n + b[a], 0), top = Math.max(4, ...bins.map(sum));
  const out = [svg("line", { x1: 0, x2: 900, y1: H, y2: H, class: "base" })];
  bins.forEach((b, i) => {
    if (!sum(b)) return;
    const g = svg("g", {}), tip = svg("title", {});
    tip.textContent = ACTIONS.filter(a => b[a]).map(a => `${LABEL[a]} : ${b[a]}`).join(", ");
    g.append(tip, svg("rect", { x: i * W, y: 0, width: W, height: H, class: "hit" }));
    let y = H;
    for (const a of ACTIONS) if (b[a]) { const h = b[a] / top * (H - 6); y -= h; g.append(svg("rect", { x: i * W + 6, y: y + 1, width: W - 12, height: Math.max(1, h - 2), rx: 2, class: a })); }
    out.push(g);
  });
  $("chart").replaceChildren(...out);
  $("peak").textContent = seen.length ? `maximum : ${Math.max(...bins.map(sum))} en 2 s` : "aucune requête récente";
}

const stamp = hms => { const [h, m, s] = hms.split(":").map(Number), d = new Date(); d.setHours(h, m, s, 0); if (d - Date.now() > 60000) d.setDate(d.getDate() - 1); return +d; };
const applyFilter = tr => { tr.hidden = Boolean($("filter").value) && tr.dataset.action !== $("filter").value; };
let busy = false;
async function refresh() {
  if (busy) return;
  busy = true;
  try {
    const s = await api("/api/stats");
    if (down) { down = false; verdict("Connexion rétablie.", "allowed"); }
    threshold = s.threshold;
    $("thr").textContent = threshold.toFixed(3).replace(".", ",");
    $("state").textContent = s.mode === "block" ? "Protection active" : "Observation seule : rien n’est bloqué";
    $("state").className = "state " + (s.mode === "block" ? "allowed" : "flagged");
    for (const k of ACTIONS) $("n-" + k).textContent = s.counts[k] || 0;
    const m = document.querySelector(`input[name=mode][value=${s.mode}]`);
    if (!m.checked) m.checked = true;
    let list = await api("/api/events?after=" + last);
    for (const e of list) {
      last = e.id;
      const tr = el("tr");
      tr.dataset.action = e.action;
      tr.append(el("td", e.time));
      const td = el("td");
      td.append(el("span", LABEL[e.action], "badge " + e.action));
      const req = el("td", e.method + " " + readable(e.target), "req");
      req.title = e.target;
      tr.append(td, req, el("td", e.where || e.reason || ""),
        el("td", e.action === "allowed" || !e.family ? "" : e.family.toUpperCase()),
        el("td", e.score === undefined ? "" : e.score.toFixed(3), "num"), el("td", e.ms ? e.ms.toFixed(1) : "", "num"));
      applyFilter(tr);
      $("feed").prepend(tr);
      seen.push({ t: stamp(e.time), a: e.action });
      if (e.ms) { lat.push(e.ms); if (lat.length > 200) lat.shift(); }
    }
    while ($("feed").children.length > 200) $("feed").lastChild.remove();
    $("empty").hidden = $("feed").children.length > 0;
    if (lat.length) $("lat").textContent = [...lat].sort((a, b) => a - b)[lat.length >> 1].toFixed(1).replace(".", ",") + " ms";
    chart();
  } catch {
    down = true;
    $("state").textContent = "WAF injoignable"; $("state").className = "state blocked";
    verdict("Le WAF ne répond pas. Lance run_demo.py puis recharge la page.", "refused");
  } finally { busy = false; }
}

$("filter").addEventListener("change", () => { for (const tr of $("feed").children) applyFilter(tr); });
$("form").addEventListener("submit", ev => { ev.preventDefault(); press(null); send($("via").value, $("payload").value); });
for (const r of document.querySelectorAll("input[name=mode]"))
  r.addEventListener("change", async () => { try { await api("/api/mode", { mode: r.value }); } catch (e) { verdict("Erreur : " + e.message, "refused"); } refresh(); });
$("burst").addEventListener("click", async () => {
  $("burst").disabled = true;
  for (let i = 0; i < 20; i++) {
    const c = all[Math.floor(Math.random() * all.length)];
    try { await api("/api/send", { via: c.via, payload: c.payload, compare: false }); } catch { /* visible au prochain refresh */ }
    await refresh();
  }
  $("burst").disabled = false;
});

(async () => {
  try {
    const c = await api("/api/config");
    $("l-waf").href = c.proxy; $("l-shop").href = c.shop;
    for (const g of await api("/api/cases")) {
      const wrap = el("div", undefined, "group"), list = el("div");
      wrap.append(el("p", g.group, GROUP[g.group] || "flagged"), list);
      for (const it of g.items) {
        all.push(it);
        const b = el("button", it.name);
        b.type = "button";
        b.title = it.payload;
        b.setAttribute("aria-pressed", "false");
        b.addEventListener("click", () => { press(b); $("via").value = it.via; $("payload").value = it.payload; send(it.via, it.payload, it); });
        list.append(b);
      }
      $("cases").append(wrap);
    }
  } catch { /* refresh() affichera l'erreur */ }
  await refresh();
  setInterval(refresh, 1500);
})();
