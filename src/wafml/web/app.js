"use strict";
// Toute donnée affichée passe par textContent : une attaque XSS testée ici ne peut pas s'exécuter dans la page.
const $ = id => document.getElementById(id);
const LABEL = { allowed: "✓ Autorisée", blocked: "✕ Bloquée", flagged: "! Signalée", refused: "⊘ Refusée" };
const ACTIONS = Object.keys(LABEL);
const el = (tag, text, cls) => { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; };
const svg = (tag, attrs) => { const e = document.createElementNS("http://www.w3.org/2000/svg", tag); for (const k in attrs) e.setAttribute(k, attrs[k]); return e; };
let last = 0, threshold = 0.5, all = [], down = false, hover = -1, bins = [], range = 1, live = false;
let events = [];  // 500 derniers événements, comme côté serveur
const THREAT = e => e.action === "blocked" || e.action === "flagged";
const int = n => Math.round(n).toLocaleString("fr-FR");
const fr = (n, d) => n.toFixed(d).replace(".", ",");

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

let turn = 0, own = 0, pending = 0;  // own : requête déjà animée par le paquet
async function send(via, payload, item) {
  FX.launch(payload);
  pending++;
  const mine = ++turn;  // une réponse lente ne doit pas écraser une requête plus récente
  try { const d = await api("/api/send", { via, payload }); if (mine === turn) { own = d.waf.id; show(d, item); FX.land(d.event ? d.event.action : "refused"); } }
  catch (err) { if (mine === turn) { verdict("Erreur : " + err.message, "refused"); FX.land("refused"); } }
  await refresh();
  pending--;
}
function press(b) { for (const x of document.querySelectorAll("#cases button")) x.setAttribute("aria-pressed", x === b ? "true" : "false"); }

// --- navigation et thème
const TITLES = { tableau: "Tableau de bord", simulateur: "Simulateur d’attaques", journal: "Journal des requêtes" };
function route() {
  const h = location.hash.slice(1), v = Object.hasOwn(TITLES, h) ? h : "tableau";
  for (const s of document.querySelectorAll("[data-page]")) s.hidden = s.dataset.page !== v;
  scrollTo(0, 0);
  FX.enter(document.querySelector(`[data-page=${v}]`));
  for (const a of document.querySelectorAll("[data-view]")) a.dataset.view === v ? (a.setAttribute("aria-current", "page"), FX.indicator(a)) : a.removeAttribute("aria-current");
  $("title").textContent = TITLES[v];
  if (live) chart();
}
const store = { get: () => { try { return localStorage.getItem("theme"); } catch { return null; } }, set: v => { try { localStorage.setItem("theme", v); } catch { /* stockage désactivé */ } } };
if (store.get()) document.documentElement.dataset.theme = store.get();
$("theme").addEventListener("click", () => {
  const cur = document.documentElement.dataset.theme || "dark";
  const next = cur === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next; store.set(next);
});

// --- graphique du trafic : 30 barres, quelle que soit la période
const N = 30, H = 220, TOP = 10, LEFT = 34;
const sum = b => ACTIONS.reduce((n, a) => n + b[a], 0);
function chart() {
  const W = $("plot").clientWidth, now = Date.now(), slot = range * 60000 / N;
  if (!W) return;
  bins = Array.from({ length: N }, () => ({ allowed: 0, blocked: 0, flagged: 0, refused: 0 }));
  for (const e of events) {
    const age = now - e.t;
    if (age < range * 60000) bins[Math.min(N - 1, N - 1 - Math.floor(age / slot))][e.action]++;
  }
  const peak = Math.max(...bins.map(sum)), top = Math.max(4, Math.ceil(peak / 4) * 4), w = (W - LEFT) / N, y = v => H - 1 - v / top * (H - TOP - 1);
  const out = [];
  if (hover >= 0) out.push(svg("rect", { x: LEFT + hover * w, y: TOP, width: w, height: H - TOP, class: "band" }));
  for (let i = 0; i <= 4; i++) {
    const v = top / 4 * i, t = svg("text", { x: LEFT - 8, y: y(v) + (i ? 4 : -1), "text-anchor": "end" });
    t.textContent = v;
    out.push(svg("line", { x1: LEFT, x2: W, y1: y(v), y2: y(v) }), t);
  }
  const bw = Math.max(2, Math.min(24, w - 4));
  bins.forEach((b, i) => {
    let base = 0;
    for (const a of ACTIONS) if (b[a]) {
      const y1 = y(base), y2 = y(base + b[a]);
      base += b[a];
      out.push(svg("rect", { x: LEFT + i * w + (w - bw) / 2, y: y2 + 1, width: bw, height: Math.max(1, y1 - y2 - 2), rx: 2, class: "bar " + a }));
    }
  });
  $("chart").setAttribute("viewBox", `0 0 ${W} ${H}`);
  $("chart").replaceChildren(...out);
  const unit = slot / 1000;
  $("peak").textContent = peak ? `Maximum : ${peak} en ${unit} s` : "Aucune requête sur la période";
  $("from").textContent = `il y a ${range} min`;
  const tip = $("tip");
  tip.hidden = hover < 0;
  if (hover >= 0) {
    const ago = (N - 1 - hover) * unit;
    tip.replaceChildren(el("b", ago ? `il y a ${ago} s` : "maintenant"));
    for (const a of ACTIONS) if (bins[hover][a]) tip.append(el("span", `${LABEL[a].slice(2)} : ${bins[hover][a]}`, "badge " + a));
    if (!sum(bins[hover])) tip.append(el("span", "aucune requête"));
    const x = LEFT + (hover + .5) * w;
    tip.style.left = (x > W / 2 ? Math.max(0, x - tip.offsetWidth - 16) : x + 16) + "px";
  }
}
$("plot").addEventListener("pointermove", ev => {
  const r = $("plot").getBoundingClientRect(), i = Math.floor((ev.clientX - r.left - LEFT) / ((r.width - LEFT) / N));
  hover = i < 0 || i >= N ? -1 : i; chart();
});
for (const t of ["pointerleave", "blur"]) $("plot").addEventListener(t, () => { hover = -1; chart(); });
$("plot").addEventListener("keydown", ev => {
  const d = { ArrowLeft: -1, ArrowRight: 1 }[ev.key];
  if (d) { ev.preventDefault(); hover = hover < 0 ? N - 1 : Math.min(N - 1, Math.max(0, hover + d)); chart(); }
});
addEventListener("resize", () => { chart(); FX.indicator(document.querySelector("[data-view][aria-current]")); });
for (const r of document.querySelectorAll("input[name=range]")) r.addEventListener("change", () => { range = +r.value; chart(); });

const widths = {};
let newest = 0;
function bars(id, key) {
  const count = new Map();
  for (const e of events) if (THREAT(e)) count.set(key(e), (count.get(key(e)) || 0) + 1);
  const list = [...count].sort((a, b) => b[1] - a[1]).slice(0, 5), total = [...count.values()].reduce((a, b) => a + b, 0);
  $(id).replaceChildren(...(list.length ? list.map(([name, n]) => {
    const d = el("div"), p = el("p"), rail = el("div", undefined, "rail"), f = el("div");
    p.append(el("span", name), el("span", `${n} (${Math.round(n / total * 100)} %)`));
    const pct = n / total * 100, old = widths[id + name] || 0;
    f.style.width = pct + "%";
    if (Math.abs(pct - old) > .5) { FX.grow(f, old / pct, "scaleX"); widths[id + name] = pct; }
    rail.append(f); d.append(p, rail);
    return d;
  }) : [el("p", "Aucune menace détectée", "muted")]));
}
function breakdowns() {
  bars("by-family", e => ({ sqli: "Injection SQL", xss: "Cross-site scripting (XSS)" })[e.family] || e.family);
  bars("by-where", e => e.where[0].toUpperCase() + e.where.slice(1));
  const h = new Array(10).fill(0);
  for (const e of events) if (e.score !== undefined) h[Math.min(9, Math.floor(e.score * 10))]++;
  const top = Math.max(1, ...h), cut = el("div", undefined, "cut");
  cut.style.left = threshold * 100 + "%";
  $("hist").replaceChildren(...h.map((n, i) => {
    const c = el("div", undefined, "col"), b = el("div");
    c.title = `Score ${fr(i / 10, 1)} à ${fr((i + 1) / 10, 1)} : ${n}`;
    b.style.height = n ? Math.max(2, n / top * 100) + "%" : "0";
    c.append(b);
    return c;
  }), cut);
  $("hist").setAttribute("aria-label", "Scores de 0 à 1 par dixième : " + h.join(", "));
  const threats = events.filter(THREAT).slice(-8).reverse(), fresh = [];
  $("norecent").hidden = threats.length > 0;
  $("recent").replaceChildren(...threats.map(e => {
    const li = el("li"), b = el("button");
    b.type = "button";
    b.append(el("span", e.time, "muted"), el("span", LABEL[e.action], "badge " + e.action), el("code", e.method + " " + readable(e.target)), el("span", fr(e.score, 3), "num"));
    b.addEventListener("click", () => detail(e));
    li.append(b);
    if (e.id > newest) fresh.push(li);
    return li;
  }));
  newest = threats.length ? threats[0].id : 0;
  FX.slide(fresh);
}

function detail(e) {
  $("dr-title").textContent = `Événement n° ${e.id}`;
  const rows = [["Décision", LABEL[e.action]], ["Heure", e.time], ["Méthode", e.method], ["Emplacement", e.where], ["Motif", e.reason],
    ["Type suspecté", THREAT(e) ? e.family.toUpperCase() : undefined], ["Score", e.score === undefined ? undefined : fr(e.score, 4)],
    ["Seuil", fr(threshold, 4)], ["Durée d’analyse", e.ms ? fr(e.ms, 1) + " ms" : undefined]];
  $("dr-list").replaceChildren(...rows.filter(r => r[1] !== undefined).flatMap(r => [el("dt", r[0]), el("dd", r[1])]));
  $("dr-req").textContent = e.method + " " + readable(e.target) + (e.target.length >= 300 ? "…" : "");
  $("drawer").showModal();
  FX.drawer($("drawer"));
}
$("dr-close").addEventListener("click", () => $("drawer").close());
$("drawer").addEventListener("click", ev => { if (ev.target === $("drawer") && ev.clientX < $("drawer").getBoundingClientRect().left) $("drawer").close(); });

const stamp = hms => { const [h, m, s] = hms.split(":").map(Number), d = new Date(); d.setHours(h, m, s, 0); if (d - Date.now() > 60000) d.setDate(d.getDate() - 1); return +d; };
const match = tr => (!$("filter").value || tr.dataset.action === $("filter").value) && tr.textContent.toLowerCase().includes($("query").value.trim().toLowerCase());
function filterFeed() {
  let n = 0;
  for (const tr of $("feed").children) { tr.hidden = !match(tr); n += !tr.hidden; }
  $("shown").textContent = `${n} sur ${$("feed").children.length} affichées`;
  $("empty").hidden = n > 0;
}
let busy = false;
async function refresh() {
  if (busy) return;
  busy = true;
  try {
    const s = await api("/api/stats"), total = ACTIONS.reduce((n, a) => n + (s.counts[a] || 0), 0);
    if (down) { down = false; verdict("Connexion rétablie.", "allowed"); }
    if (total < last) { last = 0; newest = 0; own = 0; events = []; $("feed").replaceChildren(); }  // le WAF a redémarré
    threshold = s.threshold;
    $("histnote").textContent = `Seuil de blocage : ${fr(threshold, 3)} (trait vertical)`;
    $("state").textContent = s.mode === "block" ? "Protection active" : "Observation seule : rien n’est bloqué";
    $("state").className = "state " + (s.mode === "block" ? "ok" : "flagged");
    for (const k of ACTIONS) FX.count("n-" + k, s.counts[k] || 0, int);
    FX.count("n-total", total, int);
    $("rate").textContent = total ? `${fr((s.counts.blocked || 0) / total * 100, 1)} % du trafic reçu depuis le démarrage` : "Aucun trafic pour l’instant";
    const m = document.querySelector(`input[name=mode][value=${s.mode}]`);
    if (!m.checked) m.checked = true;
    const list = await api("/api/events?after=" + last);
    for (const e of list) {
      last = e.id;
      e.t = stamp(e.time);
      events.push(e);
      if (live && !pending && e.id !== own) FX.emit(e.action);
      const tr = el("tr"), td = el("td"), b = el("button", LABEL[e.action], "badge " + e.action);
      tr.dataset.action = e.action;
      b.type = "button";
      td.append(b);
      tr.addEventListener("click", () => detail(e));
      tr.append(el("td", e.time), td, el("td", e.method + " " + readable(e.target), "req"), el("td", e.where || e.reason || ""),
        el("td", e.action === "allowed" || !e.family ? "" : e.family.toUpperCase()),
        el("td", e.score === undefined ? "" : fr(e.score, 3), "num"), el("td", e.ms ? fr(e.ms, 1) : "", "num"));
      $("feed").prepend(tr);
    }
    events = events.slice(-500);
    while ($("feed").children.length > 500) $("feed").lastChild.remove();
    filterFeed();
    const lat = events.filter(e => e.ms).map(e => e.ms).sort((a, b) => a - b);
    $("lat").textContent = lat.length ? fr(lat[lat.length >> 1], 1) + " ms" : "–";
    $("p95").textContent = lat.length ? `95e centile : ${fr(lat[Math.min(lat.length - 1, Math.floor(lat.length * .95))], 1)} ms` : "–";
    live = true;
    if (list.length || !$("hist").children.length || !events.length) breakdowns();
    chart();
  } catch {
    down = true;
    $("state").textContent = "WAF injoignable"; $("state").className = "state blocked";
    verdict("Le WAF ne répond pas. Lancez run_demo.py puis rechargez la page.", "refused");
  } finally { busy = false; }
}

$("filter").addEventListener("change", filterFeed);
$("query").addEventListener("input", filterFeed);
$("form").addEventListener("submit", ev => { ev.preventDefault(); press(null); send($("via").value, $("payload").value); });
for (const r of document.querySelectorAll("input[name=mode]"))
  r.addEventListener("change", async () => { try { await api("/api/mode", { mode: r.value }); } catch (e) { verdict("Erreur : " + e.message, "refused"); } refresh(); });
$("burst").addEventListener("click", async () => {
  if (!all.length) return;
  $("burst").disabled = true;
  for (let i = 0; i < 20; i++) {
    const c = all[Math.floor(Math.random() * all.length)];
    try { await api("/api/send", { via: c.via, payload: c.payload, compare: false }); } catch { /* visible au prochain refresh */ }
    await refresh();
  }
  $("burst").disabled = false;
});
addEventListener("hashchange", route);
route();

(async () => {
  try {
    const c = await api("/api/config");
    $("l-waf").href = c.proxy; $("l-shop").href = c.shop;
    for (const g of await api("/api/cases")) {
      const wrap = el("div", undefined, "group"), list = el("div");
      wrap.append(el("p", g.group), list);
      for (const it of g.items) {
        all.push(it);
        const b = el("button"), code = el("code", it.payload);
        code.setAttribute("aria-hidden", "true");
        b.append(el("span", it.name), code);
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
